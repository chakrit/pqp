//! Independent blocking directions. No stream state lock spans a blocking copy.
use super::{Frame, Layout, Phase, Role, State, invalid};
use crate::link::{
    ALIVE_EVERY, Caller, Envelope, IDLE_LIMIT, JSON_FRAME_MAX, Log, Position, Responder, Send,
    Start, protected,
};
use std::{
    io,
    net::{Shutdown, TcpStream},
    sync::{Arc, Condvar, Mutex, Weak, mpsc},
    time::Instant,
};

#[derive(Default)]
pub struct Registry(Mutex<Vec<Weak<Sender>>>);
impl Registry {
    pub fn track(&self, sender: &Arc<Sender>) {
        let mut all = self.0.lock().expect("streams");
        all.retain(|s| s.strong_count() > 0);
        all.push(Arc::downgrade(sender));
    }
    pub fn shutdown_all(&self) {
        for sender in self
            .0
            .lock()
            .expect("streams")
            .drain(..)
            .filter_map(|s| s.upgrade())
        {
            sender.shutdown();
        }
    }
}

// A single nested decision must remain deliverable when stdin is full.
#[derive(Default)]
struct Queue {
    item: Mutex<Buffer>,
    changed: Condvar,
}
#[derive(Default)]
struct Buffer {
    frame: Option<Vec<u8>>,
    answer: Option<Vec<u8>>,
    closed: bool,
}
impl Queue {
    fn answer(&self, body: Vec<u8>) -> io::Result<()> {
        let mut item = self.item.lock().expect("local stream");
        if item.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        if item.answer.is_some() {
            return Err(invalid());
        }
        item.answer = Some(body);
        self.changed.notify_all();
        Ok(())
    }

    fn send(&self, body: Vec<u8>) -> io::Result<()> {
        let item = self.item.lock().expect("local stream");
        let mut item = self
            .changed
            .wait_while(item, |b| b.frame.is_some() && !b.closed)
            .expect("queue");
        if item.closed {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        item.frame = Some(body);
        self.changed.notify_all();
        Ok(())
    }
    fn read(&self) -> io::Result<Vec<u8>> {
        let item = self.item.lock().expect("local stream");
        let mut item = self
            .changed
            .wait_while(item, |b| {
                b.frame.is_none() && b.answer.is_none() && !b.closed
            })
            .expect("queue");
        let frame = item
            .answer
            .take()
            .or_else(|| item.frame.take())
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        self.changed.notify_all();
        Ok(frame)
    }
    fn shutdown(&self) {
        self.item.lock().expect("local stream").closed = true;
        self.changed.notify_all();
    }
}

enum Control {
    Tcp {
        socket: TcpStream,
        position: Position,
        stop: mpsc::SyncSender<()>,
    },
    Local {
        input: Arc<Queue>,
        output: Arc<Queue>,
    },
}
struct End {
    role: Role,
    state: Mutex<State>,
    control: Control,
}
impl End {
    fn current(&self, log: &Log) -> bool {
        match &self.control {
            Control::Tcp { position, .. } => position.current(log),
            Control::Local { .. } => !log.suspended(),
        }
    }
    fn shutdown(&self) {
        match &self.control {
            Control::Tcp { socket, stop, .. } => {
                let _ = stop.try_send(());
                let _ = socket.shutdown(Shutdown::Both);
            }
            Control::Local { input, output } => {
                input.shutdown();
                output.shutdown();
            }
        }
    }
}
impl Drop for End {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct Reader {
    end: Arc<End>,
    tcp: Option<Box<protected::Reader<TcpStream>>>,
}
pub struct Sender {
    order: crate::control::Writes,
    end: Arc<End>,
    output: Arc<Mutex<Output>>,
}
struct Output {
    tcp: Option<Box<protected::SenderHalf<TcpStream>>>,
    last: Instant,
}

impl Reader {
    pub fn read(&mut self) -> io::Result<Frame> {
        self.next_frame().inspect_err(|_| self.shutdown())
    }
    fn next_frame(&mut self) -> io::Result<Frame> {
        loop {
            let body = match (&mut self.tcp, &self.end.control) {
                (Some(reader), _) => reader.receive(JSON_FRAME_MAX, Instant::now() + IDLE_LIMIT)?,
                (None, Control::Local { input, .. }) => input.read()?,
                _ => return Err(invalid()),
            };
            let frame = Frame::decode(&body)?;
            if matches!(frame, Frame::Alive) {
                continue;
            }
            if self
                .end
                .state
                .lock()
                .expect("stream state")
                .advance(self.end.role.other(), &frame)?
            {
                return Ok(frame);
            }
        }
    }
    pub fn current(&self, log: &Log) -> bool {
        self.end.current(log)
    }
    pub fn shutdown(&self) {
        self.end.shutdown();
    }
}

impl Sender {
    // The reader may already be handing a stdin frame to a busy child.
    pub fn take_answer(&self) -> io::Result<Option<Frame>> {
        let Control::Local { input, .. } = &self.end.control else {
            return Ok(None);
        };
        let body = input.item.lock().expect("local stream").answer.take();
        let Some(body) = body else { return Ok(None) };
        let frame = Frame::decode(&body)?;
        let current = self
            .end
            .state
            .lock()
            .expect("stream state")
            .advance(self.end.role.other(), &frame)?;
        Ok(current.then_some(frame))
    }

    pub(crate) fn live(&self) -> bool {
        match &self.end.control {
            Control::Tcp { socket, .. } => crate::control::live_channel(socket, true),
            Control::Local { input, .. } => !input.item.lock().expect("local stream").closed,
        }
    }
    pub fn send(&self, frame: &Frame) -> io::Result<()> {
        let result = match self.end.control {
            Control::Local { .. } => self.write(frame, None),
            Control::Tcp { .. } => {
                let until = matches!(
                    frame,
                    Frame::Signed { .. } | Frame::Unsigned { .. } | Frame::Sign { .. }
                )
                .then(|| Instant::now() + super::NESTED_SIGN_LIMIT);
                self.order.ordered(until, || self.write(frame, until))
            }
        };
        result.inspect_err(|_| self.shutdown())
    }
    fn write(&self, frame: &Frame, until: Option<Instant>) -> io::Result<()> {
        if let Control::Local { output, .. } = &self.end.control
            && matches!(frame, Frame::Signed { .. } | Frame::Unsigned { .. })
        {
            let body = frame.encode()?;
            if self
                .end
                .state
                .lock()
                .expect("stream state")
                .advance(self.end.role, frame)?
            {
                output.answer(body)?;
            }
            return Ok(());
        }
        let mut output = self.output.lock().expect("stream writer");
        let body = frame.encode()?;
        if !self
            .end
            .state
            .lock()
            .expect("stream state")
            .advance(self.end.role, frame)?
        {
            return Ok(());
        }
        match (&mut output.tcp, &self.end.control) {
            (Some(writer), _) => {
                writer.send(&body, until.unwrap_or_else(|| Instant::now() + IDLE_LIMIT))?;
                output.last = Instant::now();
                Ok(())
            }
            (None, Control::Local { output, .. }) => output.send(body),
            _ => Err(invalid()),
        }
    }
    pub fn current(&self, log: &Log) -> bool {
        self.end.current(log)
    }
    pub fn shutdown(&self) {
        self.end.shutdown();
    }
}

/// Asking end first, serving end second. The owner checks the opening fleet
/// position for local streams which have no authenticated handshake.
pub fn local(layout: Layout) -> ((Reader, Sender), (Reader, Sender)) {
    let input = Arc::new(Queue::default());
    let output = Arc::new(Queue::default());
    let pair = |role, input, output| {
        let end = Arc::new(End {
            role,
            state: Mutex::new(State::new(layout)),
            control: Control::Local { input, output },
        });
        let reader = Reader {
            end: end.clone(),
            tcp: None,
        };
        let sender = Sender {
            order: crate::control::Writes::default(),
            end,
            output: Arc::new(Mutex::new(Output {
                tcp: None,
                last: Instant::now(),
            })),
        };
        (reader, sender)
    };
    (
        pair(Role::Initiator, output.clone(), input.clone()),
        pair(Role::Responder, input, output),
    )
}

fn split(
    connection: protected::Protected<TcpStream>,
    position: Position,
    role: Role,
    layout: Layout,
) -> io::Result<(Reader, Sender)> {
    let (read, write, socket, last) = connection.stream_split()?;
    let (stop, stopped) = mpsc::sync_channel(1);
    let end = Arc::new(End {
        role,
        state: Mutex::new(State::new(layout)),
        control: Control::Tcp {
            socket,
            position,
            stop,
        },
    });
    let reader = Reader {
        end: end.clone(),
        tcp: Some(Box::new(read)),
    };
    let output = Arc::new(Mutex::new(Output {
        tcp: Some(Box::new(write)),
        last,
    }));
    let sender = Sender {
        order: crate::control::Writes::default(),
        end: end.clone(),
        output: output.clone(),
    };
    let weak = Arc::downgrade(&end);
    std::thread::Builder::new().spawn(move || {
        let mut next = last + ALIVE_EVERY;
        while stopped.recv_timeout(next.saturating_duration_since(Instant::now()))
            == Err(mpsc::RecvTimeoutError::Timeout)
        {
            let Some(end) = weak.upgrade() else { return };
            let mut output = output.lock().expect("stream writer");
            if end.state.lock().expect("stream state").phase == Phase::Finished {
                return;
            }
            if output.last.elapsed() >= ALIVE_EVERY {
                let writer = output.tcp.as_mut().expect("TCP heartbeat");
                if writer
                    .send(br#"J{"type":"alive"}"#, Instant::now() + IDLE_LIMIT)
                    .is_err()
                {
                    end.shutdown();
                    return;
                }
                output.last = Instant::now();
            }
            next = output.last + ALIVE_EVERY;
        }
    })?;
    Ok((reader, sender))
}

impl Caller<TcpStream> {
    pub fn stream(
        mut self,
        log: &Log,
        envelope: &Envelope,
        layout: Layout,
    ) -> io::Result<(Reader, Sender)> {
        self.start(log, Send::Stream { envelope }, self.open_until)?;
        split(
            self.session.channel.0,
            self.session.position,
            Role::Initiator,
            layout,
        )
    }
}
impl Responder<TcpStream> {
    pub fn stream(self, layout: Layout) -> io::Result<(Reader, Sender)> {
        if self.start != Start::Stream {
            return Err(invalid());
        }
        split(self.channel.0, self.position, Role::Responder, layout)
    }
}
