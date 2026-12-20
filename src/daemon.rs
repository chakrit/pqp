//! The pqp-agent process. No network wait holds the fleet state lock.
use crate::{
    actions::{
        self, BindLocalSocket, DialNode, ListenForNodes, MakeStateDirectories, Purpose, Slot,
        Slots, Writer,
    },
    config::{Context, Settings},
    control::{self, Request, Table},
    engine::Catalog,
    fleet::{self, Log},
    gossip::{self, Message, Position},
    key,
    link::{Caller, Endpoint, Incoming, Role},
    name::{Dialect, NodeName},
    shipped::{ActiveNodeKey, NodeKey},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io,
    net::{Shutdown, TcpStream},
    sync::{
        Arc, Mutex, MutexGuard,
        mpsc::{self, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};

pub struct Runtime {
    pub(crate) streams: crate::link::stream::Registry,
    pub(crate) stream_slots: crate::link::stream::Slots,
    pub(crate) isolate: Option<crate::perform::stream::Isolate>,
    pub(crate) surface: crate::approval::Surface,
    pub(crate) context: Context,
    pub(crate) writer: Writer,
    pub(crate) record: crate::record::Record,
    pub(crate) settings: Settings,
    slots: Slots,
    pub(crate) sessions: control::Sessions,
    cache: Mutex<actions::call_gpg_agent::Cache>,
    state: Mutex<State>,
}
pub(crate) struct State {
    pub(crate) workloads: Vec<actions::BoundSocket>,
    pub(crate) engine: Catalog,
    pub(crate) log: Arc<Log>,
    pub(crate) active: Option<ActiveNodeKey>,
    pub(crate) name: Option<NodeName>,
    pub(crate) custody: key::Custody,
    pub(crate) deliveries: BTreeMap<String, (OffsetDateTime, crate::shipped::Opened)>,
    pub(crate) adverts: gossip::Table,
    last_issue: Instant,
    peers: BTreeMap<String, Option<String>>,
    diverged: BTreeMap<String, Position>,
    outgoing: BTreeMap<u64, SyncSender<Arc<Message>>>,
    next: u64,
    warning: Option<String>,
}

pub(crate) fn diagnostic(level: &str, error: impl std::fmt::Display) {
    let time = OffsetDateTime::now_utc().format(&Rfc3339).expect("UTC");
    eprintln!(
        "{time} {level} {}",
        error.to_string().replace(['\n', '\r'], " ")
    );
}
fn load_key(context: &Context) -> io::Result<NodeKey> {
    let raw = actions::read_node_key(context).map_err(|e| {
        io::Error::other(format!(
            "node.key: {e}. Initialize with pqp-agent init if absent"
        ))
    })?;
    NodeKey::parse(std::str::from_utf8(&raw).map_err(|_| io::ErrorKind::InvalidData)?)
        .map_err(io::Error::other)
}
impl State {
    fn new(log: Log, settings: &Settings, engine: Catalog) -> Self {
        Self {
            workloads: Vec::new(),
            engine,
            log: Arc::new(log),
            active: None,
            name: None,
            custody: key::Custody::default(),
            deliveries: BTreeMap::new(),
            adverts: gossip::Table::default(),
            last_issue: Instant::now(),
            peers: settings
                .peers
                .iter()
                .map(|address| (address.clone(), None))
                .collect(),
            diverged: BTreeMap::new(),
            outgoing: BTreeMap::new(),
            next: 0,
            warning: None,
        }
    }
    pub(crate) fn refresh(&mut self) {
        self.deliveries
            .retain(|_, (until, _)| *until >= OffsetDateTime::now_utc());
        self.adverts.refresh(&self.log, OffsetDateTime::now_utc())
    }
    pub(crate) fn keys(&self) -> key::Table {
        key::Table::new(
            &self.log,
            self.adverts
                .adverts()
                .flat_map(|a| a.custody.iter().map(move |v| (a.node.as_str(), v))),
        )
    }
    fn flood(&mut self, source: Option<u64>, message: Message) {
        let msg = Arc::new(message);
        self.outgoing
            .retain(|id, tx| Some(*id) == source || tx.try_send(msg.clone()).is_ok());
    }
    fn publish(&mut self, rt: &Runtime) -> io::Result<()> {
        let Some(key) = &self.active else {
            return Ok(());
        };
        let engines = self
            .engine
            .engines
            .iter()
            .map(serde_json::to_value)
            .collect::<Result<_, _>>()?;
        self.adverts.surface = rt.surface.attached() && self.has_approver(rt);
        let msg = self.adverts.issue(
            &self.log,
            key,
            rt.settings.addresses.to_vec(),
            engines,
            self.custody.claims.clone(),
            OffsetDateTime::now_utc(),
        )?;
        self.last_issue = Instant::now();
        self.flood(None, msg);
        Ok(())
    }
    fn activate(&mut self, rt: &Runtime, key: NodeKey) -> io::Result<()> {
        rt.streams.shutdown_all();
        rt.sessions.clear();
        rt.surface.clear();
        self.deliveries.clear();
        self.outgoing.clear();
        self.active = None;
        self.name = None;
        self.custody = key::Custody::default();
        self.warning = None;
        self.refresh();
        if self.log.suspended() || !self.log.protected() {
            return Ok(());
        }
        let Ok(active) = self.log.activate(key) else {
            return Ok(());
        };
        let name = self
            .log
            .local_name(&active)
            .ok_or(io::ErrorKind::PermissionDenied)?;
        self.custody = actions::read_custody(
            &rt.context,
            &rt.writer,
            &self.log,
            name.as_str(),
            &self.engine,
        )
        .map_err(io::Error::other)?;
        self.name = Some(name);
        self.active = Some(active);
        self.publish(rt)
    }
    fn append(
        &mut self,
        rt: &Runtime,
        n: u64,
        body: &[u8],
        signatures: &[u8],
    ) -> Result<(), fleet::Error> {
        let before = (self.log.serial(), self.log.suspended());
        let result =
            Arc::make_mut(&mut self.log).append(&rt.context, &rt.writer, n, body, signatures);
        if before != (self.log.serial(), self.log.suspended()) {
            if let Err(e) = load_key(&rt.context).and_then(|k| self.activate(rt, k)) {
                self.stop_workloads(rt);
                self.warning = Some(e.to_string());
                return Err(fleet::Error::Suspended);
            }
            if self.active.is_none() {
                self.stop_workloads(rt);
            }
        }
        result
    }

    fn algorithms(&self, rt: &Runtime) -> io::Result<Vec<Value>> {
        let log = &self.log;
        let labels = ["ed25519", "ml-dsa-65", "slh-dsa-sha2-128s"];
        let signature = labels.map(|l| {
            format!(
                "{l}: {}",
                if log.banned(l) {
                    "banned"
                } else if log.allowed(l) {
                    "allowed"
                } else {
                    "not admitted"
                }
            )
        });
        let count = log
            .authorities()
            .iter()
            .filter(|v| v["allowed"] == true)
            .count();
        let local = load_key(&rt.context)?;
        let versions = local
            .signing_public_keys()
            .iter()
            .map(|(algorithm, _)| {
                let label = algorithm.label();
                let allowed = self.active.as_ref().is_some_and(|active| {
                    active
                        .sign_keys()
                        .iter()
                        .any(|k| k.algorithm() == *algorithm)
                });
                format!(
                    "{label}: {}",
                    if allowed { "allowed" } else { "not allowed" }
                )
            })
            .collect::<Vec<_>>();
        let halves = ["x25519", "ml-kem-768"];
        let shows =
            halves.map(|l| format!("{l}: {}", if log.banned(l) { "banned" } else { "sound" }));
        let row = |line: &str, shows: String, warning: &str| json!({"line":line,"shows":shows,"warning":warning});
        Ok(vec![
            row(
                "Signature algorithms",
                signature.join(", "),
                if labels.iter().all(|l| log.allowed(l)) {
                    ""
                } else {
                    "signature algorithms unavailable"
                },
            ),
            row(
                "Fleet key",
                count.to_string(),
                if count < 3 {
                    "fewer than three allowed versions"
                } else {
                    ""
                },
            ),
            row(
                "This node's key",
                versions.join(", "),
                match self.active.as_ref().map_or(0, |a| a.sign_keys().len()) {
                    0 => "error: no allowed signing version",
                    1 => "only one allowed signing version",
                    _ => "",
                },
            ),
            row(
                "Key agreement",
                shows.join(", "),
                if !log.protected() {
                    "error: left the mesh"
                } else if halves.iter().any(|l| log.banned(l)) {
                    "connections and sealed answers now rest on the other alone; install a newer pqp"
                } else {
                    ""
                },
            ),
        ])
    }
    fn report(&self, rt: &Runtime) -> io::Result<Value> {
        let peers: Vec<_> = self
            .peers
            .iter()
            .map(
                |(address, node)| json!({"address":address,"node":node,"connected":node.is_some()}),
            )
            .collect();
        let diverged: Vec<_> = self
            .diverged
            .iter()
            .map(|(address, p)| json!({"address":address,"serial":p.serial,"digest":p.digest}))
            .collect();
        let mut warnings: Vec<_> = self.warning.iter().cloned().collect();
        if self.log.suspended() {
            warnings.push("fleet suspended".to_owned())
        }
        Ok(
            json!({"type":"status","node":self.name.as_ref().map(NodeName::as_str),"anchor":self.log.digest_at(0),
            "fleet":Position::of(&self.log),"fleet-keys":self.log.authorities(),"held":self.log.held(),
            "forks":self.log.forks(),"diverged":diverged,"peers":peers,"surface":rt.surface.attached(),
            "engines":self.engine.engines,"algorithms":self.algorithms(rt)?,"warnings":warnings}),
        )
    }
    fn table(&self, of: Table) -> io::Result<Vec<Value>> {
        let mut rows = Vec::new();
        match of {
            Table::Keys => return Ok(self.keys().report(&self.log, &self.custody, None)),
            Table::Fleet => return self.log.rows().map_err(io::Error::other),
            Table::Nodes => {
                for a in self.adverts.adverts() {
                    rows.push(json!({"node":a.node,"addresses":a.addresses,"issued":a.issued,"fleet":a.fleet}))
                }
            }
            Table::Engines => {
                for a in self.adverts.adverts() {
                    for engine in a.inventories() {
                        let kind = engine.kind.label();
                        let algorithms:Vec<_>=engine.algorithms.iter().map(|name|json!({"name":name,"label":self.log.algorithm(kind,name).unwrap_or("")})).collect();
                        rows.push(json!({"node":a.node,"kind":kind,"data":engine.data,"keys":engine.keys,"algorithms":algorithms}))
                    }
                }
            }
        }
        Ok(rows)
    }
    fn handle(&mut self, rt: &Runtime, request: Request) -> io::Result<Value> {
        self.refresh();
        match request {
            Request::Status => self.report(rt),
            Request::Table { of } => self.table(of).map(Value::Array),
            Request::Submit { body, signatures } => {
                self.append(rt, self.log.serial() + 1, &body, &signatures)
                    .map_err(io::Error::other)?;
                Ok(json!({"type":"accepted","serial":self.log.serial(),"digest":self.log.digest()}))
            }
            Request::Adopt {
                key,
                engine,
                handle,
            } => {
                let node = self
                    .name
                    .as_ref()
                    .ok_or(io::ErrorKind::PermissionDenied)?
                    .as_str();
                let table = self.keys();
                let adoption = actions::AppendCustodyEvent {
                    writer: &rt.writer,
                    log: &self.log,
                    node,
                    engine: &self.engine,
                    table: &table,
                    key: key.as_str(),
                    kind: engine,
                    handle: &handle,
                }
                .run(&rt.context);
                let version = match adoption {
                    Ok(version) => version,
                    Err(error @ key::Error::Storage(_)) => return Err(self.suspend(rt, error)),
                    Err(error) => return Err(io::Error::other(error)),
                };
                self.custody = match actions::read_custody(
                    &rt.context,
                    &rt.writer,
                    &self.log,
                    node,
                    &self.engine,
                ) {
                    Ok(custody) => custody,
                    Err(error) => return Err(self.suspend(rt, error)),
                };
                self.publish(rt)?;
                Ok(json!({"type":"adopted","key":key.as_str(),"version":version}))
            }
        }
    }

    fn stop_workloads(&mut self, rt: &Runtime) {
        rt.streams.shutdown_all();
        self.active = None;
        self.name = None;
        if rt.settings.gpg.is_some() || rt.settings.openssh.is_some() {
            self.engine = Catalog::default();
        }
        self.outgoing.clear();
        self.deliveries.clear();
        rt.sessions.clear();
        rt.surface.clear();
        self.workloads.clear();
    }

    pub(crate) fn suspend(&mut self, rt: &Runtime, error: key::Error) -> io::Error {
        Arc::make_mut(&mut self.log).suspend_writer();
        self.stop_workloads(rt);
        self.warning = Some(error.to_string());
        self.refresh();
        io::Error::other(error)
    }
}

impl Runtime {
    pub fn surface_changed(&self) -> io::Result<()> {
        self.state().publish(self)
    }
    pub fn open(
        context: &Context,
        writer: Writer,
        settings: Settings,
        engine: Catalog,
    ) -> io::Result<Self> {
        let local = load_key(context)?;
        let mut log = Log::read(context).map_err(io::Error::other)?;
        if log.digest().is_empty() {
            return Err(io::Error::other(
                "missing anchor: run fleet found or fleet join",
            ));
        }
        log.reconcile(context, &writer).map_err(io::Error::other)?;
        let record = crate::record::Record::recover(context, &writer, OffsetDateTime::now_utc())?;
        let state = Mutex::new(State::new(log, &settings, engine));
        let rt = Self {
            surface: crate::approval::Surface::default(),
            streams: Default::default(),
            stream_slots: Default::default(),
            isolate: None,
            context: context.clone(),
            writer,
            record,
            settings,
            slots: Slots::default(),
            sessions: control::Sessions::default(),
            cache: Mutex::default(),
            state,
        };
        rt.state().activate(&rt, local)?;
        rt.inventory()?;
        Ok(rt)
    }
    pub fn writer(&self) -> &Writer {
        &self.writer
    }
    pub fn submit(&self, body: &[u8], signatures: &[u8]) -> Result<(), fleet::Error> {
        let mut snapshot = self.state().log.as_ref().clone();
        let serial = snapshot.serial() + 1;
        self.append(&mut snapshot, serial, body, signatures)
    }
    pub(crate) fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().expect("state lock")
    }
    fn append(
        &self,
        snapshot: &mut Log,
        n: u64,
        body: &[u8],
        sigs: &[u8],
    ) -> Result<(), fleet::Error> {
        let mut state = self.state();
        if snapshot.digest() != state.log.digest() || snapshot.suspended() != state.log.suspended()
        {
            return Err(fleet::Error::OutOfOrder);
        }
        let was_active = state.active.is_some();
        let result = state.append(self, n, body, sigs);
        *snapshot = state.log.as_ref().clone();
        let newly_active = !was_active && state.active.is_some();
        drop(state);
        if newly_active && let Err(error) = self.inventory() {
            diagnostic("error", error);
            return Err(fleet::Error::Suspended);
        }
        result
    }

    fn connection(
        self: &Arc<Self>,
        stream: TcpStream,
        slot: Slot,
        peer: Option<&str>,
        opened: &mut bool,
    ) -> io::Result<()> {
        let role = if peer.is_some() {
            Role::Initiator
        } else {
            Role::Responder
        };
        let mut log = self.state().log.as_ref().clone();
        let write = stream.try_clone()?;
        let stop = stream.try_clone()?;
        let address = stream.peer_addr()?.to_string();
        let mut endpoint = Endpoint {
            context: &self.context,
            writer: &self.writer,
            log: &mut log,
        };
        let result = match role {
            Role::Initiator => endpoint
                .gossip_with(stream, role, None, &mut |snapshot, n, b, s| {
                    self.append(snapshot, n, b, s)
                })
                .map(Incoming::Gossip),
            Role::Responder => endpoint.accept_with(stream, &mut |snapshot, n, b, s| {
                self.append(snapshot, n, b, s)
            }),
        };
        let incoming = result.inspect_err(|e| {
            if let Some(p) = e
                .get_ref()
                .and_then(|e| e.downcast_ref::<crate::link::Divergence>())
            {
                self.state()
                    .diverged
                    .insert(peer.unwrap_or(&address).to_owned(), p.0.clone());
            }
        })?;
        let session = match incoming {
            Incoming::Gossip(session) => session,
            Incoming::Stream(session, raw) => return self.receive_stream(session, &raw),
            Incoming::Request(mut session, raw) => {
                if !session.current(&self.state().log) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let from = session.peer.clone();
                let response = self.execute_waiting(
                    from.as_str(),
                    &raw,
                    OffsetDateTime::now_utc,
                    crate::perform::Progress::Peer(&mut session),
                    |step| self.dispatch(step),
                )?;
                let current = self.state().log.clone();
                let sent = session.reply(&current, &response.reply);
                if let Some((receiver, envelope, reply)) = response.delivery {
                    let result = self.deliver(&receiver, &envelope, &reply);
                    if let Err(error) = result {
                        diagnostic("warn", format!("delivery to {receiver} failed: {error}"))
                    }
                }
                return sent;
            }
            Incoming::Deliver(session, envelope, reply) => {
                if !session.current(&self.state().log) {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                self.accept_delivery(session.peer.as_str(), &envelope, &reply)
                    .map_err(io::Error::other)?;
                let current = self.state().log.clone();
                return session.delivered(&current);
            }
        };
        drop(slot);
        let (tx, rx) = mpsc::sync_channel(64);
        let (id, initial) = {
            let mut state = self.state();
            state.refresh();
            if !session.current(&state.log) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            let name = state.name.as_ref().ok_or(io::ErrorKind::PermissionDenied)?;
            let initial = state.adverts.messages(name);
            state.next += 1;
            let id = state.next;
            state.outgoing.insert(id, tx);
            if let Some(address) = peer {
                state
                    .peers
                    .insert(address.to_owned(), Some(session.peer.as_str().into()));
            }
            (id, initial)
        };
        *opened = true;
        let (mut reader, mut sender) = session.split(write);

        thread::scope(|scope| {
            let reader_position = Position::of(&log);
            let writer = scope.spawn(move || {
                let send = |sender: &mut crate::link::Sender<TcpStream>, msg: &Message| {
                    let log = self.state().log.clone();
                    sender.send(&log, msg)
                };
                let result = (|| -> io::Result<()> {
                    for msg in initial {
                        send(&mut sender, &msg)?;
                    }
                    loop {
                        match rx.recv_timeout(Duration::from_secs(5)) {
                            Ok(msg) => send(&mut sender, &msg)?,
                            Err(RecvTimeoutError::Timeout) => {
                                send(&mut sender, &Message::Alive {})?
                            }
                            Err(RecvTimeoutError::Disconnected) => break,
                        }
                    }
                    if !reader_position.current(&self.state().log) {
                        sender.moved()?
                    }
                    Ok(())
                })();
                let _ = stop.shutdown(Shutdown::Both);
                result
            });
            let result = (|| -> io::Result<()> {
                loop {
                    let msg = reader.read()?;
                    let hints = {
                        let mut state = self.state();
                        let log = state.log.clone();
                        if !reader.current(&log) {
                            return Err(io::ErrorKind::PermissionDenied.into());
                        }
                        let now = OffsetDateTime::now_utc();
                        state.adverts.refresh(&log, now);
                        if !state.adverts.accept(&log, &msg, now) {
                            continue;
                        }
                        state.flood(Some(id), msg);
                        state.adverts.hints(&log)
                    };
                    for hint in hints {
                        let rt = self.clone();
                        thread::spawn(move || rt.hint(&hint.addresses));
                    }
                }
            })();
            {
                let mut state = self.state();
                state.outgoing.remove(&id);
                if let Some(address) = peer {
                    state.peers.insert(address.to_owned(), None);
                }
            }
            writer.join().expect("gossip sender")?;
            result
        })
    }

    pub(crate) fn connect(&self, name: &NodeName) -> io::Result<(Caller<TcpStream>, Slot)> {
        let addresses = {
            let mut state = self.state();
            state.refresh();
            state
                .adverts
                .adverts()
                .find(|a| a.node == name.as_str())
                .map(|a| a.addresses.clone())
                .ok_or(io::ErrorKind::NotConnected)?
        };
        for address in addresses {
            let dial = DialNode {
                address: &address,
                slots: &self.slots,
                purpose: Purpose::Ordinary,
            };
            let Ok((stream, slot)) = dial.run(&self.context) else {
                continue;
            };
            let mut log = self.state().log.as_ref().clone();
            let mut endpoint = Endpoint {
                context: &self.context,
                writer: &self.writer,
                log: &mut log,
            };
            if let Ok(session) = endpoint.connect_with(stream, name, &mut |s, n, b, sigs| {
                self.append(s, n, b, sigs)
            }) {
                return Ok((session, slot));
            }
        }
        Err(io::ErrorKind::NotConnected.into())
    }

    fn deliver(
        &self,
        receiver: &str,
        env: &crate::request::Envelope,
        reply: &crate::request::Reply,
    ) -> io::Result<()> {
        let name = NodeName::parse(receiver).map_err(io::Error::other)?;
        let request = env.decode().map_err(io::Error::other)?;
        if self.state().name.as_ref() == Some(&name) {
            return self
                .accept_delivery(receiver, env, reply)
                .map_err(io::Error::other);
        }
        let (session, _slot) = self.connect(&name)?;
        let log = self.state().log.clone();
        if !request.fleet.current(&log) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        session.deliver(&log, env, reply)
    }

    fn hint(&self, addresses: &[String]) {
        for address in addresses {
            let dial = DialNode {
                address,
                slots: &self.slots,
                purpose: Purpose::CatchUp,
            };
            loop {
                let Ok((wire, _slot)) = dial.run(&self.context) else {
                    break;
                };
                let mut log = self.state().log.as_ref().clone();
                let start = log.serial();
                let mut endpoint = Endpoint {
                    context: &self.context,
                    writer: &self.writer,
                    log: &mut log,
                };
                let result =
                    endpoint.catch_up_with(wire, &mut |s, n, b, sigs| self.append(s, n, b, sigs));
                if !matches!(result,Err(ref e) if e.kind()==io::ErrorKind::Interrupted && log.serial()>start)
                {
                    return;
                }
            }
        }
    }
    fn dial(self: Arc<Self>, address: String) {
        let mut delay = 1;
        loop {
            let mut opened = false;
            let start = self.state().log.serial();
            let dial = DialNode {
                address: &address,
                slots: &self.slots,
                purpose: Purpose::Ordinary,
            };
            let result = dial.run(&self.context).and_then(|(stream, slot)| {
                self.connection(stream, slot, Some(&address), &mut opened)
            });
            if let Err(e) = result {
                if e.kind() == io::ErrorKind::Interrupted && self.state().log.serial() > start {
                    continue;
                }
                diagnostic("warn", format!("{address}: {e}"));
            }
            if opened {
                delay = 1
            }
            thread::sleep(Duration::from_secs(delay));
            delay = (delay * 2).min(30);
        }
    }

    fn inventory(&self) -> io::Result<()> {
        self.collect_inventory()?;
        self.resume_workloads()
    }

    fn collect_inventory(&self) -> io::Result<()> {
        if self.settings.gpg.is_none() && self.settings.openssh.is_none() {
            return Ok(());
        }
        let snapshot = {
            let state = self.state();
            if state.active.is_none() {
                return Ok(());
            }
            state.log.clone()
        };
        let mut cache = self.cache.lock().expect("inventory");
        let gpg = self
            .settings
            .gpg
            .as_ref()
            .map(|config| actions::call_gpg_agent::inventory(config, &mut cache));
        let ssh = self
            .settings
            .openssh
            .as_ref()
            .map(actions::call_ssh_agent::inventory);
        let mut catalog = Catalog::default();
        let mut result = Ok(());
        for side in [gpg, ssh].into_iter().flatten() {
            match side {
                Ok(part) => {
                    catalog.engines.extend(part.engines);
                    catalog.keys.extend(part.keys);
                }
                Err(e) => result = Err(e),
            }
        }
        let mut state = self.state();
        if !Arc::ptr_eq(&snapshot, &state.log) {
            return Ok(());
        }
        let Some(name) = state.name.clone() else {
            return Ok(());
        };
        if catalog != state.engine {
            let custody = actions::read_custody(
                &self.context,
                &self.writer,
                &state.log,
                name.as_str(),
                &catalog,
            )
            .map_err(|error| state.suspend(self, error))?;
            state.engine = catalog;
            state.custody = custody;
            state.publish(self)?;
        }
        result
    }

    pub(crate) fn serve_gpg(&self, socket: std::os::unix::net::UnixStream) -> io::Result<()> {
        let state = self.state();
        if state.active.is_none() {
            return Err(io::ErrorKind::NotConnected.into());
        }
        let version = state
            .engine
            .engines
            .iter()
            .find(|e| e.kind == crate::engine::Kind::Gpg)
            .and_then(|e| e.data.clone())
            .ok_or(io::ErrorKind::NotConnected)?;
        drop(state);
        let dialect = Dialect::GpgAgent;
        crate::engine::gpg::serve(
            socket,
            &version,
            |token, stream| self.sessions.bind(token, stream).ok(),
            |session| {
                if session.live() {
                    self.listed(dialect, Some(session))
                        .into_iter()
                        .map(|(_, handle)| handle)
                        .collect()
                } else {
                    Vec::new()
                }
            },
            |session, operation, handle, input| {
                let result = self.ask_for(
                    (Some(session), ""),
                    dialect,
                    operation,
                    handle,
                    input,
                    |step| self.dispatch(step),
                );
                let notice = match &result {
                    Err(reason) => Some((*reason, reason.label())),
                    Ok((outcome, _)) if outcome.reason != crate::request::Reason::None => {
                        Some((outcome.reason, outcome.detail.as_str()))
                    }
                    _ => None,
                };
                if let Some((code, text)) = notice {
                    session
                        .notice(code, text)
                        .map_err(|_| crate::request::Reason::CutOff)?
                }
                result
            },
        )
    }
}

pub fn run(context: &Context) -> io::Result<()> {
    let writer = MakeStateDirectories
        .run(context)
        .map_err(io::Error::other)?;
    let settings = Settings::load()?;
    let rt = Arc::new(Runtime::open(
        context,
        writer,
        settings,
        Catalog::default(),
    )?);
    rt.bind_workloads()?;
    let admin = BindLocalSocket {
        endpoint: control::Endpoint::Admin,
    }
    .run(context)?;
    let listener = ListenForNodes {
        address: rt.settings.listen,
        slots: rt.slots.clone(),
    }
    .run(context)?;
    for peer in rt.settings.peers.iter().cloned() {
        let node = rt.clone();
        thread::spawn(move || node.dial(peer));
    }
    let incoming = rt.clone();
    thread::spawn(move || {
        loop {
            match listener.accept() {
                Ok((stream, slot)) => {
                    let node = incoming.clone();
                    thread::spawn(move || {
                        if let Err(error) = node.connection(stream, slot, None, &mut false) {
                            diagnostic("warn", error)
                        }
                    });
                }
                Err(error) => diagnostic("warn", error),
            }
        }
    });
    let timer = rt.clone();
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(5));
            if let Err(error) = timer.inventory() {
                diagnostic("error", error)
            }
            let mut state = timer.state();
            state.refresh();
            if state.last_issue.elapsed() >= Duration::from_secs(30)
                && let Err(error) = state.publish(&timer)
            {
                diagnostic("error", error)
            }
        }
    });
    loop {
        match admin.accept() {
            Ok(mut stream) => {
                let node = rt.clone();
                thread::spawn(move || {
                    if let Err(error) = control::serve(&mut stream, |request| {
                        if matches!(request, Request::Adopt { .. }) {
                            node.inventory()?
                        }
                        let mut state = node.state();
                        let inactive = state.active.is_none();
                        let response = state.handle(&node, request)?;
                        let activated = inactive && state.active.is_some();
                        drop(state);
                        if activated {
                            node.inventory()?;
                        }
                        Ok(response)
                    }) {
                        diagnostic("warn", error)
                    }
                });
            }
            Err(error) => diagnostic("warn", error),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        fleet::Log,
        name::{Dialect, Operation},
    };
    #[test]
    fn custody_and_routing_keep_receiver_and_performer_in_one_rule() {
        let log = Log::with_policy(
            toml::from_str(
                r#"
[[custody]]
key="release"
nodes=["writer","copy"]
[[custody]]
key="team/*"
nodes=["*"]
[[rule]]
askers=["node/build"]
keys=["release"]
operations=["sign"]
nodes=["writer"]
[[rule]]
askers=["node/build"]
keys=["release"]
operations=["publish"]
nodes=["copy"]
receivers=["elsewhere"]
[[stream]]
askers=["node/build"]
nodes=["writer"]
dialects=["ssh"]
"#,
            )
            .expect("policy"),
        );
        assert_eq!(log.writer("release"), Some("writer"));
        assert!(log.may_hold("release", "copy"));
        assert!(!log.may_hold("team/unknown", "copy"));
        assert!(log.permits("node/build", "build", "writer", "release", Operation::Sign));
        assert!(!log.permits(
            "node/build",
            "elsewhere",
            "writer",
            "release",
            Operation::Sign
        ));
        assert!(!log.permits("node/build", "build", "copy", "release", Operation::Sign));
        assert!(log.permits_stream("node/build", "build", "writer", Dialect::Ssh));
        assert!(!log.permits_stream("node/build", "elsewhere", "writer", Dialect::Ssh));
    }
}
