//! Local administration protocol (agent.md, "The control socket").
use crate::config::Context;
use crate::engine::Kind;
use crate::fleet::{BODY_MAX, SIGNATURES_MAX};
use crate::link::JSON_FRAME_MAX;
use crate::name::KeyName;
use base64ct::{Base64, Encoding};
use rustix::process::geteuid;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;

#[derive(Clone, Copy)]
pub enum Endpoint {
    Admin,
}

impl Endpoint {
    pub(crate) fn filename(self) -> &'static str {
        match self {
            Self::Admin => "admin.sock",
        }
    }
}

pub(crate) fn verify_peer(stream: &UnixStream) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    let uid = rustix::net::sockopt::socket_peercred(stream)?.uid.as_raw();
    #[cfg(target_os = "macos")]
    let uid = nix::unistd::getpeereid(stream)?.0.as_raw();
    if uid != geteuid().as_raw() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Table {
    Nodes,
    Keys,
    Engines,
    Fleet,
}
pub enum Request {
    Status,
    Table {
        of: Table,
    },
    Submit {
        body: Vec<u8>,
        signatures: Vec<u8>,
    },
    Adopt {
        key: KeyName,
        engine: Kind,
        handle: Vec<u8>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Message {
    Status {},
    Table {
        of: Table,
    },
    Submit {
        body: String,
        signatures: String,
    },
    Adopt {
        key: String,
        engine: Kind,
        handle: String,
    },
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

fn decode(text: &str, max: usize) -> io::Result<Vec<u8>> {
    let bytes = Base64::decode_vec(text).map_err(|_| invalid())?;
    if bytes.is_empty() || bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}

impl Message {
    fn validate(self) -> io::Result<Request> {
        match self {
            Self::Status {} => Ok(Request::Status),
            Self::Table { of } => Ok(Request::Table { of }),
            Self::Submit { body, signatures } => Ok(Request::Submit {
                body: decode(&body, BODY_MAX)?,
                signatures: decode(&signatures, SIGNATURES_MAX)?,
            }),
            Self::Adopt {
                key,
                engine,
                handle,
            } => {
                let key = KeyName::parse(&key).map_err(|_| invalid())?;
                let handle = decode(&handle, 16 * 1024)?;
                if key.as_str().starts_with("node/")
                    || (engine == Kind::Gpg && !matches!(handle.len(), 20 | 40))
                {
                    return Err(invalid());
                }
                Ok(Request::Adopt {
                    key,
                    engine,
                    handle,
                })
            }
        }
    }
}

impl Request {
    fn message(&self) -> Message {
        match self {
            Self::Status => Message::Status {},
            Self::Table { of } => Message::Table { of: *of },
            Self::Submit { body, signatures } => Message::Submit {
                body: Base64::encode_string(body),
                signatures: Base64::encode_string(signatures),
            },
            Self::Adopt {
                key,
                engine,
                handle,
            } => Message::Adopt {
                key: key.as_str().to_owned(),
                engine: *engine,
                handle: Base64::encode_string(handle),
            },
        }
    }
}

fn receive<T: DeserializeOwned>(stream: &mut impl Read) -> io::Result<T> {
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if !(2..=JSON_FRAME_MAX).contains(&size) {
        return Err(invalid());
    }
    let mut body = vec![0; size];
    stream.read_exact(&mut body)?;
    let bytes = body.strip_prefix(b"J").ok_or_else(invalid)?;
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid());
    }
    serde_json::from_slice(bytes).map_err(|_| invalid())
}

fn send(stream: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    let mut body = vec![b'J'];
    serde_json::to_writer(&mut body, message)?;
    write_frame(stream, &body)
}

fn write_frame(stream: &mut impl Write, body: &[u8]) -> io::Result<()> {
    if body.len() > JSON_FRAME_MAX {
        return Err(invalid());
    }
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(body)
}

// Public parts and handles can fill the byte budget before the row limit.
fn send_rows(stream: &mut impl Write, rows: &[Value]) -> io::Result<()> {
    const PREFIX: &[u8] = br#"J{"type":"rows","rows":["#;
    const END: &[u8] = b"]}";
    let mut body = PREFIX.to_vec();
    for row in rows {
        let encoded = serde_json::to_vec(row)?;
        if body.len() > PREFIX.len() && body.len() + 1 + encoded.len() + END.len() > JSON_FRAME_MAX
        {
            body.extend_from_slice(END);
            write_frame(stream, &body)?;
            body.truncate(PREFIX.len());
        }
        if body.len() > PREFIX.len() {
            body.push(b',');
        }
        body.extend_from_slice(&encoded);
    }
    body.extend_from_slice(END);
    write_frame(stream, &body)
}

pub fn serve(
    stream: &mut (impl Read + Write),
    handler: impl FnOnce(Request) -> io::Result<Value>,
) -> io::Result<()> {
    let request = receive::<Message>(stream)?.validate()?;
    let table = matches!(request, Request::Table { .. });
    let response = match handler(request) {
        Ok(reply) => reply,
        Err(error) => {
            return send(
                stream,
                &json!({"type":"refused","code":"","text":error.to_string()}),
            );
        }
    };
    if !table {
        return send(stream, &response);
    }
    let rows = response.as_array().ok_or_else(invalid)?;
    for chunk in rows.chunks(100) {
        send_rows(stream, chunk)?;
    }
    send(stream, &json!({"type":"end"}))
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("admin.sock: {0}")]
    Unavailable(#[from] io::Error),
    #[error("{0}")]
    Refused(String),
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum Reply {
    Refused { code: String, text: String },
    Accepted { serial: u64, digest: String },
    Adopted { key: String, version: String },
    Rows { rows: Vec<Value> },
    End {},
    Status(Box<Status>),
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
struct Status {
    node: Value,
    fleet: Value,
    anchor: String,
    fleet_keys: Vec<Value>,
    forks: Vec<u64>,
    diverged: Vec<Value>,
    held: Value,
    peers: Vec<Value>,
    engines: Vec<Value>,
    surface: bool,
    algorithms: Vec<Value>,
    warnings: Vec<String>,
}

pub fn query(context: &Context, request: Request) -> Result<Value, Error> {
    let path = context.runtime_directory.join(Endpoint::Admin.filename());
    let mut stream = UnixStream::connect(path)?;
    verify_peer(&stream)?;
    send(&mut stream, &request.message())?;
    let mut results = Vec::new();
    loop {
        match (&request, receive::<Reply>(&mut stream)?) {
            (_, Reply::Refused { code, text }) => {
                let reason = if code.is_empty() {
                    text
                } else {
                    format!("{code}: {text}")
                };
                return Err(Error::Refused(reason));
            }
            (Request::Submit { .. }, Reply::Accepted { serial, digest }) => {
                return Ok(json!({"type":"accepted","serial":serial,"digest":digest}));
            }
            (Request::Adopt { key: expected, .. }, Reply::Adopted { key, version })
                if key == expected.as_str() =>
            {
                return Ok(json!({"type":"adopted","key":key,"version":version}));
            }
            (Request::Table { .. }, Reply::Rows { rows }) if (1..=100).contains(&rows.len()) => {
                results.extend(rows)
            }
            (Request::Table { .. }, Reply::End {}) => return Ok(Value::Array(results)),
            (Request::Status, reply @ Reply::Status(_)) => {
                return serde_json::to_value(reply).map_err(|_| invalid().into());
            }
            _ => return Err(invalid().into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::Cursor;

    fn frame(message: &str) -> Cursor<Vec<u8>> {
        let length = u32::try_from(message.len() + 1)
            .expect("length")
            .to_be_bytes();
        Cursor::new([&length[..], b"J", message.as_bytes()].concat())
    }

    #[test]
    fn only_administration_requests_reach_the_handler() {
        let mut stream = frame(r#"{"type":"status"}"#);
        let offset = stream.get_ref().len();
        let result = serve(&mut stream, |request| {
            assert!(matches!(request, Request::Status));
            Ok(json!({"type":"status","node":null}))
        });
        assert!(result.is_ok());
        let response = &stream.get_ref()[offset..];
        assert_eq!(response[4], b'J');
        assert_eq!(
            serde_json::from_slice::<Value>(&response[5..]).expect("reply")["type"],
            "status"
        );
        for malformed in [
            r#"{"type":"session","asker":null,"description":""}"#,
            r#"{"type":"surface"}"#,
            r#"{"type":"status","extra":1}"#,
            r#"{"type":"table","of":"unknown"}"#,
            r#"{"type":"submit","body":"bad","signatures":""}"#,
            r#"{"type":"adopt","key":"node/a","engine":"gpg","handle":"AA=="}"#,
        ] {
            assert!(serve(&mut frame(malformed), |_| panic!("unauthorized")).is_err());
        }
    }

    #[test]
    fn table_is_chunked_at_a_hundred_rows_and_terminated() {
        let mut stream = frame(r#"{"type":"table","of":"nodes"}"#);
        let offset = stream.get_ref().len();
        let result = serve(&mut stream, |request| {
            assert!(matches!(request, Request::Table { of: Table::Nodes }));
            Ok(Value::Array(vec![json!({"node":"example"}); 101]))
        });
        assert!(result.is_ok());
        let mut data = &stream.get_ref()[offset..];
        for count in [100, 1, 0] {
            let mut length = [0; 4];
            data.read_exact(&mut length).expect("length");
            let (body, rest) = data.split_at(u32::from_be_bytes(length) as usize);
            let response: Value = serde_json::from_slice(&body[1..]).expect("message");
            if count == 0 {
                assert_eq!(response, json!({"type":"end"}));
            } else {
                assert_eq!(response["rows"].as_array().expect("rows").len(), count);
            }
            data = rest;
        }
        assert!(data.is_empty());
    }
}
