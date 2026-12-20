use super::*;
use pqp::{
    config::{Destination, OpenSsh, Settings},
    control::StreamInput,
    link::stream::{self, Frame},
};

#[test]
#[ignore = "requires OpenSSH inventory in the contract image"]
fn allowlisted_ssh_requires_isolation_and_rejects_other_destinations_first() {
    let (mut node, enrollment) = Node::new("second");
    fleet(
        &mut node,
        &format!(
            "{enrollment}
[[policy.stream]]
askers=['node/second']
nodes=['second']
dialects=['ssh']"
        ),
    );
    let local = active(&node);
    let mut request = step(&node, "second", "second");
    request.operation = Operation::Stream;
    request.dialect = Dialect::Ssh;
    request.key = None;
    let mut settings =
        Settings::parse("listen='0.0.0.0:8032'\naddresses=['second:8032']\npeers=[]").unwrap();
    settings.openssh = Some(OpenSsh {
        program_dir: "/usr/bin".into(),
        destinations: vec![Destination {
            host: "host".into(),
            port: 22,
            user: "user".into(),
        }],
        ..Default::default()
    });
    let rt = Runtime::open(&node.context, node.writer, settings, Catalog::default()).unwrap();
    for (target, reason) in [
        ("user@host", Reason::StreamDenied),
        ("user@other", Reason::CommandNotAllowed),
    ] {
        request.id = request::new_id().unwrap();
        request.input = StreamInput {
            argv: vec![target.into()],
            terminal: None,
        }
        .encode(Dialect::Ssh)
        .unwrap();
        let env = request.sign(&local).unwrap();
        let ((mut read, _input), (server, output)) = stream::local(Default::default());
        rt.serve_stream("second", &serde_json::to_vec(&env).unwrap(), server, output)
            .unwrap();
        let Frame::Reply(reply) = read.read().unwrap() else {
            panic!("unexpected stream acceptance")
        };
        assert_eq!(
            reply
                .verify(&node.log, &env, &request, "second")
                .unwrap()
                .reason,
            reason
        );
    }
}
