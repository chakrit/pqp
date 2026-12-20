//! Disposable OpenSSH server and client in the Linux contract container.
use super::*;
use std::{io::Write, process::Stdio};

const FRONT_SSH: &str = env!("CARGO_BIN_EXE_pqssh");

struct Service(Child);
impl Drop for Service {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn start(cmd: &mut Command, ready: impl Fn() -> bool) -> Service {
    let mut process = Service(cmd.spawn().unwrap());
    let until = Instant::now() + Duration::from_secs(15);
    while !ready() {
        assert!(process.0.try_wait().unwrap().is_none(), "service stopped");
        assert!(Instant::now() < until, "service did not start");
        thread::sleep(Duration::from_millis(10));
    }
    process
}

#[test]
#[ignore = "disposable ssh-agent, sshd and isolated pqp nodes"]
fn login_host_key_and_git_signing_use_remote_ssh_keys() {
    let (mut server, s) = Node::new("holder");
    let (mut client, c) = Node::new("desk");
    let holder = setup(&server, 8039, true);
    let desk = setup(&client, 8038, false);
    let real = holder.join("real.sock");
    let standing = desk.join("runtime/pqp/ssh-agent.sock");
    for root in [&holder, &desk] {
        let path = root.join("config/pqp/agent.toml");
        let config = fs::read_to_string(&path).unwrap();
        let mut ssh = config.split_once("[gpg]").unwrap().0.to_owned();
        ssh.push_str("[openssh]\nprogram-dir='/usr/bin'\n");
        if *root == holder {
            ssh.push_str(&format!(
                "agent-socket='{}'\nkey-dir='{}/keys'\n",
                real.display(),
                holder.display()
            ));
        }
        fs::write(path, ssh).unwrap();
    }
    let _keys = start(
        command(&holder, "ssh-agent").args(["-D", "-a"]).arg(&real),
        || real.exists(),
    );
    for key in ["login", "host"] {
        run(
            &holder,
            "ssh-keygen",
            &["-q", "-t", "ed25519", "-N", "", "-f", key],
        );
        check(
            command(&holder, "ssh-add")
                .env("SSH_AUTH_SOCK", &real)
                .arg(key)
                .output()
                .unwrap(),
        );
        let file = format!("{key}.pub");
        fs::copy(holder.join(&file), desk.join(&file)).unwrap();
    }
    let login = fs::read_to_string(desk.join("login.pub")).unwrap();
    let host = fs::read_to_string(desk.join("host.pub")).unwrap();
    fs::write(desk.join("known"), format!("[127.0.0.1]:8040 {host}")).unwrap();
    let mut body = format!(
        "{s}\n{c}\n[[algorithm]]\nlabel='curve'\n[algorithm.engine.openssh]\nnames=['ssh-ed25519']\n"
    );
    for key in ["login", "host"] {
        body.push_str(&format!(
            "[[policy.custody]]\nkey='{key}'\nnodes=['holder']\n"
        ));
    }
    body.push_str("[[policy.rule]]\naskers=['node/desk']\nkeys=['host','login']\noperations=['sign']\nnodes=['holder']\n");
    fleet(&mut server, &body);
    client.join(&server.log.digest());
    let mut signer = Running::start(server);
    signer.wait(&["engines"], "openssh");
    for (key, line) in [("login", &login), ("host", &host)] {
        let blob = line.split_whitespace().nth(1).unwrap();
        run(
            &holder,
            AGENT,
            &["key", "adopt", key, "--engine", "openssh", "--handle", blob],
        );
    }
    let mut user = Running::start(client);
    user.wait(&["keys"], "login");
    // Neither enrolled node offers isolation. A configured local SSH client
    // must not be used when the caller explicitly chose the stream shape.
    for (front, argument, exit) in [(FRONT_SSH, "root@local", 255), (FRONT, "--list-keys", 75)] {
        let result = command(&desk, front)
            .env("PQP_SHAPE", "stream")
            .arg(argument)
            .output()
            .unwrap();
        assert_eq!(result.status.code(), Some(exit));
        assert!(result.stdout.is_empty());
        assert!(String::from_utf8_lossy(&result.stderr).contains("no-performer"));
    }
    let through = |program| {
        let mut cmd = command(&desk, program);
        cmd.env("SSH_AUTH_SOCK", &standing);
        cmd
    };
    for flag in ["-l", "-L"] {
        let listing = check(through("ssh-add").arg(flag).output().unwrap());
        let listing = String::from_utf8(listing).unwrap();
        assert_eq!(listing.lines().count(), 2);
        assert!(listing.contains("host") && listing.contains("login"));
    }
    let root = desk.display();
    fs::write(
        desk.join("sshd.conf"),
        format!(
            "Port 8040
ListenAddress 0.0.0.0
PidFile {root}/sshd.pid
HostKey {root}/host.pub
HostKeyAgent {}
AuthorizedKeysFile {root}/login.pub
AuthenticationMethods publickey
UsePAM yes
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
Subsystem sftp internal-sftp
",
            standing.display()
        ),
    )
    .unwrap();
    let _server = start(
        command(&desk, "/usr/sbin/sshd")
            .args(["-D", "-e", "-f"])
            .arg(desk.join("sshd.conf")),
        || desk.join("sshd.pid").exists(),
    );
    fs::write(
        desk.join("client.conf"),
        format!(
            "Host local jump
  HostName 127.0.0.1
  Port 8040
  User root
  UserKnownHostsFile {root}/known
  GlobalKnownHostsFile none
  StrictHostKeyChecking yes
  IdentitiesOnly yes
  IdentityFile {root}/login.pub
  BatchMode yes
"
        ),
    )
    .unwrap();
    let config = desk.join("client.conf");
    let config = config.to_str().unwrap();
    let missing = desk.join("unused.sock");
    for (program, socket) in [("ssh", &real), (FRONT_SSH, &missing)] {
        let mut remote = command(&desk, program);
        remote
            .env("SSH_AUTH_SOCK", socket)
            .args(["-F", config, "-i", "login.pub", "local"]);
        assert_eq!(
            check(remote.arg("printf connected").output().unwrap()),
            b"connected"
        );
        let mut shell = command(&desk, program)
            .env("SSH_AUTH_SOCK", socket)
            .args(["-F", config, "-T", "local"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        shell
            .stdin
            .take()
            .unwrap()
            .write_all(b"printf script\n")
            .unwrap();
        assert!(check(shell.wait_with_output().unwrap()).ends_with(b"script"));
        let via_jump = command(&desk, program)
            .env("SSH_AUTH_SOCK", socket)
            .args(["-F", config, "-J", "jump", "local", "printf jump"])
            .output()
            .unwrap();
        assert_eq!(check(via_jump), b"jump");
        let source = desk.join("source");
        fs::write(&source, b"file contents").unwrap();
        let target = format!("local:{root}/remote");
        for args in [["source", target.as_str()], [target.as_str(), "returned"]] {
            check(
                command(&desk, "scp")
                    .env("SSH_AUTH_SOCK", socket)
                    .args(["-S", program, "-F", config])
                    .args(args)
                    .output()
                    .unwrap(),
            );
        }
        assert_eq!(fs::read(desk.join("returned")).unwrap(), b"file contents");
        fs::write(
            desk.join("batch"),
            format!("put source {root}/uploaded\nget {root}/uploaded download\n"),
        )
        .unwrap();
        check(
            command(&desk, "sftp")
                .env("SSH_AUTH_SOCK", socket)
                .args(["-S", program, "-F", config, "-b", "batch", "local"])
                .output()
                .unwrap(),
        );
        assert_eq!(fs::read(desk.join("download")).unwrap(), b"file contents");
    }
    fs::write(desk.join("allowed"), format!("contract@pqp.test {login}")).unwrap();
    run(&desk, "git", &["init", "-q"]);
    for (key, value) in [
        ("user.name", "Test"),
        ("user.email", "contract@pqp.test"),
        ("user.signingkey", "login.pub"),
        ("gpg.format", "ssh"),
        ("gpg.ssh.allowedSignersFile", "allowed"),
    ] {
        run(&desk, "git", &["config", key, value]);
    }
    check(
        through("git")
            .args(["commit", "-S", "--allow-empty", "-m", "signed"])
            .output()
            .unwrap(),
    );
    run(&desk, "git", &["verify-commit", "HEAD"]);
    for (program, socket, name) in [("ssh", &real, "direct"), (FRONT_SSH, &missing, "front")] {
        let mut git = command(&desk, "git");
        git.env("SSH_AUTH_SOCK", socket)
            .env("GIT_SSH_COMMAND", format!("{program} -F {config}"))
            .env("GIT_SSH_VARIANT", "ssh");
        check(
            git.args([
                "clone",
                "-q",
                "--origin",
                "gh",
                &format!("local:{root}"),
                name,
            ])
            .output()
            .unwrap(),
        );
        let branch = format!("HEAD:refs/heads/{name}");
        for args in [vec!["fetch"], vec!["push", "gh", &branch]] {
            check(
                command(&desk, "git")
                    .env("SSH_AUTH_SOCK", socket)
                    .env("GIT_SSH_COMMAND", format!("{program} -F {config}"))
                    .env("GIT_SSH_VARIANT", "ssh")
                    .args(["-C", name])
                    .args(args)
                    .output()
                    .unwrap(),
            );
        }
    }
    let mut sign = through("ssh-keygen")
        .args(["-Y", "sign", "-U", "-f", "login.pub", "-n", "file"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    sign.stdin
        .take()
        .unwrap()
        .write_all(b"verify input")
        .unwrap();
    fs::write(
        desk.join("input.sig"),
        check(sign.wait_with_output().unwrap()),
    )
    .unwrap();
    let mut verify = command(&desk, "ssh-keygen")
        .args([
            "-Y",
            "verify",
            "-f",
            "allowed",
            "-I",
            "contract@pqp.test",
            "-n",
            "file",
            "-s",
            "input.sig",
        ])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    verify
        .stdin
        .take()
        .unwrap()
        .write_all(b"verify input")
        .unwrap();
    assert!(verify.wait().unwrap().success());
    // Restrict the test login key to this host. A fresh real agent connection
    // cannot authorize this login unless the binding travels with the step.
    fs::write(holder.join("destinations"), format!("local {host}")).unwrap();
    for args in [
        vec!["-d", "login.pub"],
        vec!["-H", "destinations", "-h", "root@local", "login"],
    ] {
        check(
            command(&holder, "ssh-add")
                .env("SSH_AUTH_SOCK", &real)
                .args(args)
                .output()
                .unwrap(),
        );
    }
    let direct = command(&desk, "ssh")
        .env("SSH_AUTH_SOCK", &missing)
        .arg("-o")
        .arg(format!("IdentityAgent={}", real.display()))
        .args(["-F", config, "local", "exit 23"])
        .output()
        .unwrap();
    assert_eq!(
        direct.status.code(),
        Some(23),
        "{}",
        String::from_utf8_lossy(&direct.stderr)
    );
    let restricted = command(&desk, FRONT_SSH)
        .env("SSH_AUTH_SOCK", &missing)
        .args(["-F", config, "local", "exit 23"])
        .output()
        .unwrap();
    assert_eq!(
        restricted.status.code(),
        Some(23),
        "{}",
        String::from_utf8_lossy(&restricted.stderr)
    );
    for key in ["login", "host"] {
        let records = run(
            &holder,
            AGENT,
            &["record", "--key", key, "--status", "done"],
        );
        assert!(
            String::from_utf8(records)
                .unwrap()
                .contains("\tnode/desk\tsign\t")
        );
    }
}
