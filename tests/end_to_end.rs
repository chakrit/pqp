//! Real applications, isolated homes and two pqp-agent processes (testing.md, layer 6).
pub mod common;
use common::{Node, fleet};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::{Child, Command, Output},
    thread,
    time::{Duration, Instant},
};
use tempfile::TempDir;

const AGENT: &str = env!("CARGO_BIN_EXE_pqp-agent");
const FRONT: &str = env!("CARGO_BIN_EXE_pqp");

fn command(root: &Path, program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear()
        .current_dir(root)
        .env("HOME", root)
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("GNUPGHOME", root.join("keys"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .env("XDG_STATE_HOME", root.join("state"));
    cmd
}

fn check(result: Output) -> Vec<u8> {
    assert!(
        result.status.success(),
        "{}: {}",
        result.status,
        String::from_utf8_lossy(&result.stderr)
    );
    result.stdout
}
fn run(root: &Path, program: &str, args: &[&str]) -> Vec<u8> {
    check(command(root, program).args(args).output().unwrap())
}

fn setup(node: &Node, port: u16, keys: bool) -> std::path::PathBuf {
    let root = node._dir.path().canonicalize().unwrap();
    for name in ["asking", "keys", "config/pqp"] {
        let path = root.join(name);
        fs::create_dir_all(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::write(root.join("asking/gpg.conf"), "no-autostart\n").unwrap();
    let peers = if keys {
        String::new()
    } else {
        format!("'127.0.0.1:{}'", port + 1)
    };
    let mut settings = format!(
        "listen='0.0.0.0:{port}'\naddresses=['127.0.0.1:{port}']\npeers=[{peers}]\n[local]\nallow-node=true\n[gpg]\nprogram='/usr/bin/gpg'\nhome='{}/asking'\n",
        root.display()
    );
    if keys {
        settings.push_str(&format!("keys-home='{}/keys'\n", root.display()));
    }
    fs::write(root.join("config/pqp/agent.toml"), settings).unwrap();
    root
}

struct Running {
    child: Child,
    dir: TempDir,
}
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = command(self.dir.path(), "gpgconf")
            .args(["--kill", "all"])
            .status();
    }
}
impl Running {
    fn start(node: Node) -> Self {
        drop(node.writer);
        let child = command(node._dir.path(), AGENT).arg("run").spawn().unwrap();
        Self {
            child,
            dir: node._dir,
        }
    }
    fn wait(&mut self, args: &[&str], expected: &str) {
        let until = Instant::now() + Duration::from_secs(15);
        loop {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "pqp-agent stopped"
            );
            let result = command(self.dir.path(), AGENT).args(args).output().unwrap();
            if result.status.success() && String::from_utf8_lossy(&result.stdout).contains(expected)
            {
                break;
            }
            assert!(
                Instant::now() < until,
                "missing {expected}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            thread::sleep(Duration::from_millis(100));
        }
    }
}

#[test]
#[ignore = "real GnuPG and Git using two pqp-agent processes"]
fn git_signs_through_the_remote_keys_home() {
    let (mut server, s) = Node::new("holder");
    let (mut client, c) = Node::new("desk");
    let holder = setup(&server, 8035, true);
    let desk = setup(&client, 8034, false);
    for (program, arg) in [
        ("gpg", "--version"),
        ("git", "--version"),
        ("git-crypt", "--version"),
    ] {
        let output = command(&holder, program).arg(arg).output().unwrap();
        assert!(output.status.success());
        let version = if output.stdout.is_empty() {
            &output.stderr
        } else {
            &output.stdout
        };
        eprintln!(
            "{}",
            String::from_utf8_lossy(version).lines().next().unwrap()
        );
    }
    run(
        &holder,
        "gpg",
        &[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-generate-key",
            "pqp test <contract@pqp.test>",
            "ed25519",
            "sign",
            "never",
        ],
    );
    let listing = String::from_utf8(run(
        &holder,
        "gpg",
        &[
            "--batch",
            "--with-colons",
            "--with-keygrip",
            "--list-secret-keys",
        ],
    ))
    .unwrap();
    let field = |kind: &str| {
        listing
            .lines()
            .find(|l| l.starts_with(kind))
            .unwrap()
            .split(':')
            .nth(9)
            .unwrap()
    };
    let fpr = field("fpr:");
    let grip = field("grp:");
    run(
        &holder,
        "gpg",
        &[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-add-key",
            fpr,
            "cv25519",
            "encr",
            "never",
        ],
    );
    let full_listing = String::from_utf8(run(
        &holder,
        "gpg",
        &[
            "--batch",
            "--with-colons",
            "--with-keygrip",
            "--list-secret-keys",
        ],
    ))
    .unwrap();
    let encryption_grip = full_listing
        .lines()
        .filter(|line| line.starts_with("grp:"))
        .nth(1)
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap();
    let cert = run(&holder, "gpg", &["--batch", "--export", fpr]);
    fs::write(desk.join("public.pgp"), cert).unwrap();
    run(
        &desk,
        "gpg",
        &["--homedir", "asking", "--batch", "--import", "public.pgp"],
    );
    run(&desk, "gpgconf", &["--homedir", "asking", "--kill", "all"]);
    let enrollments = format!(
        "{s}\n{c}
[[algorithm]]
label='curve'
[algorithm.engine.gpg]
names=['ed25519','cv25519']
[[policy.custody]]
key='git'
nodes=['holder']
[[policy.custody]]
key='files'
nodes=['holder']
[[policy.rule]]
askers=['node/desk']
keys=['git','files']
operations=['sign','decrypt']
nodes=['holder']
"
    );
    fleet(&mut server, &enrollments);
    client.join(&server.log.digest());
    let mut signer = Running::start(server);
    signer.wait(&["engines"], "gpg");
    run(
        &holder,
        AGENT,
        &["key", "adopt", "git", "--engine", "gpg", "--handle", grip],
    );
    run(
        &holder,
        AGENT,
        &[
            "key",
            "adopt",
            "files",
            "--engine",
            "gpg",
            "--handle",
            encryption_grip,
        ],
    );
    let mut user = Running::start(client);
    user.wait(&["keys"], "files");
    run(&desk, "git", &["init", "-q"]);
    for (name, value) in [
        ("user.name", "Test"),
        ("user.email", "contract@pqp.test"),
        ("user.signingkey", fpr),
        ("gpg.program", FRONT),
    ] {
        run(&desk, "git", &["config", name, value]);
    }
    run(
        &desk,
        "git",
        &["commit", "--allow-empty", "-S", "-m", "signed"],
    );
    run(&desk, "git", &["verify-commit", "HEAD"]);
    run(&desk, "git", &["tag", "-s", "-m", "signed", "release"]);
    run(&desk, "git", &["verify-tag", "release"]);
    run(&desk, "git-crypt", &["init"]);
    run(&desk, "git-crypt", &["add-gpg-user", "--trusted", fpr]);
    run(&desk, "git-crypt", &["lock"]);
    run(&desk, "git-crypt", &["unlock"]);
    let decrypted = String::from_utf8(run(
        &holder,
        AGENT,
        &["record", "--key", "files", "--status", "done"],
    ))
    .unwrap();
    assert!(decrypted.contains("decrypt"));
    let rows = String::from_utf8(run(
        &holder,
        AGENT,
        &["record", "--key", "git", "--status", "done"],
    ))
    .unwrap();
    assert_eq!(rows.lines().filter(|l| l.contains("node/desk")).count(), 2);
    assert!(!desk.join("keys/private-keys-v1.d").exists());
}

// Exercise every name the installed tool both advertises and accepts for a
// signing or encryption subkey. The real data side verifies each answer.
#[test]
#[ignore = "algorithm discovery and capture/replay against the packaged GnuPG"]
fn every_generated_key_step_round_trips() {
    use std::collections::BTreeSet;
    let (mut server, s) = Node::new("holder");
    let (mut client, c) = Node::new("desk");
    let holder = setup(&server, 8037, true);
    let desk = setup(&client, 8036, false);
    let config = String::from_utf8(run(
        &holder,
        "gpg",
        &["--batch", "--with-colons", "--list-config"],
    ))
    .unwrap();
    let candidates: BTreeSet<_> = config
        .lines()
        .filter_map(|s| {
            s.strip_prefix("cfg:curve:")
                .or_else(|| s.strip_prefix("cfg:pubkeyname:"))
        })
        .flat_map(|names| names.split(';'))
        .filter(|s| !s.is_empty())
        .collect();
    assert!(!candidates.is_empty());
    let batch = ["--batch", "--pinentry-mode", "loopback", "--passphrase", ""];
    let generate = command(&holder, "gpg")
        .args(batch)
        .args([
            "--quick-generate-key",
            "Adapter <contract@pqp.test>",
            "default",
            "cert",
            "never",
        ])
        .output()
        .unwrap();
    check(generate);
    let list = || {
        String::from_utf8(run(
            &holder,
            "gpg",
            &[
                "--batch",
                "--with-colons",
                "--with-keygrip",
                "--list-secret-keys",
            ],
        ))
        .unwrap()
    };
    let primary = list();
    let id = primary
        .lines()
        .find(|l| l.starts_with("fpr:"))
        .unwrap()
        .split(':')
        .nth(9)
        .unwrap();
    let mut generated = Vec::new();
    for candidate in candidates {
        for usage in ["sign", "encr"] {
            let result = command(&holder, "gpg")
                .args(batch)
                .args([
                    "--status-fd",
                    "1",
                    "--quick-add-key",
                    id,
                    candidate,
                    usage,
                    "never",
                ])
                .output()
                .unwrap();
            if !result.status.success() {
                continue;
            }
            let transcript = String::from_utf8(result.stdout).unwrap();
            let fingerprint = transcript
                .lines()
                .find_map(|l| l.strip_prefix("[GNUPG:] KEY_CREATED S "))
                .unwrap()
                .trim()
                .to_owned();
            generated.push((fingerprint, usage));
        }
    }
    assert!(generated.iter().any(|(_, usage)| *usage == "sign"));
    assert!(generated.iter().any(|(_, usage)| *usage == "encr"));
    let records = list();
    let mut names = BTreeSet::new();
    let mut grips = Vec::new();
    let mut grants = String::new();
    for (index, (fpr, _)) in generated.iter().enumerate() {
        let mut header = "";
        let mut lines = records.lines();
        while let Some(line) = lines.next() {
            if line.starts_with("ssb:") {
                header = line
            }
            if line.starts_with("fpr:") && line.split(':').nth(9) == Some(fpr) {
                let fields: Vec<_> = header.split(':').collect();
                names.insert(match fields.get(16) {
                    None | Some(&"") => format!("{}/{}", fields[3], fields[2]),
                    Some(name) => name.to_string(),
                });
                let grip = lines
                    .find(|l| l.starts_with("grp:"))
                    .unwrap()
                    .split(':')
                    .nth(9)
                    .unwrap();
                grips.push(grip);
                break;
            }
        }
        grants.push_str(&format!(
            "\n[[policy.custody]]\nkey='sample-{index}'\nnodes=['holder']\n"
        ));
    }
    assert_eq!(grips.len(), generated.len());
    let enrollment = format!(
        "{s}\n{c}\n[[algorithm]]\nlabel='samples'\n[algorithm.engine.gpg]\nnames={}\n{grants}\n[[policy.rule]]\naskers=['node/desk']\nkeys=['*']\nnodes=['holder']\noperations=['sign','decrypt']\n",
        serde_json::to_string(&names).unwrap()
    );
    fleet(&mut server, &enrollment);
    client.join(&server.log.digest());
    fs::write(
        desk.join("public.pgp"),
        run(&holder, "gpg", &["--batch", "--export", id]),
    )
    .unwrap();
    run(
        &desk,
        "gpg",
        &["--homedir", "asking", "--batch", "--import", "public.pgp"],
    );
    run(&desk, "gpgconf", &["--homedir", "asking", "--kill", "all"]);
    let mut signer = Running::start(server);
    signer.wait(&["engines"], "gpg");
    for (index, grip) in grips.iter().enumerate() {
        run(
            &holder,
            AGENT,
            &[
                "key",
                "adopt",
                &format!("sample-{index}"),
                "--engine",
                "gpg",
                "--handle",
                grip,
            ],
        );
    }
    let mut user = Running::start(client);
    user.wait(&["keys"], &format!("sample-{}", generated.len() - 1));
    fs::write(desk.join("message"), b"input\n").unwrap();
    for (fingerprint, usage) in generated {
        let target = format!("{fingerprint}!");
        if usage == "sign" {
            let signed = command(&desk, FRONT)
                .args([
                    "--batch",
                    "--yes",
                    "-o",
                    "signature",
                    "-u",
                    &target,
                    "--detach-sign",
                    "message",
                ])
                .output()
                .unwrap();
            assert!(
                String::from_utf8_lossy(&signed.stderr).contains("waiting for engine at holder"),
                "missing engine notice: {}",
                String::from_utf8_lossy(&signed.stderr)
            );
            check(signed);
            run(
                &desk,
                "gpg",
                &[
                    "--homedir",
                    "asking",
                    "--batch",
                    "--verify",
                    "signature",
                    "message",
                ],
            );
        } else {
            run(
                &desk,
                FRONT,
                &[
                    "--batch",
                    "--yes",
                    "--trust-model",
                    "always",
                    "-o",
                    "cipher",
                    "-r",
                    &target,
                    "-e",
                    "message",
                ],
            );
            let data = run(&desk, FRONT, &["-q", "-d", "cipher"]);
            assert!(data == b"input\n");
        }
    }
}
