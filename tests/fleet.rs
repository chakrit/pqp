//! Slice 2, fleet.md "Issuing a statement" through "After a ban".

use base64ct::{Base64, Encoding};
use pqp::actions::MakeStateDirectories;
use pqp::config::Context;
use pqp::fleet::Log;
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Command;

fn run(directory: &Path, program: &str, args: &[&str], expected: i32) -> String {
    let output = Command::new(program)
        .current_dir(directory)
        .env_clear()
        .env("HOME", directory)
        .env("XDG_STATE_HOME", directory.join("state"))
        .env("XDG_RUNTIME_DIR", directory.join("runtime"))
        .env("PATH", std::env::var_os("PATH").expect("PATH"))
        .args(args)
        .output()
        .expect("start program");
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{program} {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn agent(directory: &Path, args: &[&str], expected: i32) -> String {
    run(directory, env!("CARGO_BIN_EXE_pqp-agent"), args, expected)
}

fn openssl(directory: &Path, args: &[&str]) {
    run(directory, "openssl", args, 0);
}

// Committed fixtures have no private keys. Generate a fresh fleet to sign each draft.
fn fleet_key(directory: &Path, label: &str, header: usize) -> String {
    let pem = format!("{label}.pem");
    let algorithm = label.to_ascii_uppercase();
    openssl(
        directory,
        &["genpkey", "-algorithm", &algorithm, "-out", &pem],
    );
    openssl(
        directory,
        &[
            "pkey",
            "-in",
            &pem,
            "-pubout",
            "-outform",
            "DER",
            "-out",
            "public.der",
        ],
    );
    let der = fs::read(directory.join("public.der")).expect("read public key");
    let public = Base64::encode_string(&der[header..]);
    format!(
        "\n[[algorithm]]\nlabel = \"{label}\"\n\n[[fleet-key]]\nalgorithm = \"{label}\"\npublic = \"{public}\"\n"
    )
}

fn sign(directory: &Path, stem: &str, body: &str, required: &[&str]) {
    let file = format!("{stem}.toml");
    let payload = format!("{stem}.payload");
    fs::write(directory.join(&file), body).expect("edit draft");
    let report = agent(directory, &["fleet", "payload", &file], 0);
    let bytes = fs::read(directory.join(&payload)).expect("read payload");
    assert_eq!(bytes, format!("pqp-v1 statement\n{body}").as_bytes());
    agent(directory, &["fleet", "payload", &file], 1);
    agent(directory, &["fleet", "payload", &file, "--out", &file], 1);
    assert_eq!(
        fs::read(directory.join(&file)).expect("draft"),
        body.as_bytes()
    );

    assert_eq!(report.lines().count(), required.len());
    for label in required {
        let version = report
            .lines()
            .filter_map(|line| line.split_once(' '))
            .find_map(|(version, algorithm)| (algorithm == *label).then_some(version))
            .expect("required signer");
        let pem = format!("{label}.pem");
        agent(
            directory,
            &["fleet", "attach", &file, "--version", version, &payload],
            1,
        );
        openssl(
            directory,
            &[
                "pkeyutl",
                "-sign",
                "-inkey",
                &pem,
                "-rawin",
                "-in",
                &payload,
                "-out",
                "signature",
            ],
        );
        agent(
            directory,
            &["fleet", "attach", &file, "--version", version, "signature"],
            0,
        );
    }
}

#[test]
#[ignore = "starts pqp-agent and OpenSSL in the contract job"]
fn founding_through_a_ban() {
    let temporary = tempfile::tempdir().expect("sandbox");
    let directory = temporary.path().canonicalize().expect("canonical sandbox");
    fs::set_permissions(&directory, Permissions::from_mode(0o700)).expect("protect sandbox");
    let root = directory.as_path();
    let node = agent(root, &["init", "--name", "first"], 0);
    assert!(node.contains("[[node]]"));
    assert!(node.contains("ed25519"));
    assert!(node.contains("ml-dsa-65"));
    assert!(!node.contains("slh-dsa-sha2-128s"));
    assert!(
        !node
            .lines()
            .any(|line| line.trim_start().starts_with("secret"))
    );
    agent(root, &["init", "--name", "first"], 1);
    agent(root, &["fleet", "new", "--first"], 0);
    agent(root, &["fleet", "new", "--first"], 1);
    agent(
        root,
        &["fleet", "new", "--first", "--out", "000001.toml"],
        1,
    );
    let skeleton = fs::read_to_string(root.join("000001.toml")).expect("first draft");
    let keys = [
        ("ed25519", 12),
        ("ml-dsa-65", 22),
        ("slh-dsa-sha2-128s", 18),
    ];
    let entries: String = keys
        .iter()
        .map(|&(label, header)| fleet_key(root, label, header))
        .collect();
    let body = format!("{skeleton}\nnote = \"found\"\n{entries}\n{node}");
    sign(
        root,
        "000001",
        &body,
        &["ed25519", "ml-dsa-65", "slh-dsa-sha2-128s"],
    );

    let anchor = agent(root, &["fleet", "found", "000001.toml"], 0);
    let mut expected = String::from("sha256:");
    for byte in Sha256::digest(body.as_bytes()).iter() {
        write!(&mut expected, "{byte:02x}").expect("encode anchor");
    }
    assert_eq!(anchor.trim(), expected);
    agent(root, &["fleet", "join", &expected], 1);
    agent(root, &["fleet", "found", "000001.toml"], 1);
    agent(root, &["fleet", "new"], 0);
    let second = fs::read_to_string(root.join("000002.toml")).expect("next draft");
    assert!(second.contains(&expected));
    let ban = format!("{second}\nnote = \"revoke\"\nban = [\"ed25519\"]\n");
    sign(root, "000002", &ban, &["ml-dsa-65", "slh-dsa-sha2-128s"]);

    let context = Context::new(root.join("state/pqp"), root.join("runtime/pqp"));
    let writer = MakeStateDirectories.run(&context).expect("lock state");
    let mut log = Log::read(&context).expect("load genesis");
    let signatures = fs::read(root.join("000002.sigs")).expect("ban signatures");
    log.append(&context, &writer, 2, ban.as_bytes(), &signatures)
        .expect("append ban");
    drop(writer);
    assert_eq!(Log::read(&context).expect("reload").serial(), 2);
    let listing = agent(root, &["fleet", "log"], 0);
    assert!(listing.contains("found"));
    assert!(listing.contains("revoke"));
    assert!(listing.contains("ed25519"));

    let peer = root.join("peer");
    fs::create_dir(&peer).expect("peer home");
    agent(&peer, &["init"], 2);
    let entry = agent(&peer, &["init", "--name", "peer", "--sign", "ed25519"], 0);
    assert!(entry.contains("ed25519"));
    assert!(!entry.contains("ml-dsa-65"));
    agent(&peer, &["fleet", "join", &expected], 0);
    agent(&peer, &["fleet", "join", &expected], 1);
    let stored = fs::read_to_string(peer.join("state/pqp/anchor")).expect("anchor");
    assert_eq!(stored.trim(), expected);
}
