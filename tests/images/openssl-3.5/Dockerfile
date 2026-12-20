# Debian 13 (trixie) with its packaged OpenSSL 3.5 and the Rust toolchain, for the
# ignored test where OpenSSL verifies a node key's signature (docs/spec/testing.md,
# layer 2; docs/spec/shipped-algorithms.md, "What the first build slice must prove").
FROM rust:1-trixie
RUN apt-get update && apt-get install -y --no-install-recommends gnupg gpgv openssh-client openssh-server git git-crypt util-linux bsdutils && mkdir -p /run/sshd
RUN rustup toolchain install stable --profile minimal
# sshd requires every parent of AuthorizedKeysFile to be owner-controlled.
ENV TMPDIR=/run/sshd
