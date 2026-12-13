#!/bin/sh
# Makes tests/fixtures/openssl/ with the OpenSSL command line (3.5 or later), using the
# commands in docs/vendor/builtin-crypto.md section 2.1 and docs/spec/shipped-algorithms.md,
# "A fleet key version's public key". No -pkeyopt: the defaults are the mode pqp verifies.
#
# For each shipped signature algorithm LABEL it writes:
#   LABEL.pub.b64    the raw public key as base64 with padding on one line, no newline:
#                    the value an operator puts in a [[fleet-key]] entry
#   LABEL.good.sig   the raw signature over message.txt
#   LABEL.other.sig  the raw signature over other-message.txt
# and once: message.txt, other-message.txt, openssl-version.txt.
# Private keys stay in a temporary directory that is removed on exit.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/tests/fixtures/openssl"
mkdir -p "$root/tmp" "$out"
work=$(mktemp -d "$root/tmp/openssl-fixtures.XXXXXX")
trap 'rm -rf "$work"' EXIT

openssl version > "$out/openssl-version.txt"
printf 'pqp fixture message\n' > "$out/message.txt"
printf 'pqp fixture other message\n' > "$out/other-message.txt"

# label, -algorithm name, header bytes to drop (shipped-algorithms.md)
make_fixture() {
    label=$1
    algorithm=$2
    header=$3
    key="$work/$label.pem"
    der="$work/$label.pub.der"
    raw="$work/$label.pub.raw"

    openssl genpkey -algorithm "$algorithm" -out "$key"
    openssl pkey -in "$key" -pubout -outform DER -out "$der"
    # Two steps, not the spec's pipe, so that set -e sees a failing dd.
    dd if="$der" of="$raw" bs=1 skip="$header"
    openssl base64 -A -in "$raw" -out "$out/$label.pub.b64"

    openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/message.txt" \
        -out "$out/$label.good.sig"
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$out/other-message.txt" \
        -out "$out/$label.other.sig"
}

make_fixture ed25519 ED25519 12
make_fixture ml-dsa-65 ML-DSA-65 22
make_fixture slh-dsa-sha2-128s SLH-DSA-SHA2-128s 18
