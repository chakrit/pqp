# pqp: connections between nodes

Status: draft. Read `architecture.md`, `shipped-algorithms.md`, and `fleet.md` first.
This file owns everything two nodes say to each other: how one reaches the other, the
handshake, protected frames, the fleet log exchange, identity, the four conversations,
the advertisement, gossip, routing, and every network constant. The request, the
envelope, the outcome, and the reason codes are `requests.md`'s; the custody claim is
`keys.md`'s; how a statement is judged is `fleet.md`'s; the local control socket is
`agent.md`'s.

## Constants

| Name               | Value            | Basis                                                         |
|--------------------|------------------|---------------------------------------------------------------|
| `PROTOCOL`         | 1                | The only version                                              |
| `CONNECT_LIMIT`    | 2 s              | A TCP connect on a tailnet, including a first contact through a relay |
| `HELLO_LIMIT`      | 2 s              | Two small round trips and four key agreement operations       |
| `EXCHANGE_STEP`    | 10 s             | One reply in the fleet log exchange: the largest statement, about 5.5 MiB as sent, at 1 MiB/s, plus checking it |
| `IDENTITY_LIMIT`   | 5 s              | One signature per sign version; `slh-dsa-sha2-128s` alone takes about 1.5 s |
| `OPEN_LIMIT`       | 2 s              | The first conversation message after identity                 |
| `ALIVE_EVERY`      | 5 s              | How long an end may write nothing before it writes `alive`    |
| `IDLE_LIMIT`       | 15 s             | Three missed `alive`s                                         |
| `NESTED_SIGN_LIMIT`| 10 s             | Includes local authorization, signing and the round trip     |
| `EXCHANGE_MAX`     | 64 requests      | Bound pre-identity lookups and transfers per connection       |
| `STREAMS_MAX`      | 16               | Concurrent streams per serving node, including local streams  |
| `ASKER_STREAMS_MAX` | 2                | Capacity for a transfer alongside an interactive session      |
| `STREAM_DISK_MAX`  | 1 GiB            | Per stream for staged files. Larger jobs use standard input   |
| `ADVERT_EVERY`     | 30 s             | A change is announced at once; this is only the heartbeat that lets `ADVERT_EXPIRY` notice a stopped node within 90 s |
| `ADVERT_EXPIRY`    | 90 s             | Three periods: one lost advertisement and 30 s of clock difference are survived |
| `RETRY_FIRST`      | 1 s              | First wait before dialing a peer again                        |
| `RETRY_MAX`        | 30 s             | The wait doubles up to one advertisement period               |
| `JSON_FRAME_MAX`   | 8,388,608 bytes  | Holds the largest thing sent: a 4 MiB statement body in base64 (`fleet.md`) |
| `DATA_FRAME_MAX`   | 65,536 bytes     | Keeps channel data interleaved fairly with messages           |
| `EARLY_FRAME_MAX`  | 65,536 bytes     | The most an unidentified peer may make this node buffer       |
| `ADVERT_MAX`       | 4 MiB            | A thousand custody claims of 4 KiB                            |
| `UNIDENTIFIED_MAX` | 64               | Connections not yet identified, at one time                   |

`JSON_FRAME_MAX` and `DATA_FRAME_MAX` are the control socket's limits too (`agent.md`),
so a stream's frames pass between the two unchanged.

## Links

A link is how two nodes reach each other: given an address, it yields a reliable,
ordered stream of bytes in both directions. Nothing else is asked of it. It need not be
private or authentic; the handshake below makes it both.

The one link is direct TCP. A node listens on `listen` and is dialed at its `addresses`
(`agent.md`, "`agent.toml`"). An address is `host:port`. Its precondition: every node
can open a TCP connection to an address of every other node, as on a tailnet. There is
no relaying through a third node.

Two units of work touch the network: `dial_node` (address in, byte stream out, within
`CONNECT_LIMIT`) and `listen_for_nodes` (`crate.md`). Everything below this section runs
on any byte stream. A second kind of link would be a second way to produce one in those
two units, and a scheme in front of the address to choose it. None is designed.

To reach a node, its addresses are tried in the order its advertisement lists them; the
first that connects is used.

A node holds at most `UNIDENTIFIED_MAX` connections that have not completed
identity. A connection beyond that is closed at once, before starting a worker.

Reserve one of those slots for an outbound fleet catch-up. During fleet exchange
each side counts `digest` and `fetch` requests in both directions. At `EXCHANGE_MAX`
allow completion with `done`, but close before processing another lookup or transfer.
Resume catch-up on a fresh connection from the last verified append. Redial
automatically only after a verified append. On exhausting this budget while
looking for a fork, report unresolved divergence and admit no conversation.

## The connection

Every connection goes through the same stages, in this order. The **initiator** is the
end that dialed; the **responder** is the other.

| Stage             | Protected | What happens                                             |
|-------------------|-----------|----------------------------------------------------------|
| 1. Handshake      | no        | Key agreement. After it, every byte is in protected frames |
| 2. Fleet exchange | yes       | Both ends bring their fleet logs level, knowing nothing of each other yet |
| 3. Identity       | yes       | Each end proves its node name                            |
| 4. Conversation   | yes       | One of `gossip`, `request`, `stream`, `deliver`          |

### Ending

There is no closing handshake. A connection ends when either end closes it, and it is
closed at once on any of: a frame that does not open; a frame over its size limit; a
message of unknown `type`, with an unknown field, or out of place for the stage; a data
frame where none belongs; a limit in "Constants" passing. What the end of a connection
means depends on the conversation, which says so below. An end that closes for a reason
the other could not guess says so first with `leave` ("Leaving").

## Handshake

Four fixed-size messages, sent in the clear. All integers are big-endian.

**Hello**, 1222 bytes, sent by each end:

| Offset | Size | Field                                                        |
|--------|------|--------------------------------------------------------------|
| 0      | 4    | The bytes `70 71 70 0a` (`pqp` and a newline)                |
| 4      | 2    | `PROTOCOL`                                                   |
| 6      | 1216 | A one-time X-Wing public key, made for this connection only  |

**Encapsulation**, 1120 bytes, sent by each end: the HPKE encapsulated key from setting
up a sender context to the other end's one-time public key.

Order:

1. The initiator makes a one-time X-Wing key pair and sends its hello, `hello-i`.
2. The responder checks the first six bytes; anything else, it closes. It makes its own
   one-time key pair and sends `hello-r`.
3. Both compute the exchange hash `xh = SHA-256(hello-i ‖ hello-r)`, 32 bytes.
4. The responder sets up an HPKE sender context (`shipped-algorithms.md`, the fixed
   suite; RFC 9180 `SetupBaseS`) to the initiator's one-time public key, with `info` =
   the ASCII bytes `pqp-v1 link responder`, a newline, then `xh`. It sends the
   encapsulated key, `enc-r`. This context seals everything the responder sends from now
   on.
5. The initiator checks the responder's first six bytes, sets up the receiver context
   for `enc-r` with its one-time private key and the same `info` (`SetupBaseR`), and
   sets up its own sender context to the responder's one-time public key with `info` =
   `pqp-v1 link initiator`, a newline, then `xh`. It sends `enc-i`. This context seals
   everything the initiator sends from now on.
6. The responder sets up the receiver context for `enc-i`.
7. Both wipe their one-time private keys and compute the transcript hash
   `th = SHA-256(hello-i ‖ hello-r ‖ enc-r ‖ enc-i)`.

The whole handshake completes within `HELLO_LIMIT` or the connection is closed. pqp
derives no keys itself and handles no nonces: each direction is one HPKE context, which
counts its own messages. There is no explicit confirmation; the first protected frame
opens only if both ends agreed.

`PROTOCOL` is 1 and there is no negotiation. An end that reads any other value closes.
How two versions live side by side is designed when a second one exists.

## Protected frames

After the handshake, each direction is a sequence of frames:

| Size | Field                                                                     |
|------|---------------------------------------------------------------------------|
| 4    | `L`, the length of the ciphertext that follows                            |
| `L`  | The HPKE context's seal (RFC 9180 `ContextS.Seal`) of the frame body, with the four length bytes as associated data |

The body is the control socket's frame body (`agent.md`, "The control socket"):

| First byte | Rest                                                    | At most            |
|------------|---------------------------------------------------------|--------------------|
| `J`        | One JSON object with a `type` field, UTF-8              | `JSON_FRAME_MAX`   |
| `D`        | A 2-byte channel number, then channel data              | `DATA_FRAME_MAX`   |

A body is at least one byte, so `L` is from 17 to `JSON_FRAME_MAX` + 16. The reader
checks `L` before reading the ciphertext. Until the peer is identified, `L` may not
exceed `EARLY_FRAME_MAX` + 16, with one exception: the reply to this end's own `fetch`.
Frames are opened strictly in the order they arrive; one that does not open ends the
connection.

In the tables below a message is written as its JSON. Field names of more than one word
are kebab-case. A message carries exactly the fields shown.

### Keeping alive

From the end of the fleet exchange on, an end that has written no frame for
`ALIVE_EVERY` writes `{"type":"alive"}`. An end that is waiting to read and has read no
frame for `IDLE_LIMIT` closes the connection. `alive` is allowed anywhere after the
fleet exchange and means nothing else.

### Leaving

`{"type":"leave","why":W}` may be sent in stages 2 to 4, by either end, immediately
before closing. It is for the other end's diagnostics and changes nothing.

| `why`          | Sent when                                                              |
|----------------|------------------------------------------------------------------------|
| `diverged`     | The two fleet logs have diverged                                       |
| `fetch-failed` | A fetched statement was refused, or was not given                      |
| `moved`        | A fleet position changed. A fresh connection needs a new exchange     |
| `unenrolled`   | This end is not an enrolled node and cannot identify itself            |
| `unprotected`  | This end's fleet state bans both halves of the key agreement (`shipped-algorithms.md`) |
| `finished`     | The initiator only wanted the fleet exchange                           |

## Fleet exchange

Both ends bring their logs level before either knows who the other is. The log proves
itself from the anchor, so it is given to anyone and taken from anyone
(`fleet.md`, "Position and being behind"). A position is a serial and a digest; an empty
log is serial 0 with the anchor as its digest.

| Message                                                    | Meaning                                         |
|------------------------------------------------------------|-------------------------------------------------|
| `{"type":"position","serial":N,"digest":D}`                | The sender's position                           |
| `{"type":"digest","serial":K}`                             | Asks for the digest of the other's statement K (the anchor for 0) |
| `{"type":"digest-is","serial":K,"digest":D}`               | The answer                                      |
| `{"type":"fetch","serial":K}`                              | Asks for statement K                            |
| `{"type":"statement","serial":K,"body":B,"signatures":S}`  | The answer: the two files, each in base64, within `fleet.md`'s limits of 4 MiB and 64 KiB |
| `{"type":"absent","serial":K}`                             | The answer to either question when K is above the answerer's serial |
| `{"type":"done","serial":N,"digest":D}`                    | The sender is finished and is at this position  |
| `{"type":"done","serial":N,"digest":D,"held":K}`           | The same, and the sender holds statement K, which it cannot read |

Procedure:

1. Each end sends `position` as its first protected frame and reads the other's.
2. The roles follow from the two positions. The end with the lower serial is the
   **fetcher**; the other is the **server**. With equal serials and equal digests there
   is no fetcher: both send `done` and go to step 6. With equal serials and different
   digests the logs have diverged and the initiator is the fetcher, starting at step 5.
3. The fetcher, at position (n, d), sends `digest` for n. If the answer is not d, the
   logs have diverged: step 5.
4. For each serial from n + 1 to the server's, in order, the fetcher sends `fetch`,
   checks the statement exactly as `fleet.md`, "Checking a statement", says, and appends
   it. Then:
   - Every statement was appended: the fetcher sends `done` with its new position.
   - The fetcher stages the statement under `fleet.md`, "A statement this pqp cannot
     read": it fetches no more and sends `done` with its unchanged position and `held`.
   - A statement is refused, or the server answers `absent`: the fetcher sends `leave`
     with `fetch-failed` and closes.
5. **Diverged.** The fetcher asks `digest` for each serial below the mismatch, going
   down, until the server's answer equals the fetcher's own digest at that serial. If
   even serial 0 differs, the other end belongs to another fleet. Otherwise the fetcher
   sends `fetch` for the serial just above the match, treats the statement as `fleet.md`,
   "Forks", says (it is checked, and kept as evidence if validly signed). In both cases
   the fetcher then sends `leave` with `diverged` and closes. Each end reports the
   divergence, with the other's address and position, in `pqp-agent fleet status`.
6. The server answers every `digest` and `fetch` from its own log, never from `held/` or
   `fork/`, each within the frame it is asked in. When it reads the fetcher's `done`, it
   sends its own `done` with its position at that moment.
7. The exchange has succeeded when both ends have sent `done` and either the two
   positions are equal, or the fetcher's `done` carried `held` with a serial one above
   its own. Otherwise (the server moved on meanwhile) the end that sees it sends `leave`
   with `moved` and closes; the initiator dials again.

Each wait for a reply is bounded by `EXCHANGE_STEP`. Only a statement that was fetched
and passed every check moves a node; a position that is merely claimed changes nothing.

An end holding an unreadable statement or an unresolved verified fork stops after
exchange. It sends `leave` with `finished` and closes. A peer seeing `done` with
`held` likewise closes after exchange. Until recovery (`fleet.md`), allow only
fleet exchange, with no identity, gossip, requests, deliveries or streams.

An end whose fleet state bans both halves of the key agreement sends `leave` with
`unprotected` after a successful exchange and closes.

## Identity

Straight after the exchange, without waiting for the other, each end sends:

```json
{"type":"identity","node":"gz44","signatures":[
  {"key":"node/gz44","version":"1c9e0b7a44d2f3a85e6c9b0d1f2a3c47","form":"pqp","value":"…"},
  {"key":"node/gz44","version":"8a02d5c1e9b74f30a6d2c8e1b5f09a3d","form":"pqp","value":"…"}
]}
```

`signatures` is the node's signature (`shipped-algorithms.md`, "Signing with it") with
kind `handshake` over this payload, all ASCII:

```
<role> LF <node name> LF <th as 64 lowercase hex characters>
```

`role` is `initiator` or `responder`, the sender's own. So the signed bytes are the line
`pqp-v1 handshake`, a newline, and those three lines without a final newline.

An end that is not enrolled in its own fleet state cannot do this. It sends `leave` with
`unenrolled` and closes. It has the fleet log now, which is all a new node needs from
its first connections (`fleet.md`, "A new node").

On reading the other's `identity`, within `IDENTITY_LIMIT` of the exchange's end, an end
checks, and closes on any failure:

1. `node` is a well-formed node name and is not this end's own name.
2. The signature counts as a signature by `node/<node>` (`requests.md`, "Checking a
   signature by a name"), with kind `handshake`, over the payload built with the
   *other* role, that `node`, and this end's own `th`.
3. For an initiator that dialed in order to reach a particular node: `node` is that
   node.

Pin each connection to the local fleet position at exchange completion. At any
change of that position, a newly held statement or a verified fork, close all
connections in identity or conversation before any further application traffic.
Cancel pending work as in `requests.md`, "Dispatch and release". No connection
inherits authorization at the new position. A fresh fleet exchange remains possible.

From here the connection is between two named nodes. Everything said on it is known to
come from that node and to be readable by no one else.

## Conversations

The initiator's first message after identity, within `OPEN_LIMIT`, chooses the
conversation. An initiator that wanted only the fleet exchange sends `leave` with
`finished` instead.

### `gossip`

Long-lived. Carries advertisements and news of the fleet log between two peers.

| Direction            | Message                                             | Meaning                           |
|----------------------|-----------------------------------------------------|-----------------------------------|
| initiator first      | `{"type":"gossip"}`                                 | Opens                             |
| responder            | `{"type":"gossip"}`                                 | Agrees                            |
| either, any time     | `{"type":"advert","advert":B,"signatures":[…]}`     | An advertisement ("Advertisements") |

After opening, each end sends every advertisement in its table, its own first. From then
on it sends an advertisement whenever "Gossip" below says to.

**An advertisement hint is followed once.** A node keeps, per peer, the last
position it tried to reach through that peer. Ignore a repeated hint naming that
same position. See "The advertisement table".

A gossip connection that ends is dialed again by its initiator ("Gossip").

### `request`

One request, one reply.

| Direction  | Message                                                    | Meaning                         |
|------------|------------------------------------------------------------|---------------------------------|
| initiator  | `{"type":"request","envelope":{…}}`                        | The envelope (`requests.md`, "The envelope") |
| performer  | `{"type":"waiting","for":F,"at":NODE}`                     | Sent when a wait begins. `for` is `approval` or `engine`; `at` is the node where a person may be needed |
| performer  | `{"type":"reply","outcome":B,"signatures":[…],"answer":B}` | The reply (`requests.md`, "The outcome"); `answer` is absent when there is none or it goes to another receiver. The performer then closes |

The initiator must have identified the other end as the request's `performer` (identity
check 3). The performer runs `requests.md`, "The performer's checks", and replies
even on refusal while the connection and its signing authority remain valid.

The asking `pqp-agent` passes each `waiting` to the front (`agent.md`, "`session`"), so
a person sees where an approval or a touch is awaited. How long the asking node waits
for the reply is `requests.md`'s ("The asking node", step 7). A connection that ends
before `reply` is `cut-off`; the request is never sent again.

### `deliver`

Carries an answer to a receiver that is not the asking node (`requests.md`, "Delivery").

| Direction  | Message                                                                     | Meaning                 |
|------------|-----------------------------------------------------------------------------|-------------------------|
| initiator  | `{"type":"deliver","envelope":{…},"outcome":B,"signatures":[…],"answer":B}` | The performer hands over |
| receiver   | `{"type":"delivered"}`                                                      | Taken; the receiver then closes |

The initiator must have identified the other end as the request's `receiver`. The
receiver checks what it was given as `requests.md` says and answers `delivered` only if
it all holds; otherwise it closes without answering.

### `stream`

One stream: a tool's command line run on the serving node, with its inputs and outputs
flowing over the connection. The initiator is the asking node; the responder is the
serving node, which must be the request's `performer`.

Channels:

| Channel       | Carries                            | Direction                    |
|---------------|------------------------------------|------------------------------|
| 0             | The tool's standard input          | asking to serving            |
| 1             | The tool's standard output         | serving to asking            |
| 2             | The tool's standard error          | serving to asking            |
| 3 to 65,535   | One file each, numbered by the adapter from the command line (`gpg.md`, `openssh.md`) | fixed per file by the adapter: input files to serving, output files to asking |

On a stream with a terminal ("A terminal", below), channel 0 carries what is typed and
channel 1 what the terminal shows; channel 2 is unused, since a terminal carries the
tool's standard error with its output.

Data on a channel that does not exist for this stream, in the wrong direction, or after
its `close`, ends the connection.

Messages:

| Direction          | Message                                              | Meaning                               |
|--------------------|------------------------------------------------------|---------------------------------------|
| asking first       | `{"type":"stream","envelope":{…}}`                   | The envelope; its request's operation is `stream` |
| serving            | `{"type":"waiting","for":F,"at":NODE}`               | As in `request`: an approval is awaited before the stream may run |
| serving            | `{"type":"accepted"}`                                | The checks passed; the stream runs    |
| either             | a `D` frame                                          | Channel data, at most 65,533 bytes of it |
| either             | `{"type":"close","channel":C}`                       | The sender has no more data for C     |
| asking             | `{"type":"resize","rows":R,"cols":C}`                | The caller's terminal changed size; only on a stream with a terminal. `R` and `C` are 1 to 65,535 |
| serving            | `{"type":"sign","n":N,"bytes":B}`                    | A private-key step arose; sign these bytes as the stream's asker |
| asking             | `{"type":"signed","n":N,"signatures":[…]}`           | Signed                                |
| asking             | `{"type":"unsigned","n":N,"text":S}`                 | Not signed                            |
| serving, last      | `{"type":"reply","outcome":B,"signatures":[…]}`      | The signed outcome. The serving node then closes |

`sign`, `signed`, and `unsigned` are the messages of the same names on the control
socket (`agent.md`, "`session`"), field for field. The asking node mediates nested
signing as described below. It forwards the other stream frames unchanged after
checking their direction, state and limits.

The serving node:

1. Reads `stream` and runs `requests.md`, "The performer's checks", which include the
   stream policy (`policy.md`, "Judging a stream") and the adapter's check of the
   command line (`engines.md`, duty 8). On a failure it sends `reply` with the refusal
   and closes.
2. Checks that the isolated tool environment (`engines.md`) is available. Reserves
   a stream slot against both `STREAMS_MAX` and `ASKER_STREAMS_MAX` atomically.
   With no environment or slot, refuse with `stream-denied`. Otherwise send
   `accepted`. Release both reservations on every exit after cleanup.
3. Receives every input file in full, each as data frames ended by `close`, into a
   directory it creates for this stream alone. The tool is given those paths; no path
   from the caller is ever opened on the serving node.
4. Starts the tool with pipes for its three standard streams and copies: channel 0 to
   its standard input, closing it on `close`; its standard output and standard error to
   channels 1 and 2 as they are produced. On a stream with a terminal it starts the tool
   on a new pseudo-terminal instead (below).
5. When the tool exits: sends what remains of channels 1 and 2 and their `close`; sends
   each output file in full, ended by `close`; sends `reply` whose outcome is `done`
   with the tool's own exit in `exit` (`requests.md`, "The outcome"); removes the
   stream's directory; closes.

The asking node, after `accepted`: sends every input file in full; only then starts
copying the caller's standard input to channel 0. It writes channels 1 and 2 and output
files to the caller as they arrive.

**A terminal.** A stream's request may ask for a terminal, in the dialect's own `input`,
so the asker signs it and an approver sees it; the adapter file says which dialects
allow one and how (`openssh.md`; `gpg` never does). The request gives the terminal type
and the caller's window size.

- The serving node opens a new pseudo-terminal of that size and starts the tool with
  the terminal's secondary side as its standard input, output, and error, and the
  terminal type in `TERM`. It copies channel 0 to the terminal and everything the
  terminal shows to channel 1. On `resize` it sets the terminal's size and sends the
  tool `SIGWINCH`, which tells the tool to read the size again. When the tool exits,
  the serving node sends what remains of channel 1, its `close`, and the `reply`, as in
  step 5.
- The asking side puts the caller's terminal in raw mode once the stream is accepted,
  so every key, Ctrl-C included, travels on channel 0 as a byte and the tool on the far
  side decides what it means. It restores the terminal's mode on every way the stream
  ends. It sends `resize` whenever the caller's window changes size. It does not send
  `close` for channel 0; the terminal's input ends when the tool exits.

There is no message for a signal: in raw mode, keys that would signal locally are input
to the tool.

**Files are stored, standard streams are not.** An input or output file exists on the
serving node's disk for the life of the stream. Standard input and output pass straight
through and are never stored; a caller who wants nothing at rest on the serving node
uses them. Count staged file bytes across channels before writing. Above
`STREAM_DISK_MAX`, stop the transfer and follow the cut-off path.

**Nothing is buffered without bound.** Each end reads from the connection only as fast
as it can hand on what it read, and the two directions are copied independently, so a
slow reader slows the writer through TCP itself. There are no credit messages.

**A private-key step on the serving node.** Serving a stream grants no authority
to sign a request. For each step the serving node builds a fresh request as in
`requests.md`, "The asking node", and sends its exact signed bytes in `sign`.
Only one such decision may be pending per stream. The asking node checks:

1. The stream was accepted and is still active. The bytes are a well-formed
   request of kind `request`. Its `parent` is the digest of this stream's original
   request bytes, its asker is the stream's asker and its receiver is this
   authenticated serving node.
2. A `gpg` stream requests only `gpg-agent` signing or decryption. An `ssh`
   stream requests only `ssh-agent` signing. The request is fresh and current
   policy permits the proposed performer, key operation and receiver, possibly
   subject to approval.
3. The local asker explicitly authorizes this exact request once (`agent.md`).
   This applies to node askers too. Never use a decision from the remote terminal
   or infer consent from the command line. The asker cannot verify from the
   digest alone that a step came from the intended tool.

Only then, while the stream remains active, return the asker's signatures over
those bytes. Otherwise answer `unsigned`. On refusal or `NESTED_SIGN_LIMIT` the
serving node fails the step with `asker-signing-failed` and discards late answers.
The key performer runs all ordinary checks, including its own approval requirement.
Closing the stream cancels pending decisions. A request already signed remains
subject to its own expiry and single-use check.

**Revocation.** Either end terminates the stream and pending signing immediately
on a change of fleet position, a held statement, a verified fork or loss of the
isolated tool environment. Stop the tool and clean up as for a cut-off. These
rules also apply to in-memory streams. A new stream requires a new request.

**The end.** A stream's result is the `reply`. A connection that ends before `reply` is
a failure and never a result, whatever was received: the asking side reports `cut-off`
and its front exits unsuccessfully; the serving side stops the tool, removes the
stream's directory, and records the outcome `failed` with reason `cut-off`. There is no
wait limit on a stream beyond `IDLE_LIMIT`.

## Advertisements

Each node describes itself in an advertisement: one JSON object, UTF-8, at most
`ADVERT_MAX` bytes, no unknown field.

| Field       | Type    | Meaning and limits                                                  |
|-------------|---------|---------------------------------------------------------------------|
| `node`      | string  | The node's name                                                     |
| `seq`       | integer | Greater than in every advertisement this node issued before. `pqp-agent` uses the issue time in milliseconds since 1970, or the last value plus one when the clock has not moved |
| `issued`    | time    | When it was issued                                                  |
| `fleet`     | object  | `serial` and `digest`: the node's fleet log position                |
| `addresses` | array   | From `agent.toml`: 1 to 8 strings `host:port`, each at most 255 bytes |
| `surface`   | boolean | Whether an approval surface is attached now (`agent.md`, "Approval") |
| `engines`   | array   | One object per engine kind the node has configured (below); at most 16 |
| `custody`   | array   | The node's custody claims, each as `keys.md`, "Custody claim", defines it; at most 4,096 |

An `engines` object, from the adapter's inventory (`engines.md`, duty 6):

| Field        | Type            | Meaning                                                        |
|--------------|-----------------|----------------------------------------------------------------|
| `kind`       | string          | The engine kind: `gpg`, `openssh`                              |
| `data`       | string or null  | The data side's tool version as the tool prints it; null when the node has no data side of this kind |
| `stream`     | boolean         | An isolated serving profile is available for this dialect      |
| `keys`       | string or null  | The same for the key side                                      |
| `algorithms` | array           | The tool's own algorithm names it can generate or use, at most 256, each at most 64 bytes |

```json
{
  "node": "lz49",
  "seq": 1797087845123,
  "issued": "2026-12-12T15:04:05Z",
  "fleet": {"serial": 12, "digest": "sha256:9b1c…"},
  "addresses": ["lz49.meerkat-banded.ts.net:8443"],
  "surface": true,
  "engines": [
    {"kind": "gpg", "data": "2.5.25", "stream": true, "keys": "2.5.25", "algorithms": ["ed25519", "cv25519", "rsa4096"]},
    {"kind": "openssh", "data": "10.6p2", "stream": false, "keys": null, "algorithms": ["ssh-ed25519", "ssh-rsa"]}
  ],
  "custody": [
    {"key": "personal-signing", "version": "3f9a2c41d07be6a85c1e9d2f44b0a7c3",
     "dialect": "gpg-agent", "handle": "kq3Jx0mV7s1cU2b8Zr4tT9yQpLw=",
     "public": "mDMEZ1rJ2BYJKwYBBAHaRw8BAQdA…", "tool-algorithm": "ed25519",
     "state": "ready", "created": "2026-12-12T15:04:05Z"}
  ]
}
```

A node signs the advertisement's bytes with its node key, kind `advert`. It travels as
the `advert` message: `advert` is those exact bytes in base64 and `signatures` the mesh
signatures.

A node issues a new advertisement every `ADVERT_EVERY`, and at once when anything in it
changes: custody or inventory (`keys.md`, "Deriving the node's own claims"), an approval
surface attaching or leaving, the fleet log position.

### Accepting one

For an `advert` message read on a gossip connection, in order; a failure drops the
message and the connection stays:

1. The decoded bytes are within `ADVERT_MAX`.
2. The signature counts as `node/<node>`, kind `advert`, where `<node>` is read from the
   bytes only to find the key (`requests.md`, "Checking a signature by a name"). A node
   that is not enrolled fails here.
3. The object is well formed: every field present and within its limits, nothing
   unknown. The claims inside are judged one by one later, by `keys.md`; a malformed
   claim does not spoil the advertisement.
4. `issued` is no more than 30 seconds ahead of this node's clock and no more than
   `ADVERT_EXPIRY` behind it.
5. `seq` is greater than the `seq` of the advertisement this node holds for that node,
   if it holds one.

An accepted advertisement replaces the one held for that node.

### The advertisement table

The table holds, for each node, the latest accepted advertisement, and this node's own.
It supplies reachability for routing, the custody table and the key report
(`keys.md`), and inventory for `pqp-agent nodes` and `pqp-agent engines` (`agent.md`).
The writer's durable log determines succession independently of reachability.

- An entry is removed when its `issued` is more than `ADVERT_EXPIRY` old. A node that
  stops is gone from every table within that time.
- When the fleet state changes, every held advertisement's signature is judged again
  and the entry is removed if it no longer counts. An advertisement signed under two
  algorithms survives the ban of one.
- An entry whose `fleet.serial` is above this node's is a hint that this node is behind.
  It dials that node; the fleet exchange brings the statements; it then sends `leave`
  with `finished`. The hint is followed once per position ("`gossip`").

## Gossip

Each node dials every address in `peers` (`agent.toml`) and keeps one `gossip`
connection to each, and accepts `gossip` connections from any enrolled node. `peers` may
name any nodes; a fleet is connected when the peer links join all its nodes.

- **Flooding.** An advertisement that was accepted and replaced an older one, or was the
  first for its node, is sent on to every gossip connection except the one it arrived
  on. One that was dropped is not sent on. Step 5 above is what stops it circulating.
- **A node's own.** Each new advertisement of its own goes to every gossip connection.
- **The fleet log.** When a node appends a statement it closes existing gossip
  connections with `moved`. Their initiators redial and catch up during exchange.
- **Peers.** When a gossip connection this node dialed ends or cannot be made, it dials
  again after `RETRY_FIRST`, doubling the wait each time up to `RETRY_MAX`, and back to
  `RETRY_FIRST` after a connection that reached the conversation. Two nodes that each
  list the other hold two connections; that is harmless and nothing prevents it.

## Routing

Routing is how the asking node chooses the request's `performer`. It is a lookup in the
advertisement table and the custody table, never a question put to the network. The
result is an ordered list of candidate nodes; the first is used.

**Order of preference**, the same for every kind of request: this node itself, if it is
a candidate; then the others in order of node name. The order is fixed so that the same
request, asked twice under the same tables, goes to the same node.

**For a key operation** (`sign`, `decrypt`, `rotate`, `retire`, `publish`), given the
asker, the key name, the version, and the operation:

1. Take the nodes with an accepted claim of that version (`keys.md`, "Accepting a
   claim").
2. Keep those whose claim the operation can use (`keys.md`, "Current version", the table
   of what each operation needs). For an unpinned name, only its designated writer
   can sign or rotate. Never substitute another copy when the writer is absent.
3. Keep those for which policy, run as a prediction with that node as performer, does
   not say Refused (`policy.md`, "What the asking node uses policy for").
4. Order them.

**For a stream**, given the asker and the dialect:

1. Take the nodes whose advertisement has an `engines` entry of the dialect's engine
   kind with a `data` side and `stream` true. This is a routing hint only.
2. Keep those for which the stream policy, as a prediction, does not say Refused.
3. Order them.

**For an `approve`**, given the performing node P, an approver's key name, and one of
its allowed versions (`requests.md`, "Approval", chooses the names and walks the
versions):

1. Take the nodes with a `usable` accepted claim of that version whose advertisement has
   `surface` true.
2. Keep those for which policy, as a prediction, lets `node/<P>` ask `approve` on that
   key there.
3. Order them.

**For a `generate`**, given the asker, the new key name, the engine kind, and the
algorithm label:

1. Take only the designated writer of the unpinned name (`keys.md`).
2. Keep those whose advertisement has an `engines` entry of that kind with a `keys`
   side, and whose `algorithms` there include a tool name that this node's fleet state
   maps to the label for that kind (`fleet.md`, "`[[algorithm]]`").
3. Keep those for which policy, as a prediction, does not say Refused for `generate`.
4. Order them.

**No candidate.** The request fails at once, before anything is signed or sent. When a
policy step removed the last candidates, the reason code is the code of policy's
condition (`requests.md`, "The asking node", step 2, and the table under check 15);
otherwise it is `no-performer`, and the detail names the step that removed them.

**A candidate that cannot be reached.** If the connection fails at any point before the
`request` or `stream` message begins transmission, the asking node takes the next
candidate and builds and signs a new request for it (`requests.md`). When the list is used up:
`unreachable`. If any byte may have been sent, report uncertain completion on
lost transport and never retry.

### A node performing its own request

When the chosen performer is the asking node, no connection is made. `pqp-agent` hands
the envelope to the same performing code a connection would, which runs every check,
records the request, seals the answer to this node's own seal key, and returns the same
reply; the asking side checks and opens it as it would any reply. For a stream, the
frames pass between the two sides in memory. Only the handshake, the fleet exchange, and
identity are absent, since a node need not prove itself to itself.

## Decisions derived here

1. The hello carries no random nonce: the one-time public keys make every transcript
   unique.
2. A connection has no version negotiation. `PROTOCOL` is 1 and any other value closes.
3. Each protected frame's length is its associated data, so a frame cannot be cut short
   or extended without failing to open.
4. Before identity the frame limit is 65,536 bytes except for a requested statement.
   Bound concurrent connections and exchange work under "Links".
5. The fleet exchange is driven by the end that is behind, one question at a time. The
   end that is ahead only answers.
6. On a divergence, the end that fetches walks back to the last common statement and
   fetches the first differing one as evidence of the fork before leaving.
7. A held statement or verified unresolved fork permits fleet exchange only.
8. A node that learns from gossip that it is behind redials the peer; statements move
   only in the fleet exchange, so there is one path for them.
9. `leave` names the reason an end closes, for diagnostics only.
10. Liveness is one rule everywhere: write `alive` after 5 seconds of silence, close
    after 15 seconds of hearing nothing.
11. The performer says `waiting` with the node where a person may be needed, so the
    front can tell the caller where an approval or touch is awaited.
12. Input and output files of a stream are stored on the serving node for the stream's
    life, input files are sent whole before the tool starts, and output files after it
    exits. Standard input and output are never stored.
13. A stream has no flow-control messages; TCP holds back a fast writer.
14. Each nested step needs the asker's fresh local authorization and a signed
    reference to the active stream. Admission alone grants no key use.
15. A stream may run its tool on a pseudo-terminal, asked for in the signed request.
    The caller's terminal is raw, so keys reach the tool as bytes; window size travels
    as `resize`; there is no message for signals; ending the connection stops the tool.
16. An advertisement's `seq` is the issue time in milliseconds, so it keeps rising
    across restarts without anything being stored.
17. Candidates are ordered: this node first, then by node name.
18. A node performing its own request still seals and opens the answer, so there is one
    path.

## Verification and limits

- The test `hpke_contexts_carry_associated_data_per_message_in_both_directions` in
  `tests/shipped_algorithms.rs` verifies that `hpke` 0.15.3 exposes successive X-Wing
  messages in both directions with caller-supplied `info` and associated data.
- The handshake is pqp's own arrangement: two one-time HPKE setups bound by a common
  hash, followed by signatures over the transcript. Each part is standard; the
  arrangement has had no outside review (`architecture.md`, "Limits").
- On 2026-12-20, `ga42` connected to `gz44` over the tailnet on port 8033 with
  `19792d3` (Dagu `pqp-1220-1a-live3`). Client elapsed times from dial start
  were 5.48 ms at TCP connect, 15.28 ms after sending the last handshake bytes,
  97.03 ms after sending `done` for a one-statement catch-up, 110.13 ms after
  sending the gossip opener and 116.04 ms after receiving the reply.
  The longest gap between exchange writes was 51.23 ms. This one sample does
  not cover a relayed connection or a maximum-size statement. Keep the bounds
  in Constants for those cases.
