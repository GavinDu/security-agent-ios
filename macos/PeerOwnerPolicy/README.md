# Rust peer-owner administrative boundary

This dependency-free crate is a source-only policy for issue #27 and #20,
not a daemon, socket server, authentication scheme, or WireGuard engine.
BoringTun remains the pinned WireGuard engine. The private Mac adapter must
authenticate the local caller at the OS boundary and authorize the exact
request before obtaining an exclusive lease. Never expose raw UAPI.

Fixed binary v1 frame (129 bytes; all IDs are 16 raw bytes, keys 32 raw
public bytes, revision unsigned big endian):

| Offset | Length | Field |
|---|---:|---|
| 0 | 4 | SAPO magic |
| 4 | 1 | Version 1 |
| 5 | 1 | 1=enroll, 2=revoke |
| 6 | 2 | Reserved zero |
| 8 | 16 | Request ID |
| 24 | 16 | Daemon generation |
| 40 | 16 | Roster epoch |
| 56 | 8 | Expected revision |
| 64 | 32 | Server public key |
| 96 | 32 | Client public key |
| 128 | 1 | Zero for enroll, exact slot for revoke |

Decoder is bounded and produces an untrusted value. PublicRoster is an
independently checked structural projection of a future authoritative,
complete capture; it must be supplied by the trusted daemon owner, not
the request. No private key, PSK, arbitrary route, endpoint, shell
command or broad replace-peers operation is representable. No key
representation check proves possession or contributory behavior.

The next integration must implement bounded framed IPC, peer credential
and explicit authorization, request replay persistence, real Rust daemon
generation/fencing, a durable prepared journal and terminal readback.
Do not route requests from AgentMac or PacketTunnel yet. Do not enable
live enrollment or revocation. Swift/Rust shared golden vectors and
authenticated cross-process tests remain future integration acceptance.

Tests: cargo +1.90.0 test --locked --offline --manifest-path macos/PeerOwnerPolicy/Cargo.toml

## Bounded local request ingress

`stream::read_single_request` owns a connected UnixStream and reads exactly
129 bytes plus EOF under one absolute budget (0 < budget <= 5 seconds).
Truncation, extra bytes, deadline, malformed frame and I/O error are refused.
Errors close the stream; success returns the same owned connection for a
future bounded authenticated response. No listener is added.
Caller must authenticate OS peer credentials and authorize the exact request,
limit concurrent admissions, and design response delivery before live use.
Five local socket-pair tests run in existing Linux/macOS Rust CI.

## Exclusive owner transaction gate

`gate::OwnerGate` implements a non-cloneable, single-generation state machine
for one trusted owner instance. Its local lease binds the exact request and
before/after roster, marks preparation before any write, accepts exact durable prepare readback, returns the
single delta only once, requires same-transaction terminal inventory, and
holds the lease until exact durable settlement with a revision increment.
Ambiguous preparation, release or mismatched terminal/settlement readback
quarantines the gate; no reset API. Seven regression tests exercise ordering,
wrong generation/transaction, cancellation, stale lease and quarantine.
The trusted adapter still owes real OS authorization, process exclusivity,
fencing, journal proof, replay persistence and startup reconciliation;
constructing a new instance does not prove any of those properties.

## macOS connected peer credential gate

`local_auth` queries Darwin `getpeereid` on the original owned UnixStream
before reading and after exact bounded frame decoding. The effective UID/GID
must match a one-use, nonserializable, expiring trusted approval of the entire
request. The public OwnerGate acquisition consumes the authorized connection,
not an untrusted frame. Unsupported platforms fail closed. The tiny Darwin
FFI is the only allowed unsafe boundary; no new dependency or Go backend.
This is OS account authentication, not app code identity, user presence or
remote iPhone authentication. Trusted approval issuance, durable replay,
listener admission limits, authenticated response, daemon fencing and live
BoringTun mutation remain unimplemented. The grant constructor is trusted
in-process only; never mint a grant from incoming client fields.

The native test compares connected peer IDs with real process effective IDs;
invalid budgets and expired approval are refused before reading. Same-UID
request substitution tests include operation, request/generation/epoch IDs,
revision and both keys. A trusted grant issuer must prevent duplicate grants
and protect approval from other processes running under the same account.

## Swift/Rust wire compatibility

The Swift companion-side encoder emits the exact v1 public frame with explicit
UUID tuple byte order and unsigned big-endian revision. Linux Swift and the
Rust decoder consume the same two golden vectors in Tests/build; native
XCTest checks the same literal vectors and invalid inputs. No UI, socket
caller, privileged grant issuance or mutation is wired to the encoder.

## Trusted freshness owner executor

`OwnerGate::serve_freshness` consumes an already authenticated connected
request on one synchronous owner worker. It refuses busy, quarantined or
expired input before backend callbacks, obtains an initial authoritative
journal/inventory/pinned-signer observation, acquires the Rust transaction
guard, asks a trusted backend to sign and verify the exact public response,
and always obtains a final observation after the signing attempt. Missing
or different final observations (including signer drift) quarantine without
reply. Signing failure or invalid response length with exact final evidence
closes without reply; expiry cannot deliver. Successful reply uses only the
original socket under the same borrow. Panic after acquisition drops the
guard, closes the socket and quarantines. No raw lease or socket is passed
to the backend.

This adapter contract is not a live signer, journal, process fence or listener.
The real owner must hold an independently established cross-process fence
throughout the call and bound the backend I/O under the supplied expiry. A
synchronous callback cannot be preempted by this library; late/failed final
readback must quarantine. Run on a bounded worker, not Swift MainActor. The
backend must independently authenticate signer custody, generate canonical
signed bytes and verify both signatures and exact nonce; structural checks
alone are not cryptographic evidence. No live enrollment or Go added.

## Duplex enrollment continuation (SAPC)

Separate from one-shot SAPF/EOF, this owner-policy service admits an exact locally approved SAPC frame, retaining the same Unix connection and exclusive in-process gate through a length-bounded SACG signed grant and SACA terminal acknowledgment (exact EOF required after acknowledgment). The 30-second maximum approval lifetime is absolute; each initial read/grant write is additionally bounded by five seconds. No socket or lease escapes the service. A missing/invalid terminal proof, deadline, drift, I/O error or panic after acquisition quarantines the owner. A normal EOF is NOT proof of successful remote settlement to the client.

Wire shape: SAPC uses the same fixed public fields as SAPF with distinct magic. SACG and SACA each use four ASCII magic bytes, four-byte big-endian payload length, then 1–8192 opaque bytes. The trusted backend must independently authenticate the remote client, mint unpredictable unique lease IDs with durable replay protection, issue an authenticated grant binding the full SAPC context, lease ID, signer, daemon generation, roster, lifetime and unpredictable server challenge, and verify the authenticated terminal assertion against exact issued bytes and independent durable evidence. It must also hold actual cross-process exclusion, bound callbacks, and reconcile after restart. The crate provides no production backend, iOS client, or BoringTun peer mutation. Do not use a fixture backend as authority. No live deployment or marker retirement.


## Process-fenced owner transaction integration

`OwnerGate::with_fenced_mutation` is now the public peer-mutation entry. It
acquires the fixed-path Rust `ProcessFence` before invoking the authoritative
roster-capture callback, then supplies the connection, exact plan and gate to
the transaction callback. The callback receives a borrowed original stream
and must complete the bounded response before returning success. The wrapper
then releases only an acquired-but-unmodified or exactly settled transaction;
an unfinished phase, callback error or panic quarantines and retains the lock
until the gate is dropped (process exit), allowing the next daemon generation
to reconcile durable state before admitting a writer. The lease and stream
cannot be moved out of the callback through the safe API. Nested
acquisition is refused. Read-only freshness and continuation entrypoints also
have explicit `*_fenced` public wrappers; their unfenced implementations are
private.

The API does not create/provision the root-owned directory, authenticate the
iPhone or local app, establish roster provenance, or supply a live BoringTun
adapter. It provides a transaction-lifetime integration point so the real
owner can enforce cross-process exclusion over the complete mutation rather
than relying on a detached lock primitive. Tests verify contention during a
pending transaction, release only after exact durable settlement, and panic
quarantine/process-exit recovery.
