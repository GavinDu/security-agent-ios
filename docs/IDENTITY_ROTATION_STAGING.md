# Local identity rotation staging (#22)

The active shared Keychain identity remains immutable. A future authenticated
rotation owner can stage one separate candidate in the device-only Keychain
account, bound to the transaction ID, verified Mac public key and current
client public key. The policy re-derives the candidate public key from stored
private bytes and refuses same-identity or server-key candidates. Insert-only
storage and readback adopt the winner of a same-binding retry; a different
binding, malformed record, missing winner or changed active identity blocks.

The receipt contains only public identity metadata. Do not encode the private
stage record into QR, App Group, native profile, logs or roster journal.

This is local staging infrastructure only, not an authenticated exchange,
a live rotation, or an activation/recovery protocol. No UI or PacketTunnel
caller uses it. The future rotation owner must authenticate the Mac,
serialize active-identity changes across processes, track dispatch and
terminal daemon fencing, prove the replacement handshake and only then
commit/revoke, with explicit cancellation and crash cleanup of the stage.
Do not enable rotation before these gates are implemented and verified.

## Read-only restart recovery and PSK exclusion

Recovery of an exact transaction re-derives the public candidate from its
stored private key, verifies the canonical record and checks the active
identity before and after reading. An absent or corrupt stage fails closed;
recovery never generates a new candidate or mutates Keychain. The reserved
all-zero transaction UUID is rejected before accessing the store. Both local
entrypoints require the same-server unmarked public profile and no legacy,
committed or staged PSK; PSK-protected rotation is not yet supported. Local
checks alone do not prove native preference binding or atomic exclusion of
other processes. The future authenticated owner must supply those guarantees,
including an exact daemon/handshake receipt and a crash-safe activation and
revocation protocol. No activation path is added.

## Exact candidate recovery and observed readback stability

Post-intent read-only recovery must now supply the exact candidate public key
from the authenticated owner's durable rotation intent. A different valid
candidate with the same server/client/transaction is rejected. Pre-intent
insert interruption can use the existing insert-only stage retry; that path
must not be used after an intent or dispatch has been recorded. Both stage
retry and recovery compare the complete canonical record across observations
and recheck the active identity. X25519 clamping means public key equality
alone is not a byte-for-byte stability check. No candidate private key is
returned, changed, activated or deleted by this policy.

These reads are not a cross-process fence, and candidate public key equality
is not proof of handshake or remote enrollment. The future owner must persist
intent and exact peer/slot evidence under exclusive ownership, bind candidate
handshake evidence to this intent, and prove durable cutover before revoking
the old peer. Lost-device revocation remains separately authenticated.

## Durable pre-dispatch intent (local only)

The separate insert-only device-only Keychain intent account records the exact
transaction, old/server/candidate public keys, trusted roster epoch/revision
and old slot. It contains no private bytes and cannot dispatch or activate.
Recovery requires the owner's independently trusted binding and roster, reads
back the exact canonical intent and verifies the exact staged candidate.
Conflicting winners, disappearance, malformed records and observed drift fail
closed. A present intent blocks pre-intent staging retry and initial PSK
staging. The record is never automatically replaced or deleted.

This is not proof of remote authorization, a durable dispatch phase, or
atomic exclusion. The future authenticated owner must persist/verify the
intent before dispatch, separately record the exact dispatch and handshake
outcome, fence app/extension/daemon writers and old sessions, and recover
ambiguous cross-store transactions without revoking the old peer. No live
caller or activation is added. Signed Keychain acceptance remains #263.

## Ordinary startup containment

The real PacketTunnel startup now checks presence of both rotation stage and
rotation intent, plus pending PSK stage, before DNS, before reading the old
identity, immediately before Rust codec allocation, and after the async
network-settings callback before UDP connect. The presence-only query never
reads staged private bytes; present malformed records and Keychain errors
block ordinary startup. The old identity is not selected when a pending
record is observed. This is intentionally not an atomic process fence: a
record can appear between checks, and an already running tunnel is not
quiesced by this change. The future credential owner must enforce exclusive
app/extension lifetime fencing, quiesce existing sessions, and recover or
clear records only after exact authorized commit. Signed acceptance #263
remains deferred; no live rotation dispatch or activation is introduced.

## Cooperative lifetime exclusion

A single stable App Group lock inode, opened without symlink following and
checked for regular file, owner, mode, link count and matching inode before
and after nonblocking exclusive flock, is retained by ordinary PacketTunnel
startup through codec teardown. Initial PSK stage, rotation stage and intent
persistence acquire the same lock for their synchronous storage operation;
busy or inaccessible lock blocks rather than waiting. Never unlink the
production lock. The descriptor closes on lease destruction/process death;
separate native Mac process and iOS descriptor regressions exercise exclusion.

This is cooperative exclusion among the participating paths, not signed
App Group acceptance, protection against an untrusted group member, or a
complete credential transaction lease. App profile and native preference
writers are not yet covered; candidate handshake/cutover and remote daemon
owner are not implemented. Cancellation of OS I/O is not terminal drain
proof: the real owner must explicitly stop and verify old-session terminal
state before dispatch or credential mutation. Signed #263 remains deferred.

### Remaining Keychain insert paths

Missing-identity creation now acquires the same lease before rechecking the
store, generating or inserting; existing validated identity reads remain
read-only and do not contend. Missing identity with pending credential
records or existing PSK state fails closed instead of minting a replacement.
Enrollment signer-pin installation and receipt claim take the same lease
for their entire synchronous write/readback. Both and the read-only freshness
pin gate exclude a pending rotation intent even when its stage is missing.
The lock remains cooperative; ordinary profile/preferences writers and the
terminal OS session barrier are still separate requirements.


## Native preference writer exclusion

Two stable lock names provide a single acquisition order: preference-write
first, then credential lifetime. Every current Keychain insert holds both
and requires the durable native preference journal to be clear. Ordinary
profile save holds both before checking pending credentials or changing
native/public state. The native callback owner retains the handles across
save, reload and public readback; a UI timeout does not release them before
terminal callback. Manual marker recovery also acquires both. The narrow
legacy and explicit on-demand disable safety writes hold only the preference
lock, so they can disable a live tunnel without changing its peer. They
exclude credential mutation; an ambiguous opt-out retains the durable
marker even after terminal callback releases the descriptor. Process death
releases locks but not the journal, which blocks new credential mutation.

This is cooperative exclusion for existing write paths, not proof of signed
App Group permissions, OS terminal session drain, remote authorization or
full asynchronous credential transaction ownership. Signed #263 remains
deferred. No live credential activation or revocation.


## Retired native shutdown barrier

The transport keeps its credential lifetime lock after logical teardown
when an already submitted network-settings callback or the exact UDP
connection cancellation acknowledgement remains outstanding. Callback
handling settles its own barrier before the epoch guard; stale callbacks
cannot touch the current engine or release another session's descriptor.
The barrier retains the exact connection and itself while retired with
unresolved native work; no timeout releases it. Provider stop completion
is not held hostage by missing callbacks, but cooperating credential writes
and new starts remain blocked in that process until acknowledgement or
process exit. A missing callback may require restarting the extension.
The epoch is invalidated and Rust codec destroyed before retirement.

Native Mac UDP cancellation smoke and iOS real-descriptor unit tests
exercise exact acknowledgement, wrong object, duplicate/late callbacks,
and retention beyond transport ownership. This does NOT prove packetFlow
read completion, remote delivery, route removal, terminal OS VPN status or
signed App Group behavior. The credential owner still requires independent
terminal native stop/readback and signed acceptance #263/#217. No live
credential mutation or activation is introduced.

## Bounded enrollment response stream

The one-shot freshness actor consumes before sending the challenge, reads a four-byte big-endian length in bounded chunks, rejects zero or lengths above 8192 before accumulating payload, reads exactly that payload and requires actual EOF before verifying both signatures and rereading the independently stored pin. Every callback receives the same absolute monotonic deadline; transport failure or cancellation spends the attempt. The trusted adapter must enforce bounded I/O and cancellation itself; an uncooperative suspended callback is not preempted by this actor. No real remote endpoint, client authentication, durable enrollment claim activation, or transport authorization is provided by this component. The Keychain wrapper rechecks local state through the existing freshness pin policy. No live caller until #20/#27 production authorization and transport are implemented.

## Historical enrollment claim evidence recovery

A future authenticated transaction owner can inspect the exact insert-only claim after an interrupted Keychain insert. Recovery requires the independently recovered expected request, transaction, server/client, roster epoch, revision and slot, plus current independently stored signing pin. The persisted pin is not authority. The bounded canonical record is reverified with CryptoKit and read back exactly, with repeated independent pin/local state checks. Both cooperating credential locks and a clear native preference journal are required by the real Keychain wrapper. The result is a distinct historical evidence type, not Verified or Claim, and no insert, delete, reclaim, native profile change or activation is performed. An existing claim remains spent. Current peer liveness, fresh remote roster authorization, independent durable owner intent, exact activation transaction and signed Keychain acceptance remain outstanding. No production caller.
