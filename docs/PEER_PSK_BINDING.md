# Peer-bound optional WireGuard PSK (#21)

The transport previously used one global optional Keychain PSK for any
selected server. It now selects only a canonical versioned device-local
record bound to the exact server public key and the public key derived
from the same private identity that will enter the Rust BoringTun codec.

No secret is written to QR, public profile, App Group, roster or logs.
A malformed, mismatched or explicit zero PSK stops startup. A present
legacy global PSK also stops startup, rather than silently reusing it or
downgrading to a no-PSK handshake. No automatic migration or deletion is
performed: the existing secret may belong to an unknown peer. Devices
without any PSK record retain optional no-PSK WireGuard operation.

This is selection safety, not provisioning. No app writer is added.
The authenticated channel, bilateral staged commit, explicit migration,
required-PSK marker bound to the committed profile, recovery and actual
mismatch/handshake acceptance are still #21. In particular absence of
both records is not proof that a previously provisioned PSK was never
deleted; a required-PSK marker is necessary before enabling provisioning.

## Required-PSK profile binding (next #21 slice)

Preserve the existing four-field V2 public digest for unmarked profiles. A
committed PSK transaction must use V3, including the public transaction UUID
and exact client public key. Native metadata version and digest must match
before startup, after native save and on private chat checks. The PSK record
format is now version 2 (same reserved Keychain account), bound to the same
server/client/transaction; version 1 is deliberately not auto-migrated. A
missing required secret, unmarked existing record, mismatch or legacy global
secret blocks startup. No provisioning writer has been added. Ordinary QR
or settings saves cannot introduce, remove or change a protected marker,
including when native V3 exists but the App Group profile is missing. Only
verified same-marker settings changes are allowed. Authenticated recovery and
bilateral commit still required; no provisioning enabled. If an actor can
rewrite both trusted stores or delete the VPN configuration and all metadata,
this local binding is not an anti-tamper root of trust.

## Initial local staging (no activation)

A future authenticated provisioning owner can stage an exact server/client/
transaction/secret in a separate insert-only device-only Keychain account.
The active identity and existing unmarked public profile must match; a missing
or protected profile, legacy or committed PSK, or pending identity rotation
blocks initial staging. The future owner must separately verify native binding. Retry accepts only byte-identical canonical
records and requires persisted readback; conflicting or missing winners fail.
Only a public receipt is returned. The stage is never read by the transport,
and no UI or PacketTunnel caller, committed secret writer, secret deletion,
profile activation or network exchange is added. The future authenticated
owner must serialize this with identity and profile changes, recover an
ambiguous pending stage, and prove both endpoints before enabling a commit.
A local readback is not remote authorization or evidence of a handshake.

## Pending-stage startup containment and exact read-only recovery

An unresolved initial PSK stage blocks new BoringTun codec selection even
when the committed record and public marker are absent. The transport queries
only stage presence, never its secret bytes, before and after selection. A
present malformed stage also blocks; Keychain read errors fail closed. This
is a startup gate, not an atomic cross-process fence or a mechanism to stop
an already running tunnel. The future authenticated provisioning owner must
fence startup, existing sessions and all writers before staging or committing.

Read-only recovery requires the authenticated owner to already know the exact
secret from a protected transcript; it checks the exact canonical record and
local prerequisites twice, returns only the public receipt, and never writes,
activates, or deletes a stage. Missing, changed or conflicting stages fail
closed. Recovery of later commit phases, secure transcript persistence,
bilateral commit, and the authenticated channel remain outstanding under #21.

## Confidential initial provisioning envelope (independent protocol slice)

CryptoKit HKDF-SHA256 and ChaChaPoly protect one 32-byte nonzero PSK in a
fixed 60-byte encrypted envelope. The domain-separated associated data
binds the exact transaction UUID, server/client public keys and fresh 32-byte
challenge. The trusted owner must supply a fresh independently authenticated
256-bit channel exporter bound to both endpoints and this attempt; a public
QR, WireGuard identity key, PSK or unauthenticated DH is not an exporter.
Each role is one-shot, including malformed, expired or failed storage attempts.
The recipient passes plaintext only to the synchronous trusted stage closure
and checks the exact public receipt; no network plaintext, logging, profile
activation, commit or secret deletion is added. A successful local stage is
not remote proof. Deadline/cancellation after staging is ambiguous and must
be recovered by the real owner. In-memory state is not durable anti-replay;
actual authenticated channel establishment, unique attempt issuance and
bilateral durable commit/fencing remain #21. Do not wire into production
until those guarantees exist. Signed acceptance remains #263.


## Signed Mac installation evidence (historical only)

An independent expected context binds the server/client, transaction,
daemon generation, roster epoch/revision and a 32-byte nonzero challenge.
A canonical signed assertion is checked against the device-only Ed25519
pin and a domain-separated HKDF/HMAC proof of the exact locally staged
PSK. The assertion and proof are confidential control-plane data. A
valid signer and wrong PSK proof are insufficient. The iOS adapter
persists one device-only evidence record under both credential mutation
leases and rereads the exact stage, pin and record. Duplicate/ambiguous
inserts are recovery-only; the historical evidence type is not a commit
capability. Evidence presence blocks ordinary startup even if the
staging record is missing. No committed secret or profile is written.
The Mac must still implement actual fenced daemon installation/readback,
authenticated issuer and independent expectation issuance, and both
endpoints must implement durable commit and crash recovery. A signature
and PSK proof are not proof of current daemon state.

Before accepting an assertion, the independent authenticated owner must reserve the exact expected installation context in a separate device-only Keychain record. It binds the pinned signer and canonical stage through a distinct HKDF/HMAC domain. Both evidence persistence and read-only recovery require this exact intent under the same lease. An orphan intent also blocks startup and fresh staging. No network dispatch or activation authority is returned; an ambiguous reservation remains recovery-only.
