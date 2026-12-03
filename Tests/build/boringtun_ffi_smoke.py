#!/usr/bin/env python3
"""Real host C-ABI smoke for the pinned BoringTun Rust protocol engine.

Two ephemeral test peers perform a handshake and encrypted IPv4 exchange.
This is NOT an iPhone PacketTunnel, an Apple signing check or a liveness soak.
"""
import base64
import ctypes
import sys


MAX_PACKET = 65_600
DONE, NETWORK, ERROR, IPV4, IPV6 = 0, 1, 2, 4, 6


class Result(ctypes.Structure):
    _fields_ = [("op", ctypes.c_int), ("size", ctypes.c_size_t)]


class Key(ctypes.Structure):
    _fields_ = [("key", ctypes.c_uint8 * 32)]


def check_action(result, buf):
    if result.op == ERROR:
        raise AssertionError(f"BoringTun protocol error code {result.size}")
    if result.op not in (DONE, NETWORK, IPV4, IPV6):
        raise AssertionError(f"Unknown FFI result operation: {result.op}")
    if result.op != DONE and not (0 < result.size <= MAX_PACKET):
        raise AssertionError(f"Invalid FFI output buffer size {result.size}")
    return result.op, bytes(buf.raw[:result.size]) if result.op != DONE else b""


def handshake_roundtrip(lib):
    lib.x25519_public_key.argtypes = [Key]
    lib.x25519_public_key.restype = Key
    lib.new_tunnel.argtypes = [
        ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
        ctypes.c_uint16, ctypes.c_uint32
    ]
    lib.new_tunnel.restype = ctypes.c_void_p
    lib.tunnel_free.argtypes = [ctypes.c_void_p]
    lib.tunnel_free.restype = None
    lib.wireguard_force_handshake.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32
    ]
    lib.wireguard_force_handshake.restype = Result
    for name in ("wireguard_read", "wireguard_write"):
        function = getattr(lib, name)
        function.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32
        ]
        function.restype = Result

    # Fixed *non-production* test vectors; never use these in actual VPN keys.
    client_private = bytes(range(1, 33))
    server_private = bytes(range(33, 65))
    client_public = bytes(
        lib.x25519_public_key(Key((ctypes.c_uint8 * 32)(*client_private))).key
    )
    server_public = bytes(
        lib.x25519_public_key(Key((ctypes.c_uint8 * 32)(*server_private))).key
    )
    client = lib.new_tunnel(
        base64.b64encode(client_private),
        base64.b64encode(server_public),
        None, 25, 1
    )
    server = lib.new_tunnel(
        base64.b64encode(server_private),
        base64.b64encode(client_public),
        None, 25, 2
    )
    assert client is not None and server is not None, "Failed to create test peers"

    def initiate(tunnel):
        dst = ctypes.create_string_buffer(MAX_PACKET)
        result = lib.wireguard_force_handshake(tunnel, dst, MAX_PACKET)
        return check_action(result, dst)

    def exchange(tunnel, input_datagram):
        src = ctypes.create_string_buffer(input_datagram, max(1, len(input_datagram)))
        dst = ctypes.create_string_buffer(MAX_PACKET)
        result = lib.wireguard_read(tunnel, src, len(input_datagram), dst, MAX_PACKET)
        return check_action(result, dst)

    def send_ip(tunnel, input_packet):
        src = ctypes.create_string_buffer(input_packet, len(input_packet))
        dst = ctypes.create_string_buffer(MAX_PACKET)
        result = lib.wireguard_write(tunnel, src, len(input_packet), dst, MAX_PACKET)
        return check_action(result, dst)

    try:
        op, initiation = initiate(client)
        assert op == NETWORK, f"Expected handshake initiation, got op={op}"
        # A pending handshake queues writes instead of producing data.
        queued = [
            bytes.fromhex("4500001400020000401100000a0800020a080001"),
            bytes.fromhex("4500001400030000401100000a0800020a080001"),
        ]
        for packet in queued:
            op, _ = send_ip(client, packet)
            assert op == DONE, f"Expected queued pre-handshake write, got {op}"
        op, response = exchange(server, initiation)
        assert op == NETWORK, f"Expected handshake response, got op={op}"
        op, confirm = exchange(client, response)
        assert op in (DONE, NETWORK), f"Unexpected handshake confirmation {op}"
        if op == NETWORK:
            back_op, _ = exchange(server, confirm)
            assert back_op in (DONE, NETWORK), f"Unexpected peer confirmation {back_op}"

        # The upstream continuation contract requires empty-input reads
        # after NETWORK. The buffer pointer remains nonnull even at size 0.
        for expected in queued:
            op, encrypted = exchange(client, b"")
            assert op == NETWORK, f"Expected queued network output, got {op}"
            op, recovered = exchange(server, encrypted)
            assert op == IPV4 and recovered == expected, "Queued IPv4 mismatch"
        op, remaining = exchange(client, b"")
        assert op == DONE and not remaining, "Drain did not terminate"

        # Minimal illustrative IPv4 datagram; this is NOT an internet packet test.
        ipv4 = bytes.fromhex("4500001400010000401100000a0800020a080001")
        op, encrypted = send_ip(client, ipv4)
        assert op == NETWORK, f"Expected encrypted data, got op={op}"
        op, recovered = exchange(server, encrypted)
        assert op == IPV4, f"Expected decrypted IPv4 packet, got op={op}"
        assert recovered == ipv4, "WireGuard decrypted payload differs from input"

        op, encrypted = send_ip(server, ipv4)
        assert op == NETWORK, f"Expected reverse encrypted data, got op={op}"
        op, recovered = exchange(client, encrypted)
        assert op == IPV4 and recovered == ipv4, "Reverse WireGuard packet mismatch"
        print("BoringTun C ABI: test peer handshake, queued packet drain and bidirectional IPv4 OK")
    finally:
        lib.tunnel_free(client)
        lib.tunnel_free(server)



def credential_isolation_roundtrip(lib):
    """Real BoringTun FFI matrix: old vs candidate identity, PSK mismatch,
    and old-peer retention. Test vectors only; no production network I/O."""
    # handshake_roundtrip has initialized all C function signatures.
    # Use distinct ephemeral engine handles, not an already-connected codec.
    def public(secret):
        return bytes(lib.x25519_public_key(Key((ctypes.c_uint8 * 32)(*secret))).key)

    handles = []
    def make(secret, remote, psk=None):
        handle = lib.new_tunnel(base64.b64encode(secret), base64.b64encode(remote),
                                None if psk is None else base64.b64encode(psk),
                                0, 100 + len(handles))
        assert handle, "Could not allocate isolated test engine"
        handles.append(handle)
        return handle

    def call(tunnel, data=None, write=False):
        dst = ctypes.create_string_buffer(MAX_PACKET)
        if data is None:
            result = lib.wireguard_force_handshake(tunnel, dst, MAX_PACKET)
        else:
            src = ctypes.create_string_buffer(data, max(1, len(data)))
            function = lib.wireguard_write if write else lib.wireguard_read
            result = function(tunnel, src, len(data), dst, MAX_PACKET)
        # Negative cases intentionally permit protocol ERROR; no error
        # code is interpreted as a buffer length.
        if result.op == ERROR:
            return ERROR, b""
        return check_action(result, dst)

    def kind(packet):
        return int.from_bytes(packet[:4], "little") if len(packet) >= 4 else None

    def initiation(tunnel):
        op, packet = call(tunnel)
        assert op == NETWORK and kind(packet) == 1, "Missing initiation"
        return packet

    def response(tunnel, packet):
        op, reply = call(tunnel, packet)
        assert op == NETWORK and kind(reply) == 2, "Missing handshake response"
        return reply

    def complete(client, server, reply):
        op, packet = call(client, reply)
        assert op in (DONE, NETWORK), "Expected authenticated handshake"
        if op == NETWORK:
            assert kind(packet) == 4, "Unexpected handshake confirmation"
            op, _ = call(server, packet)
            assert op in (DONE, NETWORK), "Confirmation rejected"

    def exchange_ip(client, server, slot):
        packet = bytes.fromhex("450000140001000040110000") + bytes([10, 8, 0, slot, 10, 8, 0, 1])
        op, encrypted = call(client, packet, write=True)
        assert op == NETWORK and kind(encrypted) == 4, "No authenticated transport packet"
        op, recovered = call(server, encrypted)
        assert op == IPV4 and recovered == packet, "Exact peer payload mismatch"
        return encrypted

    old_secret = bytes(range(1, 33))
    server_secret = bytes(range(33, 65))
    candidate_secret = bytes(range(65, 97))
    old_key, candidate_key, server_key = map(public, (old_secret, candidate_secret, server_secret))
    assert len({old_key, candidate_key, server_key}) == 3
    try:
        old_client = make(old_secret, server_key)
        old_peer = make(server_secret, old_key)
        candidate = make(candidate_secret, server_key)
        candidate_peer = make(server_secret, candidate_key)

        old_reply = response(old_peer, initiation(old_client))
        candidate_init = initiation(candidate)
        # The candidate's initiation cannot authenticate as the old identity.
        op, wrong_reply = call(old_peer, candidate_init)
        assert op not in (IPV4, IPV6) and not (op == NETWORK and kind(wrong_reply) == 2)
        # A valid response for the old identity cannot establish a candidate
        # session; a write before the proper response cannot yield type 4.
        op, wrong_confirmation = call(candidate, old_reply)
        assert op not in (IPV4, IPV6) and not (op == NETWORK and kind(wrong_confirmation) == 4)
        # Use the exact original candidate initiation after the wrong reply.
        complete(candidate, candidate_peer, response(candidate_peer, candidate_init))
        complete(old_client, old_peer, old_reply)
        old_ciphertext = exchange_ip(old_client, old_peer, 2)
        exchange_ip(candidate, candidate_peer, 3)
        # Neither an old transport datagram nor a replay may be accepted
        # as authenticated candidate traffic by the candidate-bound engine.
        op, _ = call(candidate_peer, old_ciphertext)
        assert op not in (IPV4, IPV6), "Old ciphertext accepted as candidate traffic"
        exchange_ip(old_client, old_peer, 2)  # still usable, not revoked
        exchange_ip(candidate, candidate_peer, 3)

        # Actual PSK mismatch: the server can produce a handshake response,
        # but the initiator must not establish authenticated transport.
        for client_psk, peer_psk in [(bytes([7]) * 32, bytes([8]) * 32),
                                     (bytes([7]) * 32, None),
                                     (None, bytes([7]) * 32)]:
            c = make(candidate_secret, server_key, client_psk)
            peer = make(server_secret, candidate_key, peer_psk)
            reply = response(peer, initiation(c))
            op, packet = call(c, reply)
            assert op not in (IPV4, IPV6) and not (op == NETWORK and kind(packet) == 4), "Mismatched PSK authenticated"
            op, packet = call(c, bytes.fromhex("4500001400010000401100000a0800030a080001"), write=True)
            assert op not in (IPV4, IPV6) and not (op == NETWORK and kind(packet) == 4), "Mismatched PSK produced transport data"

        # Positive control proves the same candidate succeeds with exact PSK.
        psk = bytes([7]) * 32
        c = make(candidate_secret, server_key, psk)
        peer = make(server_secret, candidate_key, psk)
        complete(c, peer, response(peer, initiation(c)))
        exchange_ip(c, peer, 3)
        print("BoringTun credential isolation: old/candidate separation, old retention, exact PSK and 3 mismatch cases OK")
    finally:
        for handle in reversed(handles):
            lib.tunnel_free(handle)

if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: boringtun_ffi_smoke.py PATH_TO_LIBBORINGTUN_SO")
    library = ctypes.CDLL(sys.argv[1])
    handshake_roundtrip(library)
    credential_isolation_roundtrip(library)
