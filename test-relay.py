#!/usr/bin/env python3
"""
Quick SwiftTunnel V3 Relay connectivity smoke test.

Authenticates (if --ticket/--ticket-file is provided) and sends control-plane
0xA3 ping frames, failing with exit code 1 unless a matching 0xA4 pong arrives.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import socket
import struct
import sys
import time
from typing import Optional

SESSION_ID_LEN = 8
AUTH_HELLO_FRAME_TYPE = 0xA1
AUTH_ACK_FRAME_TYPE = 0xA2
PING_FRAME_TYPE = 0xA3
PONG_FRAME_TYPE = 0xA4

AUTH_ACK_LABELS = {
    0: "ok",
    1: "bad_format",
    2: "bad_signature",
    3: "expired",
    4: "sid_mismatch",
    5: "server_mismatch",
    6: "auth_disabled",
    7: "replay",
    8: "owner_mismatch",
    9: "reauth_required",
}


def session_id_from_ticket(ticket: Optional[str]) -> bytes:
    if not ticket:
        return os.urandom(SESSION_ID_LEN)
    payload_b64 = ticket.split(".", 1)[0]
    padded = payload_b64 + "=" * (-len(payload_b64) % 4)
    claims = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    sid_hex = claims["sid"]
    if not isinstance(sid_hex, str) or len(sid_hex) != SESSION_ID_LEN * 2:
        raise ValueError("invalid `sid` claim in ticket")
    return bytes.fromhex(sid_hex)


def test_relay(relay_host: str, relay_port: int, ticket: Optional[str], timeout_s: float) -> bool:
    session_id = session_id_from_ticket(ticket)
    print(f"Testing SwiftTunnel Relay at {relay_host}:{relay_port} (session={session_id.hex()})")

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout_s)
        sock.connect((relay_host, relay_port))

        if ticket:
            token_bytes = ticket.encode("utf-8")
            hello = (
                session_id
                + bytes([AUTH_HELLO_FRAME_TYPE])
                + struct.pack("!H", len(token_bytes))
                + token_bytes
            )
            sock.send(hello)
            try:
                ack = sock.recv(2048)
            except socket.timeout:
                print("FAIL: timed out waiting for auth ack (0xA2)")
                return False
            if len(ack) < SESSION_ID_LEN + 2 or ack[:SESSION_ID_LEN] != session_id or ack[SESSION_ID_LEN] != AUTH_ACK_FRAME_TYPE:
                print(f"FAIL: unexpected auth response ({len(ack)} bytes)")
                return False
            status = ack[SESSION_ID_LEN + 1]
            label = AUTH_ACK_LABELS.get(status, f"unknown_{status}")
            if status != 0:
                print(f"FAIL: auth rejected (status={status} {label})")
                return False
            print("OK: auth accepted")

        seq = 1
        client_ts_ms = time.monotonic_ns() // 1_000_000
        ping = session_id + bytes([PING_FRAME_TYPE]) + struct.pack("!IQ", seq, client_ts_ms)
        t0 = time.monotonic()
        sock.send(ping)

        try:
            resp = sock.recv(2048)
        except socket.timeout:
            print("FAIL: timed out waiting for pong (0xA4)")
            if not ticket:
                print("Hint: auth-required relays drop unauthenticated pings; pass --ticket or --ticket-file.")
            return False

        rtt_ms = (time.monotonic() - t0) * 1000.0
        if (
            len(resp) < SESSION_ID_LEN + 21
            or resp[:SESSION_ID_LEN] != session_id
            or resp[SESSION_ID_LEN] != PONG_FRAME_TYPE
        ):
            print(f"FAIL: unexpected frame ({len(resp)} bytes)")
            return False

        ret_seq, ret_ts = struct.unpack("!IQ", resp[SESSION_ID_LEN + 1 : SESSION_ID_LEN + 13])
        if ret_seq != seq or ret_ts != client_ts_ms:
            print("FAIL: pong sequence/timestamp mismatch")
            return False

        print(f"PASS: received valid pong (RTT={rtt_ms:.2f} ms)")
        return True


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Smoke-test a SwiftTunnel V3 Relay server.")
    parser.add_argument("host", help="Relay hostname or IP")
    parser.add_argument("port", nargs="?", type=int, default=51821, help="Relay UDP port (default: 51821)")
    parser.add_argument("--ticket", default=None, help="Signed relay ticket")
    parser.add_argument("--ticket-file", default=None, help="File containing a signed relay ticket")
    parser.add_argument("--timeout", type=float, default=3.0, help="Receive timeout in seconds")
    args = parser.parse_args(argv)

    if args.ticket and args.ticket_file:
        parser.error("use either --ticket or --ticket-file, not both")
    ticket = args.ticket.strip() if args.ticket else None
    if args.ticket_file:
        with open(args.ticket_file, "r", encoding="utf-8") as fh:
            ticket = fh.read().strip()

    return 0 if test_relay(args.host, args.port, ticket, args.timeout) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
