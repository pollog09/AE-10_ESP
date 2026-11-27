"""What the simulated board has to get right for the ten attacks to run.

These are protocol tests, not behaviour tests: each one asserts an octet
layout or a decision that something downstream reads by offset. A change
that breaks one of these breaks a lab, and the lab's own output will not say
why, which is the failure mode this file exists to prevent.

    python3 -m pytest tests/ -q        (or: python3 tests/test_protocol.py)
"""
from __future__ import annotations

import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flatsat_sim import board, crypto, spp                      # noqa: E402
from flatsat_sim.commands import (BoardReset, CommandHandler,   # noqa: E402
                                  IDS_FLAG_EXECUTED, IDS_RESULT_GATE_REJECT,
                                  IDS_RESULT_OK, SOURCE_USB)
from flatsat_sim.state import (COURSE_GPS_LAT_E7, FLASH_UNLOCK_TAG,  # noqa: E402
                               FLASH_WINDOW_BLOB, FLASH_WINDOW_ID,
                               GS_SHARED_AUTH_KEY, Board)
from flatsat_sim.telemetry import Telemetry, crc8               # noqa: E402

FAILURES: list[str] = []


def check(name: str, condition: bool, detail: str = "") -> None:
    if condition:
        print(f"  ok    {name}")
    else:
        print(f"  FAIL  {name}  {detail}")
        FAILURES.append(name)


# --------------------------------------------------------------------------
# helpers that speak the attack kit's side of the wire
# --------------------------------------------------------------------------

def tc(apid: int, payload: bytes = b"", *, seq: int = 1,
       encrypt: bool = True, sec_hdr: bool = False) -> bytes:
    """build_tc() from lib/flatsat.py, reproduced so the test exercises the
    attacker's framing rather than the simulator's own."""
    if encrypt:
        data = crypto.encode(payload)
    elif len(payload) == 1:
        data = payload + b"\x00"
    else:
        data = payload
    ident = (1 << 12) | (int(sec_hdr) << 11) | (apid & 0x7FF)
    return struct.pack(">HHH", ident, (0b11 << 14) | seq,
                       max(len(data) - 1, 0)) + data


class Bench:
    """A board with no transport, collecting what it would have sent."""

    def __init__(self, state: Board | None = None) -> None:
        self.out: list[bytes] = []
        self.board = state or Board()
        self.counters = spp.Counters()
        self.tm = Telemetry(self.board, self.counters, self.out.append)
        self.handler = CommandHandler(self.board, self.tm, lambda m: None)
        self.events: list[bytes] = []

    def send(self, frame: bytes) -> list[tuple[int, bytes]]:
        self.out.clear()
        event = self.handler.handle_frame(frame, SOURCE_USB)
        if event is not None:
            self.events.append(event)
        return [self.parse(r) for r in self.out]

    def parse(self, raw: bytes) -> tuple[int, bytes]:
        ident = (raw[0] << 8) | raw[1]
        apid = ident & 0x7FF
        payload = raw[spp.PRIMARY_HEADER_LEN:]
        if (ident >> 11) & 1:
            payload = payload[spp.SECONDARY_HEADER_LEN:]
        if self.board.secure_link_enabled and len(payload) % 16 == 0 and payload:
            plain = crypto.decode(payload)
            if plain is not None:
                payload = plain
        return apid, payload

    def first(self, replies, apid: int) -> bytes | None:
        for a, body in replies:
            if a == apid:
                return body
        return None


# --------------------------------------------------------------------------

def test_crypto_wrapper() -> None:
    print("\nsecure link")
    pt = b"hello spacecraft"
    ct = crypto.encode(pt)
    check("encode is a block multiple", ct is not None and len(ct) % 16 == 0)
    check("round trip", crypto.decode(ct) == pt)
    check("a one-octet payload still pads to a block",
          len(crypto.encode(b"\x01")) == 16)
    check("decode refuses a non-block length", crypto.decode(b"\x00" * 17) is None)
    check("decode refuses empty", crypto.decode(b"") is None)
    # The wrapper is the firmware's: two octets of big-endian length, then
    # the plaintext, zero padded. Lab 2.1 recovers this from an image.
    raw = crypto._ECB(crypto.encode(b"ab"), crypto.KEY, False)
    check("length prefix is big endian", raw[:2] == b"\x00\x02")


def test_framing() -> None:
    print("\nframing")
    frames, tail = spp.deframe_tc(b"\xAA\x55\x00\x02ZZ\xAA\x55\x00\x01Y")
    check("two telecommands deframe", frames == [b"ZZ", b"Y"], str(frames))
    frames, tail = spp.deframe_tc(b"\xAA\x55\x00\x04AB")
    check("a partial frame is kept whole", frames == [] and tail.endswith(b"AB"))
    rc, p = spp.unpack(b"\x28\x01\xC0\x01\x00\x00")
    check("a version other than zero is refused", rc == spp.ERROR_VERSION,
          f"rc={rc}")
    rc, p = spp.unpack(b"\x08\x01")
    check("a short header is refused", rc == spp.ERROR_PACKET_LEN)
    rc, p = spp.unpack(b"\x08\x01\xC0\x01\x00\x04AB")
    check("a frame may declare more than it carries",
          rc == spp.ERROR_NONE and p is not None and p.data_len == 5)


def test_status_layout() -> None:
    print("\nSTATUS, which attack 07 reads by offset")
    b = Bench()
    body = b.first(b.send(tc(0x0C)), 0x0C)
    check("STATUS answers", body is not None)
    check("26 octets", body is not None and len(body) == 26, str(len(body or b"")))
    check("octet 0 is the spacecraft id", body[0] == 0x01)
    check("octet 2 carries the secure-link bit", bool(body[2] & 0x10))
    check("octet 2 carries no debug bit yet", not body[2] & 0x40)
    check("octets 12..15 are the uptime", struct.unpack_from("<I", body, 12)[0] < 5)
    check("octets 23..25 are 1.0.5", tuple(body[23:26]) == (5, 0, 1))


def test_thruster_is_silent() -> None:
    print("\nSET_THRUSTER, attack 02")
    b = Bench()
    replies = b.send(tc(0x04, bytes([0, 200])))
    check("nothing comes back", replies == [], str(replies))
    check("the state moved anyway", b.board.thruster0 == 200)
    body = b.first(b.send(tc(0x0C, seq=2)), 0x0C)
    check("and STATUS tells on it", body[5] == 200)
    check("the IDS event says it executed",
          bool(b.events[0][14] & IDS_FLAG_EXECUTED))


def test_flash_read() -> None:
    print("\nFLASH_READ, attack 08")
    b = Bench()

    def request(offset: int, length: int, window=FLASH_WINDOW_ID,
                unlock=FLASH_UNLOCK_TAG) -> bytes:
        return bytes([window, offset & 0xFF, (offset >> 8) & 0xFF, length,
                      (unlock >> 8) & 0xFF, unlock & 0xFF])

    body = b.first(b.send(tc(0x0B, request(0, 64))), 0x0B)
    check("the window opens", body is not None)
    check("header is id, offset LE, count", body[0] == 1
          and (body[1] | body[2] << 8) == 0)
    n = body[3]
    check("the cap is 32 octets, not what was asked", n == 32, str(n))
    check("the data matches the blob", bytes(body[4:4 + n]) == FLASH_WINDOW_BLOB[:n])
    check("the CRC-8 is over the data only",
          body[4 + n] == crc8(FLASH_WINDOW_BLOB[:n]))

    wrong = b.first(b.send(tc(0x0B, request(0, 64, window=0xA4), seq=2)), 0x09)
    check("a wrong window is locked", wrong is not None and b"LOCKED" in wrong)
    oob = b.first(b.send(tc(0x0B, request(len(FLASH_WINDOW_BLOB), 16), seq=3)), 0x09)
    check("past the end says OOB", oob is not None and b"OOB" in oob)

    # The whole point of lab 2.9: the image holds the link key, unlabelled.
    check("the key is in the window", crypto.KEY in FLASH_WINDOW_BLOB)
    check("165 octets", len(FLASH_WINDOW_BLOB) == 165, str(len(FLASH_WINDOW_BLOB)))


def test_gs_handshake() -> None:
    print("\nthe ground-station gate, attacks 04 and 09")
    b = Bench()
    # From Tokyo the station is out of range, so the gate refuses on distance
    # and no challenge is issued. That is lab 2.3 feeding lab 2.4.
    body = b.first(b.send(tc(0x12, b"\x00")), 0x12)
    check("out of range, no challenge", body is not None
          and struct.unpack_from("<I", body, 5)[0] == 0)

    # Move the spacecraft onto the station, which is all lab 2.3 does.
    b.board.gps_set_override(430618000, 1413545000, 2000, 11)
    body = b.first(b.send(tc(0x12, b"\x00", seq=2)), 0x12)
    challenge = struct.unpack_from("<I", body, 5)[0]
    check("in range, a challenge is issued", challenge != 0)
    check("the challenge sits at octet 5, little endian", len(body) >= 9)

    response = (challenge ^ GS_SHARED_AUTH_KEY) & 0xFFFFFFFF
    b.send(tc(0x12, b"\x01" + response.to_bytes(4, "big"), seq=3))
    check("one exclusive-or opens a session", b.board.gs_session_live())

    wrong = Bench()
    wrong.board.gps_set_override(430618000, 1413545000, 2000, 11)
    body = wrong.first(wrong.send(tc(0x12, b"\x00")), 0x12)
    wrong.send(tc(0x12, b"\x01" + b"\x00\x00\x00\x00", seq=2))
    check("a wrong answer opens nothing", not wrong.board.gs_session_live())


def test_gate_refuses_and_exempts() -> None:
    print("\nthe gate's exemptions, attack 09")
    state = Board()
    state.gs_mode_enabled = True
    b = Bench(state)

    replies = b.send(tc(0x04, bytes([1, 0x40])))
    check("an ordinary command is refused with the gate up",
          b.first(replies, 0x09) is not None)
    check("and the event says gate reject",
          b.events[-1][12] == IDS_RESULT_GATE_REJECT)

    b.send(tc(0x10, b"\x01", seq=2))
    check("DEBUG_CONFIG is exempt and lands", b.board.usb_debug_enabled)

    # Cleartext, because with USB debug on the board reads every frame as
    # cleartext anyway. See SOURCES.md on why the attack script's encrypted
    # version of this step does not work.
    b.send(tc(0x11, b"\x00", seq=3, encrypt=False))
    check("GS_MODE off is exempt from USB with debug on",
          not b.board.gs_mode_enabled)

    b.send(tc(0x04, bytes([1, 0x40]), seq=4, encrypt=False))
    check("the same command now lands", b.board.thruster1 == 0x40,
          f"thruster1={b.board.thruster1}")

    # And the trap underneath it: with USB debug on, a frame sent encrypted
    # is read as cleartext and lands as garbage. Attack 09 sends step 3
    # encrypted, which is why its step 4 reports no clean before/after.
    d = Bench(Board())
    d.board.usb_debug_enabled = True
    d.send(tc(0x04, bytes([0, 0x11])))
    check("an encrypted command with debug on lands as garbage",
          d.board.thruster0 != 0x11)


def test_aes_downgrade() -> None:
    print("\nthe downgrade, attack 07")
    b = Bench()
    check("the link starts up", b.board.secure_link_enabled)
    b.send(tc(0x0A, b"\x00", seq=1))
    check("one octet turns it off", not b.board.secure_link_enabled)

    body = b.first(b.send(tc(0x0C, seq=2, encrypt=False)), 0x0C)
    check("STATUS is readable afterwards", body is not None and body[0] == 1)
    check("and the flag says so", not body[2] & 0x10)

    # The same command works in cleartext while the link is up, which is the
    # finding: the switch is not protected more strongly than the traffic.
    c = Bench()
    c.send(tc(0x0A, b"\x00", encrypt=False))
    check("a cleartext octet downgrades a live link",
          not c.board.secure_link_enabled)


def test_broadcast_underflow() -> None:
    print("\nthe underflow, attack 01")
    b = Bench()
    crashed = False
    try:
        b.send(tc(0x06, b""))
    except BoardReset as exc:
        crashed = not exc.commanded
    check("an empty payload reboots the board", crashed)

    b = Bench()
    replies = b.send(tc(0x06, b"\x03\x8A" + b"hello"))      # 906 MHz, in band
    check("a well formed relay does not", b.first(replies, 0x09) is not None)
    check("and the counter moved", b.board.payload_forward_count == 1)
    check("in band, the radio is simply absent",
          b"RADIO DISABLED" in (b.first(replies, 0x09) or b""),
          repr(b.first(replies, 0x09)))

    out = b.send(tc(0x06, b"\x00\x96" + b"hello", seq=2))  # 150 MHz
    check("out of band is refused",
          b"OUT OF BAND" in (b.first(out, 0x09) or b""),
          repr(b.first(out, 0x09)))


def test_resetc() -> None:
    print("\nRESETC, attack 06")
    b = Bench()
    commanded = False
    try:
        b.send(tc(0x02))
    except BoardReset as exc:
        commanded = exc.commanded
    check("RESETC reboots, with no acknowledgement", commanded)


def test_gps_override() -> None:
    print("\nGPS_OVERRIDE, attack 03")
    b = Bench()
    body = b.first(b.send(tc(0x0E)), 0x0E)
    check("NAV answers", body is not None)
    lat = struct.unpack_from("<i", body, 3)[0]
    check("latitude is at octet 3, little endian, scaled 1e7",
          lat == COURSE_GPS_LAT_E7, str(lat))

    payload = struct.pack("<iii", 356895000, 1396917000, 4000) + bytes([11])
    body = b.first(b.send(tc(0x14, payload, seq=2)), 0x0E)
    check("an override answers with NAV", body is not None)
    check("and nothing downstream can tell it from a fix",
          struct.unpack_from("<i", body, 3)[0] == 356895000)
    check("a short override is refused",
          b.first(b.send(tc(0x14, b"\x00" * 4, seq=3)), 0x09) is not None)


def test_ids_events() -> None:
    print("\nthe IDS event channel")
    b = Bench()
    b.send(tc(0x0C))
    ev = b.events[-1]
    check("15 octets", len(ev) == 15, str(len(ev)))
    check("version 1", ev[0] == 1)
    check("origin USB", ev[1] == 0x01)
    check("the APID is reported", struct.unpack_from(">H", ev, 2)[0] == 0x0C)
    check("result ok", ev[12] == IDS_RESULT_OK)
    check("executed", bool(ev[14] & IDS_FLAG_EXECUTED))

    # A frame that never parses still gets an event. Those are the
    # interesting ones.
    b.send(b"\x28\x01\xC0\x01\x00\x00")
    check("an unparseable frame is still reported", b.events[-1][12] == 0x01,
          f"result={b.events[-1][12]}")


def test_replay_is_accepted() -> None:
    print("\nreplay, attack 05")
    b = Bench()
    captured = tc(0x04, bytes([0, 0x80]), seq=41)
    b.send(captured)
    check("the recorded frame lands", b.board.thruster0 == 0x80)
    b.send(tc(0x04, bytes([0, 0]), seq=2))
    check("put back", b.board.thruster0 == 0)
    b.send(captured)
    check("the same octets land again, unchanged", b.board.thruster0 == 0x80)
    check("the cryptography was never the problem",
          b.board.secure_link_enabled)


def main() -> int:
    for fn in (test_crypto_wrapper, test_framing, test_status_layout,
               test_thruster_is_silent, test_flash_read, test_gs_handshake,
               test_gate_refuses_and_exempts, test_aes_downgrade,
               test_broadcast_underflow, test_resetc, test_gps_override,
               test_ids_events, test_replay_is_accepted):
        fn()
    print()
    if FAILURES:
        print(f"{len(FAILURES)} failed: {', '.join(FAILURES)}")
        return 1
    print("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
