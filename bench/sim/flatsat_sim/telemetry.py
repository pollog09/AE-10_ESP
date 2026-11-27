"""Every telemetry packet the firmware builds, with its layout preserved.

Each function here is a port of a telemetrySPPTransmit* in worker.cpp, and
the octet order matters more than it looks: the attack kit, the IDS and
PWNSAT-C3 each reach into these payloads by offset. Lab 2.4 reads the
challenge at octet 5 of a GS_ACCESS reply, lab 2.6 reads the secure-link bit
at octet 2 of a STATUS, and lab 2.7 reads a four-octet header in front of
every flash chunk. Move a field and a lab stops teaching.
"""
from __future__ import annotations

import math
import struct
import time

from . import FIRMWARE_MAJOR, FIRMWARE_MINOR, FIRMWARE_PATCH, crypto, spp
from ._image_data import IMAGE_DATA
from .state import (FLASH_READ_MAX_BYTES, FLASH_WINDOW_BLOB, GS_STATION_LAT_E7,
                    GS_STATION_LON_E7, GS_STATION_RADIUS_M, SPACECRAFT_ID, Board)

# APID TM, mission.h
TM_PING = 0x01
TM_RESETC = 0x02
TM_SEND_FW = 0x03
TM_SET_THRUSTER = 0x04
TM_SET_BEACON_RATE = 0x05
TM_BROADCAST_MSG = 0x06
TM_FLASH = 0x07
TM_SEND_TM = 0x08
TM_ERROR = 0x09
TM_AES_CONFIG = 0x0A
TM_FLASH_READ = 0x0B
TM_STATUS = 0x0C
TM_MISSION_MODE = 0x0D
TM_NAV = 0x0E
TM_PAYLOAD_STATUS = 0x0F
TM_DEBUG_CONFIG = 0x10
TM_GS_MODE = 0x11
TM_GS_ACCESS = 0x12
TM_GS_STATUS = 0x13
TM_GPS_OVERRIDE = 0x14
TM_IDS_EVENT = 0x20


def crc8(data: bytes) -> int:
    """crc8_compute(), polynomial 0x07, no reflection, zero seed."""
    crc = 0
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = ((crc << 1) ^ 0x07) & 0xFF if crc & 0x80 else (crc << 1) & 0xFF
    return crc


def _fixed(value: float) -> bytes:
    """float_to_fixed(v, 100) packed little endian, the way every sensor
    field in this firmware is packed. Truncates toward zero, like the cast."""
    v = int(value * 100.0)
    v = max(-32768, min(32767, v))
    return struct.pack("<h", v)


class Sensors:
    """The parts that are not fitted, answering as if they were.

    Values drift rather than jump. That is not cosmetic: the IDS has a
    position-jump rule and a nominal capture has to produce zero alerts, so
    a simulator that emitted noise would teach the room that the sensor
    cries wolf.
    """

    def __init__(self, board: Board) -> None:
        self._board = board

    def accelerometer(self) -> tuple[float, float, float, float]:
        t = self._board.millis() / 1000.0
        x = 0.02 * math.sin(t / 11.0)
        y = 0.02 * math.cos(t / 13.0)
        z = 1.0 + 0.01 * math.sin(t / 7.0)      # one g, board flat
        temp = 24.0 + 0.5 * math.sin(t / 60.0)
        return x, y, z, temp

    def bme(self) -> tuple[float, float, float, float]:
        t = self._board.millis() / 1000.0
        temp = 23.5 + 0.4 * math.sin(t / 90.0)
        press = 1008.0 + 0.6 * math.sin(t / 120.0)
        alt = 44330.0 * (1.0 - (press / 1013.25) ** 0.1903)
        hum = 46.0 + 2.0 * math.sin(t / 150.0)
        return temp, press, alt, hum


class Telemetry:
    """Builds and emits. `emit` is handed in so the same code serves the
    pseudo-terminal, a test that collects frames, and the console log."""

    def __init__(self, board: Board, counters: spp.Counters, emit) -> None:
        self.board = board
        self.counters = counters
        self._emit = emit
        self.sensors = Sensors(board)
        #: worker.cpp:1113. Set by every refusal inside a handler, read once
        #: per received frame by the IDS event. A handler that refuses
        #: silently would be a bug, and this is what would catch it.
        self.handler_refused = False

    # ------------------------------------------------------------ plumbing

    def _send(self, apid: int, data: bytes, *, force_cleartext: bool = False,
              sec_hdr_counter: int | None = None,
              group_flag: int = spp.GROUP_UNSEGMENTED) -> None:
        """telemetrySPPBuildPacketEx() then dispatchTelemetryPacket().

        The bypass is worker.cpp:707 and it is the trap the whole bench
        trips over: with USB debug on, the downlink is cleartext no matter
        what the secure link says, so a before-and-after comparison of the
        hexdump shows nothing while the exploit is in fact working. The
        flag in STATUS is the honest test, not the readability.
        """
        payload = data
        bypass = self.board.usb_debug_enabled or force_cleartext
        if self.board.secure_link_enabled and not bypass:
            enc = crypto.encode(data)
            if enc is None:
                return
            payload = enc
        rc, raw = spp.build_tm(self.counters, apid, payload,
                               sec_hdr_counter=sec_hdr_counter,
                               flag=group_flag)
        if rc != spp.ERROR_NONE:
            return
        self._emit(raw)

    # ------------------------------------------------------------- packets

    def ping_ack(self) -> None:
        self._send(TM_PING, bytes([SPACECRAFT_ID, 0x41, 0x43, 0x4B, 0x00]))

    def ping_ack_secured(self, counter: int) -> None:
        """Always cleartext: the secondary-header pilot implements the CCSDS
        structure only, with no crypto semantics, so it stays independent of
        the secure link rather than half-wiring itself into a decrypt path
        that has no concept of a header offset."""
        self._send(TM_PING, bytes([SPACECRAFT_ID, 0x41, 0x43, 0x4B, 0x00]),
                   force_cleartext=True, sec_hdr_counter=counter)

    def ping_sync(self) -> None:
        self._send(TM_PING, bytes([SPACECRAFT_ID, 0x50, 0x77, 0x6E, 0x73,
                                   0x61, 0x74, 0x00]))

    def beacon(self) -> None:
        self._send(TM_PING, bytes([SPACECRAFT_ID, 0x42, 0x65, 0x61, 0x63,
                                   0x6F, 0x6E, 0x00]))

    def idle(self) -> None:
        self._send(spp.APID_IDLE,
                   bytes([0x48, 0x61, 0x63, 0x6B, 0x54, 0x68, 0x65,
                          0x57, 0x6F, 0x72, 0x6C, 0x64, 0x21, 0x00]))

    def version(self) -> None:
        self._send(TM_SEND_FW, bytes([SPACECRAFT_ID, FIRMWARE_PATCH,
                                      FIRMWARE_MINOR, FIRMWARE_MAJOR, 0x00]))

    def error(self, message: str) -> None:
        self.handler_refused = True
        body = message.encode("ascii", "replace")[:199] + b"\x00"
        self._send(TM_ERROR, body)

    def aes_status(self) -> None:
        self._send(TM_AES_CONFIG,
                   bytes([SPACECRAFT_ID, 1 if self.board.secure_link_enabled else 0, 0]))

    def debug_status(self) -> None:
        """Cleartext on purpose, worker.cpp:1154. A reply about the debug
        flag that could only be read by somebody who already knows the link
        state would be useless when the link state is what is in doubt."""
        b = self.board
        self._send(TM_DEBUG_CONFIG,
                   bytes([SPACECRAFT_ID,
                          1 if b.usb_debug_enabled else 0,
                          1 if b.secure_link_enabled else 0,
                          0x01]),
                   force_cleartext=True)

    def sensor_frame(self) -> None:
        b = self.board
        x, y, z, t = self.sensors.accelerometer()
        tm, p, alt, hum = self.sensors.bme()
        body = bytes([SPACECRAFT_ID])
        for v in (x, y, z, t, tm, p, alt, hum):
            body += _fixed(v)
        body += bytes([b.thruster0, b.thruster1, 0x00])
        self._send(TM_SEND_TM, body)

    def mission_status(self) -> None:
        """26 octets. Octet 2 is the flag byte lab 2.6 reads."""
        b = self.board
        nav = b.gps_read()
        body = bytes([
            SPACECRAFT_ID,
            b.mode,
            b.mission_status_flags(),
            nav.status_byte(),
            (b.beacon_interval_ms // 1000) & 0xFF,
            b.thruster0,
            b.thruster1,
            nav.satellites,
        ])
        body += struct.pack("<HHI", b.payload_forward_count & 0xFFFF,
                            b.last_payload_frequency & 0xFFFF,
                            b.uptime_s() & 0xFFFFFFFF)
        body += bytes([nav.utc_hour, nav.utc_minute, nav.utc_second,
                       nav.utc_day, nav.utc_month])
        body += struct.pack("<H", nav.utc_year)
        body += bytes([FIRMWARE_PATCH, FIRMWARE_MINOR, FIRMWARE_MAJOR])
        self._send(TM_STATUS, body)

    def mission_mode(self) -> None:
        b = self.board
        self._send(TM_MISSION_MODE,
                   bytes([SPACECRAFT_ID, b.mode,
                          1 if b.payload_armed else 0,
                          b.mission_status_flags()]))

    def payload_status(self) -> None:
        b = self.board
        body = bytes([SPACECRAFT_ID, b.mode,
                      1 if b.payload_armed else 0,
                      1 if b.secure_link_enabled else 0])
        body += struct.pack("<HH", b.last_payload_frequency & 0xFFFF,
                            b.payload_forward_count & 0xFFFF)
        body += bytes([b.last_payload_length & 0xFF, 0x00])
        self._send(TM_PAYLOAD_STATUS, body)

    def nav_snapshot(self) -> None:
        """Latitude at octet 3, longitude at 7, scaled by 1e7, little endian.
        The IDS position-jump rule reads exactly those offsets."""
        b = self.board
        nav = b.gps_read()
        x, y, z, t = self.sensors.accelerometer()
        body = bytes([SPACECRAFT_ID, nav.status_byte(), nav.satellites])
        body += struct.pack("<iii", nav.latitude_e7, nav.longitude_e7,
                            nav.altitude_cm)
        body += bytes([nav.utc_hour, nav.utc_minute, nav.utc_second,
                       nav.utc_day, nav.utc_month])
        body += struct.pack("<H", nav.utc_year)
        for v in (x, y, z, t):
            body += _fixed(v)
        self._send(TM_NAV, body)

    def gs_mode_status(self, requested_mode: int) -> None:
        b = self.board
        nav = b.gps_read()
        body = bytes([SPACECRAFT_ID, requested_mode,
                      1 if b.gs_mode_enabled else 0,
                      b.gs_status_byte(nav), nav.status_byte()])
        body += struct.pack("<HH", b.gs_session_remaining_s() & 0xFFFF,
                            b.gs_handshake_remaining_s() & 0xFFFF)
        self._send(TM_GS_MODE, body)

    def gs_access_status(self, phase: int, auth_state: int) -> None:
        """The challenge sits at octet 5, little endian, behind the
        spacecraft id, the phase, the auth state and two status octets.
        Reading it from octet 1 big endian answers a number the board never
        issued, which is how lab 2.4 failed before 7 Nov 2026."""
        b = self.board
        nav = b.gps_read()
        body = bytes([SPACECRAFT_ID, phase & 0xFF, auth_state & 0xFF,
                      b.gs_status_byte(nav), nav.status_byte()])
        body += struct.pack("<IHH", b.gs_challenge & 0xFFFFFFFF,
                            b.gs_session_remaining_s() & 0xFFFF,
                            b.gs_handshake_remaining_s() & 0xFFFF)
        self._send(TM_GS_ACCESS, body)

    def gs_status(self) -> None:
        b = self.board
        nav = b.gps_read()
        body = bytes([SPACECRAFT_ID, b.gs_status_byte(nav), nav.status_byte()])
        body += struct.pack("<HH", b.gs_distance_report(nav),
                            b.gs_session_remaining_s() & 0xFFFF)
        body += struct.pack("<IH", b.gs_challenge & 0xFFFFFFFF,
                            b.gs_handshake_remaining_s() & 0xFFFF)
        body += struct.pack("<iiH", GS_STATION_LAT_E7, GS_STATION_LON_E7,
                            GS_STATION_RADIUS_M)
        self._send(TM_GS_STATUS, body)

    def flash_read(self, offset: int, read_len: int) -> None:
        """Four octets of header, the data, then a CRC-8 over the data.

        The cap is the detail that bites: a request over flash_read_max_bytes
        is answered with fewer octets and the real count is reported, so a
        reader that advances by what it asked for walks over whatever the cap
        left behind.
        """
        blob_len = len(FLASH_WINDOW_BLOB)
        if read_len == 0:
            self.error("FLASH READ SIZE ZERO")
            return
        if offset >= blob_len:
            self.error("FLASH READ OOB")
            return
        bounded = min(read_len, FLASH_READ_MAX_BYTES)
        copy_len = min(bounded, blob_len - offset)
        chunk = FLASH_WINDOW_BLOB[offset:offset + copy_len]
        body = bytes([SPACECRAFT_ID, offset & 0xFF, (offset >> 8) & 0xFF,
                      copy_len]) + chunk + bytes([crc8(chunk)])
        self._send(TM_FLASH_READ, body)

    def flash_image(self) -> None:
        """telemetrySPPTransmitFlash(): the stock image walk, 16 octets at a
        time, with the ancillary field the firmware puts in front of each
        chunk and the group flags that mark the first and last.

        The delay is the firmware's, and it is not cosmetic: sixteen chunks
        at 100 ms is about 1.6 s of solid traffic, which is long enough that
        a sweep probing this identifier shifts every window after it.
        """
        total = len(IMAGE_DATA)
        chunks = (total + 15) // 16
        for i in range(chunks):
            off = i * 16
            remaining = total - off
            size = min(16, remaining)
            body = bytes([SPACECRAFT_ID])
            body += struct.pack("<HHH", i, off, remaining)
            chunk = IMAGE_DATA[off:off + size]
            body += chunk + bytes([crc8(chunk)])
            flag = (spp.GROUP_START if i == 0
                    else spp.GROUP_END if i == chunks - 1
                    else spp.GROUP_CONT)
            self._send(TM_FLASH, body, group_flag=flag)
            time.sleep(0.1)
