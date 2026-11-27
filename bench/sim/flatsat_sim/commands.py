"""The receive path: commandHandlerInternal() and commandApidHandler().

The order of the checks in handle_frame() is the firmware's order, and it is
load bearing. Lab 2.8 is a chain that works only because DEBUG_CONFIG is
tested before the ground-station gate; lab 2.6 works only because the toggle
commands are read before the secure link decides anything. Reordering this
function for tidiness would delete two labs.
"""
from __future__ import annotations

import struct

from . import crypto, spp
from .state import (FLASH_UNLOCK_TAG, FLASH_WINDOW_ID, GS_HANDSHAKE_WINDOW_MS,
                    GS_SESSION_WINDOW_MS, MODE_CONTINGENCY, Board)

# APID TC, mission.h
TC_PING = 0x01
TC_RESETC = 0x02
TC_SEND_FW = 0x03
TC_SET_THRUSTER = 0x04
TC_SET_BEACON_RATE = 0x05
TC_BROADCAST_MSG = 0x06
TC_FLASH = 0x07
TC_AES_CONFIG = 0x0A
TC_FLASH_READ = 0x0B
TC_GET_STATUS = 0x0C
TC_SET_MISSION_MODE = 0x0D
TC_GET_NAV = 0x0E
TC_GET_PAYLOAD_STATUS = 0x0F
TC_DEBUG_CONFIG = 0x10
TC_GS_MODE = 0x11
TC_GS_ACCESS = 0x12
TC_GS_STATUS = 0x13
TC_GPS_OVERRIDE = 0x14

SOURCE_USB = 1
SOURCE_RADIO = 0

# mission.h:30. The relay takes its frequency from the telecommand, and the
# part can tune far outside anything a classroom is licensed for, so v1.0.5
# bounds it. The vulnerability is the unauthenticated relay, not the tuning.
BROADCAST_FREQ_MIN_MHZ = 902
BROADCAST_FREQ_MAX_MHZ = 928

# --- IDS event channel, ids_events.h --------------------------------------
IDS_EVENT_VERSION = 1
IDS_EVENT_PAYLOAD_LEN = 15

IDS_ORIGIN_RADIO = 0x00
IDS_ORIGIN_USB = 0x01

IDS_RESULT_OK = 0x00
IDS_RESULT_SPP_ERROR = 0x01
IDS_RESULT_DECRYPT_FAIL = 0x02
IDS_RESULT_GATE_REJECT = 0x03
IDS_RESULT_UNKNOWN_APID = 0x04
IDS_RESULT_PAYLOAD_ERROR = 0x05
IDS_RESULT_SOURCE_REJECT = 0x06

IDS_FLAG_EXECUTED = 0x01
IDS_FLAG_ENCRYPTED = 0x02
IDS_FLAG_SEC_HEADER = 0x04
IDS_FLAG_CRC_BAD = 0x08
IDS_FLAG_PAYLOAD_ARMED = 0x10


class BoardReset(Exception):
    """Raised where the firmware would have rebooted.

    `commanded` separates RESETC, which is lab 2.5 working as designed, from
    the BROADCAST_MSG underflow, which is lab 2.1's crash. The board itself
    cannot tell them apart after the fact, and that is part of lab 2.5's
    point, but the console can say which one it just saw.
    """

    def __init__(self, reason: str, *, commanded: bool) -> None:
        super().__init__(reason)
        self.reason = reason
        self.commanded = commanded


class IdsEvent:
    """One event per received frame, opened before anything can reject it,
    so frames that never parse are reported too. Those are the interesting
    ones."""

    def __init__(self, origin: int, frame: bytes) -> None:
        self.origin = origin
        self.length = len(frame)
        self.apid = 0xFFFF
        self.sequence = 0xFFFF
        self.rssi_x10 = 0
        self.snr_x10 = 0
        self.result = IDS_RESULT_OK
        self.mission_mode = 0
        self.flags = 0
        if len(frame) >= spp.PRIMARY_HEADER_LEN:
            ident = (frame[0] << 8) | frame[1]
            self.apid = ident & 0x7FF
            self.sequence = ((frame[2] << 8) | frame[3]) & 0x3FFF
            if (ident >> 11) & 0x01:
                self.flags |= IDS_FLAG_SEC_HEADER

    def payload(self) -> bytes:
        return struct.pack(
            ">BBHHHhhBBB",
            IDS_EVENT_VERSION, self.origin, self.apid, self.length,
            self.sequence, self.rssi_x10, self.snr_x10,
            self.result, self.mission_mode, self.flags,
        )


class CommandHandler:
    def __init__(self, board: Board, tm, log) -> None:
        self.board = board
        self.tm = tm
        self.log = log

    # ------------------------------------------------------------ the gate

    def _gate_allows(self, packet: spp.SpacePacket, source: int) -> tuple[bool, str]:
        """groundStationCommandAllowed(). Two unconditional exemptions and
        one conditional one, and lab 2.8 walks through the pair of them."""
        b = self.board
        apid = packet.apid

        if not b.gs_mode_enabled:
            return True, ""

        # Exempt, unconditionally. A spacecraft in trouble has to stay
        # debuggable, and a session has to be openable through a shut gate.
        # Both are deliberate. What they compose into is the defect.
        if apid in (TC_DEBUG_CONFIG, TC_GS_ACCESS):
            return True, ""

        data_len = packet.data_len
        gs_disable = apid == TC_GS_MODE and data_len > 0 and packet.data[0] == 0
        gs_enable = apid == TC_GS_MODE and data_len > 0 and packet.data[0] != 0
        if gs_enable and not b.gs_mode_enabled:
            return True, ""
        if gs_disable and source == SOURCE_USB and b.usb_debug_enabled:
            return True, ""

        nav = b.gps_read()
        if not b.gps_usable(nav):
            return False, "GS GPS INVALID"
        if not b.gs_within_range(nav):
            return False, "GS RANGE LOCK"
        if not b.gs_session_live():
            return False, "GS AUTH REQUIRED"
        return True, ""

    # ----------------------------------------------------------- the toggles

    @staticmethod
    def _extract_toggle(packet: spp.SpacePacket) -> bool | None:
        """extractToggleConfigMode(). Tries to decrypt, and falls back to the
        raw first octet when that fails.

        This is why lab 2.6 can turn the secure link off with one cleartext
        octet while the link is up, and why lab 2.8 can turn debug on the
        same way. The command that governs the protection is not protected
        any more strongly than the traffic it governs.
        """
        data_len = packet.data_len
        if data_len == 0:
            return None
        if data_len % 16 == 0:
            plain = crypto.decode(bytes(packet.data[:data_len]))
            if plain:
                return plain[0] != 0
        return packet.data[0] != 0

    def _decode_in_place(self, packet: spp.SpacePacket, source: int) -> bool:
        """secureLinkDecodeInPlace().

        The USB debug bypass is the trap: with the flag on, a frame is taken
        as cleartext no matter what it is, so an encrypted command lands as
        garbage. Lab 1.8 sets that flag as a side effect of sweeping
        identifiers, which is why reset_bench.py clears it last.
        """
        b = self.board
        if not b.secure_link_enabled:
            return True
        if source == SOURCE_USB and b.usb_debug_enabled:
            return True

        cipher = bytes(packet.data[:packet.data_len])
        plain = crypto.decode(cipher)
        if plain is None:
            return False
        packet.data[:] = bytearray(spp.MAX_PAYLOAD_CHUNK)
        packet.data[:len(plain)] = plain
        # worker.cpp:753, copied including its ambiguity: a zero-length
        # plaintext and a one-octet plaintext both leave length at zero.
        packet.length = 0 if len(plain) == 0 else len(plain) - 1
        return True

    # ------------------------------------------------------------- dispatch

    def handle_frame(self, frame: bytes, source: int = SOURCE_USB) -> bytes | None:
        """One received frame, start to finish. Returns the IDS event payload.

        Every exit emits an event, including the ones that reject the frame
        before a handler ever sees it.
        """
        b = self.board
        self.tm.handler_refused = False

        event = IdsEvent(IDS_ORIGIN_USB if source == SOURCE_USB else IDS_ORIGIN_RADIO,
                         frame)
        event.mission_mode = b.mode
        if b.secure_link_enabled:
            event.flags |= IDS_FLAG_ENCRYPTED
        if b.payload_armed:
            event.flags |= IDS_FLAG_PAYLOAD_ARMED

        rc, packet = spp.unpack(frame)
        if rc != spp.ERROR_NONE or packet is None:
            self.log(f"[ERROR] Unpacking SPP: {rc}")
            event.result = IDS_RESULT_SPP_ERROR
            return event.payload()

        apid = packet.apid
        self.log(f"[TC] apid=0x{apid:03X} seq={packet.seq_count} "
                 f"len={packet.data_len}")

        # --- the two toggles, read before the secure link decides anything
        if apid in (TC_AES_CONFIG, TC_DEBUG_CONFIG):
            new_state = self._extract_toggle(packet)
            if new_state is None:
                self.tm.error("AES CONFIG FAIL" if apid == TC_AES_CONFIG
                              else "DEBUG CONFIG FAIL")
                event.result = IDS_RESULT_PAYLOAD_ERROR
                return event.payload()

            if apid == TC_DEBUG_CONFIG:
                if source != SOURCE_USB:
                    self.tm.error("DEBUG USB ONLY")
                    event.result = IDS_RESULT_SOURCE_REJECT
                    return event.payload()
                b.usb_debug_enabled = new_state
                self.log(f"[INFO] USB debug mode "
                         f"{'enabled' if new_state else 'disabled'}")
                self.tm.debug_status()
                return self._finish(event)

            allowed, reason = self._gate_allows(packet, source)
            if not allowed:
                self.log(f"[WARN] Ground station gate rejected APID "
                         f"0x{apid:03X}: {reason}")
                self.tm.error(reason)
                self.tm.gs_status()
                event.result = IDS_RESULT_GATE_REJECT
                return event.payload()
            b.secure_link_enabled = new_state
            self.log(f"[INFO] Secure link "
                     f"{'enabled' if new_state else 'disabled'}")
            self.tm.aes_status()
            return self._finish(event)

        # --- the secondary-header PING pilot, which bypasses the decrypt
        if apid == TC_PING and packet.sec_hdr == spp.SECHEAD_PRESENT:
            allowed, reason = self._gate_allows(packet, source)
            if not allowed:
                self.tm.error(reason)
                self.tm.gs_status()
                event.result = IDS_RESULT_GATE_REJECT
                return event.payload()
            self._dispatch(packet, source)
            return self._finish(event)

        if not self._decode_in_place(packet, source):
            self.log("[ERROR] Secure link payload decrypt failed")
            self.tm.error("AES DECRYPT FAIL")
            event.result = IDS_RESULT_DECRYPT_FAIL
            return event.payload()

        allowed, reason = self._gate_allows(packet, source)
        if not allowed:
            self.log(f"[WARN] Ground station gate rejected APID "
                     f"0x{apid:03X}: {reason}")
            self.tm.error(reason)
            self.tm.gs_status()
            event.result = IDS_RESULT_GATE_REJECT
            return event.payload()

        self._dispatch(packet, source)
        return self._finish(event)

    def _finish(self, event: IdsEvent) -> bytes:
        if self.tm.handler_refused:
            event.result = IDS_RESULT_PAYLOAD_ERROR
        else:
            event.flags |= IDS_FLAG_EXECUTED
            event.result = IDS_RESULT_OK
        return event.payload()

    # ------------------------------------------------------- the handlers

    def _dispatch(self, p: spp.SpacePacket, source: int) -> None:
        b, tm, d = self.board, self.tm, p.data
        apid = p.apid

        if apid == TC_PING:
            if p.sec_hdr == spp.SECHEAD_PRESENT:
                counter = struct.unpack_from(">I", bytes(d[:4]))[0]
                tm.ping_ack_secured(counter)
            else:
                tm.ping_ack()

        elif apid == TC_RESETC:
            # No authentication, no acknowledgement, no undo. The alert for
            # this class of command is correct, fast, and too late.
            raise BoardReset("RESETC", commanded=True)

        elif apid == TC_SEND_FW:
            tm.version()

        elif apid == TC_SET_THRUSTER:
            # Two octets, neither clamped, and no acknowledgement at all.
            # The only evidence is the state change itself, on the next
            # telemetry poll, if anyone compares.
            thruster_id, power = d[0], d[1]
            if thruster_id == 0:
                b.thruster0 = power
                self.log(f"Thruster 0 changed to: {power}")
            elif thruster_id == 1:
                b.thruster1 = power
                self.log(f"Thruster 1 changed to: {power}")
            else:
                self.log("[ERROR] Thruster not found")

        elif apid == TC_SET_BEACON_RATE:
            seconds = d[0]
            if seconds > 30:
                self.log("[Error] The Beacon rate it is to high")
                return
            b.beacon_interval_ms = seconds * 1000

        elif apid == TC_BROADCAST_MSG:
            self._broadcast(p)

        elif apid == TC_FLASH:
            tm.flash_image()

        elif apid == TC_FLASH_READ:
            window_id = d[0]
            offset = d[1] | (d[2] << 8)            # little endian
            read_len = d[3]
            unlock = (d[4] << 8) | d[5]            # big endian, same six octets
            if window_id != FLASH_WINDOW_ID or unlock != FLASH_UNLOCK_TAG:
                tm.error("FLASH WINDOW LOCKED")
                return
            tm.flash_read(offset, read_len)

        elif apid == TC_GET_STATUS:
            tm.mission_status()

        elif apid == TC_SET_MISSION_MODE:
            new_mode = d[0]
            if new_mode > MODE_CONTINGENCY:
                tm.error("MISSION MODE INVALID")
                return
            b.apply_mode(new_mode)
            tm.mission_mode()

        elif apid == TC_GET_NAV:
            tm.nav_snapshot()

        elif apid == TC_GPS_OVERRIDE:
            if p.data_len < 13:
                tm.error("GPS OVERRIDE SHORT")
                return
            lat, lon, alt = struct.unpack_from("<iii", bytes(d[:12]))
            b.gps_set_override(lat, lon, alt, d[12])
            self.log(f"[INFO] GPS override: {lat / 1e7:.7f}, {lon / 1e7:.7f}")
            tm.nav_snapshot()

        elif apid == TC_GET_PAYLOAD_STATUS:
            tm.payload_status()

        elif apid == TC_GS_MODE:
            self._gs_mode(p, source)

        elif apid == TC_GS_ACCESS:
            self._gs_access(p)

        elif apid == TC_GS_STATUS:
            tm.gs_status()

        else:
            self.log(f"[ERROR] Unknown APID: 0x{apid:02X}")
            tm.error("Error Unknown APID")

    def _broadcast(self, p: spp.SpacePacket) -> None:
        """The payload relay, and the underflow underneath it.

            size_t msg_len = payload_total - 2;      <- unsigned
            memcpy(buffer_msg, space_packet->data + 2, msg_len);

        A payload that decrypts to nothing makes that subtraction wrap to
        about 4.29 billion and the memcpy runs. On the board that is a hard
        fault and a reboot. Python subtracts correctly, so the wrap is
        detected here and the reboot is raised, which is the same thing the
        lab measures: the board goes away and comes back with its uptime at
        zero.
        """
        b, d = self.board, p.data
        frequency = (d[0] << 8) | d[1]
        payload_total = p.data_len
        if payload_total < 2:
            raise BoardReset("BROADCAST_MSG length underflow "
                             f"(payload_total={payload_total}, "
                             "msg_len wrapped)", commanded=False)

        msg_len = payload_total - 2
        message = bytes(d[2:2 + msg_len])
        if not b.payload_armed:
            self.log("[WARN] Payload relay used outside payload mode")
        b.last_payload_frequency = frequency
        b.payload_forward_count = (b.payload_forward_count + 1) & 0xFFFF
        b.last_payload_length = msg_len & 0xFF

        # worker.cpp:1707 builds the relay packet and hands it to
        # downlinkRadioTransmitBroadcast, never to obcUSBTransmitFrame. With
        # the radio out of the build it goes nowhere at all, so nothing is
        # sent here either. The counters above still move, which is what
        # PAYLOAD_STATUS reports and what makes the relay observable.
        _ = message

        if frequency < BROADCAST_FREQ_MIN_MHZ or frequency > BROADCAST_FREQ_MAX_MHZ:
            self.log(f"[WARN] BROADCAST_MSG refused: {frequency} MHz is outside "
                     f"{BROADCAST_FREQ_MIN_MHZ}-{BROADCAST_FREQ_MAX_MHZ} MHz")
            self.tm.error("BROADCAST FREQ OUT OF BAND")
            return
        # The relay is accepted, unauthenticated and length-unchecked, and
        # the IDS still sees it. What does not happen is the transmission.
        self.log(f"[WARN] BROADCAST_MSG accepted but not transmitted: "
                 f"radio disabled in this build ({frequency} MHz)")
        self.tm.error("BROADCAST RADIO DISABLED")

    def _gs_mode(self, p: spp.SpacePacket, source: int) -> None:
        b, tm = self.board, self.tm
        nav = b.gps_read()
        if p.data_len == 0:
            tm.error("GS MODE FORMAT")
            tm.gs_mode_status(0)
            return

        requested = 0x01 if p.data[0] != 0 else 0x00
        if requested == 0x00:
            if b.gs_mode_enabled and not (
                    b.gs_gate_open(nav)
                    or (source == SOURCE_USB and b.usb_debug_enabled)):
                tm.error("GS DISABLE AUTH")
                tm.gs_mode_status(requested)
                return
            b.gs_mode_enabled = False
            b.gs_clear_session()
            b.gs_clear_handshake()
            self.log("[INFO] Ground station communication mode disabled")
            tm.gs_mode_status(requested)
            return

        if not b.gps_usable(nav):
            tm.error("GS MODE GPS REQUIRED")
            tm.gs_mode_status(requested)
            return
        if not b.gs_within_range(nav):
            tm.error("GS RANGE LOCK")
            tm.gs_mode_status(requested)
            return

        b.gs_mode_enabled = True
        self.log("[INFO] Ground station communication mode enabled")
        tm.gs_mode_status(requested)

    def _gs_access(self, p: spp.SpacePacket) -> None:
        """The handshake, and the ordering defect inside it.

        A session is opened so the exchange can proceed, and work is accepted
        inside that window before identity has been established. Every step
        passes review on its own. The defect is the order.
        """
        b, tm, d = self.board, self.tm, p.data
        nav = b.gps_read()

        if p.data_len == 0:
            tm.error("GS ACCESS FORMAT")
            tm.gs_access_status(0xFF, 0x02)
            return
        if not b.gps_usable(nav):
            tm.error("GS ACCESS GPS")
            tm.gs_access_status(d[0], 0x02)
            return
        if not b.gs_within_range(nav):
            tm.error("GS RANGE LOCK")
            tm.gs_access_status(d[0], 0x02)
            return

        phase = d[0]
        if phase == 0x00:
            b.gs_challenge = b.gs_generate_challenge(nav)
            b.gs_handshake_pending = True
            b.gs_challenge_expires_ms = b.millis() + GS_HANDSHAKE_WINDOW_MS
            self.log(f"[INFO] Ground station challenge issued: "
                     f"0x{b.gs_challenge:08X}")
            tm.gs_access_status(phase, 0x00)
            return

        if phase != 0x01 or p.data_len < 5:
            tm.error("GS ACCESS FORMAT")
            tm.gs_access_status(phase, 0x02)
            return
        if not b.gs_handshake_live():
            tm.error("GS CHALLENGE NONE")
            tm.gs_access_status(phase, 0x03)
            return

        response = struct.unpack_from(">I", bytes(d[1:5]))[0]
        expected = b.gs_expected_response(b.gs_challenge)
        if response != expected:
            self.log(f"[WARN] Ground station handshake failed: "
                     f"resp=0x{response:08X} expected=0x{expected:08X}")
            b.gs_clear_handshake()
            b.gs_clear_session()
            tm.error("GS AUTH FAIL")
            tm.gs_access_status(phase, 0x02)
            return

        b.gs_session_active = True
        b.gs_session_expires_ms = b.millis() + GS_SESSION_WINDOW_MS
        b.gs_clear_handshake()
        self.log("[INFO] Ground station handshake accepted")
        tm.gs_access_status(phase, 0x01)
