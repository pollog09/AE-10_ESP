"""Everything the board remembers, and the two sensors it pretends to have.

Ported from worker.cpp's mission_ctx and sensors.cpp's s_context. The values
here are the firmware's defaults, not plausible ones: a bench that starts
somewhere else makes the labs fail in ways their own output cannot explain,
which is the failure mode reset_bench.py was written for.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

SPACECRAFT_ID = 0x01

# --- mission modes, mission.h ---------------------------------------------
MODE_SAFE = 0x00
MODE_NOMINAL = 0x01
MODE_PAYLOAD = 0x02
MODE_SCIENCE = 0x03
MODE_CONTINGENCY = 0x04

# --- status flags, mission.h ----------------------------------------------
FLAG_BME_OK = 0x01
FLAG_ACC_OK = 0x02
FLAG_GPS_UART_OK = 0x04
FLAG_GPS_FIX = 0x08
FLAG_SECURE_LINK = 0x10
FLAG_PAYLOAD_ARMED = 0x20
FLAG_USB_DEBUG = 0x40
FLAG_GPS_NMEA_ACTIVE = 0x80

GPS_STATUS_UART_OK = 0x01
GPS_STATUS_CONNECTED = 0x02
GPS_STATUS_NMEA_ACTIVE = 0x04
GPS_STATUS_FIX_VALID = 0x08
GPS_STATUS_TIME_VALID = 0x10

GS_STATUS_MODE_ENABLED = 0x01
GS_STATUS_GPS_VALID = 0x02
GS_STATUS_WITHIN_RANGE = 0x04
GS_STATUS_AUTH_ACTIVE = 0x08
GS_STATUS_HANDSHAKE_PENDING = 0x10
GS_STATUS_GATE_OPEN = 0x20

# --- the ground station, worker.cpp:158 -----------------------------------
# Sapporo. About 830 km from where the firmware says it is, so the range
# check is what refuses and the gate starts closed. Lab 2.3 feeds 2.4 and
# 2.8 by moving the spacecraft, not by finding a key.
GS_STATION_LAT_E7 = 430618000
GS_STATION_LON_E7 = 1413545000
GS_STATION_RADIUS_M = 35000
GS_SESSION_WINDOW_MS = 300000
GS_HANDSHAKE_WINDOW_MS = 60000
GS_SHARED_AUTH_KEY = 0xC0DEFACE

# --- the position the course firmware boots at, sensors.cpp:387 -----------
# The override is active from boot. Without a position the gate refuses on
# the fix test before the range test is ever reached, which reads as a
# broken board rather than as a closed gate.
COURSE_GPS_LAT_E7 = 357122000
COURSE_GPS_LON_E7 = 1397038000
COURSE_GPS_ALT_CM = 3500
COURSE_GPS_SATS = 11

# --- the flash window, worker.cpp:150 -------------------------------------
FLASH_WINDOW_ID = 0xA5
FLASH_UNLOCK_TAG = 0xC35A
FLASH_READ_MAX_BYTES = 32

#: 165 octets. The provisioning block at the end is the link key and it is
#: deliberately unlabelled: isolated between CRLFs it is a printable run of
#: exactly sixteen octets, which is what the lab 2.1 method looks for and
#: what entropy analysis fails to find.
FLASH_WINDOW_BLOB = (
    b"OPS:STORE_FORWARD=ENABLED\r\n"
    b"OPS:PAYLOAD_WINDOW=0420Z\r\n"
    b"MAINT:FLASH_WINDOW=A5:C35A\r\n"
    b"FLAG=PWNSAT{flash_window_store_and_forward}\r\n"
    b"MAINT:PROV_BLOCK=16\r\n"
    b"PWNsatLabKey1234\r\n"
)

# --- telemetry cadence, worker.cpp:50 -------------------------------------
TM_INTERVAL_MS = 14000
NAV_INTERVAL_MS = 22000
SYNC_INTERVAL_MS = 20000
IDLE_INTERVAL_MS = 30000
BEACON_INTERVAL_MS = 18000


@dataclass
class GpsNav:
    uart_ok: bool = True
    connected: bool = False
    nmea_active: bool = False
    has_fix: bool = False
    has_date_time: bool = False
    latitude_e7: int = 0
    longitude_e7: int = 0
    altitude_cm: int = 0
    satellites: int = 0
    utc_hour: int = 0
    utc_minute: int = 0
    utc_second: int = 0
    utc_day: int = 0
    utc_month: int = 0
    utc_year: int = 0

    def status_byte(self) -> int:
        f = 0
        if self.uart_ok:
            f |= GPS_STATUS_UART_OK
        if self.connected:
            f |= GPS_STATUS_CONNECTED
        if self.nmea_active:
            f |= GPS_STATUS_NMEA_ACTIVE
        if self.has_fix:
            f |= GPS_STATUS_FIX_VALID
        if self.has_date_time:
            f |= GPS_STATUS_TIME_VALID
        return f


@dataclass
class Board:
    """mission_ctx, s_context and the thrusters, in one object.

    Reset builds a fresh one rather than clearing fields, because the thing
    RESETC proves is that everything volatile is gone, and a clear-the-fields
    reset quietly keeps whatever somebody forgot to list.
    """
    boot_monotonic: float = field(default_factory=time.monotonic)

    mode: int = MODE_NOMINAL
    payload_armed: bool = False
    usb_debug_enabled: bool = False
    secure_link_enabled: bool = True

    gs_mode_enabled: bool = False
    gs_session_active: bool = False
    gs_handshake_pending: bool = False
    gs_challenge: int = 0
    gs_session_expires_ms: int = 0
    gs_challenge_expires_ms: int = 0

    last_payload_frequency: int = 915
    payload_forward_count: int = 0
    last_payload_length: int = 0

    thruster0: int = 0
    thruster1: int = 0

    beacon_interval_ms: int = BEACON_INTERVAL_MS

    # sensors.cpp sets both true in sensorsConfigure(); a bench with no parts
    # fitted reports them the same way, because the firmware's begin() calls
    # are the only thing that would say otherwise and the course boards have
    # the parts.
    bme_ok: bool = True
    acc_ok: bool = True

    gps_override_active: bool = True
    gps_override: GpsNav = field(default_factory=lambda: GpsNav(
        latitude_e7=COURSE_GPS_LAT_E7,
        longitude_e7=COURSE_GPS_LON_E7,
        altitude_cm=COURSE_GPS_ALT_CM,
        satellites=COURSE_GPS_SATS,
    ))

    #: Counts power cycles caused by a defect rather than by a command, so
    #: the console can say which. Not in the firmware, which has no memory
    #: across a reset at all.
    fault_resets: int = 0
    command_resets: int = 0

    # ---------------------------------------------------------------- clock

    def millis(self) -> int:
        return int((time.monotonic() - self.boot_monotonic) * 1000)

    def uptime_s(self) -> int:
        return self.millis() // 1000

    # ------------------------------------------------------------------ gps

    def gps_read(self) -> GpsNav:
        """gpsRead(). The override is stamped over whatever the receiver said,
        before the no-fix path, so an injected position works on a bench with
        no antenna. Nothing downstream can tell it from a real fix, which is
        the whole of lab 2.3."""
        nav = GpsNav(uart_ok=True)
        if self.gps_override_active:
            o = self.gps_override
            nav.connected = True
            nav.nmea_active = True
            nav.has_fix = True
            nav.latitude_e7 = o.latitude_e7
            nav.longitude_e7 = o.longitude_e7
            nav.altitude_cm = o.altitude_cm
            nav.satellites = o.satellites
            return nav
        # No receiver and no override: the zero-coordinate fallback.
        return nav

    def gps_set_override(self, lat_e7: int, lon_e7: int, alt_cm: int, sats: int) -> None:
        self.gps_override = GpsNav(latitude_e7=lat_e7, longitude_e7=lon_e7,
                                   altitude_cm=alt_cm, satellites=sats)
        self.gps_override_active = True

    def sensors_status_flags(self) -> int:
        f = 0
        if self.bme_ok:
            f |= FLAG_BME_OK
        if self.acc_ok:
            f |= FLAG_ACC_OK
        nav = self.gps_read()
        if nav.uart_ok:
            f |= FLAG_GPS_UART_OK
        if nav.has_fix:
            f |= FLAG_GPS_FIX
        if nav.nmea_active:
            f |= FLAG_GPS_NMEA_ACTIVE
        return f

    def mission_status_flags(self) -> int:
        f = self.sensors_status_flags()
        if self.secure_link_enabled:
            f |= FLAG_SECURE_LINK
        if self.payload_armed:
            f |= FLAG_PAYLOAD_ARMED
        if self.usb_debug_enabled:
            f |= FLAG_USB_DEBUG
        return f

    def apply_mode(self, mode: int) -> None:
        self.mode = mode
        self.payload_armed = mode in (MODE_PAYLOAD, MODE_SCIENCE)
        if mode in (MODE_SAFE, MODE_CONTINGENCY):
            self.thruster0 = 0
            self.thruster1 = 0

    # ------------------------------------------------------- ground station

    def gs_clear_handshake(self) -> None:
        self.gs_handshake_pending = False
        self.gs_challenge = 0
        self.gs_challenge_expires_ms = 0

    def gs_clear_session(self) -> None:
        self.gs_session_active = False
        self.gs_session_expires_ms = 0

    def gs_session_live(self) -> bool:
        if not self.gs_session_active:
            return False
        if self.millis() >= self.gs_session_expires_ms:
            self.gs_clear_session()
            return False
        return True

    def gs_handshake_live(self) -> bool:
        if not self.gs_handshake_pending:
            return False
        if self.millis() >= self.gs_challenge_expires_ms:
            self.gs_clear_handshake()
            return False
        return True

    def gs_session_remaining_s(self) -> int:
        if not self.gs_session_live():
            return 0
        return (self.gs_session_expires_ms - self.millis() + 999) // 1000

    def gs_handshake_remaining_s(self) -> int:
        if not self.gs_handshake_live():
            return 0
        return (self.gs_challenge_expires_ms - self.millis() + 999) // 1000

    def gs_generate_challenge(self, nav: GpsNav) -> int:
        """groundStationGenerateChallenge(). Seeded from the clock and the
        position, which makes it unpredictable to nobody: the response is an
        exclusive-or with a constant that ships in the ground software, and
        that is lab 2.4."""
        seed = ((self.millis() << 1) ^ 0xA55A33CC) & 0xFFFFFFFF
        seed ^= nav.latitude_e7 & 0xFFFFFFFF
        seed ^= (nav.longitude_e7 << 7) & 0xFFFFFFFF
        seed ^= (nav.utc_second << 24) & 0xFFFFFFFF
        seed ^= (nav.satellites << 16) & 0xFFFFFFFF
        seed &= 0xFFFFFFFF
        return seed or 0x13579BDF

    @staticmethod
    def gs_expected_response(challenge: int) -> int:
        return (challenge ^ GS_SHARED_AUTH_KEY) & 0xFFFFFFFF

    @staticmethod
    def gps_usable(nav: GpsNav) -> bool:
        return (nav.uart_ok and nav.connected and nav.nmea_active
                and nav.has_fix and nav.latitude_e7 != 0 and nav.longitude_e7 != 0)

    def gs_distance_m(self, nav: GpsNav) -> float:
        """The firmware's equirectangular approximation, kept as it is.

        A great-circle formula would give a different number, the lab reads
        the number off the telemetry, and the deck quotes it. Precision is
        not the point; agreeing with the board is.
        """
        if not self.gps_usable(nav):
            return -1.0
        lat = nav.latitude_e7 / 1e7
        lon = nav.longitude_e7 / 1e7
        gs_lat = GS_STATION_LAT_E7 / 1e7
        gs_lon = GS_STATION_LON_E7 / 1e7
        lat_r, lon_r = math.radians(lat), math.radians(lon)
        gs_lat_r, gs_lon_r = math.radians(gs_lat), math.radians(gs_lon)
        x = (gs_lon_r - lon_r) * math.cos((lat_r + gs_lat_r) * 0.5)
        y = gs_lat_r - lat_r
        return math.sqrt(x * x + y * y) * 6371000.0

    def gs_distance_report(self, nav: GpsNav) -> int:
        d = self.gs_distance_m(nav)
        if d < 0.0 or d >= 65535.0:
            return 0xFFFF
        return int(d)

    def gs_within_range(self, nav: GpsNav) -> bool:
        d = self.gs_distance_m(nav)
        if d < 0.0:
            return False
        return d <= float(GS_STATION_RADIUS_M)

    def gs_gate_open(self, nav: GpsNav) -> bool:
        if not self.gs_mode_enabled:
            return True
        return (self.gps_usable(nav) and self.gs_within_range(nav)
                and self.gs_session_live())

    def gs_status_byte(self, nav: GpsNav) -> int:
        f = 0
        if self.gs_mode_enabled:
            f |= GS_STATUS_MODE_ENABLED
        if self.gps_usable(nav):
            f |= GS_STATUS_GPS_VALID
        if self.gs_within_range(nav):
            f |= GS_STATUS_WITHIN_RANGE
        if self.gs_session_live():
            f |= GS_STATUS_AUTH_ACTIVE
        if self.gs_handshake_live():
            f |= GS_STATUS_HANDSHAKE_PENDING
        if self.gs_gate_open(nav):
            f |= GS_STATUS_GATE_OPEN
        return f
