"""The board: setup(), loop(), and the reboot in between.

The firmware runs this on two cores, with core 1 doing nothing but reading
USB and core 0 doing everything else. One select loop is the same thing from
outside, and it removes the only class of bug the two-core split causes,
which is a console write parking the command handler.
"""
from __future__ import annotations

import select
import time

from . import FIRMWARE_MAJOR, FIRMWARE_MINOR, FIRMWARE_PATCH, crypto, spp
from .commands import BoardReset, CommandHandler, SOURCE_USB
from .link import SerialLink, SocketLink
from .state import (BEACON_INTERVAL_MS, IDLE_INTERVAL_MS, NAV_INTERVAL_MS,
                    SYNC_INTERVAL_MS, TM_INTERVAL_MS, Board)
from .telemetry import TM_IDS_EVENT, Telemetry

RADIO_STATE_STR = "disabled (held in reset, course build)"

#: How long the port stays gone after a reboot. The board takes a little
#: over a second to re-enumerate; anything in this range lets attack 06
#: measure the gap it is there to measure.
RESET_SECONDS = 2.0


class Timer:
    """timeout_worker_t. Fires when millis() - previous > interval, so the
    first tick lands one full interval after boot, same as the firmware."""

    def __init__(self, interval_ms: int) -> None:
        self.interval = interval_ms
        self.previous = 0

    def due(self, now_ms: int) -> bool:
        if now_ms - self.previous > self.interval:
            self.previous = now_ms
            return True
        return False


class FlatSatSim:
    def __init__(self, *, symlink: str | None = None, quiet: bool = False,
                 reset_seconds: float = RESET_SECONDS,
                 state: Board | None = None,
                 serial_link: bool = True,
                 listen: tuple[str, int] | None = None) -> None:
        # Both transports carry the same bytes. The pty is what the sensor
        # and PWNSAT-C3 open; the socket is what the attacks reach when the
        # sensor is not in the middle, and the only thing that works on a
        # Mac, where pyserial cannot open 921600 on a pty at all.
        self.link = SerialLink(symlink) if serial_link else None
        self.socket_link = SocketLink(*listen) if listen else None
        self.quiet = quiet
        self.reset_seconds = reset_seconds
        self.frames_in = 0
        self.frames_out = 0
        self._build(state)

    @property
    def _links(self) -> list:
        return [l for l in (self.link, self.socket_link) if l is not None]

    # --------------------------------------------------------------- setup

    def _build(self, state: Board | None = None) -> None:
        self.board = state or Board()
        self.counters = spp.Counters()
        self.tm = Telemetry(self.board, self.counters, self._emit)
        self.handler = CommandHandler(self.board, self.tm, self.log)
        self.timers = {
            "tm": Timer(TM_INTERVAL_MS),
            "nav": Timer(NAV_INTERVAL_MS),
            "sync": Timer(SYNC_INTERVAL_MS),
            "idle": Timer(IDLE_INTERVAL_MS),
            "beacon": Timer(BEACON_INTERVAL_MS),
        }

    def log(self, message: str) -> None:
        if self.quiet:
            return
        print(f"[{self.board.uptime_s():6d}s] {message}", flush=True)

    def _emit(self, raw_spp: bytes) -> None:
        self.frames_out += 1
        framed = spp.frame_tm(raw_spp)
        for link in self._links:
            link.write(framed)

    def _emit_ids_event(self, payload: bytes) -> None:
        """Cleartext on purpose: an IDS must not need the spacecraft's key to
        see that a frame arrived, and this carries no payload octets, only
        facts about one."""
        rc, raw = spp.build_tm(self.counters, TM_IDS_EVENT, payload)
        if rc == spp.ERROR_NONE:
            self._emit(raw)

    # --------------------------------------------------------------- banner

    def banner(self, port: str | None, endpoint: str | None) -> None:
        b = self.board
        nav = b.gps_read()
        print("", flush=True)
        print("  FlatSat, simulated. No board, no USB, no radio.", flush=True)
        print(f"  firmware        {FIRMWARE_MAJOR}.{FIRMWARE_MINOR}."
              f"{FIRMWARE_PATCH}, ported from firmware-norf/Firmware", flush=True)
        print(f"  [INFO] Radio: {RADIO_STATE_STR}", flush=True)
        if port:
            print(f"  serial port     {port}", flush=True)
            if self.link and self.link.symlink:
                print(f"  stable path     {self.link.symlink}", flush=True)
        if endpoint:
            print(f"  socket          {endpoint}", flush=True)
        print(f"  secure link     {'on' if b.secure_link_enabled else 'off'}"
              f"   (AES-128-ECB, key in flash)", flush=True)
        print(f"  gs mode         {'on' if b.gs_mode_enabled else 'off'}",
              flush=True)
        print(f"  position        {nav.latitude_e7 / 1e7:.4f}, "
              f"{nav.longitude_e7 / 1e7:.4f}  "
              f"({b.gs_distance_report(nav)} m from the station)", flush=True)
        print(f"  cipher          {'library' if crypto.HAVE_LIBRARY else 'pure python'}",
              flush=True)
        print("", flush=True)
        print("  Run the attacks straight at it:", flush=True)
        if endpoint:
            print(f"    export FLATSAT_HOST={endpoint}", flush=True)
        elif self.link and self.link.symlink:
            print(f"    export FLATSAT_PORT={self.link.symlink}", flush=True)
        if port and self.link and self.link.symlink:
            print("  Or put the sensor in the middle, which is the bench:", flush=True)
            print("    (restart this with --no-listen so the sensor can have 5010)",
                  flush=True)
            print(f"    ids/run.sh run --port {self.link.symlink}", flush=True)
            print("    export FLATSAT_HOST=1", flush=True)
        print("", flush=True)

    # ---------------------------------------------------------------- loop

    def run(self) -> int:
        port = self.link.open() if self.link else None
        endpoint = self.socket_link.open() if self.socket_link else None
        self.banner(port, endpoint)
        try:
            while True:
                try:
                    self._iterate()
                except BoardReset as exc:
                    self._reboot(exc)
        except KeyboardInterrupt:
            print("", flush=True)
            self.log("[INFO] stopped")
            return 0
        finally:
            for link in self._links:
                link.close()
            if self.link:
                self.link.remove_symlink()

    def _iterate(self) -> None:
        # 20 ms is short enough that a reply looks immediate and long enough
        # that an idle board costs nothing. The real board answers on a 1 Hz
        # service tick; the attack kit waits for a window rather than a
        # deadline, so answering sooner is compatible with all ten.
        watch: list = []
        if self.link and self.link.master_fd >= 0:
            watch.append(self.link.master_fd)
        if self.socket_link:
            watch.extend(self.socket_link.selectable())
        if watch:
            try:
                select.select(watch, [], [], 0.02)
            except (OSError, ValueError):
                time.sleep(0.02)
        else:
            time.sleep(0.02)

        for link in self._links:
            for frame in link.read_frames(spp.deframe_tc):
                self.frames_in += 1
                event = self.handler.handle_frame(frame, SOURCE_USB)
                if event is not None:
                    self._emit_ids_event(event)

        self._service_timers()

    def _service_timers(self) -> None:
        now = self.board.millis()
        if self.timers["tm"].due(now):
            self.tm.sensor_frame()
        if self.timers["nav"].due(now):
            self.tm.nav_snapshot()
        # The beacon only runs once a telecommand has changed its rate, which
        # is what SET_BEACON_RATE does and what an identifier sweep does by
        # accident.
        beacon = self.timers["beacon"]
        if self.board.beacon_interval_ms != BEACON_INTERVAL_MS:
            beacon.interval = self.board.beacon_interval_ms
            if beacon.due(now):
                self.tm.beacon()
        if self.timers["sync"].due(now):
            self.tm.ping_sync()
        if self.timers["idle"].due(now):
            self.tm.idle()

    # --------------------------------------------------------------- reboot

    def _reboot(self, exc: BoardReset) -> None:
        kind = "commanded" if exc.commanded else "fault"
        print("", flush=True)
        self.log(f"[WARN] reboot ({kind}): {exc.reason}")

        fault_resets = self.board.fault_resets
        command_resets = self.board.command_resets

        # The port goes away. On the cable that is the CDC device dropping
        # off the bus; on the socket it is the connection dying mid-command.
        # Both are what the attack scripts already catch and reconnect from.
        if self.link:
            self.link.close()
        if self.socket_link:
            self.socket_link.drop_clients()
        time.sleep(self.reset_seconds)

        # Everything volatile is gone. A fresh object rather than cleared
        # fields, because what a reboot proves is that nothing survived, and
        # clearing fields quietly keeps whatever somebody forgot to list.
        self._build()
        self.board.fault_resets = fault_resets + (0 if exc.commanded else 1)
        self.board.command_resets = command_resets + (1 if exc.commanded else 0)

        port = self.link.open() if self.link else "socket"
        self.log(f"[INFO] back up on {port}")
        self.log(f"[INFO] Radio: {RADIO_STATE_STR}")
        self.log(f"[INFO] reboots: {self.board.command_resets} commanded, "
                 f"{self.board.fault_resets} by fault")


def run_once(frames: list[bytes], *, state: Board | None = None) -> list[bytes]:
    """Feed frames to a board with no pty at all, and collect what comes back.

    This is what the tests drive, and what a notebook can import to show a
    frame and its answer without a port, a cable or a board.
    """
    out: list[bytes] = []
    board = state or Board()
    counters = spp.Counters()
    tm = Telemetry(board, counters, out.append)
    handler = CommandHandler(board, tm, lambda m: None)
    for f in frames:
        try:
            event = handler.handle_frame(f, SOURCE_USB)
        except BoardReset:
            out.append(b"")          # the board went away here
            continue
        if event is not None:
            rc, raw = spp.build_tm(counters, TM_IDS_EVENT, event)
            if rc == spp.ERROR_NONE:
                out.append(raw)
    return out
