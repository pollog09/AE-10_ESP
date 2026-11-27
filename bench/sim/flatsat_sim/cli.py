"""Command line for the simulated FlatSat."""
from __future__ import annotations

import argparse
import sys

from .board import RESET_SECONDS, FlatSatSim
from .state import Board

DEFAULT_SYMLINK = "/tmp/flatsat/tty"


def _position(text: str) -> tuple[int, int]:
    try:
        lat, lon = (float(p) for p in text.split(","))
    except ValueError:
        raise argparse.ArgumentTypeError("expected lat,lon, for example 35.7122,139.7038")
    return int(round(lat * 1e7)), int(round(lon * 1e7))


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="flatsat-sim",
        description="A FlatSat with no board. Serves the binary CDC link on a "
                    "pseudo-terminal, so the ten attacks, the Space IDS and "
                    "PWNSAT-C3 connect to it unchanged.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  flatsat-sim                          one board at /tmp/flatsat/tty
  flatsat-sim --gs-mode                gate up, which lab 2.8 needs
  flatsat-sim --symlink /tmp/fs2/tty   a second board on the same laptop
""")
    ap.add_argument("--symlink", default=DEFAULT_SYMLINK,
                    help=f"stable path for the port (default {DEFAULT_SYMLINK}). "
                         "Export it as FLATSAT_PORT, or hand it to the sensor "
                         "with --port")
    ap.add_argument("--no-symlink", action="store_true",
                    help="use the raw /dev/pts path and print it")
    ap.add_argument("--listen", default="127.0.0.1:5010", metavar="HOST:PORT",
                    help="also serve the same frames on a socket (default "
                         "127.0.0.1:5010, which is what FLATSAT_HOST=1 means). "
                         "This is the transport that needs no device "
                         "permissions, and the only one that works on macOS")
    ap.add_argument("--no-listen", action="store_true",
                    help="no socket. Use this when the Space IDS is in the "
                         "middle, because the sensor wants 5010 for itself")
    ap.add_argument("--no-serial", action="store_true",
                    help="no pseudo-terminal, socket only")
    ap.add_argument("--quiet", action="store_true",
                    help="no console log; the port still works")
    ap.add_argument("--reset-seconds", type=float, default=RESET_SECONDS,
                    help="how long the port stays gone after a reboot "
                         f"(default {RESET_SECONDS})")

    g = ap.add_argument_group("starting state",
                             "Defaults are the firmware's own. Change these "
                             "to set a lab up, not to make one easier.")
    g.add_argument("--gs-mode", action="store_true",
                   help="boot with ground-station mode on, so the gate is up. "
                        "Lab 2.8 has nothing to show without it")
    g.add_argument("--no-secure-link", action="store_true",
                   help="boot with the secure link off, as lab 2.6 leaves it")
    g.add_argument("--usb-debug", action="store_true",
                   help="boot with USB debug on, as an identifier sweep "
                        "leaves it. The downlink is cleartext either way")
    g.add_argument("--position", type=_position, metavar="LAT,LON",
                   help="boot at this position instead of the course default")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    board = Board()
    if args.gs_mode:
        # Enabling it directly is what a bench operator would do with a
        # command; the command itself would refuse here, because the course
        # position is 830 km outside the station's radius and that refusal
        # is lab 2.3's whole point.
        board.gs_mode_enabled = True
    if args.no_secure_link:
        board.secure_link_enabled = False
    if args.usb_debug:
        board.usb_debug_enabled = True
    if args.position:
        lat, lon = args.position
        board.gps_set_override(lat, lon, board.gps_override.altitude_cm,
                               board.gps_override.satellites)

    listen = None
    if not args.no_listen:
        host, _, port = args.listen.rpartition(":")
        listen = (host or "127.0.0.1", int(port))

    if args.no_serial and listen is None:
        print("nothing to serve: --no-serial with --no-listen leaves no way in.",
              file=sys.stderr)
        return 2

    sim = FlatSatSim(symlink=None if args.no_symlink else args.symlink,
                     quiet=args.quiet,
                     reset_seconds=args.reset_seconds,
                     state=board,
                     serial_link=not args.no_serial,
                     listen=listen)
    try:
        return sim.run()
    except OSError as exc:
        print(f"could not start: {exc}", file=sys.stderr)
        if listen:
            print(f"  if the Space IDS already has {listen[0]}:{listen[1]}, "
                  "start this with --no-listen", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
