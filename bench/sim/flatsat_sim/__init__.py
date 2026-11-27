"""A FlatSat that is entirely software.

The board the course attacks is a Pico running firmware-norf/Firmware. This
package is that firmware's observable behaviour, reimplemented in Python and
served over a pseudo-terminal, so the ten attacks, the Space IDS and
PWNSAT-C3 all talk to it without being told it is not a board.

What it is faithful to is the wire: the framing, the AES wrapper, every
telemetry layout, the ground-station gate, the IDS event channel, and the
defects the labs exploit. What it does not reproduce is the hardware: there
is no USB enumeration, no flashing, no PCB.

Read `SOURCES.md` next to this package for the line of firmware each
behaviour was ported from.
"""

__version__ = "1.0.0"

# The firmware this was ported from. Printed at startup and reported in
# SEND_FW and STATUS, because a bench that cannot say which firmware it is
# imitating cannot be checked against one.
FIRMWARE_MAJOR = 1
FIRMWARE_MINOR = 0
FIRMWARE_PATCH = 5
