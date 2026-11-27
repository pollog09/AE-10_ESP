# A FlatSat with no board

The bench the course runs is three pieces and a cable:

```
FlatSat --USB--> [ Space IDS ] --> PWNSAT-C3
```

This replaces the first one with a Python process. The other two do not
change, and neither do the ten attacks. It is a port of
`Bench/firmware-norf/Firmware` to the behaviour it shows on the wire, which
means the framing, the AES wrapper, every telemetry layout, the
ground-station gate, the IDS event channel, and the defects the labs
exploit. `SOURCES.md` maps each one to the line it came from.

## Start it

```sh
./run.sh
```

That serves the board two ways at once. Use whichever fits:

| | What it is | When |
|---|---|---|
| `127.0.0.1:5010` | a socket carrying the board's own framing | no sensor, no device permissions, works on macOS |
| `/tmp/flatsat/tty` | a pseudo-terminal | what the Space IDS and PWNSAT-C3 open |

```sh
export FLATSAT_HOST=1                 # straight at the board
python3 ../attacks/00_recon_apid_enum/00_recon_apid_enum_usb.py
```

With the sensor in the middle, which is the bench as the course runs it, the
sensor wants 5010 for itself:

```sh
./run.sh --no-listen                               # terminal 1
../ids/run.sh run --port /tmp/flatsat/tty          # terminal 2
export FLATSAT_HOST=1                              # terminal 3
python3 ../attacks/02_command_injection/02_command_injection_usb.py
```

Two boards on one laptop:

```sh
./run.sh --symlink /tmp/fs1/tty --listen 127.0.0.1:5010
./run.sh --symlink /tmp/fs2/tty --listen 127.0.0.1:5020
```

## Setting a lab up

The defaults are the firmware's own, so a fresh board is where lab 1.1
expects it. These change the starting state, not the difficulty:

```sh
./run.sh --gs-mode           # gate up. Lab 2.8 has nothing to show without it
./run.sh --no-secure-link    # as lab 2.6 leaves it
./run.sh --usb-debug         # as an identifier sweep leaves it
./run.sh --position 43.0618,141.3545
```

`reset_bench.py` works against it unchanged, and is still the right way to
clean up between labs:

```sh
FLATSAT_HOST=1 python3 ../attacks/lib/reset_bench.py
```

## What runs, and what was measured

Verified on Ubuntu 24.04, Python 3.12.3, pyserial 3.5:

| | |
|---|---|
| protocol checks | 69 pass (`tests/test_protocol.py`) |
| attacks 00 to 08 | all run to completion |
| attack 09 | runs, reports no clean before/after. That is the script's own defect, reproduced faithfully. `SOURCES.md` has the cause and the one-line fix |
| flash dump | 165 octets, and the lab 2.1 method finds the key in it |
| the pty | pyserial opens it at 921600 and the sensor takes it exclusively |
| the sensor in line | alerts fire while the attack runs: `command-before-auth`, `duplicate-frame` |

```sh
./verify-linux.sh             # on the course VM
python3 tests/test_protocol.py
```

On macOS the socket works and the pseudo-terminal does not: pyserial asks
Darwin for 921600 with an ioctl a pty does not implement, so the port cannot
be opened there at all. The sensor and C3 therefore need Linux, which is
what the classroom VM is.

## What it is not

It is not the board, and three parts of day one are about the board:
there is no USB device to enumerate, nothing to flash, and no PCB. Labs 1.1
and 1.2 lose their first half. The text console with the SpaceCAN menus is
not implemented either; this prints a log instead.

It answers in about 20 ms where the board takes about a second, so anything
that measures latency measures the wrong thing. Every other difference that
is known is written down in `SOURCES.md`, under "What it does not
reproduce". Anything found later belongs there too.

## Why it exists

Seven boards do not go round a room of seventy. A simulated board also
turns day two's loop, where a student fixes the firmware, rebuilds and
proves the attack died, into something that takes seconds and no cable.

The cost is that the fix now happens in Python rather than in the C the
board runs, so the blue-team half of day two teaches the defect and the
reasoning rather than the toolchain. Which of those matters more is a
teaching decision, not a technical one.

## Layout

```
flatsat_sim/
  crypto.py      the secure link
  spp.py         the packet codec, spacecraft side
  state.py       mission context, GPS, sensors, the flash window
  telemetry.py   every telemetry packet the firmware builds
  commands.py    the receive path, the gate, the IDS event channel
  link.py        the pty and the socket
  board.py       setup, loop, and the reboot in between
  cli.py         arguments
tests/
  test_protocol.py
SOURCES.md       firmware line for every behaviour, and what was found
verify-linux.sh  the whole bench, end to end, on Linux
```
