"""The cable, as a pseudo-terminal.

The board exposes two CDC interfaces: one carries 0xAA-framed binary, the
other is the text console. This serves the binary one on a pty and leaves
the console on stdout, because the console is a log and a log belongs in a
terminal the student can scroll.

The pty is put in raw mode at both ends. Without that the line discipline
echoes what is written and rewrites 0x0D as 0x0A, which corrupts binary
frames in a way that looks like a firmware fault: a telecommand whose length
field happens to be 13 arrives as one with a length field of 10.

A stable symlink is kept beside it, because /dev/pts numbers change on every
open and FLATSAT_PORT has to be something a student can export once.
"""
from __future__ import annotations

import os
import pty
import termios
import tty


class SerialLink:
    """One pty pair, with a symlink that always points at the current slave."""

    def __init__(self, symlink: str | None = None) -> None:
        self.symlink = symlink
        self.master_fd = -1
        self.slave_fd = -1
        self.slave_name = ""
        self._rx = b""

    # ------------------------------------------------------------- opening

    def open(self) -> str:
        self.master_fd, self.slave_fd = pty.openpty()
        self.slave_name = os.ttyname(self.slave_fd)

        for fd in (self.master_fd, self.slave_fd):
            tty.setraw(fd)
            attrs = termios.tcgetattr(fd)
            # Nothing above this link does flow control, and a stray 0x11 or
            # 0x13 inside a frame would otherwise pause the stream.
            attrs[0] &= ~(termios.IXON | termios.IXOFF | termios.IXANY)
            attrs[3] &= ~(termios.ECHO | termios.ECHONL | termios.ICANON
                          | termios.ISIG | termios.IEXTEN)
            termios.tcsetattr(fd, termios.TCSANOW, attrs)

        os.set_blocking(self.master_fd, False)

        if self.symlink:
            self._point_symlink()
        return self.slave_name

    def _point_symlink(self) -> None:
        parent = os.path.dirname(self.symlink)
        if parent:
            os.makedirs(parent, exist_ok=True)
        tmp = f"{self.symlink}.new"
        try:
            os.remove(tmp)
        except FileNotFoundError:
            pass
        os.symlink(self.slave_name, tmp)
        # Atomic, so a client opening the path never sees it missing.
        os.rename(tmp, self.symlink)

    # ------------------------------------------------------------- traffic

    def write(self, data: bytes) -> None:
        if self.master_fd < 0:
            return
        try:
            os.write(self.master_fd, data)
        except (BlockingIOError, OSError):
            # The firmware drops telemetry when the host is not reading,
            # and counts it. Dropping is the faithful behaviour; blocking
            # here would park the whole board inside a write, which is the
            # bug the console guard in usbCDC.cpp exists to prevent.
            self.dropped = getattr(self, "dropped", 0) + 1

    def read_frames(self, deframe) -> list[bytes]:
        """Everything readable now, deframed. Partial frames are kept."""
        if self.master_fd < 0:
            return []
        try:
            chunk = os.read(self.master_fd, 4096)
        except (BlockingIOError, InterruptedError):
            return []
        except OSError:
            return []
        if not chunk:
            return []
        self._rx += chunk
        frames, self._rx = deframe(self._rx)
        return frames

    # ------------------------------------------------------------- closing

    def close(self) -> None:
        for attr in ("master_fd", "slave_fd"):
            fd = getattr(self, attr)
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
                setattr(self, attr, -1)
        self._rx = b""

    def cycle(self) -> str:
        """Drop the port and bring it back, the way a reboot does.

        The attack scripts handle this already: the link dies mid-command,
        they catch it, and they reconnect. What they need is for the port to
        come back at the same path, which is what the symlink is for.
        """
        self.close()
        return self.open()

    def remove_symlink(self) -> None:
        if not self.symlink:
            return
        try:
            os.remove(self.symlink)
        except FileNotFoundError:
            pass


class SocketLink:
    """The same byte stream over TCP, for when there is no pty worth having.

    The attack kit already speaks this: `FLATSAT_HOST` points it at a socket
    instead of a cable, because with the sensor in line the sensor owns the
    port and the attacks reach the board through it. The framing on that
    socket is the board's own, so a simulator that serves it is
    indistinguishable from the sensor passing frames along.

    Two reasons it exists beside the pty. On macOS pyserial asks for a
    non-standard baud rate with an ioctl a pty does not implement, so
    921600 cannot be opened there at all. And in a classroom it removes
    dialout, udev and device permissions from the first hour of day one.
    """

    def __init__(self, host: str = "127.0.0.1", port: int = 5010) -> None:
        self.host, self.port = host, port
        self._server = None
        self._clients: list = []
        self._rx: dict = {}
        self.dropped = 0

    def open(self) -> str:
        import socket
        self._server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._server.bind((self.host, self.port))
        self._server.listen(8)
        self._server.setblocking(False)
        return f"{self.host}:{self.port}"

    def fileno(self) -> int:
        return self._server.fileno() if self._server else -1

    def selectable(self) -> list:
        out = [self._server] if self._server else []
        return out + list(self._clients)

    def accept_pending(self) -> None:
        if self._server is None:
            return
        while True:
            try:
                conn, _ = self._server.accept()
            except (BlockingIOError, OSError):
                return
            conn.setblocking(False)
            self._clients.append(conn)
            self._rx[conn] = b""

    def write(self, data: bytes) -> None:
        """Every connected client sees every frame, the way everything on a
        cable does. A client that is not reading gets its frames dropped and
        counted, rather than stalling the board."""
        for conn in list(self._clients):
            try:
                conn.sendall(data)
            except (BlockingIOError, OSError):
                self.dropped += 1
                self._drop(conn)

    def read_frames(self, deframe) -> list[bytes]:
        self.accept_pending()
        out: list[bytes] = []
        for conn in list(self._clients):
            try:
                chunk = conn.recv(4096)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError:
                self._drop(conn)
                continue
            if not chunk:
                self._drop(conn)
                continue
            buf = self._rx.get(conn, b"") + chunk
            frames, self._rx[conn] = deframe(buf)
            out.extend(frames)
        return out

    def _drop(self, conn) -> None:
        try:
            conn.close()
        except OSError:
            pass
        if conn in self._clients:
            self._clients.remove(conn)
        self._rx.pop(conn, None)

    def drop_clients(self) -> None:
        """What a reboot looks like from the other end: the connection dies
        mid-command. The attack scripts already handle that and reconnect."""
        for conn in list(self._clients):
            self._drop(conn)

    def close(self) -> None:
        self.drop_clients()
        if self._server is not None:
            try:
                self._server.close()
            except OSError:
                pass
            self._server = None
