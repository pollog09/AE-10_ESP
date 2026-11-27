"""The secure link, ported from secure_link.cpp.

AES-128-ECB with a fixed key compiled into the firmware, and a two-octet
big-endian length in front of the plaintext, zero padded to a block. No IV,
no counter, no authentication tag. That is the whole scheme, and every one of
its weaknesses is a lab.

The cipher comes from a library when one is installed and from the pure
Python implementation below when none is. The fallback exists because this
simulator has to run on a laptop that has installed nothing, and because a
bench that refuses to start on a missing dependency teaches nothing about
satellites.
"""
from __future__ import annotations

BLOCK = 16
META = 2

#: secure_link.cpp:24. Sixteen printable octets, which is what makes the
#: lab 2.1 recovery method work: an isolated printable run of exactly the
#: key length, invisible to entropy analysis.
KEY = b"PWNsatLabKey1234"

#: SPP_MAX_PAYLOAD_CHUNK, spp.h:16. Both encode and decode refuse anything
#: longer, and so does the firmware.
MAX_CHUNK = 200


# --------------------------------------------------------------------------
# The cipher. A library if there is one, the implementation below if not.
# --------------------------------------------------------------------------

def _library_ecb():
    try:
        from Cryptodome.Cipher import AES
    except ImportError:
        try:
            from Crypto.Cipher import AES
        except ImportError:
            return None

    def run(data: bytes, key: bytes, encrypt: bool) -> bytes:
        c = AES.new(key, AES.MODE_ECB)
        return c.encrypt(data) if encrypt else c.decrypt(data)

    return run


_SBOX: list[int] = []
_INV_SBOX: list[int] = []
_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _gf_mul(a: int, b: int) -> int:
    r = 0
    while b:
        if b & 1:
            r ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return r


def _build_tables() -> None:
    """The same construction secure_link.cpp runs at first use: the S-box is
    computed from the field inverse rather than written down as a table."""
    if _SBOX:
        return
    sbox = [0] * 256
    inv = [0] * 256
    for i in range(256):
        if i == 0:
            x = 0
        else:
            # The multiplicative inverse, as a^254 in GF(2^8).
            x, e, base = 1, 254, i
            while e:
                if e & 1:
                    x = _gf_mul(x, base)
                base = _gf_mul(base, base)
                e >>= 1
        rot = lambda v, n: ((v << n) | (v >> (8 - n))) & 0xFF  # noqa: E731
        s = 0x63 ^ x ^ rot(x, 1) ^ rot(x, 2) ^ rot(x, 3) ^ rot(x, 4)
        sbox[i] = s
        inv[s] = i
    _SBOX.extend(sbox)
    _INV_SBOX.extend(inv)


def _expand_key(key: bytes) -> list[int]:
    _build_tables()
    rk = list(key)
    rcon_i = 1
    while len(rk) < 176:
        t = rk[-4:]
        if len(rk) % 16 == 0:
            t = [_SBOX[t[1]] ^ _RCON[rcon_i], _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]]
            rcon_i += 1
        for i in range(4):
            rk.append(rk[-16] ^ t[i])
    return rk


def _shift_rows(s: list[int], inverse: bool = False) -> None:
    if inverse:
        s[1], s[5], s[9], s[13] = s[13], s[1], s[5], s[9]
        s[3], s[7], s[11], s[15] = s[7], s[11], s[15], s[3]
    else:
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
    s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]


def _mix_columns(s: list[int], inverse: bool = False) -> None:
    coeff = (0x0E, 0x0B, 0x0D, 0x09) if inverse else (0x02, 0x03, 0x01, 0x01)
    for col in range(4):
        o = col * 4
        a = s[o:o + 4]
        for row in range(4):
            s[o + row] = (
                _gf_mul(a[0], coeff[(0 - row) % 4])
                ^ _gf_mul(a[1], coeff[(1 - row) % 4])
                ^ _gf_mul(a[2], coeff[(2 - row) % 4])
                ^ _gf_mul(a[3], coeff[(3 - row) % 4])
            )


def _block(data: bytes, rk: list[int], encrypt: bool) -> bytes:
    s = list(data)
    if encrypt:
        for i in range(16):
            s[i] ^= rk[i]
        for rnd in range(1, 10):
            for i in range(16):
                s[i] = _SBOX[s[i]]
            _shift_rows(s)
            _mix_columns(s)
            for i in range(16):
                s[i] ^= rk[rnd * 16 + i]
        for i in range(16):
            s[i] = _SBOX[s[i]]
        _shift_rows(s)
        for i in range(16):
            s[i] ^= rk[160 + i]
    else:
        for i in range(16):
            s[i] ^= rk[160 + i]
        for rnd in range(9, 0, -1):
            _shift_rows(s, inverse=True)
            for i in range(16):
                s[i] = _INV_SBOX[s[i]]
            for i in range(16):
                s[i] ^= rk[rnd * 16 + i]
            _mix_columns(s, inverse=True)
        _shift_rows(s, inverse=True)
        for i in range(16):
            s[i] = _INV_SBOX[s[i]]
        for i in range(16):
            s[i] ^= rk[i]
    return bytes(s)


def _pure_ecb(data: bytes, key: bytes, encrypt: bool) -> bytes:
    rk = _expand_key(key)
    return b"".join(_block(data[i:i + 16], rk, encrypt)
                    for i in range(0, len(data), 16))


_ECB = _library_ecb() or _pure_ecb

#: True when a C library is doing the work. Only used to warn that a classroom
#: of twenty boards on pure Python will be slower.
HAVE_LIBRARY = _library_ecb() is not None


# --------------------------------------------------------------------------
# The wrapper, secure_link.cpp:secureLinkEncodePayload / DecodePayload
# --------------------------------------------------------------------------

def padded_len(plain_len: int) -> int:
    return (plain_len + META + BLOCK - 1) & ~(BLOCK - 1)


def encode(plain: bytes, key: bytes = KEY) -> bytes | None:
    """None when the firmware would have returned false."""
    total = padded_len(len(plain))
    if total > MAX_CHUNK:
        return None
    buf = len(plain).to_bytes(2, "big") + plain
    return _ECB(buf.ljust(total, b"\x00"), key, True)


def decode(cipher: bytes, key: bytes = KEY) -> bytes | None:
    """None when the firmware would have returned false.

    The three refusals are exactly the firmware's: an empty or non-block
    length, a length over the chunk limit, and a declared plaintext length
    that does not fit inside what was decrypted. The last one is the only
    integrity check in the scheme, and it is why a frame encrypted under the
    wrong key is usually, but not always, refused.
    """
    if not cipher or len(cipher) % BLOCK:
        return None
    if len(cipher) > MAX_CHUNK:
        return None
    plain = _ECB(cipher, key, False)
    n = (plain[0] << 8) | plain[1]
    if n > len(cipher) - META or n > MAX_CHUNK:
        return None
    return plain[META:META + n]
