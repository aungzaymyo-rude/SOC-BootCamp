"""Minimal, pure-Python FIPS-197 AES-128/192/256 ECB/CBC helper (zero external deps).

Used as an offline fallback when `cryptography` is not installed. Strictly
bounded and never executes untrusted code or external binaries.
"""

from __future__ import annotations

_SBOX = (
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
)
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_INV_SBOX = tuple(_INV_SBOX)

_RCON = (0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else (a << 1) & 0xFF


def _gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = _xtime(a)
        b >>= 1
    return p


def _expand_key(key: bytes) -> list[bytes]:
    nk = len(key) // 4
    if nk not in (4, 6, 8):
        raise ValueError("AES key must be 16, 24, or 32 bytes")
    nr = nk + 6
    w = [list(key[i : i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        temp = list(w[i - 1])
        if i % nk == 0:
            temp = [_SBOX[temp[(j + 1) % 4]] for j in range(4)]
            temp[0] ^= _RCON[i // nk]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[b] for b in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return [bytes(b for word in w[r * 4 : (r + 1) * 4] for b in word) for r in range(nr + 1)]


def _add_rk(s: list[int], rk: bytes) -> None:
    for i in range(16):
        s[i] ^= rk[i]


def _encrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    s = list(block)
    _add_rk(s, rks[0])
    nr = len(rks) - 1
    for r in range(1, nr + 1):
        s = [_SBOX[b] for b in s]
        # ShiftRows (column-major layout)
        s = [
            s[0], s[5], s[10], s[15],
            s[4], s[9], s[14], s[3],
            s[8], s[13], s[2], s[7],
            s[12], s[1], s[6], s[11],
        ]
        if r < nr:
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                s[i] = _gmul(a0, 2) ^ _gmul(a1, 3) ^ a2 ^ a3
                s[i + 1] = a0 ^ _gmul(a1, 2) ^ _gmul(a2, 3) ^ a3
                s[i + 2] = a0 ^ a1 ^ _gmul(a2, 2) ^ _gmul(a3, 3)
                s[i + 3] = _gmul(a0, 3) ^ a1 ^ a2 ^ _gmul(a3, 2)
        _add_rk(s, rks[r])
    return bytes(s)


def _decrypt_block(block: bytes, rks: list[bytes]) -> bytes:
    s = list(block)
    nr = len(rks) - 1
    _add_rk(s, rks[nr])
    for r in range(nr - 1, -1, -1):
        # InvShiftRows
        s = [
            s[0], s[13], s[10], s[7],
            s[4], s[1], s[14], s[11],
            s[8], s[5], s[2], s[15],
            s[12], s[9], s[6], s[3],
        ]
        s = [_INV_SBOX[b] for b in s]
        _add_rk(s, rks[r])
        if r > 0:
            for c in range(4):
                i = c * 4
                a0, a1, a2, a3 = s[i], s[i + 1], s[i + 2], s[i + 3]
                s[i] = _gmul(a0, 14) ^ _gmul(a1, 11) ^ _gmul(a2, 13) ^ _gmul(a3, 9)
                s[i + 1] = _gmul(a0, 9) ^ _gmul(a1, 14) ^ _gmul(a2, 11) ^ _gmul(a3, 13)
                s[i + 2] = _gmul(a0, 13) ^ _gmul(a1, 9) ^ _gmul(a2, 14) ^ _gmul(a3, 11)
                s[i + 3] = _gmul(a0, 11) ^ _gmul(a1, 13) ^ _gmul(a2, 9) ^ _gmul(a3, 14)
    return bytes(s)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len]) * pad_len


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        return data
    pad_len = data[-1]
    if 1 <= pad_len <= block_size and data[-pad_len:] == bytes([pad_len]) * pad_len:
        return data[:-pad_len]
    return data


def aes_encrypt(data: bytes, key: bytes, mode: str = "cbc", iv: bytes | None = None, pad: bool = True) -> bytes:
    rks = _expand_key(key)
    buf = pkcs7_pad(data) if pad else data
    if len(buf) % 16 != 0:
        raise ValueError("AES input length must be a multiple of 16 bytes")
    m = mode.lower()
    if m == "ecb":
        return b"".join(_encrypt_block(buf[i : i + 16], rks) for i in range(0, len(buf), 16))
    if m == "cbc":
        if not iv or len(iv) != 16:
            raise ValueError("AES-CBC requires a 16-byte IV")
        prev = iv
        out = bytearray()
        for i in range(0, len(buf), 16):
            xored = bytes(a ^ b for a, b in zip(buf[i : i + 16], prev))
            ct = _encrypt_block(xored, rks)
            out.extend(ct)
            prev = ct
        return bytes(out)
    raise ValueError(f"Unsupported AES mode: {mode}")


def aes_decrypt(data: bytes, key: bytes, mode: str = "cbc", iv: bytes | None = None, unpad: bool = True) -> bytes:
    if not data or len(data) % 16 != 0:
        raise ValueError("AES ciphertext length must be a positive multiple of 16 bytes")
    m = mode.lower()
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore

        cipher_mode = modes.ECB() if m == "ecb" else modes.CBC(iv)  # type: ignore[arg-type]
        if m == "cbc" and (not iv or len(iv) != 16):
            raise ValueError("AES-CBC requires a 16-byte IV")
        dec = Cipher(algorithms.AES(key), cipher_mode).decryptor()
        out = dec.update(data) + dec.finalize()
        return pkcs7_unpad(out) if unpad else out
    except ImportError:
        pass

    rks = _expand_key(key)
    if m == "ecb":
        out = b"".join(_decrypt_block(data[i : i + 16], rks) for i in range(0, len(data), 16))
        return pkcs7_unpad(out) if unpad else out
    if m == "cbc":
        if not iv or len(iv) != 16:
            raise ValueError("AES-CBC requires a 16-byte IV")
        prev = iv
        buf = bytearray()
        for i in range(0, len(data), 16):
            ct = data[i : i + 16]
            pt = _decrypt_block(ct, rks)
            buf.extend(a ^ b for a, b in zip(pt, prev))
            prev = ct
        out = bytes(buf)
        return pkcs7_unpad(out) if unpad else out
    raise ValueError(f"Unsupported AES mode: {mode}")
