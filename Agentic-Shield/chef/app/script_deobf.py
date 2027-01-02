"""Pure static script deobfuscators (PowerShell, BAT, VBScript, JS, PHP).

Strictly regex / token based — NEVER executes eval(), PowerShell, Node, or PHP.
"""

from __future__ import annotations

import base64
import re
import zlib
from typing import Any

from app.crypto_ops import MAX_OUTPUT_BYTES, op_aes_decrypt, utf16le_printable

_PS_ENC_RE = re.compile(r"(?:^|\s)-(?:e|en|enc|encodedcommand)\s+['\"]?([A-Za-z0-9+/=]{16,})['\"]?", re.I)
_PS_CHAR_ARR_RE = re.compile(r"(?:\[char\]\s*(?:0x[0-9a-f]+|\d+)(?:\s*\+\s*\[char\]\s*(?:0x[0-9a-f]+|\d+)){3,})", re.I)
_PS_FORMAT_RE = re.compile(r'\(\s*"((?:\{\d+\})+)"\s*-f\s*([^\)]+)\)', re.I)
_PS_JOIN_RE = re.compile(r"['\"]([ -~]{1,300})['\"]\s*-join\s*\(\s*([0-9,\s]+)\s*\)", re.I)
_FROM_CHAR_CODE_RE = re.compile(r"(?:String\.)?fromCharCode\(\s*([0-9,\s]+)\s*\)", re.I)
_VBS_CHR_RE = re.compile(r"(?:ChrW?\(\s*\d+\s*\)(?:\s*[&+]\s*ChrW?\(\s*\d+\s*\)){3,})", re.I)
_PHP_GZINFLATE_B64_RE = re.compile(r"gzinflate\s*\(\s*base64_decode\s*\(\s*['\"]([A-Za-z0-9+/=]{16,})['\"]\s*\)\s*\)", re.I)
_AES_KEY_ASSIGN_RE = re.compile(
    r"(?:\$|\b)(?:aes_?)?key\s*=\s*(?:\[Convert\]::FromBase64String\(\s*)?['\"]([A-Za-z0-9+/=]{16,64})['\"]",
    re.I,
)
_AES_IV_ASSIGN_RE = re.compile(
    r"(?:\$|\b)(?:aes_?)?iv\s*=\s*(?:\[Convert\]::FromBase64String\(\s*)?['\"]([A-Za-z0-9+/=]{16,44})['\"]",
    re.I,
)
_AES_CT_ASSIGN_RE = re.compile(
    r"(?:\$|\b)(?:ct|cipher|ciphertext|enc|payload|data)\s*=\s*(?:\[Convert\]::FromBase64String\(\s*)?['\"]([A-Za-z0-9+/=]{24,})['\"]",
    re.I,
)
_JS_PACKER_RE = re.compile(
    r"eval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\).*?"
    r"return\s+p\}\s*\(\s*'((?:\\'|[^'])*)'\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*'((?:\\'|[^'])*)'\.split\s*\(\s*'\|'\s*\)",
    re.S | re.I,
)


def op_ps_extract_enc(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    m = _PS_ENC_RE.search(s)
    if not m:
        return None
    blob = m.group(1)
    padded = blob + "=" * ((4 - len(blob) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
    except Exception:
        return None
    if not raw or len(raw) > MAX_OUTPUT_BYTES:
        return None
    u16 = utf16le_printable(raw)
    return u16.encode("utf-8") if u16 is not None else raw


def op_ps_deobfuscate(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    """Resolve PowerShell backticks, [char] concatenations, and ('{1}{0}' -f ...) reordering."""
    s = data.decode("utf-8", "ignore")
    out = s

    # 1. Resolve [char]N+[char]M... chains
    def _rep_chars(m: re.Match[str]) -> str:
        vals = re.findall(r"(0x[0-9a-f]+|\d+)", m.group(0), re.I)
        chars = []
        for v in vals:
            n = int(v, 16) if v.lower().startswith("0x") else int(v)
            if 0 <= n <= 1114111:
                chars.append(chr(n))
        return "".join(chars)

    out = _PS_CHAR_ARR_RE.sub(_rep_chars, out)

    # 2. Resolve ('{1}{0}' -f 'b','a') string format reordering
    def _rep_fmt(m: re.Match[str]) -> str:
        indices = [int(i) for i in re.findall(r"\{(\d+)\}", m.group(1))]
        parts = re.findall(r"'([^']*)'|\"([^\"]*)\"", m.group(2))
        strs = [a or b for a, b in parts]
        if not strs or any(i >= len(strs) for i in indices):
            return m.group(0)
        return "".join(strs[i] for i in indices)

    out = _PS_FORMAT_RE.sub(_rep_fmt, out)

    # 3. Strip PowerShell escape backticks inside words
    if "`" in out:
        out = out.replace("`", "")

    # 4. Collapse simple adjacent quoted string concat ('ht'+'tp')
    out = re.sub(r"'\s*\+\s*'", "", out)
    out = re.sub(r'"\s*\+\s*"', "", out)

    b = out.encode("utf-8")
    return b if out != s and len(b) <= MAX_OUTPUT_BYTES else None


def op_bat_deobfuscate(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    if s.count("^") < 3 and '""' not in s and "''" not in s:
        return None
    # Require caret-split letters (e.g., p^o^w^e^r) and abstain on JS/source bitwise XOR
    if not re.search(r"[A-Za-z]\^[A-Za-z]", s):
        return None
    low = s.lower()
    if any(m in low for m in ("function(", "function ", "var ", "const ", "let ", "return ")):
        return None
    out = s.replace("^", "")
    out = re.sub(r'""|\'\'', "", out)
    return out.encode("utf-8") if out != s else None


def op_vbs_chr_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    if not _VBS_CHR_RE.search(s):
        return None

    def _rep_vbs(m: re.Match[str]) -> str:
        nums = [int(x) for x in re.findall(r"\d+", m.group(0))]
        return "".join(chr(n) for n in nums if 0 <= n <= 1114111)

    out = _VBS_CHR_RE.sub(_rep_vbs, s)
    return out.encode("utf-8") if out != s and len(out) <= MAX_OUTPUT_BYTES else None


def op_unicode_unescape(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    if "\\u" not in s and "\\x" not in s:
        return None
    out = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
    out = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), out)
    return out.encode("utf-8") if out != s else None


def op_from_char_code(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    m = _FROM_CHAR_CODE_RE.search(s)
    if not m:
        return None
    try:
        nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip()]
        if not nums or any(n < 0 or n > 1114111 for n in nums):
            return None
        return "".join(chr(n) for n in nums).encode("utf-8")
    except Exception:
        return None


def _base_encode_int(num: int, base: int) -> str:
    alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
    if base < 2 or base > len(alphabet):
        return str(num)
    if num == 0:
        return "0"
    digits = []
    n = num
    while n > 0:
        digits.append(alphabet[n % base])
        n //= base
    return "".join(reversed(digits))


def op_js_packer_unpack(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    """Pure Python unpacker for Dean Edwards' JS Packer eval(function(p,a,c,k,e,d)...)."""
    s = data.decode("utf-8", "ignore")
    m = _JS_PACKER_RE.search(s)
    if not m:
        return None
    payload = m.group(1).replace("\\'", "'").replace("\\\\", "\\")
    radix = int(m.group(2))
    count = int(m.group(3))
    symtab = m.group(4).split("|")
    if radix < 2 or radix > 62 or count > 20_000:
        return None
    lookup: dict[str, str] = {}
    for i in range(min(count, len(symtab))):
        key = _base_encode_int(i, radix)
        if symtab[i]:
            lookup[key] = symtab[i]
    out = re.sub(r"\b[0-9a-zA-Z]+\b", lambda wm: lookup.get(wm.group(0), wm.group(0)), payload)
    b = out.encode("utf-8")
    return b if out != s and len(b) <= MAX_OUTPUT_BYTES else None


def op_php_gzinflate_b64(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    m = _PHP_GZINFLATE_B64_RE.search(s)
    if not m:
        return None
    blob = m.group(1)
    padded = blob + "=" * ((4 - len(blob) % 4) % 4)
    try:
        raw = base64.b64decode(padded, validate=False)
        dec = zlib.decompressobj(-zlib.MAX_WBITS)
        out = dec.decompress(raw, MAX_OUTPUT_BYTES + 1)
        return out if out and len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def _try_b64_or_hex(val: str) -> bytes | None:
    v = val.strip()
    if re.fullmatch(r"(?:[0-9a-fA-F]{2})+", v) and len(v) in (32, 48, 64) or (len(v) >= 32 and re.fullmatch(r"(?:[0-9a-fA-F]{2})+", v)):
        try:
            return bytes.fromhex(v)
        except Exception:
            pass
    try:
        padded = v + "=" * ((4 - len(v) % 4) % 4)
        return base64.b64decode(padded, validate=False)
    except Exception:
        return None


def op_ps_inline_aes_decrypt(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    """Extract inline AES Key + IV + Ciphertext literals from PowerShell/script loaders and decrypt locally."""
    s = data.decode("utf-8", "ignore")
    if "aes" not in s.lower() and "rijndael" not in s.lower():
        return None
    mk = _AES_KEY_ASSIGN_RE.search(s)
    mct = _AES_CT_ASSIGN_RE.search(s)
    if not mk or not mct:
        return None
    key_b = _try_b64_or_hex(mk.group(1))
    ct_b = _try_b64_or_hex(mct.group(1))
    if not key_b or len(key_b) not in (16, 24, 32) or not ct_b or len(ct_b) % 16 != 0:
        return None
    miv = _AES_IV_ASSIGN_RE.search(s)
    mode = "ecb" if ("ecb" in s.lower() and not miv) else "cbc"
    if mode == "cbc":
        if not miv:
            return None
        iv_b = _try_b64_or_hex(miv.group(1))
        if not iv_b or len(iv_b) != 16:
            return None
        return op_aes_decrypt(ct_b, {"mode": "cbc", "key_hex": key_b.hex(), "iv_hex": iv_b.hex(), "unpad": True})
    return op_aes_decrypt(ct_b, {"mode": "ecb", "key_hex": key_b.hex(), "unpad": True})
