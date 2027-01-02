"""Pure, bounded cryptographic, encoding, and compression primitives.

Zero eval(), zero exec(), zero shell commands. Every decompression call enforces
`MAX_OUTPUT_BYTES` against zip-bombs / decompression-bomb DoS attacks.
"""

from __future__ import annotations

import base64
import bz2
import html
import json
import lzma
import math
import quopri
import re
import urllib.parse
import zlib
from collections import Counter
from typing import Any

from app.aes_pure import aes_decrypt

MAX_INPUT_BYTES = 262_144       # 256 KiB
MAX_OUTPUT_BYTES = 262_144      # 256 KiB
XOR_MIN_PRINTABLE = 0.88

_STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_SOC_KEYWORDS = (
    "http://", "https://", "hxxp://", "hxxps://", "powershell", "pwsh",
    "invoke-expression", "iex", "invoke-webrequest", "iwr", "downloadstring",
    "downloadfile", "net.webclient", "start-process", "cmd.exe", "rundll32",
    "mshta", "certutil", "bitsadmin", "regsvr32", "wscript", "cscript",
    "frombase64string", "memorystream", "gzipstream", "bypass", "hidden",
    "/bin/sh", "/bin/bash", "curl ", "wget ", "chmod ", "nc ", "python -c",
    "createobject", "wscript.shell", "xmlhttp", "eval(", "exec(",
    "comsvcs", "minidump", "lsass", "whoami", "net user", "schtasks",
    "<?php", "system(", "passthru(", "shell_exec(", "alert(", "document.",
    "/etc/shadow", "/etc/passwd", "/etc/sudoers", "cat /", "authorized_keys",
)


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def printable_ratio(data: bytes) -> float:
    if not data:
        return 0.0
    return sum(1 for b in data if 32 <= b <= 126 or b in (9, 10, 13)) / len(data)


def magic_type(data: bytes) -> str:
    if data.startswith(b"\x1f\x8b"):
        return "gzip"
    if data.startswith(b"BZh"):
        return "bzip2"
    if data.startswith(b"\xfd7zXZ\x00"):
        return "xz_lzma"
    if data.startswith(b"MZ"):
        return "pe_executable"
    if data.startswith(b"\x7fELF"):
        return "elf_binary"
    if data.startswith(b"PK\x03\x04"):
        return "zip_archive"
    if data.startswith(b"%PDF-"):
        return "pdf"
    if len(data) >= 2 and data[0] == 0x78 and data[1] in (0x01, 0x9C, 0xDA):
        return "zlib"
    return ""


def utf16le_printable(data: bytes) -> str | None:
    if len(data) < 6 or len(data) % 2 != 0:
        return None
    zeros_odd = sum(1 for i in range(1, len(data), 2) if data[i] == 0)
    if zeros_odd / (len(data) // 2) < 0.70:
        return None
    try:
        txt = data.decode("utf-16le")
    except Exception:
        return None
    return txt if printable_ratio(txt.encode("utf-8", "ignore")) >= 0.85 else None


def op_base64(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore").strip()
    if len(s) < 8:
        return None
    compact = re.sub(r"\s+", "", s).strip("\"'")
    alphabet = str((params or {}).get("alphabet") or "").strip()
    if alphabet and len(alphabet) == 64:
        trans = str.maketrans(alphabet, _STD_B64)
        compact = compact.translate(trans)
    if len(compact) < 8 or not re.fullmatch(r"[A-Za-z0-9+/_-]+=*", compact):
        return None
    if not alphabet and len(compact) < 16 and compact.isalpha() and (compact.islower() or compact.isupper()):
        return None
    padded = compact + "=" * ((4 - len(compact) % 4) % 4)
    try:
        out = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
    except Exception:
        return None
    return out if out and out != data and len(out) <= MAX_OUTPUT_BYTES else None


def op_base32(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = re.sub(r"\s+", "", data.decode("ascii", "ignore")).upper()
    if len(s) < 16 or not re.fullmatch(r"[A-Z2-7]+=*", s):
        return None
    padded = s + "=" * ((8 - len(s) % 8) % 8)
    try:
        out = base64.b32decode(padded, casefold=False)
    except Exception:
        return None
    return out if out and out != data and printable_ratio(out) >= 0.75 and len(out) <= MAX_OUTPUT_BYTES else None


def op_base85(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore").strip()
    if len(s) < 10 or " " in s:
        return None
    try:
        out = base64.b85decode(s)
    except Exception:
        return None
    return out if out and out != data and printable_ratio(out) >= 0.80 and len(out) <= MAX_OUTPUT_BYTES else None


def op_utf16le_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    txt = utf16le_printable(data)
    return txt.encode("utf-8") if txt is not None else None


def op_url_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    if "%" not in s:
        return None
    out = urllib.parse.unquote(s)
    b = out.encode("utf-8")
    return b if out != s and len(b) <= MAX_OUTPUT_BYTES else None


def op_html_unescape(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    if "&" not in s or ";" not in s:
        return None
    out = html.unescape(s)
    return out.encode("utf-8") if out != s and len(out) <= MAX_OUTPUT_BYTES else None


def op_hex_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore").strip()
    if len(s) < 6:
        return None
    cleaned = re.sub(r"(?:\\x|0x|[\s:,;-])+", "", s, flags=re.I)
    if len(cleaned) < 6 or len(cleaned) % 2 != 0 or not re.fullmatch(r"[0-9a-fA-F]+", cleaned):
        return None
    try:
        out = bytes.fromhex(cleaned)
    except Exception:
        return None
    return out if out and out != data and len(out) <= MAX_OUTPUT_BYTES else None


def _bounded_zlib(data: bytes, wbits: int) -> bytes | None:
    try:
        dec = zlib.decompressobj(wbits)
        out = dec.decompress(data, MAX_OUTPUT_BYTES + 1)
        if not out or len(out) > MAX_OUTPUT_BYTES or dec.unconsumed_tail:
            return None
        return out
    except Exception:
        return None


def op_gunzip(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    return _bounded_zlib(data, 16 + zlib.MAX_WBITS) if data.startswith(b"\x1f\x8b") else None


def op_zlib_inflate(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    if len(data) < 2 or data[0] != 0x78 or data[1] not in (0x01, 0x9C, 0xDA):
        return None
    return _bounded_zlib(data, zlib.MAX_WBITS)


def op_raw_deflate(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    return _bounded_zlib(data, -zlib.MAX_WBITS) if len(data) >= 4 and shannon_entropy(data) >= 4.5 else None


def op_bzip2(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    if not data.startswith(b"BZh"):
        return None
    try:
        dec = bz2.BZ2Decompressor()
        out = dec.decompress(data, max_length=MAX_OUTPUT_BYTES + 1)
        return out if out and len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def op_lzma(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    if not (data.startswith(b"\xfd7zXZ\x00") or data.startswith(b"\x5d\x00")):
        return None
    try:
        dec = lzma.LZMADecompressor()
        out = dec.decompress(data, max_length=MAX_OUTPUT_BYTES + 1)
        return out if out and len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def op_rot13(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore")
    if len(s) < 8:
        return None
    low_orig = s.lower()
    if any(m in low_orig for m in ("function", "var ", "const ", "let ", "return ", "http://", "https://", "powershell")):
        return None
    chars = []
    for ch in s:
        if "a" <= ch <= "z":
            chars.append(chr((ord(ch) - 97 + 13) % 26 + 97))
        elif "A" <= ch <= "Z":
            chars.append(chr((ord(ch) - 65 + 13) % 26 + 65))
        else:
            chars.append(ch)
    out = "".join(chars).encode("ascii")
    low = out.decode("ascii", "ignore").lower()
    hits = sum(1 for k in _STRONG_SHIFT_KEYWORDS if k in low)
    return out if (hits >= 2 or "http://" in low or "https://" in low or "powershell" in low) else None


def op_reverse(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    if len(data) < 8 or printable_ratio(data) < 0.85:
        return None
    rev = data[::-1]
    low = rev.decode("utf-8", "ignore").lower()
    orig_low = data.decode("utf-8", "ignore").lower()
    return rev if sum(1 for k in _SOC_KEYWORDS if k in low) > sum(1 for k in _SOC_KEYWORDS if k in orig_low) else None


def op_xor(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    key_hex = str((params or {}).get("key_hex") or "").strip()
    if not key_hex:
        return None
    try:
        key = bytes.fromhex(key_hex)
    except Exception:
        return None
    if not key:
        return None
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def op_rc4(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    """Pure Python RC4 KSA+PRGA stream cipher transform (zero external crypto deps)."""
    p = params or {}
    key: bytes | None = None
    if p.get("key_hex"):
        try:
            key = bytes.fromhex(str(p["key_hex"]).strip())
        except Exception:
            return None
    elif p.get("key_utf8"):
        key = str(p["key_utf8"]).encode("utf-8")
    if not key or not data or len(data) > MAX_OUTPUT_BYTES:
        return None
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray(len(data))
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def op_strip_substring(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    target = str((params or {}).get("find") or "")
    if not target:
        return None
    s = data.decode("utf-8", "ignore")
    out = s.replace(target, "")
    return out.encode("utf-8") if out != s else None


def _decode_param_bytes(params: dict[str, Any], prefix: str) -> bytes | None:
    if params.get(f"{prefix}_hex"):
        try:
            return bytes.fromhex(str(params[f"{prefix}_hex"]).strip())
        except Exception:
            return None
    if params.get(f"{prefix}_b64"):
        try:
            blob = str(params[f"{prefix}_b64"]).strip()
            return base64.b64decode(blob + "=" * ((4 - len(blob) % 4) % 4), validate=False)
        except Exception:
            return None
    if params.get(f"{prefix}_utf8"):
        return str(params[f"{prefix}_utf8"]).encode("utf-8")
    return None


def op_aes_decrypt(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    """Bounded AES-128/192/256 CBC/ECB decryption (uses `cryptography` or pure-Python FIPS-197)."""
    p = params or {}
    key = _decode_param_bytes(p, "key")
    if not key or len(key) not in (16, 24, 32):
        return None
    mode = str(p.get("mode") or "cbc").strip().lower()
    if mode not in ("cbc", "ecb"):
        return None
    iv = _decode_param_bytes(p, "iv") if mode == "cbc" else None
    if mode == "cbc" and (not iv or len(iv) != 16):
        return None
    unpad = bool(p.get("unpad", True))
    if not data or len(data) > MAX_OUTPUT_BYTES or len(data) % 16 != 0:
        return None
    try:
        out = aes_decrypt(data, key, mode=mode, iv=iv, unpad=unpad)
        return out if out and len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def op_b64_url_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = re.sub(r"\s+", "", data.decode("ascii", "ignore"))
    if len(s) < 16 or ("-" not in s and "_" not in s):
        return None
    if not re.fullmatch(r"[A-Za-z0-9\-_=]+", s):
        return None
    try:
        padded = s + "=" * ((4 - len(s) % 4) % 4)
        out = base64.urlsafe_b64decode(padded)
        return out if out and len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def op_quoted_printable_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("latin-1", "ignore")
    has_qp_run = bool(re.search(r"(?:=[0-9A-Fa-f]{2}){2,}", s))
    has_qp_marker = bool(re.search(r"=(?:3[dD]|20|2[fF]|3[aA]|2[eE])", s)) or ("=\r\n" in s) or ("=\n" in s)
    if not (has_qp_run or has_qp_marker):
        return None
    # Abstain on JS/source code that happens to contain assignment expressions like `a=20;`
    low = s.lower()
    if not has_qp_run and any(m in low for m in ("function(", "function ", "var ", "const ", "let ", "return ")):
        return None
    try:
        out = quopri.decodestring(data)
        return out if out and out != data and len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def op_jwt_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore")
    m = re.search(r"\b(eyJ[A-Za-z0-9_-]{6,})\.(eyJ[A-Za-z0-9_-]{6,})\.([A-Za-z0-9_-]{6,})\b", s)
    if not m:
        return None
    try:
        hdr_b = base64.urlsafe_b64decode(m.group(1) + "=" * ((4 - len(m.group(1)) % 4) % 4))
        pay_b = base64.urlsafe_b64decode(m.group(2) + "=" * ((4 - len(m.group(2)) % 4) % 4))
        hdr = json.loads(hdr_b.decode("utf-8"))
        pay = json.loads(pay_b.decode("utf-8"))
        out = json.dumps({"jwt_header": hdr, "jwt_payload": pay}, ensure_ascii=False).encode("utf-8")
        return out if len(out) <= MAX_OUTPUT_BYTES else None
    except Exception:
        return None


def op_binary_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore").strip()
    if len(s) < 32 or not re.fullmatch(r"(?:[01]{8}[\s,;:]*){4,}", s):
        return None
    bits = re.findall(r"[01]{8}", s)
    out = bytes(int(b, 2) for b in bits)
    return out if out and len(out) <= MAX_OUTPUT_BYTES else None


def op_octal_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore")
    if len(re.findall(r"\\[0-3]?[0-7]{2}", s)) < 4:
        return None
    out = re.sub(r"\\([0-3]?[0-7]{2})", lambda m: chr(int(m.group(1), 8)), s).encode("utf-8")
    return out if out != data and len(out) <= MAX_OUTPUT_BYTES else None


def op_decimal_decode(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore").strip()
    if not re.fullmatch(r"(?:\d{2,3}[\s,;:]+){5,}\d{2,3}", s):
        return None
    nums = [int(x) for x in re.findall(r"\d+", s)]
    if any(n < 9 or n > 126 for n in nums):
        return None
    return bytes(nums)


def op_hex_dump_parse(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore")
    lines = [ln for ln in s.splitlines() if re.match(r"^[0-9a-fA-F]{4,8}:\s+(?:[0-9a-fA-F]{2}\s+){4,}", ln)]
    if len(lines) < 1:
        return None
    hex_bytes: list[str] = []
    for ln in lines:
        body = ln.split(":", 1)[1].split("  ", 1)[0]
        hex_bytes.extend(re.findall(r"\b[0-9a-fA-F]{2}\b", body))
    if len(hex_bytes) < 8:
        return None
    out = bytes.fromhex("".join(hex_bytes))
    return out if len(out) <= MAX_OUTPUT_BYTES else None


def op_json_unescape(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("utf-8", "ignore")
    if '\\"' not in s and "\\/" not in s and "\\n" not in s:
        return None
    out = s.replace('\\"', '"').replace("\\/", "/").replace("\\n", "\n").replace("\\t", "\t").replace("\\\\", "\\")
    return out.encode("utf-8") if out != s and len(out) <= MAX_OUTPUT_BYTES else None


_STRONG_SHIFT_KEYWORDS = (
    "http://", "https://", "hxxp://", "hxxps://", "powershell",
    "invoke-expression", "invoke-webrequest", "downloadstring", "downloadfile",
    "net.webclient", "start-process", "cmd.exe", "rundll32", "mshta",
    "certutil", "bitsadmin", "regsvr32", "wscript", "cscript",
    "frombase64string", "memorystream", "gzipstream", "/bin/sh", "/bin/bash",
    "curl ", "wget ", "chmod ", "python -c", "createobject", "comsvcs",
    "minidump", "lsass", "whoami", "schtasks", "<?php", "shell_exec(",
    "system(", "passthru(", "/etc/shadow", "/etc/passwd", "authorized_keys",
)


def op_caesar_brute(data: bytes, params: dict[str, Any] | None = None) -> bytes | None:
    s = data.decode("ascii", "ignore")
    if len(s) < 12 or printable_ratio(data) < 0.85:
        return None
    low_orig = s.lower()
    if any(k in low_orig for k in ("http://", "https://", "ssh ", "curl ", "wget ", "powershell", "invoke-")):
        return None
    orig_hits = sum(1 for k in _STRONG_SHIFT_KEYWORDS if k in low_orig)
    best: bytes | None = None
    best_hits = orig_hits
    for shift in range(1, 26):
        if shift == 13:
            continue  # handled by rot13
        chars = []
        for ch in s:
            if "a" <= ch <= "z":
                chars.append(chr((ord(ch) - 97 + shift) % 26 + 97))
            elif "A" <= ch <= "Z":
                chars.append(chr((ord(ch) - 65 + shift) % 26 + 65))
            else:
                chars.append(ch)
        cand_s = "".join(chars)
        low = cand_s.lower()
        hits = sum(1 for k in _STRONG_SHIFT_KEYWORDS if k in low)
        if hits > best_hits and (hits >= 2 or "http://" in low or "https://" in low or "powershell" in low):
            best_hits = hits
            best = cand_s.encode("ascii")
    return best


def find_single_byte_xor(data: bytes, scorer) -> tuple[bytes, int] | None:
    if len(data) < 12 or len(data) > 8_192:
        return None
    if shannon_entropy(data) >= 7.3:
        return None
    s_strip = data.decode("ascii", "ignore").strip()
    if len(s_strip) >= 16 and re.fullmatch(r"(?:[0-9a-fA-F]{2}[\s:]?)+", s_strip):
        return None
    if printable_ratio(data) >= 0.90:
        low_in = data.decode("utf-8", "ignore").lower()
        if any(k in low_in for k in _SOC_KEYWORDS) or any(m in low_in for m in ("function", "var ", "const ", "let ", "return ", "import ", "class ")):
            return None
    best_score = scorer(data, 0) + 12.0
    best: tuple[bytes, int] | None = None
    for k in range(1, 256):
        cand = bytes(b ^ k for b in data)
        if printable_ratio(cand) < XOR_MIN_PRINTABLE:
            continue
        txt_c = cand.decode("ascii", "ignore")
        if sum(1 for ch in txt_c if ch.isalpha()) / max(1, len(txt_c)) < 0.50:
            continue
        low_c = txt_c.lower()
        has_kw = any(kw in low_c for kw in _SOC_KEYWORDS)
        if not has_kw:
            if " " not in txt_c:
                continue
            cmd_ok = sum(1 for ch in txt_c if ch.isalnum() or ch in " .:/-_@#?=&'\"()[]\\,;") / max(1, len(txt_c))
            if cmd_ok < 0.90:
                continue
        sc = scorer(cand, 0)
        if sc > best_score:
            best_score = sc
            best = (cand, k)
    return best


def find_multibyte_xor(data: bytes, scorer, max_key_len: int = 8) -> tuple[bytes, bytes] | None:
    """Repeating-key XOR cracker via per-column English/ASCII frequency scoring."""
    if len(data) < 28 or len(data) > 4_096:
        return None
    if shannon_entropy(data) >= 7.2:
        return None
    s_strip = data.decode("ascii", "ignore").strip()
    if len(s_strip) >= 16 and re.fullmatch(r"(?:[0-9a-fA-F]{2}[\s:]?)+", s_strip):
        return None
    # Skip already-readable source code / SOC plaintext (prevents wasting ~460ms/node on plain JS/PS)
    if printable_ratio(data) >= 0.92:
        low_in = data.decode("utf-8", "ignore").lower()
        if any(k in low_in for k in _SOC_KEYWORDS) or any(m in low_in for m in ("function", "var ", "const ", "let ", "return ", "import ", "class ")):
            return None
    base_score = scorer(data, 0) + 18.0
    best: tuple[bytes, bytes] | None = None
    best_score = base_score
    common = b" etaoinshrdlu/:-.()"
    for klen in range(2, max_key_len + 1):
        key = bytearray()
        valid = True
        for offset in range(klen):
            col = data[offset::klen]
            if not col:
                valid = False
                break
            best_b = 0
            best_col_sc = -1.0
            for kb in range(256):
                dec_col = bytes(x ^ kb for x in col)
                pr = printable_ratio(dec_col)
                if pr < 0.85:
                    continue
                col_sc = pr * 10.0 + sum(1 for x in dec_col if x in common) / len(dec_col) * 8.0
                if col_sc > best_col_sc:
                    best_col_sc = col_sc
                    best_b = kb
            if best_col_sc < 0:
                valid = False
                break
            key.append(best_b)
        if not valid:
            continue
        cand = bytes(b ^ key[i % klen] for i, b in enumerate(data))
        if printable_ratio(cand) < 0.88:
            continue
        low = cand.decode("utf-8", "ignore").lower()
        if not any(kw in low for kw in _SOC_KEYWORDS):
            continue
        sc = scorer(cand, 0)
        if sc > best_score:
            best_score = sc
            best = (cand, bytes(key))
    return best
