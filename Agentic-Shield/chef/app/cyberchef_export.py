"""CyberChef-compatible recipe JSON & 1-click deep-link URL exporter."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

_CYBERCHEF_MAP: dict[str, str] = {
    "ps_extract_enc": "From Base64",
    "ps_deobfuscate": "Find / Replace",
    "ps_inline_aes_decrypt": "AES Decrypt",
    "base64_decode": "From Base64",
    "base64_url_decode": "From Base64",
    "base32_decode": "From Base32",
    "base85_decode": "From Base85",
    "utf16le_decode": "Decode text",
    "url_decode": "URL Decode",
    "html_unescape": "From HTML Entity",
    "quoted_printable_decode": "From Quoted Printable",
    "json_unescape": "Find / Replace",
    "hex_decode": "From Hex",
    "hex_dump_parse": "From Hexdump",
    "binary_decode": "From Binary",
    "octal_decode": "From Octal",
    "decimal_decode": "From Decimal",
    "jwt_decode": "JWT Decode",
    "unicode_unescape": "Unescape Unicode Characters",
    "from_char_code": "From Charcode",
    "bat_deobfuscate": "Find / Replace",
    "vbs_chr_decode": "From Charcode",
    "js_packer_unpack": "JavaScript Beautify",
    "php_gzinflate_b64": "Raw Inflate",
    "gunzip": "Gunzip",
    "zlib_inflate": "Zlib Inflate",
    "raw_deflate": "Raw Inflate",
    "bzip2": "Bzip2 Decompress",
    "lzma": "LZMA Decompress",
    "rot13": "ROT13",
    "caesar_brute": "ROT13",
    "reverse": "Reverse",
    "xor": "XOR",
    "rc4": "RC4",
    "aes_decrypt": "AES Decrypt",
    "strip_substring": "Find / Replace",
}


def export_cyberchef_recipe(steps: list[dict[str, Any]]) -> list[dict[str, Any]]:
    recipe: list[dict[str, Any]] = []
    for st in steps:
        op = str(st.get("op") or "")
        params = st.get("params") or {}
        if op == "xor" and params.get("key_hex"):
            recipe.append({"op": "XOR", "args": [{"option": "Hex", "string": params["key_hex"]}, "Standard", False]})
        elif op == "rc4" and (params.get("key_hex") or params.get("key_utf8")):
            opt = "Hex" if params.get("key_hex") else "UTF8"
            val = params.get("key_hex") or params.get("key_utf8")
            recipe.append({"op": "RC4", "args": [{"option": opt, "string": val}, "Hex", "UTF8"]})
        elif op in ("aes_decrypt", "ps_inline_aes_decrypt"):
            key_opt = "Hex" if params.get("key_hex") else ("Base64" if params.get("key_b64") else "UTF8")
            key_val = params.get("key_hex") or params.get("key_b64") or params.get("key_utf8") or ""
            iv_opt = "Hex" if params.get("iv_hex") else ("Base64" if params.get("iv_b64") else "UTF8")
            iv_val = params.get("iv_hex") or params.get("iv_b64") or params.get("iv_utf8") or ""
            mode = str(params.get("mode") or "CBC").upper()
            recipe.append({
                "op": "AES Decrypt",
                "args": [
                    {"option": key_opt, "string": key_val},
                    {"option": iv_opt, "string": iv_val},
                    mode,
                    "Raw",
                    "Raw",
                    {"option": "Hex", "string": ""},
                ],
            })
        elif op == "utf16le_decode":
            recipe.append({"op": "Decode text", "args": ["UTF-16LE (1200)"]})
        elif op == "ps_extract_enc":
            recipe.append({"op": "From Base64", "args": ["A-Za-z0-9+/=", True, False]})
            recipe.append({"op": "Decode text", "args": ["UTF-16LE (1200)"]})
        elif op == "bat_deobfuscate":
            recipe.append({"op": "Find / Replace", "args": [{"option": "Simple string", "string": "^"}, "", True, False, True, False]})
        elif op == "strip_substring" and params.get("find"):
            recipe.append({"op": "Find / Replace", "args": [{"option": "Simple string", "string": params["find"]}, "", True, False, True, False]})
        elif op in _CYBERCHEF_MAP:
            recipe.append({"op": _CYBERCHEF_MAP[op], "args": []})
    return recipe


def build_cyberchef_url(steps: list[dict[str, Any]]) -> str:
    """Return a 1-click CyberChef URL carrying ONLY the recipe (no payload exfiltration!)."""
    recipe_json = json.dumps(export_cyberchef_recipe(steps), separators=(",", ":"))
    return "https://gchq.github.io/CyberChef/#recipe=" + urllib.parse.quote(recipe_json, safe="")
