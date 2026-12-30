#!/usr/bin/env python3
"""Asn1Kit - generic ASN.1 DER encode/decode toolkit (zero dependencies).

Not a certificate parser: it works at the universal TLV level only.
"""
from __future__ import annotations

import argparse
import base64
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

__version__ = "1.0.0"
__all__ = [
    "Asn1Error", "Node", "parse", "parse_all", "validate_der", "dump_tree",
    "encode_tlv", "encode_length", "encode_tag",
    "encode_integer", "encode_boolean", "encode_null", "encode_oid",
    "encode_octet_string", "encode_bit_string", "encode_utf8_string",
    "encode_printable_string", "encode_ia5_string", "encode_sequence",
    "encode_set", "encode_utc_time", "encode_generalized_time",
    "encode_enumerated", "encode_context", "decode_oid_content",
    "decode_integer_content", "der_to_pem", "pem_to_der",
]

UNIVERSAL_NAMES = {
    1: "BOOLEAN", 2: "INTEGER", 3: "BIT STRING", 4: "OCTET STRING",
    5: "NULL", 6: "OBJECT IDENTIFIER", 9: "REAL", 10: "ENUMERATED",
    12: "UTF8String", 16: "SEQUENCE", 17: "SET", 18: "NumericString",
    19: "PrintableString", 20: "TeletexString", 21: "VideotexString",
    22: "IA5String", 23: "UTCTime", 24: "GeneralizedTime",
    25: "GraphicString", 26: "VisibleString", 27: "GeneralString",
    28: "UniversalString", 30: "BMPString",
}
CLASS_NAMES = {0: "UNIVERSAL", 1: "APPLICATION", 2: "CONTEXT", 3: "PRIVATE"}
PRINTABLE_RE = re.compile(r"^[A-Za-z0-9 '()+,\-./:=?]*$")


class Asn1Error(ValueError):
    pass


@dataclass
class Node:
    tag_class: int
    constructed: bool
    tag: int
    content: bytes
    children: list = field(default_factory=list)
    header_len: int = 0
    indefinite: bool = False

    @property
    def name(self) -> str:
        if self.tag_class == 0:
            return UNIVERSAL_NAMES.get(self.tag, f"UNIVERSAL {self.tag}")
        return f"[{self.tag}]" if self.tag_class == 2 else f"{CLASS_NAMES[self.tag_class]} {self.tag}"

    @property
    def length(self) -> int:
        return len(self.content)

    def encode(self) -> bytes:
        # Re-encode canonically (DER): children win for constructed nodes.
        if self.constructed and self.children:
            content = b"".join(c.encode() for c in self.children)
            if self.tag_class == 0 and self.tag == 17:  # SET sorting
                parts = sorted(c.encode() for c in self.children)
                content = b"".join(parts)
        else:
            content = self.content
        return encode_tag(self.tag_class, self.constructed, self.tag) + encode_length(len(content)) + content

    @property
    def value(self):
        """Decoded Python value for common universal types, else raw content."""
        if self.tag_class != 0:
            return self.children if self.constructed else self.content
        t, c = self.tag, self.content
        try:
            if t == 1:
                return bool(c and c[0] != 0)
            if t in (2, 10):
                return decode_integer_content(c)
            if t == 3:
                return (c[0], c[1:]) if c else (0, b"")  # (unused_bits, bytes)
            if t == 4:
                return c
            if t == 5:
                return None
            if t == 6:
                return decode_oid_content(c)
            if t in (12, 19, 22, 26):
                return c.decode("utf-8" if t == 12 else "ascii", "replace")
            if t == 30:
                return c.decode("utf-16-be", "replace")
            if t in (16, 17):
                return self.children
            if t in (23, 24):
                return parse_time_content(c.decode("ascii"), t == 23)
        except Exception:
            return c
        return self.children if self.constructed else c

    def to_dict(self) -> dict:
        v = self.value
        if isinstance(v, bytes):
            v = v.hex()
        elif isinstance(v, tuple):
            v = {"unused_bits": v[0], "data_hex": v[1].hex()}
        elif isinstance(v, datetime):
            v = v.isoformat()
        elif isinstance(v, list):
            v = None
        d = {
            "tag_class": CLASS_NAMES[self.tag_class], "tag": self.tag,
            "name": self.name, "constructed": self.constructed,
            "length": self.length, "value": v,
            "content_hex": self.content.hex(),
        }
        if self.children:
            d["children"] = [c.to_dict() for c in self.children]
        return d


# ---------- encoding ----------
def encode_tag(tag_class: int, constructed: bool, tag: int) -> bytes:
    if not 0 <= tag_class <= 3 or tag < 0:
        raise Asn1Error("invalid tag")
    first = (tag_class << 6) | (0x20 if constructed else 0)
    if tag < 31:
        return bytes([first | tag])
    # base-128, minimal
    groups = []
    n = tag
    while n:
        groups.append(n & 0x7F)
        n >>= 7
    groups.reverse()
    return bytes([first | 31] + [g | 0x80 for g in groups[:-1]] + [groups[-1]])


def encode_length(n: int) -> bytes:
    if n < 0:
        raise Asn1Error("negative length")
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def encode_tlv(tag: int, content: bytes, tag_class: int = 0, constructed: bool = False) -> bytes:
    return encode_tag(tag_class, constructed, tag) + encode_length(len(content)) + content


def _int_content(value: int) -> bytes:
    if value == 0:
        return b"\x00"
    n = 1
    while True:
        try:
            b = value.to_bytes(n, "big", signed=True)
            if int.from_bytes(b, "big", signed=True) == value:
                # minimal check
                if n == 1 or not (b[0] == 0 and not b[1] & 0x80) and not (b[0] == 0xFF and b[1] & 0x80):
                    return b
        except OverflowError:
            pass
        n += 1


def encode_integer(value: int) -> bytes:
    return encode_tlv(2, _int_content(int(value)))


def encode_enumerated(value: int) -> bytes:
    return encode_tlv(10, _int_content(int(value)))


def encode_boolean(value: bool) -> bytes:
    return encode_tlv(1, b"\xff" if value else b"\x00")


def encode_null() -> bytes:
    return encode_tlv(5, b"")


def _base128(n: int) -> bytes:
    if n == 0:
        return b"\x00"
    groups = []
    while n:
        groups.append(n & 0x7F)
        n >>= 7
    groups.reverse()
    return bytes([g | 0x80 for g in groups[:-1]] + [groups[-1]])


def encode_oid(oid) -> bytes:
    if isinstance(oid, str):
        parts = [int(x) for x in oid.strip().split(".") if x != ""]
    else:
        parts = [int(x) for x in oid]
    if len(parts) < 2:
        raise Asn1Error("OID needs at least 2 arcs")
    if parts[0] not in (0, 1, 2):
        raise Asn1Error("OID first arc must be 0, 1 or 2")
    if parts[0] < 2 and not 0 <= parts[1] <= 39:
        raise Asn1Error("OID second arc must be 0..39 when first < 2")
    if any(p < 0 for p in parts):
        raise Asn1Error("OID arcs must be non-negative")
    content = _base128(parts[0] * 40 + parts[1]) + b"".join(_base128(p) for p in parts[2:])
    return encode_tlv(6, content)


def encode_octet_string(data: bytes) -> bytes:
    return encode_tlv(4, bytes(data))


def encode_bit_string(data: bytes, unused_bits: int = 0) -> bytes:
    if not 0 <= unused_bits <= 7:
        raise Asn1Error("unused_bits must be 0..7")
    data = bytes(data)
    if unused_bits:
        if not data:
            raise Asn1Error("unused_bits with empty bit string")
        mask = (0xFF << unused_bits) & 0xFF
        data = data[:-1] + bytes([data[-1] & mask])  # DER: unused bits zero
    return encode_tlv(3, bytes([unused_bits]) + data)


def encode_utf8_string(text: str) -> bytes:
    return encode_tlv(12, text.encode("utf-8"))


def encode_printable_string(text: str) -> bytes:
    if not PRINTABLE_RE.match(text):
        raise Asn1Error("invalid PrintableString characters")
    return encode_tlv(19, text.encode("ascii"))


def encode_ia5_string(text: str) -> bytes:
    try:
        b = text.encode("ascii")
    except UnicodeEncodeError as e:
        raise Asn1Error("IA5String must be ASCII") from e
    return encode_tlv(22, b)


def encode_sequence(*items: bytes) -> bytes:
    return encode_tlv(16, b"".join(items), constructed=True)


def encode_set(*items: bytes) -> bytes:
    # DER: sort by encoded bytes
    return encode_tlv(17, b"".join(sorted(items)), constructed=True)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def encode_utc_time(dt: datetime) -> bytes:
    dt = _as_utc(dt)
    if not 1950 <= dt.year <= 2049:
        raise Asn1Error("UTCTime year must be 1950..2049")
    return encode_tlv(23, dt.strftime("%y%m%d%H%M%SZ").encode("ascii"))


def encode_generalized_time(dt: datetime) -> bytes:
    dt = _as_utc(dt)
    return encode_tlv(24, dt.strftime("%Y%m%d%H%M%SZ").encode("ascii"))


def encode_context(number: int, inner: bytes, explicit: bool = True) -> bytes:
    """[n] EXPLICIT wraps a full TLV; IMPLICIT replaces its tag (primitive form here)."""
    if explicit:
        return encode_tlv(number, inner, tag_class=2, constructed=True)
    node = parse(inner)
    return encode_tlv(number, node.content, tag_class=2, constructed=node.constructed)


# ---------- decoding ----------
def decode_integer_content(content: bytes) -> int:
    if not content:
        raise Asn1Error("empty INTEGER")
    return int.from_bytes(content, "big", signed=True)


def decode_oid_content(content: bytes) -> str:
    if not content:
        raise Asn1Error("empty OID")
    arcs, val, pending = [], 0, False
    for b in content:
        val = (val << 7) | (b & 0x7F)
        pending = bool(b & 0x80)
        if not pending:
            arcs.append(val)
            val = 0
    if pending:
        raise Asn1Error("truncated OID arc")
    first = arcs[0]
    head = [0, first] if first < 40 else [1, first - 40] if first < 80 else [2, first - 80]
    return ".".join(str(x) for x in head + arcs[1:])


def parse_time_content(text: str, utc: bool) -> datetime:
    m = re.match(r"^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$", text) if utc else \
        re.match(r"^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$", text)
    if not m:
        raise Asn1Error(f"unsupported time format: {text!r}")
    g = [int(x) if x else 0 for x in m.groups()]
    year = (1900 + g[0] if g[0] >= 50 else 2000 + g[0]) if utc else g[0]
    return datetime(year, g[1], g[2], g[3], g[4], g[5], tzinfo=timezone.utc)


def _parse_one(data: bytes, offset: int, end: int, strict_der: bool, depth: int):
    if depth > 64:
        raise Asn1Error("nesting too deep")
    if offset >= end:
        raise Asn1Error("unexpected end of data")
    start = offset
    b0 = data[offset]; offset += 1
    tag_class, constructed, tag = b0 >> 6, bool(b0 & 0x20), b0 & 0x1F
    if tag == 31:
        tag, first = 0, True
        while True:
            if offset >= end:
                raise Asn1Error("truncated tag")
            b = data[offset]; offset += 1
            if first and (b & 0x7F) == 0 and strict_der:
                raise Asn1Error("non-minimal tag encoding")
            first = False
            tag = (tag << 7) | (b & 0x7F)
            if not b & 0x80:
                break
        if tag < 31 and strict_der:
            raise Asn1Error("tag <31 must use short form")
    if offset >= end:
        raise Asn1Error("missing length")
    lb = data[offset]; offset += 1
    indefinite = False
    if lb == 0x80:
        if strict_der:
            raise Asn1Error("indefinite length not allowed in DER")
        indefinite, length = True, None
    elif lb & 0x80:
        n = lb & 0x7F
        if n == 0x7F:
            raise Asn1Error("reserved length form")
        if offset + n > end:
            raise Asn1Error("truncated length")
        length_bytes = data[offset:offset + n]; offset += n
        length = int.from_bytes(length_bytes, "big")
        if strict_der:
            if length < 128:
                raise Asn1Error("long-form length for <128 (non-DER)")
            if length_bytes[0] == 0:
                raise Asn1Error("non-minimal length encoding")
    else:
        length = lb
    header_len = offset - start
    if indefinite:
        # BER only: scan children until EOC 00 00
        children, content_start = [], offset
        while True:
            if offset + 2 <= end and data[offset:offset + 2] == b"\x00\x00":
                content = data[content_start:offset]
                offset += 2
                break
            child, offset = _parse_one(data, offset, end, strict_der, depth + 1)
            children.append(child)
        node = Node(tag_class, constructed, tag, content, children if constructed else [], header_len, True)
        return node, offset
    if offset + length > end:
        raise Asn1Error("content truncated")
    content = data[offset:offset + length]
    next_offset = offset + length
    children = []
    if constructed:
        pos = offset
        while pos < next_offset:
            child, pos = _parse_one(data, pos, next_offset, strict_der, depth + 1)
            children.append(child)
        if pos != next_offset:
            raise Asn1Error("constructed content misaligned")
    return Node(tag_class, constructed, tag, content, children, header_len), next_offset


def parse(data: bytes, strict_der: bool = True) -> Node:
    """Parse exactly one TLV; trailing bytes are an error."""
    data = bytes(data)
    if not data:
        raise Asn1Error("empty input")
    node, nxt = _parse_one(data, 0, len(data), strict_der, 0)
    if nxt != len(data):
        raise Asn1Error("trailing bytes after TLV")
    return node


def parse_all(data: bytes, strict_der: bool = True) -> list:
    data, nodes, pos = bytes(data), [], 0
    while pos < len(data):
        node, pos = _parse_one(data, pos, len(data), strict_der, 0)
        nodes.append(node)
    return nodes


# ---------- DER validation ----------
def validate_der(data: bytes) -> list:
    """Return list of DER violation strings; empty means valid DER."""
    errors = []
    try:
        node = parse(data, strict_der=True)
    except Asn1Error as e:
        return [str(e)]

    def walk(n: Node, path: str):
        c = n.content
        if n.tag_class == 0:
            if n.tag == 1 and (len(c) != 1 or c[0] not in (0x00, 0xFF)):
                errors.append(f"{path}: BOOLEAN must be 00 or FF")
            if n.tag in (2, 10):
                if not c:
                    errors.append(f"{path}: empty INTEGER")
                elif len(c) > 1 and ((c[0] == 0 and not c[1] & 0x80) or (c[0] == 0xFF and c[1] & 0x80)):
                    errors.append(f"{path}: non-minimal INTEGER")
            if n.tag == 3:
                if not c or c[0] > 7:
                    errors.append(f"{path}: bad BIT STRING unused-bits")
                elif c[0] and len(c) > 1 and c[-1] & ((1 << c[0]) - 1):
                    errors.append(f"{path}: BIT STRING unused bits must be zero")
                elif c[0] and len(c) == 1:
                    errors.append(f"{path}: BIT STRING unused bits with no data")
            if n.tag == 5 and c:
                errors.append(f"{path}: NULL must be empty")
            if n.tag == 6:
                try:
                    decode_oid_content(c)
                    # minimal base-128: no leading 0x80 in a subidentifier
                    i = 0
                    while i < len(c):
                        if c[i] == 0x80:
                            errors.append(f"{path}: non-minimal OID arc")
                            break
                        while i < len(c) and c[i] & 0x80:
                            i += 1
                        i += 1
                except Asn1Error as e:
                    errors.append(f"{path}: OID {e}")
            if n.tag == 19 and not PRINTABLE_RE.match(c.decode("ascii", "replace")):
                errors.append(f"{path}: invalid PrintableString")
            if n.tag == 17 and n.children:
                enc = [ch.encode() for ch in n.children]
                if enc != sorted(enc):
                    errors.append(f"{path}: SET elements not DER-sorted")
            if n.tag in (23, 24):
                try:
                    parse_time_content(c.decode("ascii"), n.tag == 23)
                except Exception:
                    errors.append(f"{path}: invalid time format (DER needs ...Z)")
        for i, ch in enumerate(n.children):
            walk(ch, f"{path}/{ch.name}[{i}]")

    walk(node, node.name)
    # canonical re-encode must round-trip for strict DER inputs we understand
    if not errors and node.encode() != bytes(data):
        errors.append("re-encoding differs from input (non-canonical DER)")
    return errors


def dump_tree(node: Node, indent: int = 0) -> str:
    v = node.value
    if isinstance(v, bytes):
        shown = v.hex() or "(empty)"
    elif isinstance(v, tuple):
        shown = f"unused={v[0]} data={v[1].hex()}"
    elif isinstance(v, list):
        shown = ""
    else:
        shown = repr(v)
    lines = ["  " * indent + f"{node.name} len={node.length}" + (f" value={shown}" if shown != "" else "")]
    for ch in node.children:
        lines.append(dump_tree(ch, indent + 1))
    return "\n".join(lines)


# ---------- PEM (generic label, no certificate semantics) ----------
def der_to_pem(data: bytes, label: str = "DATA") -> str:
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)] or [""]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def pem_to_der(text: str) -> bytes:
    m = re.search(r"-----BEGIN [^-]+-----(.*?)-----END [^-]+-----", text, re.S)
    if not m:
        raise Asn1Error("no PEM block found")
    body = re.sub(r"[^A-Za-z0-9+/=]", "", m.group(1))
    return base64.b64decode(body, validate=True)


def _read_input(value: str, is_file: bool) -> bytes:
    if is_file:
        with open(value, "rb") as f:
            raw = f.read()
        text = raw.decode("utf-8", "ignore")
        if "-----BEGIN" in text:
            return pem_to_der(text)
        stripped = re.sub(r"\s+", "", text)
        if stripped and re.fullmatch(r"[0-9a-fA-F]+", stripped) and len(stripped) % 2 == 0:
            return bytes.fromhex(stripped)
        return raw
    v = value.strip().replace(":", "").replace(" ", "")
    if v.startswith(("0x", "0X")):
        v = v[2:]
    return bytes.fromhex(v)


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="asn1kit", description="Generic ASN.1 DER toolkit")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="cmd", required=True)

    for name in ("dump", "validate", "json"):
        sp = sub.add_parser(name)
        sp.add_argument("input", help="hex string, or file path with --file")
        sp.add_argument("--file", action="store_true")
        sp.add_argument("--ber", action="store_true", help="allow BER (indefinite length etc.)")

    enc = sub.add_parser("encode", help="encode a value to DER hex")
    enc.add_argument("type", choices=["int", "bool", "null", "oid", "utf8", "printable", "ia5", "octet", "utc", "generalized"])
    enc.add_argument("value", nargs="?", default="")

    oid = sub.add_parser("oid", help="encode OID, or decode OID content hex with --decode")
    oid.add_argument("value")
    oid.add_argument("--decode", action="store_true")

    args = p.parse_args(argv)
    try:
        if args.cmd in ("dump", "validate", "json"):
            data = _read_input(args.input, args.file)
            if args.cmd == "validate":
                errors = validate_der(data)
                if errors:
                    print("\n".join(errors))
                    return 1
                print("valid DER")
                return 0
            node = parse(data, strict_der=not args.ber)
            print(json.dumps(node.to_dict(), ensure_ascii=False, indent=2) if args.cmd == "json" else dump_tree(node))
        elif args.cmd == "encode":
            t, v = args.type, args.value
            out = {
                "int": lambda: encode_integer(int(v, 0)),
                "bool": lambda: encode_boolean(v.lower() in ("true", "1", "yes")),
                "null": encode_null,
                "oid": lambda: encode_oid(v),
                "utf8": lambda: encode_utf8_string(v),
                "printable": lambda: encode_printable_string(v),
                "ia5": lambda: encode_ia5_string(v),
                "octet": lambda: encode_octet_string(bytes.fromhex(v)),
                "utc": lambda: encode_utc_time(datetime.fromisoformat(v)),
                "generalized": lambda: encode_generalized_time(datetime.fromisoformat(v)),
            }[t]()
            print(out.hex())
        elif args.cmd == "oid":
            print(decode_oid_content(bytes.fromhex(args.value)) if args.decode else encode_oid(args.value).hex())
    except (Asn1Error, ValueError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
