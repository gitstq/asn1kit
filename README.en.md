# Asn1Kit

A generic ASN.1 DER encode/decode toolkit (zero-dependency Python 3, standard library only). It works at the universal TLV level and does no certificate-semantics parsing (distinct from SslKit).

## Features
- Encode INTEGER, BOOLEAN, NULL, OID, OCTET STRING, BIT STRING, UTF8String, PrintableString, IA5String, SEQUENCE, SET (DER auto-sorted), UTCTime, GeneralizedTime, ENUMERATED, context tags [n] explicit/implicit, high tag numbers, long-form lengths.
- Parse with `parse` / `parse_all` into a `Node` tree; BER indefinite length requires `strict_der=False`.
- `validate_der` checks indefinite length, non-minimal length/INTEGER/OID, BOOLEAN 00/FF, empty NULL, zero BIT STRING unused bits, SET ordering, PrintableString charset, time format, and canonical re-encoding.
- `dump_tree`, `Node.to_dict()` for JSON, and generic PEM conversion.

## Usage
```python
import asn1kit as a
der = a.encode_sequence(a.encode_oid("1.2.840.113549.1.1.1"), a.encode_integer(42))
print(der.hex())
print(a.dump_tree(a.parse(der)))
print(a.validate_der(der))  # []
```

## CLI
```bash
python3 asn1kit.py dump 300a0201010c0568656c6c6f
python3 asn1kit.py dump --file data.der
python3 asn1kit.py validate 0500
python3 asn1kit.py json 02012a
python3 asn1kit.py encode oid 1.2.3
python3 asn1kit.py oid --decode 2a03
```

## API
All `encode_*` functions return DER `bytes`; `encode_tlv(tag, content, tag_class=0, constructed=False)` is the low-level entry. Parse failures raise `Asn1Error`. `Node.value` returns Python values for common universal types (BIT STRING as `(unused_bits, bytes)`, times as aware `datetime`).

## Tests
```bash
python3 -m unittest -v   # 42 tests
```

## License
MIT
