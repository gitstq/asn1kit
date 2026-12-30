import unittest
from datetime import datetime, timezone

import asn1kit as a


class EncodeTests(unittest.TestCase):
    def test_integer_zero(self): self.assertEqual(a.encode_integer(0).hex(), "020100")
    def test_integer_positive(self): self.assertEqual(a.encode_integer(127).hex(), "02017f")
    def test_integer_needs_pad(self): self.assertEqual(a.encode_integer(128).hex(), "02020080")
    def test_integer_negative(self): self.assertEqual(a.encode_integer(-128).hex(), "020180")
    def test_integer_big(self):
        n = 2**70 + 12345
        self.assertEqual(a.parse(a.encode_integer(n)).value, n)
    def test_boolean(self):
        self.assertEqual(a.encode_boolean(True).hex(), "0101ff")
        self.assertEqual(a.encode_boolean(False).hex(), "010100")
    def test_null(self): self.assertEqual(a.encode_null().hex(), "0500")
    def test_oid_rsa(self): self.assertEqual(a.encode_oid("1.2.840.113549.1.1.1").hex(), "06092a864886f70d010101")
    def test_oid_large_first(self): self.assertEqual(a.decode_oid_content(a.parse(a.encode_oid("2.999.3")).content), "2.999.3")
    def test_oid_invalid(self):
        with self.assertRaises(a.Asn1Error): a.encode_oid("3.1")
        with self.assertRaises(a.Asn1Error): a.encode_oid("1.40")
        with self.assertRaises(a.Asn1Error): a.encode_oid("1")
    def test_octet_string(self): self.assertEqual(a.encode_octet_string(b"\x01\x02").hex(), "04020102")
    def test_bit_string_unused_zeroed(self):
        node = a.parse(a.encode_bit_string(b"\xff", unused_bits=4))
        self.assertEqual(node.value, (4, b"\xf0"))
    def test_utf8(self):
        self.assertEqual(a.parse(a.encode_utf8_string("你好")).value, "你好")
    def test_printable_invalid(self):
        with self.assertRaises(a.Asn1Error): a.encode_printable_string("a@b")
    def test_ia5_invalid(self):
        with self.assertRaises(a.Asn1Error): a.encode_ia5_string("é")
    def test_sequence(self):
        der = a.encode_sequence(a.encode_integer(1), a.encode_utf8_string("hi"))
        node = a.parse(der)
        self.assertEqual([c.value for c in node.children], [1, "hi"])
    def test_set_sorted(self):
        der = a.encode_set(a.encode_integer(2), a.encode_integer(1))
        self.assertEqual([c.value for c in a.parse(der).children], [1, 2])
    def test_long_length(self):
        der = a.encode_octet_string(b"x" * 300)
        self.assertEqual(a.parse(der).length, 300)
        self.assertTrue(der[1] & 0x80)
    def test_utc_time(self):
        dt = datetime(2026, 12, 30, 13, 0, 0, tzinfo=timezone.utc)
        self.assertEqual(a.parse(a.encode_utc_time(dt)).value, dt)
    def test_generalized_time(self):
        dt = datetime(2050, 1, 2, 3, 4, 5, tzinfo=timezone.utc)
        self.assertEqual(a.parse(a.encode_generalized_time(dt)).value, dt)
    def test_context_explicit(self):
        node = a.parse(a.encode_context(0, a.encode_integer(7)))
        self.assertEqual((node.tag_class, node.tag, node.children[0].value), (2, 0, 7))
    def test_context_implicit(self):
        node = a.parse(a.encode_context(3, a.encode_integer(7), explicit=False))
        self.assertEqual((node.tag_class, node.tag, node.content), (2, 3, b"\x07"))
    def test_enumerated(self): self.assertEqual(a.parse(a.encode_enumerated(3)).value, 3)
    def test_high_tag_number(self):
        der = a.encode_tlv(100, b"\x01", tag_class=2)
        node = a.parse(der)
        self.assertEqual((node.tag, node.content), (100, b"\x01"))


class ParseValidateTests(unittest.TestCase):
    def test_parse_trailing(self):
        with self.assertRaises(a.Asn1Error): a.parse(bytes.fromhex("0500ff"))
    def test_parse_all(self):
        nodes = a.parse_all(a.encode_integer(1) + a.encode_null())
        self.assertEqual([n.name for n in nodes], ["INTEGER", "NULL"])
    def test_truncated(self):
        with self.assertRaises(a.Asn1Error): a.parse(bytes.fromhex("040501"))
    def test_indefinite_ber_only(self):
        ber = bytes.fromhex("308002010105000000")
        with self.assertRaises(a.Asn1Error): a.parse(ber)
        self.assertEqual(len(a.parse(ber, strict_der=False).children), 2)
    def test_validate_good(self):
        der = a.encode_sequence(a.encode_oid("1.2.3"), a.encode_boolean(True))
        self.assertEqual(a.validate_der(der), [])
    def test_validate_nonminimal_integer(self):
        self.assertTrue(a.validate_der(bytes.fromhex("0202007f")))
    def test_validate_boolean(self):
        self.assertTrue(a.validate_der(bytes.fromhex("01017f")))
    def test_validate_null_nonempty(self):
        self.assertTrue(a.validate_der(bytes.fromhex("050100")))
    def test_validate_bit_string_unused(self):
        self.assertTrue(a.validate_der(bytes.fromhex("030204ff")))
    def test_validate_long_form_length(self):
        self.assertTrue(a.validate_der(bytes.fromhex("048103010203")))
    def test_validate_unsorted_set(self):
        der = bytes.fromhex("3106020102020101")
        self.assertTrue(any("SET" in e for e in a.validate_der(der)))
    def test_roundtrip_reencode(self):
        der = a.encode_sequence(a.encode_set(a.encode_integer(2), a.encode_integer(1)), a.encode_null())
        self.assertEqual(a.parse(der).encode(), der)
    def test_dump_tree(self):
        text = a.dump_tree(a.parse(a.encode_sequence(a.encode_integer(42))))
        self.assertIn("SEQUENCE", text); self.assertIn("42", text)
    def test_to_dict_jsonable(self):
        import json
        d = a.parse(a.encode_sequence(a.encode_oid("1.2.3"))).to_dict()
        self.assertIn("1.2.3", json.dumps(d))
    def test_pem_roundtrip(self):
        der = a.encode_integer(9)
        self.assertEqual(a.pem_to_der(a.der_to_pem(der, "DATA")), der)
    def test_cli_encode(self):
        self.assertEqual(a.main(["encode", "int", "128"]), 0)
    def test_cli_validate_bad(self):
        self.assertEqual(a.main(["validate", "01017f"]), 1)
    def test_cli_dump(self):
        self.assertEqual(a.main(["dump", "0500"]), 0)


if __name__ == "__main__":
    unittest.main()
