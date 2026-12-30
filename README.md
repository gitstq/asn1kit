# Asn1Kit

通用 ASN.1 DER 编解码工具（零依赖 Python 3，仅标准库）。只做通用 TLV 层，不做证书语义解析（与 SslKit 区分）。

## 功能
- 编码：INTEGER、BOOLEAN、NULL、OID、OCTET STRING、BIT STRING、UTF8String、PrintableString、IA5String、SEQUENCE、SET（DER 自动排序）、UTCTime、GeneralizedTime、ENUMERATED、上下文标签 [n] 显式/隐式、高标签号、长形式长度。
- 解析：`parse` / `parse_all` 得到 `Node` 树（tag_class/constructed/tag/content/children/value），BER 不定长需 `strict_der=False`。
- DER 校验：`validate_der` 检查不定长、非最小长度/INTEGER/OID、BOOLEAN 须 00/FF、NULL 须空、BIT STRING 未用位须零、SET 排序、PrintableString 字符集、时间格式、规范重编码一致。
- 树形转储 `dump_tree`、JSON 化 `Node.to_dict()`、通用 PEM 互转 `der_to_pem`/`pem_to_der`。

## 用法
```python
import asn1kit as a
der = a.encode_sequence(a.encode_oid("1.2.840.113549.1.1.1"), a.encode_integer(42))
print(der.hex())
node = a.parse(der)
print(a.dump_tree(node))
print(a.validate_der(der))  # []
```

## CLI
```bash
python3 asn1kit.py dump 300a0201010c0568656c6c6f
python3 asn1kit.py dump --file data.der
python3 asn1kit.py validate 0500
python3 asn1kit.py json 02012a
python3 asn1kit.py encode oid 1.2.3
python3 asn1kit.py encode int 128
python3 asn1kit.py oid --decode 2a03
```

## API
编码函数 `encode_*` 均返回 DER `bytes`；`encode_tlv(tag, content, tag_class=0, constructed=False)` 为底层入口。解析失败抛 `Asn1Error`。`Node.value` 对常用通用类型返回 Python 值（BIT STRING 返回 `(unused_bits, bytes)`，时间返回带时区 `datetime`）。

## 测试
```bash
python3 -m unittest -v   # 42 个测试
```

## 许可证
MIT
