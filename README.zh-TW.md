# Asn1Kit

通用 ASN.1 DER 編解碼工具（零依賴 Python 3，僅標準函式庫）。只做通用 TLV 層，不做憑證語意解析（與 SslKit 區分）。

## 功能
- 編碼：INTEGER、BOOLEAN、NULL、OID、OCTET STRING、BIT STRING、UTF8String、PrintableString、IA5String、SEQUENCE、SET（DER 自動排序）、UTCTime、GeneralizedTime、ENUMERATED、上下文標籤 [n] 顯式/隱式、高標籤號、長形式長度。
- 解析：`parse` / `parse_all` 得到 `Node` 樹；BER 不定長需 `strict_der=False`。
- DER 校驗：`validate_der` 檢查不定長、非最小長度/INTEGER/OID、BOOLEAN 須 00/FF、NULL 須空、BIT STRING 未用位須零、SET 排序、PrintableString 字元集、時間格式與規範重編碼。
- 樹形轉儲 `dump_tree`、JSON 化 `Node.to_dict()`、通用 PEM 互轉。

## 用法
```python
import asn1kit as a
der = a.encode_sequence(a.encode_oid("1.2.840.113549.1.1.1"), a.encode_integer(42))
print(a.dump_tree(a.parse(der)))
print(a.validate_der(der))  # []
```

## CLI
```bash
python3 asn1kit.py dump 300a0201010c0568656c6c6f
python3 asn1kit.py validate 0500
python3 asn1kit.py encode oid 1.2.3
python3 asn1kit.py oid --decode 2a03
```

## API
編碼函式 `encode_*` 均回傳 DER `bytes`；解析失敗拋出 `Asn1Error`。`Node.value` 對常用通用類型回傳 Python 值。

## 測試
```bash
python3 -m unittest -v   # 42 個測試
```

## 授權
MIT
