"""Đọc X.509 và kiểm tra chữ ký RSA/SHA-256 bằng pow và EMSA thủ công."""

import argparse
import hashlib
import hmac
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import SignatureAlgorithmOID, ExtensionOID


SHA256_DIGEST_INFO = bytes.fromhex("3031300d060960864801650304020105000420")


def expected_encoded_message(tbs, size):
    digest_info = SHA256_DIGEST_INFO + hashlib.sha256(tbs).digest()
    padding_length = size - len(digest_info) - 3
    if padding_length < 8:
        raise ValueError("RSA modulus quá ngắn cho SHA-256 và ít nhất 8 byte FF.")
    return b"\x00\x01" + b"\xff" * padding_length + b"\x00" + digest_info


def verify_encoded_message(encoded, tbs, size):
    expected = expected_encoded_message(tbs, size)
    return len(encoded) == size and hmac.compare_digest(encoded, expected)


def verify_rsa_signature(tbs, signature, n, e):
    if n <= 0 or e <= 1 or e >= n or n % 2 == 0 or e % 2 == 0:
        raise ValueError("Khóa công khai RSA không hợp lệ.")
    size = (n.bit_length() + 7) // 8
    if len(signature) != size:
        raise ValueError("Độ dài chữ ký khác kích thước modulus RSA.")
    s = int.from_bytes(signature, "big")
    if not 0 <= s < n:
        raise ValueError("Chữ ký nằm ngoài miền 0 <= s < n.")
    encoded = pow(s, e, n).to_bytes(size, "big")
    expected = expected_encoded_message(tbs, size)
    valid = hmac.compare_digest(encoded, expected)
    return {"valid": valid, "reason": "Chữ ký RSA/SHA-256 khớp toàn bộ EM." if valid else "EM không khớp padding, DigestInfo hoặc SHA-256(TBS).",
            "modulus_bits": n.bit_length(), "modulus_hex": format(n, "x"),
            "exponent": e, "signature_size": len(signature),
            "signature_hex": signature.hex(), "signature_integer_hex": format(s, "x"),
            "tbs_size": len(tbs), "tbs_sha256": hashlib.sha256(tbs).hexdigest(),
            "recovered_em_hex": encoded.hex(), "expected_em_hex": expected.hex(),
            "padding_ff_bytes": size - len(SHA256_DIGEST_INFO) - 32 - 3}


def load_certificate(path):
    data = Path(path).read_bytes()
    if data.lstrip().startswith(b"-----BEGIN CERTIFICATE-----"):
        return x509.load_pem_x509_certificate(data)
    return x509.load_der_x509_certificate(data)


def check_certificate_pair(leaf, issuer):
    if leaf.signature_algorithm_oid != SignatureAlgorithmOID.RSA_WITH_SHA256:
        raise ValueError("Chỉ hỗ trợ sha256WithRSAEncryption (PKCS#1 v1.5).")
    public_key = issuer.public_key()
    if not isinstance(public_key, rsa.RSAPublicKey):
        raise ValueError("Khóa công khai issuer không phải RSA.")
    if leaf.issuer != issuer.subject:
        raise ValueError("Issuer DN của leaf không khớp subject DN của CA.")
    try:
        aki = leaf.extensions.get_extension_for_oid(ExtensionOID.AUTHORITY_KEY_IDENTIFIER).value.key_identifier
        ski = issuer.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest
    except x509.ExtensionNotFound:
        aki, ski = None, None
    if aki is not None and ski is not None and aki != ski:
        raise ValueError("AKI của leaf không khớp SKI của issuer.")
    return public_key


def verify_certificate(leaf, issuer):
    public_key = check_certificate_pair(leaf, issuer)
    numbers = public_key.public_numbers()
    result = verify_rsa_signature(leaf.tbs_certificate_bytes, leaf.signature, numbers.n, numbers.e)
    result.update({"leaf_subject": leaf.subject.rfc4514_string(),
                   "leaf_issuer": leaf.issuer.rfc4514_string(),
                   "issuer_subject": issuer.subject.rfc4514_string(),
                   "signature_oid": leaf.signature_algorithm_oid.dotted_string,
                   "scope": "Chỉ kiểm tra chữ ký; chưa xác minh trust chain, hostname, thời hạn hoặc revocation.",
                   "leaf_der_sha256": hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest(),
                   "issuer_der_sha256": hashlib.sha256(issuer.public_bytes(serialization.Encoding.DER)).hexdigest()})
    return result


def extract_certificate_data(leaf, issuer, output_dir):
    public_key = check_certificate_pair(leaf, issuer)
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    data = {
        "leaf.der": leaf.public_bytes(serialization.Encoding.DER),
        "leaf.tbs.der": leaf.tbs_certificate_bytes,
        "leaf.sig": leaf.signature,
        "issuer-public.pem": public_key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo),
    }
    if any((output_dir / name).exists() for name in data):
        raise ValueError("Tệp trích xuất đã tồn tại; chọn thư mục đầu ra mới.")
    for name, content in data.items():
        (output_dir / name).write_bytes(content)
    return {name: {"size_bytes": len(content), "sha256": hashlib.sha256(content).hexdigest()} for name, content in data.items()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("extract", "verify"):
        command = sub.add_parser(name)
        command.add_argument("--leaf", required=True, type=Path)
        command.add_argument("--issuer", required=True, type=Path)
        if name == "extract":
            command.add_argument("--out-dir", type=Path, required=True)
        else:
            command.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    try:
        leaf, issuer = load_certificate(args.leaf), load_certificate(args.issuer)
        if args.command == "extract":
            result = {"extracted": extract_certificate_data(leaf, issuer, args.out_dir), "extraction_succeeded": True}
        else:
            result = verify_certificate(leaf, issuer)
        result["exit_code"] = 0 if result.get("extraction_succeeded", result.get("valid", False)) else 1
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm) as error:
        result = {"valid": False, "reason": str(error), "exit_code": 1}
    result.update({"collected_at_utc": datetime.now(timezone.utc).isoformat(),
                   "command": [sys.executable, str(Path(__file__).resolve()), *(argv if argv is not None else sys.argv[1:])]})
    output = json.dumps(result, ensure_ascii=False, indent=2)
    if getattr(args, "json_out", None):
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(output + "\n", encoding="utf-8")
    print(output)
    return result["exit_code"]


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    raise SystemExit(main())
