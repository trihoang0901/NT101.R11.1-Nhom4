"""Các quan sát va chạm MD5/SHA-1 của nhiệm vụ 2.2."""

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


MESSAGE_HEX = (
    """d131dd02c5e6eec4693d9a0698aff95c2fcab58712467eab4004583eb8fb7f8955ad3
    40609f4b30283e488832571415a085125e8f7cdc99fd91dbdf280373c5bd8823e315
    6348f5bae6dacd436c919c6dd53e2b487da03fd02396306d248cda0e99f33420f577
    ee8ce54b67080a80d1ec69821bcb6a8839396f9652b6ff72a70""",
    """d131dd02c5e6eec4693d9a0698aff95c2fcab50712467eab4004583eb8fb7f8955ad3
    40609f4b30283e4888325f1415a085125e8f7cdc99fd91dbd7280373c5bd8823e315
    6348f5bae6dacd436c919c6dd53e23487da03fd02396306d248cda0e99f33420f577e
    e8ce54b67080280d1ec69821bcb6a8839396f965ab6ff72a70""",
)


def decode_hex(text):
    compact = re.sub(r"\s+", "", text)
    if not compact or len(compact) % 2 or re.search(r"[^0-9a-fA-F]", compact):
        raise ValueError("HEX phải không rỗng, đủ cặp ký tự và không chứa ký tự khác.")
    return bytes.fromhex(compact)


def byte_differences(left, right):
    return [
        {"offset": i, "left": left[i] if i < len(left) else None,
         "right": right[i] if i < len(right) else None}
        for i in range(max(len(left), len(right)))
        if left[i:i + 1] != right[i:i + 1]
    ]


def describe_bytes(data):
    return {"size_bytes": len(data), **{
        algorithm: hashlib.new(algorithm, data).hexdigest()
        for algorithm in ("md5", "sha1", "sha256")
    }}


def compare_bytes(left, right, algorithm="md5"):
    if algorithm not in ("md5", "sha1", "sha256"):
        raise ValueError("Thuật toán không hỗ trợ.")
    left_info, right_info = describe_bytes(left), describe_bytes(right)
    differences = byte_differences(left, right)
    equal_hash = left_info[algorithm] == right_info[algorithm]
    return {"algorithm": algorithm, "offset_base": 0,
            "left": left_info, "right": right_info,
            "different_byte_count": len(differences), "differences": differences,
            "equal_hash": equal_hash, "collision": bool(differences) and equal_hash}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    messages = sub.add_parser("messages", help="So sánh hai message HEX trong đề.")
    messages.add_argument("--json-out", type=Path)
    files = sub.add_parser("files", help="So sánh hai tệp nhị phân.")
    files.add_argument("left", type=Path)
    files.add_argument("right", type=Path)
    files.add_argument("--algorithm", choices=("md5", "sha1", "sha256"), default="md5")
    files.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "messages":
            result = compare_bytes(*(decode_hex(text) for text in MESSAGE_HEX))
            result["source"] = "NT101 Lab03, trang PDF 7, Message 1 và Message 2"
        else:
            result = compare_bytes(args.left.read_bytes(), args.right.read_bytes(), args.algorithm)
            result["input_paths"] = [str(args.left.resolve()), str(args.right.resolve())]
        result["collected_at_utc"] = datetime.now(timezone.utc).isoformat()
        result["command"] = [sys.executable, str(Path(__file__).resolve()), *(argv if argv is not None else sys.argv[1:])]
        result["exit_code"] = 0 if result["collision"] else 1
        output = json.dumps(result, ensure_ascii=False, indent=2)
        if args.json_out:
            args.json_out.parent.mkdir(parents=True, exist_ok=True)
            args.json_out.write_text(output + "\n", encoding="utf-8")
        print(output)
        return result["exit_code"]
    except (OSError, ValueError) as error:
        print(f"Lỗi: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    sys.stderr.reconfigure(encoding="utf-8")
    raise SystemExit(main())
