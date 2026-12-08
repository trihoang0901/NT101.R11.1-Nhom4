"""Tạo prefix và kiểm tra đầu ra thật của md5collgen."""

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path


def padded_prefix_length(length):
    if length < 0:
        raise ValueError("Độ dài prefix không được âm.")
    return ((length + 63) // 64) * 64


def verify_collision(prefix, left, right):
    boundary = padded_prefix_length(len(prefix))
    expected_prefix = prefix + bytes(boundary - len(prefix))
    expected_size = boundary + 128
    checks = {
        "distinct_outputs": left != right,
        "equal_md5": hashlib.md5(left).digest() == hashlib.md5(right).digest(),
        "expected_output_lengths": len(left) == len(right) == expected_size,
        "left_prefix_and_zero_fill": left[:boundary] == expected_prefix,
        "right_prefix_and_zero_fill": right[:boundary] == expected_prefix,
    }
    return {"valid": all(checks.values()), "checks": checks,
            "prefix_size": len(prefix), "prefix_sha256": hashlib.sha256(prefix).hexdigest(),
            "predicted_zero_fill": boundary - len(prefix),
            "observed_fill_left_hex": left[len(prefix):boundary].hex(),
            "observed_fill_right_hex": right[len(prefix):boundary].hex(),
            "collision_offset": boundary, "predicted_output_size": expected_size,
            "observed_output_sizes": [len(left), len(right)], "offset_base": 0,
            "different_offsets": [i for i in range(max(len(left), len(right))) if left[i:i+1] != right[i:i+1]],
            "md5": [hashlib.md5(data).hexdigest() for data in (left, right)],
            "sha256": [hashlib.sha256(data).hexdigest() for data in (left, right)]}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    make = sub.add_parser("make-prefixes")
    make.add_argument("--out-dir", type=Path, required=True)
    verify = sub.add_parser("verify")
    verify.add_argument("--prefix", type=Path, required=True)
    verify.add_argument("--left", type=Path, required=True)
    verify.add_argument("--right", type=Path, required=True)
    verify.add_argument("--json-out", type=Path)
    args = parser.parse_args(argv)
    try:
        if args.command == "make-prefixes":
            args.out_dir.mkdir(parents=True, exist_ok=True)
            paths = [args.out_dir / f"prefix-{size}.bin" for size in (63, 64)]
            if any(path.exists() for path in paths):
                raise ValueError("Prefix đã tồn tại; chọn thư mục mới để tránh ghi đè.")
            for size, path in zip((63, 64), paths):
                path.write_bytes(b"A" * size)
            print(json.dumps({str(path): path.stat().st_size for path in paths}, indent=2))
            return 0
        result = verify_collision(args.prefix.read_bytes(), args.left.read_bytes(), args.right.read_bytes())
        result.update({"collected_at_utc": datetime.now(timezone.utc).isoformat(),
                       "command": [sys.executable, str(Path(__file__).resolve()), *(argv if argv is not None else sys.argv[1:])],
                       "exit_code": 0 if result["valid"] else 1})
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
