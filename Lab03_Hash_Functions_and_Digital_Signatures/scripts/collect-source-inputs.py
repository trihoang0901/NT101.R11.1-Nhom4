"""Download the exact public lab inputs and record their provenance."""

import hashlib
import io
import json
import sys
import tarfile
import urllib.request
import zipfile
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LAB = ROOT / "Lab03_Hash_Functions_and_Digital_Signatures"
RECORDS = []
MD5_COMMIT = "19592490cf62d2168e2c2fd8ec4a288236dd9238"
SHA1_COMMIT = "a06f1adbe5522f3c939cd6a3f13d5ec7f4c1a988"


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "NT101-Lab03-educational"})
    with urllib.request.urlopen(request, timeout=45) as response:
        return response.read(), response.geturl()


def save(url, path, magic=None):
    data, final_url = fetch(url)
    if magic and not data.startswith(magic):
        raise ValueError(f"Unexpected file format: {url}")
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists() and path.read_bytes() != data:
        raise ValueError(f"Refusing to replace different input: {path}")
    path.write_bytes(data)
    RECORDS.append({"url": url, "final_url": final_url, "path": str(path.relative_to(ROOT)),
                    "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    return data


def main():
    if (LAB / "evidence/source-inputs.json").exists():
        raise ValueError("Inputs already collected; keep the original provenance manifest and use offline verification.")
    samples = LAB / "fixtures" / "hash-samples"
    base = "https://www.mscs.dal.ca/~selinger/md5collision/"
    for name, magic in (("hello", b"\x7fELF"), ("erase", b"\x7fELF")):
        save(base + name, samples / name, magic)
    evilize = save(base + "downloads/evilize-0.2.tar.gz", LAB / "tools" / "evilize-0.2.tar.gz", b"\x1f\x8b")
    with tarfile.open(fileobj=io.BytesIO(evilize), mode="r:gz") as bundle:
        member = next(item for item in bundle.getmembers() if item.name.endswith("/hello-erase.c"))
        data = bundle.extractfile(member).read()
        (samples / "hello-erase.c").write_bytes(data)
        RECORDS.append({"archive_member": member.name, "path": str((samples / "hello-erase.c").relative_to(ROOT)), "sha256": hashlib.sha256(data).hexdigest()})
    failures = []
    for index in (1, 2):
        name = f"shattered-{index}.pdf"
        try:
            save("https://shattered.io/static/" + name, samples / name, b"%PDF")
        except (OSError, ValueError) as error:
            failures.append({"url": "https://shattered.io/static/" + name, "error": str(error)})
            save(f"https://raw.githubusercontent.com/cr-marcstevens/sha1collisiondetection/{SHA1_COMMIT}/test/{name}", samples / name, b"%PDF")
    archive = save(f"https://codeload.github.com/zhijieshi/md5collgen/zip/{MD5_COMMIT}", LAB / "tools" / "md5collgen-source.zip", b"PK")
    source = LAB / "tools" / "md5collgen-source"
    source.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
        for entry in bundle.infolist():
            if entry.is_dir():
                continue
            relative = Path(*Path(entry.filename).parts[1:])
            target = (source / relative).resolve()
            if not target.is_relative_to(source.resolve()):
                raise ValueError("Unsafe archive path")
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(bundle.read(entry))
    manifest = {"collected_at_utc": datetime.now(timezone.utc).isoformat(),
                "command": [sys.executable, str(Path(__file__).resolve())],
                "md5collgen_commit": MD5_COMMIT, "sha1collisiondetection_commit": SHA1_COMMIT,
                "downloads": RECORDS, "failed_primary_urls": failures}
    path = LAB / "evidence" / "source-inputs.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(manifest, indent=2))


if __name__ == "__main__":
    main()
