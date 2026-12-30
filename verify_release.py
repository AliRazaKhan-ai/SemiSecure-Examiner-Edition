"""Compare the review tree with the exact examiner package. No installation or network."""
import hashlib
import io
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
PIN = "08608f8715784bb66760f4b0d21ec3817bb9194b05045593c7ed54f2f538e511"
ZIP = "SemiSecure-Ubuntu-Lab.zip"

def require(condition, message):
    if not condition:
        raise SystemExit(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def verify():
    archive = (ROOT/"download"/ZIP).read_bytes()
    require(sha(archive) == PIN, "Unexpected examiner package")
    require((ROOT/"download/SHA256.txt").read_text().split() == [PIN, ZIP], "Checksum file mismatch")
    with zipfile.ZipFile(io.BytesIO(archive)) as outer:
        def read(name):
            return outer.read("SemiSecure-Ubuntu-Lab/" + name)
        require(len(outer.namelist()) == 24 and outer.testzip() is None, "Invalid lab ZIP")
        manifest = read("package.sha256").decode().splitlines()
        require(len(manifest) == 23, "Manifest count mismatch")
        for row in manifest:
            digest, name = row.split("  ", 1)
            require(sha(read(name)) == digest, "Manifest mismatch in " + name)
        for name in ["README.md","REVIEW.md","expectations.json","validate.py"]:
            require(read(name) == (ROOT/"guides"/name).read_bytes(), "Guide mismatch in " + name)
        with zipfile.ZipFile(io.BytesIO(read("SemiSecure-Examiner-Edition.zip"))) as source:
            require(len(source.namelist()) == 1491 and source.testzip() is None, "Invalid source ZIP")
            expected = {n.removeprefix("SemiSecure/") for n in source.namelist()}
            present = {p.relative_to(ROOT/"source").as_posix() for p in (ROOT/"source").rglob("*") if p.is_file()}
            require(expected == present, "Missing or extra source files: " + str(sorted(expected ^ present)[:5]))
            for path in expected:
                f = ROOT/"source"/path
                require(f.resolve() == f and f.read_bytes() == source.read("SemiSecure/" + path), "Source mismatch in " + path)
    print("Verified package digest, 23 manifest entries, 4 review files and 1,491 source files.")

if __name__ == "__main__":
    verify()
