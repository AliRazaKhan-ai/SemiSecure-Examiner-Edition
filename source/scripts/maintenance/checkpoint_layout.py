"""Read-only checkpoint comparison. No deployment imports or extraction."""
import hashlib
import hmac
from pathlib import Path
import tarfile

OLD = "codex-review"
NEW = "semisecure-review"
PACKAGES = ("phase22-readiness-refresh-20261103", "phase22-refresh-activation-20261104",
            "phase22-production-package", "phase22-live-install")


def review_members(version):
    root = {1: OLD, 2: NEW}[version]
    return tuple(f"{root}/review/{name}" for name in PACKAGES)


def index_checkpoint(stream, expected_sha256):
    """Require an independently retained digest and a single recognized layout."""
    stream.seek(0)
    actual = hashlib.file_digest(stream, "sha256").hexdigest()
    if not hmac.compare_digest(expected_sha256, actual):
        raise ValueError("Checkpoint digest mismatch")
    stream.seek(0)
    versions, entries, seen = set(), {}, set()
    total = 0
    with tarfile.open(fileobj=stream, mode="r|*") as archive:
        for item in archive:
            parts = item.name.split("/")
            if (any(x in ("", ".", "..") for x in parts)
                    or any(x in item.name for x in ("\\", ":", "\x00"))
                    or not (item.isfile() or item.isdir())):
                raise ValueError("Unsafe checkpoint entry")
            total += item.size
            if item.size < 0 or total > 4 * 1024**3 or len(entries) >= 100000:
                raise ValueError("Checkpoint bounds exceeded")
            if parts[0] in (OLD, NEW):
                versions.add(1 if parts[0] == OLD else 2)
                parts[0] = NEW
                if len(parts) < 3 or parts[1] != "review" or parts[2] not in PACKAGES:
                    raise ValueError("Unexpected review member")
                seen.add(parts[2])
            name = "/".join(parts)
            if name in entries or len(versions) > 1:
                raise ValueError("Duplicate or mixed layouts")
            digest = hashlib.file_digest(archive.extractfile(item), "sha256").hexdigest() if item.isfile() else None
            entries[name] = (item.size, item.mode, item.uid, item.gid, item.type, digest)
    if len(versions) != 1 or seen != set(PACKAGES):
        raise ValueError("Incomplete checkpoint layout")
    for name in entries:
        while "/" in name:
            name = name.rsplit("/", 1)[0]
            if name in entries and entries[name][-1] is not None:
                raise ValueError("File used as directory")
    return versions.pop(), entries
