"""Local review paths for an owner-controlled, quiescent workspace."""
from pathlib import Path
import os
import stat

OLD = "codex-review"
NEW = "semisecure-review"


def trusted(path):
    path = Path(path)
    info = path.lstat()
    if (not path.is_absolute() or path.resolve(strict=True) != path
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & stat.S_IWOTH):
        raise ValueError("Unsafe local review directory")
    return path


def review_root(root, create=False):
    root = trusted(root)
    current, legacy = root / NEW, root / OLD
    links = [p for p in (current, legacy) if p.is_symlink()]
    if links:
        alias = links[0]
        target = legacy if alias == current else current
        if (len(links) != 1 or os.readlink(alias) != target.name
                or alias.lstat().st_uid != os.geteuid()):
            raise ValueError("Unexpected review alias")
        return trusted(target)
    if current.exists() and legacy.exists():
        raise ValueError("Ambiguous review directories")
    if legacy.exists():
        return trusted(legacy)
    if create and not current.exists():
        current.mkdir(mode=0o700)
    return trusted(current)


def isolated_parent(root):
    parent = review_root(root, create=True) / "isolated-runs"
    parent.mkdir(mode=0o700, exist_ok=True)
    return trusted(parent)
