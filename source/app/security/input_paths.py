"""Bound local evidence to the operator-approved project directory.

The OS account remains trusted. These checks reject supplied traversal and
symlinks; they are not a sandbox against a concurrent privileged file writer.
"""
from pathlib import Path
import re


def project_input(root: Path, value: str | Path) -> Path:
    if not isinstance(value, (str, Path)) or not str(value).strip():
        raise ValueError("Input path must be a nonempty string")
    text = str(value)
    if any(ord(c) < 32 for c in text):
        raise ValueError("Control characters are not allowed in input paths")
    path = Path(text)
    if ".." in path.parts:
        raise ValueError("Parent traversal is not allowed")
    root = root.resolve(strict=True)
    path = path if path.is_absolute() else root / path
    try:
        relative = path.relative_to(root)
    except ValueError as exc:
        raise ValueError("Input must be inside the approved project root") from exc
    cursor = root
    for part in relative.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError("Symlink inputs are not allowed")
    resolved = path.resolve(strict=True)
    if not resolved.is_relative_to(root) or not resolved.is_file():
        raise ValueError("Input must be a regular project file")
    return resolved


def module_identifier(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_$]*", value):
        raise ValueError("Top module must be a simple Verilog identifier")
    return value
