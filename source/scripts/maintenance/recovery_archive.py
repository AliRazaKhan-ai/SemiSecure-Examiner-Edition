#!/usr/bin/env python3
"""Offline application snapshot; no app imports, services, credentials or ledger calls."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import tarfile
import tempfile
import time

ROOTS = ('app', 'scripts', 'configs', 'docs', 'data', 'models', 'evidence', 'hardware_lab')
EXCLUDED = ('data/puf', 'data/hardware', 'hardware_lab/secrets')
OMITTED = ['.env and credentials', 'external Fabric/Ethereum ledgers, wallets and CA state',
           'venv, dependencies and OS', 'application root deployment files',
           'backups, local review directories, caches, locks', *EXCLUDED]
MAX_BYTES = 4 * 1024**3
MAX_FILES = 100000

def sha(data):
    return hashlib.sha256(data).hexdigest()

def allowed(name):
    p = PurePosixPath(name)
    return (str(p) == name and not p.is_absolute() and '..' not in p.parts
            and '\\' not in name and bool(p.parts) and p.parts[0] in ROOTS
            and not any(name == x or name.startswith(x + '/') for x in EXCLUDED)
            and not any(x in ('__pycache__', '.git', 'node_modules', '.env', 'secrets', 'keystore', 'msp', 'tls') for x in p.parts)
            and not p.name.endswith(('.pyc', '.lock', '.pem', '.key')))

def inventory(root):
    entries = {}
    excluded = []
    def visit(path):
        name = path.relative_to(root).as_posix()
        if not allowed(name):
            excluded.append(name)
            return
        if path.is_symlink():
            raise ValueError('Symlink in snapshot: ' + name)
        if path.is_dir():
            for child in sorted(path.iterdir()):
                visit(child)
        elif path.is_file():
            s = path.stat()
            if s.st_size > MAX_BYTES:
                raise ValueError('File exceeds limit')
            entries[name] = {'size': s.st_size, 'sha256': sha(path.read_bytes()), 'mode': stat.S_IMODE(s.st_mode) & 0o777}
        else:
            raise ValueError('Nonregular snapshot entry: ' + name)
    for prefix in ROOTS:
        p = root / prefix
        if p.exists() or p.is_symlink():
            visit(p)
    if not entries or len(entries) > MAX_FILES or sum(e['size'] for e in entries.values()) > MAX_BYTES:
        raise ValueError('Empty or oversized snapshot')
    return entries, excluded

def backup(source, archive, offline=False):
    if not offline:
        raise ValueError('Requires --offline-copy: operator must supply a quiescent disposable copy')
    source = Path(source).resolve(strict=True)
    archive = Path(archive).absolute()
    if archive.resolve().is_relative_to(source) or archive.exists():
        raise ValueError('Archive must be new and outside the source')
    start = time.perf_counter()
    entries, excluded = inventory(source)
    manifest = {'schema': 1, 'scope': 'OFFLINE_APPLICATION_COPY', 'files': entries,
                'omitted_scope': OMITTED, 'excluded_paths': excluded,
                'consistency': 'Operator-declared offline copy; before/after hash comparison only',
                'ledger_recovery': 'NOT_VERIFIED', 'semantic_integrity': 'NOT_VERIFIED'}
    fd, tmp = tempfile.mkstemp(prefix='.snapshot-', dir=archive.parent)
    os.close(fd)
    try:
        with tarfile.open(tmp, 'w:gz') as tar:
            raw = json.dumps(manifest, sort_keys=True).encode()
            info = tarfile.TarInfo('manifest.json'); info.size = len(raw); info.mode = 0o600
            tar.addfile(info, io.BytesIO(raw))
            for name, entry in entries.items():
                data = (source / name).read_bytes()
                if sha(data) != entry['sha256']:
                    raise ValueError('Source changed during backup: ' + name)
                info = tarfile.TarInfo(name); info.size = len(data); info.mode = entry['mode']
                tar.addfile(info, io.BytesIO(data))
        if inventory(source) != (entries, excluded):
            raise ValueError('Source changed during backup')
        digest = sha(Path(tmp).read_bytes())
        verify(tmp, digest)
        with open(tmp, 'rb') as f:
            os.fsync(f.fileno())
        os.link(tmp, archive)  # exclusive publication; never replace an existing backup
        return {'archive': str(archive), 'sha256': digest, 'files': len(entries),
                'payload_bytes': sum(e['size'] for e in entries.values()),
                'archive_bytes': archive.stat().st_size, 'backup_seconds': time.perf_counter() - start,
                'omitted_scope': OMITTED, 'excluded_paths': excluded}
    finally:
        Path(tmp).unlink(missing_ok=True)

def verify(archive, expected_sha256, destination=None):
    start = time.perf_counter()
    archive = Path(archive)
    if archive.is_symlink() or not archive.is_file() or archive.stat().st_size > MAX_BYTES:
        raise ValueError('Archive must be a bounded regular file')
    # Hold the verified bytes throughout parsing, so replacement cannot change what is restored.
    raw = archive.read_bytes()
    if sha(raw) != expected_sha256:
        raise ValueError('Archive SHA256 mismatch; use the independently retained backup digest')
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as tar:
        members = {}
        total = 0
        for item in tar:
            if not item.isfile() or item.name in members or (item.name != 'manifest.json' and not allowed(item.name)):
                raise ValueError('Unsafe or duplicate archive member: ' + item.name)
            total += item.size
            if total > MAX_BYTES or len(members) >= MAX_FILES + 1:
                raise ValueError('Archive exceeds limits')
            members[item.name] = item
        if 'manifest.json' not in members or members['manifest.json'].size > 16 * 1024**2:
            raise ValueError('Missing or oversized manifest')
        def unique(pairs):
            result = {}
            for k, v in pairs:
                if k in result: raise ValueError('Duplicate manifest key')
                result[k] = v
            return result
        manifest = json.loads(tar.extractfile(members['manifest.json']).read(), object_pairs_hook=unique)
        if manifest.get('schema') != 1 or manifest.get('scope') != 'OFFLINE_APPLICATION_COPY':
            raise ValueError('Unsupported manifest')
        entries = manifest['files']
        if not isinstance(entries, dict) or not entries or set(entries) != set(members) - {'manifest.json'}:
            raise ValueError('Manifest membership mismatch')
        for name, entry in entries.items():
            if (type(entry.get('size')) is not int or entry['size'] != members[name].size
                    or type(entry.get('mode')) is not int or not 0 <= entry['mode'] <= 0o777
                    or sha(tar.extractfile(members[name]).read()) != entry.get('sha256')):
                raise ValueError('File integrity mismatch: ' + name)
        if destination is not None:
            target = Path(destination).absolute()
            # Never accept an existing target, including an empty directory or symlink.
            target.mkdir(mode=0o700, parents=False, exist_ok=False)
            try:
                for name, entry in entries.items():
                    p = target / name
                    p.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    with p.open('xb') as f:
                        f.write(tar.extractfile(members[name]).read()); f.flush(); os.fsync(f.fileno())
                    p.chmod(entry['mode'])
                restored, _ = inventory(target)
                if restored != entries: raise ValueError('Restored manifest mismatch')
            except BaseException:
                shutil.rmtree(target)
                raise
    return {'status': 'BYTE_INTEGRITY_VERIFIED', 'files': len(entries), 'payload_bytes': sum(e['size'] for e in entries.values()),
            'seconds': time.perf_counter() - start, 'restored': destination is not None,
            'ledger_recovery': 'NOT_VERIFIED', 'semantic_integrity': 'NOT_VERIFIED'}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='command', required=True)
    b = sub.add_parser('backup'); b.add_argument('--source', required=True); b.add_argument('--archive', required=True)
    b.add_argument('--offline-copy', action='store_true')
    for command in ('verify', 'restore'):
        p = sub.add_parser(command); p.add_argument('--archive', required=True); p.add_argument('--sha256', required=True)
        if command == 'restore': p.add_argument('--destination', required=True)
    a = parser.parse_args()
    try:
        result = backup(a.source, a.archive, a.offline_copy) if a.command == 'backup' else verify(a.archive, a.sha256, getattr(a, 'destination', None))
        print(json.dumps(result, indent=2)); return 0
    except (ValueError, OSError, KeyError, TypeError, tarfile.TarError) as exc:
        print(json.dumps({'status': 'REFUSED', 'reason': str(exc)})); return 2

if __name__ == '__main__':
    raise SystemExit(main())
