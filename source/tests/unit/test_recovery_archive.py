"""Recovery tests use disposable synthetic files, never live project stores."""
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import time

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / 'scripts/maintenance/recovery_archive.py'
spec = importlib.util.spec_from_file_location('recovery_archive', SCRIPT)
recovery = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recovery)

@pytest.fixture
def source(tmp_path):
    root = tmp_path / 'offline'; root.mkdir()
    for name in ('data/integrated_runs/scan/run.json', 'data/digital_twins/twin.json',
                 'data/lifecycle_simulation/twin.json', 'data/quarantine/incidents/i.json',
                 'data/event_store/scan.jsonl', 'models/model.bin', 'evidence/a.txt',
                 'configs/policy.json', 'app/main.py', 'scripts/demo.sh', 'hardware_lab/rtl/test.v'):
        p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text('synthetic fixture\n')
    for name in ('data/puf/secret.json', 'data/hardware/secret.json', '.env', 'configs/msp/key.pem'):
        p = root / name; p.parent.mkdir(parents=True, exist_ok=True); p.write_text('EXCLUDED FIXTURE')
    return root

def test_roundtrip_and_exclusions(source, tmp_path):
    before = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob('*') if p.is_file()}
    archive = tmp_path / 'backup.tgz'; info = recovery.backup(source, archive, True)
    assert info['files'] == 11
    assert archive.stat().st_mode & 0o777 == 0o600
    target = tmp_path / 'restored'
    result = recovery.verify(archive, info['sha256'], target)
    assert result['status'] == 'BYTE_INTEGRITY_VERIFIED'
    assert result['semantic_integrity'] == result['ledger_recovery'] == 'NOT_VERIFIED'
    assert recovery.inventory(source)[0] == recovery.inventory(target)[0]
    assert not (target / 'data/puf').exists()
    assert before == {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob('*') if p.is_file()}

def test_offline_gate(source, tmp_path):
    with pytest.raises(ValueError, match='offline-copy'):
        recovery.backup(source, tmp_path / 'b.tgz')

def test_archive_in_source_refused(source):
    with pytest.raises(ValueError, match='outside'):
        recovery.backup(source, source / 'b.tgz', True)

def test_existing_archive_preserved(source, tmp_path):
    p = tmp_path / 'b.tgz'; p.write_bytes(b'keep')
    with pytest.raises(ValueError): recovery.backup(source, p, True)
    assert p.read_bytes() == b'keep'

@pytest.mark.parametrize('kind', ['empty', 'populated', 'symlink'])
def test_existing_destination_refused(source, tmp_path, kind):
    a = tmp_path / 'b.tgz'; info = recovery.backup(source, a, True)
    p = tmp_path / 'target'
    if kind == 'symlink': p.symlink_to(source, target_is_directory=True)
    else:
        p.mkdir()
        if kind == 'populated': (p / 'keep').write_text('keep')
    with pytest.raises(FileExistsError): recovery.verify(a, info['sha256'], p)
    if kind == 'populated': assert (p / 'keep').read_text() == 'keep'

def test_source_symlink_refused(source, tmp_path):
    (source / 'data/link').symlink_to(tmp_path)
    with pytest.raises(ValueError, match='Symlink'): recovery.backup(source, tmp_path / 'b.tgz', True)

def test_bad_archive_digest(source, tmp_path):
    p = tmp_path / 'b.tgz'; recovery.backup(source, p, True)
    with pytest.raises(ValueError, match='SHA256'): recovery.verify(p, '0' * 64, tmp_path / 'target')
    assert not (tmp_path / 'target').exists()

def crafted(tmp_path, files):
    p = tmp_path / 'bad.tgz'
    with tarfile.open(p, 'w:gz') as t:
        for name, data, kind in files:
            info = tarfile.TarInfo(name); info.size = len(data); info.type = kind
            if kind == tarfile.SYMTYPE: info.linkname = '/tmp/outside'
            t.addfile(info, io.BytesIO(data))
    return p, hashlib.sha256(p.read_bytes()).hexdigest()

@pytest.mark.parametrize('name,kind', [('../escape', tarfile.REGTYPE), ('/absolute', tarfile.REGTYPE),
    ('data/link', tarfile.SYMTYPE), ('data/link', tarfile.LNKTYPE), ('data/pipe', tarfile.FIFOTYPE),
    ('data/puf/private', tarfile.REGTYPE), ('data/../escape', tarfile.REGTYPE),
    ('data\\escape', tarfile.REGTYPE), ('data/.env', tarfile.REGTYPE)])
def test_unsafe_archive_rejected(tmp_path, name, kind):
    a, h = crafted(tmp_path, [(name, b'x', kind)])
    with pytest.raises(ValueError, match='Unsafe'): recovery.verify(a, h, tmp_path / 'out')
    assert not (tmp_path / 'out').exists()

@pytest.mark.parametrize('damage', ['duplicate', 'missing', 'extra', 'hash', 'mode', 'schema'])
def test_manifest_rejects_damage(tmp_path, damage):
    entry = {'size': 1, 'sha256': hashlib.sha256(b'x').hexdigest(), 'mode': 0o600}
    m = {'schema': 1, 'scope': 'OFFLINE_APPLICATION_COPY', 'files': {'data/a': entry}}
    files = [('data/a', b'x', tarfile.REGTYPE)]
    if damage == 'duplicate': files *= 2
    if damage == 'missing': files = []
    if damage == 'extra': files.append(('data/b', b'y', tarfile.REGTYPE))
    if damage == 'hash': entry['sha256'] = '0' * 64
    if damage == 'mode': entry['mode'] = 0o4777
    if damage == 'schema': m['schema'] = 2
    files.insert(0, ('manifest.json', json.dumps(m).encode(), tarfile.REGTYPE))
    a, h = crafted(tmp_path, files)
    with pytest.raises(ValueError): recovery.verify(a, h, tmp_path / 'out')
    assert not (tmp_path / 'out').exists()

def test_source_change_rejected(source, tmp_path, monkeypatch):
    original = recovery.inventory; calls = []
    def change(root):
        calls.append(1)
        if len(calls) == 2: (source / 'data/new').write_text('concurrent write')
        return original(root)
    monkeypatch.setattr(recovery, 'inventory', change)
    with pytest.raises(ValueError, match='Source changed'):
        recovery.backup(source, tmp_path / 'b.tgz', True)
    assert not (tmp_path / 'b.tgz').exists()

def test_bounded_archive(tmp_path, monkeypatch):
    a, h = crafted(tmp_path, [('data/a', b'x'*100, tarfile.REGTYPE)])
    monkeypatch.setattr(recovery, 'MAX_BYTES', 1)
    with pytest.raises(ValueError): recovery.verify(a, h)

def test_restore_failure_cleans_only_new_target(source, tmp_path, monkeypatch):
    a = tmp_path / 'b.tgz'; info = recovery.backup(source, a, True)
    monkeypatch.setattr(recovery, 'inventory', lambda root: ({}, []))
    with pytest.raises(ValueError, match='Restored'): recovery.verify(a, info['sha256'], tmp_path / 'out')
    assert not (tmp_path / 'out').exists()
    assert source.exists() and a.exists()

def test_measured_cli_workload(tmp_path):
    root = tmp_path / 'offline'; (root / 'data/integrated_runs').mkdir(parents=True)
    # Reproducible synthetic workload: 1000 distinct records, 4096 bytes each; one serial worker.
    for i in range(1000):
        seed = hashlib.sha256(str(i).encode()).digest()
        (root / 'data/integrated_runs' / f'{i}.bin').write_bytes(seed * 128)
    measurements = []
    def cli(*args):
        start = time.perf_counter()
        p = subprocess.run([sys.executable, '-B', str(SCRIPT), *args], capture_output=True, text=True)
        assert p.returncode == 0, p.stdout + p.stderr
        return json.loads(p.stdout), time.perf_counter() - start
    for i in range(3):
        a = tmp_path / f'b{i}.tgz'
        backup, btime = cli('backup', '--source', str(root), '--archive', str(a), '--offline-copy')
        verified, vtime = cli('verify', '--archive', str(a), '--sha256', backup['sha256'])
        restored, rtime = cli('restore', '--archive', str(a), '--sha256', backup['sha256'], '--destination', str(tmp_path / f'r{i}'))
        assert restored['files'] == 1000 and restored['payload_bytes'] == 4096000
        assert recovery.inventory(root)[0] == recovery.inventory(tmp_path / f'r{i}')[0]
        measurements.append({'backup': backup, 'verify': verified, 'restore': restored,
                             'wall_seconds': {'backup': btime, 'verify': vtime, 'restore': rtime}})
    Path('phase9-recovery-measurements.json').write_text(json.dumps({
        'workload': 'synthetic repeated SHA256 blocks, compressible; 1000 files x 4096 bytes',
        'serial_repetitions': 3, 'concurrency': 1, 'cold_cache_controlled': False,
        'scope': 'isolated local filesystem backup/restore only; not inference or ledger throughput',
        'slo_rto_rpo_ha_verified': False, 'measurements': measurements}, indent=2))
