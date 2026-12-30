"""Checkpoint monitor; critical capacity drains writers before owned Anvil stop."""
import fcntl
import json
import os
from pathlib import Path
import time

from anvil_process import ROOT, identity, read_record, signal_owned
from anvil_storage import (atomic_json, promote, SCAN_RESERVE, shutil, regular,
                           maintenance_lease, critical_reserve, fsync_dir)


def handle_critical(root, expected):
    """Latch first; never interrupt active writers or signal an unverified PID."""
    runtime = root / '.anvil-runtime'
    latch = runtime / 'capacity-stop.json'
    if latch.exists() or latch.is_symlink():
        recorded = json.loads(regular(latch).read_text())
        if recorded.get('identity') != expected:
            raise RuntimeError('Foreign critical-capacity latch; inspection required')
    else:
        atomic_json(latch, {'identity': expected, 'created_epoch': time.time(),
                           'reason': 'critical_capacity', 'automatic_restart': False})
    try:
        with maintenance_lease(root):
            record = read_record(runtime / 'process.json')
            if record['identity'] != expected or identity(expected['pid']) != expected:
                raise RuntimeError('Owned process changed; no shutdown signal sent')
            signal_owned(record, 30)
            try:
                checkpoint = promote(root)
            except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
                return {'phase': 'recovery_required', 'error': str(exc), 'stopped': True}
            (runtime / 'process.json').unlink()
            fsync_dir(runtime)
            return {'phase': 'stopped', 'checkpoint': checkpoint, 'stopped': True}
    except BlockingIOError:
        return {'phase': 'draining', 'stopped': False}
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        # Includes live legacy work, identity mismatch or graceful-stop timeout.
        # Preserve every record; no SIGKILL, broad stop or automatic restart.
        return {'phase': 'blocked', 'error': str(exc), 'stopped': False}


def write_status(runtime, expected, **fields):
    atomic_json(runtime / 'storage-status.json', {
        'identity': expected, 'guard_pid': os.getpid(), 'updated_epoch': time.time(), **fields})


def version_of(path):
    st = regular(path).stat(follow_symlinks=False)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def identical(saved, working):
    with saved.open('rb') as a, working.open('rb') as b:
        while True:
            chunk = a.read(1024 * 1024)
            if chunk != b.read(1024 * 1024):
                return False
            if not chunk:
                return True


def main():
    runtime = ROOT / '.anvil-runtime'
    expected = read_record(runtime / 'process.json')['identity']
    previous = None
    pending = verified = None
    pending_since = None
    working = runtime / 'working-state.json'
    saved = ROOT / 'data/blockchain/anvil-state.json'
    checkpoint_ok = False
    while True:
        try:
            if identity(expected['pid']) != expected:
                return
            if read_record(runtime / 'process.json')['identity'] != expected:
                return
        except (OSError, ValueError, KeyError, RuntimeError):
            return
        error = None
        try:
            latch = runtime / 'capacity-stop.json'
            if (latch.exists() or latch.is_symlink()
                    or shutil.disk_usage(ROOT).free <= critical_reserve(ROOT)):
                write_status(runtime, expected, admit_scans=False, checkpoint_ok=checkpoint_ok,
                             phase='critical', error=None)
                outcome = handle_critical(ROOT, expected)
                final_ok = outcome['phase'] == 'stopped' if outcome.get('stopped') else checkpoint_ok
                write_status(runtime, expected, admit_scans=False, checkpoint_ok=final_ok, **outcome)
                if outcome['phase'] != 'draining':
                    return
                time.sleep(10)
                continue
            version = version_of(working)
            current = version_of(saved)
            if verified is not None and current != verified:
                checkpoint_ok = False
                previous = verified = None
            if version != previous and pending_since is None:
                pending_since = time.monotonic()
            # Anvil rewrites its file in place. Wait for two matching polls.
            # Only the already validated checkpoint can cover this bounded wait.
            if pending_since is not None and time.monotonic() - pending_since >= 45:
                checkpoint_ok = False
                error = 'Periodic dump has not settled'
            if version != previous and (version == pending or verified is None):
                fd = os.open(runtime / 'lock', os.O_RDWR | os.O_NOFOLLOW)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    if version_of(working) != version or version_of(saved) != current:
                        raise RuntimeError('Checkpoint changed while acquiring lock')
                    # Never skip initial validation or validation of changed bytes.
                    if not (checkpoint_ok and current == verified and identical(saved, working)):
                        promote(ROOT)
                    elif version_of(saved) != current:
                        raise RuntimeError('Saved checkpoint changed during comparison')
                    if version_of(working) != version:
                        raise RuntimeError('Dump changed during verification')
                    verified = version_of(saved)
                    previous = version
                    pending_since = error = None
                    checkpoint_ok = True
                finally:
                    os.close(fd)
            pending = version
        except BlockingIOError:
            pass  # Start/stop owns the lock; retry without touching its files.
        except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
            checkpoint_ok = False
            error = type(exc).__name__ + ': ' + str(exc)
        write_status(runtime, expected,
                     admit_scans=checkpoint_ok and shutil.disk_usage(ROOT).free >= SCAN_RESERVE,
                     checkpoint_ok=checkpoint_ok, error=error, phase='monitoring')
        time.sleep(10)


if __name__ == '__main__':
    main()
