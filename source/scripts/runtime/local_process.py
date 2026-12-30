"""Foreground native server supervisor; stop only a verified, launcher-owned process.

Linux pidfds prevent PID-reuse races. Never adopt an existing process by name.
CLI subcommands still execute manage.py directly; only the server is tracked.
"""
from __future__ import annotations

import argparse
import fcntl
import json
import os
from pathlib import Path
import signal
import socket
import stat
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
STATE = ROOT / '.local-runtime'


def identity(pid):
    proc = Path('/proc') / str(pid)
    return {'pid': pid, 'start': (proc/'stat').read_text().rsplit(')', 1)[1].split()[19],
            'boot': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'uid': proc.stat().st_uid, 'cwd': str((proc/'cwd').resolve())}


def state_dir(create=False):
    if create:
        STATE.mkdir(mode=0o700, exist_ok=True)
    info = STATE.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('Unsafe runtime directory; expected a private directory owned by this user')


def open_lock(create=False):
    fd = os.open(STATE/'server.lock', os.O_RDWR | os.O_NOFOLLOW | (os.O_CREAT if create else 0), 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(fd)
        raise RuntimeError('Unsafe server lock')
    return fd


def stop():
    if not STATE.exists():
        print('No launcher-owned server is recorded; existing services left untouched.')
        return 0
    state_dir()
    record_path = STATE/'server.json'
    if not record_path.exists():
        print('No launcher-owned server is recorded; existing services left untouched.')
        return 0
    if record_path.is_symlink():
        raise RuntimeError('Refusing symlink process record')
    record = json.loads(record_path.read_text())
    pid = record['pid']
    if type(pid) is not int or pid <= 1:
        raise RuntimeError('Invalid recorded PID; no signal sent')
    # Open before checking /proc: the signal remains tied to this process instance.
    pfd = os.pidfd_open(pid)
    lock = open_lock()
    try:
        if identity(pid) != {k: record[k] for k in ('pid', 'start', 'boot', 'uid', 'cwd')}:
            raise RuntimeError('Stale process identity; no signal sent')
        if record['uid'] != os.getuid() or record['cwd'] != str(ROOT):
            raise RuntimeError('Process belongs to another project/user; no signal sent')
        argv = (Path('/proc')/str(pid)/'cmdline').read_bytes().split(b'\0')
        if os.fsencode(str(Path(__file__).resolve())) not in argv or b'start' not in argv:
            raise RuntimeError('Recorded process is not this launcher; no signal sent')
        held = Path('/proc')/str(pid)/'fd'/str(record['lock_fd'])
        if not os.path.samestat(held.stat(), os.fstat(lock)):
            raise RuntimeError('Process does not hold this project lock; no signal sent')
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise RuntimeError('Server lock is not held; no signal sent')
        signal.pidfd_send_signal(pfd, signal.SIGTERM)
        import select
        poll = select.poll(); poll.register(pfd, select.POLLIN)
        if not poll.poll(15000):
            raise RuntimeError('Owned launcher did not exit within 15 seconds; no broad kill attempted')
        print('Stopped the verified launcher-owned server.')
        return 0
    finally:
        os.close(lock); os.close(pfd)


def start(arguments):
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument('--host', default=os.getenv('SEMISURE_HOST', '127.0.0.1'))
    parser.add_argument('--port', type=int, default=os.getenv('SEMISURE_PORT', '5000'))
    parser.add_argument('--env')
    parser.add_argument('--debug', action='store_true')
    parser.add_argument('--no-debug', action='store_true')
    args, extra = parser.parse_known_args(arguments)
    if extra and extra != ['serve']:
        # Preserve help, inspection and scan CLI behavior; do not track CLI jobs.
        os.chdir(ROOT)
        os.execv(sys.executable, [sys.executable, str(ROOT/'manage.py'), *arguments])
    if args.debug:
        raise RuntimeError('Tracked launcher requires --no-debug; reloader child processes are unsupported')
    if not 1 <= args.port <= 65535:
        raise RuntimeError('Port must be between 1 and 65535')
    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        raise RuntimeError('Linux Python with pidfd support is required for safe stopping')
    # A bind preflight catches occupied ports before importing the application.
    # The application bind remains authoritative if another process races us.
    family = socket.AF_INET6 if ':' in args.host else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM) as probe:
        probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        probe.bind((args.host, args.port))
    os.chdir(ROOT)
    state_dir(create=True)
    lock = open_lock(create=True)
    child = None
    record_path = STATE/'server.json'
    owns_record = False
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('A launcher already owns this project; nothing started') from exc
        if record_path.is_symlink():
            raise RuntimeError('Refusing symlink process record')
        if record_path.exists():
            previous = json.loads(record_path.read_text())
            if Path('/proc', str(previous['pid'])).exists():
                raise RuntimeError('Unowned live PID in previous record; refusing to adopt or overwrite it')
        pending = []
        def requested(signum, frame):
            pending.append(signum)
        signal.signal(signal.SIGTERM, requested)
        signal.signal(signal.SIGINT, requested)
        command = [sys.executable, str(ROOT/'manage.py'), 'serve', '--host', args.host,
                   '--port', str(args.port), '--no-debug']
        if args.env:
            command += ['--env', args.env]
        child = subprocess.Popen(command, cwd=ROOT, start_new_session=True)
        record = {**identity(os.getpid()), 'lock_fd': lock, 'child_pid': child.pid}
        fd = os.open(record_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'w') as output:
            json.dump(record, output)
        owns_record = True
        print(f'Launcher owns PID {child.pid}; waiting for server on {args.host}:{args.port}. This is not a readiness assertion.', flush=True)
        while child.poll() is None:
            if pending:
                child.terminate()
                try:
                    child.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    child.kill(); child.wait()
                return 0
            try:
                child.wait(timeout=0.1)
            except subprocess.TimeoutExpired:
                pass
        return child.returncode if child.returncode >= 0 else 128-child.returncode
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                child.kill(); child.wait()
        if owns_record:
            record_path.unlink(missing_ok=True)
        os.close(lock)


if __name__ == '__main__':
    try:
        if sys.argv[1:] == ['stop']:
            code = stop()
        elif sys.argv[1:2] == ['start']:
            code = start(sys.argv[2:])
        else:
            raise RuntimeError('Usage: local_process.py start [manage.py arguments] | stop')
        raise SystemExit(code)
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f'Local launcher: {exc}', file=sys.stderr)
        raise SystemExit(1)
