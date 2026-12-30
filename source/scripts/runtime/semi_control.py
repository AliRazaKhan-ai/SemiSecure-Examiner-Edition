"""Existing semi-* shortcuts with shared operation locking and fail-closed recovery.

No PID-file signaling, automatic network creation, contract deployment or reset.
The lock is inherited by the demo child so background work remains serialized.
"""
from __future__ import annotations
import contextlib
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import shutil
import socket
import stat
import subprocess
import sys
import time
import uuid
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]
CORE = ('orderer.example.com', 'peer0.org1.example.com', 'peer0.org2.example.com')
CAS = ('ca_orderer', 'ca_org1', 'ca_org2')
PREFIXES = tuple('dev-peer0.' + org + '.example.com-semiconductor-provenance_' for org in ('org1', 'org2'))
LOCK_FD = None
STARTUP_READY_TIMEOUT = 180


def owned_runtime():
    """Inspect ownership without adopting, signalling or changing the process."""
    try:
        return _owned_runtime()
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        raise RuntimeError('Cannot verify existing Anvil ownership; no service changed: ' + str(exc)) from exc


def storage_module():
    import importlib.util
    helper = ROOT/'blockchain/ethereum/deployment/anvil_storage.py'
    spec = importlib.util.spec_from_file_location('semi_startup_storage', helper)
    storage = importlib.util.module_from_spec(spec);spec.loader.exec_module(storage)
    return storage


def _owned_runtime():
    storage = storage_module()
    runtime = ROOT/'.anvil-runtime'
    info = runtime.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('Unsafe Anvil runtime directory; no service changed')
    fd = private_file(runtime/'process.json', os.O_RDONLY)
    with os.fdopen(fd) as f:record = json.load(f)
    if record.get('root') != str(ROOT) or record.get('port') != 8545:
        raise RuntimeError('Anvil runtime root/port mismatch; no adoption or restart')
    for key in ('identity', 'guard_identity'):
        expected = record[key]
        if storage.process_identity(expected['pid']) != expected:
            raise RuntimeError('Anvil or guard ownership changed; no adoption or restart')
    return storage


def recover_previous_boot():
    """Called under operation_lock. Only retire a fully checkpointed, previous-boot record."""
    runtime = ROOT/'.anvil-runtime'
    storage = storage_module()
    with storage.private_lock(ROOT, '.anvil-runtime', 'writers.lock', exclusive=True), \
         storage.private_lock(ROOT, '.anvil-runtime', 'lock', exclusive=True):
        storage.require_start_capacity(ROOT)
        process = runtime/'process.json'
        status = runtime/'storage-status.json'
        working = runtime/'working-state.json'
        state = ROOT/'data/blockchain/anvil-state.json'

        def stamp(p):
            st = p.lstat()
            if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_uid != os.getuid()
                    or p.resolve() != p or (p != state and st.st_mode & 0o077)):
                raise RuntimeError('Unsafe checkpoint or runtime file')
            return st.st_dev, st.st_ino, st.st_size, st.st_ctime_ns

        stamps = {p: stamp(p) for p in (process, status, working, state)}
        record = json.loads(process.read_text())
        monitor = json.loads(status.read_text())
        owner, guard = record['identity'], record['guard_identity']
        boot = str(uuid.UUID(owner['boot']))
        if (boot == Path('/proc/sys/kernel/random/boot_id').read_text().strip()
                or boot != owner['boot'] or guard['boot'] != boot
                or record['root'] != str(ROOT) or record['port'] != 8545
                or owner['uid'] != os.getuid() or guard['uid'] != os.getuid()
                or Path(owner['exe']).name != 'anvil' or owner['pid'] == guard['pid']
                or monitor['identity'] != owner or monitor['guard_pid'] != guard['pid']
                or monitor['phase'] != 'monitoring' or monitor['checkpoint_ok'] is not True
                or monitor.get('error') is not None):
            raise RuntimeError('Old Anvil record or checkpoint cannot be verified')
        storage._validated_window(record['genesis_window'])

        def require_stopped():
            if occupied(8545) or subprocess.run(['pgrep', '-x', 'anvil'], capture_output=True).returncode != 1:
                raise RuntimeError('Anvil may still be running')

        require_stopped()
        with state.open('rb') as saved, working.open('rb') as dump:
            digest = hashlib.file_digest(saved, 'sha256').hexdigest()
            if digest != hashlib.file_digest(dump, 'sha256').hexdigest():
                raise RuntimeError('Working dump differs from saved state. Retain both for recovery')
        summary = storage.summarize(state)
        storage.require_start_capacity(ROOT)
        require_stopped()
        if any(stamp(p) != value for p, value in stamps.items()):
            raise RuntimeError('Runtime files changed during preflight')
        # The launcher reuses the identical dump. Preserve the old record without
        # signalling either PID or copying hundreds of MiB on every reboot.
        archive = runtime/('prior-boot-' + boot)
        archive.mkdir(mode=0o700)
        storage.atomic_json(archive/'checkpoint.json', {'sha256':digest, 'height':summary['height'],
                            'transactions':len(summary['transactions']), 'monitor':monitor})
        os.rename(process, archive/'process.json')
        storage.fsync_dir(archive)
        storage.fsync_dir(runtime)
        print('Verified matching Anvil checkpoint and retained previous boot record in', archive)


def wait_for_readiness():
    """Poll as before, printing transitions and a 30-second heartbeat."""
    started = time.monotonic()
    deadline = started + STARTUP_READY_TIMEOUT
    print('Waiting up to %ss for native readiness and storage admission.' % STARTUP_READY_TIMEOUT)
    previous = None
    last_print = started
    while True:
        storage = owned_runtime()
        messages = []
        if readiness(report=messages.append):
            try:
                storage.require_scan_capacity(ROOT)
            except (OSError, ValueError, KeyError, TypeError, RuntimeError):
                message = 'Storage admission pending'
            else:
                print('Native readiness: READY. Storage admission passed.', flush=True)
                return
        else:
            message = messages[-1] if messages else 'Native checks pending'
            if message == 'Native readiness: NOT READY (HTTP 503)':
                message = 'Backend responding. Readiness checks pending (HTTP 503)'
        now = time.monotonic()
        if message != previous or now - last_print >= 30:
            print('[%ds/%ds] %s' % (now - started, STARTUP_READY_TIMEOUT, message), flush=True)
            previous, last_print = message, now
        remaining = deadline - now
        if remaining <= 0:
            raise RuntimeError('Readiness warm-up did not complete; inspect make semi-status. No reset or extra restart attempted. Last check: ' + message)
        time.sleep(min(5, remaining))


def private_file(path, flags):
    fd = os.open(path, flags | os.O_NOFOLLOW, 0o600)
    info = os.fstat(fd)
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        os.close(fd)
        raise RuntimeError('Unsafe control file: ' + str(path))
    return fd

def control_dir(create=False):
    path = ROOT / '.semi-control'
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError('Expected private .semi-control directory owned by this user')
    return path

def legacy_guard():
    path = ROOT / 'runtime/semi-all.pid'
    if path.is_symlink():
        raise RuntimeError('Legacy PID file is a symlink; refusing operation')
    if path.exists():
        value = path.read_text().strip()
        if not value.isdecimal() or int(value) <= 1:
            raise RuntimeError('Invalid legacy PID record; inspect it manually. No signal sent')
        if Path('/proc', value).exists():
            raise RuntimeError('Legacy PID is live but ownership is unverified. Wait/inspect; no signal sent')

@contextlib.contextmanager
def operation_lock():
    global LOCK_FD
    directory = control_dir(create=True)
    fd = private_file(directory / 'operation.lock', os.O_RDWR | os.O_CREAT)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError('A semi-* operation is running. Wait for it; use make semi-watch for a background scan') from exc
        legacy_guard()
        LOCK_FD = fd
        yield fd
    finally:
        # Do not explicitly unlock: a detached demo may still own the inherited fd.
        os.close(fd)
        LOCK_FD = None

def occupied(port):
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=1):
            return True
    except OSError:
        return False

def runtime_env():
    env = dict(os.environ)
    env.setdefault('FABRIC_CFG_PATH', str(Path.home()/'hyperledger/fabric-samples/config'))
    env['PATH'] = os.pathsep.join((str(ROOT/'venv/bin'), str(Path.home()/'hyperledger/fabric-samples/bin'), str(Path.home()/'.foundry/bin'), env.get('PATH', '')))
    return env

def run(argv, capture=False):
    result = subprocess.run([str(x) for x in argv], cwd=ROOT, env=runtime_env(), text=True,
                            stdout=subprocess.PIPE if capture else None, check=False,
                            pass_fds=(() if LOCK_FD is None else (LOCK_FD,)))
    if result.returncode:
        raise RuntimeError('Command failed (exit %s): %s' % (result.returncode, ' '.join(map(str, argv))))
    return result.stdout if capture else ''

def inventory():
    run(['docker', 'info'], capture=True)
    names = run(['docker', 'ps', '-a', '--format', '{{.Names}}'], capture=True).splitlines()
    selected = [n for n in names if n in CORE + CAS + ('semisecure',) or n.startswith(PREFIXES)]
    if not selected:
        return {}
    values = json.loads(run(['docker', 'inspect', *selected], capture=True))
    return {c['Name'].lstrip('/'): c for c in values}

def pause_writers(containers):
    run(['bash', ROOT/'scripts/runtime/backend_ctl.sh', 'stop'])
    if occupied(5000):
        raise RuntimeError('Port5000 still occupied; dependencies left unchanged')
    if 'semisecure' in containers and containers['semisecure']['State']['Running']:
        run(['docker', 'stop', '--timeout', '30', 'semisecure'])
    if 'semisecure' in containers:
        current = json.loads(run(['docker', 'inspect', 'semisecure'], capture=True))[0]
        if current['State']['Running']:
            raise RuntimeError('Docker application still running; dependencies left unchanged')

def up():
    containers = inventory()
    if any(n not in containers for n in CORE):
        raise RuntimeError('Existing Fabric containers missing. Controlled recovery required; no network created')
    for relative in ('data/blockchain/anvil-state.json', 'scripts/runtime/verify_fabric.sh',
                     'blockchain/ethereum/deployment/verify_contract.sh'):
        path = ROOT / relative
        if not path.is_file() or path.is_symlink():
            raise RuntimeError('Required preserved file missing or symlink: ' + relative)
    if occupied(8545):
        owned_runtime()
        if not all(containers[n]['State']['Running'] for n in CORE):
            raise RuntimeError('Existing runtime has stopped Fabric containers; inspect recovery. No service changed')
        wait_for_readiness()
        print('Existing owned runtime is READY. No service restarted and no chip submitted.')
        return
    runtime = ROOT/'.anvil-runtime'
    if (runtime/'capacity-stop.json').exists() or (runtime/'capacity-stop.json').is_symlink():
        raise RuntimeError('Critical-capacity stop requires verified recovery; no service changed')
    if shutil.disk_usage(ROOT).free < 8 * 1024**3:
        raise RuntimeError('Need at least 8GiB free before live startup; no service changed')
    if (runtime/'process.json').exists() or (runtime/'process.json').is_symlink():
        try:
            recover_previous_boot()
        except (OSError, ValueError, KeyError, TypeError, AttributeError, RuntimeError) as exc:
            raise RuntimeError('Anvil recovery needs inspection before pausing services: ' + str(exc)) from exc
    pause_writers(containers)
    try:
        targets = [n for n in containers if n in CORE or n.startswith(PREFIXES)]
        print('Starting existing Fabric containers and checking the channel.', flush=True)
        run(['docker', 'start', *targets])
        run(['bash', ROOT/'scripts/runtime/verify_fabric.sh'])
        # Only the existing private-state/owned-process launcher is allowed.
        print('Checking preserved Anvil state and starting Ethereum. This can take several minutes.', flush=True)
        run(['bash', ROOT/'blockchain/ethereum/deployment/start_anvil.sh', '--docker-network', 'bridge'])
        run(['bash', ROOT/'blockchain/ethereum/deployment/verify_contract.sh'])
        if 'semisecure' in containers:
            run(['docker', 'start', 'semisecure'])
        print('Starting the native backend and checking readiness.', flush=True)
        run(['bash', ROOT/'scripts/runtime/backend_ctl.sh', 'start'])
        wait_for_readiness()
    except (RuntimeError, OSError):
        print('Startup incomplete. No network/contract reset was attempted. Dependencies may remain running; inspect semi-status.', file=sys.stderr)
        raise
    print('Current native readiness passed. No chip was submitted; exam/production acceptance is separate.')

def _temporary_worker(name, container):
    """Only the selected, unmounted Fabric Go workers may vanish after stop."""
    return (
        name.startswith(PREFIXES)
        and re.fullmatch(r'[A-Za-z0-9_.+-]+-[0-9a-f]{64}', name.split('_', 1)[1])
        and container.get('Mounts') == []
        and container.get('Config', {}).get('Labels', {}).get(
            'org.hyperledger.fabric.chaincode.type') == 'GOLANG'
    )


def _mount_inventory(mounts):
    # Docker may enumerate the same mounts in different orders on each inspect.
    if not isinstance(mounts, list) or not all(isinstance(m, dict) for m in mounts):
        raise RuntimeError('Invalid Docker mount inventory')
    return sorted(json.dumps(m, sort_keys=True, allow_nan=False) for m in mounts)


def _verify_stopped(containers, targets):
    # Fabric can remove chaincode workers between stop and inspect. Query
    # Docker directly, never infer absence from a failing inspect command.
    listing = run(['docker', 'ps', '-a', '--no-trunc', '--format',
                   '{{.ID}} {{.Names}} {{.State}}'], capture=True)
    current = {}
    ids = set()
    for row in listing.splitlines():
        fields = row.split()
        if len(fields) != 3 or not re.fullmatch(r'[0-9a-f]{64}', fields[0]):
            raise RuntimeError('Invalid Docker shutdown inventory')
        ident, name, state = fields
        if name in current or ident in ids:
            raise RuntimeError('Ambiguous Docker shutdown inventory')
        current[name] = (ident, state)
        ids.add(ident)
    if any(n not in containers and (n in CORE + CAS + ('semisecure',) or n.startswith(PREFIXES))
           for n in current):
        raise RuntimeError('Unexpected project container during shutdown')
    persistent = []
    for name in targets:
        original = containers[name]
        ident = original['Id']
        worker = _temporary_worker(name, original)
        if name not in current:
            if worker and ident not in ids:
                continue
            raise RuntimeError('Missing or renamed container after stop: ' + name)
        found, state = current[name]
        if found != ident or state not in ('exited', 'created'):
            raise RuntimeError('Container replaced or not stopped: ' + name)
        if not worker:
            persistent.append(name)
    if persistent:
        values = json.loads(run(['docker', 'inspect', *persistent], capture=True))
        if len(values) != len(persistent):
            raise RuntimeError('Incomplete shutdown inspection')
        for name, item in zip(persistent, values):
            if (item['Name'] != '/' + name or item['Id'] != containers[name]['Id']
                    or item['State']['Running'] is not False
                    or _mount_inventory(item['Mounts']) != _mount_inventory(containers[name]['Mounts'])):
                raise RuntimeError('Container state or mounts changed: ' + name)


def down():
    containers = inventory()
    pause_writers(containers)
    run(['bash', ROOT/'blockchain/ethereum/deployment/stop_anvil.sh'])
    if occupied(8545):
        raise RuntimeError('Anvil port still occupied; no broad process kill and no Fabric stop')
    targets = [n for n in containers if n in CORE + CAS or n.startswith(PREFIXES)]
    if targets:
        run(['docker', 'stop', '--timeout', '30', *targets])
    _verify_stopped(containers, targets + (['semisecure'] if 'semisecure' in containers else []))
    print('Native/Docker application writers and selected blockchain services stopped. Docker daemon and unrelated containers untouched.')

def readiness(*, report=print):
    try:
        with urllib.request.urlopen('http://127.0.0.1:5000/health/ready', timeout=5) as response:
            value = json.load(response)
        checks = value.get('checks')
        ready = value.get('status') == 'ready' and isinstance(checks, list) and bool(checks) and all(c.get('healthy') is True for c in checks)
        report('Native readiness: ' + ('READY' if ready else 'NOT READY'))
        return ready
    except urllib.error.HTTPError as exc:
        report('Native readiness: NOT READY (HTTP %s)' % exc.code)
    except (OSError, ValueError, TypeError, AttributeError):
        report('Native readiness: UNAVAILABLE or invalid response')
    return False

def status():
    for label, port in (('Fabric peer', 7051), ('Anvil', 8545), ('Native backend', 5000)):
        print('%s port %s: %s (socket only)' % (label, port, 'OPEN' if occupied(port) else 'CLOSED'))
    readiness()
    try:
        directory = control_dir()
        fd = private_file(directory/'operation.lock', os.O_RDONLY)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                print('semi-* operation: IDLE')
            except BlockingIOError:
                print('semi-* operation: RUNNING (scan or maintenance)')
        finally:
            os.close(fd)
    except FileNotFoundError:
        print('semi-* operation: no new control record')
    legacy_guard()
    print('Dashboard: http://127.0.0.1:5000/dashboard; historical results are not current readiness')

def demo(arguments, background, fd):
    import importlib.util
    helper = ROOT/'blockchain/ethereum/deployment/anvil_storage.py'
    spec = importlib.util.spec_from_file_location('semi_anvil_storage', helper)
    storage = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(storage)
    with storage.writer_lease(ROOT) as writer_fd:
        return _demo_with_lease(arguments, background, fd, writer_fd)


def _demo_with_lease(arguments, background, fd, writer_fd):
    python = ROOT/'venv/bin/python'
    if not python.is_file() or not os.access(python, os.X_OK):
        raise RuntimeError('Existing project venv/bin/python required; nothing installed')
    command = [str(python), '-B', str(ROOT/'scripts/demo/run_integrated_demo.py'), *arguments]
    if background:
        log = private_file(control_dir()/'demo.log', os.O_WRONLY | os.O_CREAT | os.O_APPEND)
        try:
            with os.fdopen(log, 'ab', closefd=False) as output:
                output.write(b'\n--- New background demo; decisions are observed, not promised ---\n');output.flush()
            child = subprocess.Popen(command, cwd=ROOT, stdout=log, stderr=subprocess.STDOUT,
                                     stdin=subprocess.DEVNULL, env=runtime_env(), start_new_session=True, pass_fds=(fd, writer_fd))
        finally:
            os.close(log)
        print('Background demo launched (PID %s, not a completion result). make semi-watch follows its log.' % child.pid)
        return 0
    return subprocess.call(command, cwd=ROOT, env=runtime_env(), pass_fds=(fd, writer_fd))

def main(args=None):
    args = list(sys.argv[1:] if args is None else args)
    if not args:
        raise RuntimeError('Use up, down, status, run, background or watch')
    action, *rest = args
    if action in ('up', 'down', 'status', 'watch') and rest:
        raise RuntimeError('Unexpected arguments')
    if action == 'status':
        status();return 0
    if action == 'watch':
        path = control_dir()/'demo.log'
        fd = private_file(path, os.O_RDONLY)
        try:
            return subprocess.call(['tail', '-f', '--', '/proc/self/fd/%s' % fd], pass_fds=(fd,))
        finally:
            os.close(fd)
    if action not in ('run', 'background', 'up', 'down'):
        raise RuntimeError('Unknown control command')
    with operation_lock() as fd:
        if action in ('run', 'background'):
            return demo(rest, action == 'background', fd)
        # Keep the operation lock in this supervisor during maintenance.
        (up if action == 'up' else down)()
    return 0

if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, RuntimeError, KeyError) as exc:
        print('SemiSecure control: ' + str(exc), file=sys.stderr)
        sys.exit(1)
