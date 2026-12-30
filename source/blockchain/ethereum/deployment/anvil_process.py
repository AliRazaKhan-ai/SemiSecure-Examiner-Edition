"""Owned local-demo Anvil lifecycle. Never initializes or repairs ledger state."""
import argparse
import fcntl
import hashlib
import ipaddress
import json
import os
import re
from pathlib import Path
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent))
import anvil_storage as storage

ROOT = Path(__file__).resolve().parents[3]


def regular(path):
    if path.is_symlink() or not path.is_file() or path.resolve() != path:
        raise RuntimeError("Expected a regular non-symlink file: " + str(path))
    return path


def identity(pid):
    if type(pid) is not int or pid <= 1:
        raise RuntimeError("Invalid recorded PID")
    proc = Path("/proc") / str(pid)
    return {
        "pid": pid,
        "start": (proc / "stat").read_text().rsplit(")", 1)[1].split()[19],
        "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
        "uid": proc.stat().st_uid,
        "exe": str((proc / "exe").resolve(strict=True)),
        "argv_sha256": hashlib.sha256((proc / "cmdline").read_bytes()).hexdigest(),
    }


def capture_identity(child, timeout):
    """Wait for two matching, nonempty proc snapshots of our unreaped child."""
    deadline = time.monotonic() + timeout
    empty = hashlib.sha256(b"").hexdigest()
    previous = None
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise RuntimeError("Anvil exited before process identity stabilized")
        current = identity(child.pid)
        if child.poll() is not None:
            raise RuntimeError("Anvil exited during process identity capture")
        if current["argv_sha256"] == empty:
            previous = None
        elif current == previous:
            return current
        else:
            previous = current
        time.sleep(0.05)
    raise RuntimeError("Process identity did not stabilize with a nonempty command line")


def private_dir(path):
    if path.resolve() != path or path.is_symlink():
        raise RuntimeError("Unsafe runtime directory")
    path.mkdir(mode=0o700, exist_ok=True)
    info = path.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("Runtime directory must be private and owned by this user")


def read_record(path):
    regular(path)
    info = path.stat()
    if info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise RuntimeError("Unsafe process record permissions")
    record = json.loads(path.read_text())
    if record["root"] != str(ROOT) or record["identity"]["uid"] != os.getuid():
        raise RuntimeError("Process record belongs to another project/user")
    return record


def signal_owned(record, timeout):
    expected = record["identity"]
    # pidfd is opened before identity verification, avoiding PID-reuse signalling.
    descriptor = os.pidfd_open(expected["pid"])
    try:
        if identity(expected["pid"]) != expected:
            raise RuntimeError("Stale or changed process identity; no signal sent")
        signal.pidfd_send_signal(descriptor, signal.SIGTERM)
        poll = select.poll()
        poll.register(descriptor, select.POLLIN)
        if not poll.poll(int(timeout * 1000)):
            raise RuntimeError("Graceful stop timed out; process record retained, no SIGKILL")
    finally:
        os.close(descriptor)


def bind_hosts(network=None):
    """Opt in to one verified Docker bridge; never bind a wildcard/LAN device."""
    hosts = ["127.0.0.1"]
    if network is None:
        return hosts
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,62}", network):
        raise RuntimeError("Invalid Docker network name")
    try:
        entries = json.loads(subprocess.check_output(
            ["docker", "network", "inspect", network], stderr=subprocess.PIPE, timeout=5))
        if len(entries) != 1:
            raise ValueError("Ambiguous network")
        entry = entries[0]
        if entry['Name'] != network or entry['Driver'] != 'bridge' or entry['Scope'] != 'local':
            raise ValueError("Expected a local Docker bridge")
        network_id = entry['Id']
        if not re.fullmatch(r"[0-9a-f]{64}", network_id):
            raise ValueError("Invalid network ID")
        expected_device = 'docker0' if network == 'bridge' else 'br-' + network_id[:12]
        device = (entry.get('Options') or {}).get('com.docker.network.bridge.name', expected_device)
        if device != expected_device or not (Path('/sys/class/net') / device / 'bridge').is_dir():
            raise ValueError("Not the expected Docker bridge device")
        gateways = [ipaddress.ip_address(v['Gateway']) for v in entry['IPAM']['Config'] if v.get('Gateway')]
        ipv4 = [v for v in gateways if v.version == 4]
        if len(ipv4) != 1 or not any(ipv4[0] in ipaddress.ip_network(cidr) for cidr in
                                   ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
            raise ValueError("Expected one private IPv4 bridge gateway")
        address = str(ipv4[0])
        devices = json.loads(subprocess.check_output(
            ['ip', '-j', 'address', 'show', 'dev', device], stderr=subprocess.PIPE, timeout=5))
        if len(devices) != 1 or devices[0]['ifname'] != device or not any(
                v.get('family') == 'inet' and v.get('local') == address
                for v in devices[0].get('addr_info', [])):
            raise ValueError("Bridge gateway is not assigned locally")
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as exc:
        raise RuntimeError("Cannot validate Docker bridge binding: " + type(exc).__name__) from exc
    return hosts + [address]


def rpc_ready(hosts, port):
    # Local RPC checks must not be routed through an inherited HTTP proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for host in hosts:
        request = urllib.request.Request(
            f"http://{host}:{port}",
            data=b'{"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}',
            headers={"Content-Type": "application/json"},
        )
        with opener.open(request, timeout=1) as response:
            if json.load(response).get('result') != '0x7a69':
                return False
        accounts = urllib.request.Request(
            f"http://{host}:{port}",
            data=b'{"jsonrpc":"2.0","method":"eth_accounts","params":[],"id":2}',
            headers={"Content-Type": "application/json"},
        )
        with opener.open(accounts, timeout=1) as response:
            if json.load(response).get("result") != []:
                return False
    return True


def acquire_launcher_lock(fd, action, timeout):
    """Stop waits for atomic checkpoint work; start still refuses concurrency."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if action != 'stop':
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError('Checkpoint lock wait timed out; no process signalled') from None
            time.sleep(0.1)


def run(args):
    if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
        raise RuntimeError("Linux Python with pidfd support is required")
    runtime = ROOT / ".anvil-runtime"
    record_path = runtime / "process.json"
    if args.action == "stop" and not runtime.exists():
        raise RuntimeError("No owned process record; legacy PID files are not adopted")
    private_dir(runtime)
    fd = os.open(runtime / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise RuntimeError("Unsafe lock file")
        acquire_launcher_lock(fd, args.action, getattr(args, 'checkpoint_timeout', 300))
        if args.action == "stop":
            record = read_record(record_path)
            signal_owned(record, args.timeout)
            storage.promote(ROOT)
            record_path.unlink()
            print("Owned Anvil exited gracefully; validated checkpoint preserved atomically.")
            return
        if record_path.exists() or record_path.is_symlink():
            raise RuntimeError("Existing process record; inspect/stop it explicitly before starting")
        legacy = ROOT / "runtime/anvil.pid"
        if legacy.exists() or legacy.is_symlink():
            regular(legacy)
            pid = int(legacy.read_text().strip())
            if pid <= 1 or Path("/proc", str(pid)).exists():
                raise RuntimeError("Legacy PID may identify a live process; refusing adoption/start")
        state = regular(ROOT / "data/blockchain/anvil-state.json")
        storage.require_start_capacity(ROOT)
        preserved = storage.summarize(state)
        working = runtime / 'working-state.json'
        if working.exists() or working.is_symlink():
            if storage.summarize(working)['semantic'] != preserved['semantic']:
                raise RuntimeError('Uncheckpointed working state retained; explicit recovery required')
        else:
            staged = storage.stable_copy(state, runtime)
            os.replace(staged, working)
            storage.fsync_dir(runtime)
        # Require preserved state. JSON validity alone does not prove chain validity.
        hosts = bind_hosts(getattr(args, 'docker_network', None))
        for host in hosts:
            with socket.socket() as probe:
                probe.bind((host, args.port))
        binary = Path.home() / ".foundry/bin/anvil"
        if not binary.is_file():
            found = shutil.which("anvil")
            if not found:
                raise RuntimeError("Installed Anvil is unavailable; nothing installed")
            binary = Path(found)
        binary = binary.resolve(strict=True)
        private_dir(runtime / "home")
        env = dict(HOME=str(runtime / "home"), PATH="/usr/bin:/bin", LANG="C")
        command = [
            str(binary), "--host", ",".join(hosts), "--port", str(args.port),
            "--chain-id", "31337", "--accounts", "0", "--silent",
            "--max-persisted-states", str(storage.CACHE_STATES),
            "--load-state", str(state), "--dump-state", str(working), "--state-interval", "300",
        ]
        log_fd = os.open(runtime / "anvil.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        log_info = os.fstat(log_fd)
        if not stat.S_ISREG(log_info.st_mode) or log_info.st_uid != os.getuid() or log_info.st_mode & 0o077:
            os.close(log_fd)
            raise RuntimeError("Unsafe log file")
        # Reserve the record before spawning, so path/permission failures cannot
        # leave a running child with no ownership record.
        try:
            out = os.open(record_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        except Exception:
            os.close(log_fd)
            raise
        with os.fdopen(log_fd, "a") as log:
            child = None
            try:
                with os.fdopen(out, "w") as handle:
                    genesis_started = int(time.time())
                    child = subprocess.Popen(command, cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                             stdout=log, stderr=log, start_new_session=True)
                    # /proc/cmdline can transiently be empty even after exec's handshake.
                    # Keep the child unreaped and require stable identity before recording it.
                    record = {"root": str(ROOT), "identity": capture_identity(child, args.timeout), "port": args.port, "hosts": hosts}
                    json.dump(record, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
            except Exception:
                if child is not None and child.poll() is None:
                    child.terminate()  # still our unreaped Popen child
                    try:
                        child.wait(timeout=args.timeout)
                    except subprocess.TimeoutExpired as exc:
                        raise RuntimeError(
                            f"Ownership recording failed; child PID {child.pid} did not stop. "
                            "Record retained for inspection; no SIGKILL."
                        ) from exc
                record_path.unlink()
                raise
        deadline = time.monotonic() + args.timeout
        while time.monotonic() < deadline:
            if child.poll() is not None:
                record_path.unlink()
                raise RuntimeError("Anvil exited during startup; preserved state was not reset")
            try:
                if rpc_ready(hosts, args.port) and identity(child.pid) == record["identity"]:
                    record['genesis_window'] = [genesis_started, int(time.time())+1]
                    storage._validated_window(record['genesis_window'])
                    storage.atomic_json(record_path,record)
                    with (runtime / 'anvil.log').open('a') as guard_log:
                        guard = subprocess.Popen(
                            [sys.executable, '-B', str(ROOT / 'blockchain/ethereum/deployment/anvil_guard.py')],
                            cwd=ROOT, env=env, stdin=subprocess.DEVNULL, stdout=guard_log,
                            stderr=guard_log, start_new_session=True)
                    try:
                        record['guard_identity'] = capture_identity(guard, args.timeout)
                        storage.atomic_json(record_path, record)
                    except Exception:
                        signal_owned(record, args.timeout)
                        storage.promote(ROOT)
                        record_path.unlink()
                        raise
                    print("Owned local-demo Anvil RPC ready on " + ",".join(hosts) + ". Contract/state continuity NOT VERIFIED.")
                    return
            except (OSError, ValueError):
                pass
            time.sleep(0.1)
        signal_owned(record, args.timeout)
        child.wait(timeout=1)
        record_path.unlink()
        raise RuntimeError("RPC readiness timed out; owned process stopped gracefully")
    finally:
        os.close(fd)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("start", "stop"))
    parser.add_argument("--port", type=int, default=8545)
    parser.add_argument("--timeout", type=float, default=30)
    parser.add_argument("--checkpoint-timeout", type=float, default=300,
                        help="Maximum stop wait for an in-progress atomic checkpoint (seconds)")
    parser.add_argument("--docker-network", help="Also bind the validated local Docker bridge gateway (e.g. bridge)")
    args = parser.parse_args()
    if not 1 <= args.port <= 65535 or not 0 < args.timeout <= 120:
        parser.error("port must be 1..65535 and timeout in (0,120]")
    if not 0 < args.checkpoint_timeout <= 600:
        parser.error('checkpoint-timeout must be in (0,600]')
    try:
        run(args)
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print("Anvil launcher: " + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
