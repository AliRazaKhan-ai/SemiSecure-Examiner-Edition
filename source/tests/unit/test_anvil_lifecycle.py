"""Disposable-process tests. No real Anvil, live services or original ledger access."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import hashlib
import shlex

SOURCE = Path(os.environ.get(
    "PHASE21_SOURCE",
    str(Path(__file__).resolve().parents[2] / "blockchain/ethereum/deployment"),
))
FAKE = '''#!/usr/bin/python3
import json,sys,signal,os,threading
from pathlib import Path
assert sys.argv[sys.argv.index("--accounts")+1]=="0" and "--silent" in sys.argv
assert "SEMISURE_ETHEREUM_PRIVATE_KEY" not in os.environ
port=int(sys.argv[sys.argv.index("--port")+1])
Path("spawned").write_text(str(os.getpid()))
import http.server
if Path("ignore-term").exists(): signal.signal(signal.SIGTERM,signal.SIG_IGN)
class Handler(http.server.BaseHTTPRequestHandler):
 def do_POST(self):
  method=json.loads(self.rfile.read(int(self.headers["Content-Length"])))["method"]
  self.send_response(200);self.end_headers()
  self.wfile.write(json.dumps({"result":(["unexpected"] if Path("unlocked").exists() else []) if method=="eth_accounts" else ("0x1" if Path("wrong-chain").exists() else "0x7a69")}).encode())
 def log_message(self,*args): pass
hosts=sys.argv[sys.argv.index("--host")+1].split(',')
if Path("first-only").exists(): hosts=hosts[:1]
servers=[http.server.HTTPServer((host,port),Handler) for host in hosts]
for server in servers[1:]:threading.Thread(target=server.serve_forever,daemon=True).start()
servers[0].serve_forever()
'''


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="phase21-")
        self.root = Path(self.temp.name)
        self.deploy = self.root / "blockchain/ethereum/deployment"
        self.deploy.mkdir(parents=True)
        for name in ("start_anvil.sh", "stop_anvil.sh", "anvil_process.py", "anvil_storage.py", "anvil_guard.py"):
            shutil.copyfile(SOURCE / name, self.deploy / name)
        self.state = self.root / "data/blockchain/anvil-state.json"
        self.state.parent.mkdir(parents=True)
        genesis=json.loads((Path(__file__).resolve().parents[1]/'fixtures/preserved-genesis.json').read_text())
        self.state.write_text(json.dumps({'block':{},'accounts':{},'best_block_number':0,'blocks':[genesis],'transactions':[]}))
        (self.root/'venv/bin').mkdir(parents=True)
        interpreter=self.root/'venv/bin/python'
        interpreter.write_text('#!/bin/sh\nexec '+shlex.quote(sys.executable)+' "$@"\n')
        interpreter.chmod(0o700)
        self.home = self.root / "user-home"
        binary = self.home / ".foundry/bin/anvil"
        binary.parent.mkdir(parents=True)
        binary.write_text(FAKE)
        binary.chmod(0o700)
        self.global_cache = self.home / ".foundry/anvil/tmp/keep"
        self.global_cache.parent.mkdir(parents=True)
        self.global_cache.write_text("never remove")
        self.env = dict(os.environ, HOME=str(self.home), SEMISURE_ETHEREUM_PRIVATE_KEY="test-marker")
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self.port = probe.getsockname()[1]
        self.record = self.root / ".anvil-runtime/process.json"

    def invoke(self, action, timeout=2):
        return subprocess.run(
            ["bash", str(self.deploy / (action + "_anvil.sh")),
             "--port", str(self.port), "--timeout", str(timeout)],
            env=self.env, text=True, capture_output=True, timeout=12,
        )

    def start(self):
        result = self.invoke("start")
        self.assertEqual(result.returncode, 0, result.stderr)

    def tearDown(self):
        # Kill only the fake fixture process whose PID was written by this fixture.
        spawned = self.root / "spawned"
        if spawned.exists():
            pid = int(spawned.read_text())
            try:
                cwd = Path("/proc", str(pid), "cwd").resolve(strict=True)
                if cwd == self.root:
                    os.kill(pid, signal.SIGKILL)
            except (ProcessLookupError, FileNotFoundError):
                pass
        self.temp.cleanup()

    def test_start_stop_preserves_state_and_global_cache(self):
        before = self.state.read_bytes()
        self.start()
        self.assertTrue(self.record.exists())
        self.assertEqual(self.invoke("stop").returncode, 0)
        self.assertFalse(self.record.exists())
        self.assertEqual(self.state.read_bytes(), before)
        self.assertEqual(self.global_cache.read_text(), "never remove")

    def test_invalid_json_refused_unchanged(self):
        self.state.write_text("{broken")
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertEqual(self.state.read_text(), "{broken")
        self.assertFalse((self.root / "spawned").exists())

    def test_missing_state_refused(self):
        self.state.unlink()
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertFalse(self.state.exists())

    def test_nonobject_state_refused(self):
        self.state.write_text("[]")
        self.assertNotEqual(self.invoke("start").returncode, 0)

    def test_symlink_state_refused(self):
        target = self.root / "other"
        self.state.rename(target)
        self.state.symlink_to(target)
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertEqual(json.loads(target.read_text())['best_block_number'], 0)

    def test_occupied_port_not_adopted(self):
        with socket.socket() as server:
            server.bind(("127.0.0.1", self.port))
            server.listen()
            self.assertNotEqual(self.invoke("start").returncode, 0)
            self.assertFalse((self.root / "spawned").exists())

    def test_duplicate_start_refused(self):
        self.start()
        original = self.record.read_bytes()
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertEqual(self.record.read_bytes(), original)

    def test_legacy_live_pid_not_adopted(self):
        (self.root / "runtime").mkdir()
        (self.root / "runtime/anvil.pid").write_text(str(os.getpid()))
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertNotEqual(self.invoke("stop").returncode, 0)

    def test_tampered_identity_no_signal(self):
        self.start()
        record = json.loads(self.record.read_text())
        record["identity"]["start"] = "0"
        self.record.write_text(json.dumps(record))
        self.assertNotEqual(self.invoke("stop").returncode, 0)
        os.kill(record["identity"]["pid"], 0)
        self.assertTrue(self.record.exists())

    def test_record_other_project_no_signal(self):
        self.start()
        record = json.loads(self.record.read_text())
        record["root"] = "/other-project"
        self.record.write_text(json.dumps(record))
        self.assertNotEqual(self.invoke("stop").returncode, 0)
        os.kill(record["identity"]["pid"], 0)

    def test_unlocked_accounts_refused(self):
        (self.root/"unlocked").touch()
        before = self.state.read_bytes()
        result = self.invoke("start", timeout=0.6)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RPC readiness timed out", result.stderr)
        self.assertFalse(self.record.exists())
        self.assertEqual(self.state.read_bytes(), before)

    def test_wrong_chain_stops_only_owned_process(self):
        (self.root/"wrong-chain").touch()
        result = self.invoke("start", timeout=0.5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("RPC readiness timed out", result.stderr)
        self.assertFalse(self.record.exists())
        self.assertTrue(self.state.exists())

    def test_stop_timeout_retains_record_without_kill(self):
        (self.root/"ignore-term").touch()
        self.start()
        record = json.loads(self.record.read_text())
        result = self.invoke("stop", timeout=0.2)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no SIGKILL", result.stderr)
        self.assertTrue(self.record.exists())
        os.kill(record["identity"]["pid"], 0)

    def test_private_runtime_required(self):
        runtime = self.root / ".anvil-runtime"
        runtime.mkdir(mode=0o755)
        runtime.chmod(0o755)  # Ensure the negative fixture stays public even under umask 077.
        self.assertNotEqual(self.invoke("start").returncode, 0)

    def test_symlink_log_refused(self):
        runtime = self.root / ".anvil-runtime"
        runtime.mkdir(mode=0o700)
        target = self.root / "keep"
        target.write_text("keep")
        (runtime / "anvil.log").symlink_to(target)
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertEqual(target.read_text(), "keep")

    def test_pid_one_refused(self):
        (self.root / "runtime").mkdir()
        (self.root / "runtime/anvil.pid").write_text("1")
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertFalse((self.root / "spawned").exists())

    def test_symlink_runtime_refused(self):
        target = self.root / "elsewhere"
        target.mkdir(mode=0o700)
        (self.root / ".anvil-runtime").symlink_to(target)
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertEqual(list(target.iterdir()), [])

    def test_busy_lock_refused(self):
        import fcntl
        runtime = self.root / ".anvil-runtime"
        runtime.mkdir(mode=0o700)
        fd = os.open(runtime / "lock", os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.assertNotEqual(self.invoke("start").returncode, 0)
            self.assertFalse((self.root / "spawned").exists())
        finally:
            os.close(fd)

    def test_immediate_exit_does_not_claim_ready(self):
        (self.home / ".foundry/bin/anvil").write_text("#!/bin/sh\nexit 1\n")
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertFalse(self.record.exists())

    def test_world_readable_log_refused(self):
        runtime = self.root / ".anvil-runtime"
        runtime.mkdir(mode=0o700)
        log = runtime / "anvil.log"
        log.write_text("preserve")
        log.chmod(0o644)
        self.assertNotEqual(self.invoke("start").returncode, 0)
        self.assertFalse((self.root / "spawned").exists())


class IdentityCapture(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location("anvil_identity_test", SOURCE / "anvil_process.py")
        self.module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.module)
        self.child = mock.Mock(pid=12345)
        self.child.poll.return_value = None
        self.good = {"pid": 12345, "start": "10", "boot": "boot", "uid": 1000,
                     "exe": "/fixture/anvil", "argv_sha256": hashlib.sha256(b"anvil\0").hexdigest()}
        self.empty = dict(self.good, argv_sha256=hashlib.sha256(b"").hexdigest())

    def capture(self, snapshots):
        with mock.patch.object(self.module, "identity", side_effect=snapshots) as read:
            result = self.module.capture_identity(self.child, 1)
        return result, read.call_count

    def test_transient_empty_requires_two_populated_reads(self):
        result, count = self.capture([self.empty, self.good, self.good])
        self.assertEqual(result, self.good)
        self.assertEqual(count, 3)

    def test_empty_between_valid_reads_resets_stability(self):
        result, count = self.capture([self.good, self.empty, self.good, self.good])
        self.assertEqual(result, self.good)
        self.assertEqual(count, 4)

    def test_changed_executable_requires_new_stable_pair(self):
        initial = dict(self.good, exe="/fixture/interpreter")
        result, count = self.capture([initial, self.good, self.good])
        self.assertEqual(result, self.good)
        self.assertEqual(count, 3)

    def test_persistent_empty_times_out(self):
        with mock.patch.object(self.module, "identity", return_value=self.empty):
            with self.assertRaisesRegex(RuntimeError, "nonempty command line"):
                self.module.capture_identity(self.child, 0.12)

    def test_exit_before_read_refused(self):
        self.child.poll.return_value = 1
        with mock.patch.object(self.module, "identity") as read:
            with self.assertRaisesRegex(RuntimeError, "exited before"):
                self.module.capture_identity(self.child, 1)
            read.assert_not_called()

    def test_exit_during_read_refused(self):
        self.child.poll.side_effect = [None, 1]
        with mock.patch.object(self.module, "identity", return_value=self.good):
            with self.assertRaisesRegex(RuntimeError, "exited during"):
                self.module.capture_identity(self.child, 1)

    def test_capture_failure_reaps_owned_child_and_preserves_state(self):
        # Exercise the actual run() cleanup with a disposable fake subprocess.
        fixture = Lifecycle()
        fixture.setUp()
        before = fixture.state.read_bytes()
        args = type("Args", (), {"action": "start", "port": fixture.port, "timeout": 0.3})()
        children = []
        real_popen = self.module.subprocess.Popen
        def launch(*positional, **keywords):
            child = real_popen(*positional, **keywords)
            children.append(child)
            return child
        try:
            with mock.patch.object(self.module, "ROOT", fixture.root), \
                 mock.patch.dict(os.environ, fixture.env), \
                 mock.patch.object(self.module.subprocess, "Popen", side_effect=launch), \
                 mock.patch.object(self.module, "identity", return_value=self.empty):
                with self.assertRaisesRegex(RuntimeError, "nonempty command line"):
                    self.module.run(args)
            self.assertFalse(fixture.record.exists())
            self.assertEqual(fixture.state.read_bytes(), before)
            # Cleanup may precede the child's first Python statement under load.
            # Verify the actual owned Popen child, without relying on its marker.
            self.assertEqual(len(children), 1)
            self.assertIsNotNone(children[0].returncode)
            self.assertFalse(Path("/proc", str(children[0].pid)).exists())
        finally:
            fixture.tearDown()


class BridgeBinding(unittest.TestCase):
    def setUp(self):
        spec = importlib.util.spec_from_file_location('bridge_test', SOURCE / 'anvil_process.py')
        self.module = importlib.util.module_from_spec(spec);spec.loader.exec_module(self.module)
        self.network = {'Name':'bridge','Id':'a'*64,'Driver':'bridge','Scope':'local',
                        'Options':{'com.docker.network.bridge.name':'docker0'},
                        'IPAM':{'Config':[{'Gateway':'172.17.0.1'}]}}
        self.device = [{'ifname':'docker0','addr_info':[{'family':'inet','local':'172.17.0.1'}]}]

    def discover(self):
        with mock.patch.object(self.module.subprocess,'check_output',side_effect=[json.dumps([self.network]).encode(),json.dumps(self.device).encode()]), mock.patch.object(Path,'is_dir',return_value=True):
            return self.module.bind_hosts('bridge')

    def test_loopback_default_has_no_docker_dependency(self):
        with mock.patch.object(self.module.subprocess,'check_output') as run:
            self.assertEqual(self.module.bind_hosts(),['127.0.0.1']);run.assert_not_called()

    def test_stop_waits_for_checkpoint_lock(self):
        with mock.patch.object(self.module.fcntl,'flock',side_effect=[BlockingIOError(),None]) as lock, \
             mock.patch.object(self.module.time,'sleep'):
            self.module.acquire_launcher_lock(123,'stop',1)
            self.assertEqual(lock.call_count,2)

    def test_checkpoint_timeout_does_not_signal_process(self):
        with mock.patch.object(self.module.fcntl,'flock',side_effect=BlockingIOError()), \
             mock.patch.object(self.module.time,'monotonic',side_effect=[0,2]), \
             mock.patch.object(self.module,'signal_owned') as signal_process:
            with self.assertRaisesRegex(RuntimeError,'no process signalled'):
                self.module.acquire_launcher_lock(123,'stop',1)
            signal_process.assert_not_called()

    def test_verified_local_bridge(self):
        self.assertEqual(self.discover(),['127.0.0.1','172.17.0.1'])

    def test_reject_nonbridge_remote_or_lan_device(self):
        for field,value in [('Driver','macvlan'),('Scope','swarm'),('Name','other')]:
            with self.subTest(field=field):
                old=self.network[field];self.network[field]=value
                with self.assertRaises(RuntimeError):self.discover()
                self.network[field]=old
        self.network['Options']['com.docker.network.bridge.name']='eth0'
        with self.assertRaises(RuntimeError):self.discover()

    def test_reject_wildcard_loopback_public_and_link_local(self):
        for value in ['0.0.0.0','127.0.0.1','8.8.8.8','169.254.1.2','::1']:
            with self.subTest(address=value):
                self.network['IPAM']['Config']=[{'Gateway':value}]
                with self.assertRaises(RuntimeError):self.discover()

    def test_reject_missing_or_ambiguous_gateway(self):
        for config in [[],[{'Gateway':'172.17.0.1'},{'Gateway':'172.17.0.2'}]]:
            self.network['IPAM']['Config']=config
            with self.assertRaises(RuntimeError):self.discover()

    def test_reject_unassigned_gateway(self):
        self.device[0]['addr_info'][0]['local']='172.17.0.2'
        with self.assertRaises(RuntimeError):self.discover()

    def test_reject_missing_bridge_device(self):
        with mock.patch.object(self.module.subprocess,'check_output',return_value=json.dumps([self.network]).encode()),mock.patch.object(Path,'is_dir',return_value=False):
            with self.assertRaises(RuntimeError):self.module.bind_hosts('bridge')

    def test_reject_option_or_shell_network_names_before_command(self):
        with mock.patch.object(self.module.subprocess,'check_output') as run:
            for name in ['--help','bridge;true','../bridge','bridge x','']:
                with self.assertRaises(RuntimeError):self.module.bind_hosts(name)
            run.assert_not_called()

    def exercise(self, *, first_only=False, occupied=False):
        fixture=Lifecycle();fixture.setUp()
        args=type('Args',(),{'action':'start','port':fixture.port,'timeout':1.2})()
        before=fixture.state.read_bytes()
        try:
            if first_only:(fixture.root/"first-only").touch()
            with mock.patch.object(self.module,'ROOT',fixture.root),mock.patch.dict(os.environ,fixture.env),mock.patch.object(self.module,'bind_hosts',return_value=['127.0.0.1','127.0.0.2']):
                if occupied:
                    with socket.socket() as server:
                        server.bind(('127.0.0.2',fixture.port));server.listen()
                        with self.assertRaises(OSError):self.module.run(args)
                    self.assertFalse((fixture.root/'spawned').exists())
                elif first_only:
                    with self.assertRaisesRegex(RuntimeError,'RPC readiness timed out'):self.module.run(args)
                    self.assertFalse(fixture.record.exists())
                else:
                    self.module.run(args)
                    self.assertTrue(self.module.rpc_ready(['127.0.0.1','127.0.0.2'],fixture.port))
                    self.assertEqual(json.loads(fixture.record.read_text())['hosts'],['127.0.0.1','127.0.0.2'])
                    args.action='stop';self.module.run(args)
                self.assertEqual(fixture.state.read_bytes(),before)
        finally:fixture.tearDown()

    def test_both_listeners_ready_and_owned_stop(self):self.exercise()
    def test_missing_second_listener_stops_owned_process(self):self.exercise(first_only=True)
    def test_occupied_second_listener_prevents_spawn(self):self.exercise(occupied=True)


if __name__ == "__main__":
    unittest.main(verbosity=2)

