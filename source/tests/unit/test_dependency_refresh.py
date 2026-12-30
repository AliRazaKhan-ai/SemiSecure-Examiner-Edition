"""Standalone disposable readiness tests; never construct the application or read its data."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch

TARGET = Path(os.environ.get('SEMISURE_DEPENDENCY_CANDIDATE', str(Path(__file__).resolve().parents[2] / 'app/observability/health/dependencies.py')))
spec=importlib.util.spec_from_file_location('tested_dependencies',TARGET)
d=importlib.util.module_from_spec(spec);spec.loader.exec_module(d)

def checks(ok=True):
    return [d.result(n,ok,'available' if ok else 'unavailable') for n in ('fabric','ethereum','ai_inference')]

class FakeThread:
    starts=0
    def __init__(self,**kwargs):pass
    def start(self):FakeThread.starts+=1

class Cache(unittest.TestCase):
    def setUp(self):
        d._STATE.clear();FakeThread.starts=0
        self.clock=100.0
        self.app=types.SimpleNamespace(config={'PLATFORM_CONFIG':{'ai':{},'blockchain':{'fabric':{},'ethereum':{'private_key':'secret'}}},'PROJECT_ROOT':'/fixture'})
        self.clock_patch=patch.object(d.time,'monotonic',side_effect=lambda:self.clock);self.clock_patch.start()
        self.thread_patch=patch.object(d.threading,'Thread',FakeThread);self.thread_patch.start()
    def tearDown(self):self.thread_patch.stop();self.clock_patch.stop()
    def prime(self):
        d.dependency_checks(self.app);d._publish(d._STATE['key'],checks())
    def test_initial_never_ready(self):
        self.assertFalse(d.dependency_checks(self.app)[0]['healthy'])
    def test_fresh_success_preserved_during_refresh(self):
        self.prime();self.clock=129.999
        self.assertTrue(all(c['healthy'] for c in d.dependency_checks(self.app)))
        self.assertEqual(FakeThread.starts,1)
    def test_exact_expiry_is_not_ready(self):
        self.prime();self.clock=130
        self.assertEqual(d.dependency_checks(self.app)[0]['status'],'pending')
    def test_failed_refresh_replaces_fresh_success_immediately(self):
        self.prime();d._publish(d._STATE['key'],checks(False))
        self.assertTrue(all(not c['healthy'] for c in d.dependency_checks(self.app)))
    def test_late_result_for_old_config_discarded(self):
        self.prime();old=d._STATE['key'];self.app.config['PLATFORM_CONFIG']['ai']={'changed':True}
        d.dependency_checks(self.app);d._publish(old,checks())
        self.assertFalse(d.dependency_checks(self.app)[0]['healthy'])
        self.assertEqual(FakeThread.starts,1)
    def test_many_requests_only_one_worker(self):
        for _ in range(40):d.dependency_checks(self.app)
        self.assertEqual(FakeThread.starts,1)
    def test_signing_key_not_sent(self):
        self.assertNotIn('secret',json.dumps(d.probe_config(self.app)))
    def test_idle_worker_stops_wanted(self):
        self.prime();key=d._STATE['key'];self.clock=160
        self.assertFalse(d._wanted(key))
    def test_thread_start_failure_not_ready_and_retriable(self):
        with patch.object(FakeThread,'start',side_effect=RuntimeError):
            self.assertEqual(d.dependency_checks(self.app)[0]['status'],'failed')
        self.assertFalse(d._STATE['active']);d.dependency_checks(self.app)
        self.assertTrue(d._STATE['active'])
    def test_failure_cache_also_expires(self):
        d.dependency_checks(self.app);d._publish(d._STATE['key'],checks(False));self.clock=130
        self.assertEqual(d.dependency_checks(self.app)[0]['status'],'pending')

class Protocol(unittest.TestCase):
    def setUp(self):
        d._STATE.clear();d._STATE.update(key='fixture',requested=time.monotonic())
        self.children=[]
    def tearDown(self):
        for p in self.children:d._stop(p)
    def child(self,code):
        p=subprocess.Popen([sys.executable,'-B','-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        self.children.append(p);return p
    def test_complete_schema_required(self):
        for value in ([],checks()[:2],checks()+checks()[:1],[{}, {}, {}]):
            with self.assertRaises(ValueError):d._validated(value)
    def test_boolean_and_status_consistent(self):
        for value in (1,'true'):
            c=checks();c[0]['healthy']=value
            with self.assertRaises(ValueError):d._validated(c)
        c=checks();c[0]['status']='unavailable'
        with self.assertRaises(ValueError):d._validated(c)
    def test_partial_line_has_bounded_timeout(self):
        p=self.child("import sys,time;sys.stdout.write('SEMISURE_HEALTH [');sys.stdout.flush();time.sleep(10)")
        with patch.object(d,'PROBE_TIMEOUT',0.15),self.assertRaises(TimeoutError):d._consume(p,'fixture')
    def test_output_limit(self):
        p=self.child("import sys,time;sys.stdout.write('x'*300000);sys.stdout.flush();time.sleep(10)")
        with self.assertRaises(ValueError):d._consume(p,'fixture')
    def test_child_exit_rejected(self):
        p=self.child('pass')
        with self.assertRaises(RuntimeError):d._consume(p,'fixture')
    def test_stop_reaps_only_owned_child(self):
        p=self.child('import time;time.sleep(10)');d._stop(p)
        self.assertIsNotNone(p.returncode)
    def test_valid_frame_published_then_failure_replaces(self):
        raw=(d._PREFIX+json.dumps(checks()).encode()+b'\n').decode()
        p=self.child('import sys,time;print('+repr(raw)+',end="",flush=True);time.sleep(10)')
        real=d._publish
        def publish(key,value):
            real(key,value);d._STATE['requested']=time.monotonic()-d.IDLE_SECONDS
        with patch.object(d,'_publish',side_effect=publish):d._consume(p,'fixture')
        self.assertEqual(d._STATE['checks'],checks())
    def test_unread_input_has_bounded_timeout(self):
        p=self.child('import time;time.sleep(10)')
        import fcntl
        fcntl.fcntl(p.stdin.fileno(),fcntl.F_SETPIPE_SZ,4096)
        with patch.object(d,'PROBE_TIMEOUT',0.15),self.assertRaises(TimeoutError):d._send(p,{'x':'a'*60000})
    def test_oversized_payload_refused(self):
        p=self.child('import time;time.sleep(10)')
        with self.assertRaises(ValueError):d._send(p,{'x':'a'*70000})
    def test_child_watch_repeats_checks_and_exits_on_parent_eof(self):
        code=('import importlib.util; s=importlib.util.spec_from_file_location("d",'+repr(str(TARGET))+');'
              'd=importlib.util.module_from_spec(s);s.loader.exec_module(d);d.REFRESH_SECONDS=0.02;'
              'd.probe_dependencies=lambda payload:'+repr(checks())+';d._watch_child()')
        p=self.child(code);d._send(p,{'root':'/tmp'})
        import select
        output=b'';deadline=time.monotonic()+3
        while output.count(d._PREFIX)<2 and time.monotonic()<deadline:
            if select.select([p.stdout],[],[],0.1)[0]:output+=os.read(p.stdout.fileno(),65536)
        self.assertGreaterEqual(output.count(d._PREFIX),2)
        p.stdin.close();p.wait(timeout=3)
        self.assertEqual(p.returncode,-15)

if __name__=='__main__':unittest.main(verbosity=2)
