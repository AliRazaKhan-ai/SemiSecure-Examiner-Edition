"""Disposable worker lifecycle tests, runnable with normal threads or gevent."""
import sys
if '--gevent' in sys.argv:
    from gevent import monkey
    monkey.patch_all()
    sys.argv.remove('--gevent')
import importlib.util,json,os,subprocess,threading,time,types,unittest
from pathlib import Path
TARGET=Path(os.environ.get('SEMISURE_DEPENDENCY_CANDIDATE',str(Path(__file__).resolve().parents[2]/'app/observability/health/dependencies.py')))

class Runtime(unittest.TestCase):
    def setUp(self):
        s=importlib.util.spec_from_file_location('runtime_dependencies',TARGET)
        self.d=importlib.util.module_from_spec(s);s.loader.exec_module(self.d)
        self.d.CACHE_SECONDS=1;self.d.REFRESH_SECONDS=.1;self.d.PROBE_TIMEOUT=2;self.d.IDLE_SECONDS=5
        self.children=[];self.mode='continuous'
        self.app=types.SimpleNamespace(config={'PLATFORM_CONFIG':{'ai':{},'blockchain':{}},'PROJECT_ROOT':'/tmp'})
        self.d._spawn=self.spawn
    def spawn(self,payload):
        if self.children:self.assertIsNotNone(self.children[-1].poll(),'replacement started before old child reaped')
        good=[self.d.result(n,True,'available') for n in ('fabric','ethereum','ai_inference')]
        bad=[self.d.result(n,False,'unavailable') for n in ('fabric','ethereum','ai_inference')]
        goodframe=(self.d._PREFIX+json.dumps(good).encode()).decode()
        badframe=(self.d._PREFIX+json.dumps(bad).encode()).decode()
        code='import sys,time;sys.stdin.readline();print('+repr(goodframe)+',flush=True);'
        if self.mode=='stall':code+='time.sleep(10)'
        elif self.mode=='failure':code+='time.sleep(.3);print('+repr(badframe)+',flush=True);time.sleep(10)'
        else:code+='\nwhile True:\n time.sleep(.02)\n print('+repr(goodframe)+',flush=True)'
        p=subprocess.Popen([sys.executable,'-B','-c',code],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,start_new_session=True)
        self.children.append(p);return p
    def tearDown(self):
        if self.d._STATE:
            with self.d._LOCK:self.d._STATE['requested']=time.monotonic()-100
        deadline=time.monotonic()+3
        while self.d._STATE.get('active') and time.monotonic()<deadline:time.sleep(.02)
        for p in self.children:self.d._stop(p)
        self.assertFalse(self.d._STATE.get('active',False),'worker did not stop after idle')
    def wait_ready(self):
        deadline=time.monotonic()+3
        while time.monotonic()<deadline:
            value=self.d.dependency_checks(self.app)
            if all(c['healthy'] for c in value):return
            time.sleep(.01)
        self.fail('fixture did not become ready')
    def test_continuous_freshness_over_multiple_ttls(self):
        self.wait_ready();end=time.monotonic()+3
        while time.monotonic()<end:
            observed=self.d.dependency_checks(self.app)
            self.assertTrue(all(c['healthy'] for c in observed),repr({'observed':observed,'state':self.d._STATE,'exits':[p.poll() for p in self.children],'fixture':self.children[-1].args[-1]}))
            time.sleep(.01)
        self.assertEqual(len(self.children),1)
    def test_stalled_refresh_expires_and_then_reports_timeout(self):
        self.mode='stall';self.wait_ready();time.sleep(1.1)
        self.assertFalse(any(c['healthy'] for c in self.d.dependency_checks(self.app)))
        # Parent retries automatically, so record the intermediate timeout cache.
        deadline=time.monotonic()+2;seen=False
        while time.monotonic()<deadline:
            with self.d._LOCK:cached=self.d._STATE.get('checks') or []
            if any(c['status']=='timeout' for c in cached):seen=True;break
            time.sleep(.005)
        self.assertTrue(seen)
    def test_failed_refresh_replaces_success_before_expiry(self):
        self.mode='failure';self.wait_ready();time.sleep(.4)
        self.assertTrue(all(not c['healthy'] for c in self.d.dependency_checks(self.app)))
        self.assertEqual(len(self.children),1)
    def test_config_change_reaps_before_replacement(self):
        self.wait_ready();old=self.children[0]
        self.app.config['PLATFORM_CONFIG']['ai']={'revision':2}
        self.assertFalse(d:=self.d.dependency_checks(self.app)[0]['healthy'])
        self.wait_ready();self.assertEqual(len(self.children),2);self.assertIsNotNone(old.returncode)
    def test_concurrent_requests_have_one_child(self):
        threads=[threading.Thread(target=self.d.dependency_checks,args=(self.app,)) for _ in range(20)]
        for t in threads:t.start()
        for t in threads:t.join(timeout=2)
        self.wait_ready();self.assertEqual(len(self.children),1)

if __name__=='__main__':unittest.main(verbosity=2)
