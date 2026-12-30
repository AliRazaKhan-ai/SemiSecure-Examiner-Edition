"""Real disposable socket/process tests; no application import or existing data."""
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import time

import pytest

SOURCE = Path(__file__).resolve().parents[2]


@pytest.fixture
def project(tmp_path):
    root = tmp_path/'project with spaces'; root.mkdir()
    for name in ('scripts/start_local.sh','scripts/stop_local.sh','scripts/runtime/local_process.py'):
        target=root/name; target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(SOURCE/name,target)
    python=root/'venv/bin/python'; python.parent.mkdir(parents=True); python.symlink_to(sys.executable)
    (root/'manage.py').write_text('''import argparse,json,pathlib,socket,sys,time
pathlib.Path('called.json').write_text(json.dumps(sys.argv[1:]))
if 'serve' not in sys.argv: sys.exit(0)
p=argparse.ArgumentParser();p.add_argument('command');p.add_argument('--host');p.add_argument('--port',type=int);p.add_argument('--no-debug',action='store_true');p.add_argument('--env');a=p.parse_args()
s=socket.socket();s.bind((a.host,a.port));s.listen();pathlib.Path('ready').write_text('yes')
while True: time.sleep(.1)
''')
    return root


def env():
    return {k:v for k,v in os.environ.items() if k not in ('VENV','SEMISURE_HOST','SEMISURE_PORT')}


def run(root,script,*args,extra_env=None):
    return subprocess.run(['bash',str(root/'scripts'/script),*args],cwd='/tmp',env={**env(),**(extra_env or {})},capture_output=True,text=True,timeout=20)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));return s.getsockname()[1]


def launch(root,*args):
    return subprocess.Popen(['bash',str(root/'scripts/start_local.sh'),*args],env=env(),stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,text=True)


def ready(root,proc):
    deadline=time.monotonic()+5
    while time.monotonic()<deadline:
        if (root/'ready').exists() and (root/'.local-runtime/server.json').exists():return
        if proc.poll() is not None:pytest.fail(proc.stderr.read())
        time.sleep(.02)
    pytest.fail('Disposable server did not start')


def cleanup(proc):
    if proc.poll() is None:proc.terminate()
    proc.wait(timeout=15)
    proc.stderr.close()


def test_default_venv_foreground_start_and_owned_stop(project):
    proc=launch(project,'serve','--port',str(free_port()))
    try:
        ready(project,proc)
        record=json.loads((project/'.local-runtime/server.json').read_text())
        assert record['pid']==proc.pid
        result=run(project,'stop_local.sh');assert result.returncode==0,result.stderr
        assert proc.wait(timeout=3)==0
        assert not Path('/proc',str(record['child_pid'])).exists()
        assert not (project/'.local-runtime/server.json').exists()
        assert run(project,'stop_local.sh').returncode==0
        assert '--no-debug' in json.loads((project/'called.json').read_text())
    finally:cleanup(proc)


def test_repeat_start_different_port_cannot_replace_owner(project):
    proc=launch(project,'--port',str(free_port()))
    try:
        ready(project,proc);old=(project/'.local-runtime/server.json').read_bytes()
        result=run(project,'start_local.sh','--port',str(free_port()))
        assert result.returncode!=0 and 'already owns' in result.stderr
        assert proc.poll() is None and (project/'.local-runtime/server.json').read_bytes()==old
    finally:cleanup(proc)


def test_occupied_port_never_imports_application(project):
    with socket.socket() as s:
        s.bind(('127.0.0.1',0));s.listen()
        result=run(project,'start_local.sh','--port',str(s.getsockname()[1]))
        assert result.returncode!=0 and not (project/'called.json').exists()
        assert s.fileno()>=0


@pytest.mark.parametrize('mode',['stale_start','foreign_pid','foreign_cwd','wrong_boot','wrong_fd','unlocked'])
def test_forged_or_stale_record_never_signals_target(project,mode):
    proc=launch(project,'--port',str(free_port()))
    outsider=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)'])
    try:
        ready(project,proc);path=project/'.local-runtime/server.json';record=json.loads(path.read_text())
        if mode=='stale_start':record['start']='0'
        elif mode=='foreign_pid':record['pid']=outsider.pid
        elif mode=='foreign_cwd':record['cwd']='/tmp'
        elif mode=='wrong_boot':record['boot']='different'
        elif mode=='wrong_fd':record['lock_fd']=999999
        else:
            # A different regular file cannot serve as ownership proof.
            (project/'.local-runtime/server.lock').rename(project/'.local-runtime/held.lock')
            (project/'.local-runtime/server.lock').touch(mode=0o600)
        path.write_text(json.dumps(record))
        result=run(project,'stop_local.sh')
        assert result.returncode!=0 and proc.poll() is None and outsider.poll() is None
    finally:
        cleanup(proc);outsider.terminate();outsider.wait(timeout=3)


def test_stop_does_not_adopt_matching_manage_process(project):
    outsider=subprocess.Popen([sys.executable,'-c','import time;time.sleep(30)','manage.py'])
    try:
        assert run(project,'stop_local.sh').returncode==0
        assert outsider.poll() is None
    finally:outsider.terminate();outsider.wait(timeout=3)


def test_stale_dead_pid_stop_refuses_and_next_start_recovers(project):
    state=project/'.local-runtime';state.mkdir(mode=0o700)
    (state/'server.json').write_text(json.dumps({'pid':999999999}))
    assert run(project,'stop_local.sh').returncode!=0
    proc=launch(project,'--port',str(free_port()))
    try:ready(project,proc)
    finally:cleanup(proc)


def test_live_unowned_record_refuses_start(project):
    state=project/'.local-runtime';state.mkdir(mode=0o700)
    (state/'server.json').write_text(json.dumps({'pid':os.getpid()}))
    result=run(project,'start_local.sh','--port',str(free_port()))
    assert result.returncode!=0 and not (project/'called.json').exists()


@pytest.mark.parametrize('args',[['--debug'],['--port','0'],['--port','65536']])
def test_unsafe_server_options_refused(project,args):
    result=run(project,'start_local.sh',*args)
    assert result.returncode!=0 and not (project/'called.json').exists()


def test_cli_passthrough_preserved(project):
    result=run(project,'start_local.sh','system-status')
    assert result.returncode==0 and json.loads((project/'called.json').read_text())==['system-status']
    assert not (project/'.local-runtime').exists()


def test_explicit_missing_environment_does_not_fall_back(project):
    result=run(project,'start_local.sh',extra_env={'VENV':str(project/'missing')})
    assert result.returncode!=0 and 'Set VENV' in result.stderr
    assert not (project/'called.json').exists()


def test_legacy_dotvenv_fallback(project):
    (project/'venv').rename(project/'.venv')
    assert run(project,'start_local.sh','--help').returncode==0


def test_child_startup_failure_propagated_and_record_removed(project):
    (project/'manage.py').write_text('raise SystemExit(7)')
    result=run(project,'start_local.sh','--port',str(free_port()))
    assert result.returncode==7
    assert not (project/'.local-runtime/server.json').exists()


def test_symlink_runtime_refused(project,tmp_path):
    target=tmp_path/'external';target.mkdir()
    (project/'.local-runtime').symlink_to(target,target_is_directory=True)
    result=run(project,'start_local.sh','--port',str(free_port()))
    assert result.returncode!=0 and not list(target.iterdir())
