"""Synthetic request handlers/files only. No scans, transactions or real services."""
import importlib.util
import json
import os
from pathlib import Path
import sys
import subprocess
import time
import types
from unittest.mock import Mock

import pytest
from flask import Flask

PROJECT = Path(__file__).resolve().parents[2]
DEPLOY = PROJECT/'blockchain/ethereum/deployment'
sys.path.insert(0,str(DEPLOY))
import anvil_storage as storage
import anvil_guard as guard
import anvil_process as launcher
from app.security.capacity import register_capacity_controls, storage as api_storage


@pytest.fixture
def root(tmp_path,monkeypatch):
    runtime=tmp_path/'.anvil-runtime';runtime.mkdir(mode=0o700)
    (tmp_path/'data/blockchain').mkdir(parents=True)
    state={'block':{},'accounts':{},'blocks':[],'transactions':[],'best_block_number':0}
    for path in (tmp_path/'data/blockchain/anvil-state.json',runtime/'working-state.json'):
        path.write_text(json.dumps(state))
    owner=storage.process_identity(os.getpid())
    (runtime/'process.json').write_text(json.dumps({'root':str(tmp_path),'identity':owner,'guard_identity':owner}))
    (runtime/'process.json').chmod(0o600)
    (runtime/'storage-status.json').write_text(json.dumps({'identity':owner,'admit_scans':True,'updated_epoch':time.time()}))
    monkeypatch.setattr(launcher,'ROOT',tmp_path)
    return tmp_path


def owner(root):
    return json.loads((root/'.anvil-runtime/process.json').read_text())['identity']


def make_app(root,handler=None):
    app=Flask(__name__);app.config.update(TESTING=False)
    register_capacity_controls(app,root)
    calls=[]
    def inert():
        calls.append('inert handler')
        if handler: handler()
        return {'probe':'no scan or ledger service attached'}
    for i,path in enumerate(('/api/v1/scans','/api/v1/integration/run',
                              '/api/v1/blockchain/provenance','/api/v1/compliance/evaluate')):
        app.add_url_rule(path,'probe'+str(i),inert,methods=['POST','PUT','PATCH','DELETE'])
    app.add_url_rule('/health/ready','read_probe',lambda:{'probe':'read'})
    return app,calls


@pytest.mark.parametrize('path',['/api/v1/scans','/api/v1/integration/run','/api/v1/blockchain/provenance','/api/v1/compliance/evaluate'])
@pytest.mark.parametrize('method',['POST','PUT','PATCH','DELETE'])
def test_api_low_capacity_blocks_before_handler(root,monkeypatch,path,method):
    app,calls=make_app(root)
    monkeypatch.setattr(api_storage.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=1))
    reply=app.test_client().open(path,method=method)
    assert reply.status_code==503 and reply.json['error']['code']=='storage_capacity_unavailable'
    assert reply.headers['Retry-After']=='30' and not calls


@pytest.mark.parametrize('mode',['missing','stale','denied','foreign','latch'])
def test_api_monitor_failures_closed(root,mode):
    p=root/'.anvil-runtime/storage-status.json'
    value=json.loads(p.read_text())
    if mode=='missing':p.unlink()
    elif mode=='latch':(p.parent/'capacity-stop.json').write_text('{}')
    else:
        if mode=='stale':value['updated_epoch']=0
        if mode=='denied':value['admit_scans']=False
        if mode=='foreign':value['identity']['start']='0'
        p.write_text(json.dumps(value))
    app,calls=make_app(root)
    assert app.test_client().post('/api/v1/scans').status_code==503
    assert not calls


def test_read_and_options_not_blocked(root,monkeypatch):
    app,calls=make_app(root)
    monkeypatch.setattr(api_storage.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=0))
    client=app.test_client()
    assert client.get('/health/ready').status_code==200
    assert client.head('/health/ready').status_code==200
    assert client.options('/api/v1/scans').status_code==200
    assert client.post('/not-a-route').status_code==404
    assert not calls


@pytest.mark.parametrize('raises',[False,True])
def test_api_lease_covers_handler_and_releases_on_error(root,raises):
    def probe():
        with pytest.raises(BlockingIOError):
            with storage.maintenance_lease(root):pass
        if raises:raise RuntimeError('synthetic handler failure')
    app,calls=make_app(root,probe)
    response=app.test_client().post('/api/v1/scans')
    assert response.status_code==(500 if raises else 200)
    assert len(calls)==1
    with storage.maintenance_lease(root):pass


def test_shutdown_waits_for_active_writer_and_latches_new_work(root,monkeypatch):
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    expected=owner(root)
    original=(root/'data/blockchain/anvil-state.json').read_bytes()
    with storage.writer_lease(root):
        result=guard.handle_critical(root,expected)
        assert result['phase']=='draining';stop.assert_not_called()
        with pytest.raises(RuntimeError,match='latched'):storage.require_scan_capacity(root)
    latch=(root/'.anvil-runtime/capacity-stop.json').read_bytes()
    result=guard.handle_critical(root,expected)
    assert result['phase']=='stopped';stop.assert_called_once()
    assert (root/'data/blockchain/anvil-state.json').read_bytes()==original
    assert (root/'.anvil-runtime/capacity-stop.json').read_bytes()==latch
    assert not (root/'.anvil-runtime/process.json').exists()
    with pytest.raises(RuntimeError,match='inspection'):storage.require_start_capacity(root)


def test_shutdown_defers_managed_operation(root,monkeypatch):
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    with storage.private_lock(root,'.semi-control','operation.lock',exclusive=True):
        assert guard.handle_critical(root,owner(root))['phase']=='draining'
    stop.assert_not_called()


def test_final_save_failure_preserves_checkpoint_and_record(root,monkeypatch):
    original=(root/'data/blockchain/anvil-state.json').read_bytes()
    monkeypatch.setattr(guard,'signal_owned',Mock())
    monkeypatch.setattr(guard,'promote',Mock(side_effect=OSError(28,'No space left')))
    assert guard.handle_critical(root,owner(root))['phase']=='recovery_required'
    assert (root/'data/blockchain/anvil-state.json').read_bytes()==original
    assert (root/'.anvil-runtime/process.json').exists()


@pytest.mark.parametrize('mode',['identity','legacy','timeout','foreign_latch'])
def test_unverified_or_unresponsive_process_never_forced(root,monkeypatch,mode):
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    expected=owner(root)
    if mode=='identity':monkeypatch.setattr(guard,'identity',lambda pid:{})
    if mode=='legacy':
        (root/'runtime').mkdir();(root/'runtime/semi-all.pid').write_text(str(os.getpid()))
    if mode=='timeout':stop.side_effect=RuntimeError('Graceful stop timed out; no SIGKILL')
    if mode=='foreign_latch':
        (root/'.anvil-runtime/capacity-stop.json').write_text('{"identity":{}}')
        with pytest.raises(RuntimeError):guard.handle_critical(root,expected)
    else:assert guard.handle_critical(root,expected)['phase']=='blocked'
    assert stop.call_count==(1 if mode=='timeout' else 0)
    assert (root/'.anvil-runtime/process.json').exists()


def test_lease_rechecks_after_acquisition(root,monkeypatch):
    check=Mock(side_effect=[None,RuntimeError('capacity changed')])
    monkeypatch.setattr(storage,'require_scan_capacity',check)
    with pytest.raises(RuntimeError):
        with storage.writer_lease(root):pytest.fail('must not admit')
    with storage.maintenance_lease(root):pass


def test_critical_reserve_leaves_dump_headroom(root):
    largest=max((root/'data/blockchain/anvil-state.json').stat().st_size,
                (root/'.anvil-runtime/working-state.json').stat().st_size)
    assert storage.critical_reserve(root)==storage.STOP_RESERVE+largest


def test_api_capacity_rejection_survives_audit_enospc(root,monkeypatch):
    # Import actual request hooks with a type-only stand-in; no AuditWriter is run.
    fake=types.ModuleType('app.storage.audit');fake.AuditWriter=object
    monkeypatch.setitem(sys.modules,'app.storage.audit',fake)
    spec=importlib.util.spec_from_file_location('request_hooks',PROJECT/'app/api/request_context.py')
    hooks=importlib.util.module_from_spec(spec);spec.loader.exec_module(hooks)
    app=Flask(__name__)
    audit=Mock();audit.write.side_effect=OSError(28,'No space left')
    hooks.register_request_context(app,rate_limiter=Mock(),audit_writer=audit,rate_limit_config={'enabled':False})
    register_capacity_controls(app,root)
    handler=Mock(return_value={'unused':True})
    app.add_url_rule('/api/v1/scans','inert',lambda:handler(),methods=['POST'])
    monkeypatch.setattr(api_storage.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=0))
    response=app.test_client().post('/api/v1/scans')
    assert response.status_code==503 and response.headers['X-Audit-Status']=='unavailable'
    audit.write.assert_called_once();handler.assert_not_called()


def test_factory_registers_unconditional_controls():
    import ast
    tree=ast.parse((PROJECT/'app/factory.py').read_text())
    create=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='create_app')
    calls=[n.value for n in create.body if isinstance(n,ast.Expr) and isinstance(n.value,ast.Call)]
    assert any(isinstance(n.func,ast.Name) and n.func.id=='register_capacity_controls' for n in calls)


def test_monitor_critical_path_blocks_and_preserves_on_insufficient_save_reserve(root,monkeypatch):
    monkeypatch.setattr(guard,'ROOT',root)
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    monkeypatch.setattr(storage.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=1))
    before=(root/'data/blockchain/anvil-state.json').read_bytes()
    guard.main()
    stop.assert_called_once()
    status=json.loads((root/'.anvil-runtime/storage-status.json').read_text())
    assert status['phase']=='recovery_required' and status['admit_scans'] is False
    assert (root/'data/blockchain/anvil-state.json').read_bytes()==before
    assert (root/'.anvil-runtime/process.json').exists()


def test_monitor_warning_blocks_admission_without_stopping(root,monkeypatch):
    monkeypatch.setattr(guard,'ROOT',root)
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    monkeypatch.setattr(storage.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=4*storage.GIB))
    monkeypatch.setattr(guard.time,'sleep',Mock(side_effect=StopIteration()))
    with pytest.raises(StopIteration):guard.main()
    stop.assert_not_called()
    status=json.loads((root/'.anvil-runtime/storage-status.json').read_text())
    assert status['phase']=='monitoring' and status['admit_scans'] is False
    assert not (root/'.anvil-runtime/capacity-stop.json').exists()


def test_background_child_keeps_lease_after_parent_closes(root):
    with storage.writer_lease(root) as fd:
        child=subprocess.Popen([sys.executable,'-c','import time;time.sleep(0.5)'],pass_fds=(fd,))
    try:
        with pytest.raises(BlockingIOError):
            with storage.maintenance_lease(root):pass
        child.wait(timeout=5)
        with storage.maintenance_lease(root):pass
    finally:
        child.wait(timeout=5)


@pytest.mark.parametrize('unsafe',['directory_mode','symlink','file_mode','hardlink'])
def test_unsafe_writer_lock_rejected(root,unsafe):
    runtime=root/'.anvil-runtime'
    lock=runtime/'writers.lock'
    if unsafe=='directory_mode':runtime.chmod(0o755)
    elif unsafe=='symlink':lock.symlink_to(runtime/'process.json')
    elif unsafe=='file_mode':lock.write_text('');lock.chmod(0o644)
    else:os.link(runtime/'process.json',lock)
    with pytest.raises((OSError,RuntimeError)):
        with storage.writer_lease(root):pytest.fail('unsafe lock admitted')


def test_critical_exact_boundary_stops_after_successful_checkpoint(root,monkeypatch):
    monkeypatch.setattr(guard,'ROOT',root)
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    free=storage.critical_reserve(root)
    monkeypatch.setattr(storage.shutil,'disk_usage',lambda p:types.SimpleNamespace(free=free))
    guard.main()
    stop.assert_called_once()
    status=json.loads((root/'.anvil-runtime/storage-status.json').read_text())
    assert status['phase']=='stopped' and status['checkpoint_ok'] is True
    assert status['admit_scans'] is False


def test_monitor_cannot_signal_if_durable_latch_cannot_be_written(root,monkeypatch):
    stop=Mock();monkeypatch.setattr(guard,'signal_owned',stop)
    monkeypatch.setattr(guard,'atomic_json',Mock(side_effect=OSError(28,'No space left')))
    with pytest.raises(OSError):guard.handle_critical(root,owner(root))
    stop.assert_not_called()
    assert (root/'.anvil-runtime/process.json').exists()

@pytest.mark.parametrize('scenario', ['same', 'changed', 'malformed', 'moving', 'saved_changed', 'race'])
def test_periodic_rewrite(root, monkeypatch, scenario):
    runtime = root/'.anvil-runtime'
    working = runtime/'working-state.json'
    saved = root/'data/blockchain/anvil-state.json'
    original = saved.read_bytes()
    (runtime/'lock').touch(mode=0o600)
    monkeypatch.setattr(guard, 'ROOT', root)
    calls = Mock(wraps=guard.promote)
    monkeypatch.setattr(guard, 'promote', calls)
    states = []
    monkeypatch.setattr(guard.time, 'monotonic', lambda: len(states)*10)
    if scenario == 'race':
        def change(a, b):
            b.write_bytes(b'incomplete')
            return True
        monkeypatch.setattr(guard, 'identical', change)
    def tick(seconds):
        states.append(json.loads((runtime/'storage-status.json').read_text()))
        n = len(states)
        if n == 1:
            working.write_bytes(b'{')
        elif scenario == 'moving':
            if n >= 7:
                raise StopIteration
            working.write_bytes(b'{'*n)
        elif n == 2:
            if scenario == 'saved_changed':
                saved.write_bytes(b'broken')
            elif scenario == 'changed':
                value = json.loads(original)
                value['best_block_number'] = 1
                value['blocks'].append({'header':{'number':1}})
                working.write_text(json.dumps(value))
            else:
                working.write_bytes(b'invalid' if scenario == 'malformed' else original)
        elif n == 4:
            raise StopIteration
    monkeypatch.setattr(guard.time, 'sleep', tick)
    with pytest.raises(StopIteration):
        guard.main()
    assert all(x['checkpoint_ok'] and x['admit_scans'] for x in states[:2]), states
    if scenario in ('same','changed'):
        assert all(x['admit_scans'] for x in states)
        assert saved.read_bytes() == working.read_bytes()
        assert calls.call_count == (1 if scenario == 'same' else 2)
        if scenario == 'changed':
            assert (runtime/'previous-state.json').read_bytes() == original
    else:
        assert not states[-1]['admit_scans'] and not states[-1]['checkpoint_ok']
        assert saved.read_bytes() == (b'broken' if scenario == 'saved_changed' else original)
