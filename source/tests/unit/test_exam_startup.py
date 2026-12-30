"""Owned startup reuse and bounded readiness, with no actual service commands."""
import json
import os
import uuid
from unittest.mock import Mock
import pytest
import importlib.util
from pathlib import Path
spec = importlib.util.spec_from_file_location('exam_control_fixtures', Path(__file__).with_name('test_semi_controls.py'))
fixtures = importlib.util.module_from_spec(spec); spec.loader.exec_module(fixtures)
ctl, ready_fixture, demo_fixture = fixtures.ctl, fixtures.ready_fixture, fixtures.demo_fixture


def owner_fixture(ctl):
    demo_fixture(ctl, '')
    record = ctl.ROOT/'.anvil-runtime/process.json'
    data = json.loads(record.read_text())
    data.update(root=str(ctl.ROOT), port=8545)
    record.write_text(json.dumps(data)); record.chmod(0o600)
    return record


def test_owned_runtime_read_only(ctl):
    record = owner_fixture(ctl); before = record.read_bytes()
    ctl.owned_runtime()
    assert record.read_bytes() == before


@pytest.mark.parametrize('fault', ['none','same_boot','wrong_root','different_dump','invalid_state',
                                   'foreign_guard','unhealthy','running','latch','symlink','busy'])
def test_reboot_recovery_before_pause(ctl, monkeypatch, fault):
    ready_fixture(ctl, monkeypatch)
    runtime = ctl.ROOT/'.anvil-runtime'
    runtime.mkdir(mode=0o700)
    helper = ctl.ROOT/'blockchain/ethereum/deployment/anvil_storage.py'
    fixtures.shutil.copyfile(fixtures.PROJECT/'blockchain/ethereum/deployment/anvil_storage.py', helper)
    boot = str(uuid.uuid4()) if fault != 'same_boot' else Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    owner = dict(uid=os.getuid(),boot=boot,pid=100,exe='/bin/anvil')
    guard = dict(owner,pid=101,exe='/bin/python')
    if fault == 'foreign_guard': guard['boot']=str(uuid.uuid4())
    data = dict(identity=owner,guard_identity=guard,genesis_window=[1,2],port=8545,
                root='/other' if fault=='wrong_root' else str(ctl.ROOT))
    monitor = dict(identity=owner,guard_pid=101,phase='monitoring',checkpoint_ok=fault!='unhealthy')
    record=runtime/'process.json'
    state=ctl.ROOT/'data/blockchain/anvil-state.json'
    saved = '{}' if fault=='invalid_state' else json.dumps(dict(block={},blocks=[],accounts={},transactions=[],best_block_number=0))
    state.write_text(saved)
    dump=runtime/'working-state.json'
    for p, content in [(record,json.dumps(data)),(runtime/'storage-status.json',json.dumps(monitor)),
                       (dump,'{}' if fault=='different_dump' else saved)]:
        p.write_text(content)
        p.chmod(0o600)
    if fault=='latch': (runtime/'capacity-stop.json').write_text('{}')
    if fault=='symlink':
        dump.unlink()
        dump.symlink_to(state)
    monkeypatch.setattr(ctl.subprocess,'run',Mock(return_value=Mock(returncode=0 if fault=='running' else 1)))
    pause=Mock()
    monkeypatch.setattr(ctl,'pause_writers',pause)
    monkeypatch.setattr(ctl,'run',Mock(return_value=''))
    monkeypatch.setattr(ctl,'wait_for_readiness',Mock())
    before=record.read_bytes(),dump.read_bytes(),state.read_bytes()
    with ctl.operation_lock():
        if fault=='none':
            ctl.up()
            assert not record.exists()
            archive=runtime/('prior-boot-'+boot)
            assert (archive/'process.json').read_bytes()==before[0]
            assert json.loads((archive/'checkpoint.json').read_text())['monitor']==monitor
            pause.assert_called_once()
        else:
            with ctl.storage_module().private_lock(ctl.ROOT,'.anvil-runtime','writers.lock',exclusive=True) if fault=='busy' else ctl.contextlib.nullcontext():
                with pytest.raises(RuntimeError): ctl.up()
            pause.assert_not_called()
            ctl.run.assert_not_called()
            assert record.read_bytes()==before[0]
    assert (dump.read_bytes(),state.read_bytes())==before[1:]


@pytest.mark.parametrize('fault', ['root', 'port', 'identity', 'guard_identity', 'permissions', 'missing'])
def test_invalid_ownership_refused(ctl, fault):
    record = owner_fixture(ctl)
    data = json.loads(record.read_text())
    if fault == 'root': data['root'] = '/foreign'
    elif fault == 'port': data['port'] = 9999
    elif fault in ('identity', 'guard_identity'): data[fault]['pid'] = 999999999
    record.write_text(json.dumps(data))
    if fault == 'permissions': record.chmod(0o644)
    if fault == 'missing': record.unlink()
    with pytest.raises(RuntimeError): ctl.owned_runtime()


def test_running_reuse_does_not_pause_restart_or_require_cold_reserve(ctl, monkeypatch):
    containers = ready_fixture(ctl, monkeypatch)
    for c in containers.values(): c['State']['Running'] = True
    monkeypatch.setattr(ctl, 'occupied', lambda p: True)
    monkeypatch.setattr(ctl.shutil, 'disk_usage', lambda p: type('Usage', (), {'free':6*1024**3})())
    monkeypatch.setattr(ctl, 'owned_runtime', Mock())
    wait = Mock(); monkeypatch.setattr(ctl, 'wait_for_readiness', wait)
    run = Mock(side_effect=AssertionError('No service command allowed'))
    pause = Mock(side_effect=AssertionError('No pause allowed'))
    monkeypatch.setattr(ctl, 'run', run); monkeypatch.setattr(ctl, 'pause_writers', pause)
    ctl.up()
    wait.assert_called_once_with(); run.assert_not_called(); pause.assert_not_called()


def test_running_ethereum_with_stopped_fabric_refuses_without_pause(ctl, monkeypatch):
    ready_fixture(ctl, monkeypatch)
    monkeypatch.setattr(ctl, 'occupied', lambda p: True)
    monkeypatch.setattr(ctl, 'owned_runtime', Mock())
    pause = Mock(); monkeypatch.setattr(ctl, 'pause_writers', pause)
    with pytest.raises(RuntimeError): ctl.up()
    pause.assert_not_called()


@pytest.mark.parametrize('name', ['process.json', 'capacity-stop.json'])
def test_stale_record_or_capacity_latch_prevents_writer_pause(ctl, monkeypatch, name):
    ready_fixture(ctl, monkeypatch)
    runtime = ctl.ROOT/'.anvil-runtime'; runtime.mkdir(mode=0o700)
    record = runtime/name; record.write_text('preserve')
    pause = Mock(); monkeypatch.setattr(ctl, 'pause_writers', pause)
    with pytest.raises(RuntimeError): ctl.up()
    pause.assert_not_called(); assert record.read_text() == 'preserve'


@pytest.mark.parametrize('scenario', ['warmup', 'timeout', 'capacity', 'ownership'])
def test_bounded_read_only_wait(ctl, monkeypatch, scenario):
    clock = [0.0]
    monkeypatch.setattr(ctl.time, 'monotonic', lambda: clock[0])
    monkeypatch.setattr(ctl.time, 'sleep', lambda seconds: clock.__setitem__(0, clock[0]+seconds))
    monkeypatch.setattr(ctl, 'STARTUP_READY_TIMEOUT', 10)
    storage = Mock()
    if scenario == 'capacity': storage.require_scan_capacity.side_effect = RuntimeError('reserve')
    ownership = Mock(return_value=storage)
    if scenario == 'ownership': ownership.side_effect = [storage, RuntimeError('ownership changed')]
    monkeypatch.setattr(ctl, 'owned_runtime', ownership)
    readiness = Mock(side_effect=[False,False,True]) if scenario == 'warmup' else Mock(return_value=scenario=='capacity')
    monkeypatch.setattr(ctl, 'readiness', readiness)
    run = Mock(side_effect=AssertionError('No service commands'))
    monkeypatch.setattr(ctl, 'run', run)
    if scenario == 'warmup': ctl.wait_for_readiness()
    else:
        with pytest.raises(RuntimeError): ctl.wait_for_readiness()
    assert clock[0] <= 10
    run.assert_not_called()
