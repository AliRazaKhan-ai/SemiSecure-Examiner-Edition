"""Synthetic files/fault injection only; no ledger requests or chip scans."""
import copy
import importlib.util
import json
import io
import os
from pathlib import Path
import time
from unittest.mock import patch
import pytest

SOURCE = Path(__file__).resolve().parents[2]/'blockchain/ethereum/deployment/anvil_storage.py'
spec = importlib.util.spec_from_file_location('storage_test', SOURCE)
s = importlib.util.module_from_spec(spec)
spec.loader.exec_module(s)


@pytest.fixture
def state(tmp_path):
    saved = tmp_path/'data/blockchain/anvil-state.json'
    saved.parent.mkdir(parents=True)
    (tmp_path/'.anvil-runtime').mkdir(mode=0o700)
    working = tmp_path/'.anvil-runtime/working-state.json'
    value = {'block': {}, 'accounts': {'a': {'code':'0x1234','storage':{'key':'value'}}},
             'best_block_number': 3, 'blocks':[{'header':{'number':3}}],
             'transactions':[{'info':{'transaction_hash':'0x123'},'receipt':{'status':1}}]}
    for path in (saved, working):
        path.write_text(json.dumps(value))
    return tmp_path, saved, working, value


def test_same_snapshot_does_not_replace_inode(state):
    root, saved, working, value = state
    before = saved.stat().st_ino
    assert s.promote(root)['changed'] is False
    assert saved.stat().st_ino == before


def test_new_generation_retains_previous(state):
    root, saved, working, value = state
    original = saved.read_bytes()
    value['best_block_number'] += 1
    value['blocks'].append({'header':{'number':4}})
    working.write_text(json.dumps(value))
    assert s.promote(root)['changed'] is True
    assert saved.read_bytes() == working.read_bytes()
    assert (root/'.anvil-runtime/previous-state.json').read_bytes() == original


@pytest.mark.parametrize('damage', ['truncated','duplicate','trailing','rollback','block','transaction','code','storage'])
def test_bad_working_dump_preserves_checkpoint(state, damage):
    root, saved, working, value = state
    original = saved.read_bytes()
    if damage == 'rollback': value['best_block_number'] = 2
    if damage == 'block': value['blocks'] = []
    if damage == 'transaction': value['transactions'][0]['receipt']['status'] = 0
    if damage == 'code': value['accounts']['a']['code'] = '0x00'
    if damage == 'storage': value['accounts']['a']['storage']['key'] = 'changed'
    payload = json.dumps(value)
    if damage == 'truncated': payload = payload[:-4]
    if damage == 'duplicate': payload = payload[:-1] + ',"blocks":[]}'
    if damage == 'trailing': payload += '{}'
    working.write_text(payload)
    with pytest.raises((ValueError, RuntimeError)):
        s.promote(root)
    assert saved.read_bytes() == original
    assert not list(saved.parent.glob('.anvil-checkpoint-*'))


@pytest.mark.parametrize('free,action',[(s.START_RESERVE-1,s.require_start_capacity),
                                      (s.SCAN_RESERVE-1,s.require_scan_capacity)])
def test_capacity_fails_closed(state, free, action):
    root, saved, _, _ = state
    original = saved.read_bytes()
    with patch.object(s.shutil,'disk_usage',return_value=type('Usage',(),{'free':free})()):
        with pytest.raises(RuntimeError): action(root)
    assert saved.read_bytes() == original


def test_checkpoint_low_disk_and_enospc_preserve_state(state):
    root, saved, working, value = state
    original = saved.read_bytes()
    with patch.object(s.shutil,'disk_usage',return_value=type('Usage',(),{'free':1})()):
        with pytest.raises(RuntimeError): s.promote(root)
    with patch.object(s.shutil,'copyfileobj',side_effect=OSError(28,'No space left')):
        with pytest.raises(OSError): s.promote(root)
    assert saved.read_bytes() == original
    assert not list(saved.parent.glob('.anvil-checkpoint-*'))


def test_interruption_before_replace_keeps_last_good(state):
    root, saved, working, value = state
    original = saved.read_bytes()
    value['best_block_number'] += 1
    working.write_text(json.dumps(value))
    real_replace = os.replace
    def interrupted(source, target):
        if target == saved: raise InterruptedError('simulated interruption')
        return real_replace(source,target)
    with patch.object(s.os,'replace',side_effect=interrupted):
        with pytest.raises(InterruptedError): s.promote(root)
    assert saved.read_bytes() == original
    assert (root/'.anvil-runtime/previous-state.json').read_bytes() == original


def test_symlink_dump_rejected(state):
    root, saved, working, value = state
    working.unlink();working.symlink_to(saved)
    with pytest.raises(RuntimeError): s.promote(root)


@pytest.mark.parametrize('bad',['stale','future','foreign','denied'])
def test_guard_admission_metadata_fails_closed(state,bad):
    root, _, _, _ = state
    runtime = root/'.anvil-runtime'
    (runtime/'process.json').write_text(json.dumps({'identity':{'pid':2}}))
    status = {'identity':{'pid':2},'admit_scans':True,'updated_epoch':time.time()}
    if bad == 'stale': status['updated_epoch'] -= 121
    if bad == 'future': status['updated_epoch'] += 20
    if bad == 'foreign': status['identity']['pid'] = 3
    if bad == 'denied': status['admit_scans'] = False
    (runtime/'storage-status.json').write_text(json.dumps(status))
    with pytest.raises(RuntimeError): s.require_scan_capacity(root)


def test_stream_boundary_and_nonfinite_rejection(state):
    root, saved, working, value = state
    value['padding'] = 'x'*131072
    working.write_text(json.dumps(value))
    assert s.summarize(working)['height'] == 3
    working.write_text(json.dumps(value)[:-1]+',"bad":NaN}')
    with pytest.raises(ValueError): s.summarize(working)


def test_missing_monitor_and_changed_process_block_admission(state, monkeypatch):
    # Vary the reserve independently of the size of the Bubblewrap tmpfs.
    from types import SimpleNamespace
    usage = SimpleNamespace(free=s.SCAN_RESERVE)
    monkeypatch.setattr(s.shutil, "disk_usage", lambda _: usage)
    root, _, _, _ = state
    with pytest.raises(RuntimeError): s.require_scan_capacity(root)
    runtime=root/'.anvil-runtime'
    owner=s.process_identity(os.getpid())
    (runtime/'process.json').write_text(json.dumps({'identity':owner,'guard_identity':owner}))
    (runtime/'storage-status.json').write_text(json.dumps({'identity':owner,'admit_scans':True,'updated_epoch':time.time()}))
    s.require_scan_capacity(root)
    usage.free -= 1
    with pytest.raises(RuntimeError, match="5GiB"):
        s.require_scan_capacity(root)
    usage.free += 1
    wrong=dict(owner,start='0')
    (runtime/'process.json').write_text(json.dumps({'identity':owner,'guard_identity':wrong}))
    with pytest.raises(RuntimeError): s.require_scan_capacity(root)


def test_large_scalar_uses_geometric_reads():
    stream=io.StringIO(json.dumps('x'*(2*1024*1024)))
    parser=s.JsonStream(stream)
    with patch.object(parser,'fill',wraps=parser.fill) as fill:
        assert len(parser.value())==2*1024*1024
        assert fill.call_count < 12


def test_concurrent_dump_change_rejected(state):
    root, saved, working, value=state
    before=saved.read_bytes()
    copyfileobj=s.shutil.copyfileobj
    def racing(source,target,*args):
        copyfileobj(source,target,*args)
        with working.open('a') as writer: writer.write(' ')
    with patch.object(s.shutil,'copyfileobj',side_effect=racing):
        with pytest.raises(RuntimeError,match='changed during capture'): s.promote(root)
    assert saved.read_bytes()==before
