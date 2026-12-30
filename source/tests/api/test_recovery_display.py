"""Recorded recovery evidence never changes the historical execution decision."""
import copy
import hashlib
import json
import subprocess
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import pytest
from flask import Flask

from app.api.routes.scan_queries import bp, _summarise_scan
from app.api.routes.recorded_ledger import project_records, recorded_ledger, MAX_BYTES
from app.storage.event_store import EventStore
from app.storage.event_store.hash_chain import seal_event
from app.storage.event_store.schemas import EventRecord

from uuid import UUID
ROOT = Path(__file__).resolve().parents[2]
SELECTOR = ROOT / 'data' / 'private-recovery-test.json'
def selected_id(name):
    if not SELECTOR.is_file():
        return None
    value = json.loads(SELECTOR.read_text())[name]
    if str(UUID(value)) != value:
        raise ValueError("Canonical UUID required for the private recovery fixture")
    return value
SID = selected_id("scan_id")
RID = selected_id("run_id")


@pytest.fixture
def evidence():
    if not SID or not RID:
        pytest.fail("Private recovery fixture required. See docs/OPERATIONS.md")
    run = json.loads((ROOT / f'data/integrated_runs/{RID}/run.json').read_text())
    snapshot = json.loads((ROOT / f'data/snapshots/scans/{SID}.json').read_text())
    path, = (ROOT / 'data/event_store').rglob(f'{SID}.jsonl')
    records = [EventRecord.from_dict(json.loads(line)) for line in path.read_text().splitlines() if line.strip()]
    return run, snapshot, records, path


def reseal(records):
    result = []
    for i, record in enumerate(records, 1):
        result.append(seal_event(replace(record, sequence=i, previous_event_hash=result[-1].event_hash if result else '')))
    return result


@pytest.fixture
def route(evidence, tmp_path):
    run, snapshot, records, source = evidence
    journal = tmp_path / 'journal.jsonl'
    journal.write_bytes(source.read_bytes())
    store = SimpleNamespace(reader=SimpleNamespace(locate=lambda sid: journal),
                            snapshot=lambda sid: copy.deepcopy(snapshot),
                            latest=lambda limit: [copy.deepcopy(snapshot)] * min(limit, 20))
    app = Flask(__name__)
    app.config['TESTING'] = True
    app.register_blueprint(bp, url_prefix='/api/v1')
    app.extensions['semisecure.event_store'] = store
    app.extensions['semisecure.integrated_pipeline'] = SimpleNamespace(get_run=lambda sid: copy.deepcopy(run))
    return app, store, journal


def test_same_scan_api_list_detail_preserves_history(evidence, route):
    run, snapshot, records, source = evidence
    app, store, journal = route
    before = journal.read_bytes()
    started = time.monotonic()
    with app.test_client() as client:
        detail = client.get('/api/v1/scans/' + SID)
        listing = client.get('/api/v1/scans/latest?limit=20')
    assert detail.status_code == listing.status_code == 200
    d = detail.json['data']; rows = listing.json['data']
    assert d['deployment_decision'] == run['deployment_decision'] == 'HOLD_PENDING_BLOCKCHAIN_RECOVERY'
    assert d['status'] == run['status'] == 'INFRASTRUCTURE_HOLD'
    # PUF redaction already existed; historical BLOCKCHAIN stage must be identical.
    assert [s for s in d['stages'] if s['stage'] == 'BLOCKCHAIN'] == [s for s in run['stages'] if s['stage'] == 'BLOCKCHAIN']
    assert d['current_stage'] == 'BLOCKCHAIN'
    assert d['updated_at'] == run['updated_at_utc']
    assert d['fabric_committed'] is d['ethereum_confirmed'] is True
    assert d['recorded_ledger']['ethereum']['recovery'] is True
    assert d['recorded_ledger']['fabric']['recovery'] is False
    assert all(row['recorded_ledger'] == d['recorded_ledger'] for row in rows)
    assert all(row['ethereum_tx'] == d['ethereum_tx'] for row in rows)
    assert journal.read_bytes() == before == source.read_bytes()
    elapsed = time.monotonic() - started
    print(json.dumps({'detail_bytes':len(detail.data), 'list20_bytes':len(listing.data), 'two_requests_seconds':elapsed}))
    assert len(listing.data) < 1_000_000
    assert elapsed < 5


def test_partial_and_missing(evidence):
    run, snapshot, records, source = evidence
    partial = project_records(records[:-1], SID, snapshot['chip_id'])
    assert partial['status'] == 'partial' and partial['ethereum'] is None
    assert partial['fabric']['receipt']['committed'] is True
    assert not partial['recovery_recorded']
    missing = project_records(records[:-2], SID, snapshot['chip_id'])
    assert missing['status'] == 'missing'


@pytest.mark.parametrize('case', ['scan','chip','root','tx','bool','chain','contract','source','duplicate','order','fabric_validation','fabric_missing','run_conflict','hash'])
def test_conflicting_evidence_never_confirms(evidence, case):
    run, snapshot, records, source = evidence
    records = copy.deepcopy(records); chain = {}
    if case == 'scan': records[-1] = replace(records[-1], scan_id='other')
    elif case == 'chip': records[-1] = replace(records[-1], chip_id='other')
    elif case == 'root': records[-1].payload['root_hash'] = 'a' * 64
    elif case == 'tx': records[-1].payload['transaction_hash'] = 'wrong'
    elif case == 'bool': records[-1].payload['confirmed'] = 'true'
    elif case == 'chain': records[-1].payload['chain_id'] = True
    elif case == 'contract': records[-1].payload['contract_address'] = '0x123'
    elif case == 'source': records[-1] = replace(records[-1], source_component='fixture')
    elif case == 'duplicate': records.append(records[-1])
    elif case == 'order': records[-2:] = reversed(records[-2:])
    elif case == 'fabric_validation': records[-2].payload['validation_code'] = 'INVALID'
    elif case == 'fabric_missing': records.pop(-2)
    elif case == 'run_conflict': chain = {'ethereum': {'transaction_hash': '0x'+'a'*64}}
    records = reseal(records)
    if case == 'hash': records[-1] = replace(records[-1], event_hash='a'*64)
    with pytest.raises(ValueError): project_records(records, SID, snapshot['chip_id'], chain)


def test_untrusted_snapshot_and_byte_bounds(evidence, route):
    run, snapshot, records, source = evidence
    app, store, journal = route
    with app.test_request_context():
        bad = dict(snapshot, last_event_hash='forged')
        assert recorded_ledger(store, bad, run)['status'] == 'conflict'
    journal.write_bytes(b'x' * (MAX_BYTES + 1))
    with app.test_request_context():
        assert recorded_ledger(store, snapshot, run)['status'] == 'unavailable'


def test_request_cache_and_budget(evidence, route):
    from flask import g
    run, snapshot, records, source = evidence
    app, store, journal = route
    with app.test_request_context():
        first = recorded_ledger(store, snapshot, run)
        journal.unlink()
        assert recorded_ledger(store, snapshot, run) is first
    with app.test_request_context():
        g._recorded_ledger_bytes = 8 * 1024 * 1024
        assert recorded_ledger(store, snapshot, run)['status'] == 'unavailable'


def test_actual_javascript_projection_and_conflict(evidence, route):
    run, snapshot, records, source = evidence
    app, store, journal = route
    scan = app.test_client().get('/api/v1/scans/' + SID).json['data']
    program = r'''
const fs=require('fs'),vm=require('vm'),assert=require('assert');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const c={window:{SemiSecure:{APIClient:class {}},addEventListener(){}},document:{body:{dataset:{}},addEventListener(){}}};
vm.createContext(c);for(const f of ['dashboard','scan_timeline'])vm.runInContext(fs.readFileSync('app/dashboard/static/js/'+f+'.js','utf8'),c);
const a=c.window.SemiSecure;
const merged=a.scanView.mergeIntegratedRun(input.scan,input.run);
const d=a.scanView.deriveScan(merged,input.events);
assert.equal(d.deployment_decision,'HOLD_PENDING_BLOCKCHAIN_RECOVERY');assert.equal(d.status,'INFRASTRUCTURE_HOLD');
assert.equal(d.ethereum_confirmed,true);assert.equal(d.fabric_committed,true);
const controls=a.executionEvidence.controlEvidence(d);
assert.equal(controls.ETHEREUM.label,'RECOVERY RECEIPT RECORDED');assert.equal(controls.FABRIC.label,'COMMIT RECEIPT RECORDED');assert.notEqual(controls.DEPLOYMENT.state,'passed');
const message={}; const timeline=new a.PipelineTimeline(null,{messageNode:message});timeline.update(d,input.events);
assert(message.textContent.includes('no new deployment decision issued'));assert(message.textContent.includes(d.recorded_ledger.ethereum.recorded_at));
for(const status of ['conflict','unavailable']){
const bad={...d,recorded_ledger:{...d.recorded_ledger,status}};
const v=a.scanView.deriveScan(bad,input.events);assert.equal(v.ethereum_confirmed,false);assert.equal(v.ethereum_tx,null);assert.equal(v.fabric_committed,false);
assert.notEqual(a.executionEvidence.controlEvidence(v).ETHEREUM.state,'passed');
}
console.log(JSON.stringify({decision:d.deployment_decision,controls,message:message.textContent}));
'''
    result = subprocess.run(['node','-e',program],input=json.dumps({'scan':scan,'run':run,'events':[e.to_dict() for e in records]}),capture_output=True,text=True,timeout=20)
    assert result.returncode == 0, result.stderr
    print(result.stdout)


@pytest.mark.parametrize('decision', ['DEPLOY','DENIED_AND_QUARANTINED','DO_NOT_DEPLOY_PENDING_REVIEW','HOLD_FOR_RETEST_OR_REJECT'])
def test_other_decisions_do_not_trigger_recovery_reads(evidence, route, decision):
    run, snapshot, records, source = evidence
    app, store, journal = route
    other = dict(run, deployment_decision=decision)
    app.extensions['semisecure.integrated_pipeline'].get_run = lambda sid: other
    store.reader.locate = lambda sid: pytest.fail('Unexpected recovery read')
    d=app.test_client().get('/api/v1/scans/'+SID).json['data']
    assert d['deployment_decision']==decision and 'recorded_ledger' not in d


def test_no_run_behavior_unchanged(evidence, route):
    run,snapshot,records,source=evidence;app,store,journal=route
    app.extensions['semisecure.integrated_pipeline'].get_run=lambda sid: None
    d=app.test_client().get('/api/v1/scans/'+SID).json['data']
    assert 'recorded_ledger' not in d and 'deployment_decision' not in d
