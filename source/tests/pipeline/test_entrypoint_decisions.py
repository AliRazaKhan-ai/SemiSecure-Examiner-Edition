"""Decision parity using the real orchestrator and explicit fake stage adapters.

These verify software control flow, not real hardware or ledger availability.
"""
import copy
import json
from pathlib import Path
from unittest.mock import Mock

import pytest
from flask import Flask

import manage
import app.pipeline.orchestrator as legacy
from app.api.routes.integration import bp
from app.integration.service import IntegratedPipelineService, IntegrationError


@pytest.fixture
def pipeline(tmp_path, monkeypatch):
    app = Flask(__name__)
    app.register_blueprint(bp, url_prefix='/api/v1/integration')
    service = IntegratedPipelineService(app=app, project_root=tmp_path)
    app.extensions['semisecure.integrated_pipeline'] = service
    service._publish = Mock()
    service._ingest = Mock(return_value={'scan_id':'test-scan'})
    service._run_puf = Mock(return_value={'passed':True})
    service._run_hardware = Mock(return_value={'passed':True})
    service._run_ai = Mock(return_value={'passed':True,'classification':'CLEAN','risk_score':.1,'confidence':.9})
    service._update_dashboard = Mock(return_value={'passed':True})
    service._run_compliance = Mock(return_value={'decision':{'decision':'APPROVED'},'blockchain':{
        'fabric':{'committed':True,'validation_code':'VALID'},'ethereum':{'confirmed':True}}})
    monkeypatch.setattr(manage,'create_app',lambda:app)
    monkeypatch.setattr(legacy,'create_app',lambda:app)
    return app, service


CASES = [
    ('valid','DEPLOY','COMPLETED'),
    ('ledger_missing','HOLD_PENDING_BLOCKCHAIN_RECOVERY','INFRASTRUCTURE_HOLD'),
    ('fabric_invalid','HOLD_PENDING_BLOCKCHAIN_RECOVERY','INFRASTRUCTURE_HOLD'),
    ('ethereum_missing','HOLD_PENDING_BLOCKCHAIN_RECOVERY','INFRASTRUCTURE_HOLD'),
    ('hold','DO_NOT_DEPLOY_PENDING_REVIEW','MANUAL_REVIEW'),
    ('denied','DENIED_AND_QUARANTINED','STOPPED'),
    ('hardware_failed','DENIED_AND_QUARANTINED','STOPPED'),
    ('ai_failed','DENIED_AND_QUARANTINED','STOPPED'),
]


@pytest.mark.parametrize('entry',['scan','pipeline','api'])
@pytest.mark.parametrize('case,expected,status',CASES)
@pytest.mark.parametrize('label',['GOOD_CHIP','SANCTIONED_MANUFACTURER'])
def test_entrypoints_use_evidence_not_label_or_expected_result(pipeline,tmp_path,entry,case,expected,status,label):
    app, service = pipeline
    evidence=copy.deepcopy(service._run_compliance.return_value)
    if case=='ledger_missing': evidence['blockchain']=None
    if case=='fabric_invalid': evidence['blockchain']['fabric']['validation_code']='INVALID'
    if case=='ethereum_missing': evidence['blockchain']['ethereum']['confirmed']=False
    if case in ('hold','denied'): evidence['decision']['decision']=case.upper()
    service._run_compliance.return_value=evidence
    if case=='hardware_failed': service._run_hardware.return_value={'passed':False,'deployment_decision':'DENIED_AND_QUARANTINED'}
    if case=='ai_failed': service._run_ai.return_value={'passed':False}
    source=tmp_path/'chip.json'
    source.write_text(json.dumps({'chip_id':'test-chip','scenario':label,'expected_results':{
        'deployment_decision':'DEPLOY' if label=='GOOD_CHIP' else 'REJECTED_PERMANENTLY',
        'blockchain_result':{'fabric':'DO_NOT_COMMIT' if label=='GOOD_CHIP' else 'COMMIT_VALID'}}}))
    if entry=='scan':
        result=manage.run_scan(source,run_compliance=True,anchor_override=None)
        assert result['deployment_decision']==expected
        assert result['scan']['scan_id']=='test-scan'
    elif entry=='pipeline': result=legacy.Phase3Orchestrator(tmp_path).run(source)
    else:
        response=app.test_client().post('/api/v1/integration/run',json={'source_file':str(source)})
        assert response.status_code==201
        result=response.get_json()['data']
    run=result['run']
    assert run['deployment_decision']==expected
    assert run['status']==status
    assert run['execution_contract']==service.EXECUTION_CONTRACT
    service._run_puf.assert_called_once()
    service._run_hardware.assert_called_once()
    if case not in ('hardware_failed','ai_failed'): service._run_compliance.assert_called_once()


def test_no_anchor_cannot_bypass_provenance(pipeline,tmp_path):
    _,service=pipeline
    with pytest.raises(manage.CommandFailure,match='cannot bypass'):
        manage.run_scan(tmp_path/'unused.json',run_compliance=True,anchor_override=False)
    service._ingest.assert_not_called()


def test_ingestion_only_never_returns_an_approval(pipeline,tmp_path):
    app,service=pipeline
    app.add_url_rule('/api/v1/scans',view_func=lambda:({'ok':True,'data':{'scan_id':'ingestion-only','status':'RECEIVED'}},202),methods=['POST'])
    source=tmp_path/'chip.json'
    source.write_text(json.dumps({'chip_id':'test','scenario':'GOOD_CHIP','expected_results':{'deployment_decision':'DEPLOY'}}))
    result=manage.run_scan(source,run_compliance=False,anchor_override=False)
    assert result['ingestion_only'] is True
    assert result['deployment_decision'] is None and result['compliance'] is None
    service._run_puf.assert_not_called()
    service._run_compliance.assert_not_called()


def test_no_registered_pipeline_fails_closed(tmp_path,monkeypatch):
    app=Flask(__name__)
    monkeypatch.setattr(legacy,'create_app',lambda:app)
    with pytest.raises(IntegrationError,match='unavailable'):
        legacy.Phase3Orchestrator(tmp_path).run(tmp_path/'chip.json')


def test_pipeline_root_mismatch_refused(pipeline,tmp_path):
    with pytest.raises(IntegrationError,match='root does not match'):
        legacy.Phase3Orchestrator(tmp_path/'other').run(tmp_path/'chip.json')


def test_legacy_completed_record_is_readable_but_resume_rechecks(pipeline,tmp_path):
    _,service=pipeline
    source=tmp_path/'chip.json';source.write_text(json.dumps({'chip_id':'test-chip'}))
    orchestrator=legacy.Phase3Orchestrator(tmp_path)
    original={'scan_id':'historical','status':'COMPLETED','source_file':str(source),'deployment_decision':'DEPLOY'}
    orchestrator.store.save_run('historical',original)
    before=orchestrator.store.run_path('historical').read_bytes()
    assert orchestrator.status('historical')==original
    result=orchestrator.resume('historical')
    assert result['resumed'] is True
    assert result['run']['resumed_from']=='historical'
    service._run_puf.assert_called_once()
    assert orchestrator.store.run_path('historical').read_bytes()==before


def test_missing_puf_evidence_fails_even_with_good_label(pipeline,tmp_path):
    _,service=pipeline
    service._run_puf=IntegratedPipelineService._run_puf.__get__(service)
    source=tmp_path/'missing.json';source.write_text(json.dumps({'chip_id':'test','scenario':'GOOD_CHIP','expected_results':{'deployment_decision':'DEPLOY'}}))
    run=legacy.Phase3Orchestrator(tmp_path).run(source)['run']
    assert run['stopped_stage']=='PUF_AUTHENTICATION'
    assert run['deployment_decision']!='DEPLOY'
    service._run_hardware.assert_not_called()


def test_dependency_exception_propagates_and_persists_hold(pipeline,tmp_path):
    _,service=pipeline
    service._run_hardware.side_effect=IntegrationError('hardware unavailable')
    source=tmp_path/'chip.json';source.write_text(json.dumps({'chip_id':'test'}))
    with pytest.raises(IntegrationError):
        legacy.Phase3Orchestrator(tmp_path).run(source)
    record=service.list_runs()[0]
    assert record['status']=='INFRASTRUCTURE_HOLD'
    assert record['deployment_decision']!='DEPLOY'
    service._run_compliance.assert_not_called()
