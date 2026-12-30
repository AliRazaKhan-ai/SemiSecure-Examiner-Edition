"""Behavioral compliance regressions; all evidence is synthetic and temporary."""

import copy
import json
from pathlib import Path
from unittest.mock import Mock

import app
import pytest

from app.compliance.export_control import ExportControlEngine
from app.compliance.policy_engine import PolicyEngine
from app.compliance.validation import ComplianceValidationError, validate_request
from app.integration.service import IntegratedPipelineService


@pytest.fixture
def config():
    root = Path(app.__file__).resolve().parents[1]
    return json.loads((root / 'configs/application/compliance.json').read_text())['compliance']


@pytest.fixture
def example(tmp_path, config):
    config['restricted_parties']['path'] = 'csl.json'
    document = {'schema_version': '1.0', 'source': 'development-fixture-not-live-CSL',
                'results': [{'name': 'DEMO DENIED SEMICONDUCTOR ENTITY', 'aliases': ['DDSE'],
                             'source_list': 'DEMO', 'action': 'DENY'}]}
    path = tmp_path / 'csl.json'
    path.write_text(json.dumps(document))
    item = {'eccn': 'EAR99', 'subject_to_ear': True, 'defense_related': False,
            'specially_designed_for_military': False, 'tags': ['civilian']}
    tx = {'destination_country': 'DE', 'end_use': 'civil', 'end_user_type': 'commercial',
          'technical_data_transfer': False}
    parties = {'end_user': {'name': 'ZZZZZ'}, 'supplier': {'name': 'YYYYY'}}
    return ExportControlEngine(config, tmp_path), item, tx, parties, path, document


def run(example):
    engine, item, tx, parties, _, _ = example
    return engine.evaluate(item, tx, parties)


def policy(config, export):
    return PolicyEngine(config['policy']).decide(export, {'risk_score': .1, 'confidence': .9},
                                                {'decision': {'risk_score': .1, 'confidence_score': .9}})


def test_complete_demo_remains_approved(example, config):
    result = run(example)
    assert result['decision'] == 'APPROVED'
    assert result['restricted_parties']['supplier']['status'] == 'CLEAR'
    assert result['screening_evidence']['sha256']
    assert result['screening_evidence']['freshness'] == 'NOT_VALIDATED_DEMONSTRATION_DATA'
    assert result['demonstration_only'] is True and result['legal_authority'] is False
    assert policy(config, result)['decision'] == 'APPROVED'


@pytest.mark.parametrize('kind', ['missing', 'unreadable', 'malformed', 'nonobject', 'empty',
                                  'bad_record', 'bad_alias', 'missing_source', 'missing_schema',
                                  'unknown_schema', 'unknown_source', 'invalid_bytes'])
def test_unavailable_screening_never_approves(example, config, monkeypatch, kind):
    path, document = example[4:]
    if kind == 'missing': path.unlink()
    elif kind == 'unreadable':
        original = Path.read_bytes
        def read(p):
            if p == path: raise PermissionError('test-only')
            return original(p)
        monkeypatch.setattr(Path, 'read_bytes', read)
    elif kind == 'malformed': path.write_text('{')
    elif kind == 'invalid_bytes': path.write_bytes(b'\xff')
    else:
        if kind == 'nonobject': document = []
        elif kind == 'empty': document['results'] = []
        elif kind == 'bad_record': document['results'] = [None]
        elif kind == 'bad_alias': document['results'][0]['aliases'] = [None]
        elif kind == 'missing_source': document.pop('source')
        elif kind == 'missing_schema': document.pop('schema_version')
        elif kind == 'unknown_schema': document['schema_version'] = '999'
        elif kind == 'unknown_source': document['source'] = 'unapproved-live-source'
        path.write_text(json.dumps(document))
    result = run(example)
    assert result['decision'] == 'HOLD'
    assert result['screening_evidence']['status'] == 'UNAVAILABLE'
    assert result['restricted_party']['status'] != 'CLEAR'
    assert policy(config, result)['decision'] == 'HOLD'


@pytest.mark.parametrize('role', ['supplier', 'end_user'])
def test_possible_match_from_either_party_requires_review(example, config, role):
    # Broad test thresholds isolate aggregation behavior from threshold tuning.
    config['restricted_parties'].update(deny_threshold=100, review_threshold=1)
    example[3][role]['name'] = 'DEMO'
    result = run(example)
    assert result['restricted_parties'][role]['status'] == 'POSSIBLE_MATCH'
    assert result['restricted_party']['status'] == 'POSSIBLE_MATCH'
    assert result['decision'] == 'MANUAL_REVIEW'
    assert policy(config, result)['decision'] == 'MANUAL_REVIEW'


@pytest.mark.parametrize('role', ['supplier', 'end_user'])
def test_exact_match_overrides_missing_other_party(example, config, role):
    example[3][role]['name'] = 'DDSE'
    example[3]['end_user' if role == 'supplier' else 'supplier']['name'] = ''
    result = run(example)
    assert result['decision'] == 'DENIED'
    assert result['missing_evidence']
    assert policy(config, result)['decision'] == 'DENIED'


@pytest.mark.parametrize('section,key', [('item', 'eccn'), ('item', 'subject_to_ear'),
    ('item', 'defense_related'), ('item', 'specially_designed_for_military'),
    ('tx', 'destination_country'), ('tx', 'end_use'), ('tx', 'end_user_type'),
    ('tx', 'technical_data_transfer'), ('parties', 'end_user'), ('parties', 'supplier')])
def test_missing_evidence_holds(example, config, section, key):
    example[{'item': 1, 'tx': 2, 'parties': 3}[section]].pop(key)
    result = run(example)
    assert result['decision'] == 'HOLD'
    assert result['missing_evidence']
    assert policy(config, result)['decision'] == 'HOLD'


@pytest.mark.parametrize('change,expected', [({'eccn': 'garbage'}, 'MANUAL_REVIEW'),
    ({'eccn': '3A001'}, 'LICENSE_REQUIRED'), ({'usml_category': 'XI'}, 'LICENSE_REQUIRED'),
    ({'subject_to_ear': False}, 'MANUAL_REVIEW'), ({'defense_related': True}, 'MANUAL_REVIEW')])
def test_classification_states(example, config, change, expected):
    example[1].update(change)
    assert policy(config, run(example))['decision'] == expected


@pytest.mark.parametrize('change,expected', [({'technical_data_transfer': True}, 'MANUAL_REVIEW'),
    ({'destination_country': 'IR'}, 'LICENSE_REQUIRED'), ({'end_use': 'nuclear weapon'}, 'DENIED')])
def test_transaction_states(example, config, change, expected):
    example[2].update(change)
    assert policy(config, run(example))['decision'] == expected


@pytest.mark.parametrize('decision', [None, '', 'UNRECOGNIZED', 'HOLD', [], {}, 42])
def test_unknown_export_state_holds(config, decision):
    assert policy(config, {'decision': decision, 'confidence': .9})['decision'] == 'HOLD'


def test_explicit_approval_evidence_required(config):
    assert policy(config, {'decision': 'APPROVED', 'confidence': 1})['decision'] == 'HOLD'


@pytest.mark.parametrize('value', [True, '0.1', float('nan'), float('inf'), -0.01, 1.01, 10**400, None])
@pytest.mark.parametrize('target', ['ai_risk', 'ai_confidence', 'supplier_risk', 'supplier_confidence', 'export_confidence'])
def test_policy_rejects_invalid_scores(config, value, target):
    export = {'decision': 'APPROVED', 'confidence': .9, 'approval_evidence_complete': True}
    supplier = {'risk_score': .1, 'confidence': .9}
    ai = {'risk_score': .1, 'confidence_score': .9}
    obj, key = {'ai_risk': (ai, 'risk_score'), 'ai_confidence': (ai, 'confidence_score'),
                'supplier_risk': (supplier, 'risk_score'), 'supplier_confidence': (supplier, 'confidence'),
                'export_confidence': (export, 'confidence')}[target]
    obj[key] = value
    with pytest.raises(ComplianceValidationError): PolicyEngine(config['policy']).decide(export, supplier, ai)


def test_missing_policy_scores_hold(config):
    assert PolicyEngine(config['policy']).decide({'decision': 'APPROVED'}, {}, {})['decision'] == 'HOLD'


@pytest.mark.parametrize('supplier_risk,ai_risk,confidence,expected', [(.8, .1, .9, 'HOLD'),
    (.1, .9, .9, 'DENIED'), (.1, .1, .2, 'MANUAL_REVIEW')])
def test_risk_gates_preserved(config, supplier_risk, ai_risk, confidence, expected):
    result = PolicyEngine(config['policy']).decide(
        {'decision': 'APPROVED', 'confidence': .9, 'approval_evidence_complete': True},
        {'risk_score': supplier_risk, 'confidence': .9}, {'risk_score': ai_risk, 'confidence_score': confidence})
    assert result['decision'] == expected


@pytest.mark.parametrize('decision', ['HOLD', 'MANUAL_REVIEW', 'LICENSE_REQUIRED', 'UNKNOWN', None])
def test_deployment_preserves_review_states(decision):
    compliance = {'decision': {'decision': decision}} if decision is not None else {}
    result = IntegratedPipelineService._deployment_decision(compliance, {'passed': True}, {'passed': True}, {'passed': True})
    assert result['decision'] == 'DO_NOT_DEPLOY_PENDING_REVIEW'


@pytest.mark.parametrize('fabric_ok,ethereum_ok', [(False, False), (True, False), (False, True), (True, True)])
def test_approval_requires_both_ledgers(fabric_ok, ethereum_ok):
    compliance = {'decision': {'decision': 'APPROVED'}, 'blockchain': {
        'fabric': {'committed': fabric_ok, 'validation_code': 'VALID'}, 'ethereum': {'confirmed': ethereum_ok}}}
    blockchain = IntegratedPipelineService._verify_blockchain(compliance, required=True)
    result = IntegratedPipelineService._deployment_decision(compliance, {'passed': True}, {'passed': True}, blockchain)
    assert result['decision'] == ('DEPLOY' if fabric_ok and ethereum_ok else 'HOLD_PENDING_BLOCKCHAIN_RECOVERY')


@pytest.mark.parametrize('blockchain', [None, {}, {'fabric': {'committed': True, 'validation_code': 'INVALID'},
                                               'ethereum': {'confirmed': True}}])
def test_absent_or_invalid_ledger_holds(blockchain):
    assert IntegratedPipelineService._verify_blockchain({'blockchain': blockchain}, required=True)['passed'] is False


@pytest.mark.parametrize('decision,status', [('APPROVED', 'PASSED'), ('DENIED', 'FAILED'), ('HOLD', 'HOLD'),
                                           ('MANUAL_REVIEW', 'HOLD'), ('UNKNOWN', 'HOLD')])
def test_compliance_stage_execution_is_not_approval(decision, status):
    service = object.__new__(IntegratedPipelineService)
    service._save = Mock(); service._publish = Mock()
    run_record = {'run_id': 'test', 'scan_id': 'test', 'stages': []}
    service._execute_stage(run_record, 'COMPLIANCE', lambda: {'decision': {'decision': decision}}, mandatory=True)
    stage = run_record['stages'][0]
    assert stage['status'] == status
    assert stage['execution_status'] == 'COMPLETED'
    assert stage['approval_granted'] is (decision == 'APPROVED')


@pytest.mark.parametrize('field,value', [('anchor_to_blockchain', 'false'), ('item', []), ('transaction', None),
                                      ('parties', []), ('supplier', None), ('ai', {'decision': []})])
def test_request_shape_validation(field, value):
    payload = {'scan_id': 'test', field: value}
    with pytest.raises(ComplianceValidationError): validate_request(payload)


@pytest.mark.parametrize('decision', ['HOLD', 'MANUAL_REVIEW', 'LICENSE_REQUIRED', 'UNKNOWN'])
def test_run_completion_keeps_review_out_of_quarantine(tmp_path, decision):
    source = tmp_path / 'synthetic.json'
    source.write_text(json.dumps({'chip_id': 'isolated-test'}))
    service = object.__new__(IntegratedPipelineService)
    service.project_root = tmp_path
    service._find_by_source_hash = Mock(return_value=None)
    service._save = Mock(); service._publish = Mock()
    service._ingest = Mock(return_value={'scan_id': 'test'})
    service._run_puf = Mock(return_value={'passed': True})
    service._run_hardware = Mock(return_value={'passed': True})
    service._run_ai = Mock(return_value={'passed': True})
    service._run_compliance = Mock(return_value={'decision': {'decision': decision}})
    service._update_dashboard = Mock(return_value={'passed': True})
    result = service.run_file(source)['run']
    assert result['status'] == 'MANUAL_REVIEW'
    assert result['deployment_decision'] == 'DO_NOT_DEPLOY_PENDING_REVIEW'
    assert result['quarantined'] is False


@pytest.mark.parametrize('failed_stage', ['hardware', 'ai'])
def test_security_failure_still_quarantines(failed_stage):
    hardware, ai = {'passed': True}, {'passed': True}
    (hardware if failed_stage == 'hardware' else ai)['passed'] = False
    result = IntegratedPipelineService._deployment_decision(
        {'decision': {'decision': 'APPROVED'}}, hardware, ai, {'passed': True})
    assert result['decision'] == 'DENIED_AND_QUARANTINED'


def test_demonstration_deny_match_preserves_rejection():
    result = IntegratedPipelineService._deployment_decision({'decision': {'decision': 'DENIED',
        'export_control': {'restricted_party': {'status': 'MATCH', 'details': {'matched': {'name': 'TEST'}}}}}},
        {'passed': True}, {'passed': True}, {'passed': True})
    assert result['decision'] == 'REJECTED_PERMANENTLY'
