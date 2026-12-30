"""Narrow API/service tests. No production app factory, reports or ledgers."""

import copy
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import app
import pytest
from flask import Flask, g

from app.api.routes.compliance import bp
from app.compliance.service import ComplianceService
from app.compliance.validation import ComplianceValidationError, SUPPLIER_SCORES
from app.integration.service import IntegratedPipelineService, IntegrationError


@pytest.fixture
def setup(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    root = Path(app.__file__).resolve().parents[1]
    config = json.loads((root / 'configs/application/compliance.json').read_text())['compliance']
    config['restricted_parties']['path'] = 'csl.json'
    (tmp_path/'csl.json').write_text(json.dumps({'schema_version': '1.0',
        'source': 'development-fixture-not-live-CSL', 'results': [
            {'name': 'DDSE', 'source_list': 'DEMO', 'action': 'DENY', 'aliases': []}]}))
    reporter = Mock()
    reporter.generate.return_value = {'report_hash': 'test-only-report', 'government_audit_hash': 'test-only-audit'}
    monkeypatch.setattr('app.compliance.service.ComplianceReportGenerator', Mock(return_value=reporter))
    events = Mock()
    events.snapshot.return_value = {'chip_id': 'test-chip', 'ai': {'risk_score': .1, 'confidence_score': .9}}
    events.append.return_value = SimpleNamespace(evidence_hashes={}, event_hash='test-only-event')
    blockchain, publisher = Mock(), Mock()
    blockchain.record_scan.return_value = {'test_only': True}
    service = ComplianceService(tmp_path, config, events, publisher, blockchain)
    application = Flask('isolated-compliance-test')
    application.config['TESTING'] = True
    application.extensions['semisecure.compliance_service'] = service
    application.before_request(lambda: setattr(g, 'correlation_id', 'test-correlation'))
    application.register_blueprint(bp)
    payload = {'scan_id': 'test-scan', 'item': {'eccn': 'EAR99', 'subject_to_ear': True,
        'defense_related': False, 'specially_designed_for_military': False},
        'transaction': {'destination_country': 'DE', 'end_use': 'civil', 'end_user_type': 'commercial',
                        'technical_data_transfer': False},
        'parties': {'end_user': {'name': 'ZZZZZ'}, 'supplier': {'name': 'YYYYY'}},
        'supplier': {'supplier_id': 'test-supplier', 'name': 'YYYYY', 'country': 'DE',
                     **{key: .1 for key in SUPPLIER_SCORES}},
        'ai': {'decision': {'risk_score': .1, 'confidence_score': .9}}, 'anchor_to_blockchain': True}
    return service, application, payload, events, reporter, blockchain, publisher


def assert_no_writes(setup):
    service, _, _, events, reporter, blockchain, publisher = setup
    events.append.assert_not_called(); reporter.generate.assert_not_called()
    blockchain.record_scan.assert_not_called(); publisher.publish_record.assert_not_called()
    assert not (service.root / service.c['decision_root']).exists()


@pytest.mark.parametrize('case', ['null', 'array', 'missing_scan', 'path_scan', 'long_scan', 'item_array',
    'parties_array', 'supplier_null', 'ai_array', 'boolean_string', 'anchor_string', 'tags_string',
    'name_number', 'country_long', 'risk_string', 'risk_nan', 'risk_inf', 'risk_negative', 'risk_high', 'risk_boolean'])
def test_api_and_service_reject_before_writes(setup, case):
    service, application, payload, *_ = setup
    if case == 'null': payload = None
    elif case == 'array': payload = []
    elif case == 'missing_scan': payload.pop('scan_id')
    elif case == 'path_scan': payload['scan_id'] = '../escape'
    elif case == 'long_scan': payload['scan_id'] = 'a'*129
    elif case == 'item_array': payload['item'] = []
    elif case == 'parties_array': payload['parties'] = []
    elif case == 'supplier_null': payload['supplier'] = None
    elif case == 'ai_array': payload['ai'] = []
    elif case == 'boolean_string': payload['item']['specially_designed_for_military'] = 'false'
    elif case == 'anchor_string': payload['anchor_to_blockchain'] = 'false'
    elif case == 'tags_string': payload['item']['tags'] = 'civil'
    elif case == 'name_number': payload['parties']['end_user']['name'] = 17
    elif case == 'country_long': payload['transaction']['destination_country'] = 'Germany'
    else:
        payload['supplier']['certificate_risk'] = {'risk_string': '0.1', 'risk_nan': float('nan'),
            'risk_inf': float('inf'), 'risk_negative': -.1, 'risk_high': 1.1, 'risk_boolean': True}[case]
    with pytest.raises(ComplianceValidationError): service.evaluate(payload, 'test')
    response = application.test_client().post('/api/v1/compliance/evaluate', data=json.dumps(payload), content_type='application/json')
    assert response.status_code == 400
    assert response.json['error']['code'] == 'invalid_compliance_request'
    assert_no_writes(setup)


@pytest.mark.parametrize('body,content_type', [('{', 'application/json'), ('{}', 'text/plain')])
def test_malformed_json_response(setup, body, content_type):
    response = setup[1].test_client().post('/api/v1/compliance/evaluate', data=body, content_type=content_type)
    assert response.status_code == 400
    assert response.json['error']['code'] == 'invalid_compliance_request'
    assert_no_writes(setup)


@pytest.mark.parametrize('missing', [None, 'ai', 'supplier_factor', 'supplier_name', 'party', 'destination', 'classification'])
def test_valid_and_incomplete_service_api_parity(setup, missing):
    service, application, payload, events, reporter, blockchain, publisher = setup
    if missing == 'ai': payload['ai'] = {}
    elif missing == 'supplier_factor': payload['supplier'].pop('certificate_risk')
    elif missing == 'supplier_name': payload['supplier']['name'] = 'unscreened name'
    elif missing == 'party': payload['parties'].pop('supplier')
    elif missing == 'destination': payload['transaction'].pop('destination_country')
    elif missing == 'classification': payload['item'].pop('eccn')
    direct = service.evaluate(payload, 'test')['decision']
    response = application.test_client().post('/api/v1/compliance/evaluate', json=payload)
    assert response.status_code == 201
    # Finding.reasons is a tuple in Python and an array on the JSON wire.
    assert response.json['data']['decision'] == json.loads(json.dumps(direct))
    assert direct['decision'] == ('APPROVED' if missing is None else 'HOLD')
    assert direct['demonstration_only'] is True
    assert direct['legal_authority'] is False
    assert reporter.generate.call_count == 2
    assert blockchain.record_scan.call_count == 2  # fake adapter only


def test_stored_ai_is_validated_before_any_write(setup):
    service, _, payload, events, *_ = setup
    payload.pop('ai')
    events.snapshot.return_value['ai'] = {'risk_score': '0.1', 'confidence_score': .9}
    with pytest.raises(ComplianceValidationError): service.evaluate(payload, 'test')
    assert_no_writes(setup)


def test_stored_valid_ai_and_explicit_no_anchor(setup):
    service, _, payload, _, _, blockchain, _ = setup
    payload.pop('ai'); payload['anchor_to_blockchain'] = False
    assert service.evaluate(payload, 'test')['decision']['decision'] == 'APPROVED'
    blockchain.record_scan.assert_not_called()


def test_integrated_adapter_does_not_coerce_invalid_booleans(setup):
    service, application, payload, *_ = setup
    integrated = object.__new__(IntegratedPipelineService)
    integrated.app = application
    compliance = {**payload['item'], **payload['transaction'], 'end_user_name': 'ZZZZZ'}
    compliance['specially_designed_for_military'] = 'false'
    with pytest.raises(IntegrationError, match='compliance evaluation'):
        integrated._run_compliance({'compliance': compliance, 'supplier': payload['supplier']}, 'test-scan',
                                   {'classification': 'CLEAN', 'risk_score': .1, 'confidence': .9})
    assert_no_writes(setup)


@pytest.mark.parametrize('missing', [False, True])
def test_integrated_adapter_uses_same_complete_or_missing_contract(setup, missing):
    service, application, payload, *_ = setup
    integrated = object.__new__(IntegratedPipelineService)
    integrated.app = application
    compliance = {**payload['item'], **payload['transaction'], 'end_user_name': 'ZZZZZ'}
    if missing: compliance.pop('end_user_name')
    result = integrated._run_compliance({'compliance': compliance, 'supplier': payload['supplier']}, 'test-scan',
                                       {'classification': 'CLEAN', 'risk_score': .1, 'confidence': .9})
    assert result['decision']['decision'] == ('HOLD' if missing else 'APPROVED')
