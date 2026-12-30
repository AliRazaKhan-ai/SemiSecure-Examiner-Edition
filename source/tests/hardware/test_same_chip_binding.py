"""Fresh simulated PUF/HMAC attestations, real twin repository, fake EDA stages.

This verifies software identity binding, not physical hardware or vendor trust.
"""
import copy
import hashlib
import hmac
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flask import Flask

from app.hardware.common import canonical_json
from app.hardware.identity import AuthenticatedChipIdentity
from app.hardware.integration import HardwareSecurityPipeline
from app.hardware.digital_twin.repository import DigitalTwinRepository
from app.hardware.digital_twin.service import DigitalTwinService
from app.hardware.opentitan.adapter import OpenTitanAdapter
from app.hardware.opentitan.attestation import OpenTitanAttestationVerifier
from app.hardware.opentitan.schemas import OpenTitanEvidence
from app.hardware.puf.adapter import PUFAdapter
from app.integration.service import IntegratedPipelineService, IntegrationError
from app.integration.adapters import run_hardware_pipeline, AdapterError
from tests.puf_test_config import compact_puf_config

CHIP='CHIP-GENUINE-001'
OTHER='CHIP-OTHER-002'
KEY=b'isolated-attestation-test-key-000000'
FW='1'*64


def sign(device=CHIP, *, counter=1, timestamp=None):
    evidence=OpenTitanEvidence(device,'PROD','ROM_EXT','2'*64,FW,'3'*64,counter,
                              'ab'*16,'',(),timestamp or datetime.now(UTC).isoformat())
    payload=evidence.to_dict();payload.pop('signature')
    return replace(evidence,signature=hmac.new(KEY,canonical_json(payload),hashlib.sha256).hexdigest())


def serial(value):
    return SimpleNamespace(to_dict=lambda:copy.deepcopy(value))


@pytest.fixture
def rig(tmp_path):
    # Real project simulator, enrollment and verifier; all state is temporary.
    puf=PUFAdapter(config=compact_puf_config(),
                   master_secret=b'production-test-master-secret-000000000000000000000000',project_root=tmp_path)
    profile=puf.enroll_device(CHIP)
    challenge=puf.issue_challenge(CHIP)
    response=puf.simulate_response(CHIP,challenge)
    app=Flask(__name__)
    service=IntegratedPipelineService(app=app,project_root=tmp_path)
    service._puf_adapter=lambda:puf
    simulation={'chip_id':CHIP,'hardware_security':{'puf':{'challenge':challenge.to_dict(),'response':response.to_dict()}}}
    replay=tmp_path/'replay.json'
    verifier=OpenTitanAttestationVerifier(trusted_firmware_digests={FW},verification_key=KEY,
        allowed_lifecycle_states={'PROD'},replay_state_path=replay)
    ot=tmp_path/'attestation.json';ot.write_text(json.dumps(sign().to_dict()))
    artifact=tmp_path/'artifact.txt';artifact.write_text('explicit fake EDA test input')
    twins=DigitalTwinService(DigitalTwinRepository(tmp_path/'twins'))
    twin=twins.create(twin_id='twin-test',chip_id=CHIP,manufacturer='TEST',supplier_id='TEST',
        lot_id='TEST',serial_number='TEST',puf_identity_hash=profile.identity_hash,
        rtl_digest='4'*64,netlist_digest='5'*64,firmware_digest=FW,sbom_digest='6'*64,
        lifecycle_state='PROD',custody_hashes=())
    hw=object.__new__(HardwareSecurityPipeline)
    hw.root=tmp_path;hw._record=Mock();hw.opentitan=OpenTitanAdapter(verifier);hw.twins=twins
    hw.chipwhisperer=Mock();hw.chipwhisperer.analyse_files.return_value=serial({'passed':True})
    hw._yosys_stage=Mock(return_value={'passed':True,'rtl_digest':'4'*64,'netlist_digest':'5'*64})
    hw.verilator=Mock();hw.verilator.simulate.return_value=serial({'passed':True})
    hw.sbom=Mock();hw.sbom.generate.return_value=serial({'passed':True,'document_digest':'6'*64})
    app.extensions['semisecure.hardware_pipeline']=hw
    manifest={k:str(artifact) for k in ('side_channel_trace','side_channel_reference','ai_em_trace','ai_timing_trace','rtl_file','testbench_file')}
    manifest.update(opentitan_evidence=str(ot),top_module='test',verilator_top_module='test',
                    sbom_artifacts=[str(artifact)],puf_identity_hash=profile.identity_hash,twin_id=twin.twin_id)
    simulation['hardware_manifest']=manifest
    return SimpleNamespace(service=service,hw=hw,puf=puf,profile=profile,simulation=simulation,
                           manifest=manifest,ot=ot,verifier=verifier,replay=replay,twin=twin,root=tmp_path)


def authenticate(rig):
    result=rig.service._run_puf(rig.simulation)
    assert result['passed'] is True
    return result


def run_hardware(rig,result):
    return rig.service._run_hardware(rig.simulation,'test-scan','test-correlation',result)


def test_fresh_matching_evidence_binds_all_three_identities(rig):
    puf=authenticate(rig)
    output=run_hardware(rig,puf)
    assert output['passed'] is True
    stages=output['service_output']['results']
    identity=stages['identity_binding']['authenticated_identity']
    assert identity['device_id']==stages['opentitan']['device_id']==CHIP
    assert identity['identity_hash']==puf['details']['identity_hash']==rig.profile.identity_hash
    assert identity['challenge_id']==puf['details']['challenge_id']
    assert stages['digital_twin']['passed'] is True
    assert rig.replay.exists()


@pytest.mark.parametrize('damage',['device','manifest','twin_device','twin_puf','missing_twin'])
def test_binding_mismatch_stops_before_attestation_or_analysis(rig,damage):
    puf=authenticate(rig)
    if damage=='device':puf['details']['device_id']=OTHER
    if damage=='manifest':rig.manifest['puf_identity_hash']='f'*64
    if damage=='twin_device':rig.hw.twins.repository.save(replace(rig.twin,chip_id=OTHER),replace=True)
    if damage=='twin_puf':rig.hw.twins.repository.save(replace(rig.twin,puf_identity_hash='f'*64),replace=True)
    if damage=='missing_twin':rig.manifest['twin_id']='not-registered'
    if damage=='device':
        with pytest.raises(IntegrationError,match='does not match'):run_hardware(rig,puf)
    else:
        output=run_hardware(rig,puf)
        assert output['passed'] is False
        assert output['service_output']['failed_stage']=='identity_binding'
    assert not rig.replay.exists()
    rig.hw.chipwhisperer.analyse_files.assert_not_called()
    rig.hw._yosys_stage.assert_not_called()


def test_valid_other_device_attestation_rejected_without_consuming_counter(rig):
    puf=authenticate(rig)
    rig.ot.write_text(json.dumps(sign(OTHER).to_dict()))
    output=run_hardware(rig,puf)
    assert not output['passed']
    result=output['service_output']['results']['opentitan']
    assert result['device_id']==OTHER
    assert 'ATTESTATION_DEVICE_MISMATCH' in result['reasons']
    assert not rig.replay.exists()
    rig.hw.chipwhisperer.analyse_files.assert_not_called()
    # Same valid envelope remains usable for its rightful device.
    assert rig.hw.opentitan.verify_file(rig.ot,expected_device_id=OTHER).passed


@pytest.mark.parametrize('damage',['passed','source','accepted','status','hash','challenge','missing'])
def test_unverified_context_cannot_be_replaced_by_manifest(rig,damage):
    puf=authenticate(rig)
    if damage=='passed':puf['passed']='true'
    if damage=='source':puf['verification_source']='SIMULATION_FIXTURE_GATE'
    if damage=='accepted':puf['details']['accepted']='true'
    if damage=='status':puf['details']['status']='REJECTED'
    if damage=='hash':puf['details']['identity_hash']='not-a-hash'
    if damage=='challenge':puf['details']['challenge_id']=''
    if damage=='missing':puf=None
    with pytest.raises(IntegrationError):run_hardware(rig,puf)
    assert not rig.replay.exists()
    rig.hw.chipwhisperer.analyse_files.assert_not_called()


def test_direct_hardware_call_without_authenticated_context_fails(rig):
    output=rig.hw.run(scan_id='test',chip_id=CHIP,correlation_id='test',manifest=rig.manifest)
    assert not output.passed and output.failed_stage=='identity_binding'
    assert not rig.replay.exists()


def test_final_twin_check_cannot_omit_identity_even_if_config_does(rig):
    puf=authenticate(rig)
    rig.hw.twins.required_match_fields=('firmware_digest',)
    def alter_twin(manifest):
        rig.hw.twins.repository.save(replace(rig.twin,chip_id=OTHER,puf_identity_hash='f'*64),replace=True)
        return {'passed':True,'rtl_digest':'4'*64,'netlist_digest':'5'*64}
    rig.hw._yosys_stage.side_effect=alter_twin
    output=run_hardware(rig,puf)
    assert output['passed'] is False
    results=output['service_output']['results']
    assert results['identity_binding']['passed'] is True
    assert results['digital_twin']['passed'] is False
    assert set(results['digital_twin']['reasons'])=={'CHIP_ID_MISMATCH','PUF_IDENTITY_HASH_MISMATCH'}


@pytest.mark.parametrize('damage',['tampered_id','expired','bad_signature','replay'])
def test_attestation_security_controls_remain_active(rig,damage):
    puf=authenticate(rig)
    evidence=sign()
    if damage=='tampered_id':evidence=replace(sign(OTHER),device_id=CHIP)
    if damage=='expired':evidence=sign(timestamp=(datetime.now(UTC)-timedelta(hours=1)).isoformat())
    if damage=='bad_signature':evidence=replace(evidence,signature='0'*64)
    rig.ot.write_text(json.dumps(evidence.to_dict()))
    if damage=='replay':assert rig.hw.opentitan.verify_file(rig.ot,expected_device_id=CHIP).passed
    assert run_hardware(rig,puf)['passed'] is False
    rig.hw.chipwhisperer.analyse_files.assert_not_called()


@pytest.mark.parametrize('other_attestation',[False,True])
def test_real_integrated_run_propagates_fresh_puf_result(rig,other_attestation):
    if other_attestation:rig.ot.write_text(json.dumps(sign(OTHER).to_dict()))
    source=rig.root/'chip.json';source.write_text(json.dumps(rig.simulation))
    service=rig.service
    service._ingest=Mock(return_value={'scan_id':'bound-run'})
    service._publish=Mock()
    # Deliberately stop at AI; no ledger/compliance services are touched.
    service._run_ai=Mock(return_value={'passed':False})
    service._run_compliance=Mock(side_effect=AssertionError('must not write to a ledger'))
    run=service.run_file(source,force=True)['run']
    puf_stage=next(s for s in run['stages'] if s['stage']=='PUF_AUTHENTICATION')
    assert puf_stage['result']['details']['accepted'] is True
    assert run['execution_contract']==service.EXECUTION_CONTRACT
    assert run['deployment_decision']!='DEPLOY'
    if other_attestation:
        assert run['stopped_stage']=='HARDWARE_SECURITY'
        service._run_ai.assert_not_called()
    else:
        assert run['hardware']['passed'] is True
        identity=run['hardware']['service_output']['results']['identity_binding']['authenticated_identity']
        assert identity['challenge_id']==puf_stage['result']['details']['challenge_id']
        service._run_ai.assert_called_once()
    service._run_compliance.assert_not_called()


def test_measured_puf_preserves_adverse_declaration(rig):
    rig.simulation['hardware_security']['puf']['authentication_expected'] = False
    result = rig.service._run_puf(rig.simulation)
    assert result['verification_source'] == 'VERIFIED_PUF_STAGE'
    assert result['details']['accepted'] is True
    assert result['passed'] is False
    assert result['deployment_decision'] == 'HOLD_FOR_RETEST_OR_REJECT'
    assert 'DECLARED_PUF_INSTABILITY_REQUIRES_REVIEW' in result['reasons']

@pytest.mark.parametrize('damage', ['missing', 'digest', 'malformed'])
def test_invalid_envelope_cannot_pass(rig, damage):
    envelope = rig.simulation['hardware_security']['puf']
    if damage == 'missing':
        del envelope['response']
    elif damage == 'digest':
        envelope['response']['response_digest'] = '0'*64
    else:
        envelope['response'] = {}
    result = rig.service._run_puf(rig.simulation)
    assert not result['passed']
    assert result['deployment_decision'] == 'HOLD_FOR_RETEST_OR_REJECT'

def test_minted_noise_is_verified_with_fixed_profile(rig):
    from scripts.demo.mint_hardware_evidence import response_for_fixture
    # Three predetermined fresh challenges; every result must be retained by pytest.
    for _ in range(3):
        challenge = rig.puf.issue_challenge(CHIP)
        response, evidence = response_for_fixture(rig.puf, CHIP, challenge, 'chip_03_puf_unstable.json')
        rig.simulation['hardware_security']['puf'] = {
            'challenge': challenge.to_dict(), 'response': response.to_dict(),
            'authentication_expected': False}
        result = rig.service._run_puf(rig.simulation)
        assert evidence['mode'] == 'SIMULATED_MEASUREMENT_NOISE_FAULT'
        assert result['verification_source'] == 'VERIFIED_PUF_STAGE'
        assert result['details']['accepted'] is False
        assert set(result['details']['reasons']) & {'LOW_RESPONSE_RELIABILITY','RESPONSE_MISMATCH','NOISE_SIGNATURE_MISMATCH'}
        assert result['deployment_decision'] == 'HOLD_FOR_RETEST_OR_REJECT'
