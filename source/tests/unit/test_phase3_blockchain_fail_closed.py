"""Actual replay eligibility, including legacy and incomplete ledger records."""
import copy
from unittest.mock import Mock
import pytest
from app.integration.service import IntegratedPipelineService


def completed():
    return {'execution_contract':IntegratedPipelineService.EXECUTION_CONTRACT,
            'source_sha256':'a'*64,'status':'COMPLETED','deployment_decision':'DEPLOY',
            'compliance':{'decision':{'decision':'APPROVED'}},
            'stages':[{'stage':s,'status':'PASSED'} for s in IntegratedPipelineService.STAGE_ORDER],
            'blockchain':{'fabric':{'committed':True,'validation_code':'VALID'},'ethereum':{'confirmed':True}}}


def test_successful_contract_run_is_replayable():
    service=object.__new__(IntegratedPipelineService)
    run=completed();service.list_runs=Mock(return_value=[run])
    assert service._find_by_source_hash('a'*64)==run
    assert service._find_by_source_hash('b'*64) is None


@pytest.mark.parametrize('damage',['legacy','incomplete','compliance_hold','blockchain_error','fabric','ethereum','decision'])
def test_incomplete_or_legacy_run_cannot_supply_approval(damage):
    run=completed()
    if damage=='legacy':run.pop('execution_contract')
    if damage=='incomplete':run['stages']=[{'stage':'BLOCKCHAIN','status':'INFRASTRUCTURE_ERROR'}]
    if damage=='compliance_hold':run['compliance']['decision']['decision']='HOLD'
    if damage=='blockchain_error':run['compliance']['blockchain_error']='unavailable'
    if damage=='fabric':run['blockchain']['fabric']['validation_code']='INVALID'
    if damage=='ethereum':run['blockchain']['ethereum']['confirmed']=False
    if damage=='decision':run['deployment_decision']='DO_NOT_DEPLOY_PENDING_REVIEW'
    before=copy.deepcopy(run)
    service=object.__new__(IntegratedPipelineService);service.list_runs=Mock(return_value=[run])
    assert service._find_by_source_hash('a'*64) is None
    assert run==before
