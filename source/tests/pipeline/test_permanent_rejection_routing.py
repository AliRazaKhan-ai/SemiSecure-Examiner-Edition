"""Terminal rejection requires observed screening evidence, not a scenario name."""
import pytest
from app.integration.service import IntegratedPipelineService


@pytest.mark.parametrize('scenario',['COUNTERFEIT_CHIP','SANCTIONED_MANUFACTURER','FAKE_BLOCKCHAIN_PROVENANCE'])
def test_scenario_alone_is_not_rejection_evidence(scenario):
    result=IntegratedPipelineService._deployment_decision(
        {'scenario':scenario}, {'passed':True}, {'passed':True}, {'passed':True})
    assert result['decision']=='DO_NOT_DEPLOY_PENDING_REVIEW'


def test_actual_deny_match_requires_rejection():
    result=IntegratedPipelineService._deployment_decision(
        {'decision':{'decision':'DENIED','export_control':{'restricted_party':{'status':'MATCH'}}}},
        {'passed':True},{'passed':True},{'passed':False})
    assert result['decision']=='REJECTED_PERMANENTLY'
