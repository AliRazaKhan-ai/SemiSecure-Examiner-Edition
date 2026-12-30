"""Execute the actual dashboard JavaScript in Node with a minimal DOM stub."""
import json
from pathlib import Path
import subprocess

import pytest

SCRIPT=Path('app/dashboard/static/js/dashboard.js')


def evaluate(expression):
    program='''const fs=require('fs'),vm=require('vm');
const context={window:{SemiSecure:{APIClient:class {}},addEventListener(){}},
document:{body:{dataset:{}},addEventListener(){}}};
vm.createContext(context);vm.runInContext(fs.readFileSync(process.argv[1],'utf8'),context);
const view=context.window.SemiSecure.scanView;
console.log(JSON.stringify('''+expression+'''));
'''
    result=subprocess.run(['node','-e',program,str(SCRIPT)],capture_output=True,text=True,check=True,timeout=15)
    return json.loads(result.stdout)


@pytest.mark.parametrize('expected',['DEPLOY','REJECTED_PERMANENTLY','HOLD'])
def test_expected_metadata_never_becomes_observed_decision(expected):
    scan={'status':'RECEIVED'}
    events=[{'event_type':'scan.accepted','payload':{'metadata':{'expected_results':{'deployment_decision':expected}}}}]
    result=evaluate(f'view.deriveScan({json.dumps(scan)},{json.dumps(events)})')
    assert result['deployment_decision'] is None
    assert result['status']=='RECEIVED'


@pytest.mark.parametrize('status',['RUNNING','APPROVED','COMPLETED'])
def test_compliance_approval_does_not_authorize_deployment(status):
    scan={'status':status,'compliance':{'decision':{'decision':'APPROVED','deployment_recommendation':'DEPLOY'}}}
    result=evaluate(f'view.deriveScan({json.dumps(scan)})')
    assert result['deployment_decision'] is None
    assert result['status']!='APPROVED'


@pytest.mark.parametrize('decision,status',[
    ('DEPLOY','APPROVED'),('HOLD_PENDING_BLOCKCHAIN_RECOVERY','INFRASTRUCTURE_HOLD'),
    ('DO_NOT_DEPLOY_PENDING_REVIEW','MANUAL_REVIEW'),('REJECTED_PERMANENTLY','REJECTED'),
    ('DENIED_AND_QUARANTINED','QUARANTINED')])
def test_actual_decisions_keep_their_meaning(decision,status):
    scan={'deployment_decision':decision,'status':'COMPLETED'}
    assert evaluate(f'view.statusOf({json.dumps(scan)})')==status


def test_new_run_cannot_inherit_stale_approval():
    snapshot={'status':'APPROVED','deployment_decision':'DEPLOY','latest_payload':{'deployment_decision':'DEPLOY'}}
    run={'status':'RUNNING','deployment_decision':None,'scenario':'GOOD_CHIP','stages':[]}
    merged=f'view.mergeIntegratedRun({json.dumps(snapshot)},{json.dumps(run)})'
    assert evaluate(f'view.observedDeploymentDecision({merged})') is None
    assert evaluate(f'view.statusOf({merged})')=='RUNNING'
    assert evaluate(f'{merged}.ai_classification') is None
