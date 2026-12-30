"""Oracle tests use explicitly artificial review metadata and observations."""
import copy
import json
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from scripts.demo.oracle import compare, digest, validate_oracle


def fixtures():
    cases=[{'chip_id':str(i),'fixture':f'chip_{i}.json','source_sha256':'a'*64,
            'expected':{'deployment_decision':'DEPLOY'},'rationale':'test-only expectation'} for i in range(8)]
    oracle={'schema_version':'1.0','cases':cases,'review':{'status':'REVIEWED','reviewer':'test-double-reviewer',
        'source':'synthetic unit test, not real independent review','reviewed_at':'test-date','cases_sha256':digest(cases)}}
    observed=[{'chip_id':str(i),'source_sha256':'a'*64,'run_id':f'run-{i}','status':'COMPLETED','deployment_decision':'DEPLOY'} for i in range(8)]
    return oracle,observed


def test_complete_reviewed_match():
    oracle,observed=fixtures();assert compare(oracle,observed)['status']=='PASS'


@pytest.mark.parametrize('failure',['missing','duplicate','unexpected','hash','decision','run_id','execution','dependency'])
def test_each_failure_prevents_pass(failure):
    oracle,observed=fixtures()
    if failure=='missing':observed.pop()
    elif failure=='duplicate':observed.append(copy.deepcopy(observed[0]))
    elif failure=='unexpected':observed.append({'chip_id':'other'})
    elif failure=='hash':observed[0]['source_sha256']='b'*64
    elif failure=='decision':observed[0]['deployment_decision']='BLOCK'
    elif failure=='run_id':del observed[0]['run_id']
    elif failure=='execution':observed[0]['execution_error']='failed'
    elif failure=='dependency':observed[0]['dependency_error']='ledger missing'
    result=compare(oracle,observed);assert result['status']=='FAIL' and len(result['results'])==8


@pytest.mark.parametrize('field',['reviewer','source','reviewed_at','cases_sha256'])
def test_incomplete_review_is_never_pass(field):
    oracle,observed=fixtures();del oracle['review'][field]
    assert compare(oracle,observed)['status']=='NOT_VALIDATED'


def test_changed_expectations_invalidate_review_digest():
    oracle,observed=fixtures();oracle['cases'][0]['expected']['deployment_decision']='BLOCK'
    observed[0]['deployment_decision']='BLOCK'
    assert compare(oracle,observed)['status']=='NOT_VALIDATED'


def test_duplicate_or_empty_cases_rejected():
    oracle,_=fixtures();oracle['cases'].append(oracle['cases'][0])
    with pytest.raises(ValueError):validate_oracle(oracle)
    oracle['cases']=[]
    with pytest.raises(ValueError):validate_oracle(oracle)


def test_checked_in_eight_case_draft_is_unreviewed():
    from pathlib import Path
    root=Path(__file__).resolve().parents[2]
    oracle=json.loads((root/'configs/testing/eight_chip_oracle.draft.json').read_text())
    assert len(oracle['cases'])==8 and validate_oracle(oracle) is False
    result=compare(oracle,[])
    assert result['status']=='NOT_VALIDATED' and all(r['issues']==['MISSING_RESULT'] for r in result['results'])


def test_runner_without_oracle_cannot_claim_success(tmp_path,monkeypatch):
    from scripts.demo import run_integrated_demo as runner
    import app
    (tmp_path/'chip_01_good.json').write_text('{}')
    service=SimpleNamespace(run_file=Mock(return_value={'run':{'chip_id':'c','source_sha256':'a'*64,'run_id':'r','status':'COMPLETED','deployment_decision':'DEPLOY','stages':[]}}))
    monkeypatch.setattr(app,'create_app',lambda:SimpleNamespace(extensions={'semisecure.integrated_pipeline':service}))
    monkeypatch.setattr(runner,'CHIPS_DIR',tmp_path);monkeypatch.setattr(runner,'mint',lambda *a:True)
    monkeypatch.setattr(runner,'load_dotenv',lambda *a,**kw:None)
    output=tmp_path/'validation.json'
    monkeypatch.setattr(sys,'argv',['demo','--all','--validation-report',str(output)])
    assert runner.main()==2
    assert json.loads(output.read_text())['status']=='NOT_VALIDATED'
    assert service.run_file.call_args.kwargs=={'force':True}


def test_runner_compares_after_execution_and_preserves_mismatch(tmp_path,monkeypatch):
    from scripts.demo import run_integrated_demo as runner
    import app
    oracle,observed=fixtures()
    for case in oracle['cases']:(tmp_path/case['fixture']).write_text('{}')
    oracle_path=tmp_path/'oracle.json';oracle_path.write_text(json.dumps(oracle))
    def run_file(path,*,force):
        i=int(path.stem.split('_')[1]);run=dict(observed[i]);run['deployment_decision']='BLOCK';run['stages']=[];run['compliance']=None
        return {'run':run}
    service=SimpleNamespace(run_file=Mock(side_effect=run_file))
    monkeypatch.setattr(app,'create_app',lambda:SimpleNamespace(extensions={'semisecure.integrated_pipeline':service}))
    monkeypatch.setattr(runner,'CHIPS_DIR',tmp_path);monkeypatch.setattr(runner,'mint',lambda *a:True)
    monkeypatch.setattr(runner,'load_dotenv',lambda *a,**kw:None)
    output=tmp_path/'validation.json';monkeypatch.setattr(sys,'argv',['demo','--all','--oracle',str(oracle_path),'--validation-report',str(output)])
    assert runner.main()==1
    report=json.loads(output.read_text());assert report['matched_cases']==0 and report['case_count']==8
    assert all(call.kwargs=={'force':True} for call in service.run_file.call_args_list)
