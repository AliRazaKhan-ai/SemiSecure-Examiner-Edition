"""Compare observed runs to a separately reviewed oracle. Never supplies decisions."""
from __future__ import annotations

import argparse
import hashlib
import json
import re
from pathlib import Path


def digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()).hexdigest()


def validate_oracle(oracle):
    if oracle.get('schema_version')!='1.0' or not isinstance(oracle.get('cases'),list) or not oracle['cases']:
        raise ValueError('unsupported or empty oracle')
    ids=set();files=set()
    for case in oracle['cases']:
        if not isinstance(case.get('chip_id'),str) or not case['chip_id'] or case['chip_id'] in ids:
            raise ValueError('missing/duplicate oracle chip ID')
        ids.add(case['chip_id'])
        if not isinstance(case.get('fixture'),str) or Path(case['fixture']).name!=case['fixture'] or case['fixture'] in files:
            raise ValueError('invalid/duplicate fixture')
        files.add(case['fixture'])
        if not re.fullmatch('[0-9a-f]{64}',case.get('source_sha256','')):
            raise ValueError('oracle must bind each exact reviewed input hash')
        expected=case.get('expected')
        if not isinstance(expected,dict) or not isinstance(expected.get('deployment_decision'),str) or not expected['deployment_decision']:
            raise ValueError('oracle requires explicit expected deployment decision')
        if set(expected)-{'deployment_decision','status','stopped_stage'}:
            raise ValueError('unsupported expected field')
        if not isinstance(case.get('rationale'),str) or not case['rationale'].strip():
            raise ValueError('case rationale is required')
    review=oracle.get('review',{})
    reviewed=(review.get('status')=='REVIEWED' and all(isinstance(review.get(k),str) and review[k].strip() for k in ('reviewer','source','reviewed_at'))
              and review.get('cases_sha256')==digest(oracle['cases']))
    return bool(reviewed)


def compare(oracle, observations):
    reviewed=validate_oracle(oracle)
    if not isinstance(observations,list):raise ValueError('observations must be a list')
    by_id={};extras=[];duplicate=set();expected_ids={case['chip_id'] for case in oracle['cases']}
    for observation in observations:
        if not isinstance(observation,dict):raise ValueError('observation must be an object')
        chip=observation.get('chip_id')
        if not isinstance(chip,str) or chip not in expected_ids:extras.append(chip);continue
        if chip in by_id:duplicate.add(chip)
        by_id[chip]=observation
    rows=[]
    for case in oracle['cases']:
        actual=by_id.get(case['chip_id']);issues=[]
        if actual is None:issues.append('MISSING_RESULT')
        elif case['chip_id'] in duplicate:issues.append('DUPLICATE_RESULT')
        else:
            if actual.get('source_sha256')!=case['source_sha256']:issues.append('INPUT_HASH_MISMATCH')
            if not actual.get('run_id'):issues.append('MISSING_RUN_ID')
            if not isinstance(actual.get('status'),str) or not actual['status']:issues.append('MISSING_STATUS')
            if actual.get('status') in ('MINT_FAILED','RUN_FAILED','ERROR','FAILED') or actual.get('execution_error'):
                issues.append('EXECUTION_ERROR')
            if actual.get('dependency_error') or actual.get('deployment_decision')=='HOLD_PENDING_BLOCKCHAIN_RECOVERY':
                issues.append('DEPENDENCY_BLOCKED')
            for field,value in case['expected'].items():
                if actual.get(field)!=value:issues.append('MISMATCH:'+field)
        rows.append({'chip_id':case['chip_id'],'expected':case['expected'],'observed':actual,
                     'comparison':'MATCH' if not issues else 'MISMATCH','issues':issues})
    passed=reviewed and not extras and all(not row['issues'] for row in rows)
    return {'schema_version':'1.0','oracle_sha256':digest(oracle),'review_verified':reviewed,
            'status':'PASS' if passed else 'NOT_VALIDATED' if not reviewed else 'FAIL',
            'case_count':len(rows),'matched_cases':sum(not row['issues'] for row in rows),'unexpected_results':extras,
            'results':rows,'limitation':'Review metadata is a declared external review record, not a cryptographic reviewer signature. A match verifies only the declared fields and hashes.'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--oracle',type=Path,required=True);parser.add_argument('--observations',type=Path,required=True);parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    result=compare(json.loads(args.oracle.read_text()),json.loads(args.observations.read_text()))
    args.output.parent.mkdir(parents=True,exist_ok=True)
    with args.output.open('x',encoding='utf-8') as stream:json.dump(result,stream,indent=2,allow_nan=False)
    print(json.dumps({'status':result['status'],'matched_cases':result['matched_cases'],'case_count':result['case_count']}))
    return 0 if result['status']=='PASS' else 2 if result['status']=='NOT_VALIDATED' else 1


if __name__=='__main__':raise SystemExit(main())
