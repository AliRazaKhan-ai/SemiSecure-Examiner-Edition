"""Offline examiner checks. Reads a stopped disposable lab only."""
import argparse
import hashlib
import json
import os
import runpy
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
STAGES = 'INGESTION PUF_AUTHENTICATION HARDWARE_SECURITY AI_ANALYSIS COMPLIANCE BLOCKCHAIN DASHBOARD DEPLOYMENT_DECISION'.split()
FAULTS = {'chipwhisperer':'SIDE_CHANNEL_ANOMALY','opentitan':'ATTESTATION_DEVICE_MISMATCH','digital_twin':'SBOM_DIGEST_MISMATCH'}

def require(ok, message):
    if not ok:
        raise ValueError(message)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def unique(items):
    obj = dict(items)
    require(len(obj)==len(items), 'duplicate JSON field')
    return obj

def read(path):
    require(path.resolve()==path and path.is_file(), 'missing or redirected file')
    return json.loads(path.read_bytes(), object_pairs_hook=unique, parse_constant=lambda x: int(x))

def stage_hash(value):
    return sha(json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False).encode())

def inputs(root):
    cases = read(HERE/'expectations.json')
    require(len(cases)==8 and len({x['chip_id'] for x in cases})==8,'expected eight definitions')
    directory = root/'data/integrated_runs'
    paths = sorted(directory.glob('*/run.json'))
    require(len(paths)==8,'requires exactly eight saved runs in this disposable lab')
    runs = {}
    for f in paths:
        r = read(f)
        chip = r['chip_id']
        require(chip not in runs and r['run_id']==f.parent.name,'duplicate chip or incorrect run folder')
        runs[chip] = r
    require(set(runs)=={x['chip_id'] for x in cases},'unexpected chip set')
    for case in cases:
        chip = case['chip_id']
        rel = Path(runs[chip]['source_file']).relative_to('/app')
        require('..' not in rel.parts and rel.name==case['fixture'] and
                (rel.parent==Path('data/chips') or (len(rel.parts)==4 and rel.parts[:2]==('data','demo_runs'))),'unexpected input location')
        src = root/rel
        require(read(src)['chip_id']==chip,'wrong input identity')
        case.update(source_sha256=sha(src.read_bytes()),input_path=str(rel))
    return cases,runs

def evidence(case,r,seen):
    stage = r['stages']
    control = case['control']
    stop = case['expected']['stopped_stage']
    count = STAGES.index(stop)+1 if stop else 8
    require([s['stage'] for s in stage]==STAGES[:count] and r['active_stage']==stage[-1]['stage'],'stage sequence')
    require(r['completed_at_utc'] and r['quarantined'] is (case['expected']['status']=='STOPPED'),'completion or quarantine')
    require(not any(r.get(k) for k in ['error','execution_error','dependency_error']),'run error')
    for field in ['run_id','scan_id']:
        v = r[field]
        require(isinstance(v,str) and v.strip() and (field,v) not in seen,'missing or repeated identifier')
        seen.add((field,v))
    for i,s in enumerate(stage):
        result = s['result']
        require(result and s['result_hash']==stage_hash(result),'stage result hash')
        require(not any(x.get(k) for x in (s,result) for k in ('error','error_type')),'stage error')
        last_stop = i==count-1 and count<8
        status = 'FAILED' if last_stop else 'PASSED'
        if i==4:
            status = {'HOLD':'HOLD','LICENSE_REQUIRED':'HOLD','DENIED':'FAILED','APPROVED':'PASSED'}[control]
        require(s['status']==status and s['stop_pipeline'] is last_stop,'unexpected stage disposition')
        if last_stop:
            require(s['mandatory'] is True and result['passed'] is False,'missing control failure')
        elif i!=4:
            require(result.get('passed') is not False,'failed intermediate control')
    first,end = stage[0]['result'],stage[-1]['result']
    require(first['scan_id']==r['scan_id'] and first['chip_id']==r['chip_id'],'ingestion identity')
    if count<=3:
        require(r['blockchain'] is None and not r.get('compliance') and not r.get('ai') and end['deployment_decision']==r['deployment_decision'],'early stop evidence')
        if count==2:
            require(end['classification']=='PUF_AUTHENTICATION_FAILED' and end['verification_source']=='VERIFIED_PUF_STAGE'
                    and end['details']['challenge_id'] and not end['details'].get('error_type')
                    and 'DECLARED_PUF_INSTABILITY_REQUIRES_REVIEW' in end['reasons'],'PUF evidence')
        else:
            out = end['service_output']
            fault = out['results'][control]
            require(end==r['hardware'] and out['failed_stage']==control and out['passed'] is False and
                    fault['passed'] is False and not fault.get('error') and FAULTS[control] in fault['reasons'],'hardware finding')
        return
    policy = r['compliance']['decision']
    require(stage[4]['result']==r['compliance'] and policy['decision']==control and not r['compliance'].get('blockchain_error'),'policy evidence')
    export = policy['export_control']
    require(export['decision']==control,'export gate')
    if control=='DENIED':
        require(export['restricted_party']['status']=='MATCH','restricted manufacturer')
    if control=='APPROVED':
        ai = stage[3]['result']
        require(ai==r['ai'] and ai['classification']=='CLEAN' and .6<=ai['confidence']<=1 and export['approval_evidence_complete'] is True,'approval evidence')
    chain = stage[5]['result']
    ledger = r['blockchain']
    f,e = ledger['fabric'],ledger['ethereum']
    require(ledger==chain['blockchain'] and chain['fabric_valid'] is True and chain['ethereum_valid'] is True
            and f['scan_id']==r['scan_id'] and f['chip_id']==r['chip_id'] and f['validation_code']=='VALID'
            and f['committed'] is True and e['confirmed'] is True and e['confirmations']>=1,'ledger receipt')
    for tx in (f['transaction_id'],e['transaction_hash']):
        require(isinstance(tx,str) and tx.strip() and tx not in seen,'missing or repeated receipt')
        seen.add(tx)
    if count==6:
        inc = chain['incoming_provenance']
        require(chain['outbound_passed'] is True and inc['passed'] is False and inc['reason']=='FABRIC_RECORD_DIGEST_MISMATCH'
                and inc['chip_id']==r['chip_id'] and inc['current_scan_id']==r['scan_id']
                and inc['source_scan_id'] and inc['source_scan_id']!=r['scan_id']
                and inc['fabric_transaction_id'] and inc['ethereum_transaction_hash']
                and inc['expected_digest'] and inc['observed_digest'] and inc['expected_digest']!=inc['observed_digest'],'incoming provenance')
    else:
        require(end['decision']==r['deployment_decision'] and chain['passed'] is True,'deployment evidence')

def check(root,action,record):
    program = root/'scripts/demo/oracle.py'
    require(program.resolve()==program and sha(program.read_bytes())=='8a24c8c7ac18a64e82da103ff24805075d0505005a4255ee9ba05747b22c0a18','oracle implementation changed')
    api = runpy.run_path(str(program))
    cases,runs = inputs(root)
    digest = api['digest'](cases)
    candidate = {'schema_version':'1.0','review':{'status':'UNREVIEWED','reviewer':'','source':'','reviewed_at':'','cases_sha256':digest},'cases':cases}
    api['validate_oracle'](candidate)
    if action=='prepare':
        with record.open('x',encoding='utf8') as stream:
            json.dump(candidate,stream,indent=2)
        print('Private review sheet created. No outcome approval. Cases SHA-256',digest)
        return 0
    oracle = read(record)
    require(oracle['schema_version']=='1.0' and api['digest'](oracle['cases'])==digest and oracle['review']['cases_sha256']==digest,'reviewed case list or input changed')
    reviewed = api['validate_oracle'](oracle)
    if reviewed:
        at = datetime.fromisoformat(oracle['review']['reviewed_at'])
        require(at.tzinfo and at<=datetime.now(timezone.utc),'review time must include timezone and cannot be in the future')
    observed = []
    seen = set()
    for case in cases:
        r = runs[case['chip_id']]
        row = {k:r[k] for k in ('chip_id','run_id','source_sha256','deployment_decision','status','stopped_stage')}
        observed.append(row)
        try:
            evidence(case,r,seen)
        except (KeyError,ValueError,TypeError,AttributeError,IndexError) as error:
            print(case['chip_id'],'evidence error',str(error)[:90])
            row['execution_error'] = True
    report = api['compare'](oracle,observed)
    for row in report['results']:
        print(row['chip_id'],row['comparison'],','.join(row['issues']))
    print('Matches',report['matched_cases'],'of 8')
    if report['matched_cases']!=8 or report['unexpected_results']:
        print('FAIL')
        return 1
    if not reviewed:
        print('NOT_VALIDATED | Independent review pending')
        return 2
    print('PASS | Reviewer declaration supplied. Verify authorship separately.')
    return 0

if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=['prepare','check'])
    parser.add_argument('sheet',type=Path)
    args=parser.parse_args()
    try:
        sys.exit(check(HERE/'SemiSecure',args.action,args.sheet.absolute()))
    except (OSError,ValueError,TypeError,KeyError,AttributeError,IndexError) as error:
        sys.exit('Validation blocked: '+str(error)[:150])
