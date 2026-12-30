"""Synthetic lifecycle control-flow evidence, never hardware/ledger evidence."""
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

import pytest

from app.hardware.digital_twin.lifecycle import LifecycleService, LifecycleError, MODE, STEPS
from app.integration.service import IntegratedPipelineService

PROJECT = Path(__file__).resolve().parents[2]
M='demo-manufacturer';D='demo-distributor';O='demo-grid-operator';R='demo-responder';V='demo-reviewer'


def put(path, value):
    path.parent.mkdir(parents=True,exist_ok=True)
    path.write_text(json.dumps(value,sort_keys=True))
    return path


def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()


def make_chip(root, chip='CHIP-A', twin_id='TWIN-A', design='A'):
    artifact=lambda key:hashlib.sha256((design+key).encode()).hexdigest()
    twin=dict(schema_version='1.0',twin_id=twin_id,chip_id=chip,manufacturer='DEMO',supplier_id='DEMO-'+design,
        lot_id='DEMO-LOT',serial_number=chip,puf_identity_hash=hashlib.sha256(chip.encode()).hexdigest(),
        rtl_digest=artifact('rtl'),netlist_digest=artifact('netlist'),firmware_digest=artifact('firmware'),
        sbom_digest=artifact('sbom'),lifecycle_state='PROD',custody_hashes=[],created_at_utc='synthetic',updated_at_utc='synthetic')
    twin_path=put(root/'data/digital_twins'/f'{twin_id}.json',twin)
    source={'chip_id':chip,'hardware_manifest':{'twin_id':twin_id,'puf_identity_hash':twin['puf_identity_hash']},
            'compliance':{'end_user_name':'DEMO grid laboratory','end_use':'civil power-grid test','destination_country':'AE'}}
    source_path=put(root/'data/chips'/f'{chip}.json',source)
    hardware={'manifest':source['hardware_manifest'],'service_output':{'results':{
        'yosys':{'rtl_digest':twin['rtl_digest'],'netlist_digest':twin['netlist_digest']},
        'opentitan':{'firmware_digest':twin['firmware_digest']},'sbom':{'document_digest':twin['sbom_digest']}}}}
    run={'chip_id':chip,'scan_id':'SCAN-'+chip,'run_id':'RUN-'+chip,'execution_contract':IntegratedPipelineService.EXECUTION_CONTRACT,
         'source_file':str(source_path),'source_sha256':sha(source_path),'status':'COMPLETED','deployment_decision':'DEPLOY',
         'quarantined':False,'compliance':{'decision':{'decision':'APPROVED'}},
         'blockchain':{'fabric':{'committed':True,'validation_code':'VALID'},'ethereum':{'confirmed':True}},
         'stages':[{'stage':stage,'status':'PASSED','result':hardware if stage=='HARDWARE_SECURITY' else
                    {'payload':{'metadata':{'supplier':{'name':'DEMO-'+design}}}} if stage=='INGESTION' else {}}
                   for stage in IntegratedPipelineService.STAGE_ORDER],
         'evidence_origin':'SYNTHETIC_SOFTWARE_TEST_NO_HARDWARE_OR_LEDGER_EXECUTION'}
    run_path=put(root/'data/integrated_runs'/run['run_id']/'run.json',run)
    return run_path,twin_path


@pytest.fixture
def rig(tmp_path):
    root=tmp_path/'project';root.mkdir()
    policy=json.loads((PROJECT/'configs/lifecycle/participants.json').read_text())
    put(root/'configs/lifecycle/participants.json',policy)
    (root/'note.txt').write_text('Synthetic response exercise evidence; no physical, CA, ledger or network actions.')
    run,twin=make_chip(root)
    replacement_run,replacement_twin=make_chip(root,'CHIP-B','TWIN-B','B')
    make_chip(root,'CHIP-C','TWIN-C','A')
    trigger=json.loads(run.read_text());trigger.update(quarantined=True,scan_id='INCIDENT-SCAN',run_id='INCIDENT-RUN',
        status='STOPPED',deployment_decision='DENIED_AND_QUARANTINED',stopped_stage='AI_ANALYSIS')
    trigger_path=put(root/'data/integrated_runs/INCIDENT-RUN/run.json',trigger)
    service=LifecycleService(root)
    service.register(run_file=run,twin_file=twin,actor=M)
    return root,service,run,twin,replacement_run,replacement_twin,trigger_path


def step(rig, action, actor, payload=None, twin='TWIN-A', version=None):
    root,service,*_=rig
    return service.transition(twin,action=action,actor=actor,
        expected_version=service.view(twin)['version'] if version is None else version,
        payload=payload or {},evidence_file=root/'note.txt',note='Synthetic exercise acknowledgement')


def to_operator(rig,twin='TWIN-A'):
    step(rig,'offer_transfer',M,{'recipient':O},twin)
    return step(rig,'accept_transfer',O,twin=twin)


def handoff_payload(rig):
    source=json.loads((rig[0]/'data/chips/CHIP-A.json').read_text())
    return {'sector':'power_grid','asset_id':'DEMO-RTU-01','asset_kind':'embedded',**source['compliance']}


def response_to(rig, final='draft_report'):
    to_operator(rig);step(rig,'handoff',O,handoff_payload(rig))
    service=rig[1]
    service.register(run_file=rig[4],twin_file=rig[5],actor=M)
    to_operator(rig,'TWIN-B')
    step(rig,'open_incident',R,{'trigger_run':str(rig[6])})
    for action, (_,_,role) in STEPS.items():
        payload={'certificate_id':'DEMO-CERT-ONLY'} if action=='revoke' else {'recipients':['DEMO supplier','DEMO grid operator']} if action=='notify' else {'replacement_twin_id':'TWIN-B'} if action=='replace' else {}
        if action=='approve_report':payload={'report_hash':service.view('TWIN-A')['state']['incident']['report']['sha256']}
        step(rig,action,{'responder':R,'operator':O,'reviewer':V}[role],payload)
        if action==final:break
    return service.view('TWIN-A')


def test_complete_response_projection_preserves_twin_and_reports_truth(rig):
    root,service,run,twin,*_=rig
    before={str(p):sha(p) for p in root.glob('data/**/*.json') if 'lifecycle_simulation' not in p.parts}
    view=response_to(rig,'close')
    assert view['state']['phase']=='CLOSED_SIMULATION'
    assert view['state']['incident']['report']['review']['status']=='SIMULATED_REVIEW_ONLY'
    assert view['state']['incident']['revocation']['certificate_outcome']=='SIMULATED_ONLY'
    assert view['state']['incident']['notification']['outcome']=='SIMULATED_NOT_SENT'
    assert any(row['chip_id']=='CHIP-C' for row in view['state']['incident']['affected_assets'])
    assert view['state']['incident']['deployed_asset']['asset_id']=='DEMO-RTU-01'
    assert view['ledger_synchronisation']=='NOT_VERIFIED'
    assert all(sha(Path(p))==h for p,h in before.items())
    assert service.reconcile('TWIN-A')['local_status']=='CONSISTENT'
    for action in ('handoff','open_incident','close'):
        with pytest.raises(LifecycleError):step(rig,action,R)


@pytest.mark.parametrize('action,actor,payload',[
    ('offer_transfer',D,{'recipient':O}),('offer_transfer',M,{'recipient':M}),
    ('offer_transfer',M,{'recipient':R}),('accept_transfer',O,{}),
    ('handoff',M,{'sector':'power_grid','asset_id':'a','asset_kind':'embedded','end_user_name':'a','end_use':'b','destination_country':'AE'}),
    ('close',R,{}),('revoke',R,{'certificate_id':'cert'}),('approve_report',V,{'report_hash':'x'})])
def test_denied_transition_does_not_change_journal(rig,action,actor,payload):
    path=rig[0]/'data/lifecycle_simulation/TWIN-A.json';before=path.read_bytes()
    with pytest.raises(LifecycleError):step(rig,action,actor,payload)
    assert path.read_bytes()==before


def test_recipient_ack_and_optimistic_version_control(rig):
    offered=step(rig,'offer_transfer',M,{'recipient':O})
    with pytest.raises(LifecycleError):step(rig,'accept_transfer',D)
    with pytest.raises(LifecycleError):step(rig,'accept_transfer',O,version=1)
    view=step(rig,'accept_transfer',O,version=offered['version'])
    assert view['state']['custodian']==O and len(view['custody_hashes'])==3


def test_concurrent_receivers_cannot_double_accept(rig):
    offered=step(rig,'offer_transfer',M,{'recipient':O})
    def accept():
        try:step(rig,'accept_transfer',O,version=offered['version']);return 'accepted'
        except LifecycleError:return 'refused'
    with ThreadPoolExecutor(max_workers=2) as pool:results=list(pool.map(lambda _:accept(),range(2)))
    assert sorted(results)==['accepted','refused']


@pytest.mark.parametrize('damage',['source','twin','run','policy'])
def test_reconciliation_reports_stale_inputs_without_rewriting(rig,damage):
    root,service,run,twin,*_=rig
    path={'source':root/'data/chips/CHIP-A.json','twin':twin,'run':run,'policy':root/'configs/lifecycle/participants.json'}[damage]
    path.write_text(path.read_text()+' ')
    assert service.reconcile('TWIN-A')['local_status']=='STALE_SOURCE'
    with pytest.raises(LifecycleError):step(rig,'offer_transfer',M,{'recipient':O})
    assert service.view('TWIN-A')['version']==1


def test_journal_tamper_and_store_symlinks_rejected(rig):
    path=rig[0]/'data/lifecycle_simulation/TWIN-A.json'
    document=json.loads(path.read_text());document['events'][-1]['after']['custodian']=O
    put(path,document)
    with pytest.raises(LifecycleError):rig[1].view('TWIN-A')
    path.unlink();path.symlink_to(rig[2])
    with pytest.raises(LifecycleError):rig[1].view('TWIN-A')


@pytest.mark.parametrize('damage',['missing_ledger','hardware_mismatch','legacy_contract','wrong_end_use','wrong_sector'])
def test_handoff_requires_approved_same_chip_evidence(rig,damage):
    root,service,run,twin,*_=rig
    data=json.loads(run.read_text())
    if damage=='missing_ledger':data['blockchain']=None
    if damage=='legacy_contract':data['execution_contract']='legacy'
    if damage=='hardware_mismatch':
        next(s for s in data['stages'] if s['stage']=='HARDWARE_SECURITY')['result']['service_output']['results']['yosys']['rtl_digest']='0'*64
    if damage in {'missing_ledger','legacy_contract','hardware_mismatch'}:
        put(run,data)
        # Register a fresh journal in a fresh data root; never bypass stale pins.
        (root/'data/lifecycle_simulation/TWIN-A.json').unlink()
        service.register(run_file=run,twin_file=twin,actor=M)
    to_operator(rig)
    payload=handoff_payload(rig)
    if damage=='wrong_end_use':payload['end_use']='different'
    if damage=='wrong_sector':payload['sector']='defence'
    with pytest.raises(LifecycleError):step(rig,'handoff',O,payload)


def test_end_use_change_holds_until_new_assessment(rig):
    to_operator(rig);step(rig,'handoff',O,handoff_payload(rig))
    observed={k:v for k,v in handoff_payload(rig).items() if k in {'end_user_name','end_use','destination_country'}}
    step(rig,'monitor_end_use',O,observed)
    observed['end_use']='changed laboratory scope'
    assert step(rig,'monitor_end_use',O,observed)['state']['phase']=='END_USE_HOLD'
    with pytest.raises(LifecycleError):step(rig,'handoff',O,handoff_payload(rig))
    with pytest.raises(LifecycleError):step(rig,'reassess',V,{'run_file':str(rig[2])})
    # New explicit synthetic assessment, still no real compliance authority.
    data=json.loads(rig[2].read_text());data['run_id']='REASSESS-RUN';data['scan_id']='REASSESS-SCAN'
    new=put(rig[0]/'data/integrated_runs/REASSESS-RUN/run.json',data)
    assert step(rig,'reassess',V,{'run_file':str(new)})['state']['phase']=='IN_CUSTODY'


def test_report_requires_separate_reviewer_exact_digest_and_unchanged_evidence(rig):
    view=response_to(rig)
    payload={'report_hash':view['state']['incident']['report']['sha256']}
    with pytest.raises(LifecycleError):step(rig,'approve_report',R,payload)
    with pytest.raises(LifecycleError):step(rig,'approve_report',V,{'report_hash':'0'*64})
    (rig[0]/'note.txt').write_text('changed evidence')
    with pytest.raises(LifecycleError):step(rig,'approve_report',V,payload)
    assert rig[1].view('TWIN-A')['state']['phase']=='REPORT_DRAFTED'


def test_replacement_is_reserved_and_cannot_be_redeployed(rig):
    response_to(rig,'replace')
    with pytest.raises(LifecycleError):step(rig,'offer_transfer',O,{'recipient':D},twin='TWIN-B')
    assert rig[1].view('TWIN-B')['state']['phase']=='IN_CUSTODY'


def test_nonquarantined_or_wrong_chip_cannot_trigger_incident(rig):
    for path in (rig[2],rig[4]):
        with pytest.raises(LifecycleError):step(rig,'open_incident',R,{'trigger_run':str(path)})


@pytest.mark.parametrize('field',['puf_identity_hash','rtl_digest','netlist_digest','firmware_digest','sbom_digest'])
def test_missing_twin_artifact_cannot_compare_equal_to_missing_evidence(rig,field):
    value=json.loads(rig[5].read_text());value[field]=None;put(rig[5],value)
    with pytest.raises(LifecycleError):rig[1].register(run_file=rig[4],twin_file=rig[5],actor=M)
    assert not (rig[0]/'data/lifecycle_simulation/TWIN-B.json').exists()


def test_atomic_failure_does_not_publish_partial_transition(rig,monkeypatch):
    import app.hardware.digital_twin.lifecycle as module
    before=rig[1].view('TWIN-A')
    def fail(*args):raise OSError('synthetic disk failure')
    monkeypatch.setattr(module,'atomic_write_json',fail)
    with pytest.raises(OSError):step(rig,'offer_transfer',M,{'recipient':O})
    assert rig[1].view('TWIN-A')==before


def test_inventory_exclusions_and_legacy_incident_create_only(rig,monkeypatch):
    import app.storage.quarantine as quarantine
    root=rig[0]
    bad=root/'data/integrated_runs/broken/run.json';bad.parent.mkdir();bad.write_text('bad JSON')
    rows,excluded=quarantine.inventory_runs(root/'data/integrated_runs')
    assert len(rows)==4 and len(excluded)==1
    assert quarantine._linkage({'stages':[{'result':{'payload':[],'service_output':'bad','supplier':None}}]})=={}
    monkeypatch.setattr(quarantine,'RUNS_ROOT',root/'data/integrated_runs')
    monkeypatch.setattr(quarantine,'INCIDENT_ROOT',root/'data/incidents')
    with pytest.raises(ValueError):quarantine.open_incident('SCAN-CHIP-A')
    incident=quarantine.open_incident('INCIDENT-SCAN')
    assert any(row['chip_id']=='CHIP-C' for row in incident.affected)
    path=quarantine.save_incident(incident);before=path.read_bytes()
    incident.actions=['changed declaration'];quarantine.save_incident(incident)
    assert path.read_bytes()==before


def test_complete_cli_exercise_and_explicit_simulation_gate(rig):
    root,service,run,twin,*_=rig
    commands=[]
    def cli(arguments, success=True, simulation=True):
        command=[sys.executable,'-B',str(PROJECT/'scripts/lifecycle.py'),'--project-root',str(root)]
        if simulation:command+=['--simulation']
        command+=arguments
        result=subprocess.run(command,capture_output=True,text=True,timeout=30)
        commands.append({'command':command,'exit_code':result.returncode,'stderr':result.stderr})
        if '--payload' in arguments and Path(arguments[arguments.index('--payload')+1]).is_file():
            commands[-1]['payload_snapshot']=json.loads(Path(arguments[arguments.index('--payload')+1]).read_text())
        assert (result.returncode==0) is success,result.stderr
        return json.loads(result.stdout) if result.stdout else None
    cli(['transition','TWIN-A','--action','close','--actor',R,'--version','1','--payload','unused','--evidence','note.txt','--note','exercise'],success=False,simulation=False)
    # Registration from the CLI, with a second twin; the original was fixture setup.
    cli(['register','--run',str(rig[4]),'--twin',str(rig[5]),'--actor',M])
    def change(twin_id,action,actor,payload=None):
        payload_file=put(root/'payload.json',payload or {})
        version=service.view(twin_id)['version']
        return cli(['transition',twin_id,'--action',action,'--actor',actor,'--version',str(version),
                    '--payload',str(payload_file),'--evidence','note.txt','--note','Synthetic CLI exercise; no real-world action'])
    for twin_id in ('TWIN-A','TWIN-B'):
        change(twin_id,'offer_transfer',M,{'recipient':D})
        change(twin_id,'accept_transfer',D)
        change(twin_id,'offer_transfer',D,{'recipient':O})
        change(twin_id,'accept_transfer',O)
    change('TWIN-A','handoff',O,handoff_payload(rig))
    change('TWIN-A','open_incident',R,{'trigger_run':str(rig[6])})
    for action,(_,_,role) in STEPS.items():
        payload={'certificate_id':'DEMO-CERT-ONLY'} if action=='revoke' else {'recipients':['DEMO supplier','DEMO receiver']} if action=='notify' else {'replacement_twin_id':'TWIN-B'} if action=='replace' else {}
        if action=='approve_report':payload={'report_hash':service.view('TWIN-A')['state']['incident']['report']['sha256']}
        change('TWIN-A',action,{'responder':R,'operator':O,'reviewer':V}[role],payload)
    final=cli(['show','TWIN-A']);reconciliation=cli(['reconcile','TWIN-A'])
    assert final['state']['phase']=='CLOSED_SIMULATION'
    assert reconciliation['local_status']=='CONSISTENT' and reconciliation['ledger_status']=='NOT_VERIFIED'
    put(PROJECT/'phase8-lifecycle-exercise.json',{'mode':MODE,'software_fixture_not_hardware_or_ledger_evidence':True,
        'commands':commands,'final':final,'reconciliation':reconciliation,
        'fixture_hashes':{str(p.relative_to(root)):sha(p) for p in root.glob('data/**/*.json')},
        'external_actions_performed':False})
