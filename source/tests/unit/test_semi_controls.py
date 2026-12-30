"""Exercise legacy shortcuts in copied trees with fake services, never live ledgers."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from unittest.mock import Mock
import pytest

PROJECT = Path(__file__).resolve().parents[2]

@pytest.fixture
def ctl(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location('semi_controls_under_test', PROJECT/'scripts/runtime/semi_control.py')
    module = importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
    root = tmp_path/'copy';root.mkdir()
    monkeypatch.setattr(module, 'ROOT', root)
    return module

def demo_fixture(ctl, text):
    root = ctl.ROOT
    helper = root/'blockchain/ethereum/deployment/anvil_storage.py'
    helper.parent.mkdir(parents=True)
    shutil.copyfile(PROJECT/'blockchain/ethereum/deployment/anvil_storage.py', helper)
    spec = importlib.util.spec_from_file_location('fixture_storage',helper)
    storage = importlib.util.module_from_spec(spec);spec.loader.exec_module(storage)
    runtime = root/'.anvil-runtime';runtime.mkdir(mode=0o700)
    owner = storage.process_identity(os.getpid())
    (runtime/'process.json').write_text(json.dumps({'identity':owner,'guard_identity':owner}))
    (runtime/'storage-status.json').write_text(json.dumps({'identity':owner,'admit_scans':True,'updated_epoch':time.time()}))
    (root/'venv/bin').mkdir(parents=True)
    (root/'venv/bin/python').symlink_to(sys.executable)
    (root/'scripts/demo').mkdir(parents=True)
    (root/'scripts/demo/run_integrated_demo.py').write_text(text)

def ready_fixture(ctl, monkeypatch):
    for f in ('data/blockchain/anvil-state.json','scripts/runtime/verify_fabric.sh','blockchain/ethereum/deployment/verify_contract.sh'):
        p=ctl.ROOT/f;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('{}')
    containers={n:{'State':{'Running':False}} for n in ctl.CORE}
    containers['semisecure']={'State':{'Running':True}}
    monkeypatch.setattr(ctl,'inventory',lambda:containers)
    monkeypatch.setattr(ctl.shutil,'disk_usage',lambda p:type('Usage',(),{'free':9*1024**3})())
    monkeypatch.setattr(ctl,'occupied',lambda p:False)
    return containers

def test_actual_background_child_holds_lock_after_parent_returns(ctl):
    demo_fixture(ctl,"import time,pathlib; time.sleep(1); pathlib.Path('done').write_text('done')")
    assert ctl.main(['background','--all'])==0
    try:
        with pytest.raises(RuntimeError,match='operation is running'):
            ctl.main(['down'])
        with pytest.raises(RuntimeError,match='operation is running'):
            ctl.main(['background','--all'])
    finally:
        deadline=time.monotonic()+8
        while not (ctl.ROOT/'done').exists() and time.monotonic()<deadline:time.sleep(.03)
        assert (ctl.ROOT/'done').exists()
        # Allow the child to finish closing its inherited lock, without signaling it.
        while time.monotonic()<deadline:
            try:
                with ctl.operation_lock():break
            except RuntimeError:time.sleep(.03)
        else:pytest.fail('Completed child did not release lock')

def test_foreground_uses_project_python_and_propagates_failure(ctl):
    demo_fixture(ctl,"import pathlib,sys; pathlib.Path('args').write_text('|'.join(sys.argv[1:])); sys.exit(7)")
    assert ctl.main(['run','chip_03_puf_unstable.json','--quiet-mint'])==7
    assert (ctl.ROOT/'args').read_text()=='chip_03_puf_unstable.json|--quiet-mint'

@pytest.mark.parametrize('contents',['1','garbage',str(os.getpid())])
def test_legacy_pid_refused_without_signaling_or_service_call(ctl,monkeypatch,contents):
    (ctl.ROOT/'runtime').mkdir();(ctl.ROOT/'runtime/semi-all.pid').write_text(contents)
    action=Mock();monkeypatch.setattr(ctl,'down',action)
    with pytest.raises(RuntimeError):ctl.main(['down'])
    action.assert_not_called()
    assert (ctl.ROOT/'runtime/semi-all.pid').read_text()==contents

def test_stale_nonexistent_pid_is_never_signaled_or_removed(ctl,monkeypatch):
    (ctl.ROOT/'runtime').mkdir();p=ctl.ROOT/'runtime/semi-all.pid';p.write_text('999999999')
    action=Mock();monkeypatch.setattr(ctl,'down',action)
    assert ctl.main(['down'])==0;action.assert_called_once();assert p.read_text()=='999999999'

@pytest.mark.parametrize('kind',['directory_symlink','public_directory','lock_symlink','public_lock'])
def test_unsafe_control_paths_refused(ctl,kind):
    d=ctl.ROOT/'.semi-control'
    if kind=='directory_symlink':d.symlink_to(ctl.ROOT,target_is_directory=True)
    else:
        d.mkdir(mode=0o700)
        if kind=='public_directory':d.chmod(0o755)
        elif kind=='lock_symlink':(d/'operation.lock').symlink_to(ctl.ROOT/'unrelated')
        else:(d/'operation.lock').write_text('');(d/'operation.lock').chmod(0o644)
    with pytest.raises((RuntimeError,OSError)):ctl.main(['run'])
    assert not (ctl.ROOT/'unrelated').exists()

def test_readonly_status_does_not_create_runtime(ctl,monkeypatch,capsys):
    monkeypatch.setattr(ctl,'occupied',lambda port:port==5000)
    monkeypatch.setattr(ctl,'readiness',lambda:False)
    assert ctl.main(['status'])==0
    assert not (ctl.ROOT/'.semi-control').exists()
    out=capsys.readouterr().out
    assert 'Native backend port 5000: OPEN (socket only)' in out
    assert 'historical results are not current readiness' in out

@pytest.mark.parametrize('payload,expected',[
    ({'status':'ready','checks':[{'healthy':True}]},True),
    ({'status':'ready','checks':[]},False),
    ({'status':'ready','checks':[{'healthy':False}]},False),
    ({'status':'not_ready','checks':[{'healthy':True}]},False),
])
def test_readiness_requires_explicit_positive_checks(ctl,monkeypatch,payload,expected):
    import io
    monkeypatch.setattr(ctl.urllib.request,'urlopen',lambda *a,**k:io.BytesIO(json.dumps(payload).encode()))
    assert ctl.readiness() is expected

def test_http503_is_not_ready(ctl,monkeypatch,capsys):
    def fail(*a,**k):raise ctl.urllib.error.HTTPError('http://test',503,'not ready',{},None)
    monkeypatch.setattr(ctl.urllib.request,'urlopen',fail)
    assert ctl.readiness() is False;assert '503' in capsys.readouterr().out

@pytest.mark.parametrize('failure',['missing_network','missing_state','low_disk','occupied_anvil'])
def test_up_preflight_refuses_before_pausing_writers(ctl,monkeypatch,failure):
    containers=ready_fixture(ctl,monkeypatch)
    if failure=='missing_network':containers.pop(ctl.CORE[0])
    elif failure=='missing_state':(ctl.ROOT/'data/blockchain/anvil-state.json').unlink()
    elif failure=='low_disk':monkeypatch.setattr(ctl.shutil,'disk_usage',lambda p:type('Usage',(),{'free':1})())
    else:monkeypatch.setattr(ctl,'occupied',lambda p:True)
    pause=Mock();monkeypatch.setattr(ctl,'pause_writers',pause)
    with pytest.raises(RuntimeError):ctl.up()
    pause.assert_not_called()

@pytest.mark.parametrize('failed_script',['verify_fabric.sh','verify_contract.sh'])
def test_verification_failure_never_creates_network_or_deploys_contract(ctl,monkeypatch,failed_script):
    ready_fixture(ctl,monkeypatch)
    calls=[];monkeypatch.setattr(ctl,'pause_writers',lambda c:calls.append(['pause']))
    def fake(args,**kwargs):
        args=list(map(str,args));calls.append(args)
        if any(x.endswith(failed_script) for x in args):raise RuntimeError('verification failed')
        return ''
    monkeypatch.setattr(ctl,'run',fake)
    with pytest.raises(RuntimeError,match='verification failed'):ctl.up()
    flat=' '.join(' '.join(x) for x in calls)
    assert 'network.sh' not in flat and 'deploy_contract' not in flat
    assert not any(x[-1:] == ['start'] and 'backend_ctl.sh' in ' '.join(x) for x in calls)
    if failed_script=='verify_fabric.sh':assert 'start_anvil.sh' not in flat

def test_startup_restores_writers_only_after_both_verifiers(ctl,monkeypatch):
    ready_fixture(ctl,monkeypatch);calls=[]
    monkeypatch.setattr(ctl,'pause_writers',lambda c:calls.append('pause'))
    monkeypatch.setattr(ctl,'run',lambda args,**kw:calls.append(' '.join(map(str,args))) or '')
    monkeypatch.setattr(ctl,'wait_for_readiness',lambda:None)
    ctl.up()
    assert calls[0]=='pause'
    fabric=next(i for i,c in enumerate(calls) if 'verify_fabric.sh' in c)
    eth=next(i for i,c in enumerate(calls) if 'verify_contract.sh' in c)
    app=next(i for i,c in enumerate(calls) if c=='docker start semisecure')
    native=next(i for i,c in enumerate(calls) if 'backend_ctl.sh start' in c)
    assert fabric<eth<app<native

def test_both_writers_pause_before_blockchain_shutdown(ctl,monkeypatch):
    containers=ready_fixture(ctl,monkeypatch);calls=[]
    for i,n in enumerate(containers,1):
        containers[n]=_container(n,i,running=n=='semisecure')
    def fake(args,**kw):
        args=list(map(str,args));calls.append(' '.join(args))
        if args[:2]==['docker','ps']:
            return chr(10).join(c['Id']+' '+n+' exited' for n,c in containers.items())
        if args[:2]==['docker','inspect']:
            return json.dumps([dict(containers[n],State={'Running':False}) for n in args[2:]])
        return ''
    monkeypatch.setattr(ctl,'run',fake)
    ctl.down()
    assert next(i for i,c in enumerate(calls) if 'backend_ctl.sh stop' in c)<calls.index('docker stop --timeout 30 semisecure')
    assert calls.index('docker stop --timeout 30 semisecure')<next(i for i,c in enumerate(calls) if 'stop_anvil.sh' in c)
    assert 'docker stop --timeout 30 orderer.example.com' in '\n'.join(calls)

def test_native_writer_failure_prevents_dependency_shutdown(ctl,monkeypatch):
    ready_fixture(ctl,monkeypatch);calls=[]
    monkeypatch.setattr(ctl,'occupied',lambda port:port==5000)
    monkeypatch.setattr(ctl,'run',lambda args,**kw:calls.append(' '.join(map(str,args))) or '')
    with pytest.raises(RuntimeError,match='still occupied'):ctl.down()
    assert len(calls)==1 and 'backend_ctl.sh stop' in calls[0]

def test_unowned_anvil_port_prevents_fabric_stop(ctl,monkeypatch):
    ready_fixture(ctl,monkeypatch);calls=[]
    monkeypatch.setattr(ctl,'pause_writers',lambda c:None)
    monkeypatch.setattr(ctl,'occupied',lambda port:port==8545)
    monkeypatch.setattr(ctl,'run',lambda args,**kw:calls.append(' '.join(map(str,args))) or '')
    with pytest.raises(RuntimeError,match='no broad process kill'):ctl.down()
    assert len(calls)==1 and 'stop_anvil.sh' in calls[0]

def test_inventory_excludes_unrelated_containers(ctl,monkeypatch):
    names=['orderer.example.com','semisecure','unrelated','semisecure-rollback-old','dev-peer0.org1.example.com-other_2.0','dev-peer0.org2.example.com-semiconductor-provenance_2.0-hash']
    calls=[]
    def fake(args,**kw):
        calls.append(args)
        if args[1:3]==['ps','-a']:return '\n'.join(names)
        if args[1]=='inspect':return json.dumps([{'Name':'/'+n} for n in args[2:]])
        return ''
    monkeypatch.setattr(ctl,'run',fake)
    assert set(ctl.inventory())=={names[0],names[1],names[5]}

def test_make_reset_refuses_and_preserves_evidence(tmp_path):
    shutil.copyfile(PROJECT/'Makefile',tmp_path/'Makefile')
    for relative in ('data/event_store/event','data/integrated_runs/run','data/quarantine/item'):
        p=tmp_path/relative;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('keep')
    result=subprocess.run(['make','semi-reset'],cwd=tmp_path,capture_output=True,text=True)
    assert result.returncode!=0 and 'REFUSED' in result.stderr
    assert all(p.read_text()=='keep' for p in (tmp_path/'data').rglob('*') if p.is_file())
    assert not (tmp_path/'backups').exists()

@pytest.mark.parametrize('target,argument',[(f'semi-chip{i:03}',name) for i,name in enumerate([
    'chip_01_good.json','chip_02_trojan.json','chip_03_puf_unstable.json','chip_04_supplychain_tampered.json',
    'chip_05_highrisk_supplier.json','chip_06_counterfeit.json','chip_07_sanctioned_manufacturer.json','chip_08_fake_provenance.json'],1)])
def test_make_dispatch_is_explicit_without_executing_demo(tmp_path,target,argument):
    shutil.copyfile(PROJECT/'Makefile',tmp_path/'Makefile')
    result=subprocess.run(['make','-n',target,'PYTHON=wrong-python'],cwd=tmp_path,capture_output=True,text=True)
    assert result.returncode==0
    assert str(tmp_path/'venv/bin/python') in result.stdout
    assert 'semi_control.py' in result.stdout and ' run '+argument in result.stdout
    assert 'wrong-python' not in result.stdout

@pytest.mark.parametrize('version,success',[('2.0',True),('1.0',False)])
def test_fabric_verifier_accepts_only_current_schema(tmp_path,version,success):
    home=tmp_path/'home';network=home/'hyperledger/fabric-samples/test-network'
    peer=network/'organizations/peerOrganizations/org1.example.com'
    (peer/'peers/peer0.org1.example.com/tls').mkdir(parents=True)
    (peer/'peers/peer0.org1.example.com/tls/ca.crt').write_text('test-only')
    (peer/'users/Admin@org1.example.com/msp/signcerts').mkdir(parents=True)
    (peer/'users/Admin@org1.example.com/msp/keystore').mkdir()
    binaries=home/'hyperledger/fabric-samples/bin';binaries.mkdir(parents=True)
    scripts={'timeout':'exit 0','docker':'exit 0','peer':'''case "$1 $2" in
"channel list") echo semiconductor-channel;;
"lifecycle chaincode") echo "Committed chaincode definition for chaincode 'semiconductor-provenance'";;
"chaincode query") echo '{"chaincode":"semiconductor-provenance","schema_version":"'''+version+'''"}';;
*) exit 1;; esac'''}
    for name,text in scripts.items():p=binaries/name;p.write_text('#!/bin/sh\n'+text+'\n');p.chmod(0o700)
    (binaries/'python').symlink_to(sys.executable)
    env=dict(os.environ,HOME=str(home),FABRIC_VERIFY_ATTEMPTS='1',FABRIC_VERIFY_DELAY_SECONDS='0')
    result=subprocess.run(['bash',str(PROJECT/'scripts/runtime/verify_fabric.sh')],env=env,capture_output=True,text=True)
    assert (result.returncode==0) is success

def _container(name, number, running=True, worker=False):
    return {'Name':'/'+name, 'Id':format(number,'064x'),
            'State':{'Running':running}, 'Mounts':[] if worker else [{'Name':name}],
            'Config':{'Labels':{'org.hyperledger.fabric.chaincode.type':'GOLANG'} if worker else {}}}


@pytest.mark.parametrize('case', [
    'both_removed','one_removed','retained','running','missing_peer','missing_ca',
    'missing_writer','replacement','renamed','unexpected','mount_change','mounted_worker','reorder','rw_change','duplicate','invalid_mounts',
    'unlabelled','bad_suffix','bad_list','list_error','inspect_error','short_inspect',
    'stop_error','restarted','unknown_state'])
def test_worker_shutdown(ctl, monkeypatch, case):
    containers=ready_fixture(ctl,monkeypatch)
    containers[ctl.CAS[0]]={}
    workers=[prefix+'2.0-'+'a'*64 for prefix in ctl.PREFIXES]
    if case=='bad_suffix': workers[0]=ctl.PREFIXES[0]+'other'
    for i,name in enumerate([*containers,*workers],1):
        containers[name]=_container(name,i,worker=name in workers)
    if case in ('reorder','rw_change','duplicate','invalid_mounts'):
        containers[ctl.CORE[0]]['Mounts']=[{'Source':'ledger','RW':True},{'Source':'config','RW':False}]
    if case=='mounted_worker':containers[workers[0]]['Mounts']=[{'Name':'ledger'}]
    if case=='unlabelled':containers[workers[0]]['Config']['Labels']={}
    seen=[]
    def fake(argv,**kwargs):
        args=list(map(str,argv))
        if args[0]!='docker':return ''
        if args[1]=='stop':
            if case=='stop_error' and workers[0] in args:raise RuntimeError('docker stop failed')
            seen.extend(args[4:])
            return ''
        if args[1]=='ps':
            if case=='bad_list':return 'unparseable'
            if case=='list_error':raise RuntimeError('inventory unavailable')
            skip={'missing_peer':ctl.CORE[0],'missing_ca':ctl.CAS[0],'missing_writer':'semisecure'}.get(case)
            rows=[]
            for n,c in containers.items():
                if n==skip:continue
                if n in workers and case not in ('retained','running','renamed','replacement','unknown_state'):
                    if case!='one_removed' or n==workers[0]:continue
                ident=c['Id']
                state='exited'
                if n==workers[0]:
                    if case=='running':state='running'
                    if case=='unknown_state':state='restarting'
                    if case=='replacement':ident='f'*64
                    if case=='renamed':n='renamed'
                rows.append(f'{ident} {n} {state}')
            if case=='unexpected':rows.append('b'*64+' '+ctl.CAS[1]+' running')
            return chr(10).join(rows)
        assert args[1]=='inspect'
        if len(args)>3 and case=='inspect_error':raise RuntimeError('daemon unavailable')
        items=[]
        for n in args[2:]:
            if n in workers and case=='both_removed':raise RuntimeError('no such object: '+n)
            item=dict(containers[n],State={'Running':case=='restarted' and n==ctl.CORE[0]})
            if n==ctl.CORE[0]:
                if case=='reorder':item['Mounts']=list(reversed(item['Mounts']))
                if case=='rw_change':item['Mounts']=[item['Mounts'][1],dict(item['Mounts'][0],RW=False)]
                if case=='duplicate':item['Mounts']=item['Mounts']+[item['Mounts'][0]]
                if case=='invalid_mounts':item['Mounts']=None
            if n==ctl.CORE[0] and case=='mount_change':item['Mounts']=[]
            items.append(item)
        return json.dumps(items[:-1] if case=='short_inspect' and len(items)>1 else items)
    monkeypatch.setattr(ctl,'run',fake)
    if case in ('both_removed','one_removed','retained','reorder'):
        ctl.down()
        assert sorted(seen)==sorted(containers)
    else:
        with pytest.raises(RuntimeError):ctl.down()


@pytest.mark.parametrize('case',['warmup','capacity','timeout','invalid','ownership'])
def test_startup_progress(ctl,monkeypatch,capsys,case):
    clock=[0]; calls=[]
    monkeypatch.setattr(ctl.time,'monotonic',lambda:clock[0])
    monkeypatch.setattr(ctl.time,'sleep',lambda dt:clock.__setitem__(0,clock[0]+dt))
    storage=Mock()
    def owner():
        if case=='ownership':raise RuntimeError('unowned')
        return storage
    monkeypatch.setattr(ctl,'owned_runtime',owner)
    def probe(url,timeout):
        calls.append(clock[0])
        if case=='timeout' or (case=='warmup' and clock[0]<65):
            raise ctl.urllib.error.HTTPError(url,503,'warming',{},None)
        from io import BytesIO
        return BytesIO(json.dumps({'status':'ready','checks':[{'healthy':case!='invalid'}]}).encode())
    monkeypatch.setattr(ctl.urllib.request,'urlopen',probe)
    if case=='capacity':storage.require_scan_capacity.side_effect=RuntimeError('blocked')
    if case=='warmup':ctl.wait_for_readiness()
    else:
        with pytest.raises(RuntimeError):ctl.wait_for_readiness()
    out=capsys.readouterr().out
    if case=='warmup':
        assert calls==list(range(0,66,5)) and out.count('HTTP 503')==3
        assert out.count('Native readiness: READY')==1 and 'Storage admission passed' in out
        storage.require_scan_capacity.assert_called_once_with(ctl.ROOT)
    else:
        assert 'Native readiness: READY' not in out
        if case=='ownership': assert not calls
        else: assert clock[0]==180 and len(calls)==37
        if case=='capacity':assert out.count('Storage admission pending')==7
        else:storage.require_scan_capacity.assert_not_called()
