"""Opt-in Fabric validation with native processes in a private namespace."""
import hashlib,json,os,pathlib,shutil,subprocess,tempfile,uuid
from datetime import datetime,timezone

def main():
    root=pathlib.Path(__file__).resolve().parents[2]
    fabric=(pathlib.Path.home() / 'hyperledger/fabric-samples')
    for name in ('peer','orderer','cryptogen','configtxgen','osnadmin','fabric-ca-server','fabric-ca-client'):
        if not (fabric/'bin'/name).is_file():raise SystemExit('Missing installed Fabric tool: '+name)
    if not shutil.which('bwrap'):raise SystemExit('bubblewrap required; no unsafe fallback')
    if shutil.disk_usage(root).free<3*1024**3:raise SystemExit('At least 3 GiB free required')
    if __package__:
        from .review_paths import isolated_parent
    else:
        from review_paths import isolated_parent
    parent = isolated_parent(root)
    run=pathlib.Path(tempfile.mkdtemp(prefix='fabric-',dir=parent))
    w=run/'workspace';w.mkdir()
    for name in ('app','scripts'):
        shutil.copytree(root/name,w/name,ignore=shutil.ignore_patterns('__pycache__','.git','*.pyc'))
    shutil.copytree(root/'blockchain/fabric/chaincode/semiconductor_provenance',w/'chaincode',ignore=shutil.ignore_patterns('.git'))
    shutil.copytree(fabric/'config',w/'templates',ignore=shutil.ignore_patterns('*.pem','*.key'))
    shutil.copyfile(fabric/'test-network/configtx/configtx.yaml',w/'templates/configtx.yaml')
    shutil.copytree(root/'blockchain/ethereum',w/'ethereum',ignore=shutil.ignore_patterns('node_modules','cache'))
    source_hashes={p.relative_to(w).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in w.rglob('*') if p.is_file() and 'vendor' not in p.parts}
    hosts='127.0.0.1 localhost orderer.example.com peer0.org1.example.com peer0.org2.example.com\n'
    (w/'hosts').write_text(hosts)
    (w/'isolation-expected.json').write_text(json.dumps({'original':str(root),'host_net':os.readlink('/proc/self/ns/net')}))
    build=['bwrap','--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/home','--tmpfs','/run','--tmpfs','/tmp','--tmpfs','/mnt',
        '--bind',str(w),'/mnt/workspace','--ro-bind',str(root/'venv'),'/mnt/venv','--chdir','/mnt/workspace','--clearenv','--setenv','PATH','/usr/bin:/bin',
        '--setenv','HOME','/tmp','--setenv','GOCACHE','/mnt/workspace/go-cache','--setenv','GOPROXY','off','--setenv','GOSUMDB','off','--setenv','GOTOOLCHAIN','local',
        '/mnt/venv/bin/python','-B','scripts/testing/fabric_runtime_validation.py','--build-only']
    image='sha256:1564edcf066074786ef0f1429595ac0198f41ede981ee33cae24800ab64c8e23'
    token='phase14-'+uuid.uuid4().hex[:12];network=token+'-net';container=token+'-test'
    def docker(*args):return subprocess.check_output(['docker',*args],text=True).strip()
    before=docker('ps','-aq').splitlines();created=False;code=1;cleanup=[];network_info=None;cmd=[]
    start=datetime.now(timezone.utc).isoformat();print('ISOLATED_RUN='+str(run),flush=True)
    with (run/'stdout.txt').open('w') as log:
        try:
            subprocess.run(build,stdout=log,stderr=subprocess.STDOUT,timeout=240,check=True)
            docker('image','inspect',image)
            docker('network','create','--internal','--label','semisecure.phase14='+token,network);created=True
            network_info=json.loads(docker('network','inspect',network))[0]
            assert network_info['Internal'] is True
            cmd=['docker','run','--name',container,'--label','semisecure.phase14='+token,'--network',network,'--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
                '--user',str(os.getuid())+':'+str(os.getgid()),'--tmpfs','/tmp:rw,nosuid,size=256m','--tmpfs','/app:rw,noexec,nosuid,size=1m',
                '--mount','type=bind,src='+str(w)+',dst=/mnt/workspace',
                '--mount','type=bind,src='+str(pathlib.Path.home()/'.foundry/bin/anvil')+',dst=/mnt/anvil,readonly',
                '--mount','type=bind,src='+str(fabric/'bin')+',dst=/mnt/fabric,readonly',
                '--mount','type=bind,src='+str(root/'venv/lib/python3.12/site-packages')+',dst=/mnt/deps,readonly',
                '--add-host','orderer.example.com:127.0.0.1','--workdir','/mnt/workspace',
                '--env','PYTHONPATH=/mnt/workspace:/mnt/deps','--env','PYTHONDONTWRITEBYTECODE=1','--env','HOME=/tmp',
                '--env','PATH=/mnt/fabric:/usr/local/bin:/usr/bin:/bin','--entrypoint','python',image,'-B','scripts/testing/fabric_runtime_validation.py']
            p=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,timeout=360);code=p.returncode
        except Exception as e:log.write('RUNNER ERROR: '+str(e)+'\n')
        finally:
            # Names are unique to this invocation; never stop or remove pre-existing resources.
            if created:
                ids=docker('ps','-aq','--filter','name=^/'+container+'$').splitlines()
                if ids:
                    info=json.loads(docker('inspect',ids[0]))[0]
                    assert info['Config']['Labels'].get('semisecure.phase14')==token
                    assert not info['HostConfig']['PortBindings']
                    docker('rm','-f',ids[0]);cleanup.append('removed own test container')
                info=json.loads(docker('network','inspect',network))[0]
                assert info['Labels'].get('semisecure.phase14')==token
                docker('network','rm',network);cleanup.append('removed own internal network')
    after=docker('ps','-aq').splitlines()
    (run/'execution.json').write_text(json.dumps({'build_command':build,'command':cmd,'started_utc':start,'finished_utc':datetime.now(timezone.utc).isoformat(),'exit_code':code,'source_hashes':source_hashes,
        'image':image,'network_internal':bool(network_info and network_info['Internal']),'cleanup':cleanup,'existing_container_ids_before':before,'existing_container_ids_after':after,'existing_container_ids_retained':set(before)<=set(after)},indent=2))
    print((run/'stdout.txt').read_text());return code

if __name__=='__main__':raise SystemExit(main())
