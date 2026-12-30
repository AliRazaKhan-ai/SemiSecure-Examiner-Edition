"""Actual disposable Fabric network; never run directly outside isolation."""
import copy,hashlib,io,json,os,pathlib,secrets,shutil,signal,socket,subprocess,tarfile,time,traceback
import yaml,sys
W=pathlib.Path('/mnt/workspace')
processes=[];commands=[];checks={};secret_values=[]
def scrub(text):
    for value in secret_values:text=text.replace(value,'[REDACTED]')
    return text
def run(args,env=None,timeout=60):
    print('STEP: '+' '.join(scrub(str(a)) for a in args[:3]),flush=True)
    p=subprocess.run([str(a) for a in args],env={**os.environ,**(env or {})},text=True,capture_output=True,timeout=timeout)
    commands.append({'args':[scrub(str(a)) for a in args],'exit_code':p.returncode,'stdout':scrub(p.stdout),'stderr':scrub(p.stderr)})
    if p.returncode:raise RuntimeError('Command failed: '+str(args[0])+': '+scrub(p.stderr[-2500:]))
    return p.stdout
def start(name,args,env=None):
    log=(W/(name+'.log')).open('w');p=subprocess.Popen([str(a) for a in args],env={**os.environ,**(env or {})},stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
    processes.append((name,p,log));return p
def port(number):
    end=time.monotonic()+30
    while time.monotonic()<end:
        with socket.socket() as s:
            if s.connect_ex(('127.0.0.1',number))==0:return
        time.sleep(.2)
    raise RuntimeError('Port did not become ready: '+str(number))
def dump(path,data):path.parent.mkdir(parents=True,exist_ok=True);path.write_text(yaml.safe_dump(data,sort_keys=False))
def pack(path,items):
    with tarfile.open(path,'w:gz') as t:
        for n,data in items.items():
            b=json.dumps(data).encode() if isinstance(data,dict) else data
            i=tarfile.TarInfo(n);i.size=len(b);t.addfile(i,io.BytesIO(b))
def main():
    assert pathlib.Path.cwd()==W
    expected=json.loads((W/'isolation-expected.json').read_text())
    assert not pathlib.Path(expected['original']).exists() and os.readlink('/proc/self/ns/net')!=expected['host_net']
    assert not pathlib.Path('/run/docker.sock').exists() and not os.access('/etc',os.W_OK)
    proof={'original_project_hidden':True,'private_network':True,'docker_socket_hidden':True,'host_read_only':True}
    (W/'isolation-proof.json').write_text(json.dumps(proof))
    crypto={'OrdererOrgs':[{'Name':'Orderer','Domain':'example.com','EnableNodeOUs':True,'Specs':[{'Hostname':'orderer','SANS':['localhost','127.0.0.1']}]}],
        'PeerOrgs':[{'Name':'Org'+str(i),'Domain':f'org{i}.example.com','EnableNodeOUs':True,'Template':{'Count':1,'SANS':['localhost','127.0.0.1']},'Users':{'Count':1}} for i in (1,2,3)]}
    dump(W/'crypto.yaml',crypto);run(['cryptogen','generate','--config',W/'crypto.yaml','--output',W/'organizations'])
    org=lambda i:W/f'organizations/peerOrganizations/org{i}.example.com'
    peer=lambda i:org(i)/f'peers/peer0.org{i}.example.com'
    order=W/'organizations/ordererOrganizations/example.com/orderers/orderer.example.com'
    cfg=yaml.safe_load((W/'templates/configtx.yaml').read_text())
    profile=cfg['Profiles']['ChannelUsingRaft']
    profile['Orderer']['Organizations'][0]['MSPDir']=str(order.parents[1]/'msp')
    for i,o in enumerate(profile['Application']['Organizations'],1):o['MSPDir']=str(org(i)/'msp')
    third=copy.deepcopy(profile['Application']['Organizations'][1])
    third=json.loads(json.dumps(third).replace('Org2','Org3').replace('org2','org3'))
    profile['Application']['Organizations'].append(third)
    cons=profile['Orderer']['EtcdRaft']['Consenters'][0]
    cons['ClientTLSCert']=cons['ServerTLSCert']=str(order/'tls/server.crt')
    dump(W/'channel-config/configtx.yaml',{'Profiles':{'Isolated':profile}})
    run(['configtxgen','-configPath',W/'channel-config','-profile','Isolated','-channelID','phase14','-outputBlock',W/'genesis.block'])
    # External builder connects actual contract implementation to each TLS peer.
    b=W/'builder/bin';b.mkdir(parents=True)
    scripts={
      'detect':"import json,pathlib,sys\nsys.exit(0 if json.loads((pathlib.Path(sys.argv[2])/'metadata.json').read_text()).get('type')=='ccaas' else 1)\n",
      'build':"import pathlib,shutil,sys\nshutil.copyfile(pathlib.Path(sys.argv[1])/'connection.json',pathlib.Path(sys.argv[3])/'connection.json')\n",
      'release':"import pathlib,shutil,sys\np=pathlib.Path(sys.argv[2])/'chaincode/server';p.mkdir(parents=True);shutil.copyfile(pathlib.Path(sys.argv[1])/'connection.json',p/'connection.json')\n"}
    for n,s in scripts.items():(b/n).write_text('#!/usr/local/bin/python\n'+s);(b/n).chmod(0o755)
    build=json.loads((W/'build-proof.json').read_text())
    assert hashlib.sha256((W/'chaincode-server').read_bytes()).hexdigest()==build['binary_sha256']
    oc=yaml.safe_load((W/'templates/orderer.yaml').read_text())
    oc['General'].update({'ListenAddress':'127.0.0.1','ListenPort':7050,'BootstrapMethod':'none','LocalMSPID':'OrdererMSP','LocalMSPDir':str(order/'msp')})
    oc['General']['TLS'].update({'Enabled':True,'PrivateKey':str(order/'tls/server.key'),'Certificate':str(order/'tls/server.crt'),'RootCAs':[str(order/'tls/ca.crt')]})
    oc['General']['Cluster'].update({'ClientCertificate':str(order/'tls/server.crt'),'ClientPrivateKey':str(order/'tls/server.key'),'RootCAs':[str(order/'tls/ca.crt')]})
    oc['FileLedger']['Location']=str(W/'orderer-ledger');oc['Consensus']={'WALDir':str(W/'raft-wal'),'SnapDir':str(W/'raft-snap')}
    oc['ChannelParticipation']['Enabled']=True
    oc['Admin']={'ListenAddress':'127.0.0.1:7053','TLS':{'Enabled':True,'Certificate':str(order/'tls/server.crt'),'PrivateKey':str(order/'tls/server.key'),'ClientAuthRequired':True,'ClientRootCAs':[str(order/'tls/ca.crt')]}}
    oc['Operations']['ListenAddress']='127.0.0.1:8443';dump(W/'orderer-config/orderer.yaml',oc)
    start('orderer',['orderer'],{'FABRIC_CFG_PATH':str(W/'orderer-config')});port(7053)
    run(['osnadmin','channel','join','--channelID','phase14','--config-block',W/'genesis.block','-o','127.0.0.1:7053','--ca-file',order/'tls/ca.crt','--client-cert',order/'tls/server.crt','--client-key',order/'tls/server.key'])
    envs={}
    for i,portno in ((1,7051),(2,9051)):
        pc=yaml.safe_load((W/'templates/core.yaml').read_text())
        pc['peer']['addressAutoDetect']=False
        pc['ledger']['snapshots']['rootDir']=str(W/f'snapshots{i}')
        pc['peer'].update({'id':f'peer{i}','networkId':'phase14','address':f'127.0.0.1:{portno}','listenAddress':f'127.0.0.1:{portno}','chaincodeListenAddress':f'127.0.0.1:{portno+1}','chaincodeAddress':f'127.0.0.1:{portno+1}','localMspId':f'Org{i}MSP','mspConfigPath':str(peer(i)/'msp'),'fileSystemPath':str(W/f'ledger{i}')})
        pc['peer']['tls'].update({'enabled':True,'cert':{'file':str(peer(i)/'tls/server.crt')},'key':{'file':str(peer(i)/'tls/server.key')},'rootcert':{'file':str(peer(i)/'tls/ca.crt')}})
        pc['peer']['gossip'].update({'bootstrap':f'127.0.0.1:{portno}','externalEndpoint':f'127.0.0.1:{portno}','useLeaderElection':False,'orgLeader':True})
        pc['chaincode']['externalBuilders']=[{'name':'isolated-ccaas','path':str(W/'builder'),'propagateEnvironment':[]}]
        pc['operations']['listenAddress']=f'127.0.0.1:{9440+i}';dump(W/f'peer{i}-config/core.yaml',pc)
        envs[i]={'FABRIC_CFG_PATH':str(W/f'peer{i}-config'),'CORE_PEER_MSPCONFIGPATH':str(org(i)/f'users/Admin@org{i}.example.com/msp')}
        start(f'peer{i}',['peer','node','start'],{'FABRIC_CFG_PATH':str(W/f'peer{i}-config')});port(portno)
        run(['peer','channel','join','-b',W/'genesis.block'],envs[i])
    common=['-o','orderer.example.com:7050','--tls','--cafile',order/'tls/ca.crt','--channelID','phase14','--name','provenance','--version','phase14','--sequence','1']
    collections=[{'name':'collectionSensitiveEvidence','policy':"OR('Org1MSP.member','Org2MSP.member')",'requiredPeerCount':0,'maxPeerCount':2,'blockToLive':0,'memberOnlyRead':True,'memberOnlyWrite':True}]
    (W/'collections.json').write_text(json.dumps(collections))
    definition=['--collections-config',W/'collections.json','--signature-policy',"AND('Org1MSP.peer','Org2MSP.peer')"]
    for i in (1,2):
        pack(W/f'code{i}.tar.gz',{'connection.json':{'address':f'127.0.0.1:{10000+i}','dial_timeout':'10s','tls_required':False}})
        pack(W/f'package{i}.tar.gz',{'metadata.json':{'type':'ccaas','label':f'phase14-{i}','path':''},'code.tar.gz':(W/f'code{i}.tar.gz').read_bytes()})
        packageid=run(['peer','lifecycle','chaincode','calculatepackageid',W/f'package{i}.tar.gz'],envs[i]).strip()
        start(f'chaincode{i}',[W/'chaincode-server'],{'CHAINCODE_ID':packageid,'CHAINCODE_ADDRESS':f'127.0.0.1:{10000+i}'});port(10000+i)
        run(['peer','lifecycle','chaincode','install',W/f'package{i}.tar.gz'],envs[i])
        run(['peer','lifecycle','chaincode','approveformyorg',*common,*definition,'--package-id',packageid],envs[i])
    endorsers=['--peerAddresses','127.0.0.1:7051','--tlsRootCertFiles',peer(1)/'tls/ca.crt','--peerAddresses','127.0.0.1:9051','--tlsRootCertFiles',peer(2)/'tls/ca.crt']
    run(['peer','lifecycle','chaincode','commit',*common,*definition,*endorsers],envs[1])
    checks['definition_committed']=True
    # Fresh CA enrollments with real signed attributes; no existing keys or MSPs.
    clients={}
    from app.blockchain.fabric.client import FabricClient,FabricCommandError,_default_runner
    from app.blockchain.fabric.identity import FabricIdentity
    from app.blockchain.fabric.transactions import FabricTransactions
    def actual_runner(args,environment,timeout):
        result=_default_runner(args,environment,timeout)
        commands.append({'args':list(args),'exit_code':result.returncode,'stdout':result.stdout,'stderr':result.stderr,'actual_application_adapter':True})
        return result
    for i in (1,2,3):
        ca=org(i)/'ca';password=secrets.token_hex(16);secret_values.append(password)
        cah=W/f'ca{i}';cah.mkdir()
        start(f'ca{i}',['fabric-ca-server','start','-H',cah,'-b','admin:'+password,'--port',str(11000+i),'--ca.certfile',next(ca.glob('*.pem')),'--ca.keyfile',next(ca.glob('*_sk'))],{'FABRIC_CA_SERVER_OPERATIONS_LISTENADDRESS':f'127.0.0.1:{12000+i}'})
        port(11000+i)
        admin=W/f'ca-admin{i}'
        run(['fabric-ca-client','enroll','-H',admin,'-u',f'http://admin:{password}@127.0.0.1:{11000+i}'])
        identities=[('owner','writer,anchor,revoker'),('other','writer,anchor,revoker'),('auditor','auditor'),('unprivileged','')] if i==1 else [('foreign','writer,anchor,revoker')]
        for name,roles in identities:
            password=secrets.token_hex(16);secret_values.append(password)
            attrs=','.join('semisecure.'+x+'=true:ecert' for x in roles.split(',') if x)
            args=['fabric-ca-client','register','-H',admin,'--id.name',name,'--id.secret',password,'--id.type','client']
            if attrs:args+=['--id.attrs',attrs]
            run(args)
            home=W/f'identity{i}-{name}';run(['fabric-ca-client','enroll','-H',home,'-u',f'http://{name}:{password}@127.0.0.1:{11000+i}'])
            msp=home/'msp';node=yaml.safe_load((org(i)/'msp/config.yaml').read_text())
            for item in node['NodeOUs'].values():
                if isinstance(item,dict) and 'Certificate' in item:item['Certificate']='cacerts/'+next((msp/'cacerts').iterdir()).name
            dump(msp/'config.yaml',node)
            identity=FabricIdentity(f'Org{i}MSP',msp,'127.0.0.1:7051',peer(1)/'tls/ca.crt','orderer.example.com:7050',order/'tls/ca.crt',peer_binary='/mnt/fabric/peer',endorsers=(('127.0.0.1:7051',peer(1)/'tls/ca.crt'),('127.0.0.1:9051',peer(2)/'tls/ca.crt')))
            clients[f'{i}-{name}']=FabricClient(identity=identity,channel='phase14',chaincode='provenance',timeout_seconds=45,wait_for_event_timeout='30s',runner=actual_runner)
    os.environ['FABRIC_CFG_PATH']=str(W/'peer1-config')
    c=clients['1-owner'];record={'scan_id':'phase14-scan','chip_id':'phase14-chip','synthetic':True}
    submitted=FabricTransactions(c).record_provenance(record,sensitive={'test':'private-only'})
    assert submitted.committed
    public=c.evaluate('GetProvenance',['phase14-scan']);private=c.evaluate('GetSensitiveEvidence',['phase14-scan'])
    if isinstance(private,str):private=json.loads(private)
    assert private['provenance']==record and 'private-only' not in json.dumps(public)
    checks.update(actual_adapter_submit_readback=True,private_owner_read=True,minimal_public_record=True)
    assert clients['1-auditor'].evaluate('GetSensitiveEvidence',['phase14-scan'])
    checks['auditor_read']=True
    def deny(label,action,text):
        try:action()
        except FabricCommandError as e:
            assert text in str(e),str(e);checks[label]=True
        else:raise AssertionError('Unauthorized operation succeeded: '+label)
    deny('no_role_write',lambda:FabricTransactions(clients['1-unprivileged']).record_provenance({'scan_id':'denied','chip_id':'chip'}),'writer role')
    deny('cross_owner_private_read',lambda:clients['1-other'].evaluate('GetSensitiveEvidence',['phase14-scan']),'auditor role')
    deny('cross_org_mutation',lambda:FabricTransactions(clients['2-foreign']).revoke('phase14-scan','a'*64),'owner')
    deny('nonmember_private_read',lambda:clients['3-foreign'].evaluate('GetSensitiveEvidence',['phase14-scan']),'collection member')
    deny('duplicate_record',lambda:FabricTransactions(c).record_provenance(record),'already exists')
    deny('tampered_record_hash',lambda:c.submit('RecordProvenance',['tampered','chip','a'*64,'{}']),'record hash does not match')
    deny('custodian_takeover',lambda:FabricTransactions(clients['1-other']).record_provenance({'scan_id':'takeover','chip_id':'phase14-chip'}),'another custodian')
    from scripts.testing.combined_ledger_validation import validate_combined
    checks.update(validate_combined(W,clients,start,port,actual_runner))
    FabricTransactions(c).revoke('phase14-scan','b'*64)
    assert c.evaluate('GetProvenance',['phase14-scan'])['revoked'] is True
    checks['owner_revocation_committed']=True
    assert any('committed with status (VALID)' in x['stderr'] for x in commands if x.get('actual_application_adapter'))
    checks['actual_valid_commit_status']=True
    (W/'fabric-results.json').write_text(json.dumps({'checks':checks,'submission':submitted.to_dict(),'public_readback':public,'mode':'ACTUAL_DISPOSABLE_FABRIC','tls_peer_orderer':True,'chaincode_transport':'plaintext loopback inside private namespace','production_main_used':False},indent=2))
    print('PASS: actual Fabric adapter, signed roles, private boundary and revocation')

def build_only():
    # Test-only service entry point; contract/policy/model sources remain exact copies.
    (W/'chaincode/main.go').write_text('''package main
import("os";"log";"github.com/hyperledger/fabric-contract-api-go/v2/contractapi";"github.com/hyperledger/fabric-chaincode-go/v2/shim")
func main(){ cc,e:=contractapi.NewChaincode(&ProvenanceContract{});if e!=nil{log.Fatal(e)};s:=&shim.ChaincodeServer{CCID:os.Getenv("CHAINCODE_ID"),Address:os.Getenv("CHAINCODE_ADDRESS"),CC:cc,TLSProps:shim.TLSProperties{Disabled:true}};if e=s.Start();e!=nil{log.Fatal(e)}}
''')
    run(['go','-C',W/'chaincode','build','-mod=vendor','-o',W/'chaincode-server','.'],timeout=240)
    (W/'build-proof.json').write_text(json.dumps({'binary_sha256':hashlib.sha256((W/'chaincode-server').read_bytes()).hexdigest(),'source_hashes':{p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in (W/'chaincode').glob('*.go')}},indent=2))

if __name__=='__main__':
    code=0
    try:
        if sys.argv[1:]==['--build-only']:build_only()
        else:main()
    except Exception:code=1;traceback.print_exc()
    finally:
        cleanup=[]
        for name,p,log in reversed(processes):
            try:os.killpg(p.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:p.wait(timeout=10)
            except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=10)
            log.close();cleanup.append({'name':name,'exit_code':p.returncode})
        if pathlib.Path.cwd()==W:
            (W/'commands.json').write_text(json.dumps(commands,indent=2))
            (W/'result.json').write_text(json.dumps({'exit_code':code,'checks':checks,'cleanup':cleanup},indent=2))
    raise SystemExit(code)
