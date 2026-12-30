"""Actual BlockchainService flow on fresh Fabric, Ethereum and event storage."""
import hashlib,json,time

def validate_combined(w,clients,start,port,actual_runner):
    from web3 import Web3
    from eth_account import Account
    from app.blockchain.service import BlockchainService
    from app.blockchain.fabric.client import FabricCommandError
    from app.blockchain.fabric.transactions import FabricTransactions
    from app.storage.event_store import EventStore
    from app.blockchain.common.hashing import provenance_digest
    from app.blockchain.ethereum.merkle import merkle_root
    checks={};evidence={'mode':'ACTUAL_COMBINED_DISPOSABLE_LEDGERS','synthetic_input':True,'checks':checks}
    def save():(w/'combined-results.json').write_text(json.dumps(evidence,indent=2))
    start('phase15-anvil',['/mnt/anvil','--host','127.0.0.1','--port','18545','--chain-id','31337','--silent']);port(18545)
    web3=Web3(Web3.HTTPProvider('http://127.0.0.1:18545',request_kwargs={'timeout':5}))
    assert web3.eth.chain_id==31337 and web3.eth.block_number==0
    artifact_path=w/'ethereum/artifacts/HashAnchor.sol/HashAnchor.json';artifact=json.loads(artifact_path.read_text())
    source=w/'ethereum/contracts/HashAnchor.sol'
    assert Web3.to_hex(Web3.keccak(source.read_bytes()))==artifact['metadata']['sources']['contracts/HashAnchor.sol']['keccak256']
    factory=web3.eth.contract(abi=artifact['abi'],bytecode=artifact['bytecode']['object'])
    deploy=web3.eth.wait_for_transaction_receipt(factory.constructor().transact({'from':web3.eth.accounts[0]}),timeout=15)
    assert deploy.status==1
    assert bytes(web3.eth.get_code(deploy.contractAddress))==bytes.fromhex(artifact['deployedBytecode']['object'].removeprefix('0x'))
    account=Account.create()
    assert 'error' not in web3.provider.make_request('anvil_setBalance',[account.address,hex(10**20)])
    assert web3.eth.get_balance(account.address)==10**20
    base=w/'phase15-store';store=EventStore(event_store_root=base/'events',index_root=base/'indexes',snapshot_root=base/'snapshots',lock_root=base/'locks')
    store.append(scan_id='phase15-scan',chip_id='phase15-chip',event_type='scan.created',pipeline_stage='SYNTHETIC_FIXTURE',correlation_id='phase15',source_component='isolated-test',component_version='1',payload={'synthetic':True})
    ident=clients['1-owner'].identity
    config={'fabric':{'enabled':True,'channel':'phase14','chaincode':'provenance','timeout_seconds':45,'identity':{
        'msp_id':ident.msp_id,'msp_config_path':str(ident.msp_config_path),'peer_address':ident.peer_address,'peer_tls_root_cert':str(ident.peer_tls_root_cert),
        'orderer_address':ident.orderer_address,'orderer_tls_root_cert':str(ident.orderer_tls_root_cert),'peer_binary':ident.peer_binary,
        'endorsers':[{'address':a,'tls_root_cert':str(p)} for a,p in ident.endorsers]}},
        'ethereum':{'enabled':True,'rpc_url':'http://127.0.0.1:18545','chain_id':31337,'contract_address':deploy.contractAddress,'private_key':account.key.hex(),'receipt_timeout_seconds':15,'receipt_root':str(base/'receipts')}}
    service=BlockchainService(root=w,config=config,event_store=store,publisher=None)
    service.fabric_client.runner=actual_runner  # Recording wrapper delegates to the real subprocess runner.
    try:
        combined=service.record_scan('phase15-scan','phase15')
        evidence['submission']=combined
        linked=service.provenance('phase15-scan');record=linked['fabric'];receipt=combined['ethereum']
        assert record['chip_id']=='phase15-chip' and record['scan_id']=='phase15-scan'
        assert provenance_digest(json.loads(record['record_json']))==record['record_hash']==combined['fabric']['record_hash']
        assert merkle_root([record['record_hash']])==record['ethereum_anchor_root']==receipt['root_hash']
        assert record['ethereum_transaction_hash']==receipt['transaction_hash']==linked['ethereum']['transaction_hash']
        assert service.ethereum_client.is_anchored(receipt['root_hash'])
        mined=web3.eth.get_transaction_receipt(receipt['transaction_hash']);assert mined.status==1
        events=service.ethereum_client.contract.events.HashAnchored().process_receipt(mined)
        assert len(events)==1 and bytes(events[0]['args']['root']).hex()==receipt['root_hash']
        assert len(bytes(web3.eth.get_transaction(receipt['transaction_hash'])['input']))==36
        kinds=[event.event_type for event in store.events('phase15-scan')]
        assert kinds==['scan.created','fabric.committed','ethereum.anchor_confirmed']
        checks.update(service_same_chip_flow=True,shared_hash_matches=True,merkle_root_matches=True,receipt_link_matches=True,ethereum_readback=True,actual_ethereum_receipt_and_event=True,hash_only_calldata=True,real_event_store_order=True)
        def deny(name,action,text):
            try:action()
            except FabricCommandError as exc:
                assert text in str(exc),str(exc);checks[name]=True
            else:raise AssertionError('Unexpected authorized operation: '+name)
        deny('wrong_anchor_role',lambda:FabricTransactions(clients['1-unprivileged']).update_anchor('phase15-scan',receipt['root_hash'],receipt['transaction_hash']),'anchor role')
        deny('wrong_anchor_owner',lambda:FabricTransactions(clients['1-other']).update_anchor('phase15-scan',receipt['root_hash'],receipt['transaction_hash']),'owner')
        deny('conflicting_anchor_rejected',lambda:service.fabric_transactions.update_anchor('phase15-scan','f'*64,receipt['transaction_hash']),'already attached')
        deny('tampered_private_commitment',lambda:service.fabric_client.submit('RecordProvenance',['phase15-scan','phase15-chip',record['record_hash'],record['record_json']],transient={'sensitiveRecord':'e30='}),'private evidence commitment mismatch')
        assert service.fabric_query.record('phase15-scan')==record
        checks['negative_cases_preserve_record']=True
        from scripts.testing.recovery_ledger_validation import validate_recovery
        checks.update(validate_recovery(w,service,store,web3,clients))
        evidence.update(readback=linked,ethereum_block=int(mined.blockNumber),ethereum_transaction_status=int(mined.status),event_types=kinds,artifact_sha256=hashlib.sha256(artifact_path.read_bytes()).hexdigest(),fresh_solidity_compile=False)
    except Exception as exc:
        evidence['failure']=str(exc)
        evidence['partial_fabric_readback']=service.fabric_client.evaluate('GetProvenance',['phase15-scan'])
        raise
    finally:save()
    return checks
