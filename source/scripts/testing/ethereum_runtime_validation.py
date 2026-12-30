"""Real disposable-chain behavior; no fake Web3 or application Ethereum client."""
import hashlib,json,os,pathlib,signal,socket,subprocess,time
import pytest

ROOT=pathlib.Path(__file__).resolve().parents[2]

def test_real_disposable_ethereum(tmp_path):
    assert str(ROOT)=='/mnt/workspace' and all(json.loads((ROOT/'isolation-proof.json').read_text()).values())
    from web3 import Web3
    from web3.exceptions import ContractCustomError
    from eth_account import Account
    from app.blockchain.ethereum.client import EthereumClient
    artifact_path=ROOT/'blockchain/ethereum/artifacts/HashAnchor.sol/HashAnchor.json'
    source=ROOT/'blockchain/ethereum/contracts/HashAnchor.sol'
    artifact=json.loads(artifact_path.read_text())
    assert Web3.to_hex(Web3.keccak(source.read_bytes()))==artifact['metadata']['sources']['contracts/HashAnchor.sol']['keccak256']
    with socket.socket() as s:s.bind(('127.0.0.1',0));port=s.getsockname()[1]
    args=['/mnt/tools/anvil','--host','127.0.0.1','--port',str(port),'--chain-id','31337','--silent']
    evidence={'mode':'ACTUAL_DISPOSABLE_ETHEREUM','existing_ledger_used':False,'fabric_validated':False,
        'source_sha256':hashlib.sha256(source.read_bytes()).hexdigest(),'artifact_sha256':hashlib.sha256(artifact_path.read_bytes()).hexdigest(),
        'compiled_now':False,'compiler_metadata':artifact['metadata']['compiler'],'source_metadata_keccak_match':True,'command':args}
    def save():(ROOT/'ethereum-runtime.json').write_text(json.dumps(evidence,indent=2))
    with (tmp_path/'anvil.log').open('w') as log:
        process=subprocess.Popen(args,stdout=log,stderr=subprocess.STDOUT,start_new_session=True)
        try:
            url=f'http://127.0.0.1:{port}';w=Web3(Web3.HTTPProvider(url,request_kwargs={'timeout':3}))
            until=time.monotonic()+30
            while not w.is_connected():
                assert process.poll() is None,'Disposable Anvil exited'
                assert time.monotonic()<until,'Disposable Anvil startup timed out';time.sleep(.2)
            assert w.eth.chain_id==31337 and w.eth.block_number==0
            factory=w.eth.contract(abi=artifact['abi'],bytecode=artifact['bytecode']['object'])
            tx=factory.constructor().transact({'from':w.eth.accounts[0]})
            deployment=w.eth.wait_for_transaction_receipt(tx,timeout=15)
            assert deployment.status==1
            address=deployment.contractAddress
            assert bytes(w.eth.get_code(address))==bytes.fromhex(artifact['deployedBytecode']['object'].removeprefix('0x'))
            account=Account.create()  # Never logged or persisted; only disposable local value.
            funding=w.provider.make_request('anvil_setBalance',[account.address,hex(10**20)])
            assert 'error' not in funding, 'Disposable fixture funding RPC failed'
            assert w.eth.get_balance(account.address)==10**20
            client=EthereumClient(rpc_url=url,chain_id=31337,contract_address=address,private_key=account.key.hex(),receipt_timeout_seconds=15)
            root=hashlib.sha256(b'phase13 disposable synthetic evidence').hexdigest()
            assert not client.is_anchored(root)
            receipt=client.anchor(root)
            assert receipt.confirmed and client.is_anchored(root)
            actual=w.eth.get_transaction_receipt(receipt.transaction_hash)
            assert actual.status==1
            transaction=w.eth.get_transaction(receipt.transaction_hash)
            assert len(bytes(transaction['input']))==36
            contract=w.eth.contract(address=address,abi=artifact['abi'])
            events=contract.events.HashAnchored().process_receipt(actual)
            assert len(events)==1 and bytes(events[0]['args']['root']).hex()==root
            baseline=w.eth.block_number
            with pytest.raises(ValueError,match='already anchored'):client.anchor(root)
            # Direct contract call independently rejects a duplicate, even without the client guard.
            with pytest.raises(ContractCustomError):contract.functions.anchor(bytes.fromhex(root)).call({'from':account.address})
            with pytest.raises(ContractCustomError):contract.functions.anchor(bytes(32)).call({'from':account.address})
            other=hashlib.sha256(b'altered evidence').hexdigest();assert not client.is_anchored(other)
            wrong=EthereumClient(rpc_url=url,chain_id=999,contract_address=address,private_key=account.key.hex())
            with pytest.raises(RuntimeError,match='chain ID'):wrong.anchor(other)
            assert w.eth.block_number==baseline,'Rejected calls must not create transactions'
            evidence.update(deployment_transaction=tx.hex(),contract_address=address,runtime_bytecode_match=True,
                anchor_receipt=receipt.to_dict(),event_root=root,calldata_bytes=36,
                assertions={'fresh_chain':True,'successful_deploy':True,'signed_anchor':True,'readback':True,'event_match':True,'duplicate_client_refused':True,'duplicate_contract_refused':True,'zero_contract_refused':True,'wrong_chain_refused':True,'altered_root_absent':True,'negative_cases_no_new_blocks':True},
                final_block=w.eth.block_number,positive_transactions=2,fixture_funding='anvil_setBalance; not a chain transaction',checks_passed=True)
        finally:
            try:os.killpg(process.pid,signal.SIGTERM)
            except ProcessLookupError:pass
            try:process.wait(timeout=10)
            except subprocess.TimeoutExpired:os.killpg(process.pid,signal.SIGKILL);process.wait(timeout=10)
            evidence['process_exit_code']=process.returncode;save()
