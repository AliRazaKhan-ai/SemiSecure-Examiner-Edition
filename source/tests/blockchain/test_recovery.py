"""Real event/receipt stores, explicit fake ledgers and injected interruptions."""
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.blockchain.common.hashing import provenance_digest
from app.blockchain.common.schemas import EthereumReceipt
from app.blockchain.ethereum.receipts import ReceiptRepository
from app.blockchain.service import BlockchainService
from app.storage.event_store import EventStore


@pytest.fixture
def recovery(tmp_path):
    store=EventStore(event_store_root=tmp_path/'events',index_root=tmp_path/'indexes',snapshot_root=tmp_path/'snapshots',lock_root=tmp_path/'locks')
    store.append(scan_id='s',chip_id='c',event_type='scan.created',pipeline_stage='TEST',correlation_id='t',source_component='test',component_version='1',payload={})
    events=[e.to_dict() for e in store.events('s')]
    private={'schema_version':'2.0','scan_id':'s','chip_id':'c','nonce':'a'*64,'provenance':{'scan_id':'s','chip_id':'c','event_count':1,'events':events},'supplemental':None}
    shared={'schema_version':'2.0','scan_id':'s','chip_id':'c','private_data_hash':provenance_digest(private)}
    root=provenance_digest(shared)
    record={'scan_id':'s','chip_id':'c','owner_id':'owner','owner_msp':'Org1MSP','revoked':False,'record_json':json.dumps(shared),'record_hash':root,'private_data_hash':shared['private_data_hash'],'fabric_transaction_id':'fabric-tx','created_at_utc':'2026-10-17T00:00:00+00:00','ethereum_anchor_root':'','ethereum_transaction_hash':''}
    receipt=EthereumReceipt(root,'0x'+'1'*64,2,31337,'0x'+'2'*40,1,True,'2026-10-17T00:00:00+00:00')
    s=BlockchainService(root=tmp_path,config={},event_store=store,publisher=None)
    chain={'receipt':None}
    def query(name,args):
        return dict(record) if name=='GetRecoveryProvenance' else private
    s.fabric_client=SimpleNamespace(channel='test',chaincode='test',evaluate=Mock(side_effect=query))
    def attach(scan,root,tx):record.update(ethereum_anchor_root=root,ethereum_transaction_hash=tx)
    s.fabric_transactions=SimpleNamespace(update_anchor=Mock(side_effect=attach))
    def anchor(root):chain['receipt']=receipt;return receipt
    s.ethereum_client=SimpleNamespace(recover_anchor=Mock(side_effect=lambda root,tx=None:chain['receipt']),anchor=Mock(side_effect=anchor))
    s.anchor_service=SimpleNamespace(receipts=ReceiptRepository(tmp_path/'receipts'))
    return SimpleNamespace(s=s,store=store,record=record,private=private,chain=chain,receipt=receipt)


@pytest.mark.parametrize('boundary',['fabric_commit','ethereum_commit','receipt_saved','attachment','fabric_event'])
def test_recovery_resumes_each_boundary_without_duplicate_transactions_or_events(recovery,boundary):
    f=recovery;s=f.s
    if boundary!='fabric_commit':f.chain['receipt']=f.receipt
    if boundary in ('receipt_saved','attachment','fabric_event'):s.anchor_service.receipts.put(f.receipt.root_hash,f.receipt.to_dict())
    if boundary in ('attachment','fabric_event'):f.record.update(ethereum_anchor_root=f.receipt.root_hash,ethereum_transaction_hash=f.receipt.transaction_hash)
    if boundary=='fabric_event':
        original=f.store.append
        def append(**kw):
            if kw['event_type']=='ethereum.anchor_confirmed':raise RuntimeError('injected interruption')
            return original(**kw)
        f.store.append=append
        with pytest.raises(RuntimeError,match='injected'):s.recover_scan('s','recover')
        f.store.append=original
    result=s.recover_scan('s','recover');again=s.recover_scan('s','repeat')
    assert result==again and result['recovered']
    assert [e.event_type for e in f.store.events('s')]==['scan.created','fabric.committed','ethereum.anchor_confirmed']
    assert s.ethereum_client.anchor.call_count==(1 if boundary=='fabric_commit' else 0)
    assert s.fabric_transactions.update_anchor.call_count==(1 if boundary in ('fabric_commit','ethereum_commit','receipt_saved') else 0)


@pytest.mark.parametrize('field,value',[('chip_id','other'),('scan_id','other'),('record_hash','f'*64),('owner_id',''),('owner_msp',''),('revoked',True),('private_data_hash','f'*64),('ethereum_anchor_root','f'*64),('ethereum_transaction_hash','0x'+'a'*64)])
def test_conflicting_fabric_fails_before_any_write(recovery,field,value):
    f=recovery;f.record[field]=value
    with pytest.raises(RuntimeError):f.s.recover_scan('s','t')
    f.s.ethereum_client.anchor.assert_not_called();f.s.fabric_transactions.update_anchor.assert_not_called()
    assert len(f.store.events('s'))==1


def test_tampered_private_evidence_refused(recovery):
    f=recovery;f.private['nonce']='tampered'
    with pytest.raises(RuntimeError,match='private commitment'):f.s.recover_scan('s','t')
    f.s.ethereum_client.anchor.assert_not_called()


def test_later_nonledger_evidence_refused(recovery):
    f=recovery;f.store.append(scan_id='s',chip_id='c',event_type='scan.updated',pipeline_stage='TEST',correlation_id='t',source_component='test',component_version='1',payload={})
    with pytest.raises(RuntimeError):f.s.recover_scan('s','t')
    f.s.ethereum_client.anchor.assert_not_called()


@pytest.mark.parametrize('field,value',[('transaction_hash','0x'+'a'*64),('chain_id',1),('contract_address','other'),('block_number',99),('confirmed',False)])
def test_cached_receipt_is_not_authority(recovery,field,value):
    f=recovery;f.chain['receipt']=f.receipt;cached=f.receipt.to_dict();cached[field]=value
    f.s.anchor_service.receipts.put(f.receipt.root_hash,cached)
    with pytest.raises(RuntimeError,match='Cached receipt'):f.s.recover_scan('s','t')
    f.s.fabric_transactions.update_anchor.assert_not_called()
    assert f.s.anchor_service.receipts.get(f.receipt.root_hash)==cached


@pytest.mark.parametrize('ledger',['fabric','ethereum'])
def test_unavailable_or_unauthorized_ledger_never_confirms(recovery,ledger):
    f=recovery
    target=f.s.fabric_client.evaluate if ledger=='fabric' else f.s.ethereum_client.recover_anchor
    target.side_effect=RuntimeError('unavailable or unauthorized')
    with pytest.raises(RuntimeError):f.s.recover_scan('s','t')
    f.s.ethereum_client.anchor.assert_not_called();f.s.fabric_transactions.update_anchor.assert_not_called()
    assert len(f.store.events('s'))==1


def test_publisher_failure_after_append_does_not_duplicate_event(recovery):
    f=recovery;f.s.publisher=SimpleNamespace(publish_record=Mock(side_effect=RuntimeError('publish interrupted')))
    with pytest.raises(RuntimeError):f.s.recover_scan('s','t')
    f.s.publisher=None;f.s.recover_scan('s','retry')
    assert [e.event_type for e in f.store.events('s')]==['scan.created','fabric.committed','ethereum.anchor_confirmed']
    assert f.s.ethereum_client.anchor.call_count==1


def test_post_attachment_failure_retries_without_second_write(recovery):
    f=recovery;original=f.s.fabric_transactions.update_anchor.side_effect
    def attach(*args):original(*args);raise RuntimeError('response lost')
    f.s.fabric_transactions.update_anchor.side_effect=attach
    with pytest.raises(RuntimeError,match='response lost'):f.s.recover_scan('s','t')
    f.s.fabric_transactions.update_anchor.side_effect=original
    f.s.recover_scan('s','retry')
    assert f.s.fabric_transactions.update_anchor.call_count==1
