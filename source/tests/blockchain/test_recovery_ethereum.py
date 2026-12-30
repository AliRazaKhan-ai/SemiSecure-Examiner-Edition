"""Negative transaction/readback cases using an explicitly fake Ethereum RPC."""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from web3 import Web3
from web3.datastructures import AttributeDict

from app.blockchain.ethereum.client import EthereumClient


@pytest.fixture
def client():
    c=EthereumClient.__new__(EthereumClient);c.Web3=Web3;c.chain_id=31337;c.confirmations=1
    c.contract_address='0x'+'2'*40;c.account=SimpleNamespace(address='0x'+'3'*40)
    root='a'*64;txhash=bytes.fromhex('1'*64);blockhash=bytes.fromhex('b'*64)
    mined=AttributeDict({'status':1,'blockNumber':2,'blockHash':blockhash,'transactionHash':txhash})
    block=AttributeDict({'hash':blockhash,'timestamp':1700000000})
    tx={'to':c.contract_address,'from':c.account.address,'value':0,'input':b'input'}
    event={'args':{'root':bytes.fromhex(root)},'address':c.contract_address}
    decoder=SimpleNamespace(process_receipt=Mock(return_value=[event]),get_logs=Mock(return_value=[{'transactionHash':txhash}]))
    c.contract=SimpleNamespace(events=SimpleNamespace(HashAnchored=Mock(return_value=decoder)),decode_function_input=Mock(return_value=(SimpleNamespace(fn_name='anchor'),{'root':bytes.fromhex(root)})))
    c.web3=SimpleNamespace(eth=SimpleNamespace(chain_id=31337,block_number=2,get_transaction_receipt=Mock(return_value=mined),get_transaction=Mock(return_value=tx),get_block=Mock(return_value=block),get_transaction_count=Mock(return_value=1)))
    c.is_anchored=Mock(return_value=True)
    return c,root,tx,event


def test_lost_receipt_resolved_from_actual_event_api(client):
    c,root,_,_=client;r=c.recover_anchor(root)
    assert r.confirmed and r.root_hash==root and r.transaction_hash=='0x'+'1'*64
    c.contract.events.HashAnchored().get_logs.assert_called_once()


@pytest.mark.parametrize('case',['chain','recipient','sender','value','root','event_address','revert','reorg','confirmations','ambiguous_logs','wrong_function'])
def test_invalid_chain_evidence_is_rejected(client,case):
    c,root,tx,event=client
    if case=='chain':c.web3.eth.chain_id=1
    elif case=='recipient':tx['to']='0x'+'4'*40
    elif case=='sender':tx['from']='0x'+'4'*40
    elif case=='value':tx['value']=1
    elif case=='root':event['args']['root']=bytes.fromhex('f'*64)
    elif case=='event_address':event['address']='0x'+'4'*40
    elif case=='revert':c.web3.eth.get_transaction_receipt.return_value=AttributeDict({**dict(c.web3.eth.get_transaction_receipt.return_value),'status':0})
    elif case=='reorg':c.web3.eth.get_block.return_value=AttributeDict({'hash':b'wrong','timestamp':1})
    elif case=='confirmations':c.confirmations=2
    elif case=='ambiguous_logs':c.contract.events.HashAnchored().get_logs.return_value=[]
    elif case=='wrong_function':c.contract.decode_function_input.return_value=(SimpleNamespace(fn_name='other'),{'root':bytes.fromhex(root)})
    with pytest.raises(RuntimeError):c.recover_anchor(root)


def test_pending_unknown_transaction_refuses_new_anchor(client):
    c,root,_,_=client;c.is_anchored.return_value=False
    c.web3.eth.get_transaction_count.side_effect=lambda account,tag:2 if tag=='pending' else 1
    with pytest.raises(RuntimeError,match='Pending'):c.recover_anchor(root)


def test_unanchored_without_receipt_or_pending_tx_returns_none(client):
    c,root,_,_=client;c.is_anchored.return_value=False
    assert c.recover_anchor(root) is None
    with pytest.raises(RuntimeError,match='no anchored'):c.recover_anchor(root,'0x'+'1'*64)
