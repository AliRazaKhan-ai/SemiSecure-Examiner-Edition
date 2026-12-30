from types import SimpleNamespace
from unittest.mock import Mock
import json
import pytest
from app.blockchain.common.hashing import provenance_digest
from app.integration.incoming_provenance import verify_claim

@pytest.fixture
def example():
    binding={"scan_id":"source","fabric_transaction_id":"a"*64}
    private={"schema_version":"2.0","chip_id":"chip","scan_id":"source"}
    shared={**private,"private_data_hash":provenance_digest(private)}
    expected=provenance_digest(shared)
    service=Mock()
    record={**shared,"record_json":json.dumps(shared),"revoked":False,"record_hash":expected,
            "fabric_transaction_id":"a"*64,"ethereum_transaction_hash":"tx","ethereum_anchor_root":expected}
    service.fabric_query.record.return_value=record
    service.fabric_client.evaluate.return_value=private
    service.ethereum_client.recover_anchor.return_value=SimpleNamespace(confirmed=True,transaction_hash="tx",root_hash=expected)
    return service,binding,shared,record

@pytest.mark.parametrize("case,expected",[
    ("clean","MATCH"),("changed","FABRIC_RECORD_DIGEST_MISMATCH"),("replay","PRESENTED_IDENTITY_MISMATCH"),
    ("absent","REQUIRED_RECORD_MISSING"),("malformed","INVALID_PRESENTED_RECORD"),("peer","FABRIC_EVIDENCE_UNAVAILABLE"),
    ("batch","BATCH_MEMBERSHIP_UNVERIFIED"),("receipt","ANCHOR_UNVERIFIED"),("removed_binding","TRUSTED_REFERENCE_MISSING"),
    ("revoked","FABRIC_REFERENCE_CONFLICT"),("wrong_tx","FABRIC_REFERENCE_CONFLICT")])
def test_historical_claim(example,case,expected):
    service,binding,shared,record=example
    if case=="changed": shared["private_data_hash"]="b"*64
    if case=="replay": shared["scan_id"]="other"
    if case=="absent": shared=None
    if case=="malformed": shared={}
    if case=="peer": service.fabric_query.record.side_effect=ConnectionError()
    if case=="batch": record["ethereum_anchor_root"]="e"*64
    if case=="receipt": service.ethereum_client.recover_anchor.return_value=None
    if case=="removed_binding": binding=None
    if case=="revoked": record["revoked"]=True
    if case=="wrong_tx": binding["fabric_transaction_id"]="e"*64
    result=verify_claim(service,binding,shared,"chip","current")
    assert result["reason"]==expected
    assert result["passed"]==(case=="clean")
