"""Exercise actual serialization; submission and event storage are explicit fakes."""
import base64
import json
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.blockchain.common.hashing import provenance_digest
from app.blockchain.fabric.transactions import FabricTransactions
from app.blockchain.service import BlockchainService


def client():
    transport = SimpleNamespace(channel="isolated", chaincode="test", submit=Mock(return_value="fake-tx"))
    def evaluate(name, args=()):
        if name == "GetNetworkMetadata": return {"schema_version": "2.0"}
        submitted = transport.submit.call_args.args[1]
        shared = json.loads(submitted[3])
        return {"scan_id": submitted[0], "chip_id": submitted[1], "record_hash": submitted[2],
                "record_json": submitted[3], "private_data_hash": shared["private_data_hash"],
                "owner_msp": "Org1MSP", "owner_id": "alice", "revoked": False,
                "fabric_transaction_id": "fake-tx"}
    transport.evaluate = Mock(side_effect=evaluate)
    return transport


def test_only_allowlisted_fields_shared_and_full_ingestion_kept_private(tmp_path):
    transport = client()
    store = Mock()
    store.snapshot.return_value = {"chip_id": "chip", "latest_payload": {"unrelated": True}}
    store.events.return_value = [SimpleNamespace(to_dict=lambda: {
        "event_type": "ingested", "payload": {"metadata": {"supplier": "CONFIDENTIAL"},
        "evidence": {"capture": "SECRET-CAPTURE"}, "digital_twin": "PRIVATE-TWIN"}})]
    service = BlockchainService(root=tmp_path, config={}, event_store=store, publisher=None)
    service.fabric_transactions = FabricTransactions(transport)
    result = service.record_scan("scan", "correlation")
    name, args = transport.submit.call_args.args
    transient = transport.submit.call_args.kwargs["transient"]
    shared = json.loads(args[3])
    raw = base64.b64decode(transient["sensitiveRecord"])
    private = json.loads(raw)
    assert name == "RecordProvenance"
    assert set(shared) == {"schema_version", "scan_id", "chip_id", "private_data_hash"}
    assert shared["private_data_hash"] == provenance_digest(private)
    assert args[2] == provenance_digest(shared) == result["fabric"]["record_hash"]
    assert "CONFIDENTIAL" in raw.decode() and "SECRET-CAPTURE" in raw.decode() and "PRIVATE-TWIN" in raw.decode()
    for secret in ("CONFIDENTIAL", "SECRET-CAPTURE", "PRIVATE-TWIN", "events", "hardware", "supplier"):
        assert secret not in args[3]
    assert len(private["nonce"]) == 64
    assert private["scan_id"] == private["provenance"]["scan_id"] == args[0]
    assert private["chip_id"] == private["provenance"]["chip_id"] == args[1]


def test_direct_caller_cannot_inject_shared_fields_and_commitment_is_salted():
    transport = client(); tx = FabricTransactions(transport)
    record = {"scan_id": "s", "chip_id": "c", "private_data_hash": "attacker", "unexpected": "SECRET"}
    tx.record_provenance(record, sensitive={"supplier": "PRIVATE"})
    first = transport.submit.call_args
    tx.record_provenance(record, sensitive={"supplier": "PRIVATE"})
    assert first.args[1][2] != transport.submit.call_args.args[1][2]
    shared = json.loads(first.args[1][3])
    private = json.loads(base64.b64decode(first.kwargs["transient"]["sensitiveRecord"]))
    assert "unexpected" not in shared and shared["private_data_hash"] != "attacker"
    assert private["supplemental"] == {"supplier": "PRIVATE"}


@pytest.mark.parametrize("value", [None, 1, "", " ", False])
@pytest.mark.parametrize("field", ["scan_id", "chip_id"])
def test_invalid_identity_stops_before_submission(value, field):
    transport = client(); record = {"scan_id": "s", "chip_id": "c", field: value}
    with pytest.raises(ValueError): FabricTransactions(transport).record_provenance(record)
    transport.submit.assert_not_called()


def test_nonfinite_evidence_stops_before_submission():
    transport = client()
    with pytest.raises(ValueError):
        FabricTransactions(transport).record_provenance({"scan_id": "s", "chip_id": "c", "score": float("nan")})
    transport.submit.assert_not_called()


@pytest.mark.parametrize("metadata", [None, {}, {"schema_version": "1.0"}])
def test_legacy_chaincode_denied_before_submission(metadata):
    transport = client(); transport.evaluate.side_effect = None; transport.evaluate.return_value = metadata
    with pytest.raises(RuntimeError, match="upgrade"):
        FabricTransactions(transport).record_provenance({"scan_id": "s", "chip_id": "c"})
    transport.submit.assert_not_called()


@pytest.mark.parametrize("field,value", [("owner_id", ""), ("owner_msp", ""), ("record_hash", "wrong"),
    ("record_json", "{}"), ("scan_id", "other"), ("chip_id", "other"), ("private_data_hash", "wrong"),
    ("fabric_transaction_id", "wrong"), ("revoked", True)])
def test_committed_readback_must_match(field, value):
    transport = client(); evaluate = transport.evaluate.side_effect
    def corrupted(name, args=()):
        result = evaluate(name, args)
        if name == "GetProvenance": result[field] = value
        return result
    transport.evaluate.side_effect = corrupted
    with pytest.raises(RuntimeError, match="readback"):
        FabricTransactions(transport).record_provenance({"scan_id": "s", "chip_id": "c"})
    assert transport.submit.call_count == 1  # committed write cannot be rolled back by client
