"""Verify an incoming historical claim against operator-bound ledger evidence."""
import json
import re

from app.blockchain.common.hashing import provenance_digest


def verify_claim(service, binding, presented, chip_id, current_scan):
    evidence = {"chip_id": chip_id, "current_scan_id": current_scan}

    def outcome(reason):
        return {**evidence, "passed": reason == "MATCH", "reason": reason}

    if not isinstance(binding, dict):
        return outcome("TRUSTED_REFERENCE_MISSING")
    source = binding.get("scan_id")
    tx = binding.get("fabric_transaction_id")
    if not isinstance(source, str) or not source or not isinstance(tx, str) or not re.fullmatch("[0-9a-f]{64}", tx):
        return outcome("TRUSTED_REFERENCE_INVALID")
    evidence["source_scan_id"] = source
    if source == current_scan:
        return outcome("HISTORICAL_REFERENCE_REQUIRED")
    if presented is None:
        return outcome("REQUIRED_RECORD_MISSING")
    if not isinstance(presented, dict) or presented.get("schema_version") != "2.0":
        return outcome("INVALID_PRESENTED_RECORD")
    if set(presented) != {"schema_version", "chip_id", "scan_id", "private_data_hash"}:
        return outcome("INVALID_PRESENTED_RECORD")
    presented_hash = presented["private_data_hash"]
    if not isinstance(presented_hash, str) or not re.fullmatch("[0-9a-f]{64}", presented_hash):
        return outcome("INVALID_PRESENTED_RECORD")
    if (presented.get("scan_id"), presented.get("chip_id")) != (source, chip_id):
        return outcome("PRESENTED_IDENTITY_MISMATCH")
    try:
        record = service.fabric_query.record(source)
        shared = json.loads(record["record_json"])
        private = service.fabric_client.evaluate("GetSensitiveEvidence", [source])
        if isinstance(private, str):
            private = json.loads(private)
        for item in (record, shared, private):
            if (item["scan_id"], item["chip_id"]) != (source, chip_id):
                return outcome("FABRIC_REFERENCE_CONFLICT")
        expected = provenance_digest(shared)
        if (record.get("revoked") is not False or record["fabric_transaction_id"] != tx
                or shared["schema_version"] != "2.0" or private["schema_version"] != "2.0"
                or expected != record["record_hash"]
                or provenance_digest(private) != shared["private_data_hash"]
                or shared["private_data_hash"] != record["private_data_hash"]):
            return outcome("FABRIC_REFERENCE_CONFLICT")
    except Exception:
        return outcome("FABRIC_EVIDENCE_UNAVAILABLE")
    anchor_tx = record.get("ethereum_transaction_hash")
    root = record.get("ethereum_anchor_root")
    if not anchor_tx or not root:
        return outcome("ANCHOR_REFERENCE_MISSING")
    if root != expected:
        return outcome("BATCH_MEMBERSHIP_UNVERIFIED")
    try:
        receipt = service.ethereum_client.recover_anchor(root, anchor_tx)
        if not receipt or not receipt.confirmed or receipt.transaction_hash != anchor_tx or receipt.root_hash != root:
            return outcome("ANCHOR_UNVERIFIED")
    except Exception:
        return outcome("ANCHOR_UNVERIFIED")
    observed = provenance_digest(presented)
    evidence.update(expected_digest=expected, observed_digest=observed,
                    fabric_transaction_id=tx, ethereum_transaction_hash=anchor_tx)
    return outcome("MATCH" if observed == expected else "FABRIC_RECORD_DIGEST_MISMATCH")

