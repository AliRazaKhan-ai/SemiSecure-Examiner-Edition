"""High-level Fabric provenance transaction operations."""
from __future__ import annotations

import secrets
from datetime import UTC, datetime
from typing import Any

from app.blockchain.common.hashing import canonical_json_bytes, provenance_digest, require_sha256
from app.blockchain.common.schemas import FabricSubmission
from app.blockchain.fabric.client import FabricClient
from app.blockchain.fabric.private_data import transient_json


class FabricTransactions:
    def __init__(self, client: FabricClient) -> None:
        self.client = client

    def record_provenance(
        self,
        record: dict[str, Any],
        *,
        sensitive: dict[str, Any] | None = None,
    ) -> FabricSubmission:
        scan_id = record["scan_id"]
        chip_id = record["chip_id"]
        if not isinstance(scan_id, str) or not scan_id.strip() or not isinstance(chip_id, str) or not chip_id.strip():
            raise ValueError("scan_id and chip_id must be nonempty strings")
        private = {
            "schema_version": "2.0", "scan_id": scan_id, "chip_id": chip_id,
            "nonce": secrets.token_hex(32), "provenance": record,
            "supplemental": sensitive,
        }
        # Salt the private commitment to resist guessing low-entropy evidence.
        shared = {"schema_version": "2.0", "scan_id": scan_id, "chip_id": chip_id,
                  "private_data_hash": provenance_digest(private)}
        record_hash = provenance_digest(shared)
        arguments = [scan_id, chip_id, record_hash, canonical_json_bytes(shared).decode("utf-8")]
        transient = transient_json("sensitiveRecord", private)
        metadata = self.client.evaluate("GetNetworkMetadata")
        if not isinstance(metadata, dict) or metadata.get("schema_version") != "2.0":
            raise RuntimeError("Fabric schema 2.0 upgrade is required before provenance submission")
        tx_id = self.client.submit("RecordProvenance", arguments, transient=transient)
        committed = self.client.evaluate("GetProvenance", [scan_id])
        if (not isinstance(committed, dict) or committed.get("record_hash") != record_hash
                or committed.get("record_json") != arguments[3]
                or committed.get("scan_id") != scan_id or committed.get("chip_id") != chip_id
                or committed.get("private_data_hash") != shared["private_data_hash"]
                or committed.get("fabric_transaction_id") != tx_id
                or not committed.get("owner_msp") or not committed.get("owner_id")
                or committed.get("revoked") is not False):
            raise RuntimeError("Fabric committed provenance readback failed integrity/ownership checks")
        return FabricSubmission(
            scan_id=scan_id,
            chip_id=chip_id,
            record_hash=record_hash,
            transaction_id=tx_id,
            committed=True,
            channel=self.client.channel,
            chaincode=self.client.chaincode,
            submitted_at_utc=datetime.now(UTC).isoformat(),
        )

    def update_anchor(self, scan_id: str, root_hash: str, ethereum_tx_hash: str) -> str:
        require_sha256(root_hash, field="root_hash")
        return self.client.submit("AttachEthereumAnchor", [scan_id, root_hash, ethereum_tx_hash])

    def revoke(self, scan_id: str, reason_hash: str) -> str:
        require_sha256(reason_hash, field="reason_hash")
        return self.client.submit("RevokeProvenance", [scan_id, reason_hash])
