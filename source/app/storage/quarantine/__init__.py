"""Read stored quarantine runs and assemble create-only incident summaries.

Shared supplier/design identifiers identify review candidates, not proof of
compromise or custody. Real revocation/notification/reporting is not performed.
The separately labelled lifecycle simulation records response acknowledgements.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from app.storage.event_store.locking import FileLock
from app.storage.snapshots.atomic_writer import atomic_write_json

RUNS_ROOT = Path("data/integrated_runs")
INCIDENT_ROOT = Path("data/incidents")


@dataclass
class Incident:
    incident_id: str
    opened_at_utc: str
    scan_id: str
    chip_id: str
    decision: str
    stopped_stage: str
    linkage: dict[str, str] = field(default_factory=dict)
    affected: list[dict[str, str]] = field(default_factory=list)
    actions: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id,
            "opened_at_utc": self.opened_at_utc,
            "trigger": {
                "scan_id": self.scan_id,
                "chip_id": self.chip_id,
                "deployment_decision": self.decision,
                "stopped_stage": self.stopped_stage,
            },
            "linkage": self.linkage,
            "affected_assets": self.affected,
            "required_actions": self.actions,
            "note": (
                "Local review summary only. No certificate/ledger revocation, notification, "
                "recall, replacement or regulatory submission was performed."
            ),
        }


def inventory_runs(root: Path) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
    runs, excluded = [], []
    if not root.is_dir():
        return runs, [{"path": str(root), "reason": "missing_run_directory"}]
    for path in sorted(root.glob("*/run.json")):
        try:
            if root.is_symlink() or path.parent.is_symlink() or path.is_symlink():
                raise ValueError("symlink")
            if path.stat().st_size > 2*1024*1024:
                raise ValueError("oversized")
            run = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(run, dict) or any(not isinstance(run.get(k), str) or not run[k] for k in ("chip_id", "scan_id")):
                raise ValueError("invalid_run_identity")
            runs.append(run)
        except (OSError, ValueError) as exc:
            excluded.append({"path": str(path), "reason": type(exc).__name__})
    return runs, excluded


def _load_runs() -> list[dict[str, Any]]:
    return inventory_runs(RUNS_ROOT)[0]


def _linkage(run: dict[str, Any]) -> dict[str, str]:
    """Return the identifiers that tie a chip to others from the same source."""
    links: dict[str, str] = {}

    stages = run.get("stages")
    if not isinstance(stages, list):
        return links
    mapping = lambda value: value if isinstance(value, dict) else {}
    for stage in stages:
        if not isinstance(stage, dict):
            continue
        result = stage.get("result") or {}
        if not isinstance(result, dict):
            continue
        metadata = mapping(mapping(result.get("payload")).get("metadata")) or result

        supplier = mapping(metadata.get("supplier")).get("name")
        if isinstance(supplier, str) and supplier:
            links.setdefault("supplier", str(supplier))

        hardware = mapping(mapping(result.get("service_output")).get("results")) or mapping(metadata.get("hardware_security"))
        for key in ("yosys", "verilator"):
            block = mapping(hardware.get(key))
            for digest_key in ("rtl_digest", "netlist_digest", "candidate_digest"):
                value = block.get(digest_key)
                if isinstance(value, str) and value:
                    links.setdefault(digest_key, str(value))

    return links


def open_incident(scan_id: str) -> Incident | None:
    """Assemble an incident for a quarantined scan. Returns None if not found."""
    runs = _load_runs()
    matching = [r for r in runs if r.get("scan_id") == scan_id]
    if len(matching) > 1:
        raise ValueError("Ambiguous duplicate scan ID")
    trigger = matching[0] if matching else None

    if trigger is None:
        return None

    if trigger.get("quarantined") is not True:
        raise ValueError("Incident requires a quarantined scan")
    links = _linkage(trigger)

    affected: list[dict[str, str]] = []
    for run in runs:
        if str(run.get("scan_id")) == scan_id:
            continue
        shared = {k: v for k, v in _linkage(run).items() if links.get(k) == v}
        if shared:
            affected.append(
                {
                    "scan_id": str(run.get("scan_id")),
                    "chip_id": str(run.get("chip_id")),
                    "deployment_decision": str(run.get("deployment_decision")),
                    "shared": ", ".join(sorted(shared)),
                }
            )

    incident_id = hashlib.sha256(
        f"{scan_id}{trigger.get('chip_id')}".encode()
    ).hexdigest()[:16]

    incident = Incident(
        incident_id=incident_id,
        opened_at_utc=datetime.now(UTC).isoformat(timespec="seconds"),
        scan_id=scan_id,
        chip_id=str(trigger.get("chip_id")),
        decision=str(trigger.get("deployment_decision")),
        stopped_stage=str(trigger.get("stopped_stage")),
        linkage=links,
        affected=sorted(affected, key=lambda a: a["chip_id"]),
    )

    incident.actions = [
        f"Review the {len(affected)} candidate chip(s) sharing evidence with {incident.chip_id}; shared evidence does not prove compromise.",
        "Review provenance revocation separately from CA certificate revocation. Neither is performed here; each needs authorized evidence and approval.",
        "Notify supplier/receivers only after explicit authorization. No notification was sent.",
        "Use scripts/lifecycle.py --simulation for tracked response exercises, including recall, replacement and report review.",
        "Regulatory reporting requires an authoritative reviewer and recipient. No regulatory submission was sent.",
        "This summary is create-only; reopening cannot overwrite recorded history.",
    ]

    return incident


def save_incident(incident: Incident) -> Path:
    from app.hardware.digital_twin.lifecycle import identifier
    identifier(incident.incident_id)
    path = INCIDENT_ROOT / f"{incident.incident_id}.json"
    if INCIDENT_ROOT.is_symlink() or path.is_symlink() or (INCIDENT_ROOT/'.lock').is_symlink():
        raise ValueError("Symlink incident store is forbidden")
    with FileLock(INCIDENT_ROOT/'.lock'):
        if path.exists():
            existing = json.loads(path.read_text())
            if existing.get('trigger', {}).get('scan_id') != incident.scan_id or existing.get('trigger', {}).get('chip_id') != incident.chip_id:
                raise ValueError("Existing incident identity conflict")
            return path
        atomic_write_json(path, incident.to_dict())
    return path


def list_quarantined() -> list[dict[str, str]]:
    """Quarantined runs from the integrated pipeline.

    Phase3Orchestrator.quarantine_list covers the legacy path only; the integrated
    pipeline sets run["quarantined"] and nothing collected them.
    """
    # One entry per chip, from its most recent quarantined run. Repeated scans of the
    # same chip during testing would otherwise appear as separate incidents.
    latest: dict[str, dict[str, str]] = {}

    for run in _load_runs():
        if not run.get("quarantined"):
            continue
        chip = str(run.get("chip_id"))
        entry = {
            "scan_id": str(run.get("scan_id")),
            "chip_id": chip,
            "deployment_decision": str(run.get("deployment_decision")),
            "stopped_stage": str(run.get("stopped_stage")),
            "completed_at_utc": str(run.get("completed_at_utc") or ""),
        }
        if chip not in latest or entry["completed_at_utc"] > latest[chip]["completed_at_utc"]:
            latest[chip] = entry

    return sorted(latest.values(), key=lambda r: r["chip_id"])
