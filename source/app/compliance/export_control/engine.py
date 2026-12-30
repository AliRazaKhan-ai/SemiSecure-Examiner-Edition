from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from rapidfuzz import fuzz

from app.compliance.common import Finding
from app.compliance.validation import validate_export_inputs


def norm(value: str) -> str:
    return " ".join(re.sub(r"[^A-Z0-9 ]+", " ", value.upper()).split())


class ExportControlEngine:
    def __init__(self, config: dict, root: Path):
        self.c = config
        self.root = root

    def _screening_source(self):
        metadata = {"status": "UNAVAILABLE", "reason": "screening_source_unavailable",
                    "demonstration_only": True, "legal_authority": False}
        try:
            raw = (self.root / self.c["restricted_parties"]["path"]).read_bytes()
        except FileNotFoundError:
            return [], {**metadata, "reason": "screening_source_missing"}
        except OSError:
            return [], {**metadata, "reason": "screening_source_unreadable"}
        metadata["sha256"] = hashlib.sha256(raw).hexdigest()
        try:
            document = json.loads(raw)
        except (ValueError, UnicodeError):
            return [], {**metadata, "reason": "screening_source_malformed"}
        if not isinstance(document, dict):
            return [], {**metadata, "reason": "screening_source_invalid_schema"}
        for key in ("source", "schema_version", "retrieved_at_utc", "version"):
            metadata[key] = document.get(key)
        records = document.get("results")
        if (document.get("schema_version") != "1.0" or not isinstance(records, list)
                or not isinstance(document.get("source"), str) or not document["source"].strip()):
            return [], {**metadata, "reason": "screening_source_invalid_schema_or_provenance"}
        if not records:
            return [], {**metadata, "reason": "screening_population_empty_unverified"}
        for record in records:
            if (not isinstance(record, dict) or not isinstance(record.get("name"), str)
                    or not norm(record["name"]) or record.get("action") != "DENY"
                    or not isinstance(record.get("source_list"), str) or not record["source_list"].strip()
                    or not isinstance(record.get("aliases", []), list)
                    or any(not isinstance(alias, str) or not norm(alias) for alias in record.get("aliases", []))):
                return [], {**metadata, "reason": "screening_record_invalid"}
        contract = self.c.get("decision_contract", {})
        if document["source"] != contract.get("screening_source"):
            return [], {**metadata, "reason": "screening_source_not_supported_by_demo_contract"}
        # No legal freshness threshold is invented. The configured development
        # population is explicitly synthetic and cannot authorize a real export.
        return records, {**metadata, "status": "AVAILABLE", "reason": "supported_demonstration_population",
                         "freshness": "NOT_VALIDATED_DEMONSTRATION_DATA"}

    def _screen(self, name, records, source):
        if not norm(name):
            return Finding("restricted_party", "UNAVAILABLE", 0.0, ("party_name_missing",), {"matched": {}})
        if source["status"] != "AVAILABLE":
            return Finding("restricted_party", "UNAVAILABLE", 0.0, (source["reason"],), {"matched": {}})
        best, hit = 0.0, {}
        for record in records:
            for candidate in [record["name"]] + record.get("aliases", []):
                value = float(fuzz.WRatio(norm(name), norm(candidate)))
                if value > best:
                    best, hit = value, record
        settings = self.c["restricted_parties"]
        status = ("MATCH" if best >= settings["deny_threshold"] else
                  "POSSIBLE_MATCH" if best >= settings["review_threshold"] else "CLEAR")
        return Finding("restricted_party", status, best / 100, (f"best fuzzy match {best:.1f}%",), {"matched": hit})

    def evaluate(self, item: dict, tx: dict, parties: dict) -> dict:
        validate_export_inputs(item, tx, parties)
        missing = [f"transaction.{key}" for key in ("destination_country", "end_use", "end_user_type")
                   if not tx.get(key, "").strip()]
        missing += [f"item.{key}" for key in ("subject_to_ear", "defense_related", "specially_designed_for_military")
                    if key not in item]
        if "technical_data_transfer" not in tx:
            missing.append("transaction.technical_data_transfer")
        for role in ("end_user", "supplier"):
            if not norm(parties.get(role, {}).get("name", "")):
                missing.append(f"parties.{role}.name")
        tags = {value.lower() for value in item.get("tags", [])}
        end, dest = tx.get("end_use", "").lower(), tx.get("destination_country", "").strip().upper()
        usml, eccn = item.get("usml_category", "").strip(), item.get("eccn", "").strip().upper()
        if not (usml or eccn):
            missing.append("item.classification")
        military = (item.get("specially_designed_for_military", False) or item.get("defense_related", False)
                    or any(term in end or term in tags for term in self.c["itar"]["military_indicators"]))
        itar_status = "ITAR_CONTROLLED" if usml else "POTENTIALLY_ITAR" if military else "NOT_INDICATED"
        itar = Finding("itar", itar_status, 1.0 if usml else .85 if military else .1,
                       ("Demonstration USML/defense indicators evaluated",), {"usml_category": usml or None})
        prohibited = any(term in end for term in self.c["ear"]["prohibited_end_use_terms"])
        restricted = dest in self.c["ear"]["restricted_destinations"]
        military_user = any(term in tx.get("end_user_type", "").lower() for term in self.c["ear"]["military_end_user_terms"])
        if prohibited:
            ear_status = "PROHIBITED_END_USE"
        elif restricted or military_user:
            ear_status = "LICENSE_REQUIRED"
        elif eccn in self.c["ear"]["controlled_eccns"]:
            ear_status = "LICENSE_REVIEW"
        elif eccn in self.c.get("decision_contract", {}).get("clear_classifications", []):
            ear_status = "ECCN_REVIEWED"
        else:
            ear_status = "CLASSIFICATION_UNRESOLVED"
        ear = Finding("ear", ear_status, .8, ("Demonstration classification/end-use evaluated",),
                      {"eccn": eccn or None, "destination": dest})
        records, source = self._screening_source()
        findings = {role: self._screen(parties.get(role, {}).get("name", ""), records, source)
                    for role in ("end_user", "supplier")}
        severity = {"CLEAR": 0, "UNAVAILABLE": 1, "POSSIBLE_MATCH": 2, "MATCH": 3}
        party = max(findings.values(), key=lambda finding: severity[finding.status])
        reasons = []
        if party.status == "MATCH" or prohibited:
            decision = "DENIED"
            reasons.append("restricted_party_match" if party.status == "MATCH" else "prohibited_end_use")
        elif missing or source["status"] != "AVAILABLE":
            decision = "HOLD"
            reasons += ["missing_evidence:" + field for field in missing]
            if source["status"] != "AVAILABLE": reasons.append(source["reason"])
        elif itar_status == "ITAR_CONTROLLED" or ear_status in {"LICENSE_REQUIRED", "LICENSE_REVIEW"}:
            decision = "LICENSE_REQUIRED"
            reasons.append("license_or_classification_review_required")
        elif (itar_status == "POTENTIALLY_ITAR" or party.status == "POSSIBLE_MATCH"
              or ear_status == "CLASSIFICATION_UNRESOLVED" or item.get("subject_to_ear") is not True
              or tx.get("technical_data_transfer") is True):
            decision = "MANUAL_REVIEW"
            reasons.append("possible_match_or_unresolved_jurisdiction_classification_transfer")
        else:
            decision = "APPROVED"
            reasons.append("supported_clear_demonstration_inputs")
        return {
            "jurisdiction": "ITAR" if itar_status != "NOT_INDICATED" else "EAR",
            "classification": usml or eccn or "UNRESOLVED", "decision": decision,
            "license_status": ("REQUIRED" if decision == "LICENSE_REQUIRED" else "PROHIBITED" if decision == "DENIED"
                               else "NLR_CANDIDATE" if decision == "APPROVED" else "REVIEW"),
            "confidence": .95 if decision in {"DENIED", "APPROVED"} else .65,
            "requires_human_review": decision != "APPROVED", "reasons": reasons, "missing_evidence": missing,
            "itar": itar.to_dict(), "ear": ear.to_dict(), "restricted_party": party.to_dict(),
            "restricted_parties": {role: finding.to_dict() for role, finding in findings.items()},
            "screening_evidence": source, "ruleset_version": self.c["ruleset_version"],
            "approval_evidence_complete": decision == "APPROVED", "demonstration_only": True,
            "legal_authority": False, "decision_contract_version": "demo-compliance-v1",
        }
