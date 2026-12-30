"""Shared shape/range validation; missing evidence is handled as a policy hold."""

import math
import re


class ComplianceValidationError(ValueError):
    """Malformed input that must be rejected before persistence."""


SUPPLIER_SCORES = (
    "country_risk", "custody_gap_ratio", "certificate_risk", "sbom_mismatch_ratio",
    "threat_intel_score", "counterfeit_history", "financial_distress",
)


def mapping(value, field):
    if not isinstance(value, dict):
        raise ComplianceValidationError(f"{field} must be an object")
    return value


def score(value, field):
    if (isinstance(value, bool) or not isinstance(value, (int, float))
            or not 0 <= value <= 1 or not math.isfinite(value)):
        raise ComplianceValidationError(f"{field} must be a finite number between 0 and 1")
    return float(value)


def strings(obj, fields, prefix):
    for field in fields:
        if field in obj and not isinstance(obj[field], str):
            raise ComplianceValidationError(f"{prefix}.{field} must be a string")


def booleans(obj, fields, prefix):
    for field in fields:
        if field in obj and not isinstance(obj[field], bool):
            raise ComplianceValidationError(f"{prefix}.{field} must be a boolean")


def validate_export_inputs(item, transaction, parties):
    mapping(item, "item")
    mapping(transaction, "transaction")
    mapping(parties, "parties")
    strings(item, ("eccn", "usml_category"), "item")
    booleans(item, ("subject_to_ear", "defense_related", "specially_designed_for_military"), "item")
    if "tags" in item and (not isinstance(item["tags"], list)
                           or any(not isinstance(v, str) for v in item["tags"])):
        raise ComplianceValidationError("item.tags must be an array of strings")
    strings(transaction, ("destination_country", "end_use", "end_user_type"), "transaction")
    booleans(transaction, ("technical_data_transfer",), "transaction")
    country = transaction.get("destination_country", "").strip()
    if country and not re.fullmatch(r"[A-Za-z]{2}", country):
        raise ComplianceValidationError("transaction.destination_country must be a two-letter code")
    for role in ("supplier", "end_user"):
        if role in parties:
            strings(mapping(parties[role], f"parties.{role}"), ("name",), f"parties.{role}")


def validate_ai(ai):
    mapping(ai, "ai")
    decision = mapping(ai.get("decision", ai), "ai.decision")
    for key in ("risk_score", "confidence_score"):
        if key in decision:
            score(decision[key], f"ai.{key}")
    return decision


def validate_request(payload):
    mapping(payload, "request")
    scan = payload.get("scan_id")
    if (not isinstance(scan, str)
            or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", scan)):
        raise ComplianceValidationError("scan_id must be a nonempty safe identifier (maximum 128 characters)")
    validate_export_inputs(payload.get("item", {}), payload.get("transaction", {}), payload.get("parties", {}))
    supplier = mapping(payload.get("supplier", {}), "supplier")
    strings(supplier, ("supplier_id", "name", "country"), "supplier")
    for key in SUPPLIER_SCORES:
        if key in supplier:
            score(supplier[key], f"supplier.{key}")
    if "ai" in payload:
        validate_ai(payload["ai"])
    booleans(payload, ("anchor_to_blockchain",), "request")


def missing_supplier_evidence(supplier, parties):
    missing = [f"supplier.{key}" for key in ("supplier_id", "name", "country")
               if not supplier.get(key, "").strip()]
    # country risk can be resolved by the configured country table. Other factors
    # must be explicit; omitted evidence must not silently become a zero risk.
    missing += [f"supplier.{key}" for key in SUPPLIER_SCORES[1:] if key not in supplier]
    supplied = " ".join(supplier.get("name", "").upper().split())
    screened = " ".join(parties.get("supplier", {}).get("name", "").upper().split())
    if supplied != screened:
        missing.append("supplier.name must match the screened parties.supplier.name")
    return missing
