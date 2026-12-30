from app.compliance.common import canonical_hash
from app.compliance.validation import mapping, score, validate_ai


class PolicyEngine:
    def __init__(self, config: dict):
        self.c = config

    def decide(self, export: dict, supplier: dict, ai: dict) -> dict:
        mapping(export, "export_control")
        mapping(supplier, "supplier_risk")
        analysis = validate_ai(ai)
        for obj, keys, prefix in ((supplier, ("risk_score", "confidence"), "supplier_risk"),
                                  (export, ("confidence",), "export_control")):
            for key in keys:
                if key in obj: score(obj[key], f"{prefix}.{key}")
        missing = ([f"ai.{key}" for key in ("risk_score", "confidence_score") if key not in analysis]
                   + [f"supplier_risk.{key}" for key in ("risk_score", "confidence") if key not in supplier]
                   + (["export_control.confidence"] if "confidence" not in export else []))
        ar, ac = analysis.get("risk_score", 0), analysis.get("confidence_score", 0)
        sr, ed = supplier.get("risk_score", 0), export.get("decision")
        if not isinstance(ed, str):
            ed = None
        thresholds = self.c["thresholds"]
        if ed == "DENIED" or ar >= thresholds["deny_ai_risk"]:
            decision, status, reason = "DENIED", "FAILED", "Export denial or critical AI risk"
        elif missing:
            decision, status, reason = "HOLD", "HOLD", "Missing policy evidence: " + ", ".join(missing)
        elif ed == "LICENSE_REQUIRED":
            decision, status, reason = "LICENSE_REQUIRED", "HOLD", "License required"
        elif ed == "HOLD" or ed not in {"APPROVED", "MANUAL_REVIEW"}:
            decision, status, reason = "HOLD", "HOLD", "Export evidence held, missing or unsupported decision"
        elif sr >= thresholds["hold_supplier_risk"]:
            decision, status, reason = "HOLD", "HOLD", "Supplier risk too high"
        elif ed == "MANUAL_REVIEW" or ac < thresholds["minimum_ai_confidence"]:
            decision, status, reason = "MANUAL_REVIEW", "HOLD", "Unresolved classification or insufficient AI confidence"
        elif export.get("approval_evidence_complete") is not True:
            decision, status, reason = "HOLD", "HOLD", "Explicit complete export approval evidence required"
        else:
            decision, status, reason = "APPROVED", "PASSED", "All supported demonstration gates passed"
        result = {
            "decision": decision, "status": status,
            "confidence": (ac + supplier.get("confidence", 0) + export.get("confidence", 0)) / 3,
            "risk_score": max(ar, sr, 1 if decision == "DENIED" else .65 if decision in {"HOLD", "LICENSE_REQUIRED"}
                              else .4 if decision == "MANUAL_REVIEW" else 0),
            "deployment_recommendation": ("DEPLOY" if decision == "APPROVED" else "BLOCK" if decision == "DENIED"
                                          else "DO_NOT_DEPLOY_PENDING_REVIEW"),
            "requires_human_review": decision != "APPROVED", "reasons": [reason] + export.get("reasons", []),
            "export_control": export, "supplier_risk": supplier, "ai": analysis,
            "policy_version": self.c.get("version", "2.0"), "decision_contract_version": "demo-compliance-v1",
            "demonstration_only": True, "legal_authority": False,
        }
        result["integrity_hash"] = canonical_hash(result)
        return result
