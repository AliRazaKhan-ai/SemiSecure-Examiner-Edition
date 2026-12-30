(() => {
    "use strict";

    const STAGES = Object.freeze([
        ["INGESTION", "Terminal JSON", "Schema and evidence manifest"],
        ["PUF", "PUF Authentication", "Physical chip identity"],
        ["OPENTITAN", "OpenTitan", "Root-of-trust attestation"],
        ["CHIPWHISPERER", "ChipWhisperer", "Power, timing, and EM"],
        ["YOSYS", "Yosys", "RTL and netlist analysis"],
        ["VERILATOR", "Verilator", "Behavioural simulation"],
        ["DIGITAL_TWIN", "Digital Twin", "Lifecycle reconciliation"],
        ["FEATURE_EXTRACTION", "Feature Extraction", "Trusted model inputs"],
        ["TENSORFLOW", "TensorFlow", "Known Trojan classifier"],
        ["PYTORCH", "PyTorch", "Unknown anomaly detector"],
        ["RISK", "Risk Engine", "Explainable score fusion"],
        ["COMPLIANCE", "Compliance", "ITAR, EAR, end use"],
        ["FABRIC", "Hyperledger Fabric", "Permissioned provenance"],
        ["ETHEREUM", "Ethereum Anchor", "External hash timestamp"],
        ["DEPLOYMENT", "Deployment Decision", "Critical infrastructure gate"],
    ]);

    const ALIASES = Object.freeze({
        SCAN: "INGESTION", API: "INGESTION", PUF_AUTHENTICATION: "PUF", OPEN_TITAN: "OPENTITAN",
        SIDE_CHANNEL: "CHIPWHISPERER", FEATURE: "FEATURE_EXTRACTION", TENSOR_FLOW: "TENSORFLOW",
        PY_TORCH: "PYTORCH", RISK_ENGINE: "RISK", COMPLIANCE_ENGINE: "COMPLIANCE",
        HYPERLEDGER: "FABRIC", HYPERLEDGER_FABRIC: "FABRIC", ETHEREUM_ANCHOR: "ETHEREUM",
        DEPLOYMENT_DECISION: "DEPLOYMENT", HARDWARE_TROJAN_ANALYSIS: "TENSORFLOW", PRE_COMPLIANCE_SECURITY_GATES: "FEATURE_EXTRACTION", SUPPLIER_RISK_AND_COMPLIANCE: "COMPLIANCE", BLOCKCHAIN: "FABRIC",
    });

    function canonicalStage(value) {
        const normalized = String(value || "").trim().toUpperCase().replace(/[\s-]+/g, "_");
        return ALIASES[normalized] || normalized;
    }

    // Read only recorded execution results. Fixture expectations and input metadata
    // are intentionally excluded from control completion and model measurements.
    function stageRecord(scan, name) {
        return (Array.isArray(scan?.stages) ? scan.stages : []).find(s => s.stage === name) || null;
    }

    function aiResult(scan) {
        const record = stageRecord(scan, "AI_ANALYSIS");
        return record && ["PASSED", "FAILED", "COMPLETED"].includes(record.status) ? record.result || {} : {};
    }

    function controlEvidence(scan) {
        const controls = Object.fromEntries(STAGES.map(([key]) => [key, {state:"waiting", label:"NOT RECORDED"}]));
        const put = (key, result, passLabel = "RECORDED PASS") => {
            if (result?.passed === false) controls[key] = {state:"failed",label:"FAILED"};
            else if (result?.passed === true) controls[key] = {state:"passed",label:passLabel};
        };
        const ingestion = stageRecord(scan,"INGESTION");
        if (ingestion?.status === "PASSED" && ingestion.result?.event_type === "scan.accepted") put("INGESTION",{passed:true},"ACCEPTED");
        const puf = stageRecord(scan,"PUF_AUTHENTICATION")?.result;
        put("PUF",puf);
        if (puf?.verification_source === "SIMULATION_FIXTURE_GATE") controls.PUF = {state:puf.passed === false ? "failed" : "waiting",label:"FIXTURE GATE"};
        const hardware = stageRecord(scan,"HARDWARE_SECURITY")?.result?.service_output?.results || {};
        for (const [key,name] of [["OPENTITAN","opentitan"],["CHIPWHISPERER","chipwhisperer"],["YOSYS","yosys"],["VERILATOR","verilator"],["DIGITAL_TWIN","digital_twin"]]) put(key,hardware[name]);
        if (hardware.chipwhisperer?.candidate_source_type === "SIMULATED_TRACE" && hardware.chipwhisperer.passed === true) controls.CHIPWHISPERER.label = "SIMULATED PASS";
        const ai = aiResult(scan);
        if (Array.isArray(ai.feature_vector?.values) && ai.feature_vector.values.length) put("FEATURE_EXTRACTION",{passed:true},"RECORDED");
        for (const [key,name] of [["TENSORFLOW","tensorflow"],["PYTORCH","pytorch"]]) {
            if (typeof ai[name]?.score === "number" && Number.isFinite(ai[name].score)) put(key,{passed:true},"RESULT RECORDED");
        }
        if (typeof ai.decision?.risk_score === "number" && Number.isFinite(ai.decision.risk_score)) put("RISK",{passed:true},"RESULT RECORDED");
        const compliance = stageRecord(scan,"COMPLIANCE")?.result?.decision;
        if (compliance) {
            const status = String(compliance.status || "");
            if (["PASSED","APPROVED"].includes(status)) put("COMPLIANCE",{passed:true});
            else if (["DENIED","REJECTED","FAILED"].includes(status)) put("COMPLIANCE",{passed:false});
            else controls.COMPLIANCE = {state:"waiting",label:"REVIEW / HOLD"};
        }
        const chain = stageRecord(scan,"BLOCKCHAIN")?.result;
        if (chain?.fabric_valid === false) put("FABRIC",{passed:false});
        if (chain?.ethereum_valid === false) put("ETHEREUM",{passed:false});
        if (chain?.fabric_valid === true && chain.blockchain?.fabric?.transaction_id) put("FABRIC",{passed:true},"RECEIPT RECORDED");
        if (chain?.ethereum_valid === true && chain.blockchain?.ethereum?.transaction_hash) put("ETHEREUM",{passed:true},"RECEIPT RECORDED");
        const evidence = scan?.recorded_ledger;
        if (evidence) {
            const valid = ["recorded", "partial"].includes(evidence.status)
                && evidence.scope === "recorded_journal"
                && evidence.scan_id === scan.scan_id && evidence.chip_id === scan.chip_id;
            for (const [key, name, flag] of [["FABRIC", "fabric", "committed"], ["ETHEREUM", "ethereum", "confirmed"]]) {
                const item = valid ? evidence[name] : null;
                const receipt = item?.receipt;
                const recorded = receipt?.[flag] === true && (receipt.transaction_id || receipt.transaction_hash);
                controls[key] = recorded
                    ? {state:"passed", label:item.recovery ? "RECOVERY RECEIPT RECORDED" : "COMMIT RECEIPT RECORDED"}
                    : {state:"waiting", label:evidence.status === "conflict" ? "EVIDENCE CONFLICT" : evidence.status === "unavailable" ? "EVIDENCE UNAVAILABLE" : "NOT RECORDED"};
            }
        }
        const decision = stageRecord(scan,"DEPLOYMENT_DECISION")?.result?.decision;
        if (decision === "DEPLOY") put("DEPLOYMENT",{passed:true},"HISTORICAL DEPLOY");
        else if (decision && /REJECTED|DENIED/.test(decision)) put("DEPLOYMENT",{passed:false});
        else if (decision) controls.DEPLOYMENT = {state:"waiting",label:"HOLD"};
        const execution = scan?.execution_status || scan?.status;
        const current = canonicalStage(scan?.active_stage || scan?.current_stage);
        if (["RUNNING","PROCESSING"].includes(execution) && !scan?.stopped_stage && controls[current]?.label === "NOT RECORDED") controls[current] = {state:"active",label:"ACTIVE"};
        return controls;
    }

    class PipelineTimeline {
        constructor(container, { statusNode = null, messageNode = null, chipNode = null } = {}) {
            this.container = container;
            this.statusNode = statusNode;
            this.messageNode = messageNode;
            this.chipNode = chipNode;
            this.stageStates = new Map(STAGES.map(([key]) => [key, "waiting"]));
            this.render();
        }

        reset() {
            this.evidence = null;
            STAGES.forEach(([key]) => this.stageStates.set(key, "waiting"));
            this.render();
            this.setHeader({ status: "WAITING", message: "Waiting for a terminal scan.", chipId: "No active chip" });
        }

        update(scan, events = []) {
            const evidence = controlEvidence(scan);
            this.evidence = evidence;
            STAGES.forEach(([key]) => this.stageStates.set(key, evidence[key].state));
            const status = String(scan?.status || "WAITING").toUpperCase();
            const currentStage = canonicalStage(scan?.stopped_stage || scan?.current_stage);
            const ordered = [...events].sort((a,b) => Number(a.sequence || 0)-Number(b.sequence || 0));
            this.render();
            const lastEvent = ordered.at(-1);
            const chain = stageRecord(scan, "BLOCKCHAIN");
            const incomingMismatch = chain?.status === "FAILED"
                && chain.result?.incoming_provenance?.reason === "FABRIC_RECORD_DIGEST_MISMATCH"
                && status === "MANUAL_REVIEW";
            this.setHeader({
                status,
                chipId: scan?.chip_id || lastEvent?.chip_id || "Unknown chip",
                message: scan?.recorded_ledger?.status === "recorded"
                    && scan.recorded_ledger.recovery_recorded === true
                    && scan.deployment_decision === "HOLD_PENDING_BLOCKCHAIN_RECOVERY"
                    ? `Historical decision: HOLD_PENDING_BLOCKCHAIN_RECOVERY — recovery evidence recorded; no new deployment decision issued. Recovery recorded: ${scan.recorded_ledger.ethereum?.recorded_at || "unknown"}.`
                    : incomingMismatch
                        ? "Manual review required. The incoming provenance digest differs from the Fabric record. Outgoing receipts do not clear this mismatch."
                        : this._message(status, currentStage, lastEvent),
            });
        }

        render() {
            if (!this.container) return;
            this.container.replaceChildren(...STAGES.map(([key, label, description], index) => {
                const state = this.stageStates.get(key) || "waiting";
                const item = document.createElement("article");
                item.className = `pipeline-stage ${state}`;
                item.setAttribute("role", "listitem");
                item.dataset.stage = key;
                item.innerHTML = `<div><span class="stage-index">${String(index + 1).padStart(2, "0")}</span><strong>${label}</strong><small>${description}</small></div><span class="stage-state">${this.evidence?.[key]?.label || "UNVERIFIED"}</span>`;
                return item;
            }));
        }

        setHeader({ status, message, chipId }) {
            if (this.statusNode) { this.statusNode.textContent = status; this.statusNode.className = `status-badge ${String(status).toLowerCase()}`; }
            if (this.messageNode) this.messageNode.textContent = message;
            if (this.chipNode) this.chipNode.textContent = chipId;
        }

        _message(status, stage, lastEvent) {
            if (stage === "PUF" && this.stageStates.get("PUF") === "failed") return "Authentication stopped. Awaiting retest or rejection; later controls were not executed.";
            if (["STOPPED", "REJECTED", "FAILED", "QUARANTINED"].includes(status)) return `Recorded run stopped at ${stage || "an unknown stage"}. The chip is blocked.`;
            if (["MANUAL_REVIEW", "INFRASTRUCTURE_HOLD", "HOLD"].includes(status)) return `Recorded run is on hold at ${stage || "an unknown stage"}; consult the recorded decision and evidence.`;
            if (status === "APPROVED") return "Historical deployment decision recorded. Current readiness is checked separately; unverified controls are not inferred.";
            if (status === "RUNNING" || status === "PROCESSING") return `Execution reported at ${stage || "an unknown stage"}. Only evidenced controls are marked complete.`;
            return "Recorded execution evidence only. Missing control evidence remains unverified.";
        }
    }

    window.SemiSecure = window.SemiSecure || {};
    window.SemiSecure.PipelineTimeline = PipelineTimeline;
    window.SemiSecure.pipelineStages = STAGES;
    window.SemiSecure.executionEvidence = { controlEvidence, stageRecord, aiResult };
})();
