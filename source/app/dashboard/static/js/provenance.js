(() => {
    "use strict";

    const escapeHTML = (value) => String(value ?? "").replace(/[&<>'"]/g, (character) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "'": "&#39;", "\"": "&quot;" }[character]));

    function fragment(value, length = 18) { const text = String(value || "—"); return text.length > length ? `${text.slice(0, length)}…` : text; }
    function stateFrom(enabled, state) {
        const value = String(state || "").trim().toUpperCase();
        if (enabled === false) return { label: "DISABLED", css: "neutral" };
        if (enabled !== true || !value) return { label: "UNKNOWN", css: "neutral" };
        if (["CONNECTED", "COMMITTED", "CONFIRMED"].includes(value)) return { label: value, css: "approved" };
        if (["DISCONNECTED", "FAILED", "ERROR", "UNAVAILABLE", "UNREACHABLE"].includes(value)) return { label: value, css: "rejected" };
        return { label: value.replaceAll("_", " "), css: "neutral" };
    }

    function description(state) {
        return state.label === "DISABLED" ? "Disabled in configuration" : "Connection: " + state.label.toLowerCase();
    }

    class ProvenanceController {
        constructor(api) { this.api = api; }

        async updatePanel(scans, eventsByScan = new Map()) {
            const request = this.panelRequest = Symbol();
            let status = null;
            try { status = await this.api.blockchainStatus(); } catch (_) { status = null; }
            if (request !== this.panelRequest) return status;
            const fabric = status?.hyperledger_fabric || {};
            const ethereum = status?.ethereum_anchor || {};
            const fabricState = stateFrom(fabric.enabled, fabric.connection_state);
            const ethereumState = stateFrom(ethereum.enabled, ethereum.connection_state);
            this._setState("fabricBadge", fabricState); this._setState("ethereumBadge", ethereumState);
            this._text("fabricState", description(fabricState));
            this._text("ethereumState", description(ethereumState));
            const overall = document.getElementById("blockchainOverall");
            if (overall) {
                const healthy = fabricState.css === "approved" && ethereumState.css === "approved";
                const states = [fabricState, ethereumState];
                const failed = states.some(state => state.css === "rejected");
                overall.textContent = healthy ? "OPERATIONAL" : failed ? "UNAVAILABLE" : states.every(state => state.label === "DISABLED") ? "DISABLED" : "UNKNOWN";
                overall.className = `status-badge ${healthy ? "approved" : failed ? "rejected" : "neutral"}`;
            }

            const latest = {};
            // Sequences are local to a scan. Compare instants across scans,
            // then use stable keys so ties never depend on fetch order.
            function consider(field, value, timestamp, scanId, sequence) {
                if (typeof value !== "string" || !value.trim()) return;
                if (typeof timestamp !== "string" || !/(?:Z|[+-]\d\d:\d\d)$/i.test(timestamp)) return;
                const time = Date.parse(timestamp);
                if (!Number.isFinite(time)) return;
                const rank = [time, String(scanId), Number(sequence) || 0, value];
                const prior = latest[field];
                if (prior) {
                    const index = rank.findIndex((part, i) => part !== prior[i]);
                    if (index < 0 || rank[index] < prior[index]) return;
                }
                latest[field] = rank;
            }
            for (const scan of scans) {
                const events = eventsByScan.get(scan.scan_id) || [];
                let foundHash = false;
                for (const event of events) {
                    if (event.scan_id && event.scan_id !== scan.scan_id) continue;
                    const key = [event.timestamp_utc, scan.scan_id, event.sequence];
                    const payload = event.payload;
                    if (event.event_type === "fabric.committed" && payload?.committed !== false) {
                        consider("fabric", payload?.transaction_id || payload?.tx_id, ...key);
                    }
                    if (event.event_type === "ethereum.anchor_confirmed" && payload?.confirmed !== false) {
                        consider("ethereum", payload?.transaction_hash || payload?.tx_hash, ...key);
                    }
                    consider("hash", event.event_hash, ...key);
                    if (event.event_hash && event.event_hash === scan.last_event_hash) foundHash = true;
                }
                if (!foundHash) {
                    consider("hash", scan.last_event_hash, scan.updated_at || scan.updated_at_utc,
                        scan.scan_id, scan.last_sequence);
                }
            }
            this._text("latestFabricTx", fragment(latest.fabric?.[3]));
            this._text("latestEthereumTx", fragment(latest.ethereum?.[3]));
            this._text("latestEventHash", fragment(latest.hash?.[3]));
            return status;
        }

        async initializeDedicatedPage() {
            const root = document.querySelector("[data-provenance-scan]");
            if (!root) return;
            const scanId = root.dataset.provenanceScan;
            if (!scanId) return;
            const [eventsResult, statusResult, provenanceResult] = await Promise.allSettled([this.api.scanEvents(scanId, { limit: 1000 }), this.api.blockchainStatus(), this.api.blockchainProvenance(scanId)]);
            const events = eventsResult.status === "fulfilled" ? eventsResult.value : [];
            const status = statusResult.status === "fulfilled" ? statusResult.value : {};
            const provenance = provenanceResult.status === "fulfilled" ? provenanceResult.value : {};
            const fabricState = stateFrom(status?.hyperledger_fabric?.enabled, status?.hyperledger_fabric?.connection_state);
            const ethereumState = stateFrom(status?.ethereum_anchor?.enabled, status?.ethereum_anchor?.connection_state);
            this._setState("provenanceFabricState", fabricState); this._setState("provenanceEthereumState", ethereumState);
            this._text("provenanceEventCount", `${events.length} events`);
            const lastHash = provenance?.fabric?.record_hash || events.at(-1)?.event_hash; if (lastHash) this._text("provenanceEventHash", lastHash);
            this._text("provenanceFabricTx", provenance?.fabric?.fabric_transaction_id || provenance?.fabric?.transaction_id || "—");
            this._text("provenanceEthereumTx", provenance?.ethereum?.transaction_hash || provenance?.fabric?.ethereum_transaction_hash || "—");
            this._text("provenanceAnchorRoot", provenance?.ethereum?.root_hash || provenance?.fabric?.ethereum_anchor_root || "—");
            const timeline = document.getElementById("provenanceTimeline");
            if (!timeline) return;
            if (!events.length) { timeline.innerHTML = '<div class="empty-state"><span>⬡</span><p>No provenance events are available.</p></div>'; return; }
            timeline.replaceChildren(...events.map((event) => {
                const item = document.createElement("article");
                item.className = "provenance-event";
                item.innerHTML = `<div class="sequence">${event.sequence}</div><div><strong>${escapeHTML(event.event_type)}</strong><span>${escapeHTML(event.pipeline_stage)} · ${new Date(event.timestamp_utc).toLocaleString()}</span></div><code title="${event.event_hash}">${escapeHTML(fragment(event.event_hash, 24))}</code>`;
                return item;
            }));
        }

        _setState(id, state) { const node = document.getElementById(id); if (node) { node.textContent = state.label; node.className = `${node.classList.contains("mini-state") ? "mini-state" : "status-badge"} ${state.css}`; } }
        _text(id, value) { const node = document.getElementById(id); if (node) node.textContent = value ?? "—"; }
    }

    window.SemiSecure = window.SemiSecure || {};
    window.SemiSecure.ProvenanceController = ProvenanceController;
})();
