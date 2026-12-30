# Architecture and trust boundaries

The terminal starts processing. The dashboard reads projections. A record can be historically valid even when a current dependency is offline.

```mermaid
flowchart TD
    A["Synthetic chip template"] --> B["Terminal and integrated runner"]
    B --> C["1 · Ingestion"]
    C --> D["2 · PUF authentication"]
    D --> E["3 · Hardware security"]
    E --> F["4 · AI analysis"]
    F --> G["5 · Compliance"]
    G --> H["6 · Blockchain"]
    H --> I["7 · Dashboard projection"]
    I --> J["8 · Deployment decision"]
    K["Simulated attestation and traces"] --> E
    L["Yosys, Verilator, SBOM and twin"] --> E
    M["TensorFlow, PyTorch and scikit-learn"] --> F
    H <--> N["Fabric chaincode"]
    H <--> O["Ethereum HashAnchor on Anvil"]
    B --> P["Local JSON event journals"]
    P --> Q["Indexes and snapshots"]
    Q --> R["Flask API and Firefox dashboard"]
    S["Current readiness probes"] --> R
```

The arrows show the nominal path. A failed gate can stop a case early. An unreached stage has no measured result. A ledger receipt records an event and does not authorize the chip.

| Boundary | Implementation | Evidence limits |
|---|---|---|
| Identity | app/hardware/puf and app/hardware/opentitan | Software enrollment and simulated attestation use local trust material. |
| Design and measurement | hardware_lab, Yosys, Verilator and trace adapters | RTL processing and software simulation are distinct from physical-chip testing. |
| Risk | app/ai and scripts/ai | Model results depend on the installed artifacts and synthetic training distribution. |
| Policy | app/compliance and configs/compliance | Local demonstration data does not replace live screening or qualified review. |
| Provenance | blockchain/fabric/chaincode and blockchain/ethereum/contracts | Trusted references and authorized identities belong to a particular network. |
| Persistence | app/storage and app/dashboard | The exam time filter affects presentation only. It provides no access control. |

## Reading the dashboard API

| GET path | Interpretation |
|---|---|
| /health/ready | Current dependency checks. A 503 means readiness has not passed. |
| /dashboard | Full locally available history. |
| /dashboard?exam=start | Redirect to a fresh UTC time window. |
| /api/v1/scans/latest?limit=50 | Latest saved projections. |
| /api/v1/scans/latest?limit=50&exam=TIMESTAMP | Accepted records after the dashboard cutoff. Substitute the exact UTC timestamp. |

An exam record must have an eligible original acceptance event. Retrying an old record or updating a snapshot alone cannot qualify it as a new exam scan.

