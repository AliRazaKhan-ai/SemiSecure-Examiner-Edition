# Operating a provisioned lab

## Readiness

Use a dedicated VM. The native control scripts expect fixed container names, a working service identity and existing preserved ledger state. Do not point a release checkout at another project's Docker daemon, network or data directories.

```bash
source venv/bin/activate
df -h .
make semi-status
docker compose ps
curl -fsS http://127.0.0.1:5000/health/ready | python -m json.tool
```

An open port confirms a listener. It cannot establish chain continuity, model validity or storage capacity. When services are stopped and the local runtime has already been provisioned, use `make semi-up` once. Wait for readiness and storage admission. Recheck status before running any case. In a running lab, use `make semi-down` only when no scan is in progress and you are authorized to stop the services.

## Storage and failure recovery

- Anvil state saves may temporarily need space for both a working copy and a verified checkpoint. Leave room for recovery before starting. Never remove state or process records to bypass a refusal.
- A temporary HTTP 503 can occur while dependencies initialize. If it persists, inspect individual readiness checks, disk space and the authorized service logs. Do not weaken checks or repeatedly restart.
- If the Ethereum launcher reports an existing process record, verify ownership and the checkpoint before intervention. A PID by itself cannot identify a safe process to stop.
- If a Fabric peer is unavailable, verify that existing peer and orderer containers use the intended volumes and network. Preserve the volumes and the previous chaincode definition.
- A terminal failure can follow a persisted decision. Compare the scan ID in the existing journal, API and dashboard before deciding whether to retry.
- Use an independently verified, synchronized checkpoint for recovery. Rehearse restoration in isolation before any live use. The public source archive contains no such checkpoint.

## Validation boundaries

The historical recovery regression in tests/api/test_recovery_display.py needs a separately authorized private fixture. In a disposable test copy only, its data/private-recovery-test.json selector must contain scan_id and run_id as canonical UUID strings for the matching snapshot, recovery journal and run. No selector or records are supplied. The test fails explicitly when they are absent. Never use the live project as test storage.

The offline source check, sandbox unit tests, runtime health, ledger continuity, live decisions and physical hardware measurements answer different questions. Record each separately. Deployment decisions must remain blocked when required evidence cannot be verified. Do not use a reset or volume removal to start a presentation. Use the [exam time filter](DEMO.md).

