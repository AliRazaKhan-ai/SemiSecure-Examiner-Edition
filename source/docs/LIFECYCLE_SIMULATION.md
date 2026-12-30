# Custody, twin and incident exercise

This is an executable **SIMULATION_ONLY** workflow for one power-grid
embedded/IoT scenario. It reads existing scan and twin evidence, then writes a
separate journal under `data/lifecycle_simulation`. Original digital twins,
scan records, CA identities and Fabric/Ethereum ledgers are not changed.
Telecom, defence and real infrastructure integrations remain unverified.

## Authority and evidence boundary

`configs/lifecycle/participants.json` assigns five **demo** actors to manufacturer,
distributor, operator, responder and reviewer roles. The trusted local OS user
selects an actor. These are role-attributed exercise acknowledgements, not
authenticated multiparty identities, legal authority or actual human sign-off.
Changing this policy invalidates its pinned hash; it needs an explicit reviewed
migration, not silent adoption by existing journals. No network API is added.

Registration pins byte hashes of a stored integrated run, its source chip JSON
and the original twin. The chip/twin/PUF identifiers must agree and the source
file must still match the run's recorded hash. A handoff also requires the
current complete DEPLOY evidence contract, stored mandatory gate/receipt fields,
and all six hardware/twin comparison fields. Stored receipts are not live ledger
readback. Self-authored test fixtures do not establish chip or ledger truth.

Evidence and payload paths must be regular files inside the project, with no
traversal or symlink components. Registration can describe a non-deployable chip
for incident handling; registration and custody acknowledgement never grant
deployment approval. Handoff remains blocked without its evidence checks.

## Journal and reconciliation

Every committed action records actor, declared role, OS UID, timestamp, version,
previous event hash, payload, evidence-file hash, note and resulting projection.
A global advisory file lock and expected-version check prevent conflicting
updates and duplicate replacement reservations. A single atomic, fsynced file
replacement commits the journal; rejected transitions leave it unchanged and
the CLI reports refusal. This is local hash-linked history, not an immutable
blockchain. A privileged writer can rewrite and rehash the whole store.

`reconcile` verifies journal hashes and compares current source/policy bytes with
the pinned references. It returns `CONSISTENT` or `STALE_SOURCE` and always
`ledger_status: NOT_VERIFIED`. It never overwrites a twin or silently resolves a
conflict. Original twin `lifecycle_state` remains visible as `source_twin_state`;
the separate journal's phase is the simulated lifecycle projection. Custody
event hashes are exposed for audit, not written into legacy twin records.

## State transitions

1. Manufacturer registers evidence (`REGISTERED`).
2. Current custodian offers transfer to a named distributor/operator. Custody
   stays with the sender until that exact recipient accepts (`IN_CUSTODY`).
3. Custodian operator acknowledges a `power_grid` embedded/IoT asset and the
   same assessed end user, end use and destination (`DEPLOYMENT_SIMULATED`).
4. End-use observations are recorded. A changed value produces `END_USE_HOLD`.
   Reviewer reassessment requires a new same-chip deployable scan; it returns
   to custody, and a new explicit handoff must match that scan's assessed use.
5. A responder may open an incident from a same-chip quarantined scan. Pending
   custody offers are cancelled. An incident can start before deployment too.
6. Ordered response: quarantine acknowledgement → separate simulated
   certificate/provenance revocation outcomes → affected-asset identification →
   simulated notification → simulated recall → replacement reservation →
   investigation → draft report → reviewer acknowledgement → closure.

Responder handles investigation/containment/report drafting. The current
custodian operator acknowledges recall/replacement. A different reviewer actor
must acknowledge the exact report hash. Report review and closure refuse changed
recorded evidence or changed replacement evidence. Closure never returns the
original chip to a deployable state.

Replacement must be a different registered chip already held by the operator,
with fresh deployable evidence and matching assessed end use where an asset
handoff exists. Its observed journal head is pinned and it is reserved against
reuse. The reservation is a simulated plan, not physical installation or live
deployment. A release/migration of that reservation is not implemented; review
it separately rather than editing/deleting journal history.

Asset identification examines `data/integrated_runs/*/run.json`. Shared supplier,
RTL or netlist identifiers produce **review candidates**, not proven compromise.
Malformed, unreadable, symlink and oversized records are listed as exclusions.
This inventory cannot discover external assets or assert that missing records
mean an empty supply chain. The known deployed asset is retained separately.

The report contains the trigger, response outcomes, evidence references and
preceding event hashes. All notifications remain `SIMULATED_NOT_SENT`, revocation
outcomes `SIMULATED_ONLY`, review `SIMULATED_REVIEW_ONLY`, and regulatory submission
`NOT_SENT`. Certificate revocation is distinct from provenance revocation.

## Ubuntu Bash usage

From the project root, inspect without creating a lifecycle record:

```bash
venv/bin/python -B scripts/lifecycle.py show TWIN-ID
venv/bin/python -B scripts/lifecycle.py reconcile TWIN-ID
```

The following **writes a new local simulation journal** and must use reviewed
project paths; it does not perform real-world actions:

```bash
venv/bin/python -B scripts/lifecycle.py --simulation register \
  --run data/integrated_runs/RUN-ID/run.json \
  --twin data/digital_twins/TWIN-ID.json --actor demo-manufacturer
```

For a transition, create a project JSON payload with exactly the action fields
listed below. Use an existing evidence file and the version returned by `show`:

```bash
venv/bin/python -B scripts/lifecycle.py --simulation transition TWIN-ID \
  --action offer_transfer --actor demo-manufacturer --version 1 \
  --payload data/exercise/offer.json --evidence data/exercise/acknowledgement.txt \
  --note 'Simulation: sender offers custody to the named receiver'
```

| Action | Exact payload fields |
| --- | --- |
| offer_transfer | recipient |
| accept_transfer | none (`{}`) |
| handoff | sector, asset_id, asset_kind, end_user_name, end_use, destination_country |
| monitor_end_use | end_user_name, end_use, destination_country |
| reassess | run_file |
| open_incident | trigger_run |
| revoke | certificate_id |
| notify | recipients (nonempty string list) |
| replace | replacement_twin_id |
| approve_report | report_hash |
| quarantine, identify_assets, recall, investigate, draft_report, close | none (`{}`) |

No real email addresses, regulator endpoints or private keys are needed.
Missing `--simulation`, stale versions, bad roles or invalid transitions return
nonzero. Existing `scripts/incident.py list/open` remains a summary tool; opening
requires a quarantined scan, and saving an existing incident cannot overwrite it.
The command prints the stored summary, not a newly reconstructed substitute.

## Reproducible isolated exercise

Ubuntu Bash:

```bash
venv/bin/python -B scripts/testing/run_isolated_suite.py tests/lifecycle -q
```

The suite creates explicitly synthetic chip/run/twin fixtures in disposable
storage. It drives the actual CLI through custody and the full response chain,
checks denied roles/transitions, stale versions/source bytes, tamper detection,
concurrent acceptance, evidence-linked report review and atomic-write failure.
The isolated workspace receives `phase8-lifecycle-exercise.json` with command
results and the final journal. It is software state-machine evidence only;
Fabric/Ethereum, hardware measurements, real CA revocation, delivery of notices,
recall/replacement and regulatory review/submission are **not verified**.
