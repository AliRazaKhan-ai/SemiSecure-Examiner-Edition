# Local deployment boundaries and readiness

The existing single-operator, trusted OS account remains the trust anchor. This
phase does not add network-user authentication. Keep host listeners on loopback.
Native Gunicorn defaults to `127.0.0.1:5000`; Docker intentionally listens on
`0.0.0.0:5000` **inside** its container and Compose publishes only
`127.0.0.1:5001`. A public listener or reverse proxy needs a separately reviewed
deployment policy. No forwarded-address header is trusted: audit and rate-limit
identity use the direct socket peer. Proxy users would share that peer's bucket.

## Supplied inputs

The approved file boundary is the configured **project root**. Relative paths
are relative to that root, regardless of the caller's current directory.
Absolute paths inside it remain supported. Traversal (`..`), symlink components,
directories, control characters and external files are rejected. Chip inputs
must be JSON files at most 1 MiB. Hardware evidence, optional reference RTL and
SBOM artifacts must be regular project files. Copy externally supplied evidence
into the project and review it before running it. Do not copy credentials there
as evidence. The service is not a file-upload sandbox or a defense against an OS
account that can replace files concurrently; trusted source configuration and
existing stored records are outside this supplied-input boundary.

Yosys and Verilator require simple Verilog module identifiers. Yosys paths are
quoted for spaces; quotes, backslashes, semicolons and line breaks in RTL paths
are rejected before invoking Yosys. RTL/testbenches are executable tool input
and still require operator review; top-name validation does not make arbitrary
HDL safe to execute.

## Supported configuration overrides

The loader now consumes `SEMISURE_ETHEREUM_RPC_URL` and these Fabric settings:
`SEMISURE_FABRIC_PEER_ADDRESS`, `SEMISURE_FABRIC_ORDERER_ADDRESS`,
`SEMISURE_FABRIC_PEER_BINARY`, `SEMISURE_FABRIC_MSP_CONFIG_PATH`,
`SEMISURE_FABRIC_PEER_TLS_ROOT_CERT`, `SEMISURE_FABRIC_ORDERER_TLS_ROOT_CERT`,
and `SEMISURE_FABRIC_ENDORSERS` (a nonempty JSON list of objects with `address`
and `tls_root_cert`). Unset variables preserve native configuration. Ethereum
URLs require HTTP(S) without embedded credentials. Endorser settings fail on
malformed or empty input.

Compose maps identities/TLS certificates to its existing read-only
`/opt/fabric/organizations` mount, the peer executable to `/opt/fabric/bin/peer`,
and all peer/orderer addresses to the existing Fabric network's DNS names.
Native absolute configuration is preserved. This does not enroll schema-2
writer/anchor/revoker/auditor attributes or deploy chaincode. Existing Admin
material may support queries while lacking authorization for writes.

## Readiness is scoped evidence

`/health/live` remains process liveness. `/health/ready` returns 503 while a
dependency probe is pending, any dependency fails, a configured storage
directory is absent/inaccessible, or a subsystem failed to construct.
Storage checks never create directories and do not prove disk capacity or a
successful future write.

Dependency work runs in a child process, not the request handler. One in-flight
probe is shared for identical dependency configuration. A complete result is
cached for at most 30 seconds; an expired result becomes pending, never stale
ready. The whole probe process group is killed after 45 seconds; peer queries
and individual RPC calls have three-second limits. Requests return pending
immediately while the probe is running. Dependency failures return their type,
not provider exception text or signing keys.

The checks are:

- Fabric: identity material exists, a read-only `GetNetworkMetadata` query
  succeeds, and it reports schema 2.0. No transaction is submitted.
- Ethereum: read-only chain-ID and contract-code queries match the configured
  chain and find deployed bytecode. This does not validate its semantics or
  prove signing funds/permissions, receipt finality or a future transaction.
- AI: configured normalizer and three production model services load and infer
  finite outputs on a synthetic zero input. No `analyze`, drift observation,
  event append, training or evidence persistence is invoked. This is a
  loadability/inference smoke check, **not accuracy or real-chip validation**.

Disabled required ledger dependencies fail readiness. Hardware construction
failures remain visible, but readiness does not execute an EDA scan, measure
physical hardware or prove every future scan's evidence will pass.

## Verification and activation

Ubuntu Bash (from the project root):

```bash
venv/bin/python -B scripts/testing/run_isolated_suite.py tests/security/test_phase7_boundaries.py -q
```

This creates a disposable isolated copy. Tests include supplied-path negatives,
HTTP type/rate-limit checks, actual Yosys synthesis with a space-containing
filename, model inference without drift writes, and mocked ledger failure
contracts. They do not deploy Compose or prove live ledger readiness.

Existing services were not restarted by this phase. Activation, real Fabric
schema-2 identities/chaincode and fresh eight-case execution remain separate
approved work. A new process may correctly remain not ready until those
dependencies are provisioned. Use the phase checkpoint's hash-guarded rollback
for file restoration; do not reset unrelated changes or existing ledger data.
