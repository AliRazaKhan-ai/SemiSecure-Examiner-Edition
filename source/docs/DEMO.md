# Eight-case demonstration

These are synthetic scenarios. The recorded outcomes below describe the original provisioned lab. They are not hardcoded pass conditions. The public templates have no reusable challenge responses, current attestations, enrolled digital twins or private transaction bindings.

| Case | Scenario | Historical outcome | Evidence to explain |
|---|---|---|---|
| 001 | Genuine example | Approved | All eight software gates passed in the recorded run. |
| 002 | Trojan variant | Quarantine | A simulated trace anomaly stopped the hardware stage before inference. |
| 003 | Unstable PUF | Manual review | The presented response differed from the enrolled response. |
| 004 | Substituted component | Quarantine | The component digest differed from the trusted digital twin. |
| 005 | Supplier risk | Manual review | Supplier and licence evidence required review. |
| 006 | Counterfeit identity | Quarantine | The attested device differed from the expected identity. |
| 007 | Restricted manufacturer | Rejected | A demonstration restricted-party rule matched. |
| 008 | Incorrect provenance | Manual review | A private lab reference supported a digest comparison. An independent licence hold remained. |

## Before presenting

Use a dedicated, fully provisioned environment. Review [operations](OPERATIONS.md) first. Ensure native readiness and storage admission pass. In Ubuntu Firefox open the following URL once.

```text
http://127.0.0.1:5000/dashboard?exam=start
```

Keep the redirected URL. Confirm zero rows and blank prior receipts. A new start link moves the cutoff and hides earlier cases from that view. Full history is still available at /dashboard.

## Optional live sequence

Each command mints fresh simulation evidence and can write journals and ledger transactions. Use only with authorization on your own lab. Run one line at a time and compare the terminal, API and dashboard using the same scan ID. Stop on an infrastructure error and check whether the record already exists before any retry.

```bash
make semi-chip001
make semi-chip002
make semi-chip003
make semi-chip004
make semi-chip005
make semi-chip006
make semi-chip007
make semi-chip008
```

For 008 the checked-in claim is a synthetic placeholder. A clean checkout lacks an operator binding and must report missing trust. To demonstrate a digest mismatch, independently establish an authorized historical reference and private evidence on your own ledgers. Use an operator-controlled configuration to bind the trusted source and Fabric transaction. Never derive the trust reference from the incoming claim.

The draft case manifest is unreviewed. Its hashes identify the sanitized templates only. The minting process may change input bytes or write separate generated files. Preserve completed results outside the repository.

