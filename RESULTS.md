# Eight-case rehearsal | 30 December 2026

The Firefox exam window started at zero and reached eight unique cases. The terminal completed eight execution checks. The dashboard rows agreed with the saved decisions, and the API returned the corresponding scan IDs. All ten readiness checks passed before the cases and again at the end. The rehearsal took 16 minutes 39 seconds including startup and shutdown. Timing depends on the host.

| Case | Decision | Risk / 100 | Decisive evidence | Both receipts |
|---|---|---:|---|---|
| 001 Genuine example | Approved | 7.3 | All required gates passed | Yes |
| 002 Trojan variant | Quarantined | 100 | Simulated trace anomaly before AI | No |
| 003 Unstable PUF | Manual review | 99 | Identity verification failed | No |
| 004 Substituted component | Quarantined | 100 | Component digest mismatch | No |
| 005 Supplier | Manual review | 65 | Export evidence held for review | Yes |
| 006 Counterfeit | Quarantined | 100 | Attested device mismatch | No |
| 007 Restricted manufacturer | Rejected | 100 | Demonstration restricted-party match | Yes |
| 008 Incoming provenance | Manual review | 65 | Incoming digest mismatch and licence hold | Yes |

**How to read the receipts.** Four saved records showed a valid Fabric commit and a confirmed local Ethereum transaction. The other four stopped before recording. Chip 008 demonstrates why an outgoing receipt can coexist with a false incoming claim. Its dashboard showed a licence hold and 79.9% compliance confidence. That percentage is separate from the risk score.

## Historical evidence

The evidence guide includes historical measurements from earlier experiments. All eight case dispositions agreed in the later rehearsal. The following observations belong to different runs.

| Evidence | Earlier results | December 30 rehearsal |
|---|---|---|
| 003 simulated PUF response | 31 differing bits out of 83 selected | 36 out of 81 |
| 005 AI risk input | 0.16903 | 0.12948 |
| 005 supplier risk | 0.36335 | 0.35742 |
| 001 displayed risk | 8 / 100 | 7.3 / 100 |
| Case count | Nine selected records with two runs of 008 | Eight new records with one run of 008 |

Both supplier scores fall in the medium band. The final policy score stayed at 65. Chip 002's simulated score of 0.451 exceeded 0.35 in both demonstrations. Chip 001 used 34 features, and its design test recorded 12 cycles and 24 assertions.

The 94.93% classifier accuracy in the [evidence guide](source/docs/Evidence-Guide.pdf) concerns 750 held-out synthetic examples from two design profiles. The eight scenario matches measure agreement with a proposed rubric. They cannot estimate accuracy on unseen silicon.

## Reproduction limits

The isolated VM used fresh dependencies, existing trained models, a cached EDA image, disposable lab identities and copied test ledgers. Temporary storage mounts accommodated limited disk space. Clean-machine installation is pending. The offline checker returned eight matches with independent review pending. The review declaration is not a digital signature. No human endorsement is claimed.

The repository workflow checks package consistency, Python syntax, configuration, eight clean templates and two JavaScript files. Hosted execution of this candidate has not been established. The longer recovery and original test counts refer to separate experiments.

The project supplies synthetic cases, simulated PUF and signal inputs and local ledger services. Production deployment would need physical evidence, independent security evaluation, operational key management and recovery across hosts.
