# SemiSecure | Semiconductor supply chain security

**Ali Raza · Topic 111 · Examiner edition**

How can a reviewer tell why a chip was approved, quarantined, rejected or held for review? SemiSecure records the result of each software check, shows where the inspection stopped and connects eligible cases to local blockchain receipts.

Start with the [evidence guide](docs/Evidence-Guide.pdf) or [seven architecture drawings](docs/architecture/SemiSecure-Architecture-7-Views.pdf).

![High-level view of chip intake, validation, decisions and operator review](docs/architecture/01-High-level.svg)

## Check the source without credentials

In Ubuntu Bash, open the extracted SemiSecure folder with Python 3.12 and run

```bash
python3.12 -B tools/check_source.py
```

The check parses Python, reads configuration and validates eight clean input templates. It needs no live services. Follow [installation and isolated tests](docs/INSTALL.md) for the Linux x86-64 test environment. After setup, the following optional test exercises the launcher with disposable processes. Allow at least 8 GiB of free space on the test filesystem.

```bash
python -B scripts/testing/run_isolated_suite.py -- -q tests/unit/test_anvil_lifecycle.py
```

The included CI workflow checks source and two JavaScript files. The separate local release selection passed 165 tests. The launcher selection passed 40 tests with eight subtests. These checks do not establish deployment readiness.

## Follow one inspection

1. The terminal sends a chip description and supporting evidence to Flask. The service checks the input structure and identity binding.
2. Simulated PUF and attestation inputs, design analysis and a digital twin can stop an inspection before inference.
3. TensorFlow, PyTorch and scikit-learn contribute to risk analysis. Supplier and demonstration compliance rules can withhold approval.
4. Eligible cases record provenance on Hyperledger Fabric and anchor a digest on local Ethereum. A valid receipt can document a failed check.
5. The dashboard reads the stored result. Exam mode filters the visible time window while retaining earlier records.

[Component guide](docs/ARCHITECTURE.md) · [Eight recorded scenarios](docs/DEMO.md) · [Lab operations](docs/OPERATIONS.md)

## Read the evidence

The latest selected cases include one approval, three quarantines, three manual reviews and one rejection. Chip 008 had two recorded runs. The later run found a discrepancy in the incoming provenance even though the outgoing receipt was valid. The [evidence guide](docs/Evidence-Guide.pdf) explains the distinction and the limits of the 94.93% risk-classifier accuracy on 750 synthetic test rows.

![Offline dashboard with an empty exam filter](docs/screenshots/overview.png)

[View the empty pipeline and scan table](docs/screenshots/table.png). Both captures use the project templates in an offline browser with empty fixture responses. The second view focuses on the pipeline by hiding the overview panels. The offline health indicator is expected. Neither capture is a live test result.

## Lab boundaries and credentials

This edition supports inspection and isolated tests. Full startup requires separately provisioned identities, enrollment, trusted model files, a private reference for Chip 008, ledger state, contract configuration and service setup. Do not run `make semi-up` on a clean checkout or point it at an existing lab.

- No project signer is supplied. The launcher requests zero Anvil accounts and checks that the RPC account list is empty. A development RPC must stay on a trusted isolated network.
- Use a new disposable identity in a separate lab. Never copy a real wallet, deployment credentials, private evidence or live backups into this folder. The shell deployment helper requires interactive signing. The alternative Python helper reads a process environment variable. Neither is needed for review.
- The empty test genesis belongs only to launcher fixtures. It cannot restore an existing ledger. Full deployment and signing with a fresh identity remain unverified.
- See [security guidance](SECURITY.md). The original lab history, operator keys, transaction identifiers, model weights and editable slides are excluded.

Software analysis of supplied RTL and simulated identity or signal inputs cannot establish physical silicon authenticity. Physical PUF testing, laboratory measurements, independent deployment and production compliance remain open.

AI assistance supported development, debugging, analysis and documentation. Review the [licence](LICENSE) before reuse. Third-party components retain their own terms and notices.
