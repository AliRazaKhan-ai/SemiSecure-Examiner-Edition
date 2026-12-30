# SemiSecure | Examiner Edition

**AI-Driven Semiconductor Supply Chain Security Platform**  
Ali Raza · Topic 111 · Diploma in Artificial Intelligence Operations · EduQual Level 6

SemiSecure answers three questions about a component. Does its identity match? Which evidence supports its release or rejection? Can a reviewer trace that decision to a saved record?

The teaching lab combines RTL analysis, simulated device evidence, machine learning, supplier and export checks, Hyperledger Fabric and a local Ethereum chain. The dashboard displays the recorded decision and the stage where processing stopped.

[Evidence guide](source/docs/Evidence-Guide.pdf) · [Seven architecture views](source/docs/architecture/SemiSecure-Architecture-7-Views.pdf) · [Rehearsal results](RESULTS.md)

![High-level architecture showing evidence intake, security controls and operator review](source/docs/architecture/01-High-level.svg)

## Choose a review path

| Goal | Start here |
|---|---|
| Review the design without installing anything | [Evidence guide](source/docs/Evidence-Guide.pdf) and [architecture files](source/docs/architecture/) |
| Inspect the implementation | [Integration service](source/app/integration/service.py), [AI pipeline](source/app/ai/service.py), [policy engine](source/app/compliance/policy_engine/engine.py) and [dashboard](source/app/dashboard/) |
| Reproduce the lab | [Ubuntu installer ZIP](download/SemiSecure-Ubuntu-Lab.zip), [checksum](download/SHA256.txt) and [setup guide](guides/README.md) |
| Evaluate all eight cases | [Independent review instructions](guides/REVIEW.md) and [proposed expectations](guides/expectations.json) |

## Run on a dedicated Ubuntu machine

Use Ubuntu 24.04 x86-64 with Python 3.12, Firefox, internet access and a working local Docker Engine. Use a regular user with Docker access. Plan for four CPUs, 12 GiB RAM and 20 GiB free plus Docker storage. The installer checks for at least 15 GiB. Follow the [prerequisite checks](guides/README.md) first. Do not use a machine hosting another deployment.

Download the **two files inside [download](download/)** into an empty directory under Downloads. Use the raw file download for each, retaining the original filenames. The lab ZIP is separate from GitHub's repository source archive. In Ubuntu Bash, open that directory and run these commands one at a time. Stop on any error.

```bash
sha256sum -c SHA256.txt
lab_zip="$PWD/SemiSecure-Ubuntu-Lab.zip"
mkdir -m 700 "$HOME/semisecure-exam"
cd "$HOME/semisecure-exam"
unzip "$lab_zip"
cd SemiSecure-Ubuntu-Lab
sha256sum -c package.sha256
sha256sum expectations.json
cat REVIEW.md
bash install.sh
```

Record the expectations checksum before examining results. Setup downloads dependencies, trains on synthetic data and creates disposable identities and ledger transactions. It can take time. After successful installation and shutdown, run `bash exam.sh` in that same folder. Wait for **READY**, then open [the local Firefox exam view](http://127.0.0.1:15055/dashboard?exam=start) once. Keep the redirected URL.

Confirm zero rows. Enter **1** through **8** in the terminal one at a time, waiting for completion after each. Each selection creates a case. Never retry a failed command until you check whether a result was saved. Enter **q** and wait for the checkpoint message. A new exam window only filters the display. It preserves saved records.

From the stopped lab directory, run in Ubuntu Bash

```bash
python3.12 -IB validate.py prepare pending.json
python3.12 -IB validate.py check pending.json
```

Eight matches with exit code 2 and `NOT_VALIDATED` mean independent review is pending. A mismatch requires investigation. The [review guide](guides/REVIEW.md) explains how an independent examiner can assess the inputs and record their decision.

## What the demonstration established

On 30 December 2026, all eight simulated cases matched the proposed rules in an isolated rehearsal on an existing Ubuntu VM. One case was approved, three were quarantined, three required review and one was rejected. The rehearsal reused trained models and disposable ledger copies. Installation from scratch on a separate machine remains unverified.

![Offline dashboard preview using an empty data fixture](source/docs/screenshots/overview.png)

*Offline interface preview with empty data. The [results table](RESULTS.md) reports the separate rehearsal.*

## Source integrity and safety

The [source tree](source/) mirrors the source embedded in the installer. Its older operator instructions and optional training example describe other configurations. Use the **outer installer** for this edition. The [guide copies](guides/) are for inspection. Run the commands inside the extracted lab. To compare a fresh repository checkout with the download, run `python3.12 -IB verify_release.py` at the repository root.

Keep the installed directory private. It contains credentials, certificates, review sheets and ledger state. Never expose the lab or forward its ports publicly. Read [security guidance](SECURITY.md) and the [licence](LICENSE). Third-party components retain their own terms.

The system uses simulated hardware inputs and educational policy rules. Physical chip authenticity, regulatory clearance and production resilience require separate evidence. AI tools assisted with development, debugging, analysis and documentation.
