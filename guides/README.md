# SemiSecure | Independent Ubuntu examiner lab

This bundle contains the original Examiner Edition and an installer for a separate, local teaching environment. It does not require GitHub sign-in, the author's VM, stored models, scan records or wallets. The installer uses the internet to download public dependencies. Keep a pristine copy of the ZIP and keep the installed directory private.

The examiner launcher uses a private simulation directory under the isolated lab state so Verilator can execute its compiled testbench. The container keeps /tmp non-executable. Use a filesystem that permits execution in the project directory.

## Before you begin

The package contains the teaching lab, source, architecture drawings and offline outcome checker. A staged rehearsal on an existing Ubuntu VM covered all eight simulated cases. A one-pass installation on another clean host remains unverified. Use the dedicated machine described below. Windows and the original private repository are unnecessary.

Save SHA256.txt and SemiSecure-Ubuntu-Lab.zip together in Downloads. Check the digest against the separately supplied value. In Ubuntu Bash run

~~~bash
cd "$HOME/Downloads"
sha256sum -c SHA256.txt
~~~

Stop unless the result is OK. Read REVIEW.md and record the rubric before examining results. The installation requires internet access and a working Docker Engine configured for your user account. Firefox is needed for the visual demonstration.

## 1. Prepare the machine

Use a dedicated Ubuntu x86-64 VM with CPython 3.12 including venv, Go 1.22 or later, Node.js, GNU Make, Git, curl, unzip, tar, Bubblewrap, util-linux, libgomp1 and a working local Docker Engine. Use a normal account that is already authorised to run Docker. The tested engine was 29.1.3. It must support isolated gateway mode on an internal bridge. The host must support unprivileged Bubblewrap namespaces. Do not turn off security protections to work around an incompatible host.

Allow at least four CPUs, preferably 12 GiB RAM and 20 GiB free disk plus room for Docker. Installation trains models on the CPU. Allow time for training and for the initial model check on each start. The installer precompiles Python dependencies. It verifies the health worker file hash and adjusts only the new copy to load libraries before the first timed probe. The startup handshake has its own 180-second limit. No successful result is reported during loading. Dependency checks still have 45 seconds, and results expire after 30 seconds. Run in a new location without spaces. Never run these scripts inside another SemiSecure project.

On an Ubuntu system with Python 3.12 in the package repositories, an administrator can install the following prerequisites in **Ubuntu Bash**. Skip this step if already installed. Docker Engine is separate.

~~~bash
sudo apt update
sudo apt install python3.12 python3.12-venv golang-go nodejs make git curl unzip tar bzip2 bubblewrap util-linux libgomp1 ca-certificates
python3.12 --version
go version
docker version
~~~

## 2. Install once

Save the outer ZIP in Downloads. In **Ubuntu Bash** run

~~~bash
cd "$HOME"
mkdir -m 700 semisecure-exam && cd semisecure-exam
unzip "$HOME/Downloads/SemiSecure-Ubuntu-Lab.zip"
cd SemiSecure-Ubuntu-Lab
sha256sum -c package.sha256
sha256sum expectations.json
cat REVIEW.md
bash install.sh
~~~

Stop on any error. Wait for the final setup message. The installer checks the source, installs hash-locked Python packages, builds the EDA image and runs the test selections. It generates simulated evidence and trains three models using 5,000 synthetic rows and the 34-feature schema. It creates two Fabric peers and an orderer, installs the chaincode, deploys HashAnchor with a fresh disposable signer, and verifies a synthetic reference for Chip 008. This creates setup transactions on new local ledgers. No old history is imported.

A successful setup requires all readiness checks, an empty exam view and a clean Anvil checkpoint. The setup session then exits. This directory now contains private keys, credentials and lab state. Never send it or add it to Git.

## 3. Start an examiner session

In **Ubuntu Bash** run

~~~bash
cd "$HOME/semisecure-exam/SemiSecure-Ubuntu-Lab"
bash exam.sh
~~~

Wait for **READY**. In Firefox on that same machine, open [the exam dashboard](http://127.0.0.1:15055/dashboard?exam=start) once. Keep the redirected URL. Opening the start link again creates a new time window and hides previous results. The [full dashboard](http://127.0.0.1:15055/dashboard) retains the lab's earlier cases. A read-only loopback bridge serves the pages. Refresh manually if necessary. No inbound Docker ports are published.

In the running terminal enter one digit and press Enter. Wait for completion before selecting another case. Each selection mints fresh simulated evidence and may write to the new lab ledgers. It does not use the original project. Use **q** then Enter to close gracefully. Wait for the checkpoint message before shutting down Ubuntu.

| Input | Scenario |
|---|---|
| 1 | Genuine example |
| 2 | Simulated trace anomaly |
| 3 | Unstable PUF |
| 4 | Component substitution |
| 5 | Supplier and licensing concern |
| 6 | Attested identity mismatch |
| 7 | Restricted manufacturer |
| 8 | Incoming provenance mismatch |

The terminal checks execution. An independently reviewed verdict requires separate evidence. A new training run or new identity may produce different scores. Read the actual decision and reason. An unverified check or a denied deployment is never an approval.

## 4. Compare all eight saved outcomes offline

Use a fresh installation. Enter 1 through 8 individually, exactly once each. Wait for each completion before continuing. Allow about 18 minutes for the demonstration on the rehearsal VM, plus installation time. Timing depends on the machine. If a command fails, inspect the saved evidence before any retry.

After q and the graceful checkpoint, run in Ubuntu Bash

~~~bash
cd "$HOME/semisecure-exam/SemiSecure-Ubuntu-Lab"
python3.12 -IB validate.py prepare pending.json
python3.12 -IB validate.py check pending.json
~~~

Eight matches with NOT_VALIDATED and exit code 2 indicate pending independent review. Follow REVIEW.md. A mismatch is a finding to investigate. Keep the review sheet private. Do not reset the lab.

## 5. Verify the installation again

With the lab stopped, use **Ubuntu Bash** in the same directory

~~~bash
bash start.sh verify
~~~

This starts the current examiner lab, verifies the stored deployment and synthetic reference, checks the API and exam window and shuts the lab down. On a provisioned lab this command does not request a chip scan. During startup, HTTP 503 means checks remain pending or a dependency failed. An open port alone proves nothing about readiness.

## Boundaries and recovery

- This configuration uses one isolated container, two logical Fabric organisations, TLS-enabled peers, a local chaincode server on loopback, a disposable local Ethereum chain and one Gunicorn backend. It does not replicate the operator's separate systemd and Compose installations. Docker supplies the pinned Python base and the EDA build. Ubuntu supplies the Python environment, native build tools and CPU training.
- Only the dashboard bridge listens on host loopback. Use a trusted single-user machine. Do not expose the bridge, Docker, Fabric or Anvil to a LAN. The generated client certificate has a 90-day lifetime. Use a new lab for later evaluations.
- The simulated attestation and PUF fixtures, local trust roots and synthetic Chip 008 reference are educational controls. No physical hardware, real compliance clearance or production resilience is implied.
- This edition includes a dashboard correction for recorded compliance holds and incoming provenance failures. Dataset generation uses seed 0 and requires the original synthetic dataset checksum before training with seed 42. If this fails, stop and check fixture profiles and dependency versions. Never override the checksum or the security thresholds. Use this wrapper's training and startup sequence. The earlier optional training example inside the source ZIP omits required trace generation and the schema selection. The old operator commands and reset targets are unnecessary.
- If installation fails, retain the directory for diagnosis. Check disk space, Docker access and the first error. Use a new empty directory for another clean installation. Never delete ledger files or a process record to force a start. Do not retry a case until you check its saved result.
- See SemiSecure/docs/Evidence-Guide.pdf and SemiSecure/docs/architecture after extraction. Original academic licence and third-party terms apply. AI assistance supported development, testing and documentation.
