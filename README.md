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

## Examiner walkthrough

[Ubuntu](#1-prepare-ubuntu) · [Docker](#2-install-docker-engine) · [Download](#3-clone-and-verify) · [Install](#4-install-the-lab-once) · [Dashboard](#5-start-at-zero) · [Eight cases](#6-run-the-eight-cases) · [Shutdown](#7-stop-safely) · [Verification](#8-verify-the-results) · [Troubleshooting](#troubleshooting)

Use a **fresh, dedicated Ubuntu 24.04 Desktop VM (x86-64)** with internet, four CPUs, 12 GiB RAM and 20 GiB free plus Docker image and build storage. The installer requires at least 15 GiB free in the working filesystem. Use a home directory without spaces where programs can execute. The host must allow unprivileged Bubblewrap namespaces.

This lab creates local credentials, trains models on synthetic data and writes transactions to new disposable Fabric and Ethereum ledgers. It needs no GitHub sign-in, existing wallet, private repository or previous scan history. A separate clean-machine installation still awaits independent verification. Allow time for setup before the demonstration.

**Run commands in Ubuntu Bash, one step at a time.** Stop on errors and retain the first error message. Use a regular user. Only the system setup steps use `sudo`. Keep the lab private and its ports on loopback.

### 1. Prepare Ubuntu

Open Terminal with **Ctrl+Alt+T**. Check the release, architecture, CPUs, RAM and storage.

```bash
cat /etc/os-release
uname -m
nproc
free -h
df -h "$HOME"
```

On Ubuntu 24.04 with the standard Ubuntu and Universe repositories enabled, install the host tools.

```bash
sudo apt update
sudo apt install ca-certificates curl git unzip tar bzip2 make golang-go nodejs python3.12 python3.12-venv bubblewrap util-linux libgomp1 firefox
python3.12 --version
go version
node --version
firefox --version
```

Confirm Python 3.12 and Go 1.22 or later. Test that the account can start a private namespace.

```bash
bwrap --unshare-all --ro-bind / / -- /usr/bin/true && echo "Namespace check passed"
```

### 2. Install Docker Engine

If a local Docker Engine is already installed, skip to **Check Docker access**. The lab requires an internal bridge with isolated gateway mode. The rehearsal used Engine 29.1.3. Docker Desktop or a remote daemon may resolve paths differently.

**Fresh Ubuntu only.** Run the command below. No output means none of the listed conflicts were found. Check for conflicting packages such as `docker.io`, `podman-docker`, `containerd` and `runc`. If present, consult the [official Docker instructions](https://docs.docker.com/engine/install/ubuntu/) or use a fresh VM. Avoid removing packages on a shared host.

```bash
dpkg-query -W -f='${Package} ${Status}\n' | grep -E '^(docker[.]io|docker-compose|docker-compose-v2|docker-doc|podman-docker|containerd|runc) install ok installed$' || true
```

On a fresh VM with no conflicts, add Docker's signing key and Ubuntu 24.04 package source. Paste the entire block including the final `EOF` line.

```bash
sudo install -d -m 0755 /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
sudo chmod 0644 /etc/apt/keyrings/docker.asc
sudo tee /etc/apt/sources.list.d/docker.sources >/dev/null <<'EOF'
Types: deb
URIs: https://download.docker.com/linux/ubuntu
Suites: noble
Components: stable
Architectures: amd64
Signed-By: /etc/apt/keyrings/docker.asc
EOF
```

Install the Docker packages and start the new service.

```bash
sudo apt update
sudo apt install docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
sudo systemctl enable --now docker
```

**Check Docker access.** Run `docker info` as your regular user. If access to the local socket is denied, an administrator can grant a trusted lab account access on this dedicated VM. [Docker group membership gives root-level privileges](https://docs.docker.com/engine/install/linux-postinstall/). Only run the next command if authorised.

```bash
sudo usermod -aG docker "$USER"
```

After changing group membership, **sign out of Ubuntu completely and sign back in**. In a new terminal verify that the client and server respond and a test container can run without sudo.

```bash
docker version
docker info
docker run --rm hello-world
```

### 3. Clone and verify

Use an unused folder. Keep this checkout separate from the generated lab. Record the commit ID for your assessment.

```bash
cd "$HOME"
git clone https://github.com/AliRazaKhan-ai/SemiSecure-Examiner-Edition.git semisecure-review
cd "$HOME/semisecure-review"
git rev-parse HEAD
python3.12 -IB verify_release.py
cd download
sha256sum -c SHA256.txt
sha256sum SemiSecure-Ubuntu-Lab.zip
```

Expect **1,491 source files** verified and **SemiSecure-Ubuntu-Lab.zip: OK**. The installer SHA-256 for this edition is `08608f8715784bb66760f4b0d21ec3817bb9194b05045593c7ed54f2f538e511`. Stop on any discrepancy. The file inside `download/` is the installer. GitHub's **Code → Download ZIP** contains the whole repository.

### 4. Install the lab once

Use a new private folder. If it already exists, stop and check whether you already installed the lab. Never extract over an existing installation.

```bash
mkdir -m 700 "$HOME/semisecure-exam"
cd "$HOME/semisecure-exam"
unzip "$HOME/semisecure-review/download/SemiSecure-Ubuntu-Lab.zip"
cd SemiSecure-Ubuntu-Lab
sha256sum -c package.sha256
sha256sum expectations.json
cat REVIEW.md
cat expectations.json
```

All 23 package entries must pass. Save the expectations digest and independently record your predictions before viewing the results. Review the installer and then run it from this directory.

```bash
bash install.sh
```

Setup downloads dependencies, builds the EDA environment, runs tests, generates simulated evidence and trains three models. It provisions Fabric, deploys the local Ethereum contract, prepares the synthetic Chip 008 reference and checks readiness and the empty exam view. Wait for **Setup complete** and a clean return to the shell. Keep the generated keys, state and review files private.

### 5. Start at zero

For the Firefox demonstration use the wrapper below even if the installer suggests `bash start.sh serve`. The wrapper also starts the local dashboard bridge. Run only one session.

```bash
cd "$HOME/semisecure-exam/SemiSecure-Ubuntu-Lab"
bash exam.sh
```

Leave this terminal open. Wait for **Ready. Enter 1 through 8 to run a disposable scenario or q to exit.** In Firefox on the same machine open [Start exam](http://127.0.0.1:15055/dashboard?exam=start) **once**, or use a second terminal for this command.

```bash
firefox "http://127.0.0.1:15055/dashboard?exam=start"
```

Confirm the scan table is empty and the visible count is **0**. Keep the redirected URL. Refresh that page if needed. Reopening the start link hides earlier results by starting another time window. The [full dashboard](http://127.0.0.1:15055/dashboard) retains all lab records.

### 6. Run the eight cases

In the **running exam menu**, type `1` and press **Enter**. Wait for completion, open the matching row in Firefox and record the scan ID, stage, reason, decision and receipts. Repeat with `2` through `8` **one at a time, exactly once each**. The visible count should increase by one each time. Never paste all digits at once. If a case fails, check whether it already saved a record before taking any further action.

<details>
<summary>Expected outcomes and evidence for each digit — expand after recording predictions</summary>

| Key | Chip | Evidence to inspect | Expected decision |
|---|---|---|---|
| 1 | GOOD-001 | Clean classification, confidence at least 60%, export approval and both receipts | DEPLOY |
| 2 | TROJAN-002 | Simulated ChipWhisperer signal anomaly before AI | DENIED_AND_QUARANTINED |
| 3 | PUF-003 | PUF authentication reports instability | HOLD_FOR_RETEST_OR_REJECT |
| 4 | TAMPER-004 | Digital twin finds a bill of materials digest mismatch | DENIED_AND_QUARANTINED |
| 5 | SUPPLIER-005 | Supplier or export hold, both receipts recorded | DO_NOT_DEPLOY_PENDING_REVIEW |
| 6 | COUNTERFEIT-006 | Simulated OpenTitan device identity mismatch | DENIED_AND_QUARANTINED |
| 7 | SANCTIONED-007 | Restricted party match, denial and both receipts | REJECTED_PERMANENTLY |
| 8 | FAKE-PROVENANCE-008 | Licence required, incoming digest mismatch and valid outgoing receipts | DO_NOT_DEPLOY_PENDING_REVIEW |

Expected totals are **8 scans, 1 approved, 3 quarantined, 3 manual reviews and 1 rejected**. For 1, 5, 7 and 8 check the Fabric commit and confirmed Ethereum receipt. Cases 2, 3, 4 and 6 stop before ledger recording. A receipt documents a decision, including a denial. Scores can vary with training. Keep the required findings and thresholds fixed.

</details>

### 7. Stop safely

After the eighth result, finish inspecting Firefox. Type **q** and press **Enter** in the exam menu. Wait for a validated checkpoint and the shell prompt before closing the terminal or powering off. If you see `Checkpoint failure`, preserve the directory and logs and investigate before restarting.

For another viewing session repeat step 5. A new exam window changes only what is visible. The offline checker counts **all** runs in the lab. Use a separate clean lab for another formal eight-case assessment. Never reset the existing ledgers to make the dashboard show zero.

### 8. Verify the results

With the lab stopped, create a private review sheet once. Stop if preparation fails. Run the last two lines together so the printed exit code belongs to the check.

```bash
cd "$HOME/semisecure-exam/SemiSecure-Ubuntu-Lab"
python3.12 -IB validate.py prepare pending.json
python3.12 -IB validate.py check pending.json
echo "$?"
```

| Output | Meaning and next action |
|---|---|
| Eight matches, `NOT_VALIDATED`, exit 2 | Automated checks match. Independent review is pending. A syntax error can also return 2, so read the output. |
| Exit 1 | Investigate missing or altered evidence, repeated cases, mismatches or an invalid review. Keep all records. |
| `PASS`, exit 0 | Checks matched with a completed review declaration. Verify authorship separately. |

The independent examiner should follow [REVIEW.md](guides/REVIEW.md) to check the minted inputs, hashes, reasons and ledger evidence against the saved predictions. Only after accepting all cases, copy the sheet with `cp -n pending.json reviewed.json`. Edit only the `review` object in the new file. Set `reviewer` to your name, `source` to the independent assessment reference, `reviewed_at` to an ISO 8601 timestamp with timezone and `status` to `REVIEWED`. Leave `cases_sha256` and all cases unchanged. Run `python3.12 -IB validate.py check reviewed.json`. Keep the signed assessment separately. Without independent acceptance retain `NOT_VALIDATED`.

To recheck a provisioned lab after shutdown, run the following from the extracted lab directory. It starts the lab, checks the deployment, reference, API and exam view, then shuts down without requesting a chip scan.

```bash
bash start.sh verify
```

## Troubleshooting

| Symptom | What to do |
|---|---|
| Missing command or package | Check Ubuntu 24.04, enabled Ubuntu repositories, internet access and the first error in step 1. |
| Docker permission denied or daemon unavailable | Check `id -nG`, `docker context show` and `systemctl is-active docker`. Use the local engine. Sign back in after group changes. Never make the socket world-writable. |
| Isolated gateway option rejected | Check the server version in `docker version`. Use a compatible Docker Engine. Preserve the network isolation settings. |
| Bubblewrap permission error or compiled test cannot run | Ask the administrator for a host allowing user namespaces and executable working directories. Keep AppArmor and other security controls enabled. |
| Checksum, dataset or model check fails | Stop. Check the original verified archive, fixture profiles and dependency versions. Never bypass a digest or threshold. |
| Low storage or incomplete setup | Check `df -h "$HOME"` and `docker system df`. Keep the failed directory and first error. For a clean retry use a different empty path throughout. |
| Port 15055 is busy or lab already active | Check `ss -ltn 'sport = :15055'` in another terminal. Return to the original session and use **q** when idle. |
| HTTP 503 or slow startup | Allow model loading and readiness checks to finish. An open port alone is insufficient. If startup exits, inspect the first error and `state/backend.log` if present. |
| Dashboard empty after a case | Refresh the redirected page and compare the full dashboard and terminal scan ID. Do not repeat a saved scan. |
| Duplicate case or existing review sheet | Preserve the records. Check an existing sheet directly. Never delete runs or overwrite an assessment to obtain a pass. |

## What the demonstration established

On 30 December 2026, all eight simulated cases matched the proposed rules in an isolated rehearsal on an existing Ubuntu VM. One case was approved, three were quarantined, three required review and one was rejected. The rehearsal reused trained models and disposable ledger copies. Installation from scratch on a separate machine remains unverified.

![Offline dashboard preview using an empty data fixture](source/docs/screenshots/overview.png)

*Offline interface preview with empty data. The [results table](RESULTS.md) reports the separate rehearsal.*

## Source integrity and safety

The [source tree](source/) mirrors the source embedded in the installer. Its older operator instructions and optional training example describe other configurations. Use the **outer installer** for this edition. The [guide copies](guides/) are for inspection. Run the commands inside the extracted lab. To compare a fresh repository checkout with the download, run `python3.12 -IB verify_release.py` at the repository root.

Keep the installed directory private. It contains credentials, certificates, review sheets and ledger state. Never expose the lab or forward its ports publicly. Read [security guidance](SECURITY.md) and the [licence](LICENSE). Third-party components retain their own terms.

The system uses simulated hardware inputs and educational policy rules. Physical chip authenticity, regulatory clearance and production resilience require separate evidence. AI tools assisted with development, debugging, analysis and documentation.
