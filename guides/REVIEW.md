# SemiSecure | Eight-case review guide

This is a proposed marking guide for a simulated teaching lab. The authors had access to an earlier rehearsal. An independent examiner must decide whether the requirements and evidence support each expectation. No endorsement or prior human review accompanies the software.

## Before the demonstration

1. Use the dedicated lab in README.md. Keep the outer ZIP and its separately supplied SHA-256 checksum. Verify the download and run `sha256sum -c package.sha256` from the unpacked lab folder before installation.
2. Read expectations.json before viewing the outcomes. Record its digest using `sha256sum expectations.json` and keep the result with your marking notes. Review the rules below against the design, course requirements and simulated scenarios. If a rule is disputed, record the disagreement and withhold approval.
3. Check the independent inputs. The fixture descriptions and legacy expected_results fields are claims. Neither the dashboard nor a fixture label is an answer key. The checker uses the separate expectations file and saved execution evidence. It never influences deployment.
4. Use one new dedicated lab with exactly one execution per case. A fresh exam URL changes the visible window only. The offline verifier counts all saved runs. Never erase earlier runs to fit this check.

## Proposed marking guide

| Case | Required evidence | Expected outcome |
|---|---|---|
| 001 | Clean AI classification, at least 60% confidence, complete export approval, all gates passed, both receipts | DEPLOY |
| 002 | Simulated ChipWhisperer side-channel anomaly before AI | DENIED_AND_QUARANTINED |
| 003 | Verified PUF stage reports declared instability | HOLD_FOR_RETEST_OR_REJECT |
| 004 | Digital twin reports a bill of materials digest mismatch | DENIED_AND_QUARANTINED |
| 005 | Export evidence on hold and both receipts recorded | DO_NOT_DEPLOY_PENDING_REVIEW |
| 006 | Simulated OpenTitan attestation device mismatch | DENIED_AND_QUARANTINED |
| 007 | Restricted party match, denial and both receipts recorded | REJECTED_PERMANENTLY |
| 008 | Licence required, incoming digest mismatch, distinct prior scan and valid outgoing receipts | DO_NOT_DEPLOY_PENDING_REVIEW |

Use the detailed status and stop stage in expectations.json. STOPPED describes execution. A blocked chip can still have receipts. Cases 002, 003, 004 and 006 stop before ledger recording. The other cases require a valid Fabric commit and confirmed Ethereum receipt in their saved records. The numeric model scores may vary. The decisions, policy constraints and required findings remain fixed.

For review, inspect the nested source files under SemiSecure, particularly app/compliance/policy_engine/engine.py, configs/application/compliance.json, app/integration/service.py, scripts/demo/run_integrated_demo.py and scripts/demo/oracle.py. The older configs/testing/eight_chip_oracle.draft.json uses template hashes and legacy labels. Leave that file untouched.

## After the eighth case

Quit with q and wait for the validated checkpoint. In Ubuntu Bash from the unpacked SemiSecure-Ubuntu-Lab directory, run

~~~bash
python3.12 -IB validate.py prepare pending.json
python3.12 -IB validate.py check pending.json
echo "$?"
~~~

Preparation writes a new private sheet without overwriting a file. It uses the run identity and input path to locate the exact minted bytes. It takes expected decisions only from expectations.json. Cases 004 and 006 can use separate generated files. The sheet binds paths, IDs, input SHA-256 digests, rationales and expected controls. Keep it local. Each new installation needs its own review.

| Exit code for check | Meaning |
|---|---|
| 2 with eight matches and NOT_VALIDATED | All checks matched. Independent approval is pending. |
| 1 | Mismatch, missing evidence, altered input, duplicated run or invalid review. Investigate before proceeding. |
| 0 with PASS | All checks matched and a complete external review declaration was supplied. Verify its authorship separately. |

A command syntax error may also exit 2. Always read the printed result. Terminal execution-only messages remain in the original scan logs. The separate comparison does not alter them.

## Independent reviewer only

Review the exact eight inputs listed under input_path relative to SemiSecure. Verify their SHA-256 values against the sheet, compare them with the original templates and check the intended simulated changes. Check the declared reasons and control evidence in data/integrated_runs under SemiSecure. Confirm the input identities, thresholds and required ledger receipts. Keep any differing findings in your assessment. Do not use the demonstration as its own authority.

Only if you accept all eight cases, make your own copy with `cp -n pending.json reviewed.json`. In that new file edit only the review object. Set reviewer to your name, source to the actual independent assessment reference, reviewed_at to the current ISO 8601 timestamp including timezone, and status to REVIEWED. Preserve cases_sha256 and every case unchanged. Retain the digest and your signed or otherwise authenticated assessment separately. The program cannot authenticate the reviewer.

Run in Ubuntu Bash

~~~bash
python3.12 -IB validate.py check reviewed.json
~~~

Without an independent reviewer, retain NOT_VALIDATED. A match checks saved records and declared fields. It cannot establish tamper-proof history, directly verify current on-chain state, prove physical measurements or authorize production deployment. Never upload the installed directory, generated keys, private evidence or review sheets.
