"""Purpose: Mint and run chips through IntegratedPipelineService in one process.

Directory: scripts/demo
Dependencies: scripts/demo/mint_hardware_evidence.py; app.create_app
Connection: replaces the per-chip subprocess loop in run_integrated_demo.sh

WHY ONE PROCESS. The shell loop invoked manage.py once per chip, so TensorFlow was
imported and the models reloaded for every chip: about 40 seconds each, against 34
seconds of actual analysis. Here the application is created once and reused.

WHY STILL INTERLEAVED. A PUF challenge is single-use and OpenTitan attestation expires
300 seconds after minting, so each chip is minted immediately before it runs. Minting
all chips first would leave the earliest stale before its run began.
"""

from __future__ import annotations

import argparse
import json
import runpy
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dotenv import load_dotenv  # noqa: E402

from scripts.demo.oracle import compare, validate_oracle

MINT_SCRIPT = PROJECT_ROOT / "scripts" / "demo" / "mint_hardware_evidence.py"
CHIPS_DIR = PROJECT_ROOT / "data" / "chips"


_MINT_LOCK = threading.Lock()


def mint(chip: str, quiet: bool, generated_output: Path | None = None) -> bool:
    # runpy needs sys.argv set and sys.argv is process-global, so concurrent
    # mints would corrupt each other's arguments. Enrolment itself locks per
    # device, so this serialises argument handling rather than the work.
    with _MINT_LOCK:
        return _mint(chip, quiet, generated_output)


def _mint(chip: str, quiet: bool, generated_output: Path | None = None) -> bool:
    argv, stdout = sys.argv, sys.stdout
    sys.argv = [MINT_SCRIPT.name, "--only", chip]
    if generated_output is not None:
        sys.argv.extend(["--generated-output", str(generated_output)])
    if quiet:
        sys.stdout = open("/dev/null", "w")  # noqa: SIM115
    try:
        runpy.run_path(str(MINT_SCRIPT), run_name="__main__")
        return True
    except SystemExit as exit_code:
        return exit_code.code in (0, None)
    except Exception as error:  # noqa: BLE001 - report and continue to the next chip
        sys.stdout = stdout
        print(f"    MINT FAILED: {type(error).__name__}: {error}", flush=True)
        return False
    finally:
        if quiet and sys.stdout is not stdout:
            sys.stdout.close()
        sys.argv, sys.stdout = argv, stdout


def mint_input(chip: str, quiet: bool) -> Path:
    """Return exactly the successful mint input, never an older fallback."""
    from uuid import uuid4
    from hashlib import sha256
    if chip not in ("chip_04_supplychain_tampered.json", "chip_06_counterfeit.json"):
        if not mint(chip, quiet):
            raise RuntimeError("Mint failed")
        return CHIPS_DIR / chip
    output = PROJECT_ROOT / "data/demo_runs" / uuid4().hex / chip
    if not mint(chip, quiet, output):
        raise RuntimeError("Demo mint failed; no input will be run")
    if output.is_symlink() or not output.is_file() or output.parent.is_symlink():
        raise RuntimeError("Generated demo input is missing or unsafe")
    record = json.loads((output.parent / "generation.json").read_text())
    if (record["generated_input"] != str(output.relative_to(PROJECT_ROOT))
            or record["generated_input_sha256"] != sha256(output.read_bytes()).hexdigest()
            or record["source_fixture_sha256"] != sha256((CHIPS_DIR / chip).read_bytes()).hexdigest()):
        raise RuntimeError("Generated demo input binding failed")
    if chip == "chip_06_counterfeit.json":
        credential = output.parent / "attestation.json"
        manifest = json.loads(output.read_bytes())["hardware_manifest"]
        if (credential.is_symlink() or not credential.is_file()
                or manifest["opentitan_evidence"] != str(credential.relative_to(PROJECT_ROOT))
                or record["credential_sha256"] != sha256(credential.read_bytes()).hexdigest()):
            raise RuntimeError("Chip 06 credential binding failed")
    return output


DEMO_CHIPS = {
    "chip_01_good.json": "CHIP-PROD-GOOD-001",
    "chip_02_trojan.json": "CHIP-PROD-TROJAN-002",
    "chip_03_puf_unstable.json": "CHIP-PROD-PUF-003",
    "chip_04_supplychain_tampered.json": "CHIP-PROD-TAMPER-004",
    "chip_05_highrisk_supplier.json": "CHIP-PROD-SUPPLIER-005",
    "chip_06_counterfeit.json": "CHIP-PROD-COUNTERFEIT-006",
    "chip_07_sanctioned_manufacturer.json": "CHIP-PROD-SANCTIONED-007",
    "chip_08_fake_provenance.json": "CHIP-PROD-FAKE-PROVENANCE-008"
}

_STAGES = ("INGESTION", "PUF_AUTHENTICATION", "HARDWARE_SECURITY", "AI_ANALYSIS",
           "COMPLIANCE", "BLOCKCHAIN", "DASHBOARD", "DEPLOYMENT_DECISION")


def _provenance_complete(run, result, stopped):
    """A proven mismatch is a finding. Unavailable evidence is an execution problem."""
    if result.get("error") or result.get("blockchain") != run.get("blockchain"):
        return False
    ledger = run.get("blockchain")
    if ledger:
        fabric = ledger.get("fabric") or {}
        eth = ledger.get("ethereum") or {}
        if not (fabric.get("committed") is True and fabric.get("validation_code") == "VALID"
                and fabric.get("scan_id") == run["scan_id"] and fabric.get("chip_id") == run["chip_id"]
                and fabric.get("transaction_id") and eth.get("confirmed") is True
                and eth.get("transaction_hash") and result.get("fabric_valid") is True
                and result.get("ethereum_valid") is True):
            return False
    elif result.get("required") is not False or ledger is not None:
        return False
    finding = result.get("incoming_provenance")
    if finding is None:
        return not stopped and run["chip_id"] != "CHIP-PROD-FAKE-PROVENANCE-008" and result.get("passed") is True
    matched = not stopped
    return bool(result.get("outbound_passed") is True and result.get("passed") is matched
            and finding.get("passed") is matched and finding.get("chip_id") == run["chip_id"]
            and finding.get("current_scan_id") == run["scan_id"]
            and finding.get("source_scan_id") and finding["source_scan_id"] != run["scan_id"]
            and finding.get("fabric_transaction_id") and finding.get("ethereum_transaction_hash")
            and finding.get("expected_digest") and finding.get("observed_digest")
            and (finding["expected_digest"] != finding["observed_digest"]) == stopped
            and finding.get("reason") == ("FABRIC_RECORD_DIGEST_MISMATCH" if stopped else "MATCH"))


def security_demo_complete(chip, run):
    """Recognize a finished execution, including an intentional policy stop."""
    from app.integration.service import canonical_hash

    stages = run.get("stages") or []
    if not (chip in DEMO_CHIPS and run.get("chip_id") == DEMO_CHIPS[chip] and run.get("scan_id") and run.get("run_id")
            and run.get("source_sha256") and run.get("completed_at_utc")
            and Path(run.get("source_file") or "").name == chip
            and len(stages) in (2, 3, 6, 8) and run.get("active_stage") == stages[-1].get("stage")
            and not (run.get("compliance") or {}).get("blockchain_error")):
        return False
    for name, stage in zip(_STAGES, stages):
        result = stage.get("result")
        if (stage.get("stage") != name or stage.get("error") or stage.get("error_type")
                or not isinstance(result, dict) or result.get("error_type")
                or not result or result.get("error") or stage.get("result_hash") != canonical_hash(result)):
            return False
    first = stages[0]["result"]
    if first.get("scan_id") != run["scan_id"] or first.get("chip_id") != run["chip_id"]:
        return False

    short = len(stages) < 8
    end = stages[-1]
    final = end["result"]
    if short and not (end.get("mandatory") is True and end.get("stop_pipeline") is True
                      and end.get("status") == "FAILED" and final.get("passed") is False):
        return False
    for stage in stages[:-1] if short else stages:
        if stage.get("stop_pipeline") is not False:
            return False
        if stage["stage"] != "COMPLIANCE" and (
                stage.get("status") != "PASSED" or stage["result"].get("passed") is False):
            return False

    decision = run.get("deployment_decision")
    status = run.get("status")
    if run.get("stopped_stage") != (None if status == "COMPLETED" else end["stage"]):
        return False
    if len(stages) <= 3:
        if not (status == "STOPPED" and run.get("quarantined") is True and final.get("reasons")
                and final.get("deployment_decision") == decision and run.get("blockchain") is None):
            return False
        if len(stages) == 2:
            details = final.get("details") or {}
            return (not details.get("error_type") and bool(details.get("challenge_id"))
                    and isinstance(details.get("accepted"), bool)
                    and (not details["accepted"] or "DECLARED_PUF_INSTABILITY_REQUIRES_REVIEW" in final["reasons"])
                    and decision == "HOLD_FOR_RETEST_OR_REJECT"
                    and final.get("classification") == "PUF_AUTHENTICATION_FAILED"
                    and final.get("verification_source") == "VERIFIED_PUF_STAGE")
        output = final.get("service_output") or {}
        failed = (output.get("results") or {}).get(output.get("failed_stage")) or {}
        return bool(decision == "DENIED_AND_QUARANTINED" and final == run.get("hardware")
                    and final.get("classification") == "QUARANTINED" and output.get("passed") is False
                    and output.get("status") == "QUARANTINED" and failed.get("passed") is False
                    and failed.get("reasons") and not failed.get("error"))

    compliance = stages[4]
    policy = (compliance["result"].get("decision") or {}).get("decision")
    expected = {"APPROVED": "PASSED", "DENIED": "FAILED", "HOLD": "HOLD", "LICENSE_REQUIRED": "HOLD"}
    chain = stages[5]["result"]
    if (policy not in expected or compliance.get("status") != expected[policy]
            or compliance.get("execution_status") != "COMPLETED" or compliance["result"] != run.get("compliance")
            or chain.get("required") is not (policy == "APPROVED")
            or not _provenance_complete(run, chain, short)):
        return False
    if not short and final.get("decision") != decision:
        return False
    if status == "MANUAL_REVIEW":
        return (run.get("quarantined") is False and decision == "DO_NOT_DEPLOY_PENDING_REVIEW"
                and (policy in ("HOLD", "LICENSE_REQUIRED") or (short and policy == "APPROVED")))
    if status == "STOPPED":
        export = compliance["result"]["decision"].get("export_control") or {}
        match = (export.get("restricted_party") or {}).get("status") == "MATCH"
        denial = "REJECTED_PERMANENTLY" if match else "DENIED_AND_QUARANTINED"
        return run.get("quarantined") is True and policy == "DENIED" and decision == denial
    return (not short and status == "COMPLETED" and decision == "DEPLOY"
            and run.get("quarantined") is False and policy == "APPROVED")


def completed_demo(run: dict) -> bool:
    """Check reported execution evidence only. Never infer an independent verdict."""
    ledger = run.get("blockchain") or {}
    fabric = ledger.get("fabric") or {}
    ethereum = ledger.get("ethereum") or {}
    stages = ("INGESTION", "PUF_AUTHENTICATION", "HARDWARE_SECURITY", "AI_ANALYSIS",
              "COMPLIANCE", "BLOCKCHAIN", "DASHBOARD", "DEPLOYMENT_DECISION")
    return bool(
        run.get("status") == "COMPLETED" and run.get("deployment_decision")
        and not run.get("stopped_stage") and run.get("chip_id") == "CHIP-PROD-GOOD-001"
        and run.get("scan_id") and run.get("run_id") and run.get("source_sha256")
        and not (run.get("compliance") or {}).get("blockchain_error")
        and [(s.get("stage"), s.get("status")) for s in run.get("stages", [])]
            == [(name, "PASSED") for name in stages]
        and fabric.get("committed") is True and fabric.get("validation_code") == "VALID"
        and fabric.get("scan_id") == run["scan_id"] and fabric.get("chip_id") == run["chip_id"]
        and fabric.get("transaction_id") and ethereum.get("confirmed") is True
        and ethereum.get("transaction_hash")
    )


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Mint and run chips through the integrated pipeline."
    )
    parser.add_argument("chips", nargs="*", help="fixture filenames")
    parser.add_argument("--all", action="store_true", help="every chip fixture")
    parser.add_argument("--quiet-mint", action="store_true", help="suppress mint output")
    parser.add_argument(
        "--workers",
        type=int,
        default=1,
        help=(
            "run this many chips concurrently. Chips are independent: PUF enrolment "
            "locks per device, Yosys and Verilator are subprocesses that release the "
            "GIL, and the shared writes (challenge ledger, event store, OpenTitan "
            "replay counter) are short and already file-locked. Default 1."
        ),
    )
    parser.add_argument("--oracle", type=Path, help="separately reviewed case expectations; never passed to pipeline")
    parser.add_argument("--validation-report", type=Path, help="new JSON evidence path; existing files refused")
    parser.add_argument("--execution-only", action="store_true",
                        help="Single named demo fixture only. Exit zero for completed execution without claiming validation.")
    args = parser.parse_args()
    if args.execution_only and (args.oracle or args.all or len(args.chips) != 1 or args.chips[0] not in DEMO_CHIPS):
        parser.error("--execution-only requires a single known demo fixture and cannot use --oracle or --all")
    oracle = json.loads(args.oracle.read_text()) if args.oracle else None
    if oracle is not None: validate_oracle(oracle)
    if args.validation_report and args.validation_report.exists(): parser.error("validation report already exists")
    load_dotenv(PROJECT_ROOT / ".env", override=False)

    if args.all:
        chips = [path.name for path in sorted(CHIPS_DIR.glob("chip_*.json"))]
    elif args.chips:
        chips = list(args.chips)
    else:
        chips = ["chip_01_good.json"]

    print("=" * 66)
    print(" SemiSecure integrated pipeline")
    print(f" Chips: {len(chips)}")
    print("=" * 66, flush=True)

    started = time.perf_counter()
    print("\nLoading models (paid once for the whole run) ...", flush=True)

    from app import create_app

    service = create_app().extensions["semisecure.integrated_pipeline"]
    print(f"  ready in {time.perf_counter() - started:.1f}s", flush=True)

    workers = max(1, int(args.workers))
    report_lock = threading.Lock()
    observations = {}
    execution_complete = False

    def run_chip(position: int, chip: str) -> tuple[str, str, str, float]:
        """Mint and run one chip. Returns its row; never raises."""
        print(f"[{position}/{len(chips)}] {chip} started", flush=True)
        chip_started = time.perf_counter()

        try:
            input_path = mint_input(chip, args.quiet_mint)
        except Exception as error:
            print(f"    MINT FAILED: {type(error).__name__}: {error}", flush=True)
            return (chip, "MINT_FAILED", "-", time.perf_counter() - chip_started)

        try:
            run = service.run_file(input_path, force=True)["run"]
        except Exception as error:  # noqa: BLE001 - one chip must not end the run
            print(f"    {chip}: RUN FAILED: {type(error).__name__}: {error}", flush=True)
            return (chip, "RUN_FAILED", "-", time.perf_counter() - chip_started)

        nonlocal execution_complete
        if args.execution_only:
            if chip == "chip_01_good.json":
                execution_complete = completed_demo(run)
            else:
                execution_complete = security_demo_complete(chip, run)
        with report_lock:
            observations[chip] = {key: run.get(key) for key in
                ("chip_id", "source_sha256", "run_id", "status", "deployment_decision", "stopped_stage")}
            observations[chip]["dependency_error"] = bool((run.get("compliance") or {}).get("blockchain_error"))
        elapsed = time.perf_counter() - chip_started
        status = str(run.get("status"))
        decision = str(run.get("deployment_decision"))

        # Hold the lock so one chip's stage list is not interleaved with another's.
        with report_lock:
            print(f"[{position}/{len(chips)}] {chip}", flush=True)
            print(f"    {status}  {decision}  ({elapsed:.1f}s)", flush=True)
            for stage in run.get("stages", []):
                print(f"      {stage['stage']:22} {stage['status']}")
                finding = (stage.get("result") or {}).get("incoming_provenance") if stage.get("stage") == "BLOCKCHAIN" else None
                if finding:
                    print("        Historical provenance:", finding["reason"])
                    for reason in (run.get("compliance") or {}).get("decision", {}).get("reasons", []):
                        print("        Compliance:", reason)

        return (chip, status, decision, elapsed)

    if workers == 1:
        results = [run_chip(index, chip) for index, chip in enumerate(chips, start=1)]
    else:
        print(f"\nRunning {workers} chips concurrently\n", flush=True)
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futures = [
                pool.submit(run_chip, index, chip)
                for index, chip in enumerate(chips, start=1)
            ]
            done = {chip: row for chip, row in
                    ((f.result()[0], f.result()) for f in futures)}
        results = [done[chip] for chip in chips if chip in done]

    failed = sum(1 for row in results if row[1] in ("MINT_FAILED", "RUN_FAILED"))
    total = time.perf_counter() - started

    print("\n" + "=" * 66)
    print(f" {'chip':32} {'status':22} {'s':>6}")
    print("-" * 66)
    for chip, status, decision, elapsed in results:
        print(f" {chip:32} {status:22} {elapsed:6.1f}")
        print(f" {'':32} {decision}")
    print("-" * 66)
    print(f" {len(chips)} chip(s) in {total:.1f}s, {total / max(1, len(chips)):.1f}s each")
    print(f" {failed} failure(s)")
    print(" Dashboard: http://127.0.0.1:5000/dashboard")
    print("=" * 66)

    observed = list(observations.values())
    if oracle is None:
        validation = {"status": "NOT_VALIDATED", "reason": "No independently reviewed oracle supplied",
                      "observations": observed, "execution_failures": failed}
    else:
        # Missing/mint/run failures remain missing results; expected claims never
        # enter service.run_file or change any observed decision.
        validation = compare(oracle, observed)
    print(" Outcome validation: " + validation["status"])
    if args.execution_only:
        print(" " + validation["reason"])
        print(" Demo execution only. Completion checks " + ("passed." if execution_complete else "failed."))
        if not execution_complete:
            print(" Check the recorded decision and dependency errors before any retry.")
    if args.validation_report:
        args.validation_report.parent.mkdir(parents=True, exist_ok=True)
        with args.validation_report.open("x", encoding="utf-8") as stream:
            json.dump(validation, stream, indent=2, allow_nan=False)
    if failed: return 1
    if args.execution_only:
        return 0 if execution_complete else 1
    return 0 if validation["status"] == "PASS" else 2 if validation["status"] == "NOT_VALIDATED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
