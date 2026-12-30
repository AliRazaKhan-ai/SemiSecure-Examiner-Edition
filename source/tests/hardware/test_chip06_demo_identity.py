"""Exercise the managed Chip 06 demonstration in a private project copy."""
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from uuid import uuid4


def test_managed_chip06_identity(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    assert os.environ["SEMISURE_ISOLATED_TEST_ROOT"] == str(root)
    for name in ("app", "configs", "hardware_lab", "scripts"):
        shutil.copytree(root / name, tmp_path / name)
    for config in (tmp_path / "configs").rglob("*.json"):
        config.write_text(config.read_text().replace(str(root), str(tmp_path)))
    shutil.copyfile(root / "Makefile", tmp_path / "Makefile")
    (tmp_path / "venv").symlink_to(Path(sys.executable).parent.parent)
    original = Path("data/chips/chip_06_counterfeit.json")
    (tmp_path / original.parent).mkdir(parents=True)
    shutil.copyfile(root / original, tmp_path / original)
    original_bytes = (tmp_path / original).read_bytes()
    key = secrets.token_bytes(32)
    monkeypatch.setenv("SEMISURE_OPENTITAN_VERIFICATION_KEY", "hex:" + key.hex())
    monkeypatch.setenv("SEMISURE_PUF_MASTER_SECRET", secrets.token_hex(48))
    monkeypatch.chdir(tmp_path)
    result = subprocess.run(["make", "semi-chip006"], capture_output=True, text=True, timeout=240)
    log = result.stdout + result.stderr
    assert "DENIED_AND_QUARANTINED" in log and "0 failure(s)" in log, log
    assert result.returncode in (0, 2) and (result.returncode == 0 or "NOT_VALIDATED" in log), log
    generated, = (tmp_path / "data/demo_runs").glob("*/*counterfeit.json")
    binding = json.loads((generated.parent / "generation.json").read_text())
    vector = json.loads(generated.read_text())
    from app import create_app
    from scripts.demo.provision_attestation_anchors import mint_fixture_attestation
    from app.hardware.puf.adapter import PUFAdapter
    app = create_app(project_root=tmp_path)
    service = app.extensions["semisecure.integrated_pipeline"]
    runfile, = service.run_root.glob("*/run.json")
    run = json.loads(runfile.read_text())
    assert run["source_sha256"] == binding["generated_input_sha256"] == hashlib.sha256(generated.read_bytes()).hexdigest()
    assert (tmp_path / original).read_bytes() == original_bytes
    assert run["deployment_decision"] == "DENIED_AND_QUARANTINED" and run["quarantined"]
    assert [(s["stage"], s["status"]) for s in run["stages"]] == [
        ("INGESTION","PASSED"), ("PUF_AUTHENTICATION","PASSED"), ("HARDWARE_SECURITY","FAILED")]
    hw = run["hardware"]["service_output"]
    assert hw["failed_stage"] == "opentitan"
    assert hw["results"]["opentitan"]["reasons"] == ["ATTESTATION_DEVICE_MISMATCH"]
    assert all(run[k] is None for k in ("ai","compliance","blockchain","dashboard"))
    route = next(str(rule) for rule in app.url_map.iter_rules() if str(rule).endswith("/runs/<identifier>"))
    reply = app.test_client().get(route.replace("<identifier>",run["run_id"]))
    assert reply.status_code == 200 and reply.get_json()["data"] == run
    events = []
    for path in (tmp_path / "data/event_store").rglob("*"):
        if path.is_file():
            for line in path.read_text().splitlines():
                try:
                    event = json.loads(line)
                except ValueError:
                    continue
                if event.get("scan_id") == run["scan_id"] and event.get("event_type") == "stage.failed" and event.get("pipeline_stage") == "opentitan":
                    events.append(event)
    assert any(e["payload"]["reasons"] == ["ATTESTATION_DEVICE_MISMATCH"] for e in events)
    # A fresh matching credential must pass on the same enrolled device.
    chip = vector["chip_id"]
    puf = PUFAdapter.from_project(tmp_path)
    challenge = puf.issue_challenge(chip)
    vector["hardware_security"]["puf"].update(challenge=challenge.to_dict(), response=puf.simulate_response(chip,challenge).to_dict())
    credential = tmp_path / vector["hardware_manifest"]["opentitan_evidence"]
    document = json.loads(credential.read_text())
    control = generated.parent / "control.json"
    control.write_text(json.dumps(mint_fixture_attestation(device_id=chip,firmware_digest=document["firmware_digest"],counter=100000,key=key)))
    vector["hardware_manifest"]["opentitan_evidence"] = str(control.relative_to(tmp_path))
    identity = service._run_puf(vector)
    assert identity["passed"]
    assert service._run_hardware(vector,str(uuid4()),str(uuid4()),identity)["passed"]
    print(json.dumps({"run_id":run["run_id"],"scan_id":run["scan_id"],"reason":hw["results"]["opentitan"]["reasons"],"generated_sha256":run["source_sha256"],"api":reply.status_code,"audit_event":events[0]["event_type"]}))

