"""Label independence of side-channel trace derivation.
generate_samples is a pure function of (metrics, device_seed, channel). This test
crosses those inputs: both netlists are derived under all eight fixture device seeds
and scored against the same reference. If a device seed could influence a verdict,
the clean and trojan score ranges would overlap. They must not."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
import pytest
from app.hardware.chipwhisperer.analysis import analyse_trace
from app.hardware.chipwhisperer.synthesis_trace import CHANNELS, generate_samples
ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "evidence/hardware/yosys_structural_delta_evidence.json"
TRACES = ROOT / "hardware_lab/chipwhisperer/reference_traces"
CHIPS = ("CHIP-PROD-GOOD-001", "CHIP-PROD-TROJAN-002", "CHIP-PROD-PUF-003", "CHIP-PROD-TAMPER-004", "CHIP-PROD-SUPPLIER-005", "CHIP-PROD-COUNTERFEIT-006", "CHIP-PROD-SANCTIONED-007", "CHIP-PROD-FAKE-PROVENANCE-008")
def _seed(chip_id: str) -> str:
    return hashlib.sha256(chip_id.encode()).hexdigest()[:16]
def _provenance(chip: str, name: str) -> dict:
    return json.loads((TRACES / chip / (name + ".json")).read_text())["provenance"]
@pytest.fixture(scope="module")
def netlist_metrics() -> tuple[dict, dict]:
    data = json.loads(EVIDENCE.read_text())
    return data["control"]["reference_metrics"], data["measurement"]["candidate_metrics"]
@pytest.fixture(scope="module")
def reference_seed() -> str:
    return _provenance("CHIP-PROD-TROJAN-002", "side_channel_reference")["device_seed"]
def test_device_seed_formula_reproduces_the_minted_value() -> None:
    recorded = _provenance("CHIP-PROD-TROJAN-002", "side_channel_trace")["device_seed"]
    assert recorded == _seed("CHIP-PROD-TROJAN-002")
@pytest.mark.parametrize("channel", CHANNELS)
def test_verdict_follows_the_netlist_not_the_device_seed(channel: str, netlist_metrics: tuple[dict, dict], reference_seed: str) -> None:
    reference_metrics, trojan_metrics = netlist_metrics
    reference = generate_samples(metrics=reference_metrics, device_seed=reference_seed, channel=channel)
    clean = [analyse_trace(generate_samples(metrics=reference_metrics, device_seed=_seed(chip), channel=channel), reference).anomaly_score for chip in CHIPS]
    trojan = [analyse_trace(generate_samples(metrics=trojan_metrics, device_seed=_seed(chip), channel=channel), reference).anomaly_score for chip in CHIPS]
    assert max(clean) < min(trojan), (channel, max(clean), min(trojan))
def test_derivation_is_deterministic(netlist_metrics: tuple[dict, dict]) -> None:
    reference_metrics, _ = netlist_metrics
    seed = _seed("CHIP-PROD-GOOD-001")
    assert generate_samples(metrics=reference_metrics, device_seed=seed, channel="power") == generate_samples(metrics=reference_metrics, device_seed=seed, channel="power")
