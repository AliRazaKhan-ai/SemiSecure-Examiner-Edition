"""Check a fresh SemiSecure source tree using only the Python standard library."""
from pathlib import Path
import ast
import hashlib
import json
import re
import sys

ROOT = Path(__file__).resolve().parents[1]


def require(ok, message):
    if not ok:
        raise SystemExit(message)


def load(path):
    return json.loads(path.read_text(encoding="utf-8"))


def main():
    require(sys.version_info >= (3, 12), "Use Python 3.12 or newer for the source check")
    count = 0
    for name in ("app", "tests", "scripts", "terminal", "tools", "blockchain/ethereum/deployment"):
        for path in (ROOT / name).rglob("*.py"):
            ast.parse(path.read_bytes(), filename=str(path))
            count += 1
    for path in (ROOT / "configs").rglob("*.json"):
        load(path)
    fixtures = sorted((ROOT / "data/chips").glob("chip_*.json"))
    require(len(fixtures) == 8, "Expected eight input templates")
    draft = load(ROOT / "configs/testing/eight_chip_oracle.draft.json")
    require(draft["review"]["status"] == "UNREVIEWED", "Draft review state changed")
    cases = {c["chip_id"]: c for c in draft["cases"]}
    require(len(cases) == len(draft["cases"]) == 8, "Expected eight distinct case IDs")
    for i, path in enumerate(fixtures, 1):
        data = load(path)
        require(data["chip_id"].endswith(f"-{i:03d}"), f"Unexpected case order in {path.name}")
        case = cases[data["chip_id"]]
        require(Path(case["fixture"]).name == path.name, "Case filename mismatch")
        require(case["source_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest(),
                f"{path.name} differs from the source template")
        require("hardware_manifest" not in data and not set(data["hardware_security"]["puf"]) &
                {"response", "challenge", "identity_hash", "simulation_evidence"}, "Minted evidence found")
    dev = load(ROOT / "configs/environments/development.json")
    require(not dev.get("security", {}).get("incoming_provenance"), "Operator trust material found")
    for line in (ROOT / ".env.example").read_text().splitlines():
        key, _, value = line.partition("=")
        if re.search(r"(SECRET|TOKEN|PASSWORD|PRIVATE_KEY|VERIFICATION_KEY)$", key):
            require(not value.strip(), "Credential placeholder must be empty")
    for path in ("docker-compose.yml", "docker-compose.override.yml"):
        require("semisecure:source-local" in (ROOT / path).read_text(), "Source image mismatch")
    print(f"PASS | {count} Python sources parsed | config JSON readable | eight clean templates")
    print("This is a source check. It does not test hardware, ledgers, models or deployment.")


if __name__ == "__main__":
    main()

