"""Prevent maintenance scripts from deleting Fabric runtime resources."""

from pathlib import Path


def test_safe_cleanup_does_not_prune_containers_or_volumes() -> None:
    source = Path(
        "scripts/maintenance/safe_cleanup.sh"
    ).read_text(encoding="utf-8")

    assert "docker container prune" not in source
    assert "docker volume prune" not in source


def test_runtime_startup_verifies_existing_fabric_ledger() -> None:
    source = Path(
        "scripts/runtime/start_everything.sh"
    ).read_text(encoding="utf-8")

    assert 'semi_control.py" up "$@"' in source
    coordinator = Path("scripts/runtime/semi_control.py").read_text(encoding="utf-8")
    assert "run(['bash', ROOT/'scripts/runtime/verify_fabric.sh'])" in coordinator
    source += coordinator
    assert "deploy_contract.sh" not in source
    assert "network.sh up" not in source
    assert "network.sh createChannel" not in source
    assert "network.sh deployCC" not in source
