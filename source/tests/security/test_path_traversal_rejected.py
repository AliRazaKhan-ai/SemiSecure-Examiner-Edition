from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest


@pytest.fixture
def healthy_capacity():
    """Synthetic ownership records inside the mandatory disposable test root."""
    from app.security.capacity import storage
    root = Path(__file__).resolve().parents[2]
    assert os.environ.get('SEMISURE_ISOLATED_TEST_ROOT') == str(root)
    assert (root / '.isolated-project.json').is_file()
    runtime = root / '.anvil-runtime'
    runtime.mkdir(mode=0o700)  # Refuse to overwrite an existing runtime.
    identity = storage.process_identity(os.getpid())
    try:
        for name, value in {
            'process.json': {'identity': identity, 'guard_identity': identity},
            'storage-status.json': {'identity': identity, 'admit_scans': True,
                                    'updated_epoch': time.time()},
        }.items():
            path = runtime / name
            path.write_text(json.dumps(value))
            path.chmod(0o600)
        yield
    finally:
        for name in ('process.json', 'storage-status.json', 'writers.lock'):
            (runtime / name).unlink(missing_ok=True)
        runtime.rmdir()


def test_scan_identifier_path_traversal_is_rejected(client, healthy_capacity) -> None:
    response = client.post('/api/v1/scans', json={
        'scan_id': '../../outside', 'chip_id': 'CHIP-001',
        'evidence': {'source': 'terminal'},
    })
    assert response.status_code == 400
    assert response.get_json()['error']['code'] == 'validation_error'


def test_missing_capacity_monitor_blocks_before_handler(client, app, monkeypatch) -> None:
    root = Path(__file__).resolve().parents[2]
    assert not (root / '.anvil-runtime').exists()
    rule = next(rule for rule in app.url_map.iter_rules()
                if rule.rule == '/api/v1/scans' and 'POST' in rule.methods)
    def forbidden():
        pytest.fail('Capacity rejection must precede the scan handler')
    monkeypatch.setitem(app.view_functions, rule.endpoint, forbidden)
    response = client.post('/api/v1/scans', json={'scan_id': '../../outside'})
    assert response.status_code == 503
    assert response.get_json()['error']['code'] == 'storage_capacity_unavailable'
