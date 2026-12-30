"""Regression tests for Phase 3 CLI and export-control corrections."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from manage import (
    CommandFailure,
    validate_scan_id,
)


def test_good_chip_contains_complete_compliance_data() -> None:
    path = Path("data/chips/chip_01_good.json")
    chip = json.loads(path.read_text(encoding="utf-8"))

    assert chip["supplier"]["supplier_id"] == "SUP-DE-001"
    assert chip["supplier"]["country"] == "DE"
    assert chip["compliance"]["eccn"] == "EAR99"
    assert chip["compliance"]["destination_country"] == "DE"
    assert chip["compliance"]["defense_related"] is False


def test_integrated_compliance_preserves_raw_values_and_real_ai() -> None:
    from flask import Flask, request
    from app.integration.service import IntegratedPipelineService
    app=Flask(__name__)
    captured={}
    @app.post('/api/v1/compliance/evaluate')
    def capture():
        captured.update(request.get_json())
        return {'ok':True,'data':{'decision':{'decision':'HOLD'}}}
    service=object.__new__(IntegratedPipelineService);service.app=app
    result=service._run_compliance(
        {'scenario':'GOOD_CHIP','compliance':{'defense_related':'false','usml_category':None},'supplier':{'name':'Actual Supplier'}},
        'scan-test',{'classification':'TROJAN','risk_score':.98,'confidence':.99})
    assert captured['item']['defense_related']=='false'  # validation must reject, not coerce
    assert captured['item']['usml_category'] is None
    assert captured['ai']['decision']['classification']=='TROJAN'
    assert captured['parties']['supplier']['name']=='Actual Supplier'
    assert captured['anchor_to_blockchain'] is True
    assert result['decision']['decision']=='HOLD'


@pytest.mark.parametrize(
    "value",
    [
        "paste-the-real-scan-id-here",
        "SCAN-ID-RETURNED-BY-THE-API",
        "ACTUAL_SCAN_ID",
        "YOUR_EXISTING_SCAN_ID",
        "<SCAN_ID>",
    ],
)
def test_documentation_placeholders_are_rejected(
    value: str,
) -> None:
    with pytest.raises(CommandFailure):
        validate_scan_id(value)


def test_real_scan_id_is_accepted() -> None:
    value = "7f697454-4f81-46d5-be9e-d413504f6de7"

    assert validate_scan_id(value) == value
