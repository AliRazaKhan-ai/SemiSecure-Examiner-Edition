"""Real SBOM/twin checks for an explicitly simulated component substitution."""
from pathlib import Path
import hashlib
import pytest
from app.hardware.sbom.generator import SBOMGenerator
from app.hardware.digital_twin.service import DigitalTwinService
from app.hardware.digital_twin.repository import DigitalTwinRepository
from scripts.demo.mint_hardware_evidence import substitute_chip04_component


def test_substitution_rejected_without_reenrolling(tmp_path):
    original=tmp_path/'chip.json';original.write_text('{"original":true}')
    shared=tmp_path/'shared.txt';shared.write_text('other chip')
    component=tmp_path/'component.txt';component.write_text('SIMULATED component revision A\n')
    sbom=SBOMGenerator()
    def generate(name):return sbom.generate(chip_id='CHIP-PROD-TAMPER-004',artifacts=[component],output=tmp_path/name)
    baseline=generate('baseline.json')
    twins=DigitalTwinService(DigitalTwinRepository(tmp_path/'twins'))
    twin=twins.create(twin_id='chip04',chip_id='CHIP-PROD-TAMPER-004',manufacturer='SIMULATED',supplier_id='SIMULATED',lot_id='SIM',serial_number='SIM',puf_identity_hash='1'*64,rtl_digest='2'*64,netlist_digest='3'*64,firmware_digest='4'*64,sbom_digest=baseline.document_digest,lifecycle_state='PROD',custody_hashes=())
    evidence={k:str(getattr(twin,k)) for k in ('chip_id','puf_identity_hash','rtl_digest','netlist_digest','firmware_digest','sbom_digest')}
    path=twins.repository.path(twin.twin_id);before=path.read_bytes()
    assert twins.verify(twin.twin_id,evidence,require_identity_binding=True).passed
    assert generate('repeat.json').document_digest==baseline.document_digest
    record=substitute_chip04_component(component,path)
    changed=generate('changed.json');evidence['sbom_digest']=changed.document_digest
    result=twins.verify(twin.twin_id,evidence,require_identity_binding=True)
    assert not result.passed and tuple(result.reasons)==('SBOM_DIGEST_MISMATCH',)
    assert record['component_before_sha256']!=record['component_after_sha256']
    assert record['trusted_twin_sha256']==hashlib.sha256(before).hexdigest()
    assert path.read_bytes()==before
    assert generate('changed-repeat.json').document_digest==changed.document_digest
    assert original.read_text()=='{"original":true}' and shared.read_text()=='other chip'
    del evidence['sbom_digest']
    assert 'SBOM_DIGEST_ABSENT_FROM_EVIDENCE' in twins.verify(twin.twin_id,evidence).reasons
    component.unlink()
    with pytest.raises((OSError,ValueError)):
        generate('missing.json')
