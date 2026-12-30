import hashlib,json,sys
from pathlib import Path
from unittest.mock import Mock
import pytest
from scripts.demo import mint_hardware_evidence as m
from scripts.demo import run_integrated_demo as d

@pytest.fixture
def root(tmp_path,monkeypatch):
    monkeypatch.setattr(m,'PROJECT_ROOT',tmp_path)
    monkeypatch.setattr(m,'CHIPS_DIR',tmp_path/'data/chips')
    monkeypatch.setattr(d,'PROJECT_ROOT',tmp_path)
    monkeypatch.setattr(d,'CHIPS_DIR',tmp_path/'data/chips')
    d.CHIPS_DIR.mkdir(parents=True)
    (d.CHIPS_DIR/m.CHIP04).write_text('{"original": true}')
    return tmp_path

def output(root):return root/'data/demo_runs'/('a'*32)/m.CHIP04

def test_private_exclusive_output(root):
    p=m.reserve_chip04_output(output(root))
    assert p==output(root) and p.parent.stat().st_mode&0o777==0o700
    with pytest.raises(FileExistsError):m.reserve_chip04_output(p)

@pytest.mark.parametrize('bad',['relative','outside','traversal','wrong-name','bad-id'])
def test_bad_output_refused(root,bad):
    p={'relative':Path('data/demo_runs/x/input.json'),'outside':root.parent/'outside.json','traversal':root/'data/demo_runs/../chip.json','wrong-name':output(root).with_name('other.json'),'bad-id':root/'data/demo_runs/x'/m.CHIP04}[bad]
    with pytest.raises(m.MintError):m.reserve_chip04_output(p)

@pytest.mark.parametrize('level',['base','attempt'])
def test_symlink_refused(root,level):
    other=root/'other';other.mkdir()
    if level=='base':(root/'data/demo_runs').symlink_to(other,target_is_directory=True)
    else:
        (root/'data/demo_runs').mkdir();output(root).parent.symlink_to(other,target_is_directory=True)
    with pytest.raises((m.MintError,FileExistsError)):m.reserve_chip04_output(output(root))
    assert list(other.iterdir())==[]

def test_chip04_requires_output_before_mint(root):
    dependencies={k:Mock() for k in ('yosys','puf','twins','sbom')}
    before=(m.CHIPS_DIR/m.CHIP04).read_bytes()
    with pytest.raises(m.MintError):m.mint_fixture(m.CHIP04,{},key=b'x',firmware_digest='0'*64,**dependencies)
    assert (m.CHIPS_DIR/m.CHIP04).read_bytes()==before
    assert all(not x.mock_calls for x in dependencies.values())

def test_cli_refuses_legacy_all_before_secret_loading(root,monkeypatch):
    load=Mock(side_effect=AssertionError('must refuse first'))
    monkeypatch.setattr(m,'load_verification_key',load);monkeypatch.setattr(sys,'argv',['mint'])
    with pytest.raises(SystemExit) as exc:m.main()
    assert exc.value.code==2 and not load.called

@pytest.mark.parametrize('failure',['mint','missing','digest','source'])
def test_runner_never_falls_back(root,monkeypatch,failure):
    def mint(chip,quiet,p):
        if failure=='mint':return False
        if failure=='missing':return True
        p.parent.mkdir(parents=True);p.write_text('{}')
        record={'generated_input':str(p.relative_to(root)), 'generated_input_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'source_fixture_sha256':hashlib.sha256((d.CHIPS_DIR/chip).read_bytes()).hexdigest()}
        record['generated_input_sha256' if failure=='digest' else 'source_fixture_sha256']='0'*64
        (p.parent/'generation.json').write_text(json.dumps(record));return True
    monkeypatch.setattr(d,'mint',mint)
    with pytest.raises(RuntimeError):d.mint_input(m.CHIP04,True)

def test_exact_generated_handoff_and_original_preserved(root,monkeypatch):
    selected=[];original=(d.CHIPS_DIR/m.CHIP04).read_bytes()
    def mint(chip,quiet,p):
        selected.append(p);m.reserve_chip04_output(p);p.write_text('{"generated":true}')
        (p.parent/'generation.json').write_text(json.dumps({'generated_input':str(p.relative_to(root)),'generated_input_sha256':hashlib.sha256(p.read_bytes()).hexdigest(),'source_fixture_sha256':hashlib.sha256(original).hexdigest()}));return True
    monkeypatch.setattr(d,'mint',mint)
    result=d.mint_input(m.CHIP04,False)
    assert result==selected[0] and result!=d.CHIPS_DIR/m.CHIP04
    assert (d.CHIPS_DIR/m.CHIP04).read_bytes()==original

def test_other_chip_dispatch_unchanged(root,monkeypatch):
    call=Mock(return_value=True);monkeypatch.setattr(d,'mint',call)
    assert d.mint_input('chip_03_puf_unstable.json',False)==d.CHIPS_DIR/'chip_03_puf_unstable.json'
    call.assert_called_once_with('chip_03_puf_unstable.json',False)

@pytest.mark.parametrize("kind", ["wrong_filename", "collision", "missing_output"])
def test_chip06_reservation(root, kind):
    if kind == "missing_output":
        with pytest.raises(m.MintError):
            m.mint_fixture(m.CHIP06, {}, key=b"", firmware_digest="", puf=None,
                           yosys=None, twins=None, sbom=None)
        return
    path = output(root)
    if kind == "wrong_filename":
        with pytest.raises(m.MintError):
            m.reserve_demo_output(path, m.CHIP06)
    else:
        path = path.with_name(m.CHIP06)
        m.reserve_demo_output(path, m.CHIP06)
        with pytest.raises(FileExistsError):
            m.reserve_demo_output(path, m.CHIP06)


@pytest.mark.parametrize("damage", ["none", "digest", "path", "mint_failed"])
def test_chip06_runner_binds_credential(root, monkeypatch, damage):
    original = d.CHIPS_DIR / m.CHIP06
    original.write_text("{}")
    def generate(chip, quiet, path):
        if damage == "mint_failed":
            return False
        m.reserve_demo_output(path, chip)
        credential = path.parent / "attestation.json"
        credential.write_text("{}")
        reference = str(credential.relative_to(root)) if damage != "path" else "other.json"
        path.write_text(json.dumps({"hardware_manifest": {"opentitan_evidence": reference}}))
        digest = lambda file: hashlib.sha256(file.read_bytes()).hexdigest()
        (path.parent / "generation.json").write_text(json.dumps({
            "generated_input": str(path.relative_to(root)),
            "generated_input_sha256": digest(path), "source_fixture_sha256": digest(original),
            "credential_sha256": digest(credential) if damage != "digest" else "0"*64}))
        return True
    monkeypatch.setattr(d, "mint", generate)
    if damage == "none":
        assert d.mint_input(m.CHIP06, True) != original
    else:
        with pytest.raises(RuntimeError):
            d.mint_input(m.CHIP06, True)
    assert original.read_text() == "{}"
