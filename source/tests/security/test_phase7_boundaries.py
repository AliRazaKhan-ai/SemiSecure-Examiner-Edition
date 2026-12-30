"""Adversarial local input, deployment configuration and dependency regressions."""
import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from flask import Flask

from app.security.input_paths import project_input, module_identifier
from app.integration.adapters import _resolve_path, AdapterError, build_hardware_manifest
from app.integration.service import IntegratedPipelineService, IntegrationError
from app.observability.health import dependencies as health


@pytest.mark.parametrize('value', ['../secret.json', '/etc/passwd', '~/secret', '\nfile', '', 123])
def test_reject_unapproved_paths(tmp_path, value):
    with pytest.raises((ValueError, OSError)):
        project_input(tmp_path, value)


def test_reject_file_and_parent_symlinks_even_inside_root(tmp_path):
    target = tmp_path/'inputs'; target.mkdir()
    source = target/'chip.json'; source.write_text('{}')
    link = tmp_path/'alias.json'; link.symlink_to(source)
    directory = tmp_path/'alias'; directory.symlink_to(target, target_is_directory=True)
    for path in (link, directory/'chip.json', target):
        with pytest.raises(ValueError): project_input(tmp_path, path)
    assert project_input(tmp_path, 'inputs/chip.json') == source


@pytest.mark.parametrize('top', ['top; shell touch owned', 'top\nhelp', '--help', 'top other', '', None, 'a/b'])
def test_both_eda_runners_reject_module_injection_before_commands(tmp_path, top):
    from app.hardware.yosys.runner import YosysRunner
    from app.hardware.verilator.runner import VerilatorRunner
    runner = Mock()
    with pytest.raises(ValueError): YosysRunner(runner).synthesise(tmp_path/'rtl', top)
    with pytest.raises(ValueError): VerilatorRunner(runner).execute(tmp_path/'rtl', tmp_path/'tb', top)
    runner.run.assert_not_called()


def test_yosys_real_synthesis_accepts_space_filename(tmp_path):
    from app.hardware.yosys.runner import YosysRunner
    rtl = tmp_path/'design with spaces.sv'
    rtl.write_text('module top(input a, output b); assign b=a; endmodule')
    try:
        statistics, _, netlist = YosysRunner().synthesise(rtl, 'top')
    except Exception as exc:
        pytest.fail(repr(getattr(exc, 'details', exc)))
    assert statistics and json.loads(netlist)['modules']['top']


def test_yosys_filename_delimiter_rejected_before_execution(tmp_path):
    from app.hardware.yosys.runner import YosysRunner
    from app.hardware.common import HardwareIntegrationError
    rtl = tmp_path/'design;help.sv'; rtl.write_text('module top; endmodule')
    runner = Mock()
    with pytest.raises(HardwareIntegrationError): YosysRunner(runner).synthesise(rtl, 'top')
    runner.run.assert_not_called()


def test_optional_reference_and_sbom_paths_are_confined(tmp_path):
    source=tmp_path/'evidence.json';source.write_text('{}')
    path_keys=('opentitan_evidence','side_channel_trace','side_channel_reference',
               'ai_em_trace','ai_timing_trace','rtl_file','testbench_file')
    manifest={key: str(source) for key in path_keys}
    manifest.update(top_module='top',verilator_top_module='tb',sbom_artifacts=[str(source)],
                    puf_identity_hash='identity',twin_id='twin')
    assert build_hardware_manifest(project_root=tmp_path,simulation={'manifest':manifest})
    for field, value in [('reference_rtl_file','/etc/passwd'),('sbom_artifacts',['/etc/passwd']),
                         ('verilator_top_module','tb; help')]:
        with pytest.raises(AdapterError):
            build_hardware_manifest(project_root=tmp_path,simulation={'manifest':dict(manifest,**{field:value})})


@pytest.mark.parametrize('value', ['/etc/passwd', '../private.json', 'large.json', 'input.txt'])
def test_service_rejects_bad_inputs_before_ingestion(tmp_path, value):
    (tmp_path/'large.json').write_bytes(b' '*(1024*1024+1))
    (tmp_path/'input.txt').write_text('{}')
    service=object.__new__(IntegratedPipelineService)
    service.project_root=tmp_path;service._ingest=Mock()
    with pytest.raises(IntegrationError): service.run_file(Path(value))
    service._ingest.assert_not_called()


@pytest.mark.parametrize('payload', [{'source_file':[]}, {'source_file':123},
                                   {'source_file':'chip.json','force':'false'}])
def test_http_rejects_coerced_types_before_service(client, app, payload):
    service=app.extensions['semisecure.integrated_pipeline']
    service.run_file=Mock(side_effect=AssertionError('must not execute'))
    response=client.post('/api/v1/integration/run',json=payload)
    assert response.status_code==400
    service.run_file.assert_not_called()


def test_http_path_rejection_and_forwarded_rate_limit(client, app, monkeypatch):
    # The test environment disables limiting; use development policy with the
    # fixture's disposable storage roots to exercise actual enforcement.
    from app import create_app
    monkeypatch.setenv('SEMISURE_ENV', 'development')
    app=create_app();client=app.test_client()
    response=client.post('/api/v1/integration/run',json={'source_file':'/etc/passwd'})
    assert response.status_code==422
    from app.api.request_context import _client_key
    with app.test_request_context('/',headers={'X-Forwarded-For':'203.0.113.2'},
                                  environ_base={'REMOTE_ADDR':'127.0.0.1'}):
        assert _client_key()=='127.0.0.1'
    # Invalid scans cannot create scan events. Changing XFF cannot buy another bucket.
    statuses=[client.post('/api/v1/scans',json={},headers={'X-Forwarded-For':f'203.0.113.{i}'}).status_code
              for i in range(21)]
    assert statuses[-1]==429
    statuses=[client.post('/api/v1/integration/run',json={'source_file':'/etc/passwd'},
                          headers={'X-Forwarded-For':f'203.0.113.{i}'}).status_code for i in range(20)]
    assert statuses[-1]==429  # same per-route submission cap, including the first request


def test_compose_overrides_are_effective(monkeypatch):
    import yaml
    from app.config_loader import load_platform_configuration
    root=Path(__file__).resolve().parents[2]
    compose=yaml.safe_load((root/'docker-compose.yml').read_text())
    environment=next(iter(compose['services'].values()))['environment']
    for name,value in environment.items():
        if name.startswith('SEMISURE_'): monkeypatch.setenv(name,str(value))
    config=load_platform_configuration(root).values['blockchain']
    identity=config['fabric']['identity']
    assert config['ethereum']['rpc_url']=='http://host.docker.internal:8545'
    assert identity['peer_address']=='peer0.org1.example.com:7051'
    assert identity['orderer_address']=='orderer.example.com:7050'
    assert identity['peer_binary']=='/opt/fabric/bin/peer'
    assert identity['msp_config_path']=='/opt/fabric/application-msp'
    volumes=next(iter(compose['services'].values()))['volumes']
    assert './blockchain/fabric/identities/org1-approved/semisecure-app-org1/msp:/opt/fabric/application-msp:ro' in volumes
    for key in ('peer_tls_root_cert','orderer_tls_root_cert'):
        assert identity[key].startswith('/opt/fabric/organizations/')
    assert [item['address'] for item in identity['endorsers']]==['peer0.org1.example.com:7051','peer0.org2.example.com:9051']
    assert all(item['tls_root_cert'].startswith('/opt/fabric/organizations/') for item in identity['endorsers'])


@pytest.mark.parametrize('name,value', [('SEMISURE_ETHEREUM_RPC_URL','file:///etc/passwd'),
    ('SEMISURE_ETHEREUM_RPC_URL','http://user:secret@localhost'),('SEMISURE_FABRIC_ENDORSERS','[]'),
    ('SEMISURE_FABRIC_ENDORSERS','not-json'),('SEMISURE_FABRIC_ENDORSERS','[{"address":"host"}]')])
def test_bad_environment_overrides_fail_closed(monkeypatch,name,value):
    from app.config_loader import load_platform_configuration
    from app.exceptions import ConfigurationError
    monkeypatch.setenv(name,value)
    with pytest.raises(ConfigurationError): load_platform_configuration()


def test_readiness_does_not_create_missing_directory(tmp_path):
    from app.observability.health.checks import directory_check
    path=tmp_path/'missing'
    assert not directory_check('storage',path).healthy
    assert not path.exists()


def test_pending_expired_and_failed_readiness_never_reports_ready(monkeypatch):
    app=Flask(__name__)
    app.config.update(PROJECT_ROOT='/unused',PLATFORM_CONFIG={})
    monkeypatch.setattr(health,'_STATE',{})
    clock=[100.0]
    monkeypatch.setattr(health.time,'monotonic',lambda:clock[0])
    thread=Mock();monkeypatch.setattr(health.threading,'Thread',thread)
    assert health.dependency_checks(app)[0]['status']=='pending'
    health.dependency_checks(app);assert thread.call_count==1
    key=health._STATE['key']
    health._publish(key,[health.result(name,True,'available') for name in ('fabric','ethereum','ai_inference')])
    assert all(c['healthy'] for c in health.dependency_checks(app))
    clock[0]+=health.CACHE_SECONDS
    assert not health.dependency_checks(app)[0]['healthy']
    # Exercise the actual worker failure/redaction path without creating a process.
    def failure(payload):
        health._STATE['requested']=clock[0]-health.IDLE_SECONDS
        raise RuntimeError('secret')
    monkeypatch.setattr(health,'_spawn',failure)
    health._refresh_loop()
    failed=health.dependency_checks(app)
    assert failed[0]['status']=='failed' and not failed[0]['healthy']
    assert 'secret' not in json.dumps(failed)


def test_ethereum_readiness_checks_chain_and_contract_without_signing(monkeypatch):
    import web3
    client=Mock();client.eth.chain_id=31337;client.eth.get_code.return_value=b'code'
    factory=Mock(return_value=client);factory.to_checksum_address=lambda x:x
    monkeypatch.setattr(web3,'Web3',factory)
    payload={'ethereum':{'enabled':True,'rpc_url':'http://localhost:1','chain_id':31337,'contract_address':'contract'}}
    assert health.probe_ethereum(payload)['chain_id']==31337
    client.eth.chain_id=1
    with pytest.raises(ValueError): health.probe_ethereum(payload)
    client.eth.chain_id=31337;client.eth.get_code.return_value=b''
    with pytest.raises(ValueError): health.probe_ethereum(payload)
    client.eth.send_raw_transaction.assert_not_called()


def test_fabric_readiness_requires_schema2_and_only_queries(monkeypatch,tmp_path):
    import app.blockchain.fabric.client as fabric
    import app.blockchain.fabric.identity as identity
    client=Mock();client.evaluate.return_value={'schema_version':'2.0'}
    factory=Mock(return_value=client);monkeypatch.setattr(fabric,'FabricClient',factory)
    monkeypatch.setattr(identity.FabricIdentity,'from_config',Mock(return_value=Mock()))
    payload={'root':str(tmp_path),'fabric':{'enabled':True,'identity':{},'channel':'c','chaincode':'cc'}}
    assert health.probe_fabric(payload)['schema_version']=='2.0'
    assert factory.call_args.kwargs['timeout_seconds']==3
    client.evaluate.assert_called_once_with('GetNetworkMetadata')
    client.evaluate.return_value={'schema_version':'1.0'}
    with pytest.raises(ValueError): health.probe_fabric(payload)
    client.submit.assert_not_called()


def test_real_models_smoke_in_bounded_child_without_evidence_writes():
    import hashlib
    from app.config_loader import load_platform_configuration
    root=Path(__file__).resolve().parents[2]
    loaded=load_platform_configuration(root)
    app=Flask(__name__);app.config.update(loaded.flask_mapping())
    payload=health.probe_config(app)
    # Disconnected isolated network is expected; no live ledgers are contacted.
    payload['fabric']={'enabled':False};payload['ethereum']={'enabled':False}
    drift=root/'evidence/ai/drift/drift_observations.jsonl'
    before=hashlib.sha256(drift.read_bytes()).hexdigest()
    checks=health.run_probe(payload)
    assert {v['name']:v['healthy'] for v in checks}=={'fabric':False,'ethereum':False,'ai_inference':True}, checks
    assert hashlib.sha256(drift.read_bytes()).hexdigest()==before
    assert checks[-1]['details']['accuracy_validated'] is False
    payload['ai']['tensorflow']['model_path']='missing-model.keras'
    assert not health.run_probe(payload)[-1]['healthy']


def test_probe_timeout_is_fail_closed(monkeypatch):
    monkeypatch.setattr(health, 'PROBE_TIMEOUT', 0.001)
    root=Path(__file__).resolve().parents[2]
    checks=health.run_probe({'root':str(root)})
    assert checks[0]['status']=='timeout'
    assert checks[0]['healthy'] is False


def test_native_and_container_listener_defaults():
    import runpy
    root=Path(__file__).resolve().parents[2]
    assert runpy.run_path(str(root/'gunicorn.conf.py'))['bind']=='127.0.0.1:5000'
    import yaml
    compose=yaml.safe_load((root/'docker-compose.yml').read_text())
    service=next(iter(compose['services'].values()))
    assert service['ports']==['127.0.0.1:5001:5000']
