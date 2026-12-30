"""Opt-in real-process validation. Execute only through run_isolated_suite.py."""
import hashlib
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parents[2]

def test_isolated_runtime():
    assert str(ROOT) == '/mnt/workspace'
    assert os.environ.get('SEMISURE_ISOLATED_TEST_ROOT') == str(ROOT)
    assert all(json.loads((ROOT / 'isolation-proof.json').read_text()).values())
    assert not (ROOT / '.env').exists(), 'Must not import existing credentials'
    output = ROOT / 'phase10-runtime-evidence'
    output.mkdir(exist_ok=False)
    evidence = {'mode': 'ISOLATED_ACTUAL_PROCESSES_WITH_SIMULATED_HARDWARE',
                'existing_services_or_ledgers_used': False, 'commands': [], 'http': [],
                'oracle_review': 'NOT_VERIFIED', 'positive_ledger_validation': 'NOT_EXECUTED'}
    def save():
        (output / 'runtime.json').write_text(json.dumps(evidence, indent=2))
    env = dict(os.environ, SEMISURE_ENV='development', SEMISURE_LOG_LEVEL='WARNING',
               TF_NUM_INTRAOP_THREADS='1', TF_NUM_INTEROP_THREADS='1', OMP_NUM_THREADS='1',
               OPENBLAS_NUM_THREADS='1', SEMISURE_GUNICORN_THREADS='4')
    def command(label, args, timeout=600):
        started = time.perf_counter()
        with (output / (label + '.log')).open('w') as log:
            try:
                result = subprocess.run([sys.executable, '-B', *args], cwd=ROOT, env=env,
                                        stdout=log, stderr=subprocess.STDOUT, timeout=timeout)
            except subprocess.TimeoutExpired:
                evidence['commands'].append({'label': label, 'args': args, 'timeout': True})
                save(); raise
        evidence['commands'].append({'label': label, 'args': args, 'exit_code': result.returncode,
                                     'seconds': time.perf_counter() - started})
        save(); return result.returncode

    # Provision newly generated simulation secrets only inside this disposable copy.
    assert command('provision', ['scripts/demo/provision_attestation_anchors.py']) == 0
    from dotenv import dotenv_values
    generated = dotenv_values(ROOT / '.env')
    for key in ('SEMISURE_PUF_MASTER_SECRET', 'SEMISURE_OPENTITAN_VERIFICATION_KEY'):
        assert generated.get(key); env[key] = generated[key]
    assert 'SEMISURE_ETHEREUM_PRIVATE_KEY' not in env
    oracle = ROOT / 'configs/testing/eight_chip_oracle.draft.json'
    oracle_before = hashlib.sha256(oracle.read_bytes()).hexdigest()
    rc = command('eight-chip-demo', ['scripts/demo/run_integrated_demo.py', '--all', '--quiet-mint',
        '--oracle', str(oracle), '--validation-report', str(output / 'oracle-comparison.json')], timeout=900)
    comparison = json.loads((output / 'oracle-comparison.json').read_text())
    evidence['demo_exit_code'] = rc
    evidence['comparison'] = comparison
    assert hashlib.sha256(oracle.read_bytes()).hexdigest() == oracle_before
    observations = [r['observed'] for r in comparison['results'] if r['observed']]
    evidence['observed_cases'] = len(observations)
    # Completion and fail-closed behavior are tested; no independent outcome approval is invented.
    assert rc == 2 and comparison['status'] == 'NOT_VALIDATED'
    assert len(observations) == 8 and comparison['case_count'] == 8
    assert all(r['deployment_decision'] != 'DEPLOY' for r in observations)
    evidence['runs'] = []
    for r in observations:
        candidates = list((ROOT / 'data/integrated_runs').glob('*/run.json'))
        run = next(json.loads(p.read_text()) for p in candidates if json.loads(p.read_text()).get('run_id') == r['run_id'])
        evidence['runs'].append(run)
    save()

    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0)); port = sock.getsockname()[1]
    env['SEMISURE_GUNICORN_BIND'] = f'127.0.0.1:{port}'
    env['SEMISURE_GUNICORN_TIMEOUT'] = '180'
    args = [sys.executable, '-B', '-m', 'gunicorn', '-c', 'gunicorn.conf.py', 'app.factory:create_app()']
    def request(path, body=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(f'http://127.0.0.1:{port}' + path, data=data,
                                     headers={'Content-Type': 'application/json'})
        start = time.perf_counter()
        try:
            response = urllib.request.urlopen(req, timeout=180)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            raw = response.read().decode()
            try: parsed = json.loads(raw)
            except ValueError: parsed = {'html_bytes': len(raw.encode()), 'sha256': hashlib.sha256(raw.encode()).hexdigest()}
            entry = {'path': path, 'method': 'GET' if body is None else 'POST', 'status': response.code,
                     'body': parsed, 'seconds': time.perf_counter()-start}
            evidence['http'].append(entry); save()
            return response.code, parsed
    with (output / 'gunicorn.log').open('w') as log:
        process = subprocess.Popen(args, cwd=ROOT, env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
        evidence['server_command'] = args
        try:
            deadline = time.monotonic() + 150
            while True:
                assert process.poll() is None, 'Gunicorn exited; see gunicorn.log'
                try:
                    code, _ = request('/health/live')
                    if code == 200: break
                except (urllib.error.URLError, TimeoutError): pass
                assert time.monotonic() < deadline, 'Startup timed out'
                time.sleep(1)
            assert request('/dashboard')[0] == 200
            assert request('/health/ready')[0] == 503
            # Wait for the bounded real readiness probe, rather than treating its initial pending response as a result.
            deadline = time.monotonic() + 65
            while True:
                code, ready = request('/health/ready')
                assert code == 503
                if not any(c.get('status') == 'pending' for c in ready.get('checks', [])): break
                assert time.monotonic() < deadline, 'Readiness probe stayed pending'
                time.sleep(2)
            assert request('/api/v1/integration/run', {'source_file': ['invalid']})[0] == 400
            assert request('/api/v1/integration/run', {'source_file': '../outside.json'})[0] == 422
            assert request('/api/v1/integration/runs/not-a-real-run')[0] == 404
            for r in observations:
                code, body = request('/api/v1/integration/runs/' + r['run_id'])
                assert code == 200
                stored = body['data']
                if 'run' in stored: stored = stored['run']
                for key in ('run_id', 'status', 'deployment_decision', 'source_sha256'):
                    assert stored[key] == r[key]
            assert command('api-remint', ['scripts/demo/mint_hardware_evidence.py', '--only', 'chip_01_good.json']) == 0
            code, body = request('/api/v1/integration/run', {'source_file': 'data/chips/chip_01_good.json', 'force': True})
            assert code == 201
            api_run = body['data']['run']
            assert api_run['deployment_decision'] != 'DEPLOY'
            evidence['api_run'] = api_run
            assert request('/health/live')[0] == 200
            evidence['checks_passed'] = True
        finally:
            # Only the newly created process group in the isolated network namespace is stopped.
            try: os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError: pass
            try: process.wait(timeout=20)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL); process.wait(timeout=10)
            evidence['server_exit_code'] = process.returncode
            save()
