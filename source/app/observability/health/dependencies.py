"""Read-only, proactively refreshed dependency checks with strict result expiry.

One owned child per application worker keeps imported libraries warm. Every cycle
rebuilds the AI pipeline and reruns all checks; no inference result is reused past
30 seconds. Requests never wait for the probe. CLI one-shot behavior is preserved.
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import subprocess
import sys
import threading
import time

PROBE_TIMEOUT = 45
CACHE_SECONDS = 30
REFRESH_SECONDS = 10
IDLE_SECONDS = 60
MAX_OUTPUT_BYTES = 262144
_PREFIX = b'SEMISURE_HEALTH '
_LOCK = threading.Lock()
_STATE = {}
_PROCESS = None


def result(name, healthy, status, **details):
    return dict(name=name, healthy=healthy, status=status, details=details)


def probe_config(app):
    config = app.config['PLATFORM_CONFIG']
    ethereum = config.get('blockchain', {}).get('ethereum', {})
    return {'root': str(app.config['PROJECT_ROOT']), 'ai': config.get('ai', {}),
            'fabric': config.get('blockchain', {}).get('fabric', {}),
            'ethereum': {k: ethereum.get(k) for k in
                         ('enabled', 'rpc_url', 'chain_id', 'contract_address')}}


def _environment():
    env = {k: os.environ[k] for k in ('PATH', 'HOME', 'FABRIC_CFG_PATH') if k in os.environ}
    env.update(PYTHONDONTWRITEBYTECODE='1', TF_CPP_MIN_LOG_LEVEL='3',
               TF_NUM_INTEROP_THREADS='1', TF_NUM_INTRAOP_THREADS='1', OMP_NUM_THREADS='1')
    return env


def _stop(process):
    # Only this unreassigned Popen child's session is eligible for signals.
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
    for stream in (process.stdin, process.stdout):
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass


def _validated(checks):
    names = {'fabric', 'ethereum', 'ai_inference'}
    if (not isinstance(checks, list) or len(checks) != 3
            or any(not isinstance(c, dict) for c in checks)
            or {c.get('name') for c in checks} != names
            or any(type(c.get('healthy')) is not bool or not isinstance(c.get('status'), str)
                   or not isinstance(c.get('details'), dict) for c in checks)):
        raise ValueError('Malformed dependency response')
    if any(c['status'] not in ('available', 'unavailable')
           or c['healthy'] != (c['status'] == 'available') for c in checks):
        raise ValueError('Inconsistent dependency response')
    return checks


def run_probe(payload):
    # Retained one-shot interface for diagnostics and existing callers.
    with subprocess.Popen([sys.executable, '-B', '-m', __name__], cwd=payload['root'],
                          env=_environment(), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True, start_new_session=True) as process:
        try:
            output, _ = process.communicate(json.dumps(payload), timeout=PROBE_TIMEOUT)
        except subprocess.TimeoutExpired:
            _stop(process)
            return [result('dependency_probe', False, 'timeout', timeout_seconds=PROBE_TIMEOUT)]
    if process.returncode:
        return [result('dependency_probe', False, 'failed', exit_code=process.returncode)]
    return _validated(json.loads(output.strip().splitlines()[-1]))


def _wanted(key):
    with _LOCK:
        return (_STATE.get('key') == key
                and time.monotonic() - _STATE['requested'] < IDLE_SECONDS)


def _publish(key, checks):
    with _LOCK:
        if _STATE.get('key') == key:
            _STATE.update(checks=checks, completed=time.monotonic())


def _consume(process, key):
    """Bounded nonblocking framed reads; no partial readline can block the server."""
    os.set_blocking(process.stdout.fileno(), False)
    buffer = b''
    received = 0
    deadline = time.monotonic() + PROBE_TIMEOUT
    while _wanted(key):
        if process.poll() is not None:
            raise RuntimeError('Probe child exited')
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Probe timed out')
        readable, _, _ = select.select([process.stdout], [], [], min(1, remaining))
        if not readable:
            continue
        chunk = os.read(process.stdout.fileno(), 65536)
        if not chunk:
            raise RuntimeError('Probe output closed')
        received += len(chunk)
        buffer += chunk
        if received > MAX_OUTPUT_BYTES:
            raise ValueError('Probe output limit exceeded')
        while b'\n' in buffer:
            line, buffer = buffer.split(b'\n', 1)
            if not line.startswith(_PREFIX):
                continue
            checks = _validated(json.loads(line[len(_PREFIX):]))
            _publish(key, checks)
            received = len(buffer)
            deadline = time.monotonic() + REFRESH_SECONDS + PROBE_TIMEOUT


def _spawn(payload):
    return subprocess.Popen([sys.executable, '-B', str(Path(__file__).resolve()), '--watch'],
                            cwd=payload['root'], env=_environment(), stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, start_new_session=True)


def _send(process, payload):
    data = json.dumps(payload).encode() + b'\n'
    if len(data) > 65536:
        raise ValueError('Probe payload too large')
    fd = process.stdin.fileno()
    os.set_blocking(fd, False)
    deadline = time.monotonic() + PROBE_TIMEOUT
    while data:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError('Probe input timed out')
        _, writable, _ = select.select([], [fd], [], min(1, remaining))
        if writable:
            try:
                data = data[os.write(fd, data[:4096]):]
            except BlockingIOError:
                pass


def _refresh_loop():
    global _PROCESS
    try:
        while True:
            with _LOCK:
                if time.monotonic() - _STATE['requested'] >= IDLE_SECONDS:
                    return
                key, payload = _STATE['key'], _STATE['payload']
            process = None
            try:
                process = _spawn(payload)
                _PROCESS = process
                _send(process, payload)
                _consume(process, key)
            except Exception as exc:
                status = 'timeout' if isinstance(exc, TimeoutError) else 'failed'
                _publish(key, [result('dependency_probe', False, status, error_type=type(exc).__name__)])
            finally:
                if process is not None:
                    _stop(process)
                _PROCESS = None
            # Configuration changes are serialized; old child is reaped first.
            if _wanted(key):
                time.sleep(REFRESH_SECONDS)
    finally:
        with _LOCK:
            _STATE['active'] = False


def dependency_checks(app):
    payload = probe_config(app)
    key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
    with _LOCK:
        now = time.monotonic()
        if _STATE.get('key') != key:
            _STATE.update(key=key, payload=payload, checks=None, completed=None)
        _STATE['requested'] = now
        if not _STATE.get('active'):
            _STATE['active'] = True
            try:
                threading.Thread(target=_refresh_loop, daemon=True).start()
            except Exception:
                _STATE['active'] = False
                _STATE.update(checks=None, completed=None)
                return [result('dependency_probe', False, 'failed', error_type='ThreadStartError')]
        checks = _STATE.get('checks')
        completed = _STATE.get('completed')
        if checks is not None and completed is not None and now - completed < CACHE_SECONDS:
            return checks
    return [result('dependency_probe', False, 'pending', timeout_seconds=PROBE_TIMEOUT)]


def _parent_closed():
    # Parent keeps stdin open for the child's lifetime. EOF also occurs on SIGKILL
    # or a crash, so the warm child must not become a persistent orphan.
    sys.stdin.buffer.read()
    if os.getpgrp() == os.getpid():
        os.killpg(os.getpgrp(), signal.SIGTERM)
    else:
        os._exit(1)


def _watch_child():
    payload = json.loads(sys.stdin.buffer.readline(65537))
    threading.Thread(target=_parent_closed, daemon=True).start()
    # Direct script execution needs the project root for existing app imports.
    sys.path.insert(0, str(Path(payload['root']).resolve()))
    while True:
        checks = probe_dependencies(payload)
        print(_PREFIX.decode() + json.dumps(checks), flush=True)
        # Rebuild/revalidate models every cycle; only imported libraries stay warm.
        if 'tensorflow' in sys.modules:
            sys.modules['tensorflow'].keras.backend.clear_session()
        import gc
        gc.collect()
        time.sleep(REFRESH_SECONDS)


def _close_parent_pipe():
    process = _PROCESS
    if process is not None and process.stdin is not None:
        try:
            process.stdin.close()
        except OSError:
            pass


atexit.register(_close_parent_pipe)

def probe_fabric(payload):
    from app.blockchain.fabric.client import FabricClient
    from app.blockchain.fabric.identity import FabricIdentity
    config = payload['fabric']
    if config.get('enabled') is not True:
        raise ValueError('Required Fabric dependency disabled')
    identity = FabricIdentity.from_config(Path(payload['root']), config['identity'])
    identity.validate()
    client = FabricClient(identity=identity, channel=config['channel'],
                          chaincode=config['chaincode'], timeout_seconds=3)
    metadata = client.evaluate('GetNetworkMetadata')  # query only; no invoke
    if not isinstance(metadata, dict) or metadata.get('schema_version') != '2.0':
        raise ValueError('Fabric schema 2.0 is required')
    return {'schema_version': metadata['schema_version'], 'scope': 'read_only_metadata_query'}


def probe_ethereum(payload):
    from web3 import Web3
    config = payload['ethereum']
    if config.get('enabled') is not True:
        raise ValueError('Required Ethereum dependency disabled')
    web3 = Web3(Web3.HTTPProvider(config['rpc_url'], request_kwargs={'timeout': 3}))
    chain_id = web3.eth.chain_id
    if chain_id != config['chain_id']:
        raise ValueError('Ethereum chain ID mismatch')
    if not web3.eth.get_code(Web3.to_checksum_address(config['contract_address'])):
        raise ValueError('Ethereum anchor contract is absent')
    return {'chain_id': chain_id, 'scope': 'read_only_chain_id_and_contract_code'}


def probe_ai(payload):
    import numpy as np
    from app.ai.integration import build_ai_pipeline
    config = payload['ai']
    pipeline = build_ai_pipeline(Path(payload['root']), config)
    count = int(config.get('sequence_length', 256))
    if not 1 <= count <= 4096:
        raise ValueError('Invalid inference sequence length')
    features = pipeline.normalizer.transform(np.zeros(len(pipeline.features.feature_names), dtype=np.float32))
    cnn = pipeline.cnn.infer(np.zeros((count, 3), dtype=np.float32))
    anomaly = pipeline.anomaly.infer(features)
    decision = pipeline.risk.decide(features, cnn, anomaly, {})
    if not np.isfinite([cnn.score, cnn.confidence, anomaly.score, anomaly.confidence,
                       decision.risk_score, decision.confidence_score]).all():
        raise ValueError('Nonfinite inference output')
    return {'scope': 'synthetic_zero_input_smoke_only', 'models': 3,
            'accuracy_validated': False}


def probe_dependencies(payload):
    checks = []
    for name, probe in (('fabric', probe_fabric), ('ethereum', probe_ethereum), ('ai_inference', probe_ai)):
        try:
            checks.append(result(name, True, 'available', **probe(payload)))
        except Exception as exc:
            # Do not expose provider URLs, credentials or arbitrary exception text.
            checks.append(result(name, False, 'unavailable', error_type=type(exc).__name__))
    return checks


if __name__ == '__main__':
    if sys.argv[1:] == ['--watch']:
        _watch_child()
    else:
        print(json.dumps(probe_dependencies(json.load(sys.stdin))))
