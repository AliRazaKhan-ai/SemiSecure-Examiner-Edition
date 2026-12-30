"""Read-only verification of the application-selected local Ethereum contract."""
import hashlib
import json
from pathlib import Path
import re
import sys
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[3]


class VerificationError(RuntimeError):
    pass


def rpc_reader(url):
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
        raise VerificationError('RPC URL must be HTTP(S) without embedded credentials')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def read(method, params):
        if method not in ('eth_chainId', 'eth_getCode', 'eth_call'):
            raise VerificationError('Only verification RPC methods are allowed')
        request = urllib.request.Request(url, data=json.dumps(
            {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}).encode(),
            headers={'Content-Type': 'application/json'})
        with opener.open(request, timeout=5) as response:
            value = json.load(response)
        if not isinstance(value, dict) or value.get('id') != 1 or 'error' in value or 'result' not in value:
            raise VerificationError('RPC verification call failed: ' + method)
        return value['result']
    return read


def verify(config, deployment, artifact, read):
    address = config['contract_address']
    if not isinstance(address, str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}', address):
        raise VerificationError('Invalid configured contract address')
    if config.get('enabled') is not True:
        raise VerificationError('Ethereum is disabled in application configuration')
    chain = int(read('eth_chainId', []), 16)
    if chain != int(config['chain_id']):
        raise VerificationError('RPC chain ID does not match application configuration')
    raw = read('eth_getCode', [address, 'latest'])
    if not isinstance(raw, str) or not raw.startswith('0x'):
        raise VerificationError('Malformed contract bytecode response')
    code = bytes.fromhex(raw[2:])
    if not code:
        raise VerificationError('No code at the application-selected contract')
    expected = bytes.fromhex(artifact['deployedBytecode']['object'].removeprefix('0x'))
    if not expected or code != expected:
        raise VerificationError('Runtime code differs from the current compiled artifact')
    selector = artifact['methodIdentifiers']['isAnchored(bytes32)']
    if not re.fullmatch(r'[0-9a-fA-F]{8}', selector):
        raise VerificationError('Invalid isAnchored selector in compiled artifact')
    answer = read('eth_call', [{'to': address, 'data': '0x' + selector + '00' * 32}, 'latest'])
    if not isinstance(answer, str) or not re.fullmatch(r'0x0{64}', answer):
        raise VerificationError('isAnchored(zero) must return ABI-encoded false')
    historical_address = deployment.get('contract_address', '')
    address_matches = isinstance(historical_address, str) and historical_address.lower() == address.lower()
    chain_matches = deployment.get('chain_id') == chain
    aligned = address_matches and chain_matches
    return {'status': 'COMPATIBLE' if aligned else 'COMPATIBLE_WITH_DEPLOYMENT_MISMATCH',
            'compatible': True, 'configured_contract': address, 'chain_id': chain,
            'runtime_sha256': hashlib.sha256(code).hexdigest(),
            'view_check': 'isAnchored(zero)=false',
            'historical_deployment_contract': historical_address,
            'deployment_address_matches': address_matches, 'deployment_chain_matches': chain_matches,
            'deployment_metadata_matches': aligned, 'transactions_submitted': 0,
            'scope': 'code_and_view_interface_only; signed anchoring and full readiness not verified'}


def main():
    try:
        sys.path.insert(0, str(ROOT))
        from dotenv import load_dotenv
        from app.config_loader import load_platform_configuration
        load_dotenv(ROOT / '.env', override=False)
        config = load_platform_configuration(ROOT).values['blockchain']['ethereum']
        deployment = json.loads((ROOT / 'blockchain/ethereum/deployment/deployment.json').read_text())
        artifact = json.loads((ROOT / 'blockchain/ethereum/artifacts/HashAnchor.sol/HashAnchor.json').read_text())
        result = verify(config, deployment, artifact, rpc_reader(config['rpc_url']))
    except Exception as exc:
        # Arbitrary provider/configuration exception text can include private data.
        message = str(exc) if isinstance(exc, VerificationError) else type(exc).__name__
        print(json.dumps({'status': 'FAILED', 'reason': message}), file=sys.stderr)
        return 1
    print(json.dumps(result, indent=2))
    return 0 if result['deployment_metadata_matches'] else 2


if __name__ == '__main__':
    raise SystemExit(main())
