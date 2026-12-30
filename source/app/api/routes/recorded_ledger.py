"""Read-only, bounded confirmation projection; never a deployment decision."""
import json
import re

from flask import g

from app.storage.event_store.hash_chain import verify_chain
from app.storage.event_store.schemas import EventRecord

MAX_BYTES = 4 * 1024 * 1024
REQUEST_BYTES = 8 * 1024 * 1024
MAX_EVENTS = 10_000


def _hex(value, length, prefix=''):
    return isinstance(value, str) and re.fullmatch(prefix + '[0-9a-fA-F]{' + str(length) + '}', value) is not None


def _text(value):
    return isinstance(value, str) and bool(value.strip())


def _require(condition):
    if not condition:
        raise ValueError('Conflicting or incomplete recorded ledger evidence')


def project_records(records, scan_id, chip_id, run_chain=None):
    """Validate a complete journal and return only allowlisted confirmation data."""
    _require(bool(records) and len(records) <= MAX_EVENTS)
    _require(verify_chain(records)[0])
    found = {}
    for event in records:
        _require(event.scan_id == scan_id and event.chip_id == chip_id)
        if event.event_type not in ('fabric.committed', 'ethereum.anchor_confirmed'):
            continue
        kind = 'fabric' if event.event_type == 'fabric.committed' else 'ethereum'
        _require(kind not in found)
        p = event.payload
        _require(isinstance(p, dict))
        if kind == 'fabric':
            _require(event.source_component in ('fabric-adapter', 'blockchain-recovery'))
            _require(p.get('scan_id') == scan_id and p.get('chip_id') == chip_id)
            _require(p.get('committed') is True and p.get('validation_code') == 'VALID')
            _require(_hex(p.get('transaction_id'), 64) and _hex(p.get('record_hash'), 64))
            _require(all(_text(p.get(k)) for k in ('channel', 'chaincode', 'submitted_at_utc')))
            fields = ('transaction_id', 'record_hash', 'committed', 'validation_code', 'channel', 'chaincode', 'submitted_at_utc')
        else:
            _require(event.source_component in ('ethereum-anchor', 'blockchain-recovery'))
            _require('fabric' in found and p.get('root_hash') == found['fabric']['receipt']['record_hash'])
            _require(p.get('confirmed') is True and _hex(p.get('transaction_hash'), 64, '0x'))
            _require(_hex(p.get('contract_address'), 40, '0x'))
            _require(all(type(p.get(k)) is int and p[k] > 0 for k in ('chain_id', 'confirmations', 'block_number')))
            _require(_text(p.get('anchored_at_utc')))
            fields = ('root_hash', 'transaction_hash', 'confirmed', 'contract_address', 'chain_id', 'confirmations', 'block_number', 'anchored_at_utc')
        receipt = {key: p[key] for key in fields}
        existing = (run_chain or {}).get(kind)
        if existing is not None:
            _require(isinstance(existing, dict))
            _require(all(existing[key] == receipt[key] for key in fields if key in existing))
        found[kind] = {'receipt': receipt, 'event_id': event.event_id,
                       'sequence': event.sequence, 'recorded_at': event.timestamp_utc,
                       'origin': event.source_component,
                       'recovery': event.source_component == 'blockchain-recovery'}
    _require(not any((run_chain or {}).get(k) and k not in found for k in ('fabric', 'ethereum')))
    return {'status': 'recorded' if 'ethereum' in found else 'partial' if found else 'missing',
            'scope': 'recorded_journal', 'scan_id': scan_id, 'chip_id': chip_id,
            'fabric': found.get('fabric'), 'ethereum': found.get('ethereum'),
            'recovery_recorded': any(v['recovery'] for v in found.values())}


def recorded_ledger(store, snapshot, run):
    """Reuse the event store's locator/schema/hash verifier without unbounded reads."""
    scan_id, chip_id = snapshot['scan_id'], snapshot.get('chip_id')
    cache = g.setdefault('_recorded_ledger_cache', {})
    if scan_id in cache:
        return cache[scan_id]
    result = {'status': 'unavailable', 'scope': 'recorded_journal',
              'scan_id': scan_id, 'chip_id': chip_id, 'fabric': None,
              'ethereum': None, 'recovery_recorded': False}
    try:
        _require(run.get('scan_id') == scan_id and run.get('chip_id') == chip_id)
        path = store.reader.locate(scan_id)
        if path is None:
            return result
        remaining = REQUEST_BYTES - g.get('_recorded_ledger_bytes', 0)
        bound = min(MAX_BYTES, remaining)
        if bound <= 0:
            return result
        with path.open('rb') as stream:
            raw = stream.read(bound + 1)
        g._recorded_ledger_bytes = g.get('_recorded_ledger_bytes', 0) + len(raw)
        if len(raw) > bound:
            return result
        lines = raw.splitlines()
        if len(lines) > MAX_EVENTS:
            return result
        records = [EventRecord.from_dict(json.loads(line)) for line in lines if line.strip()]
        _require(bool(records))
        last = records[-1]
        _require(snapshot.get('last_event_hash') == last.event_hash
                 and snapshot.get('last_sequence') == last.sequence)
        chain = run.get('blockchain') or (run.get('compliance') or {}).get('blockchain') or {}
        _require(isinstance(chain, dict))
        result = project_records(records, scan_id, chip_id, chain)
    except (ValueError, TypeError, KeyError, AttributeError):
        result['status'] = 'conflict'
    except OSError:
        pass
    finally:
        cache[scan_id] = result
    return result
