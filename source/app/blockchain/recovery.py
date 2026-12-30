"""Explicit, fail-closed reconciliation of an already committed scan.

No new Fabric provenance is created. A per-store lock serializes local recovery
callers; chaincode/contract immutability remains the cross-host boundary.
"""
import hashlib
import json

from app.blockchain.common.hashing import provenance_digest
from app.blockchain.common.schemas import FabricSubmission
from app.storage.event_store.locking import FileLock


def scan_lock(service, scan_id):
    lock_name = hashlib.sha256(scan_id.encode()).hexdigest()
    return FileLock(service.root / 'runtime/locks' / ('blockchain-recovery-'+lock_name+'.lock'))


def recover_scan(service, scan_id, correlation_id):
    if not (service.fabric_client and service.fabric_transactions and service.ethereum_client and service.anchor_service):
        raise RuntimeError('Recovery requires both configured ledgers')
    with scan_lock(service, scan_id):
        return _recover(service, scan_id, correlation_id)


def _recover(s, scan_id, correlation_id):
    # This new query authenticates both anchor role and the committed owner.
    record = s.fabric_client.evaluate('GetRecoveryProvenance', [scan_id])
    snapshot = s.event_store.snapshot(scan_id)
    chip_id = snapshot['chip_id']
    shared = json.loads(record['record_json'])
    if (record.get('scan_id') != scan_id or record.get('chip_id') != chip_id
            or record.get('revoked') is not False or not record.get('owner_id')
            or not record.get('owner_msp') or shared.get('schema_version') != '2.0'
            or shared.get('scan_id') != scan_id or shared.get('chip_id') != chip_id
            or provenance_digest(shared) != record['record_hash']
            or shared.get('private_data_hash') != record.get('private_data_hash')):
        raise RuntimeError('Recovery Fabric identity/hash/schema mismatch')
    private = s.fabric_client.evaluate('GetSensitiveEvidence', [scan_id])
    if isinstance(private, str):
        private = json.loads(private)
    if provenance_digest(private) != shared['private_data_hash']:
        raise RuntimeError('Recovery private commitment mismatch')
    original = private['provenance']
    events = [e.to_dict() for e in s.event_store.events(scan_id, limit=10_001)]
    expected = original['events']
    if (len(events) > 10_000 or not expected or original.get('scan_id') != scan_id
            or original.get('chip_id') != chip_id or original.get('event_count') != len(expected)
            or events[:len(expected)] != expected):
        raise RuntimeError('Recovery evidence does not match committed event prefix')
    tail = events[len(expected):]
    if [e['event_type'] for e in tail] not in ([], ['fabric.committed'], ['fabric.committed','ethereum.anchor_confirmed']):
        raise RuntimeError('Recovery confirmation event order/duplicates require operator review')
    if any(e['event_type'] not in ('fabric.committed','ethereum.anchor_confirmed') for e in tail):
        raise RuntimeError('New evidence exists after commitment; operator reconciliation required')
    fabric = FabricSubmission(scan_id=scan_id, chip_id=chip_id, record_hash=record['record_hash'],
        transaction_id=record['fabric_transaction_id'], committed=True, channel=s.fabric_client.channel,
        chaincode=s.fabric_client.chaincode, submitted_at_utc=record['created_at_utc'])
    root = fabric.record_hash  # Single-record Merkle root, not a multi-record proof.
    attached_root = record.get('ethereum_anchor_root')
    attached_tx = record.get('ethereum_transaction_hash')
    if bool(attached_root) != bool(attached_tx) or (attached_root and attached_root != root):
        raise RuntimeError('Recovery attached anchor conflicts with single-record root')
    # Validate local events before any ledger write, including a forged cache/event.
    for kind in ('fabric.committed','ethereum.anchor_confirmed'):
        matches = [e for e in tail if e['event_type'] == kind]
        if len(matches) > 1:
            raise RuntimeError('Duplicate confirmation events require operator review')
        if matches:
            payload=matches[0]['payload']
            if kind == 'fabric.committed':
                if any(payload.get(k) != fabric.to_dict()[k] for k in ('scan_id','chip_id','record_hash','transaction_id','channel','chaincode','committed')):
                    raise RuntimeError('Conflicting Fabric confirmation event')
            elif payload.get('root_hash') != root or not attached_tx or payload.get('transaction_hash') != attached_tx:
                raise RuntimeError('Conflicting Ethereum confirmation event')
    cached = s.anchor_service.receipts.get(root)
    receipt = s.ethereum_client.recover_anchor(root, attached_tx or (cached or {}).get('transaction_hash'))
    if cached is not None:
        if receipt is None or any(cached.get(k) != receipt.to_dict()[k] for k in ('root_hash','transaction_hash','chain_id','contract_address','block_number','confirmed')):
            raise RuntimeError('Cached receipt conflicts with verified chain evidence')
    for event in tail:
        if event['event_type'] == 'ethereum.anchor_confirmed':
            if receipt is None or any(event['payload'].get(k) != receipt.to_dict()[k] for k in ('root_hash','transaction_hash','chain_id','contract_address','block_number','confirmed')):
                raise RuntimeError('Ethereum confirmation event conflicts with verified chain evidence')
    if receipt is None:
        if attached_tx:
            raise RuntimeError('Fabric attachment has no verified Ethereum anchor')
        sent = s.ethereum_client.anchor(root)
        receipt = s.ethereum_client.recover_anchor(root, sent.transaction_hash)
        if receipt is None:
            raise RuntimeError('New Ethereum anchor could not be verified')
    # Never overwrite an immutable historical receipt just to refresh metadata.
    if cached is None:
        s.anchor_service.receipts.put(root, receipt.to_dict())
    if not attached_tx:
        s.fabric_transactions.update_anchor(scan_id, root, receipt.transaction_hash)
    readback = s.fabric_client.evaluate('GetRecoveryProvenance', [scan_id])
    if (any(readback.get(k) != record.get(k) for k in ('scan_id','chip_id','record_hash','private_data_hash','owner_id','owner_msp','fabric_transaction_id'))
            or readback.get('revoked') is not False or readback.get('ethereum_anchor_root') != root
            or readback.get('ethereum_transaction_hash') != receipt.transaction_hash):
        raise RuntimeError('Recovery final Fabric readback mismatch')
    for kind, stage, payload in [('fabric.committed','HYPERLEDGER_FABRIC',fabric.to_dict()),
                                  ('ethereum.anchor_confirmed','ETHEREUM_HASH_ANCHOR',receipt.to_dict())]:
        if not any(e['event_type'] == kind for e in tail):
            event=s.event_store.append(scan_id=scan_id,chip_id=chip_id,event_type=kind,pipeline_stage=stage,
                correlation_id=correlation_id,source_component='blockchain-recovery',component_version='1.0.0',payload=payload)
            s._publish(event)
    return {'fabric':fabric.to_dict(),'ethereum':receipt.to_dict(),'recovered':True}
