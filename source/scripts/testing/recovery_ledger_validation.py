"""Actual disposable ledger recovery with injected boundary interruptions."""
import json


def validate_recovery(w, service, store, web3, clients):
    checks={};runs=[]
    evidence={'synthetic_inputs':True,'actual_ledgers':True,'checks':checks,'runs':runs}
    try:
        for boundary in ('fabric_event','receipt_cache','attachment','ethereum_event'):
            scan='phase17-'+boundary;chip='chip-'+scan
            store.append(scan_id=scan,chip_id=chip,event_type='scan.created',pipeline_stage='SYNTHETIC_FIXTURE',correlation_id='phase17',source_component='isolated-test',component_version='1',payload={'synthetic':True})
            original_append=store.append;original_put=service.anchor_service.receipts.put;original_attach=service.fabric_transactions.update_anchor
            nonce_before=web3.eth.get_transaction_count(service.ethereum_client.account.address)
            def fail(*args,**kwargs):raise RuntimeError('phase17 injected '+boundary)
            def append(**kwargs):
                if (boundary=='fabric_event' and kwargs['event_type']=='fabric.committed') or (boundary=='ethereum_event' and kwargs['event_type']=='ethereum.anchor_confirmed'):fail()
                return original_append(**kwargs)
            store.append=append
            if boundary=='receipt_cache':service.anchor_service.receipts.put=fail
            if boundary=='attachment':service.fabric_transactions.update_anchor=fail
            try:
                service.record_scan(scan,'phase17')
            except RuntimeError as exc:
                assert 'phase17 injected' in str(exc),str(exc)
            else:raise AssertionError('Expected injected interruption')
            finally:
                store.append=original_append;service.anchor_service.receipts.put=original_put;service.fabric_transactions.update_anchor=original_attach
            recovered=service.recover_scan(scan,'phase17-recover')
            repeated=service.recover_scan(scan,'phase17-repeat')
            assert recovered==repeated
            assert web3.eth.get_transaction_count(service.ethereum_client.account.address)==nonce_before+1
            kinds=[e.event_type for e in store.events(scan)]
            assert kinds==['scan.created','fabric.committed','ethereum.anchor_confirmed']
            linked=service.provenance(scan)
            assert linked['fabric']['ethereum_transaction_hash']==recovered['ethereum']['transaction_hash']
            assert linked['fabric']['record_hash']==recovered['ethereum']['root_hash']
            checks['recovery_'+boundary]=True
            runs.append({'boundary':boundary,'recovered':recovered,'event_types':kinds,'one_ethereum_transaction':True})
        from app.blockchain.fabric.client import FabricCommandError
        for name in ('1-other','1-unprivileged'):
            try:clients[name].evaluate('GetRecoveryProvenance',[scan])
            except FabricCommandError:checks['recovery_denies_'+name]=True
            else:raise AssertionError('Recovery authorization unexpectedly accepted')
    finally:
        (w/'recovery-results.json').write_text(json.dumps(evidence,indent=2))
    return checks
