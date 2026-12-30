"""Local, evidence-linked lifecycle exercise. Never writes twins or ledgers.

Actor names are simulated roles selected by the trusted OS operator, not
authenticated people. Hash chains detect accidental edits, not a hostile writer
who can rewrite the whole store. All real-world outcomes remain unverified.
"""
from __future__ import annotations

import copy
from datetime import UTC, datetime
import hashlib
import json
import os
from pathlib import Path
import re

from app.hardware.digital_twin.schemas import DigitalTwin
from app.hardware.digital_twin.validator import validate_twin
from app.integration.service import IntegratedPipelineService
from app.security.input_paths import project_input
from app.storage.event_store.locking import FileLock
from app.storage.snapshots.atomic_writer import atomic_write_json

MODE = 'SIMULATION_ONLY'
STEPS = {
    'quarantine': ('INCIDENT_OPEN', 'QUARANTINE_SIMULATED', 'responder'),
    'revoke': ('QUARANTINE_SIMULATED', 'REVOCATION_SIMULATED', 'responder'),
    'identify_assets': ('REVOCATION_SIMULATED', 'ASSETS_IDENTIFIED', 'responder'),
    'notify': ('ASSETS_IDENTIFIED', 'NOTIFICATION_SIMULATED', 'responder'),
    'recall': ('NOTIFICATION_SIMULATED', 'RECALL_SIMULATED', 'operator'),
    'replace': ('RECALL_SIMULATED', 'REPLACEMENT_SIMULATED', 'operator'),
    'investigate': ('REPLACEMENT_SIMULATED', 'INVESTIGATED', 'responder'),
    'draft_report': ('INVESTIGATED', 'REPORT_DRAFTED', 'responder'),
    'approve_report': ('REPORT_DRAFTED', 'REPORT_REVIEW_SIMULATED', 'reviewer'),
    'close': ('REPORT_REVIEW_SIMULATED', 'CLOSED_SIMULATION', 'responder'),
}
KEYS = {'offer_transfer': {'recipient'}, 'accept_transfer': set(),
        'handoff': {'sector', 'asset_id', 'asset_kind', 'end_user_name', 'end_use', 'destination_country'},
        'monitor_end_use': {'end_user_name', 'end_use', 'destination_country'},
        'reassess': {'run_file'}, 'open_incident': {'trigger_run'},
        'quarantine': set(), 'revoke': {'certificate_id'}, 'identify_assets': set(),
        'notify': {'recipients'}, 'recall': set(), 'replace': {'replacement_twin_id'},
        'investigate': set(), 'draft_report': set(), 'approve_report': {'report_hash'}, 'close': set()}


class LifecycleError(ValueError):
    pass


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def require(condition, message):
    if not condition:
        raise LifecycleError(message)


def identifier(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}', value), 'Invalid identifier')
    return value


class LifecycleService:
    def __init__(self, root: Path):
        self.root = root.resolve(strict=True)
        self.store = self.root / 'data/lifecycle_simulation'
        self.policy_ref, policy = self._read('configs/lifecycle/participants.json')
        require(policy.get('mode') == MODE, 'Only simulation policy is supported')
        self.participants = policy['participants']
        require(isinstance(self.participants, dict) and bool(self.participants), 'Participants are required')
        for actor, role in self.participants.items():
            identifier(actor)
            require(role in {'manufacturer','distributor','operator','responder','reviewer'}, 'Unknown role')

    def _path(self, twin_id):
        path = self.store / (identifier(twin_id) + '.json')
        require(not any(p.is_symlink() for p in (self.root/'data', self.store, path)), 'Symlink store is forbidden')
        require(not (self.store/'.lock').is_symlink(), 'Symlink lock is forbidden')
        return path

    def _read(self, value, *, as_json=True):
        path = project_input(self.root, value)
        raw = path.read_bytes()
        require(0 < len(raw) <= 2*1024*1024, 'Evidence must be nonempty and at most 2 MiB')
        reference = {'path': str(path.relative_to(self.root)), 'sha256': hashlib.sha256(raw).hexdigest()}
        document = json.loads(raw) if as_json else None
        if as_json:
            require(isinstance(document, dict), 'Evidence JSON must be an object')
        return reference, document

    def _role(self, actor):
        require(isinstance(actor, str) and actor in self.participants, 'Unknown simulated actor')
        actual, _ = self._read(self.policy_ref['path'], as_json=False)
        require(actual == self.policy_ref, 'Participant policy changed; reload and review migration')
        return self.participants[actor]

    def _bind(self, run_file, twin_file):
        run_ref, run = self._read(run_file)
        twin_ref, twin = self._read(twin_file)
        DigitalTwin(**twin)  # reject missing/unknown schema fields
        for key in ('twin_id','chip_id'):
            identifier(twin[key])
        for key in ('puf_identity_hash','rtl_digest','netlist_digest','firmware_digest','sbom_digest'):
            require(isinstance(twin[key], str) and re.fullmatch(r'[0-9a-fA-F]{64}', twin[key]), 'Twin requires complete SHA-256 identity/artifact fields')
        require(run.get('chip_id') == twin['chip_id'], 'Run/twin chip mismatch')
        identifier(run.get('scan_id')); identifier(run.get('run_id'))
        source_ref, source = self._read(run['source_file'])
        require(source_ref['sha256'] == run.get('source_sha256'), 'Scan input changed since the run')
        manifest = source.get('hardware_manifest') or source.get('manifest') or {}
        require(isinstance(manifest, dict), 'Source hardware manifest must be an object')
        require(source.get('chip_id') == twin['chip_id'] and manifest.get('twin_id') == twin['twin_id']
                and manifest.get('puf_identity_hash') == twin['puf_identity_hash'], 'Source/twin identity mismatch')
        return {'run': run_ref, 'twin': twin_ref, 'source': source_ref}, run, twin, source

    def _deployable(self, refs):
        rebound, run, twin, source = self._bind(refs['run']['path'], refs['twin']['path'])
        require(rebound == refs, 'Stale source evidence; reassessment required')
        require(IntegratedPipelineService.is_replayable(run), 'Current complete DEPLOY evidence contract is required')
        hardware = next((s['result'] for s in run['stages'] if s.get('stage') == 'HARDWARE_SECURITY'), {})
        results = hardware.get('service_output', {}).get('results', {})
        evidence = {'chip_id': run['chip_id'], 'puf_identity_hash': hardware.get('manifest', {}).get('puf_identity_hash'),
                    'rtl_digest': results.get('yosys', {}).get('rtl_digest'),
                    'netlist_digest': results.get('yosys', {}).get('netlist_digest'),
                    'firmware_digest': results.get('opentitan', {}).get('firmware_digest'),
                    'sbom_digest': results.get('sbom', {}).get('document_digest')}
        require(validate_twin(DigitalTwin(**twin), evidence).passed, 'Stored hardware/twin evidence mismatch')
        return run, source

    def load(self, twin_id):
        path = self._path(twin_id)
        document = json.loads(path.read_text())
        require(set(document) == {'schema_version','mode','events'} and document['schema_version'] == '1.0'
                and document['mode'] == MODE, 'Invalid journal schema')
        previous = '0'*64
        require(isinstance(document['events'], list) and document['events'], 'Empty journal')
        for version, event in enumerate(document['events'], 1):
            signed = {k:v for k,v in event.items() if k != 'hash'}
            require(event['version'] == version and event['previous_hash'] == previous
                    and event['hash'] == digest(signed), 'Journal integrity failure')
            require(event['after']['twin_id'] == twin_id and event['after']['mode'] == MODE, 'Journal identity mismatch')
            previous = event['hash']
        return document

    def view(self, twin_id):
        document = self.load(twin_id)
        last = document['events'][-1]
        return {'state': last['after'], 'version': last['version'], 'head': last['hash'],
                'events': document['events'], 'custody_hashes': [e['hash'] for e in document['events']
                if e['action'] in {'register','offer_transfer','accept_transfer'}],
                'authority': 'SIMULATED_ACTORS_UNDER_TRUSTED_OS_OPERATOR',
                'ledger_synchronisation': 'NOT_VERIFIED', 'real_world_actions': 'NOT_PERFORMED'}

    def reconcile(self, twin_id):
        view = self.view(twin_id)
        refs = view['state']['references']
        mismatches = []
        for name, expected in {**refs, 'policy':view['state']['policy']}.items():
            try:
                actual, _ = self._read(expected['path'], as_json=False)
                if actual != expected: mismatches.append(name)
            except (OSError, ValueError):
                mismatches.append(name)
        return {'local_status':'STALE_SOURCE' if mismatches else 'CONSISTENT', 'mismatches':mismatches,
                'head':view['head'], 'version':view['version'], 'ledger_status':'NOT_VERIFIED',
                'mode':MODE, 'twin_source_modified':False}

    def _commit(self, twin_id, document, state, action, actor, payload, evidence, note):
        events = document['events']
        event = {'version':len(events)+1, 'previous_hash': events[-1]['hash'] if events else '0'*64,
                 'at_utc':datetime.now(UTC).isoformat(timespec='microseconds'),
                 'action':action, 'actor':actor, 'role':self._role(actor), 'os_uid':os.getuid(),
                 'payload':payload, 'evidence':evidence, 'note':note, 'after':state}
        event['hash'] = digest(event)
        events.append(event)
        atomic_write_json(self._path(twin_id), document)
        return self.view(twin_id)

    def register(self, *, run_file, twin_file, actor):
        require(self._role(actor) == 'manufacturer', 'Registration requires the manufacturer role')
        refs, run, twin, _ = self._bind(run_file, twin_file)
        twin_id = twin['twin_id'];path = self._path(twin_id)
        with FileLock(self.store/'.lock'):
            require(not path.exists(), 'Lifecycle already registered; history cannot be overwritten')
            state = {'mode':MODE, 'twin_id':twin_id, 'chip_id':twin['chip_id'], 'phase':'REGISTERED',
                     'custodian':actor, 'pending_transfer':None, 'references':refs, 'policy':self.policy_ref,
                     'source_twin_state':twin['lifecycle_state'], 'deployment':None, 'incident':None}
            return self._commit(twin_id, {'schema_version':'1.0','mode':MODE,'events':[]}, state,
                                'register', actor, {}, list(refs.values()), 'Simulation registration; no ledger or twin write')

    def _allocated(self, twin_id):
        for path in self.store.glob('*.json'):
            state = self.load(path.stem)['events'][-1]['after']
            replacement = (state.get('incident') or {}).get('replacement') or {}
            if replacement.get('twin_id') == twin_id:
                return state['twin_id']
        return None

    def transition(self, twin_id, *, action, actor, expected_version, payload, evidence_file, note):
        path = self._path(twin_id)
        require(action in KEYS and isinstance(payload, dict) and set(payload) == KEYS[action], 'Invalid action payload')
        require(isinstance(note, str) and 0 < len(note.strip()) <= 2000, 'A bounded evidence note is required')
        require(type(expected_version) is int, 'An integer expected version is required')
        role = self._role(actor)
        evidence, _ = self._read(evidence_file, as_json=False)
        with FileLock(self.store/'.lock'):
            document = self.load(twin_id); last = document['events'][-1]
            require(last['version'] == expected_version, 'Stale version; reload before retry')
            state = copy.deepcopy(last['after'])
            require(state['policy'] == self.policy_ref, 'Participant policy changed; explicit migration required')
            require(state['phase'] != 'CLOSED_SIMULATION', 'Closed incident cannot be reopened or deployed')
            require(not self._allocated(twin_id), 'Twin is reserved as a simulated replacement')
            if action in {'offer_transfer','accept_transfer','handoff','monitor_end_use'}:
                require(self.reconcile(twin_id)['local_status'] == 'CONSISTENT', 'Stale source evidence')
            if action == 'offer_transfer':
                require(state['phase'] in {'REGISTERED','IN_CUSTODY'} and not state['pending_transfer'], 'Transfer not allowed in this state')
                require(actor == state['custodian'] and role in {'manufacturer','distributor','operator'}, 'Only current custodian may offer')
                recipient = payload['recipient'];require(recipient != actor and self._role(recipient) in {'distributor','operator'}, 'Invalid receiving participant')
                state['pending_transfer'] = {'sender':actor,'recipient':recipient}
            elif action == 'accept_transfer':
                pending = state['pending_transfer']
                require(pending and actor == pending['recipient'], 'Only the named recipient may accept')
                state.update(custodian=actor, pending_transfer=None, phase='IN_CUSTODY')
            elif action == 'handoff':
                require(state['phase'] in {'REGISTERED','IN_CUSTODY'} and not state['pending_transfer'], 'Handoff not allowed')
                require(role == 'operator' and actor == state['custodian'], 'Custodian operator must acknowledge handoff')
                _, source = self._deployable(state['references'])
                require(payload['sector'] == 'power_grid' and payload['asset_kind'] in {'embedded','iot'}, 'Only the bounded power-grid embedded/IoT simulation is supported')
                identifier(payload['asset_id'])
                baseline = source.get('compliance') or {}
                for key in ('end_user_name','end_use','destination_country'):
                    require(isinstance(payload[key], str) and payload[key].strip() and payload[key] == baseline.get(key), 'Handoff does not match assessed end use')
                state.update(phase='DEPLOYMENT_SIMULATED', deployment={**payload,'status':MODE})
            elif action == 'monitor_end_use':
                require(state['phase'] == 'DEPLOYMENT_SIMULATED' and actor == state['custodian'] and role == 'operator', 'Monitoring requires the deployed custodian')
                require(all(isinstance(v,str) and v.strip() for v in payload.values()), 'Monitoring values are required')
                state['last_end_use_observation'] = payload
                if any(payload[k] != state['deployment'][k] for k in payload): state['phase'] = 'END_USE_HOLD'
            elif action == 'reassess':
                require(state['phase'] == 'END_USE_HOLD' and role == 'reviewer', 'Reassessment requires reviewer and an end-use hold')
                refs, _, twin, _ = self._bind(payload['run_file'], state['references']['twin']['path'])
                require(twin['chip_id'] == state['chip_id'] and refs['run'] != state['references']['run'], 'A new same-chip scan is required')
                self._deployable(refs)
                state.update(references=refs, phase='IN_CUSTODY', deployment=None)
            elif action == 'open_incident':
                require(role == 'responder' and state['phase'] in {'REGISTERED','IN_CUSTODY','DEPLOYMENT_SIMULATED','END_USE_HOLD'}, 'Incident open is not allowed')
                trigger_ref, trigger = self._read(payload['trigger_run'])
                require(trigger.get('chip_id') == state['chip_id'] and trigger.get('quarantined') is True, 'A same-chip quarantined run is required')
                identifier(trigger.get('scan_id'))
                state.update(phase='INCIDENT_OPEN', pending_transfer=None,
                             incident={'trigger':trigger_ref,'scan_id':trigger['scan_id'],
                                       'incident_id':digest({'twin':twin_id,'trigger':trigger_ref})[:24],
                                       'opened_by':actor, 'real_actions':'NOT_PERFORMED'})
            else:
                before, after, required_role = STEPS[action]
                require(state['phase'] == before and role == required_role, 'Denied role or out-of-order incident transition')
                if role == 'operator': require(actor == state['custodian'], 'Only the custodian operator may acknowledge this step')
                incident = state['incident']
                if action == 'revoke':
                    identifier(payload['certificate_id'])
                    incident['revocation'] = {'certificate_id':payload['certificate_id'], 'provenance_scan_id':incident['scan_id'],
                                              'certificate_outcome':'SIMULATED_ONLY','provenance_outcome':'SIMULATED_ONLY'}
                elif action == 'identify_assets':
                    from app.storage.quarantine import inventory_runs, _linkage
                    actual_ref, trigger = self._read(incident['trigger']['path'])
                    require(actual_ref == incident['trigger'], 'Incident trigger changed')
                    runs, excluded = inventory_runs(self.root/'data/integrated_runs')
                    links = _linkage(trigger)
                    incident['affected_assets'] = [{'chip_id':r['chip_id'],'scan_id':r['scan_id'],
                        'shared_fields':sorted(k for k,v in _linkage(r).items() if links.get(k) == v),
                        'assessment':'REVIEW_CANDIDATE_NOT_PROVEN_COMPROMISED'} for r in runs
                        if r['scan_id'] != trigger['scan_id'] and any(links.get(k)==v for k,v in _linkage(r).items())]
                    incident['asset_inventory_exclusions'] = excluded
                    incident['deployed_asset'] = state['deployment']
                    incident['linkage'] = links
                elif action == 'notify':
                    recipients = payload['recipients']
                    require(isinstance(recipients,list) and recipients and all(isinstance(v,str) and v.strip() for v in recipients), 'Notification recipients are required')
                    incident['notification'] = {'recipients':recipients,'outcome':'SIMULATED_NOT_SENT'}
                elif action == 'replace':
                    replacement_id = identifier(payload['replacement_twin_id'])
                    replacement = self.view(replacement_id)
                    candidate = replacement['state']
                    require(candidate['chip_id'] != state['chip_id'] and candidate['phase'] == 'IN_CUSTODY'
                            and candidate['custodian'] == actor and not candidate['pending_transfer'], 'Replacement must be a different chip held by this operator')
                    require(not self._allocated(replacement_id), 'Replacement already reserved')
                    _, source = self._deployable(candidate['references'])
                    if state['deployment']:
                        require(all(source.get('compliance',{}).get(k)==state['deployment'][k]
                                    for k in ('end_user_name','end_use','destination_country')), 'Replacement end-use mismatch')
                    incident['replacement'] = {'twin_id':replacement_id,'chip_id':candidate['chip_id'],
                                               'observed_version':replacement['version'],'observed_head':replacement['head'],
                                               'outcome':'SIMULATED_RESERVATION_NOT_PHYSICAL_INSTALLATION'}
                elif action == 'draft_report':
                    report = {'mode':MODE,'incident_id':incident['incident_id'],'chip_id':state['chip_id'],
                              'trigger':incident['trigger'],'response':copy.deepcopy(incident),
                              'event_hashes':[e['hash'] for e in document['events']], 'draft_evidence':evidence,
                              'regulatory_submission':'NOT_SENT','human_authority':'NOT_VERIFIED'}
                    incident['report'] = {'document':report,'sha256':digest(report),'prepared_by':actor}
                elif action == 'approve_report':
                    require(actor != incident['report']['prepared_by'] and payload['report_hash']==incident['report']['sha256'], 'Different reviewer and exact report hash required')
                    incident['report']['review'] = {'actor':actor,'status':'SIMULATED_REVIEW_ONLY','sha256':payload['report_hash']}
                if action in {'approve_report','close'}:
                    require(digest(incident['report']['document']) == incident['report']['sha256'], 'Report digest mismatch')
                    for event in document['events']:
                        for reference in event['evidence']:
                            current, _ = self._read(reference['path'], as_json=False)
                            require(current == reference, 'Recorded exercise evidence changed')
                    replacement = self.view(incident['replacement']['twin_id'])
                    require(replacement['head'] == incident['replacement']['observed_head'], 'Replacement state changed')
                    self._deployable(replacement['state']['references'])
                state['phase'] = after
            return self._commit(twin_id, document, state, action, actor, payload, [evidence], note)
