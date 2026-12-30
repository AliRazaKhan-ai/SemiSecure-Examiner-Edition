"""Evidence-linked simulation of custody, twin and incident response.

Mutations require --simulation. No live ledger, certificate authority, physical
asset, notification service or regulator is contacted. Actor roles are declared
exercise participants, not authenticated human authority.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.hardware.digital_twin.lifecycle import LifecycleService, KEYS
from app.security.input_paths import project_input


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=ROOT)
    parser.add_argument('--simulation', action='store_true')
    commands = parser.add_subparsers(dest='command', required=True)
    register = commands.add_parser('register')
    register.add_argument('--run', required=True)
    register.add_argument('--twin', required=True)
    register.add_argument('--actor', required=True)
    for command in ('show','reconcile'):
        commands.add_parser(command).add_argument('twin_id')
    change = commands.add_parser('transition')
    change.add_argument('twin_id')
    change.add_argument('--action', choices=sorted(KEYS), required=True)
    change.add_argument('--actor', required=True)
    change.add_argument('--version', type=int, required=True)
    change.add_argument('--payload', required=True, help='Project JSON file with the exact action fields')
    change.add_argument('--evidence', required=True, help='Existing project evidence file; its digest is recorded')
    change.add_argument('--note', required=True)
    args = parser.parse_args(argv)
    if args.command in ('register','transition') and not args.simulation:
        parser.error('Mutation requires --simulation; no real-world action is implemented')
    try:
        service = LifecycleService(args.project_root)
        if args.command == 'register':
            output = service.register(run_file=args.run, twin_file=args.twin, actor=args.actor)
        elif args.command == 'show':
            output = service.view(args.twin_id)
        elif args.command == 'reconcile':
            output = service.reconcile(args.twin_id)
            print(json.dumps(output, indent=2))
            return 0 if output['local_status']=='CONSISTENT' else 2
        else:
            path = project_input(service.root, args.payload)
            if path.stat().st_size > 65536:
                raise ValueError('Action payload must be at most 64 KiB')
            output = service.transition(args.twin_id, action=args.action, actor=args.actor,
                expected_version=args.version, payload=json.loads(path.read_text()),
                evidence_file=args.evidence, note=args.note)
        print(json.dumps(output, indent=2))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(json.dumps({'status':'REFUSED','error':str(exc),'real_world_actions':'NOT_PERFORMED'}), file=sys.stderr)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
