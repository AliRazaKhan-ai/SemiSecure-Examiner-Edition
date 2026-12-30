"""Explicit blockchain recovery: writes only after verifying committed evidence."""
import argparse
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[2]))

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scan_id')
    parser.add_argument('--correlation-id',default='operator-recovery')
    args=parser.parse_args()
    from app.factory import create_app
    app=create_app()
    service=app.extensions.get('semisecure.blockchain_service')
    if service is None:
        raise RuntimeError('Blockchain service unavailable; recovery not attempted')
    print(json.dumps(service.recover_scan(args.scan_id,args.correlation_id),indent=2))

if __name__=='__main__':
    main()
