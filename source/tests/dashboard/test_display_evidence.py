"""Exercise actual browser JavaScript with explicit evidence, without live services."""
from pathlib import Path
import subprocess
import json

def test_dashboard_execution_evidence():
    root=Path(__file__).resolve().parents[2]
    result=subprocess.run(['node',str(Path(__file__).with_suffix('.cjs')),str(root)],capture_output=True,text=True,timeout=20,check=True)
    assert json.loads(result.stdout)['passed']==13
