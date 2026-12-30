"""Copy the project and run tests in an OS-isolated disposable workspace."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('pytest_args', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[2]
    bwrap = shutil.which('bwrap')
    if not bwrap:
        parser.error('Bubblewrap is required; refusing to run against the working project')
    if __package__:
        from .review_paths import isolated_parent
    else:
        from review_paths import isolated_parent
    parent = isolated_parent(root)
    run = Path(tempfile.mkdtemp(prefix='suite-', dir=parent))
    workspace = run / 'workspace'
    workspace.mkdir()
    hashes = {}
    ignored = shutil.ignore_patterns('__pycache__', '.pytest_cache', 'node_modules', '.git', '*.pyc')
    for name in ('app', 'tests', 'scripts', 'configs', 'terminal', 'tools', 'docs', 'hardware_lab', 'data', 'models', 'evidence', 'blockchain', '.github'):
        source = root / name
        if source.exists():
            shutil.copytree(source, workspace / name, symlinks=True, ignore=ignored)
    for source in root.iterdir():
        if source.is_file() and not source.name.startswith('.env') and source.stat().st_size < 2_000_000:
            shutil.copy2(source, workspace/source.name)
    for prefix in ('app', 'tests', 'scripts', 'configs'):
        for path in (workspace/prefix).rglob('*'):
            if path.is_file() and not path.is_symlink():
                hashes[path.relative_to(workspace).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    (workspace/'.isolated-project.json').write_text(json.dumps({'source':str(root),'copy_only':True}))
    # Paths in copied configuration must refer to the disposable copy. External
    # Fabric resources remain inaccessible rather than borrowing live identities.
    for path in (workspace/'configs').rglob('*.json'):
        path.write_text(path.read_text().replace(str(root), '/mnt/workspace'))
    probe = '''import json,os,pathlib,sys
root=pathlib.Path('/mnt/workspace')
assert pathlib.Path.cwd()==root
assert not pathlib.Path(ORIGINAL).exists(), 'Original project is visible'
assert not pathlib.Path('/run/docker.sock').exists(), 'Host Docker socket is visible'
assert os.readlink('/proc/self/ns/net')!=HOSTNET, 'Host network namespace is shared'
assert not os.access('/etc',os.W_OK), 'Host system directory is writable'
(root/'isolation-proof.json').write_text(json.dumps({'original_project_hidden':True,'host_network_isolated':True,'host_runtime_sockets_hidden':True,'host_filesystem_read_only':True}))
import pytest
sys.exit(pytest.main(ARGUMENTS))
'''.replace('ORIGINAL',repr(str(root))).replace('HOSTNET',repr(os.readlink('/proc/self/ns/net')))
    selections = args.pytest_args or ['tests']
    if selections and selections[0] == '--': selections=selections[1:]
    pytest_args=['-p','no:cacheprovider','--junitxml=/mnt/workspace/results.xml','-ra',*selections]
    probe=probe.replace('ARGUMENTS',repr(pytest_args))
    (workspace/'_run_isolated.py').write_text(probe)
    command=[bwrap,'--unshare-all','--die-with-parent','--ro-bind','/','/',
             '--proc','/proc','--dev','/dev','--tmpfs','/home','--tmpfs','/run','--tmpfs','/tmp','--tmpfs','/mnt',
             '--bind',str(workspace),'/mnt/workspace','--ro-bind',str(root/'venv'),'/mnt/venv',
             '--chdir','/mnt/workspace','--clearenv','--setenv','PATH','/mnt/venv/bin:/usr/bin:/bin',
             '--setenv','HOME','/tmp','--setenv','TMPDIR','/mnt/workspace','--setenv','PYTHONDONTWRITEBYTECODE','1',
             '--setenv','PYTEST_DISABLE_PLUGIN_AUTOLOAD','1','--setenv','SEMISURE_ENV','test',
             '--setenv','SEMISURE_ISOLATED_TEST_ROOT','/mnt/workspace',
             '/mnt/venv/bin/python','-B','_run_isolated.py']
    started=datetime.now(timezone.utc).isoformat()
    print('ISOLATED_RUN='+str(run),flush=True)
    with (run/'stdout.txt').open('w') as log:
        result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT,check=False)
    record={'started_utc':started,'finished_utc':datetime.now(timezone.utc).isoformat(),
            'exit_code':result.returncode,'source_root':str(root),'source_hashes':hashes,'command':command,
            'pytest_args':pytest_args,'network':'isolated namespace; no existing services/ledgers',
            'environment_file_loaded':False}
    (run/'execution.json').write_text(json.dumps(record,indent=2))
    print((run/'stdout.txt').read_text(),flush=True)
    print(json.dumps({'run':str(run),'exit_code':result.returncode,'started_utc':started,'finished_utc':record['finished_utc']}))
    return result.returncode


if __name__=='__main__':
    raise SystemExit(main())
