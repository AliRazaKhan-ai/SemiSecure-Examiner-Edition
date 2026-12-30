"""Run opt-in real Ethereum checks in a private network and copied project."""
import hashlib,json,os,pathlib,shutil,subprocess,tempfile
from datetime import datetime,timezone

def main():
    root=pathlib.Path(__file__).resolve().parents[2]
    anvil=(pathlib.Path.home() / '.foundry/bin/anvil')
    bwrap=shutil.which('bwrap')
    if not bwrap or not anvil.is_file():
        raise SystemExit('Existing bubblewrap and Anvil are required; no unsafe fallback or installation')
    if __package__:
        from .review_paths import isolated_parent
    else:
        from review_paths import isolated_parent
    parent = isolated_parent(root)
    run=pathlib.Path(tempfile.mkdtemp(prefix='ethereum-',dir=parent));workspace=run/'workspace';workspace.mkdir()
    for name in ('app','scripts','blockchain'):
        shutil.copytree(root/name,workspace/name,symlinks=True,ignore=shutil.ignore_patterns('__pycache__','node_modules','vendor','.git','*.pyc'))
    hashes={p.relative_to(workspace).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in workspace.rglob('*') if p.is_file() and not p.is_symlink()}
    probe='''import json,os,pathlib,sys
root=pathlib.Path('/mnt/workspace')
assert pathlib.Path.cwd()==root
assert not pathlib.Path(ORIGINAL).exists()
assert not pathlib.Path('/run/docker.sock').exists()
assert os.readlink('/proc/self/ns/net')!=HOSTNET
assert not os.access('/etc',os.W_OK)
assert not (root/'.env').exists()
(root/'isolation-proof.json').write_text(json.dumps({'original_project_hidden':True,'host_network_isolated':True,'host_runtime_sockets_hidden':True,'host_filesystem_read_only':True,'existing_environment_not_loaded':True}))
import pytest
sys.exit(pytest.main(['-p','no:cacheprovider','--junitxml=/mnt/workspace/results.xml','-ra','scripts/testing/ethereum_runtime_validation.py','-q']))
'''.replace('ORIGINAL',repr(str(root))).replace('HOSTNET',repr(os.readlink('/proc/self/ns/net')))
    (workspace/'_run_isolated.py').write_text(probe)
    command=[bwrap,'--unshare-all','--die-with-parent','--ro-bind','/','/','--proc','/proc','--dev','/dev','--tmpfs','/home','--tmpfs','/run','--tmpfs','/tmp','--tmpfs','/mnt',
        '--bind',str(workspace),'/mnt/workspace','--ro-bind',str(root/'venv'),'/mnt/venv','--dir','/mnt/tools','--ro-bind',str(anvil),'/mnt/tools/anvil',
        '--chdir','/mnt/workspace','--clearenv','--setenv','PATH','/mnt/venv/bin:/usr/bin:/bin','--setenv','HOME','/tmp',
        '--setenv','PYTHONDONTWRITEBYTECODE','1','--setenv','PYTEST_DISABLE_PLUGIN_AUTOLOAD','1','/mnt/venv/bin/python','-B','_run_isolated.py']
    started=datetime.now(timezone.utc).isoformat();print('ISOLATED_RUN='+str(run),flush=True)
    with (run/'stdout.txt').open('w') as log:result=subprocess.run(command,stdout=log,stderr=subprocess.STDOUT)
    record={'started_utc':started,'finished_utc':datetime.now(timezone.utc).isoformat(),'exit_code':result.returncode,'command':command,'source_hashes':hashes,
            'anvil_sha256':hashlib.sha256(anvil.read_bytes()).hexdigest(),'existing_environment_loaded':False,'network':'private namespace; fresh in-memory Anvil only'}
    (run/'execution.json').write_text(json.dumps(record,indent=2));print((run/'stdout.txt').read_text());return result.returncode

if __name__=='__main__':raise SystemExit(main())
