"""Execute both shell entry points with an instrumented Python boundary."""
import json
import os
from pathlib import Path
import shutil
import subprocess

import pytest

@pytest.fixture
def project(tmp_path):
    root = tmp_path / 'project with spaces'
    (root / 'scripts/demo').mkdir(parents=True)
    (root / 'venv/bin').mkdir(parents=True)
    for name in ('run_exam_demo.sh', 'run_complete_demo.sh'):
        shutil.copyfile(Path('scripts/demo') / name, root / 'scripts/demo' / name)
    interpreter = root / 'venv/bin/python'
    interpreter.write_text('#!/usr/bin/python3\nimport json,os,pathlib,sys\npathlib.Path("invocation.json").write_text(json.dumps({"args":sys.argv[1:],"cwd":os.getcwd(),"secret_loaded":"EXAM_TEST_SECRET" in os.environ}))\nsys.exit(int(os.environ.get("STUB_EXIT","0")))\n')
    interpreter.chmod(0o755)
    (root / '.env').write_text('EXAM_TEST_SECRET=must-not-be-loaded\ntouch ENV_WAS_EXECUTED\n')
    # Any old service/contract/test path reaching these executables must fail.
    (root / 'sentinels').mkdir()
    for name in ('docker','curl','systemctl','python','pytest'):
        p = root / 'sentinels' / name
        p.write_text('#!/bin/sh\ntouch FORBIDDEN_COMMAND\nexit 99\n');p.chmod(0o755)
    return root

def invoke(project, script, args=(), code=0):
    env=dict(os.environ, STUB_EXIT=str(code), PATH=str(project/'sentinels')+':/usr/bin:/bin')
    env.pop('EXAM_TEST_SECRET',None)
    result=subprocess.run(['bash',str(project/'scripts/demo'/script),*args],cwd=project,env=env,text=True,capture_output=True)
    assert not (project/'ENV_WAS_EXECUTED').exists()
    assert not (project/'FORBIDDEN_COMMAND').exists()
    return result

@pytest.mark.parametrize('script',['run_exam_demo.sh','run_complete_demo.sh'])
@pytest.mark.parametrize('args',[[],['--all']])
def test_routes_only_to_isolated_runner(project,script,args):
    r=invoke(project,script,args)
    assert r.returncode==0
    data=json.loads((project/'invocation.json').read_text())
    assert data=={'args':['-B','scripts/testing/run_isolated_suite.py','scripts/testing/runtime_validation.py','-q'],'cwd':str(project),'secret_loaded':False}
    assert 'NOT_VALIDATED' in r.stdout and 'does not start' in r.stdout

@pytest.mark.parametrize('script',['run_exam_demo.sh','run_complete_demo.sh'])
@pytest.mark.parametrize('args',[['chip_01_good.json'],['--all','--force'],['--force']])
def test_unsupported_operations_do_not_launch(project,script,args):
    assert invoke(project,script,args).returncode==2
    assert not (project/'invocation.json').exists()

@pytest.mark.parametrize('script',['run_exam_demo.sh','run_complete_demo.sh'])
def test_help_is_read_only(project,script):
    assert invoke(project,script,['--help']).returncode==0
    assert not (project/'invocation.json').exists()

@pytest.mark.parametrize('script',['run_exam_demo.sh','run_complete_demo.sh'])
@pytest.mark.parametrize('code',[1,2,127])
def test_failure_exit_is_not_hidden(project,script,code):
    assert invoke(project,script,code=code).returncode==code

def test_missing_venv_does_not_install(project):
    (project/'venv/bin/python').unlink()
    r=invoke(project,'run_exam_demo.sh')
    assert r.returncode==2 and 'nothing was installed' in r.stderr
