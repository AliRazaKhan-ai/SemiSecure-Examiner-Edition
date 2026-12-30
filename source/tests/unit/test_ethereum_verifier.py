"""Read-only verifier regressions with a disposable HTTP JSON-RPC fixture."""
import importlib.util
import json
import os
from pathlib import Path
import socket
import threading
import tempfile
import contextlib
import io
import sys
from types import SimpleNamespace
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SOURCE=Path(os.environ.get('PHASE21_SOURCE',str(Path(__file__).resolve().parents[2]/'blockchain/ethereum/deployment')))
spec=importlib.util.spec_from_file_location('verifier',SOURCE/'verify_contract.py')
module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)

class Verification(unittest.TestCase):
    def setUp(self):
        self.address='0x'+'12'*20
        self.config={'enabled':True,'contract_address':self.address,'chain_id':31337}
        self.deployment={'contract_address':self.address,'chain_id':31337}
        self.artifact={'deployedBytecode':{'object':'0x6000'},'methodIdentifiers':{'isAnchored(bytes32)':'12345678'}}
        self.answers={'eth_chainId':'0x7a69','eth_getCode':'0x6000','eth_call':'0x'+'00'*32}
        self.calls=[]
    def read(self,method,params):self.calls.append((method,params));return self.answers[method]
    def verify(self):return module.verify(self.config,self.deployment,self.artifact,self.read)
    def test_correct_code_chain_and_view_only(self):
        result=self.verify();self.assertEqual(result['status'],'COMPATIBLE')
        self.assertEqual([m for m,p in self.calls],['eth_chainId','eth_getCode','eth_call'])
        self.assertEqual(self.calls[1][1][0],self.address)
    def test_historical_address_mismatch_does_not_change_selection(self):
        self.deployment['contract_address']='0x'+'34'*20
        result=self.verify();self.assertTrue(result['compatible']);self.assertFalse(result['deployment_metadata_matches'])
        self.assertEqual(self.calls[1][1][0],self.address)
    def test_historical_chain_mismatch_reported(self):
        self.deployment['chain_id']=1;self.assertFalse(self.verify()['deployment_chain_matches'])
    def test_wrong_rpc_chain_refused_before_code_read(self):
        self.answers['eth_chainId']='0x1'
        with self.assertRaises(module.VerificationError):self.verify()
        self.assertEqual(len(self.calls),1)
    def test_missing_and_wrong_code_refused(self):
        for value in ['0x','0x6001','malformed']:
            self.answers['eth_getCode']=value
            with self.assertRaises(module.VerificationError):self.verify()
    def test_invalid_or_noncanonical_view_results_refused(self):
        for value in ['0x','0x0','0x'+'00'*31+'01','0x'+'00'*31+'02']:
            self.answers['eth_call']=value
            with self.assertRaises(module.VerificationError):self.verify()
    def test_bad_config_fails_before_rpc(self):
        self.config['contract_address']='not-an-address'
        with self.assertRaises(module.VerificationError):self.verify()
        self.assertEqual(self.calls,[])
    def test_refused_rpc(self):
        with socket.socket() as s:
            s.bind(('127.0.0.1',0));port=s.getsockname()[1]
            read=module.rpc_reader(f'http://127.0.0.1:{port}')
            with self.assertRaises(OSError):read('eth_chainId',[])
    def test_rpc_reader_rejects_writes_and_embedded_credentials(self):
        with self.assertRaises(module.VerificationError):module.rpc_reader('http://user:password@localhost')
        with self.assertRaises(module.VerificationError):module.rpc_reader('file:///tmp/data')
        with self.assertRaises(module.VerificationError):module.rpc_reader('http://127.0.0.1:1')('eth_sendRawTransaction',[])
    def main_code(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            for rel,value in [('deployment/deployment.json',self.deployment),('artifacts/HashAnchor.sol/HashAnchor.json',self.artifact)]:
                path=root/'blockchain/ethereum'/rel;path.parent.mkdir(parents=True,exist_ok=True);path.write_text(json.dumps(value))
            self.config['rpc_url']='http://127.0.0.1:1'
            modules={'dotenv':SimpleNamespace(load_dotenv=lambda *a,**kw:None),'app.config_loader':SimpleNamespace(load_platform_configuration=lambda root:SimpleNamespace(values={'blockchain':{'ethereum':self.config}}))}
            original=sys.path[:]
            try:
                with mock.patch.dict(sys.modules,modules),mock.patch.object(module,'ROOT',root),mock.patch.object(module,'rpc_reader',return_value=self.read),contextlib.redirect_stdout(io.StringIO()),contextlib.redirect_stderr(io.StringIO()):return module.main()
            finally:sys.path[:]=original
    def test_exit_zero_for_bounded_verified_alignment(self):self.assertEqual(self.main_code(),0)
    def test_exit_two_for_metadata_mismatch(self):
        self.deployment['contract_address']='0x'+'34'*20;self.assertEqual(self.main_code(),2)
    def test_exit_one_for_failed_code_check(self):
        self.answers['eth_getCode']='0x';self.assertEqual(self.main_code(),1)
    def test_real_http_rpc_success_and_provider_error(self):
        seen=[];answers=self.answers
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                request=json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                seen.append(request['method'])
                reply={'jsonrpc':'2.0','id':request['id'],'result':answers[request['method']]}
                if answers.get('error'):reply={'jsonrpc':'2.0','id':1,'error':{'code':-1,'message':'private provider detail'}}
                data=json.dumps(reply).encode();self.send_response(200);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler);worker=threading.Thread(target=server.serve_forever);worker.start()
        try:
            read=module.rpc_reader(f'http://127.0.0.1:{server.server_port}')
            self.assertTrue(module.verify(self.config,self.deployment,self.artifact,read)['compatible'])
            answers['error']=True
            with self.assertRaises(module.VerificationError) as raised:read('eth_chainId',[])
            self.assertNotIn('private provider detail',str(raised.exception))
            self.assertEqual(seen[:3],['eth_chainId','eth_getCode','eth_call'])
        finally:server.shutdown();server.server_close();worker.join()

if __name__=='__main__':unittest.main(verbosity=2)
