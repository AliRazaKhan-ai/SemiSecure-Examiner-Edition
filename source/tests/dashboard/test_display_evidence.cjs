// Actual application JavaScript, minimal DOM; no service connections or live writes.
const fs=require('fs'),vm=require('vm'),path=require('path'),assert=require('assert');
const root=process.argv[2] || path.join(__dirname,'candidate');
const nodes=new Map();function element(){return {textContent:'',innerHTML:'',style:{},dataset:{},setAttribute(){},replaceChildren(...children){this.children=children;},classList:{contains(){return false;},add(){},remove(){},toggle(){}}};}
const c={window:{SemiSecure:{},addEventListener(){},setTimeout,clearTimeout},document:{body:{dataset:{}},addEventListener(){},createElement:element,getElementById(id){if(!nodes.has(id))nodes.set(id,element());return nodes.get(id);}},AbortController,fetch:async()=>{throw Error('No network in this test');}};
vm.createContext(c);
for(const name of ['api_client','risk_charts','scan_timeline','system_health','provenance','dashboard'])vm.runInContext(fs.readFileSync(path.join(root,'app/dashboard/static/js',name+'.js'),'utf8'),c,{filename:name+'.js'});
const a=c.window.SemiSecure,checks=[];
function test(name,run){run();checks.push(name);}
test('Recorded compliance hold and incoming digest failure remain separate',()=>{
 const messageNode=element(), timeline=new a.PipelineTimeline(null,{messageNode});
 const scan={status:'MANUAL_REVIEW',stopped_stage:'BLOCKCHAIN',stages:[
  {stage:'COMPLIANCE',status:'HOLD',result:{decision:{decision:'LICENSE_REQUIRED',demonstration_only:true,confidence:0.73}}},
  {stage:'BLOCKCHAIN',status:'FAILED',result:{incoming_provenance:{reason:'FABRIC_RECORD_DIGEST_MISMATCH'}}}]};
 a.scanView.renderCompliance(scan);timeline.update(scan);
 assert.equal(nodes.get('complianceOverall').textContent,'HOLD · DEMO: LICENSE_REQUIRED');
 assert.equal(nodes.get('complianceScore').textContent,'73.0%');
 assert(messageNode.textContent.includes('incoming provenance digest'));
 assert.notEqual(timeline.stageStates.get('DEPLOYMENT'),'passed');
 scan.stages[0].status='RUNNING';scan.stages[1].status='PASSED';
 a.scanView.renderCompliance(scan);timeline.update(scan);
 assert.equal(nodes.get('complianceOverall').textContent,'NO RECORDED DECISION');
 assert(!messageNode.textContent.includes('incoming provenance digest'));
});
const failedPUF={scan_id:'puf',status:'STOPPED',stopped_stage:'PUF_AUTHENTICATION',current_stage:'PUF_AUTHENTICATION',deployment_decision:'HOLD_FOR_RETEST_OR_REJECT',risk_score:0.99,confidence:0.99,hardware_security:{opentitan:{secure_boot:true,debug_locked:true,otp_integrity:true,rom_digest_valid:true}},stages:[{stage:'INGESTION',status:'PASSED',result:{event_type:'scan.accepted'}},{stage:'PUF_AUTHENTICATION',status:'FAILED',result:{passed:false,verification_source:'SIMULATION_FIXTURE_GATE'}}]};
test('Stopped PUF remains stopped even after stale started event',()=>{
 const scan=a.scanView.deriveScan(failedPUF);const t=new a.PipelineTimeline(null);t.update(scan,[{pipeline_stage:'PUF',event_type:'stage.started'}]);assert.equal(t.stageStates.get('PUF'),'failed');assert.equal(t.stageStates.get('OPENTITAN'),'waiting');assert(![...t.stageStates.values()].includes('active'));
 a.scanView.renderHardware(scan,[]);assert(!nodes.get('hardwareModules').innerHTML.includes('Verified'));assert(nodes.get('hardwareModules').innerHTML.includes('FIXTURE GATE'));
 a.scanView.renderAI(scan,[]);assert.equal(nodes.get('pytorchValue').textContent,'NOT RECORDED');assert.equal(nodes.get('modelIntegrityValue').textContent,'NOT VERIFIED');
});
test('No inferred pass from position or deployment approval',()=>{
 const t=new a.PipelineTimeline(null);for(const scan of [{status:'PROCESSING',current_stage:'COMPLIANCE',stages:[]},{status:'APPROVED',deployment_decision:'DEPLOY',stages:[]}]){t.update(scan);assert.equal([...t.stageStates.values()].filter(s=>s==='passed').length,0);}
});
test('Unknown and negative health strings never healthy',()=>{
 for(const status of ['disconnected','unavailable','not_ready','unreachable','pending','not connected','enabled','disabled'])assert.notEqual(a.healthStateClass(null,status),'healthy');
 assert.equal(a.healthStateClass(false,'available'),'unhealthy');assert.equal(a.healthStateClass(null,'available'),'healthy');
});
test('Missing measurements never become zeros or borrowed risk',()=>{
 for(const ai of [{},{tensorflow:{score:null},pytorch:{score:'0.8'},decision:{risk_score:null}},{tensorflow:{score:NaN},pytorch:{score:5}}]){
   a.scanView.renderAI({risk_score:99,confidence:1,stages:[{stage:'AI_ANALYSIS',status:'PASSED',result:ai}]},[]);assert.equal(nodes.get('tensorflowValue').textContent,'NOT RECORDED');assert.equal(nodes.get('pytorchValue').textContent,'NOT RECORDED');
 }
 const merged=a.scanView.mergeIntegratedRun({tensorflow_score:80,pytorch_score:90},failedPUF);assert.equal(merged.tensorflow_score,null);assert.equal(merged.pytorch_score,null);
});
test('Explicit model scores and evidence remain visible',()=>{
 const scan={stages:[{stage:'AI_ANALYSIS',status:'PASSED',result:{tensorflow:{score:0.2,integrity_hash:'a'.repeat(64)},pytorch:{score:0.3,integrity_hash:'b'.repeat(64)},decision:{risk_score:0.1}}}]};a.scanView.renderAI(scan,[]);assert.equal(nodes.get('tensorflowValue').textContent,'20.0%');assert.equal(nodes.get('pytorchValue').textContent,'30.0%');assert.equal(nodes.get('riskFusionValue').textContent,'10.0');assert.equal(nodes.get('modelIntegrityValue').textContent,'Hashes recorded');
});
test('Partial hardware does not pass all controls',()=>{
 const e=a.executionEvidence.controlEvidence({stages:[{stage:'HARDWARE_SECURITY',status:'FAILED',result:{service_output:{results:{opentitan:{passed:true},chipwhisperer:{passed:false}}}}}]});assert.equal(e.OPENTITAN.state,'passed');assert.equal(e.CHIPWHISPERER.state,'failed');assert.equal(e.YOSYS.state,'waiting');
});
test('Projection risk survives a conflicting integration stage and manual hold',()=>{
 const snapshot={...failedPUF,risk_score:0.99};
 const merged=a.scanView.mergeIntegratedRun(snapshot,{...failedPUF,stages:[{stage:'PUF_AUTHENTICATION',status:'FAILED',risk_score:0.6}]});
 const scan=a.scanView.deriveScan(merged);
 a.scanView.renderScanDetailSummary(scan);
 assert.equal(a.extractRisk(scan),99);assert.equal(nodes.get('scanDetailRisk').textContent,'99.0');
 assert.equal(a.extractRisk(a.scanView.deriveScan({status:'MANUAL_REVIEW'})),null);
 assert.equal(a.extractRisk({risk_score:0}),0);
});
test('Stopped scan shows declarations and no downstream measurements',()=>{
 const scan={...failedPUF,metadata:{compliance:{eccn:'EAR99'}},manufacturing:{chain_of_custody_complete:true},ai_classification:'CLEAN'};
 a.scanView.renderCompliance(scan);a.scanView.renderScanDetailSummary(scan);
 assert(nodes.get('complianceChecklist').innerHTML.includes('Declared input: EAR99'));
 assert(!nodes.get('complianceChecklist').innerHTML.includes('✓'));
 assert.equal(nodes.get('complianceScore').textContent,'NOT RECORDED');
 assert.equal(nodes.get('chainOfCustody').textContent,'Declared complete');
 assert.equal(nodes.get('scanAIClassification').textContent,'NOT RECORDED');
 assert.equal(nodes.get('scanComplianceConfidence').textContent,'NOT RECORDED');
});
test('Executed demo compliance and AI results remain visible',()=>{
 const scan={stages:[{stage:'COMPLIANCE',status:'PASSED',result:{decision:{decision:'APPROVED',demonstration_only:true,confidence:0.91},export_control:{ear:{status:'ECCN_REVIEWED'}}}},{stage:'AI_ANALYSIS',status:'PASSED',result:{classification:'CLEAN'}}]};
 a.scanView.renderCompliance(scan);a.scanView.renderScanDetailSummary(scan);
 assert.equal(nodes.get('complianceOverall').textContent,'DEMO: APPROVED');
 assert(nodes.get('complianceChecklist').innerHTML.includes('ECCN_REVIEWED'));
 assert.equal(nodes.get('scanComplianceConfidence').textContent,'91.0%');
 assert.equal(nodes.get('scanAIClassification').textContent,'CLEAN');
});
(async()=>{
 const gateway=(response)=>new a.ProvenanceController({blockchainStatus:async()=>{if(!response)throw Error('offline');return response;}});
 await gateway(null).updatePanel([]);assert.equal(nodes.get('fabricBadge').textContent,'UNKNOWN');
 await gateway({hyperledger_fabric:{enabled:false},ethereum_anchor:{enabled:true,connection_state:'disconnected'}}).updatePanel([]);
 assert.equal(nodes.get('fabricBadge').textContent,'DISABLED');
 assert.equal(nodes.get('ethereumBadge').textContent,'DISCONNECTED');assert(nodes.get('ethereumBadge').className.includes('rejected'));
 assert.equal(nodes.get('blockchainOverall').textContent,'UNAVAILABLE');
 checks.push('Unreachable, disabled and disconnected provenance remain distinct');

 const notReady={status:'not_ready',checks:[{name:'dependency_probe',healthy:false,status:'pending'}]};
 c.fetch=async()=>({ok:false,status:503,headers:{get:()=> 'application/json'},json:async()=>notReady});
 const client=new a.APIClient();let error;try{await client.readiness();}catch(e){error=e;}assert.equal(error.status,503);assert.equal(error.responseBody.status,'not_ready');checks.push('Structured HTTP503 preserved');
 let summary;const compact=element();const controller=new a.ServiceHealthController({systemStatus:async()=>({readiness:{status:'ready',checks:[]}}),liveness:async()=>({status:'alive'}),readiness:async()=>{throw error;},blockchainStatus:async()=>({})},{compactContainer:compact,onSummary:s=>summary=s});
 await controller.refresh();assert.equal(summary.ready.status,'not_ready');assert(compact.children[0].innerHTML.includes('Dependency Probe'));checks.push('Current readiness failure outranks stale system fallback and is prominent');
 console.log(JSON.stringify({passed:checks.length,checks}));
})().catch(e=>{console.error(e);process.exitCode=1;});
