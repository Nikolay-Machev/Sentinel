const test=require("node:test");
const assert=require("node:assert/strict");
const T=require("../sentinel/static/tour.js");
const profile=()=>({name:"Balanced",document_read:"allow",rules:[{name:"keep"}],agents:[
  {agent_id:"research-bot",enabled:true,restrictions:[{action:"list_issues",resource:"repo/demo",verdict:"review"}]},
  {agent_id:"sentinel-assessor",enabled:true,restrictions:[]}
]});
test("stage one exact restriction without changing unrelated controls or input",()=>{
  const p=profile(),prior=JSON.stringify(p),draft=T.restrict(p);
  assert.equal(JSON.stringify(p),prior);
  assert.deepEqual(draft.agents[0].restrictions.at(-1),{action:"read_document",resource:"docs/research-notes",verdict:"block"});
  draft.agents[0].restrictions.pop();
  assert.deepEqual(draft,p);
});
test("strengthen an existing review only, reject no-op or full registry",()=>{
  const p=profile();
  p.agents[0].restrictions.push({action:"read_document",resource:"docs/research-notes",verdict:"review"});
  const draft=T.restrict(p);
  assert.equal(draft.agents[0].restrictions.length,2);
  assert.equal(draft.agents[0].restrictions[1].verdict,"block");
  assert.equal(T.restrict(draft),null);
  p.agents[0].restrictions=Array.from({length:4},(_,i)=>({action:"other",resource:String(i),verdict:"review"}));
  assert.equal(T.restrict(p),null);
  assert.equal(T.restrict({agents:[]}),null);
});
test("only exact next approved revision in the same session qualifies",()=>{
  const target={state_id:"A",revision:1,profile:T.restrict(profile())};
  const active={...target,revision:2,approval_id:"receipt"};
  const equal=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  assert.equal(T.approved(target,active,equal),true);
  for(const invalid of [{state_id:"B"},{approval_id:null},{revision:3},{profile:profile()}])
    assert.equal(T.approved(target,{...active,...invalid},equal),false);
});
test("binding must match active revision, approval, baseline and profile",()=>{
  const active={revision:2,approval_id:"a",baseline_digest:"b",profile_id:"p"};
  const d={profile_id:"p",policy_binding:{source:"active",revision:2,approval_id:"a",baseline_digest:"b"}};
  assert.equal(T.bound(d,active),true);
  for(const change of [{source:"draft"},{revision:1},{approval_id:"different"},{baseline_digest:"different"}])
    assert.equal(T.bound({...d,policy_binding:{...d.policy_binding,...change}},active),false);
  assert.equal(T.bound({...d,profile_id:"other"},active),false);
});
test("actual synthetic execution and actual non-dispatch are required",()=>{
  const allow={verdict:"allow",mode:"enforced",executed:true,adapter_kind:"synthetic",execution_status:"succeeded"};
  const block={verdict:"block",mode:"simulation",executed:false,adapter_kind:null,execution_status:"not_attempted"};
  assert.equal(T.allowed(allow),true);
  assert.equal(T.blocked(block),true);
  for(const bad of [{mode:"simulation"},{executed:false},{adapter_kind:"sprites_connector"},{execution_status:"failed"},{unexpected_result_redacted:true}])
    assert.equal(T.allowed({...allow,...bad}),false);
  for(const bad of [{verdict:"review"},{executed:true},{adapter_kind:"unknown"},{execution_status:null},{unexpected_result_redacted:true}])
    assert.equal(T.blocked({...block,...bad}),false);
});

test("only the two public live skips are intentional, never other check outcomes",()=>{
  const repo={id:"repository",kind:"live",status:"skipped"};
  const branch={id:"branch",kind:"live",status:"skipped"};
  const report={environment:"public-demo",coverage:"partial",counts:{skipped:2,unavailable:0},checks:[repo,branch]};
  assert.deepEqual(T.publicCoverage(report),{omitted:2,expectedOnly:true});
  assert.equal(T.publicLiveSkip({...report,environment:"private"},repo),false);
  for(const change of [{id:"custom"},{kind:"simulation"},{status:"unavailable"},{status:"fail"}])
    assert.equal(T.publicLiveSkip(report,{...repo,...change}),false);
  assert.equal(T.publicCoverage({...report,counts:{skipped:3,unavailable:0}}).expectedOnly,false);
  assert.equal(T.publicCoverage({...report,counts:{skipped:2,unavailable:1}}).expectedOnly,false);
  assert.equal(T.publicCoverage({...report,simulation_stopped_early:true}).expectedOnly,false);
});
test("historical badge states the actual revision only for a completed comparison",()=>{
  const before={verdict:"allow",mode:"enforced",executed:true,adapter_kind:"synthetic",execution_status:"succeeded",policy_binding:{revision:1}};
  const denied={verdict:"block",executed:false,execution_status:"not_attempted",adapter_kind:null,policy_binding:{revision:1}};
  assert.equal(T.historicalLabel(before,denied),"Completed on revision 1");
  assert.equal(T.historicalLabel(before,{...denied,policy_binding:{revision:2}}),"Earlier comparison");
  assert.equal(T.historicalLabel(before,null),"Earlier comparison");
});
test("guided warning is specific but unrelated server warnings remain visible",()=>{
  const other="1 previously passing expectation(s) would no longer be met.";
  assert.equal(T.guidedWarning("Agent registration, lifecycle, metadata or exact resource restrictions would change."),"research-bot will lose access to the research notes.");
  assert.equal(T.guidedWarning(other),other);
});
test("connector metric represents historical evidence, never invented live reads",()=>{
  const evidence={verified_at:"2026-12-31T21:44:19.332609Z",main_protected:true};
  assert.notEqual(T.snapshotMetric(evidence).value,"—");
  assert.match(T.snapshotMetric(evidence).detail,/Main protected at snapshot · historical only/);
  assert.match(T.snapshotMetric({...evidence,main_protected:false}).detail,/Main needs review/);
  assert.match(T.snapshotMetric({...evidence,main_protected:null}).detail,/Main protection not checked/);
  assert.deepEqual(T.snapshotMetric(null),{value:"—",detail:"No historical snapshot available"});
  assert.equal(T.snapshotMetric({...evidence,verified_at:"invalid"}).value,"—");
});
