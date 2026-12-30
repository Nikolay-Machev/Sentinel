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
