const {test}=require("node:test");
const assert=require("node:assert/strict");
const V=require("../sentinel/static/versions.js");
const make=(n)=>({name:"Policy "+n,rules:[],probes:[],agents:[],document_read:n%2?"review":"allow"});
const normalize=p=>p&&typeof p.name==="string"?p:null;
const same=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
const id=n=>"profile-"+n.toString(16).padStart(16,"0");
const comparison=(a,b,from,to)=>({current_profile:a,proposed_profile:b,current_id:id(from),proposed_id:id(to),proposed_consistent:true,
  summary:{restricted:1,relaxed:0,newly_allowed:0,manual_removed:0,previous_expectations_broken:0},evaluated_scopes:32});
const mem=()=>{let raw=null;return {getItem:()=>raw,setItem:(_,v)=>{raw=v;}}};
const append=(journal,n)=>V.append(journal,make(n),comparison(V.head(journal).profile,make(n),n-1,n),null,[],same);
test("capture initial or migrated profile without claiming verification",()=>{
  const j=V.first(make(1),true);assert.equal(V.head(j).source,"migration");assert.equal(V.head(j).profile_id,null);
  assert.deepEqual(V.parse(JSON.stringify(j),normalize),j);
});
test("append exact applied snapshot and preserve old snapshot",()=>{
  const first=V.first(make(1));const second=append(first,2);
  assert.equal(first.entries.length,1);assert.equal(V.head(second).version,2);assert.equal(V.head(second).parent,1);
  assert.equal(V.head(second).profile_id,id(2));assert.deepEqual(V.parse(JSON.stringify(second),normalize),second);
});
test("restore is a new version with an explicit parent and earlier source",()=>{
  const second=append(V.first(make(1)),2);
  const r=V.append(second,make(1),comparison(make(2),make(1),2,1),1,["Review restored access"],same);
  assert.equal(r.entries.length,3);assert.equal(V.head(r).version,3);assert.equal(V.head(r).parent,2);
  assert.equal(V.head(r).restored_from,1);assert.equal(V.head(r).source,"rollback");assert.deepEqual(V.head(r).profile,make(1));
  assert.deepEqual(V.parse(JSON.stringify(r),normalize),r);
});
test("no-op, mismatched comparison, wrong restore source and inconsistent preview",()=>{
  const j=append(V.first(make(1)),2);
  assert.equal(V.append(j,make(2),comparison(make(2),make(2),2,2),null,[],same),j);
  assert.throws(()=>V.append(j,make(3),comparison(make(1),make(3),1,3),null,[],same),/fresh comparison/);
  assert.throws(()=>V.append(j,make(3),comparison(make(2),make(3),2,3),1,[],same),/rollback target/);
  assert.throws(()=>V.append(j,make(3),{...comparison(make(2),make(3),2,3),proposed_consistent:false},null,[],same),/fresh comparison/);
});
test("pruning retains monotonic version numbers and bounded complete snapshots",()=>{
  let j=V.first(make(1));for(let n=2;n<=35;n++)j=append(j,n);
  assert.equal(j.entries.length,20);assert.equal(j.entries[0].version,16);assert.equal(V.head(j).version,35);
  assert.deepEqual(V.parse(JSON.stringify(j),normalize),j);
});
test("malformed journal or mismatched retained restore provenance is rejected",()=>{
  const j=append(V.first(make(1)),2);
  for(const raw of ["garbage",JSON.stringify({...j,schema:3}),JSON.stringify({...j,entries:[j.entries[0],{...j.entries[1],parent:0}]}),JSON.stringify({...j,entries:[j.entries[0],{...j.entries[1],profile:null}]})])assert.equal(V.parse(raw,normalize),null);
  const bad={...j.entries[1],version:3,parent:2,source:"rollback",restored_from:1,review:{...j.entries[1].review,current_id:id(2)},profile:make(3)};
  assert.equal(V.parse(JSON.stringify({schema:1,entries:[...j.entries,bad]}),normalize),null);
});
test("single journal write refuses stale state without overwriting",()=>{
  const storage=mem(),j=V.first(make(1));const raw=V.write(storage,null,j,normalize);
  const next=append(j,2);const written=V.write(storage,raw,next,normalize);
  assert.throws(()=>V.write(storage,raw,next,normalize),/another tab/);
  assert.equal(storage.getItem(),written);assert.equal(V.head(V.parse(written,normalize)).version,2);
});
test("failed storage write does not mutate old journal or claim persistence",()=>{
  const storage=mem(),j=V.first(make(1)),raw=V.write(storage,null,j,normalize);
  const next=append(j,2);
  assert.throws(()=>V.write({getItem:()=>raw,setItem(){throw new Error("Quota exceeded");}},raw,next,normalize),/Quota exceeded/);
  assert.equal(V.head(j).version,1);assert.equal(V.head(V.parse(raw,normalize)).version,1);
});

test("server synchronization retains old local snapshot without claiming an approval",()=>{
  const first=V.first({name:"Legacy"});
  const synced=V.sync(first,{name:"Server"},"profile-0123456789abcdef");
  assert.equal(synced.entries.length,2);
  assert.equal(V.head(synced).source,"sync");
  assert.equal(V.head(synced).review,null);
  assert.equal(synced.entries[0].profile.name,"Legacy");
  assert.deepEqual(V.parse(JSON.stringify(synced),p=>p),synced);
});
