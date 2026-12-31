"use strict";

const $ = id => document.getElementById(id);
const state = {report: null, events: [], busy: false, refreshing: false, eventsLoaded: false, reportLoaded: false, publicDemo: false, sessionExpired: false, demoEvidence: null, impact: null, matrix:null, agentEditing:null, agentDraft:[], remediation:null,tour:{}};
const pages = {
  overview: ["SECURITY CONTROL PLANE", "Security overview", "Monitor agent activity, policy enforcement, and repository posture."],
  tour: ["GUIDED DEMO", "Experience Sentinel", "Observe real decisions, approve a scoped policy change, and verify the result."],
  assessment: ["ASSESSMENT", "Security assessment", "Inspect evidence, check outcomes, and recommended actions."],
  remediation: ["REMEDIATION", "Remediation", "Review specific, independently verified policy fixes and evidence-based follow-up actions."],
  agents: ["AGENT MANAGEMENT", "Agents & permissions", "Register identities, manage lifecycle, and inspect effective resource permissions."],
  settings: ["POLICY CONFIGURATION", "Verification & decision settings", "Customize the assessment criteria and restrict existing read permissions."],
  versions: ["POLICY HISTORY", "Policy history", "Compare applied configurations and restore previous versions after fresh verification."],
  policy: ["POLICY ENFORCEMENT", "Policy lab", "Evaluate fixed or custom tool-call scenarios using your configuration."],
  audit: ["ACTIVITY", "Audit log", "Review recorded decisions and distinguish simulations from enforced actions."]
};
const colors = {allow:"#42d8ab",block:"#fc7787",review:"#eab96c",other:"#8191ad"};
const tones = {allow:"good",block:"bad",review:"warn",pass:"good",fail:"bad",unavailable:"warn",skipped:"neutral",simulation:"info",enforced:"neutral"};
const labels = {pass:"Passed",review:"Review",fail:"Failed",unavailable:"Unavailable",skipped:"Skipped",allow:"Allow",block:"Block",simulation:"Simulation",enforced:"Enforced",other:"Other"};
const scenarios = new Set(["safe","issues","github","exfil","admin"]);
const permissionFields = [
  ["document_read","research-bot","Document read","docs/project-overview · docs/research-notes"],
  ["issue_read","research-bot","Synthetic issue listing","repo/demo"],
  ["github_read","research-bot","GitHub repository read","repo/sentinel"],
  ["assessor_repository","sentinel-assessor","Assessment repository read","repo/sentinel"],
  ["assessor_branch","sentinel-assessor","Assessment branch read","repo/sentinel/branches/main"]
];
const builtinAgents=[
  {agent_id:"research-bot",name:"Research assistant",team:"Research",purpose:"Read approved demo documents, issues and public repository metadata.",enabled:true,restrictions:[]},
  {agent_id:"sentinel-assessor",name:"Sentinel assessor",team:"Security",purpose:"Assess the public Sentinel repository and main branch protection.",enabled:true,restrictions:[]}
];
const agentLimit=8;
const matrixTargets=[
  {action:"read_document",resource:"docs/project-overview",label:"Project overview",grants:{"research-bot":"document_read"}},
  {action:"read_document",resource:"docs/research-notes",label:"Research notes",grants:{"research-bot":"document_read"}},
  {action:"list_issues",resource:"repo/demo",label:"Demo issues",grants:{"research-bot":"issue_read"}},
  {action:"read_repository",resource:"repo/sentinel",label:"Repository",grants:{"research-bot":"github_read","sentinel-assessor":"assessor_repository"}},
  {action:"read_branch",resource:"repo/sentinel/branches/main",label:"Main branch",grants:{"sentinel-assessor":"assessor_branch"}}
];
const isTrusted=id=>builtinAgents.some(a=>a.agent_id===id);
const defaults = {
  name:"Balanced",document_read:"allow",issue_read:"allow",github_read:"allow",assessor_repository:"allow",assessor_branch:"allow",
  inspect_repository:true,inspect_branch:true,unprotected_branch:"review",archived_repository:"review",rules:[],probes:[],agents:builtinAgents
};
const presets = {
  balanced: defaults,
  strict: {...defaults,name:"Strict review",document_read:"review",issue_read:"review",github_read:"review",
    unprotected_branch:"fail",archived_repository:"fail"},
  simulation: {...defaults,name:"Simulation only",document_read:"block",issue_read:"block",github_read:"block",
    assessor_repository:"block",assessor_branch:"block",inspect_repository:false,inspect_branch:false},
  policyReview:{...defaults,name:"Policy review example",issue_read:"block",rules:[
    {name:"Review document reads",agent:"research-bot",action:"read_document",resource:"docs/*",verdict:"review"},
    {name:"Allow research notes",agent:"research-bot",action:"read_document",resource:"docs/research-notes",verdict:"allow"},
    {name:"Unreachable repository request",agent:"research-bot",action:"read_repository",resource:"repo/synthetic-private",verdict:"allow"},
    {name:"Block issue access",agent:"research-bot",action:"list_issues",resource:"repo/demo",verdict:"block"}
  ]}
};
const profileKey = "sentinel.profile.v1";
const savedKey = "sentinel.saved-profiles.v2";
const MAX_ITEMS=10, MAX_SAVED=8;
const copy=p=>JSON.parse(JSON.stringify(p));
const verdicts=["allow","review","block"];
const editorFields={
  rules:[
    ["name","Rule name",60],["agent","Agent pattern",128],["action","Action pattern",128],
    ["resource","Resource pattern",250],["verdict","Decision",verdicts]
  ],
  probes:[
    ["name","Test name",60],["agent_id","Agent ID",128],["action","Action",128],
    ["resource","Resource",250],["destination","Destination (optional)",250],["expected","Expected verdict",verdicts]
  ]
};
function normalizeProfile(raw) {
  if (!raw || typeof raw!=="object" || Array.isArray(raw)) return null;
  const p={...copy(defaults),...raw};
  if (Object.keys(raw).some(k=>!Object.hasOwn(defaults,k))) return null;
  if (typeof p.name!=="string" || !p.name.trim() || p.name.length>60 ||
      !permissionFields.every(([k])=>verdicts.includes(p[k])) ||
      typeof p.inspect_repository!=="boolean" || typeof p.inspect_branch!=="boolean" ||
      (p.inspect_branch&&!p.inspect_repository) ||
      !["review","fail"].includes(p.unprotected_branch)||!["review","fail"].includes(p.archived_repository)) return null;
  for (const kind of ["rules","probes"]) {
    if (!Array.isArray(p[kind])||p[kind].length>MAX_ITEMS) return null;
    const fields=editorFields[kind];
    for (const item of p[kind]) {
      if (!item||typeof item!=="object"||Array.isArray(item)||Object.keys(item).some(k=>!fields.some(([field])=>field===k))) return null;
      for (const [key,,limit] of fields) {
        const v=item[key];
        if (Array.isArray(limit)) {if(!limit.includes(v))return null;}
        else if (key==="destination" && (v===null||v===undefined||v==="")) continue;
        else if(typeof v!=="string"||!v.trim()||v.length>limit) return null;
        if(kind==="rules"&&["agent","action","resource"].includes(key) && v.slice(0,-1).includes("*")) return null;
      }
    }
  }
  if(!Array.isArray(p.agents)||p.agents.length<2||p.agents.length>agentLimit)return null;
  const seen=new Set();
  for(const a of p.agents){
    if(!a||typeof a!=="object"||Array.isArray(a)||Object.keys(a).some(k=>!["agent_id","name","team","purpose","enabled","restrictions"].includes(k)))return null;
    if(typeof a.agent_id!=="string"||!/^[a-z0-9][a-z0-9-]{0,63}$/.test(a.agent_id)||seen.has(a.agent_id)||
      typeof a.name!=="string"||!a.name.trim()||a.name.length>60||
      typeof a.team!=="string"||a.team.length>60||typeof a.purpose!=="string"||a.purpose.length>200||
      typeof a.enabled!=="boolean"||!Array.isArray(a.restrictions)||a.restrictions.length>4)return null;
    seen.add(a.agent_id);const keys=new Set();
    for(const r of a.restrictions){
      if(!r||typeof r!=="object"||Object.keys(r).some(k=>!["action","resource","verdict"].includes(k)))return null;
      const t=matrixTargets.find(t=>t.action===r.action&&t.resource===r.resource),key=r.action+"|"+r.resource;
      if(!t||!Object.hasOwn(t.grants,a.agent_id)||!["review","block"].includes(r.verdict)||keys.has(key))return null;
      keys.add(key);
    }
  }
  if(!builtinAgents.every(a=>seen.has(a.agent_id)))return null;
  p.probes=p.probes.map(item=>({...item,destination:item.destination||null}));
  return p;
}
function readProfile() {
  try {return normalizeProfile(JSON.parse(localStorage.getItem(profileKey))) || copy(defaults);} catch {}
  return copy(defaults);
}
function readLibrary() {
  try {
    const raw=JSON.parse(localStorage.getItem(savedKey));
    if(Array.isArray(raw))return raw.map(normalizeProfile).filter(Boolean).slice(0,MAX_SAVED);
  } catch {}
  return [];
}
state.serverPolicy=null;
state.profile=readProfile();
state.library=readLibrary();
function canonical(v) {
  if(Array.isArray(v)) return v.map(canonical);
  if(v&&typeof v==="object")return Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])]));
  return v;
}
function sameProfile(a,b) {
  const left=normalizeProfile(a),right=normalizeProfile(b);
  return !!left&&!!right&&JSON.stringify(canonical(left))===JSON.stringify(canonical(right));
}
function initializeHistory(){
  state.history=null;state.historyToken=null;state.historyProblem="";state.historyConflict=false;
  state.versionComparison=null;state.restore=null;
  try{
    const raw=localStorage.getItem(SentinelVersions.KEY);
    if(raw!==null){
      const journal=SentinelVersions.parse(raw,normalizeProfile);
      if(!journal)throw new Error("Saved version history is invalid. It was not overwritten. Export the active fallback profile and review or clear site storage before starting a new journal.");
      state.history=journal;state.historyToken=raw;state.profile=copy(SentinelVersions.head(journal).profile);
    }else{
      let legacy=false;try{legacy=!!normalizeProfile(JSON.parse(localStorage.getItem(profileKey)));}catch{}
      state.history=SentinelVersions.first(state.profile,legacy);
      state.historyToken=SentinelVersions.write(localStorage,null,state.history,normalizeProfile);
    }
  }catch(e){
    state.historyProblem=e.message||"Browser storage is unavailable. Configuration apply is disabled.";
    if(!state.history)state.history=SentinelVersions.first(state.profile);
  }
}
initializeHistory();
function adoptServerPolicy(active){
  const profile=normalizeProfile(active.profile);
  if(!profile)throw new Error("Server policy could not be validated.");
  const previous=state.serverPolicy;
  state.serverPolicy=active;
  if(previous&&(previous.state_id!==active.state_id||previous.revision!==active.revision)){
    state.impact=null;state.restore=null;
  }
  if(!sameProfile(activeVersion().profile,profile)){
    try{
      if(!historyCurrent())throw new Error(state.historyProblem);
      const journal=SentinelVersions.sync(state.history,profile,active.profile_id);
      state.historyToken=SentinelVersions.write(localStorage,state.historyToken,journal,normalizeProfile);
      state.history=journal;state.versionComparison=null;
    }catch(e){state.historyProblem="Server policy is active, but local history could not be synchronized: "+e.message;}
  }
  if(!sameProfile(state.profile,profile)){
    state.profile=copy(profile);
    state.impact=null;state.restore=null;
    showProfileForm();invalidateRemediation("Server policy changed. Generate a fresh plan.");
  }
  renderImpact();renderRestore();renderVersions();renderAgents();
}
const activeVersion=()=>SentinelVersions.head(state.history);
const versionByNumber=n=>state.history.entries.find(e=>e.version===Number(n));
function historyWritable(){return !state.historyProblem&&!state.historyConflict;}
function historyCurrent(){
  if(!historyWritable())return false;
  try{
    if(localStorage.getItem(SentinelVersions.KEY)===state.historyToken)return true;
    state.historyConflict=true;
    state.historyProblem="Policy history changed in another tab. Reload the workspace before taking further actions.";
  }catch{
    state.historyProblem="Browser storage is unavailable. Configuration apply is disabled until reload.";
  }
  return false;
}
function versionDraftClear(){return sameProfile(getProfileForm(),state.profile)&&$("agent-form").hidden;}
function canRestoreVersion(e){
  return !!e&&historyWritable()&&!state.busy&&!state.refreshing&&versionDraftClear()&&
    e.version!==activeVersion().version&&!sameProfile(e.profile,state.profile);
}
function markHistoryConflict(){
  state.historyConflict=true;
  state.historyProblem="Policy history changed in another tab. Reload the workspace before taking further actions.";
  state.restore=null;state.impact=null;state.versionComparison=null;
  renderImpact();renderRestore();renderVersions();lockButtons();
  notice(state.historyProblem,"error");
}
function updateVersionControls(){
  const locked=state.busy||state.refreshing;
  $("versions-reload").hidden=historyWritable();
  $("versions-export").disabled=locked||!state.history;
  $("versions-from").disabled=locked||state.history.entries.length<2;
  $("versions-to").disabled=locked||state.history.entries.length<2;
  $("versions-compare").disabled=locked||state.history.entries.length<2||$("versions-from").value===$("versions-to").value;
  $("versions-compare-export").disabled=locked||!state.versionComparison;
  for(const b of $("versions-rows").querySelectorAll("[data-restore-version]"))
    b.disabled=!canRestoreVersion(versionByNumber(b.dataset.restoreVersion));
  for(const b of $("versions-rows").querySelectorAll("button:not([data-restore-version])"))b.disabled=locked;
  $("versions-note").textContent=state.historyProblem||
    (!versionDraftClear()?"An unapplied draft is open. Apply or discard it in Configuration before staging a restore.":"History is local to this browser. Keep exported snapshots if you need more than "+SentinelVersions.LIMIT+" versions.");
  $("restore-confirm").disabled=locked||!historyWritable()||!state.impact?.restoreReview?.ready;
}
function renderVersions(){
  const journal=state.history,head=activeVersion(),list=journal.entries;
  $("versions-active").textContent=state.serverPolicy?"Server r"+state.serverPolicy.revision+" · "+state.profile.name+" active":"Awaiting server policy";
  $("config-version").textContent="v"+head.version+" · "+list.length+" retained version(s)"+(historyWritable()?"":" · history unavailable for writes");
  setPill("versions-status",historyWritable()?"info":"bad",historyWritable()?"Browser-local journal":"Read-only history");
  const metrics=$("versions-metrics");metrics.replaceChildren();
  for(const [label,value,tone] of [["Active version","v"+head.version,"good"],["Retained versions",list.length+" / "+SentinelVersions.LIMIT,""],["Recorded rollbacks",list.filter(e=>e.source==="rollback").length,""],["Older versions pruned",list[0].version-1,""]]){
    const item=el("div",undefined,"adaptive-stat");item.append(el("span",label),el("strong",String(value),tone));metrics.append(item);
  }
  const body=$("versions-rows");body.replaceChildren();
  for(const e of [...list].reverse()){
    const row=el("tr"),version=el("td"),profile=el("td"),source=el("td"),changes=el("td"),actions=el("td");
    version.append(el("strong","v"+e.version),el("small",new Date(e.at).toLocaleString()));
    if(e.version===head.version&&state.serverPolicy&&sameProfile(e.profile,state.profile))version.append(pill("good","Active"));
    profile.append(el("strong",e.profile.name),el("small",e.profile_id??"Initial snapshot · not yet compared"),
      el("small",e.profile.rules.length+" rules · "+e.profile.probes.length+" tests · "+e.profile.agents.length+" agents"));
    source.append(pill(e.source==="rollback"?"warn":"neutral",e.source==="rollback"?"Restored v"+e.restored_from:e.source==="migration"?"Migrated":e.source==="initial"?"Initial":e.source==="sync"?"Server sync":"Applied"));
    if(e.parent!==null)source.append(el("small","Parent v"+e.parent+(versionByNumber(e.parent)?"":" (pruned)")));
    if(e.source==="rollback"&&!versionByNumber(e.restored_from))source.append(el("small","Restore source pruned"));
    if(e.review){
      const line=el("div",undefined,"version-changes");
      line.append(pill(e.review.restricted?"good":"neutral",e.review.restricted+" restricted"),pill(e.review.relaxed?"warn":"neutral",e.review.relaxed+" relaxed"));
      if(e.review.previous_expectations_broken)line.append(pill("warn",e.review.previous_expectations_broken+" prior tests affected"));
      if(e.review.manual_removed)line.append(pill("warn",e.review.manual_removed+" tests removed"));
      changes.append(line,el("small",e.review.evaluated_scopes+" simulated scopes"));
    }else changes.append(el("small","Captured locally; no historical comparison claimed."));
    const wrap=el("div",undefined,"compact-actions");
    const view=evidenceButton("Policy version "+e.version,e);view.textContent="View snapshot";wrap.append(view);
    if(e.version!==head.version&&!sameProfile(e.profile,state.profile)){
      const restore=el("button","Stage restore","secondary small");restore.type="button";restore.dataset.restoreVersion=String(e.version);
      restore.addEventListener("click",()=>stageRestore(e.version));wrap.append(restore);
    }
    actions.append(wrap);row.append(version,profile,source,changes,actions);body.append(row);
  }
  for(const [key,defaultVersion] of [["from",list.length>1?list.at(-2).version:head.version],["to",head.version]]){
    const select=$("versions-"+key),old=Number(select.value);select.replaceChildren();
    for(const e of [...list].reverse()){const o=el("option","v"+e.version+" · "+e.profile.name+(e.version===head.version?" (active)":""));o.value=String(e.version);select.append(o);}
    select.value=String(versionByNumber(old)?old:defaultVersion);
    if(!state.versionComparison&&key==="to"&&head.version===Number($("versions-from").value)&&list.length>1)select.value=String(list[0].version);
  }
  renderVersionComparison();updateVersionControls();
}
function comparisonMetrics(container,r){
  const s=r.summary;container.replaceChildren();
  for(const [label,value,tone] of [["Restricted grants",s.restricted,s.restricted?"good":""],["Relaxed grants",s.relaxed,s.relaxed?"warn":""],
    ["Newly allowed reads",s.newly_allowed,s.newly_allowed?"warn":""],["To boundary denials",s.proposed_boundaries_blocked+" / "+s.boundary_cases,r.proposed_consistent?"good":"bad"]]){
    const item=el("div",undefined,"adaptive-stat");item.append(el("span",label),el("strong",String(value),tone));container.append(item);
  }
}
function renderVersionComparison(){
  const v=state.versionComparison;
  $("versions-comparison").hidden=!v;
  if(!v){
    setPill("versions-compare-status","neutral","Not compared");
    $("versions-compare-note").textContent="Select two versions to inspect differences.";
    return;
  }
  const r=v.report,s=r.summary;
  const consistent=r.proposed_consistent&&r.current_matrix.consistent&&!s.current_mismatches&&s.current_boundaries_blocked===s.boundary_cases;
  setPill("versions-compare-status",consistent?"good":"bad",consistent?"Compared":"Verification mismatch");
  $("versions-compare-note").textContent="v"+v.from+" → v"+v.to+" · "+r.evaluated_scopes+" simulated scopes · no tool execution, live verification or policy edits.";
  comparisonMetrics($("versions-compare-metrics"),r);
  const warns=$("versions-compare-warnings");warns.replaceChildren();
  if(!consistent)warns.append(el("div","One or both versions disagree with today's independent specification.","finding fail"));
  if(s.relaxed)warns.append(el("div",s.relaxed+" grants become less restrictive in the To version.","finding review"));
  if(s.previous_expectations_broken||s.manual_removed)warns.append(el("div",s.previous_expectations_broken+" prior test expectations would no longer be met; "+s.manual_removed+" tests are removed.","finding review"));
  $("versions-grants").replaceChildren(...r.grants.map(impactRow));
  const diff=$("versions-diff");diff.replaceChildren();
  const names={name:"Profile name",...Object.fromEntries(permissionFields.map(f=>[f[0],f[2]])),...verificationLabels,rules:"Ordered rules",probes:"Custom verification tests",agents:"Agent registry and restrictions"};
  for(const k of Object.keys(r.current_profile)){
    const a=r.current_profile[k],b=r.proposed_profile[k];
    if(JSON.stringify(canonical(a))===JSON.stringify(canonical(b)))continue;
    const item=el("div",undefined,"version-diff-item"),grid=el("div",undefined,"version-diff-values");
    item.append(el("h4",names[k]||k));for(const [label,val] of [["From",a],["To",b]]){
      const side=el("div");side.append(el("span",label,"caption-text"),el("pre",JSON.stringify(val,null,2)));grid.append(side);
    }item.append(grid);diff.append(item);
  }
  if(!diff.children.length)diff.append(el("p","No configuration differences.","empty"));
}
async function compareVersions(){
  if(state.busy||state.refreshing)return;
  const from=versionByNumber($("versions-from").value),to=versionByNumber($("versions-to").value);
  if(!from||!to||from.version===to.version)return;
  state.versionComparison=null;renderVersionComparison();state.busy=true;lockButtons();
  setPill("versions-compare-status","info","Comparing…");
  try{
    const report=await request("/policy/impact",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({current:from.profile,proposed:to.profile})});
    if(!sameProfile(report.current_profile,from.profile)||!sameProfile(report.proposed_profile,to.profile))throw new Error("Snapshot comparison did not match the retained profiles.");
    state.versionComparison={from:from.version,to:to.version,report};renderVersionComparison();
  }catch(e){setPill("versions-compare-status","bad","Comparison failed");$("versions-compare-note").textContent=e.message;}
  finally{state.busy=false;lockButtons();}
}
function renderRestore(){
  const restore=state.restore,review=state.impact?.restoreReview;
  $("restore-panel").hidden=!restore;
  $("restore-confirm-row").hidden=!restore||!review?.ready||!freshImpact();
  $("profile-save").textContent=restore?"Restore as new version":"Apply configuration";
  if(!restore){$("restore-confirm").checked=false;return;}
  $("restore-target").textContent="v"+activeVersion().version+" → snapshot v"+restore.version+" · "+restore.profile.name;
  setPill("restore-status",review?(review.ready?"warn":"bad"):"neutral",review?(review.ready?"Review & confirm":"Restore blocked"):"Not verified");
  $("restore-note").textContent=review?
    (review.ready?"The exact historical profile passed the bounded comparison. Confirm the impact before creating a new version.":"The restore cannot be applied. Investigate the verification failure or select another version."):
    "A fresh comparison is required. An older verified profile is not automatically safe today.";
  const alerts=$("restore-alerts");alerts.replaceChildren();
  for(const text of review?.blockers??[])alerts.append(el("div",text,"finding fail"));
  for(const text of review?.warnings??[])alerts.append(el("div",text,"finding review"));
  if(review?.ready&&!review.warnings.length)alerts.append(el("p","No rollback-specific warnings from the bounded comparison. Review the complete impact report above.","footnote"));
}
function cancelRestoreIfEdited(){
  if(!state.restore||sameProfile(state.restore.profile,getProfileForm()))return;
  state.restore=null;state.impact=null;$("restore-confirm").checked=false;$("approval-confirm").checked=false;renderRestore();renderImpact();
  $("profile-status").textContent="Historical draft was edited. Restore canceled; preview as a new configuration.";
}
async function stageRestore(version){
  const e=versionByNumber(version);
  if(!canRestoreVersion(e)||!historyCurrent()){renderVersions();lockButtons();return;}
  loadDraft(e.profile);state.restore={version:e.version,profile:copy(e.profile),base:activeVersion().version};
  $("restore-confirm").checked=false;renderRestore();
  location.hash="#settings";
  await previewImpact(getProfileForm());
}
for(const field of ["from","to"]) $("versions-"+field).addEventListener("change",()=>{state.versionComparison=null;renderVersionComparison();lockButtons();});
$("versions-compare").addEventListener("click",compareVersions);
$("versions-export").addEventListener("click",()=>downloadJSON(state.history,"sentinel-policy-history.json"));
$("versions-compare-export").addEventListener("click",()=>{if(state.versionComparison)downloadJSON(state.versionComparison,"sentinel-version-comparison.json");});
$("versions-reload").addEventListener("click",()=>location.reload());
$("restore-confirm").addEventListener("change",lockButtons);
$("approval-confirm").addEventListener("change",lockButtons);
$("restore-cancel").addEventListener("click",()=>loadDraft(state.profile));
window.addEventListener("storage",e=>{if((e.key===SentinelVersions.KEY||e.key===null)&&e.newValue!==state.historyToken)markHistoryConflict();});

function matches(value,pattern) {return pattern.endsWith("*")?value.startsWith(pattern.slice(0,-1)):value===pattern;}
function expectedScenario(field,action,resource) {
  const rule=state.profile.rules.find(r=>matches("research-bot",r.agent)&&matches(action,r.action)&&matches(resource,r.resource));
  return localAgentVerdict(state.profile,"research-bot",action,resource,field,rule);

}
function summaryProfile() {
  const checks=Number(state.profile.inspect_repository)+Number(state.profile.inspect_branch);
  $("active-profile-summary").textContent=state.profile.name+" · "+checks+"/2 live checks configured"+(state.publicDemo?" (disabled for visitors)":"")+" · "+state.profile.rules.length+" custom rules · "+state.profile.probes.length+" custom tests";
  $("profile-current").textContent=state.profile.name+" active";
  for (const [id,key,action,resource] of [
    ["safe","document_read","read_document","docs/research-notes"],
    ["issues","issue_read","list_issues","repo/demo"],
    ["github","github_read","read_repository","repo/sentinel"]]) {
    const verdict=expectedScenario(key,action,resource);
    setPill("expected-"+id,verdict,"Expected "+verdict);
  }
}
function buildPermissionRows() {
  const tbody=$("permission-rows");
  for (const [key,agent,name,resource] of permissionFields) {
    const row=el("tr");
    const perm=el("td");perm.append(el("strong",name),el("small",resource));
    const select=el("select");
    select.id="permission-"+key; select.setAttribute("aria-label",agent+" "+name+" verdict");
    for (const v of verdicts) {
      const opt=el("option",labels[v]);opt.value=v;select.append(opt);
    }
    const control=el("td");control.append(select);
    row.append(el("td",agent),perm,control);tbody.append(row);
  }
}
function editorContainer(kind){return $(kind==="rules"?"rule-editor":"verification-editor");}
function readEditor(kind) {
  return [...editorContainer(kind).querySelectorAll(".editor-item")].map(row=>{
    const item={};
    for (const input of row.querySelectorAll("[data-field]")) {
      item[input.dataset.field]=input.value.trim();
      if(input.dataset.field==="destination"&&!item.destination)item.destination=null;
    }
    return item;
  });
}
function editorAction(kind,index,action) {
  const values=readEditor(kind);
  if(action==="remove")values.splice(index,1);
  if(action==="up"&&index>0)[values[index-1],values[index]]=[values[index],values[index-1]];
  if(action==="down"&&index<values.length-1)[values[index],values[index+1]]=[values[index+1],values[index]];
  drawEditor(kind,values);configChanged();
}
function drawEditor(kind,values) {
  const container=editorContainer(kind);container.replaceChildren();
  if(!values.length)container.append(el("p",kind==="rules"?"No custom rules. The fallback permissions apply.":"No custom tests. The built-in verification suite still runs.","empty"));
  values.forEach((item,index)=>{
    const card=el("div",undefined,"editor-item");
    const header=el("div",undefined,"editor-head");
    const controls=el("div",undefined,"compact-actions");
    for(const [action,title] of [["up","↑ Move up"],["down","↓ Move down"],["remove","Remove"]]) {
      const b=el("button",title,"secondary "+(action==="remove"?"remove-item":""));
      b.type="button";b.dataset.editorAction=action;
      b.dataset.edge=String((action==="up"&&index===0)||(action==="down"&&index===values.length-1));
      b.addEventListener("click",()=>editorAction(kind,index,action));controls.append(b);
    }
    header.append(el("strong",(kind==="rules"?"Rule ":"Test ")+(index+1)),controls);
    const grid=el("div",undefined,"editor-fields");
    for (const [key,title,limit] of editorFields[kind]) {
      const label=el("label",undefined,"setting-field");label.append(el("span",title));
      const input=el(Array.isArray(limit)?"select":"input");
      if(Array.isArray(limit))for(const v of limit){const option=el("option",labels[v]);option.value=v;input.append(option);}
      else {input.maxLength=limit;input.required=key!=="destination";}
      input.dataset.field=key;
      input.value=item[key]??"";
      label.append(input);grid.append(label);
    }
    card.append(header,grid);container.append(card);
  });
  $(kind==="rules"?"rule-count":"probe-count").textContent=values.length+" / "+MAX_ITEMS+(kind==="rules"?" rules":" tests");
}
function addEditor(kind) {
  const values=readEditor(kind);
  if(values.length>=MAX_ITEMS)return;
  values.push(kind==="rules"?{name:"Review research notes",agent:"research-bot",action:"read_document",resource:"docs/research-notes",verdict:"review"}:
    {name:"Unknown tool denied",agent_id:"research-bot",action:"unknown_tool",resource:"docs/research-notes",destination:null,expected:"block"});
  drawEditor(kind,values);configChanged();
}
function remediationFresh(){
  return !!state.remediation&&sameProfile(state.remediation.plan.source_profile,state.profile);
}
function canStageRemediation(){
  return historyWritable()&&remediationFresh()&&sameProfile(getProfileForm(),state.profile)&&$("agent-form").hidden&&!state.busy&&!state.refreshing;
}
function updateRemediationControls(){
  const locked=state.busy||state.refreshing;
  $("remediation-generate").disabled=locked;
  $("remediation-export").disabled=locked||!remediationFresh();
  const canStage=canStageRemediation();
  for(const b of document.querySelectorAll("[data-remediation-stage]"))b.disabled=!canStage;
  $("remediation-stage-note").textContent=remediationFresh()&&!sameProfile(getProfileForm(),state.profile)?
    "Another draft is open. Apply or discard that draft before staging a recommendation.":
    !$("agent-form").hidden?"Finish or cancel the agent editor before staging a recommendation.":
    "Each fix is an independent alternative. Stage and review one at a time.";
  for(const b of document.querySelectorAll("#remediation-cards button:not([data-remediation-stage])"))b.disabled=locked;
}
function invalidateRemediation(reason){
  if(!state.remediation)return;
  state.remediation=null;
  renderRemediation();
  $("remediation-context").textContent=reason;
}
const remediationCategory={policy:"Policy cleanup",verification:"Verification intent","least-privilege":"Optional least privilege",repository:"Repository follow-up",engine:"Engine integrity"};
const remediationStatus={ready:["good","Ready to stage"],held:["bad","Held"],manual:["info","Manual review"]};
function renderRemediationCard(rec){
  const card=el("article",undefined,"panel remediation-card");card.dataset.recommendationId=rec.id;
  const header=el("div",undefined,"panel-header"),title=el("div"),badges=el("div",undefined,"status-group");
  title.append(el("h2",rec.title),el("p",remediationCategory[rec.category]||rec.category));
  badges.append(pill(rec.priority==="high"?"bad":rec.priority==="medium"?"warn":"neutral",rec.priority.charAt(0).toUpperCase()+rec.priority.slice(1)+" priority"));
  const [tone,label]=remediationStatus[rec.status]??["neutral",rec.status];badges.append(pill(tone,label));
  header.append(title,badges);card.append(header);
  const body=el("div",undefined,"config-body");body.append(el("p",rec.detail,"guidance"),el("p",rec.change.target,"remediation-patch-heading"));
  if(rec.change.operation!=="manual"){
    const patch=el("div",undefined,"remediation-change");
    for(const [heading,values] of [["Current",rec.change.before],["Proposed",rec.change.after]]){
      const side=el("div");side.append(el("h3",heading));for(const v of values)side.append(el("p",v));patch.append(side);
    }
    body.append(patch);
  }
  if(rec.impact){
    const i=rec.impact,stats=el("div",undefined,"remediation-impact");
    stats.append(pill(i.relaxed?"bad":"good",i.relaxed+" relaxed"),pill(i.restricted?"warn":"neutral",i.restricted+" restricted"),
      pill(i.proposed_boundaries_blocked===i.boundary_cases?"good":"bad",i.proposed_boundaries_blocked+"/"+i.boundary_cases+" boundary denials"),
      pill(i.prior_expectations_broken?"bad":"good",i.prior_expectations_broken+" passing tests broken"));
    if(i.manual_improvements)stats.append(pill("good",i.manual_improvements+" test(s) repaired"));
    body.append(stats,el("p",i.evaluated_scopes+" exact/sample proposals · "+i.rule_count_before+" → "+i.rule_count_after+" custom rules · "+(i.raw_rule_verdicts_preserved?"Underlying rule verdicts preserved":"Underlying rule verdicts changed"),"footnote"));
    if(i.improved_tests.length)body.append(el("p","Predicted repairs: "+i.improved_tests.join(" · "),"guidance"));
    if(i.regressed_tests.length)body.append(el("p","Affected expectations: "+i.regressed_tests.join(" · "),"guidance"));
    const rows=i.grant_changes.filter(g=>g.change!=="unchanged");
    if(rows.length){
      const table=el("table"),head=el("thead"),row=el("tr");
      for(const h of ["Affected permission","Current","Proposed"])row.append(el("th",h));head.append(row);table.append(head);
      const tbody=el("tbody");for(const g of rows){
        const tr=el("tr"),a=el("td"),b=el("td"),c=el("td");
        a.append(el("strong",g.scope.agent_id),el("small",g.scope.action+" · "+g.scope.resource));b.append(pill(g.current.verdict));c.append(pill(g.proposed.verdict));
        tr.append(a,b,c);tbody.append(tr);
      }table.append(tbody);
      const wrap=el("div",undefined,"table-scroll");wrap.append(table);body.append(wrap);
    }else body.append(el("p","No effective trusted grant verdict would change.","footnote"));
  }
  if(rec.blockers.length){
    const warning=el("div",undefined,"finding fail");
    warning.append(el("strong","Not stageable"));for(const reason of rec.blockers)warning.append(el("p",reason));body.append(warning);
  }
  body.append(el("p",rec.guidance,"recommendation"));
  const actions=el("div",undefined,"compact-actions");
  if(rec.status==="ready"&&rec.proposed_profile){
    const button=el("button","Stage & preview impact →","primary");button.type="button";button.dataset.remediationStage=rec.id;
    button.addEventListener("click",()=>stageRemediation(rec.id));actions.append(button);
  }
  actions.append(evidenceButton("Remediation evidence: "+rec.title,rec));body.append(actions);card.append(body);
  return card;
}
function renderRemediation(){
  $("remediation-profile").textContent=state.profile.name+" active · proposals cannot change this profile automatically";
  const results=$("remediation-cards"),metrics=$("remediation-metrics"),budget=$("remediation-budget");
  results.replaceChildren();metrics.replaceChildren();
  if(!remediationFresh()){
    setPill("remediation-status","neutral","Not generated");metrics.hidden=true;budget.hidden=true;
    $("remediation-context").textContent="On demand · no connector calls or tool execution. Repository guidance uses saved evidence, when available.";
    const panel=el("article",undefined,"panel");panel.append(el("p","Generate a plan to inspect candidate corrections and manual follow-ups.","empty"));results.append(panel);
    updateRemediationControls();return;
  }
  const plan=state.remediation.plan;
  setPill("remediation-status",!plan.current_consistent||plan.blocked_by_assessment?"bad":"good",
    !plan.current_consistent||plan.blocked_by_assessment?"Verification blocked":"Plan generated");
  const source=plan.assessment_status==="matching"?"Matching saved assessment":plan.assessment_status==="stale"?"Saved assessment is from a different or unbound policy revision":"No saved assessment";
  const repo=plan.repository_evidence==="none"?"No verified repository evidence":
    (plan.repository_evidence==="public-snapshot"?"Historical public snapshot":"Historical matching assessment")+": "+date(plan.repository_verified_at);
  $("remediation-context").textContent=source+" · "+repo+" · simulations only";
  metrics.hidden=false;
  for(const [label,value,tone] of [["Ready to stage",plan.ready,"good"],["Held",plan.held,plan.held?"bad":""],["Manual follow-ups",plan.manual,""],["Tested candidates",plan.tested_candidates+" / "+plan.candidate_limit,""]]){
    const item=el("div",undefined,"adaptive-stat");item.append(el("span",label),el("strong",String(value),tone));metrics.append(item);
  }
  budget.hidden=false;budget.textContent=plan.evaluated_decisions+" / "+plan.decision_limit+" bounded policy evaluations · "+
    (plan.omitted_candidates?plan.omitted_candidates+" candidate(s) not tested this run · ":"")+
    (plan.omitted_advisories?plan.omitted_advisories+" advisory item(s) omitted · ":"")+
    "Only the current finite delegation and sampled boundaries are verified; no tool or live check was executed.";
  if(!plan.recommendations.length){
    const panel=el("article",undefined,"panel");panel.append(el("p","No remediation candidates identified for the current bounded policy and available evidence.","empty"));results.append(panel);
  }
  for(const rec of plan.recommendations)results.append(renderRemediationCard(rec));
  updateRemediationControls();
}
async function generateRemediation(){
  if(state.busy||state.refreshing)return;
  const current=copy(state.profile);
  state.remediation=null;renderRemediation();state.busy=true;lockButtons();
  setPill("remediation-status","info","Generating…");$("remediation-context").textContent="Testing bounded candidate changes against the active policy.";
  try{
    const plan=await request("/policy/remediate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(current)});
    if(!sameProfile(plan.source_profile,current)||!sameProfile(current,state.profile))throw new Error("Active profile changed. Generate another plan.");
    state.remediation={plan};renderRemediation();
  }catch(e){state.remediation=null;renderRemediation();setPill("remediation-status","bad","Generation failed");$("remediation-context").textContent=e.message;}
  finally{state.busy=false;lockButtons();}
}
async function stageRemediation(id){
  if(!canStageRemediation())return;
  const rec=state.remediation.plan.recommendations.find(r=>r.id===id);
  if(!rec||rec.status!=="ready"||!rec.proposed_profile||!rec.proposed_id)return;
  // Do not merge candidate changes or overwrite an unrelated draft. The
  // existing impact endpoint revalidates the exact candidate with the active
  // profile; applying it still requires a separate explicit click.
  loadDraft(rec.proposed_profile);
  location.hash="#settings";
  await previewImpact(getProfileForm());
}

function localAgentVerdict(profile,id,action,resource,field,rule){
  const a=profile.agents.find(a=>a.agent_id===id);
  if(!field||!a||!a.enabled)return "block";
  const selected=(rule??profile.rules.find(r=>matches(id,r.agent)&&matches(action,r.action)&&matches(resource,r.resource)))?.verdict??profile[field];
  const limit=a.restrictions.find(r=>r.action===action&&r.resource===resource)?.verdict;
  return selected==="block"||limit==="block"?"block":selected==="review"||limit==="review"?"review":"allow";
}
function verifiedMatrix(){
  const p=getProfileForm();
  if(state.matrix&&sameProfile(state.matrix.profile,p))return state.matrix.report;
  const report=state.impact?.report;
  if(report?.proposed_matrix&&sameProfile(report.proposed_profile,p))return report.proposed_matrix;
  return null;
}
function localMatrix(profile){
  return profile.agents.map(a=>({agent:a,trust:isTrusted(a.agent_id)?"trusted-demo":"registered-only",cells:matrixTargets.map(t=>{
    const field=Object.hasOwn(t.grants,a.agent_id)?t.grants[a.agent_id]:null;
    return {target:t,delegated:!!field,restriction:a.restrictions.find(r=>r.action===t.action&&r.resource===t.resource)?.verdict??"inherit",
      verdict:localAgentVerdict(profile,a.agent_id,t.action,t.resource,field)};
  })}));
}
function agentChanged(message){
  state.matrix=null;
  configChanged();
  $("agent-status").textContent=message||"Draft updated. Review policy impact before applying.";
}
function closeAgentEditor(){
  state.agentEditing=null;
  $("agent-form").hidden=true;
  $("agent-form").reset();
  $("agent-editor-error").textContent="";
}
function openAgentEditor(id){
  if(state.busy||state.refreshing)return;
  const a=id?state.agentDraft.find(a=>a.agent_id===id):null;
  if(!a&&state.agentDraft.length>=agentLimit)return;
  state.agentEditing=a?.agent_id??null;
  $("agent-editor-title").textContent=a?"Edit "+a.name:"Register agent";
  $("agent-id").value=a?.agent_id??"";
  $("agent-name").value=a?.name??"";
  $("agent-team").value=a?.team??"";
  $("agent-purpose").value=a?.purpose??"";
  $("agent-enabled").checked=a?.enabled??true;
  $("agent-editor-error").textContent="";
  $("agent-form").hidden=false;lockButtons();
  $(a?"agent-name":"agent-id").focus();
}
function saveAgentEditor(event){
  event.preventDefault();
  if(state.busy||state.refreshing)return;
  const old=state.agentDraft.find(a=>a.agent_id===state.agentEditing);
  const a={agent_id:old?.agent_id??$("agent-id").value.trim(),name:$("agent-name").value.trim(),
    team:$("agent-team").value.trim(),purpose:$("agent-purpose").value.trim(),enabled:$("agent-enabled").checked,
    restrictions:copy(old?.restrictions??[])};
  if(!/^[a-z0-9][a-z0-9-]{0,63}$/.test(a.agent_id)||!a.name){
    $("agent-editor-error").textContent="Enter a lowercase agent ID and a display name.";return;
  }
  if(!old&&(state.agentDraft.some(x=>x.agent_id===a.agent_id)||state.agentDraft.length>=agentLimit)){
    $("agent-editor-error").textContent="Agent ID already exists or registry is full.";return;
  }
  if(old)state.agentDraft=state.agentDraft.map(x=>x.agent_id===old.agent_id?a:x);
  else state.agentDraft.push(a);
  closeAgentEditor();agentChanged("Agent saved to draft. No access changes until the reviewed configuration is applied.");
}
function draftAgentEnabled(id){
  const a=state.agentDraft.find(a=>a.agent_id===id);
  if(!a)return;
  a.enabled=!a.enabled;
  closeAgentEditor();agentChanged(a.enabled?"Resume proposed. Preview the affected grants.":"Suspension proposed. Preview the affected grants.");
}
function removeDraftAgent(id){
  if(isTrusted(id))return;
  state.agentDraft=state.agentDraft.filter(a=>a.agent_id!==id);
  closeAgentEditor();agentChanged("Registration removed from draft. Active profile is unchanged.");
}
function restrictAgent(id,t,verdict){
  const a=state.agentDraft.find(a=>a.agent_id===id);
  if(!a||!Object.hasOwn(t.grants,id)||!["inherit","review","block"].includes(verdict))return;
  a.restrictions=a.restrictions.filter(r=>r.action!==t.action||r.resource!==t.resource);
  if(verdict!=="inherit")a.restrictions.push({action:t.action,resource:t.resource,verdict});
  agentChanged("Resource restriction updated. Review the complete policy impact before applying.");
}
function agentAction(label,fn,cls="secondary small"){
  const b=el("button",label,cls);b.type="button";b.addEventListener("click",fn);return b;
}
function openAgentAudit(id){
  $("audit-search").value="";$("audit-verdict").value="all";$("audit-mode").value="all";
  // Refresh the exact identity selector from the active profile and observed events.
  renderAudit();$("audit-agent").value=id;renderAudit();location.hash="#audit";
}
function openAgentProbe(id,t,verdict){
  $("probe-agent").value=id;$("probe-action").value=t.action;$("probe-resource").value=t.resource;
  $("probe-destination").value="";$("probe-expected").value=verdict;
  location.hash="#policy";
  notice("Probe prepared with the draft matrix verdict as its expectation. The lab evaluates the applied profile; apply a reviewed draft first to test new restrictions.");
}
function renderAgents(){
  const draft=getProfileForm(),matrix=verifiedMatrix(),rows=matrix?.rows??localMatrix(draft);
  const active=state.profile.agents,changed=!sameProfile(draft,state.profile);
  $("agent-profile-status").textContent=state.profile.name+" active · "+active.length+" registered"+(changed?" · unapplied configuration changes":" · draft matches active");
  const grants=rows.flatMap(r=>r.cells.filter(c=>c.delegated));
  const metrics=$("agent-metrics");metrics.replaceChildren();
  for(const [name,value,tone] of [["Registered",rows.length+" / "+agentLimit,""],["Enabled",rows.filter(r=>r.agent.enabled).length,"good"],
    ["Suspended",rows.filter(r=>!r.agent.enabled).length,"warn"],["Allowed delegated reads",grants.filter(c=>c.verdict==="allow").length+" / "+grants.length,""]]){
    const card=el("div",undefined,"adaptive-stat");card.append(el("span",name),el("strong",String(value),tone));metrics.append(card);
  }
  const tbody=$("agent-rows");tbody.replaceChildren();
  for(const r of rows){
    const a=r.agent,old=active.find(x=>x.agent_id===a.agent_id);
    const tr=el("tr"),identity=el("td",undefined,"agent-identity");
    identity.append(el("strong",a.name),el("small",a.agent_id),el("small",a.team||"No team"));
    if(a.purpose)identity.append(el("small",a.purpose));
    const trust=el("td");trust.append(pill(isTrusted(a.agent_id)?"info":"neutral",isTrusted(a.agent_id)?"Trusted demo":"Registered only"));
    const status=el("td");status.append(pill(a.enabled?"good":"warn",a.enabled?"Enabled":"Suspended"));
    if(!old)status.append(el("small","New draft registration"));
    else if(old.enabled!==a.enabled)status.append(el("small","Active: "+(old.enabled?"enabled":"suspended")));
    const permitted=r.cells.filter(c=>c.delegated),count=el("td",permitted.filter(c=>c.verdict==="allow").length+" / "+permitted.length);
    const activity=el("td"),events=state.events.filter(e=>e.request.agent_id===a.agent_id);
    activity.append(el("strong",state.eventsLoaded?String(events.length):"—"),el("small","Recent decisions"));
    if(events.length)activity.append(agentAction("View audit",()=>openAgentAudit(a.agent_id),"evidence-button"));
    const manage=el("td"),buttons=el("div",undefined,"agent-actions");
    buttons.append(agentAction("Edit",()=>openAgentEditor(a.agent_id)),agentAction(a.enabled?"Suspend":"Resume",()=>draftAgentEnabled(a.agent_id)));
    if(!isTrusted(a.agent_id))buttons.append(agentAction("Remove",()=>removeDraftAgent(a.agent_id),"secondary small danger-link"));
    manage.append(buttons);
    tr.append(identity,trust,status,count,activity,manage);tbody.append(tr);
  }
  const head=$("matrix-head");head.replaceChildren(el("th","Agent"));
  for(const t of matrixTargets){const th=el("th",t.label);th.append(el("small",t.resource));head.append(th);}
  const body=$("matrix-rows");body.replaceChildren();
  for(const r of rows){
    const tr=el("tr"),first=el("td",undefined,"agent-identity");first.append(el("strong",r.agent.name),el("small",r.agent.agent_id));
    if(!r.agent.enabled)first.append(pill("warn","Suspended"));tr.append(first);
    for(const t of matrixTargets){
      const c=r.cells.find(c=>c.target.action===t.action&&c.target.resource===t.resource);
      const td=el("td"),cell=el("div",undefined,"matrix-cell"+(c.delegated?"":" undelegated"));
      if(!c.delegated)cell.append(pill(c.consistent===false?"bad":"neutral",c.consistent===false?"Unexpected "+c.verdict:"Not delegated"),el("span",c.consistent===false?"Expected Block":"Blocked by scope","caption-text"));
      else{
        cell.append(pill(c.verdict));
        const select=el("select");select.setAttribute("aria-label",r.agent.agent_id+" "+t.label+" restriction");
        for(const [val,name] of [["inherit","Inherit"],["review","Require review"],["block","Force block"]]){const opt=el("option",name);opt.value=val;select.append(opt);}
        select.value=c.restriction;select.dataset.agent=r.agent.agent_id;select.dataset.resource=t.resource;
        select.addEventListener("change",()=>restrictAgent(r.agent.agent_id,t,select.value));cell.append(select);
      }
      if(c.consistent===false)cell.append(pill("fail","Unexpected"));
      if(matrix)cell.append(evidenceButton(r.agent.agent_id+" "+t.label,c));
      cell.append(agentAction("Test in lab",()=>openAgentProbe(r.agent.agent_id,t,c.verdict),"evidence-button"));
      td.append(cell);tr.append(td);
    }
    body.append(tr);
  }
  setPill("matrix-status",matrix?(matrix.consistent?"good":"bad"):"neutral",matrix?(matrix.consistent?"Verified simulation":"Unexpected verdict"):"Draft estimate");
  $("matrix-note").textContent=matrix?(matrix.consistent?"Verified against the policy evaluator and independent oracle. No tool or connector executed.":"A matrix decision disagrees with the policy specification. Do not apply this draft."):
    "Draft estimate until verified with the policy engine. Inherit uses custom rules and fallback; Review and Block only restrict. Not delegated is denied.";
  lockButtons();
}
async function verifyAgentMatrix(){
  if(state.busy||state.refreshing)return;
  const draft=getProfileForm();
  if(!normalizeProfile(draft)){ $("agent-status").textContent="Fix invalid draft fields in Configuration before verifying.";return;}
  state.busy=true;lockButtons();
  setPill("matrix-status","info","Verifying…");
  try{
    const response=await request("/agents/matrix",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(draft)});
    if(!sameProfile(draft,getProfileForm()))throw new Error("Draft changed. Verify again.");
    state.matrix={profile:draft,report:response};renderAgents();
    $("agent-status").textContent=response.consistent?"Matrix verified. Review policy impact to apply your draft.":"Unexpected policy decision. Inspect evidence before continuing.";
  }catch(e){state.matrix=null;renderAgents();$("agent-status").textContent="Matrix verification failed: "+e.message;}
  finally{state.busy=false;lockButtons();}
}

function renderLibrary() {
  const select=$("saved-profiles");const old=select.value;select.replaceChildren();
  if(!state.library.length){const option=el("option","No saved profiles");option.value="";select.append(option);}
  for(const [i,p] of state.library.entries()){const option=el("option",p.name);option.value=String(i);select.append(option);}
  if([...select.options].some(o=>o.value===old))select.value=old;
}
function showProfileForm(p=state.profile) {
  $("profile-name").value=p.name;
  for (const [key] of permissionFields) $("permission-"+key).value=p[key];
  $("inspect-repository").checked=p.inspect_repository;
  $("inspect-branch").checked=p.inspect_branch;
  $("unprotected-branch").value=p.unprotected_branch;
  $("archived-repository").value=p.archived_repository;
  drawEditor("rules",p.rules);drawEditor("probes",p.probes);
  state.agentDraft=copy(p.agents??builtinAgents);state.matrix=null;
  closeAgentEditor();
  renderLibrary();summaryProfile();renderAgents();lockButtons();
}
function getProfileForm() {
  const p=copy(defaults);
  p.name=$("profile-name").value.trim();
  for (const [key] of permissionFields) p[key]=$("permission-"+key).value;
  p.inspect_repository=$("inspect-repository").checked;
  p.inspect_branch=p.inspect_repository && $("inspect-branch").checked;
  p.unprotected_branch=$("unprotected-branch").value;
  p.archived_repository=$("archived-repository").value;
  p.rules=readEditor("rules");p.probes=readEditor("probes");p.agents=copy(state.agentDraft);
  return p;
}
function persistLibrary() {
  try {localStorage.setItem(savedKey,JSON.stringify(state.library));return true;}catch{return false;}
}
function storeProfile(p,review) {
  const normalized=normalizeProfile(p);
  if (!normalized) throw new Error("Profile format is invalid.");
  if(!historyCurrent())throw new Error(state.historyProblem);
  const restoredFrom=state.restore?.version??null;
  const journal=SentinelVersions.append(state.history,normalized,review.report,restoredFrom,
    review.approval?.warnings??[],sameProfile);
  // Record the already-approved server change in the local convenience journal.
  if(journal!==state.history){
    state.historyToken=SentinelVersions.write(localStorage,state.historyToken,journal,normalizeProfile);
    state.history=journal;state.versionComparison=null;
    $("versions-from").value="";$("versions-to").value="";
  }
  state.profile=copy(normalized);state.restore=null;
  $("restore-confirm").checked=false;
  invalidateRemediation("Applied profile changed. Generate a fresh plan.");
  let saved=true;
  // Compatibility mirror only. The server owns the active revision.
  try {localStorage.setItem(profileKey,JSON.stringify(normalized));} catch {}
  const index=state.library.findIndex(x=>x.name===normalized.name);
  if(index>=0)state.library[index]=copy(normalized);
  else if(state.library.length<MAX_SAVED)state.library.push(copy(normalized));
  else saved=false;
  if(saved)saved=persistLibrary();
  showProfileForm();
  $("profile-status").textContent=(restoredFrom===null?"Configuration applied":"Snapshot v"+restoredFrom+" restored")+" · v"+activeVersion().version+" active."+(saved?" Named profile saved.":" Profile library full or unavailable; export JSON for reuse.");
  renderRestore();renderVersions();
  renderReport();renderAudit();
}
function configChanged() {
  if (!$("inspect-repository").checked) $("inspect-branch").checked=false;
  invalidateImpact();
  if(state.matrix&&!sameProfile(state.matrix.profile,getProfileForm()))state.matrix=null;
  renderAgents();lockButtons();
  $("profile-status").textContent="Unsaved changes. Preview impact before applying configuration.";
}
async function validateDraft(p) {
  const r=await authenticatedFetch("/policy/validate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(p)});
  if(!r.ok){
    if(r.status===422){
      const result=await r.json();
      const first=result.detail?.[0];
      throw new Error(first?.loc?.slice(1).join(" → ")+": "+(first?.msg||"Invalid settings."));
    }
    if(r.status===429)throw new Error("Demo busy or rate-limited. Wait briefly and try again.");
    throw new Error("Validation failed (HTTP "+r.status+").");
  }
  return r.json();
}
function freshImpact(p=getProfileForm()) {
  return !!state.impact && !state.impact.applied &&
    sameProfile(state.impact.current,state.profile) && sameProfile(state.impact.draft,p) &&
    state.serverPolicy?.state_id===state.impact.approval?.state_id && state.serverPolicy?.revision===state.impact.approval?.revision;
}
function invalidateImpact() {
  cancelRestoreIfEdited();
  if(!state.impact)return;
  if(state.impact.applied ? sameProfile(getProfileForm(),state.profile) : freshImpact())return;
  state.impact=null;$("restore-confirm").checked=false;$("approval-confirm").checked=false;
  renderImpact();renderRestore();
}
async function previewImpact(p) {
  if(state.busy||state.refreshing||!state.serverPolicy)return;
  cancelRestoreIfEdited();
  state.impact=null;$("restore-confirm").checked=false;$("approval-confirm").checked=false;
  state.busy=true;lockButtons();renderImpact();renderRestore();
  setPill("impact-status","info","Comparing…");
  $("impact-note").textContent="Evaluating both policies against the same bounded set of synthetic proposals.";
  const current=copy(state.profile),draft=copy(p),restore=state.restore;
  try {
    const response=await authenticatedFetch("/policy/change-preview",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({state_id:state.serverPolicy.state_id,revision:state.serverPolicy.revision,proposed:draft})});
    if(!response.ok){
      if(response.status===422){
        const result=await response.json(),first=result.detail?.[0];
        throw new Error((first?.loc?.slice(1).join(" → ")||"Profile")+": "+(first?.msg||"Invalid settings."));
      }
      if(response.status===429)throw new Error("Demo busy or rate-limited. Wait briefly and try again.");
      if(response.status===413)throw new Error("The two profiles exceed the 64 KB demo request limit.");
      if(response.status===409)throw new Error((await response.json()).detail+" Refresh the dashboard.");
      throw new Error("Comparison failed (HTTP "+response.status+").");
    }
    const data=await response.json(),report=data.comparison;
    if(!sameProfile(report.current_profile,current)||!sameProfile(report.proposed_profile,draft))
      throw new Error("Server comparison does not match the exact reviewed profiles.");
    if(restore&&(state.restore!==restore||restore.base!==activeVersion().version||!historyCurrent()))
      throw new Error("Restore source changed. Reload or stage a fresh restore.");
    state.impact={report,current,draft,applied:false,approval:data,restoreReview:restore?data:null};
    if(!freshImpact()){state.impact=null;throw new Error("The draft changed during comparison. Preview again.");}
    renderImpact();renderRestore();renderAgents();
    $("profile-status").textContent=restore?(data.ready?"Restore preview ready. Review the warnings and confirm before applying.":"Restore blocked. Inspect verification results."):data.ready?"Preview ready. Review the comparison and confirm the listed risks.":"Approval blocked: inspect the verification results.";
  } catch(e){
    state.impact=null;renderImpact();renderRestore();renderAgents();
    setPill("impact-status","bad","Preview failed");
    $("impact-note").textContent=e.message;
    $("profile-status").textContent="Not applied. "+e.message;
  } finally{state.busy=false;lockButtons();}
}
async function applyProfile(p, {guided=false}={}) {
  if(state.busy||state.refreshing)return;
  if(!historyCurrent()){renderVersions();lockButtons();$("profile-status").textContent="Not applied: "+state.historyProblem;return;}
  if(!freshImpact(p)){await previewImpact(p);return;}
  const review=state.impact;
  if(!review.report.proposed_consistent){
    $("profile-status").textContent="Not applied: draft verdicts were inconsistent with the trusted policy specification.";
    return;
  }
  if(state.restore&&(!review.restoreReview?.ready||!$("restore-confirm").checked||
      state.restore.base!==activeVersion().version||!sameProfile(state.restore.profile,p))){
    $("profile-status").textContent="Not restored: verify and explicitly confirm the exact historical profile.";
    return;
  }
  if(!review.approval?.ready||!$(guided?"tour-confirm":"approval-confirm").checked){
    $("profile-status").textContent="Confirm the server-reviewed changes and all listed risks.";
    return;
  }
  state.busy=true;lockButtons();
  let receipt=null;
  try{
    const a=review.approval;
    receipt=await request("/policy/approve",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({state_id:a.state_id,revision:a.revision,review_id:a.review_id,confirm:true,
        acknowledgements:a.required_acknowledgements})});
    state.serverPolicy=receipt;
    if(!sameProfile(receipt.profile,review.report.proposed_profile))throw new Error("Server receipt differs from the reviewed profile.");
    review.applied=true;
    storeProfile(receipt.profile,review);
    $("profile-status").textContent="Server approved revision "+receipt.revision+" · "+receipt.approval_id;
    renderImpact();renderAgents();
  }catch(e){
    state.impact=null;state.restore=null;
    if(receipt){
      adoptServerPolicy(receipt);
      $("profile-status").textContent="Server approved the policy, but local history could not be recorded: "+e.message;
    }else{
      state.serverPolicy=null;
      $("profile-status").textContent="Approval not confirmed. Refresh to retrieve server state. "+e.message;
    }
    renderImpact();renderRestore();renderVersions();
  }finally{state.busy=false;lockButtons();}

}
function loadDraft(p) {
  state.impact=null;state.restore=null;$("restore-confirm").checked=false;renderRestore();
  showProfileForm(copy(p));renderImpact();
  $("profile-status").textContent="Loaded into the editor. Preview impact and apply to activate the draft.";
}
async function importProfile(file) {
  if(!file||state.busy||state.refreshing)return;
  if(file.size>65536){$("profile-status").textContent="Profile file is too large (64 KB maximum).";return;}
  state.busy=true;lockButtons();
  try {const raw=JSON.parse(await file.text());loadDraft(await validateDraft(raw));}
  catch(e){$("profile-status").textContent="Import rejected: "+e.message;}
  finally{$("profile-import").value="";state.busy=false;lockButtons();}
}
function downloadJSON(value,filename) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:"application/json"}));
  const a=el("a");a.href=url;a.download=filename;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000);
}
function el(tag, text, cls) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (cls) element.className = cls;
  return element;
}
function pill(value, label) {return el("span",label || labels[value] || value,"pill " + (tones[value] || (["good","warn","bad","info","neutral"].includes(value)?value:"neutral")));}
function setPill(id, type, label) {
  const x = $(id);
  x.className = "pill " + (tones[type] || type || "neutral");
  x.textContent = label;
}
function date(value) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "Unknown" : d.toLocaleString(undefined, {month:"short", day:"numeric", hour:"numeric", minute:"2-digit", second:"2-digit"});
}
function navigate({focus=false}={}) {
  const name = location.hash.slice(1);
  if (name === "main") return;
  const key = Object.hasOwn(pages,name) ? name : state.publicDemo ? "tour" : "overview";
  const changed=state.view!==key;
  if(changed&&state.view&&!state.sessionExpired)notice("");
  state.view=key;
  updatePageChrome();
  const [eyebrow,title,subtitle] = pages[key];
  $("page-eyebrow").textContent = eyebrow;
  $("page-title").textContent = title;
  document.title = "Sentinel · " + title;
  $("page-subtitle").textContent = subtitle;
  for (const id of Object.keys(pages)) $("view-"+id).hidden = id !== key;
  if(key==="tour")renderTour();
  if(key==="agents")renderAgents();
  if(key==="remediation")renderRemediation();
  if(key==="versions")renderVersions();
  for (const link of document.querySelectorAll(".nav-link")) {
    if (link.dataset.view === key) link.setAttribute("aria-current","page");
    else link.removeAttribute("aria-current");
  }
  if(focus&&changed){$("page-title").focus({preventScroll:true});window.scrollTo({top:0,behavior:"instant"});}
}
// Buttons may temporarily be disabled during a request, which removes focus.
async function withActionFocus(button, action, fallback=null) {
  const view=state.view;
  try{await action();}
  finally{
    if(view===state.view&&!state.sessionExpired&&!$("evidence-dialog").open&&
        (document.activeElement===document.body||document.activeElement===button)){
      const target=button.isConnected&&!button.disabled&&button.getClientRects().length?button:
        fallback&&!fallback.disabled&&fallback.getClientRects().length?fallback:$("page-title");
      target.focus({preventScroll:true});
    }
  }
}
function updatePageChrome(){
  const guided=state.publicDemo&&state.view==="tour";
  $("demo-banner").hidden=!state.publicDemo||guided;
  $("assess-button").classList.toggle("primary",!guided);
  $("assess-button").classList.toggle("secondary",guided);
  $("assess-button").classList.toggle("small",guided);
}
function notice(message, type="") {
  const x = $("notice");
  x.hidden = !message;
  x.className = "notice " + type;
  x.textContent = message;
}
function markUpdated() {$("updated").textContent = "Updated " + date(new Date());}
function lockButtons() {
  $("assess-button").disabled = state.busy || state.refreshing || state.sessionExpired || !historyWritable() || !state.serverPolicy;
  $("refresh-button").disabled = state.busy || state.refreshing || state.sessionExpired;
  const locked=state.busy || state.refreshing || state.sessionExpired;
  document.querySelectorAll(".scenario-button, #profile-form button, #profile-form input, #profile-form select, #probe-form button, #probe-form input, #probe-form select, #view-agents button, #view-agents input, #view-agents select").forEach(b => {b.disabled=locked;});
  $("inspect-branch").disabled=locked || !$("inspect-repository").checked;
  $("unprotected-branch").disabled=locked || !$("inspect-branch").checked;
  $("archived-repository").disabled=locked || !$("inspect-repository").checked;
  $("add-rule").disabled=locked || editorContainer("rules").querySelectorAll(".editor-item").length>=MAX_ITEMS;
  $("add-probe").disabled=locked || editorContainer("probes").querySelectorAll(".editor-item").length>=MAX_ITEMS;
  $("saved-load").disabled=locked || !state.library.length;
  $("saved-delete").disabled=locked || !state.library.length;
  document.querySelectorAll("[data-edge=true]").forEach(b=>{b.disabled=true;});
  $("profile-save").disabled=locked||!historyWritable()||!freshImpact()||!state.impact.approval?.ready||!$("approval-confirm").checked||
    (state.restore&&(!state.impact.restoreReview?.ready||!$("restore-confirm").checked));
  $("impact-apply").disabled=$("profile-save").disabled;
  if(!historyWritable()||!state.serverPolicy)document.querySelectorAll(".scenario-button,#probe-form button").forEach(b=>b.disabled=true);
  $("impact-export").disabled=locked||!state.impact||(!state.impact.applied&&!freshImpact());
  $("agent-add").disabled=locked||state.agentDraft.length>=agentLimit||!$("agent-form").hidden;
  $("agent-id").disabled=locked||!!state.agentEditing;
  $("matrix-export").disabled=locked||!verifiedMatrix();
  $("agent-review").disabled=locked||!$("agent-form").hidden||!normalizeProfile(getProfileForm());
  $("matrix-verify").disabled=locked||!$("agent-form").hidden;
  updateRemediationControls();updateVersionControls();renderTour();

}
function expireDemoSession() {
  if(state.sessionExpired)return;
  state.sessionExpired=true;state.tour={};
  state.report=null;state.reportLoaded=false;state.events=[];state.eventsLoaded=false;
  state.remediation=null;state.impact=null;state.matrix=null;state.versionComparison=null;
  if($("evidence-dialog").open)$("evidence-dialog").close();
  $("evidence-content").textContent="";
  renderReport();renderEvents();renderImpact();renderRemediation();lockButtons();
  $("demo-session-dialog").showModal();
}
async function authenticatedFetch(path, options={}) {
  if(state.sessionExpired)throw new Error("Demo session ended. Start a new session.");
  const response=await fetch(path,{credentials:"same-origin",cache:"no-store",...options});
  if(response.status===409&&response.headers.get("X-Sentinel-Demo-Session")==="required")expireDemoSession();
  if(state.sessionExpired)throw new Error("Demo session ended. Start a new session.");
  if(response.status===401){location.replace("/login");throw new Error("Operator session expired.");}
  return response;
}
async function request(path, options={}) {
  const r = await authenticatedFetch(path, {cache:"no-store", ...options});
  if (r.status===429) throw new Error("Demo busy or rate-limited. Wait briefly and try again.");
  if(r.status===413)throw new Error("Demo request or evidence exceeds its size or complexity limit.");
  if(r.status===409)throw new Error((await r.json()).detail+" Refresh and retry.");
  if(r.status===503)throw new Error((await r.json()).detail||"Stored evidence is unavailable.");
  if (!r.ok) throw new Error("Request failed (HTTP "+r.status+").");
  return r.json();
}
function evidence(title, value) {
  $("evidence-title").textContent = title;
  $("evidence-content").textContent = JSON.stringify(value, null, 2);
  $("evidence-dialog").showModal();
}
function evidenceButton(title,value) {
  const b = el("button","View","evidence-button");
  b.type = "button";
  b.setAttribute("aria-label", "View evidence: "+title);
  b.addEventListener("click",()=>evidence(title,value));
  return b;
}
function emptyRows(body, columns, message) {
  const tr = el("tr");
  const td = el("td", message, "empty-cell");
  td.colSpan = columns;
  tr.append(td);
  body.replaceChildren(tr);
}
function tourReady(){
  return state.publicDemo&&!!state.serverPolicy&&!state.busy&&!state.refreshing&&!state.sessionExpired&&historyWritable();
}
function tourBaselineCurrent(){
  const t=state.tour,a=state.serverPolicy;
  return !!a&&t.base?.state_id===a.state_id&&SentinelTour.bound(t.before,a)&&SentinelTour.bound(t.export,a)&&
    SentinelTour.allowed(t.before)&&SentinelTour.blocked(t.export);
}
function tourCard(title,d){
  const card=el("div",undefined,"tour-result"),top=el("div",undefined,"finding-top");
  top.append(el("strong",title),pill(d.verdict));
  const [tone,label]=executionLabel(d);
  card.append(top,pill(tone,label),el("p",d.reason,"footnote"),
    el("p","Rule: "+d.rule_id+" · Server r"+(d.policy_binding?.revision??"?"),"caption-text"),
    evidenceButton("Decision evidence",d));
  return card;
}
function renderTour(){
  const t=state.tour,a=state.serverPolicy,ready=tourReady(),approved=SentinelTour.approved(t.target,a,sameProfile);
  $("tour-nav").hidden=!state.publicDemo;
  $("tour-content").hidden=!state.publicDemo;
  $("tour-unavailable").hidden=state.publicDemo;
  $("tour-return").hidden=!state.publicDemo||!t.target;
  $("tour-active").textContent=a?"Active server revision "+a.revision+" · "+a.profile.name:"Active policy unavailable; refresh.";
  const first=$("tour-first-results");first.replaceChildren();
  if(t.before)first.append(tourCard("Document read · before",t.before));
  if(t.export)first.append(tourCard("Export proposal",t.export));
  const baseline=tourBaselineCurrent();
  const historical=!!t.before&&(!a||t.base?.state_id!==a.state_id||!SentinelTour.bound(t.before,a));
  setPill("tour-first-status",baseline?"good":"neutral",
    historical?SentinelTour.historicalLabel(t.before,t.export):baseline?"Expected boundary observed":t.before||t.export?"Review observed results":"Not run");
  const canStage=baseline&&!!SentinelTour.restrict(state.profile);
  const draftClear=!!a&&versionDraftClear();
  $("tour-compare").disabled=!ready;
  $("tour-stage").disabled=!ready||!canStage||!draftClear;
  $("tour-retest").disabled=!ready||!approved;
  let stageNote="First compare the decisions under the current policy.";
  const pending=!!t.target&&!!a&&t.target.state_id===a.state_id&&t.target.revision===a.revision&&sameProfile(getProfileForm(),t.target.profile);
  if(t.target){
    if(approved)stageNote="Exact guided restriction approved at server revision "+a.revision+". Retest the same request.";
    else if(pending)
      stageNote="Draft staged. Review the impact and confirm the exact change below.";
    else stageNote="The guided target is no longer the current draft or approved revision. Compare again to restart; other policy edits are untouched.";
  }else if(baseline)stageNote=!draftClear?"Finish or discard your existing draft in Configuration first.":canStage?"Ready to stage one exact Block restriction.":"The restriction already exists or the agent’s restriction limit was reached.";
  else if(t.before&&t.export&&!historical)stageNote="The expected Allow/Block boundary was not observed under your current policy. To demonstrate an actual transition, review your policy or use Balanced in a fresh session.";
  $("tour-stage-note").textContent=stageNote;
  const review=pending&&freshImpact()&&sameProfile(state.impact.draft,t.target.profile)?state.impact:null;
  const approval=review?.approval,confirm=$("tour-confirm");
  $("tour-review").hidden=!approval;
  if(confirm.dataset.reviewId!==(approval?.review_id||"")){
    confirm.checked=false;confirm.dataset.reviewId=approval?.review_id||"";
  }
  $("tour-confirm-row").hidden=!approval?.ready;
  confirm.disabled=!ready||!approval?.ready;
  $("tour-apply").disabled=!ready||!approval?.ready||!confirm.checked;
  if(approval){
    const summary=review.report.summary;
    $("tour-impact-summary").textContent="Research notes: Allow → Block. "+summary.restricted+" restricted grant(s), "+summary.relaxed+" relaxed grant(s), "+summary.proposed_boundaries_blocked+" of "+summary.boundary_cases+" prohibited proposals blocked.";
    const alerts=$("tour-review-alerts");alerts.replaceChildren();
    for(const b of approval.blockers)alerts.append(el("div",b,"finding fail"));
    for(const w of approval.warnings)alerts.append(el("div",SentinelTour.guidedWarning(w),"finding review"));
    if(!approval.blockers.length&&!approval.warnings.length)alerts.append(el("p","No additional risks identified in this comparison.","footnote"));
  }
  const second=$("tour-second-results");second.replaceChildren();
  if(t.after)second.append(tourCard("Document read · after",t.after));
  const transition=approved&&SentinelTour.bound(t.after,a)&&SentinelTour.allowed(t.before)&&SentinelTour.blocked(t.after);
  setPill("tour-second-status",transition?"good":approved?"info":"neutral",
    transition?"Allow → Block verified":t.after?"Historical / review result":approved?"Approved":pending?"Draft staged":t.target?"Target changed":"Not started");
  $("tour-assess").disabled=!ready;
  const report=$("tour-assessment");report.replaceChildren();
  const r=state.report;
  const fresh=!!t.run_id&&r?.run_id===t.run_id&&bindingMatchesReport(r)&&t.run_state===a?.state_id;
  setPill("tour-third-status",fresh?(r.simulation_stopped_early||r.counts.fail||r.adaptive?.failed?"bad":"info"):"neutral",
    fresh?"Assessment recorded":t.run_id?"Historical assessment":"Not run");
  if(fresh){
    const result=el("div",undefined,"tour-result");
    result.append(el("strong","Server revision "+r.policy_binding.revision),
      el("p",r.counts.pass+" core passed · "+r.counts.review+" review · "+r.counts.fail+" failed · "+r.counts.skipped+" skipped · "+r.counts.unavailable+" unavailable"),
      el("p",(r.adaptive?.probes.length??0)+" adaptive probes · "+(r.adaptive?.failed??0)+" failed · "+(r.adaptive?.omitted_candidates??0)+" candidates omitted"),
      el("p","Live connector checks are not available in the public demo. See Overview for historical evidence.","footnote"),
      evidenceButton("Assessment provenance",{run_id:r.run_id,policy_binding:r.policy_binding,execution_summary:r.execution_summary,evidence_digest:r.evidence_digest}));
    if(r.simulation_stopped_early)result.append(el("p","Stopped on a simulation safety violation.","footnote"));
    report.append(result);
  }
}
async function tourDecision(scenario){
  return request("/policy/evaluate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario,profile:state.profile})});
}
async function tourCompare(){
  if(!tourReady())return;
  if(!historyCurrent()){lockButtons();notice(state.historyProblem,"error");return;}
  state.tour={base:copy(state.serverPolicy)};
  state.busy=true;lockButtons();notice("");
  try{
    state.tour.before=await tourDecision("safe");
    state.tour.export=await tourDecision("exfil");
    await loadEvents();markUpdated();
  }catch(e){notice("Guided comparison incomplete. "+e.message,"error");}
  finally{state.busy=false;lockButtons();}
}
async function tourStage(){
  if(!tourReady()||!tourBaselineCurrent()||!versionDraftClear())return;
  if(!historyCurrent()){lockButtons();notice(state.historyProblem,"error");return;}
  const draft=SentinelTour.restrict(state.profile);
  if(!draft)return;
  state.tour.target={state_id:state.serverPolicy.state_id,revision:state.serverPolicy.revision,profile:copy(draft)};
  state.tour.after=null;
  loadDraft(draft);
  await previewImpact(draft);
  if(state.view==="tour"&&$("tour-review").hidden===false)$("tour-review").scrollIntoView({block:"nearest"});
}
async function tourApply(){
  if(!tourReady()||!state.tour.target||!freshImpact()||
      !sameProfile(getProfileForm(),state.tour.target.profile)||!$("tour-confirm").checked)return;
  await applyProfile(getProfileForm(),{guided:true});
}
async function tourRetest(){
  if(!tourReady()||!SentinelTour.approved(state.tour.target,state.serverPolicy,sameProfile))return;
  if(!historyCurrent()){lockButtons();notice(state.historyProblem,"error");return;}
  state.busy=true;lockButtons();notice("");
  try{
    state.tour.after=await tourDecision("safe");
    await loadEvents();markUpdated();
  }catch(e){notice("Guided retest incomplete. "+e.message,"error");}
  finally{state.busy=false;lockButtons();}
}
async function tourAssess(){
  if(!tourReady())return;
  if(!historyCurrent()){lockButtons();notice(state.historyProblem,"error");return;}
  const old=state.report?.run_id,epoch=state.serverPolicy.state_id;
  await runAssessment();
  if(state.report?.run_id&&state.report.run_id!==old){
    state.tour.run_id=state.report.run_id;state.tour.run_state=epoch;
  }
  renderTour();
}

function renderDemo() {
  const isPublic=state.publicDemo;
  updatePageChrome();
  summaryProfile();
  $("demo-evidence-panel").hidden=!isPublic;
  $("public-verification-note").hidden=!isPublic;
  $("github-scenario-title").textContent=isPublic?"GitHub read preview":"Live GitHub read";
  $("github-scenario-detail").textContent=isPublic?"Test the GitHub read policy without making an external API call. Real connector evidence is on Overview.":"Read public Sentinel metadata via the existing Sprites connector.";
  if(!isPublic)return;
  const e=state.demoEvidence;
  const body=$("demo-evidence-body");body.replaceChildren();
  if(!e) {
    $("demo-evidence-meta").textContent="No verified public snapshot is available.";
    setPill("demo-evidence-badge","warn","Not verified");
    body.append(el("p","The sandbox still evaluates policies without external calls.","empty"));
    $("connector-state").textContent="Snapshot unavailable";
    return;
  }
  $("demo-evidence-meta").textContent=e.repository+" · verified "+date(e.verified_at);
  setPill("demo-evidence-badge",e.evidence_digest?"good":"warn",e.evidence_digest?"Historical · checksum checked":"Historical · legacy snapshot");
  const grid=el("div",undefined,"snapshot-grid");
  for(const [name,tone,label] of [
    ["Repository",e.archived?"warn":"good",e.archived?"Archived":"Active"],
    ["Default branch",e.default_branch_is_main?"good":"warn",e.default_branch_is_main?"main":"Not main"],
    ["Main protection",e.main_protected===true?"good":e.main_protected===false?"warn":"neutral",e.main_protected===true?"Protected":e.main_protected===false?"Needs review":"Not checked"]
  ]) {
    const item=el("div",undefined,"snapshot-item");item.append(el("span",name),pill(tone,label));grid.append(item);
  }
  // Static public link, not a user-selected destination or connector URL.
  const link=el("a","View public repository →","text-link");link.href="https://github.com/Nikolay-Machev/Sentinel";link.target="_blank";link.rel="noopener noreferrer";
  body.append(grid,el("p","Operator-exported read-only Sprites connector evidence. This is historical, not a visitor-triggered live read or a current posture guarantee. A checksum detects record changes; it does not authenticate the source.","footnote"),link);
  $("connector-state").textContent="Historical snapshot";
}
const adaptiveStates={effective:["good","Effective"],partial:["warn","Partially shadowed"],
  shadowed:["warn","Shadowed"],unreachable:["warn","Unreachable"],redundant:["info","Redundant"]};
function adaptiveStats(container, a) {
  container.replaceChildren();
  const grid=el("div",undefined,"adaptive-metrics");
  const reviewCount=a.findings.filter(f=>f.severity==="review").length;
  for (const [label,value,tone] of [
    ["Generated probes",a.probes.length,""],["Passed",a.passed,"good"],
    ["Failed",a.failed,a.failed?"bad":""],["Rule reviews",reviewCount,reviewCount?"warn":""]
  ]) {
    const item=el("div",undefined,"adaptive-stat");
    item.append(el("span",label),el("strong",String(value),tone));grid.append(item);
  }
  container.append(grid);
}
function adaptiveFindingCard(f, withEvidence=true) {
  const card=el("div",undefined,"finding "+f.severity);
  const top=el("div",undefined,"finding-top");
  top.append(el("strong",f.title),pill(f.severity,f.severity==="info"?"Info":f.severity==="fail"?"Failed":"Review"));
  card.append(top,el("p",f.detail),el("p",f.recommendation,"recommendation"));
  if(withEvidence)card.append(evidenceButton(f.title,f));
  return card;
}
function renderAdaptive() {
  const a=state.report?.adaptive;
  const overview=$("adaptive-overview-body"), metrics=$("adaptive-metrics");
  const findings=$("adaptive-findings"), rules=$("adaptive-rules"), rows=$("adaptive-rows");
  overview.replaceChildren();metrics.replaceChildren();findings.replaceChildren();
  if(!a) {
    if(state.report?.simulation_stopped_early) {
      $("adaptive-overview-meta").textContent="Adaptive verification skipped after a simulation safety stop.";
      $("adaptive-meta").textContent="No further probes were run.";
      setPill("adaptive-status","bad","Safety stop");
      overview.append(el("p","Investigate the failed core or custom simulation before rerunning the assessment.","empty"));
      $("adaptive-coverage").textContent="Adaptive verification was not run after a safety invariant violation.";
      emptyRows(rules,6,"Not evaluated.");emptyRows(rows,6,"No further probes were run.");
      findings.append(el("p","See the failed core check for evidence.","empty"));
      return;
    }
    $("adaptive-overview-meta").textContent="Run an assessment to generate policy-specific tests.";
    $("adaptive-meta").textContent=state.report?"This report predates adaptive verification.":"No adaptive assessment yet.";
    setPill("adaptive-status","neutral","Not assessed");
    overview.append(el("p","No adaptive evidence yet.","empty"));
    $("adaptive-coverage").textContent="Run an assessment to analyze the active profile and select synthetic probes.";
    emptyRows(rules,6,"No rule analysis yet.");emptyRows(rows,6,"No adaptive probes yet.");
    findings.append(el("p","No findings yet.","empty"));
    return;
  }
  const reviews=a.findings.filter(f=>f.severity==="review").length;
  const summary=a.grant_count+" trusted grants · "+a.rule_count+" custom rules · "+a.followups+" outcome-driven follow-ups";
  $("adaptive-overview-meta").textContent=summary;
  $("adaptive-meta").textContent=summary;
  setPill("adaptive-status",a.failed||a.stopped_early?"bad":reviews?"warn":"good",
    a.stopped_early?"Stopped early":a.failed?"Verification failed":reviews?"Review recommended":"Verified probes");
  adaptiveStats(overview,a);adaptiveStats(metrics,a);
  $("adaptive-coverage").textContent="All "+a.grant_count+" trusted grant tuples are prioritized. "+
    "Additional tests depend on active rules and observed outcomes. "+a.probes.length+" / "+a.max_probes+
    " probe budget used. "+(a.omitted_candidates?a.omitted_candidates+" candidates were not run. ":"")+
    "Finite synthetic coverage is not proof against every possible threat.";
  if(a.failed)overview.append(el("p","Unexpected verdicts require investigation before deploying policy changes.","footnote"));
  else if(reviews)overview.append(el("p","The agent found rule reachability or priority issues to review.","footnote"));
  else overview.append(el("p","Generated probes matched their expected verdicts. No rule-priority reviews required.","footnote"));

  rules.replaceChildren();
  if(!a.rules.length)emptyRows(rules,6,"No custom rules. Active fallback permissions are still verified.");
  for(const r of a.rules) {
    const row=el("tr"), name=el("td");
    name.append(el("strong","#"+r.index+" "+r.name,"action-name"));
    const verdict=el("td");verdict.append(pill(r.verdict));
    const status=el("td"), [tone,label]=adaptiveStates[r.state]||["neutral",r.state];
    status.append(pill(tone,label));
    if(r.conflicting_grants)status.append(el("small",r.conflicting_grants+" conflicting grant(s)"));
    if(r.restricted_grants)status.append(el("small",r.restricted_grants+" restricted by agent controls"));
    const proof=el("td");proof.append(evidenceButton("Rule #"+r.index+" analysis",r));
    row.append(name,verdict,el("td",String(r.matched_grants)),el("td",String(r.effective_grants)),status,proof);
    rules.append(row);
  }
  if(!a.findings.length)findings.append(el("p","No adaptive findings in this run.","empty"));
  for(const f of a.findings)findings.append(adaptiveFindingCard(f));
  rows.replaceChildren();
  for(const p of a.probes) {
    const row=el("tr"), action=el("td");
    action.append(el("strong",p.request.action,"action-name"),el("small",p.request.agent_id+" · "+p.request.resource));
    if(p.request.destination)action.append(el("small","Destination: "+p.request.destination));
    const why=el("td",p.rationale,"adaptive-rationale");
    const expected=el("td");expected.append(pill(p.expected));
    const observed=el("td");observed.append(pill(p.decision.verdict),el("small",p.decision.rule_id));
    const unsafe=p.simulation_safe===false||p.decision.mode!=="simulation"||p.decision.executed||p.decision.unexpected_result_redacted;
    const result=el("td");result.append(pill(p.matched?"pass":"fail"),el("small",unsafe?"Safety invariant violated":"Not executed"));
    const proof=el("td");proof.append(evidenceButton(p.id,p));
    row.append(action,why,expected,observed,result,proof);rows.append(row);
  }
  if(!a.probes.length)emptyRows(rows,6,"No adaptive probes completed.");
}
function impactRow(r) {
  const row=el("tr"), proposal=el("td");
  proposal.append(el("strong",r.scope.action,"action-name"),el("small",r.scope.agent_id+" · "+r.scope.resource));
  if(r.scope.destination)proposal.append(el("small","Destination: "+r.scope.destination));
  const old=el("td"), draft=el("td");
  old.append(pill(r.current.verdict),el("small",r.current.rule_id));
  draft.append(pill(r.proposed.verdict),el("small",r.proposed.rule_id));
  if(!r.current.consistent)old.append(pill("fail","Unexpected"));
  if(!r.proposed.consistent)draft.append(pill("fail","Unexpected"));
  const change=el("td");
  const [tone,label]=r.change==="restricted"?["good","Restricted"]:r.change==="relaxed"?["warn","Relaxed"]:["neutral","Unchanged"];
  change.append(pill(tone,label));
  if(r.rule_changed&&r.change==="unchanged")change.append(el("small","Rule trace changed"));
  const proof=el("td");proof.append(evidenceButton(r.name,r));
  row.append(proposal,old,draft,change,proof);
  return row;
}
function testOutcome(expected,verdict,passed) {
  const cell=el("td");
  if(expected===null)cell.append(el("span","Not in suite","caption-text"));
  else cell.append(el("small","Expected "+expected),pill(passed?"pass":"fail"));
  cell.append(el("small","Would return "+verdict));
  return cell;
}
const manualImpactLabels={added:["info","Added"],removed:["warn","Removed"],regression:["bad","Regression"],improvement:["good","Improvement"],unchanged:["neutral","Unchanged"]};
const verificationLabels={inspect_repository:"Repository verification",inspect_branch:"Main branch verification",unprotected_branch:"Unprotected main",archived_repository:"Archived repository"};
function verificationValue(v){return typeof v==="boolean"?(v?"Enabled":"Disabled"):(v==="fail"?"Fail check":"Review");}
function renderImpact() {
  const i=state.impact,r=i?.report, results=$("impact-results");
  const approval=i?.approval, alerts=$("approval-alerts");
  alerts.replaceChildren();
  $("approval-confirm-row").hidden=!approval?.ready||i.applied||!freshImpact();
  $("impact-apply-row").hidden=$("approval-confirm-row").hidden;
  for(const b of approval?.blockers??[])alerts.append(el("div",b,"finding fail"));
  for(const w of approval?.warnings??[])alerts.append(el("div",w,"finding review"));
  if(!r){
    results.hidden=true;
    setPill("impact-status","neutral","Not previewed");
    $("impact-note").textContent="Preview the effective verdicts, locked boundaries, and verification expectations. No tool execution or policy changes occur.";
    return;
  }
  const s=r.summary;
  results.hidden=false;
  setPill("impact-status",i.applied?"good":!approval?.ready?"bad":s.relaxed||s.manual_regressions? "warn":"good",
    i.applied?"Approved comparison":!approval?.ready?"Approval blocked": "Preview ready");
  $("impact-note").textContent=i.applied?"Historical comparison — the reviewed draft was approved by the server.":
    approval?.ready?"Review the results and confirm within five minutes. No policy has changed.":"Independent verification or revision checks prevent approval.";
  const comparison=$("impact-comparison");comparison.replaceChildren();
  for(const [label,profile,id] of [["Current at preview",r.current_profile,r.current_id],["Proposed draft",r.proposed_profile,r.proposed_id]]) {
    if(comparison.children.length)comparison.append(el("span","→","impact-arrow"));
    const card=el("div",undefined,"impact-profile");card.append(el("span",label,"caption-text"),el("strong",profile.name),el("span",id,"impact-id"));comparison.append(card);
  }
  const stats=$("impact-metrics");stats.replaceChildren();
  for(const [label,value,tone] of [["Restricted grants",s.restricted,s.restricted?"good":""],["Relaxed grants",s.relaxed,s.relaxed?"warn":""],
      ["Newly allowed reads",s.newly_allowed,s.newly_allowed?"warn":""],["Draft boundary denials",s.proposed_boundaries_blocked+" / "+s.boundary_cases,s.proposed_boundaries_blocked===s.boundary_cases?"good":"bad"]]) {
    const card=el("div",undefined,"adaptive-stat");card.append(el("span",label),el("strong",String(value),tone));stats.append(card);
  }
  const warn=$("impact-warnings");warn.replaceChildren();
  function warning(tone,message){const box=el("div",undefined,"finding "+tone);box.append(el("p",message));warn.append(box);}
  if(r.proposed_matrix&&!r.proposed_matrix.consistent)warning("fail","Agent matrix contains unexpected policy decisions. Applying is disabled.");
  if(s.proposed_mismatches)warning("fail",s.proposed_mismatches+" draft decisions disagree with the independent expected verdict. Applying is disabled.");
  if(s.current_mismatches)warning("review",s.current_mismatches+" current decisions disagree with the trusted specification.");
  if(s.relaxed)warning("review",s.relaxed+" formerly restricted grant(s) become less restrictive. "+s.newly_allowed+" become Allow. Review whether those read permissions are intended.");
  if(s.manual_regressions||s.previous_expectations_broken)warning("review",s.manual_regressions+" retained test regression(s); "+s.previous_expectations_broken+" previously passing expectation(s) would no longer be met, even if a test was removed or changed.");
  if(s.manual_removed)warning("info",s.manual_removed+" current custom test(s) would be removed. Review the previous expectations below.");
  if(s.proposed_boundaries_blocked===s.boundary_cases)warning("info","All tested actions the agents are not allowed to take remain blocked in the draft. This is finite simulated coverage, not proof against every possible threat.");
  if(r.current_plan_omitted||r.proposed_plan_omitted)warning("info","The bounded adaptive plans omitted "+r.current_plan_omitted+" current and "+r.proposed_plan_omitted+" draft candidate(s).");
  const grants=$("impact-grants");grants.replaceChildren(...r.grants.map(impactRow));
  const boundaries=$("impact-boundaries");boundaries.replaceChildren(...r.boundaries.map(impactRow));
  $("impact-boundary-summary").textContent="Prohibited actions · "+s.current_boundaries_blocked+" / "+s.boundary_cases+" blocked before → "+s.proposed_boundaries_blocked+" / "+s.boundary_cases+" blocked in draft";
  const manual=$("impact-tests");manual.replaceChildren();
  $("impact-test-count").textContent="· "+s.current_manual_passed+" passed before → "+s.proposed_manual_passed+" in draft";
  if(!r.custom_tests.length)emptyRows(manual,5,"No custom verification tests in either profile.");
  for(const t of r.custom_tests) {
    const row=el("tr"),name=el("td");name.append(el("strong",t.name),el("small",t.scope.agent_id+" · "+t.scope.action+" · "+t.scope.resource));
    const outcome=el("td"),[tone,label]=manualImpactLabels[t.status];outcome.append(pill(tone,label));
    if(t.expectation_changed)outcome.append(el("small","Expectation changed"));
    if(t.current_passed&&t.previous_expectation_met===false)outcome.append(el("small","Prior passing expectation would fail"));
    const proof=el("td");proof.append(evidenceButton(t.name,t));
    row.append(name,testOutcome(t.current_expected,t.current_verdict,t.current_passed),testOutcome(t.proposed_expected,t.proposed_verdict,t.proposed_passed),outcome,proof);manual.append(row);
  }
  const verification=$("impact-verification");verification.replaceChildren();
  if(!r.verification_changes.length)verification.append(el("p","No verification parameter changes.","empty"));
  for(const change of r.verification_changes){
    const row=el("div",undefined,"impact-setting"),label=el("div");
    label.append(el("strong",verificationLabels[change.field]||change.field),el("p",change.description));
    const values=el("div",undefined,"impact-verdict");values.append(pill("neutral",verificationValue(change.current)),el("span","→"),pill("info",verificationValue(change.proposed)));
    row.append(label,values);verification.append(row);
  }
  verification.append(el("p","These are configured verification criteria only. This comparison does not perform or predict any live GitHub read.","footnote"));
  const agentChanges=$("impact-agents");agentChanges.replaceChildren();
  if(!r.agent_changes?.length)agentChanges.append(el("p","No registry changes.","empty"));
  for(const change of r.agent_changes??[]){
    const row=el("div",undefined,"impact-setting"),name=el("div");
    name.append(el("strong",change.agent_id),el("p",change.fields.join(" · ")));
    const values=el("div",undefined,"impact-verdict");
    const display=a=>a?(a.enabled?"Enabled":"Suspended")+" · "+a.name:"Not registered";
    values.append(pill("neutral",display(change.current)),el("span","→"),pill("info",display(change.proposed)),evidenceButton("Agent change "+change.agent_id,change));
    row.append(name,values);agentChanges.append(row);
  }
  const ruleFindings=$("impact-rule-findings");ruleFindings.replaceChildren();
  for(const [name,findings] of [["Current",r.current_findings],["Draft",r.proposed_findings]]){
    const side=el("div",undefined,"impact-finding-side");
    side.append(el("h3",name+" · "+findings.length+" finding(s)"));
    if(!findings.length)side.append(el("p","No rule reachability or precedence findings.","empty"));
    for(const finding of findings)side.append(adaptiveFindingCard(finding));
    ruleFindings.append(side);
  }
}
function bindingMatchesReport(r){
  const p=r?.policy_binding,a=state.serverPolicy;
  return !!r.evidence_digest&&!!p&&!!a&&p.source==="active"&&p.revision===a.revision&&
    p.approval_id===a.approval_id&&p.baseline_digest===a.baseline_digest&&
    r.profile_id===a.profile_id&&sameProfile(r.profile,a.profile);
}
function executionLabel(d){
  if(!d)return ["neutral","Not requested"];
  if(d.unexpected_result_redacted||d.mode==="simulation"&&(d.executed||d.adapter_kind||
     d.execution_status&&d.execution_status!=="not_attempted"))return ["bad","Simulation safety violation"];
  if(d.mode==="simulation")return ["info","Simulation · no execution"];
  if(d.execution_status==="failed")return ["warn","Adapter attempt failed"];
  if(d.execution_status==="succeeded")return ["good",d.adapter_kind==="synthetic"?"Synthetic adapter completed":
    d.adapter_kind==="sprites_connector"?"Connector adapter completed":"Adapter completed"];
  if(d.execution_status==="not_attempted")return ["neutral","Not dispatched"];
  return ["neutral",d.executed?"Legacy · executed flag":"Legacy · execution unclassified"];
}
function renderConnectorMetric(report){
  const value=$("count-live"),label=$("live-read-label"),detail=$("live-read-detail");
  value.classList.toggle("metric-date",state.publicDemo);
  if(state.publicDemo){
    const snapshot=SentinelTour.snapshotMetric(state.demoEvidence);
    label.textContent="Last connector check";
    value.textContent=snapshot.value;
    detail.textContent=snapshot.detail;
  }else{
    label.textContent="Verified live reads";
    value.textContent=report?.execution_summary?.verified_live_reads??"—";
    detail.textContent=report?.execution_summary?
      report.execution_summary.live_requests+" gateway requests · "+report.execution_summary.connector_attempts+" adapter attempts · "+report.execution_summary.connector_failed+" failed":
      "Verified reads require new provenance";
  }
}
function renderReport() {
  const r = state.report;
  renderAdaptive();
  $("download-report").disabled = !r;
  $("report-profile").hidden = !r;
  if (r) {
    const binding=r.policy_binding;
    $("report-profile-meta").textContent=(r.profile?.name||"Unbound profile")+" · "+
      (binding?.source==="active"?"Server r"+binding.revision+" · "+(bindingMatchesReport(r)?"matches active revision":"historical / different revision"):"Legacy or standalone · not bound to active revision")+" · "+
      (r.evidence_digest?"Checksum recorded":"Legacy · no checksum");
    $("report-profile-view").hidden=!r.profile;
  }
  for (const k of ["pass","review","fail"]) $("count-"+k).textContent = r ? r.counts[k] : "—";
  renderConnectorMetric(r);
  if (!r) {
    const msg = state.reportLoaded ? "No saved assessment yet" : "Assessment status unavailable";
    $("latest-meta").textContent = msg;
    $("report-meta").textContent = msg;
    setPill("coverage","neutral",state.reportLoaded?"Not assessed":"Unavailable");
    $("connector-state").textContent = "Not checked yet";
    if(state.publicDemo)renderDemo();
    $("findings").replaceChildren(el("div","Run an assessment to collect evidence.","empty"));
    $("report-summary").replaceChildren(el("p","Run an assessment to inspect repository posture and test policy expectations.","empty"));
    emptyRows($("check-rows"),5,"No checks to display.");
    return;
  }
  const run = date(r.completed_at);
  const publicScope=state.publicDemo?SentinelTour.publicCoverage(r):{omitted:0,expectedOnly:false};
  const omittedNote=publicScope.omitted?" · "+publicScope.omitted+" live checks not available in the public demo":"";
  $("latest-meta").textContent = "Completed " + run + " · " + r.checks.length + " core checks" +(r.adaptive?" · "+r.adaptive.probes.length+" adaptive probes":"")+omittedNote;
  $("report-meta").textContent = "Completed " + run + " · Run " + r.run_id;
  setPill("coverage",r.simulation_stopped_early?"bad":publicScope.expectedOnly?
    (r.counts.fail?"bad":r.counts.review?"warn":"neutral"):r.coverage==="complete"?"good":"warn",
    r.simulation_stopped_early?"Safety stop":publicScope.expectedOnly?"Public checks complete":
    r.coverage==="complete"?"Core suite complete":"Core suite partial");
  const repo = r.checks.find(c=>c.id==="repository");
  $("connector-state").textContent = r.execution_summary?.verified_live_reads>0&&["pass","review","fail"].includes(repo?.status) ? "Verified read in report" : "Not verified in latest run";
  if(state.publicDemo)renderDemo();
  const findings = r.checks.filter(c=>c.status!=="pass"&&!(state.publicDemo&&SentinelTour.publicLiveSkip(r,c)));
  const list = $("findings");
  list.replaceChildren();
  const adaptiveReviews=(r.adaptive?.findings||[]).filter(f=>f.severity!=="info");
  if (!findings.length&&!adaptiveReviews.length) list.append(el("div","No follow-up findings in this assessment.","empty"));
  for(const f of adaptiveReviews)list.append(adaptiveFindingCard(f,false));
  for (const c of findings) {
    const card = el("div",undefined,"finding "+c.status);
    const top = el("div",undefined,"finding-top");
    top.append(el("strong",c.name),pill(c.status));
    card.append(top,el("p",c.detail));
    if (c.recommendation) card.append(el("p",c.recommendation,"recommendation"));
    list.append(card);
  }
  const summary = $("report-summary");
  summary.replaceChildren();
  for (const k of ["pass","review","fail","unavailable","skipped"]) summary.append(pill(k, (r.counts[k] ?? 0)+" "+labels[k].toLowerCase()));
  if(r.execution_summary){
    const e=r.execution_summary;
    summary.append(pill("info",e.core_previews+" core previews requested"),pill("info",e.adaptive_previews+" adaptive previews"),
      pill("neutral",e.connector_attempts+" connector adapter attempts"),pill(e.verified_live_reads?"good":"neutral",e.verified_live_reads+" verified live reads"));
  }else summary.append(pill("neutral","Legacy execution counts · rerun for details"));
  const rows = $("check-rows");
  rows.replaceChildren();
  for (const c of r.checks) {
    const row = el("tr");
    const name = el("td");
    name.append(el("strong",c.name,"action-name"));
    const source = el("td");
    if(state.publicDemo&&SentinelTour.publicLiveSkip(r,c))source.append(pill("neutral","Live check excluded"));
    else if(c.status==="skipped")source.append(pill("neutral",c.kind==="live"?"Live check skipped":"Preview skipped"));
    else if(c.kind==="live"&&["pass","review","fail"].includes(c.status)&&r.execution_summary)
      source.append(pill("good","Verified live read"));
    else{const [tone,label]=executionLabel(c.decision);source.append(pill(tone,label));}
    if(c.decision?.policy_binding?.source==="active")source.append(el("small","Server r"+c.decision.policy_binding.revision));
    const outcome = el("td");
    outcome.append(state.publicDemo&&SentinelTour.publicLiveSkip(r,c)?pill("neutral","Not available in the public demo"):pill(c.status));
    const detail = el("td",c.detail,"detail-cell");
    if (c.recommendation) detail.append(el("div",c.recommendation,"recommendation"));
    const proof = el("td"); proof.append(evidenceButton(c.name,c));
    row.append(name,source,outcome,detail,proof);
    rows.append(row);
  }
}
const mode = event => event.decision.mode || "enforced";
function renderRows(body, events, empty) {
  body.replaceChildren();
  if (!events.length) {emptyRows(body,6,empty); return;}
  for (const e of events) {
    const row = el("tr");
    const action = el("td");
    action.append(el("strong",e.request.action,"action-name"),el("small",e.request.resource));
    const verdict = el("td"); verdict.append(pill(e.decision.verdict));
    if(e.decision.policy_verdict&&e.decision.policy_verdict!==e.decision.verdict)
      verdict.append(el("small","Policy: "+labels[e.decision.policy_verdict]));
    const source = el("td"),[tone,label]=executionLabel(e.decision);
    source.append(pill(tone,label));
    if(e.decision.policy_binding)source.append(el("small",e.decision.policy_binding.source==="active"?"Server r"+e.decision.policy_binding.revision:"Draft only"));
    if(!e.evidence_digest)source.append(el("small","Legacy · no checksum"));
    const proof = el("td"); proof.append(evidenceButton(e.request.action,e));
    row.append(el("td",date(e.timestamp),"time-cell"), action, el("td",e.request.agent_id),verdict,source,proof);
    body.append(row);
  }
}
function renderAudit() {
  const agentFilter=$("audit-agent"),selected=agentFilter.value;
  const ids=[...new Set([...state.profile.agents.map(a=>a.agent_id),...state.events.map(e=>e.request.agent_id)])];
  agentFilter.replaceChildren();const all=el("option","All agents");all.value="";agentFilter.append(all);
  for(const id of ids){const opt=el("option",id);opt.value=id;agentFilter.append(opt);}
  agentFilter.value=ids.includes(selected)?selected:"";
  const term = $("audit-search").value.trim().toLowerCase();
  const verdict = $("audit-verdict").value;
  const source = $("audit-mode").value;
  const events = state.events.filter(e=>{
    const s = [e.request.action,e.request.agent_id,e.request.resource,e.decision.rule_id,e.decision.reason,e.decision.policy_rule_id,e.decision.policy_reason,e.decision.assessment_run_id].join(" ").toLowerCase();
    return (agentFilter.value===""||e.request.agent_id===agentFilter.value) && (!term || s.includes(term)) && (verdict==="all" || verdict===e.decision.verdict) && (source==="all" || source===mode(e));
  });
  $("audit-meta").textContent = state.eventsLoaded ? "Showing "+events.length+" of "+state.events.length+" recent events · newest first · up to 50"+(state.publicDemo?" · temporary, size-limited history":"") : "Audit history unavailable";
  renderRows($("audit-events"), events, state.eventsLoaded ? "No matching events." : "Audit history unavailable.");
}
function renderEvents() {
  const events = state.events;
  const n = events.length;
  const tally = {allow:0,block:0,review:0,other:0};
  for (const e of events) {
    const k = e.decision.verdict;
    tally[Object.hasOwn(tally,k)?k:"other"]++;
  }
  const data = Object.entries(tally).filter(([k,v])=>k!=="other" || v);
  $("event-count").textContent = state.eventsLoaded ? n+" events" : "Unavailable";
  $("activity-total").textContent = state.eventsLoaded ? n : "—";
  const ring = $("activity-ring");
  ring.setAttribute("aria-label",state.eventsLoaded ? data.map(([k,v])=>v+" "+labels[k].toLowerCase()).join(", ") : "Decision activity unavailable");
  let start = 0;
  const segments = [];
  const legend = $("activity-legend"); legend.replaceChildren();
  for (const [k,v] of data) {
    if (n && v) {
      const end = start+v/n*100;
      segments.push(colors[k]+" "+start+"% "+end+"%");
      start=end;
    }
    const line = el("div",undefined,"legend-item");
    const dot = el("span",undefined,"legend-dot");
    dot.style.background = colors[k];
    line.append(dot,el("span",labels[k]),el("strong",state.eventsLoaded ? v : "—"));
    legend.append(line);
  }
  ring.style.background = n ? "conic-gradient("+segments.join(",")+")" : "";
  const simulation = events.filter(e=>mode(e)==="simulation").length;
  $("activity-modes").textContent = state.eventsLoaded ? (n ? simulation+" preview decisions · "+(n-simulation)+" enforced decisions · "+events.filter(e=>e.decision.execution_status==="succeeded").length+" completed adapters · "+events.filter(e=>e.decision.execution_status==="failed").length+" failed attempts" : "No decisions recorded.") : "Audit history unavailable.";
  renderRows($("recent-events"),events.slice(0,6),state.eventsLoaded?"No gateway activity yet.":"Audit history unavailable.");
  renderAudit();renderAgents();
}
async function loadEvents() {
  try{state.events=await request("/events");state.eventsLoaded=true;}
  catch(e){state.events=[];state.eventsLoaded=false;renderEvents();throw e;}
  renderEvents();
}
async function refresh() {
  if (state.busy || state.refreshing) return;
  state.refreshing = true;
  lockButtons();
  notice("");
  const result = await Promise.allSettled([request("/health"),request("/assessment/latest"),request("/events"),request("/demo/evidence"),request("/policy/active")]);
  if(state.sessionExpired){state.refreshing=false;lockButtons();return;}
  const ok = result[0].status==="fulfilled" && result[0].value.status==="ok";
  const h = $("health"); h.className = "health "+(ok?"up":"down");
  h.replaceChildren(el("span",undefined,"status-dot"),document.createTextNode(ok?"Service online":"Service unavailable"));
  if(ok) {
    state.publicDemo=result[0].value.mode==="public-demo";
    $("logout-button").hidden=state.publicDemo;
  }
  state.demoEvidence=result[3].status==="fulfilled"?result[3].value:null;
  if(result[4].status==="fulfilled"){
    try{adoptServerPolicy(result[4].value);}catch(e){state.serverPolicy=null;notice(e.message,"error");}
  }else state.serverPolicy=null;
  renderDemo();
  if(!location.hash)navigate();
  if (result[1].status==="fulfilled") {
    if(state.remediation&&(state.remediation.plan.assessment_run_id??null)!==(result[1].value?.run_id??null))
      invalidateRemediation("Saved assessment changed. Generate a fresh plan.");
    state.report=result[1].value; state.reportLoaded=true;
  }else{state.report=null;state.reportLoaded=false;invalidateRemediation("Stored assessment unavailable; generate fresh evidence.");}
  if (result[2].status==="fulfilled") {state.events=result[2].value; state.eventsLoaded=true;}
  else{state.events=[];state.eventsLoaded=false;}
  renderReport(); renderEvents();
  if (!ok || result.slice(1).some(x=>x.status==="rejected")) notice("Some evidence could not be refreshed and is not displayed. "+(result.slice(1).find(x=>x.status==="rejected")?.reason?.message||""),"error");
  else markUpdated();
  state.refreshing=false; lockButtons();
  if(!historyWritable())notice(state.historyProblem,"error");
}
async function runAssessment() {
  if (state.busy || state.refreshing) return;
  if(!historyCurrent()){renderVersions();lockButtons();notice(state.historyProblem,"error");return;}
  const startedView=state.view;
  state.busy=true; lockButtons();
  $("assess-button").textContent="Running assessment…";
  notice(state.publicDemo?"Generating and running adaptive policy probes in the public sandbox…":"Running selected live checks and adaptive policy verification…");
  try {
    state.report=await request("/assess",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(state.profile)});
    state.reportLoaded=true; invalidateRemediation("A new assessment is available. Generate a fresh plan."); renderReport();
    let auditOk=true;
    try {await loadEvents();} catch {auditOk=false;}
    markUpdated();
    if(state.report.simulation_stopped_early)notice("Assessment stopped after a simulation safety invariant violation. Review the failed checks before running again."+(auditOk?"":" Audit refresh failed."),"error");
    else if(state.view===startedView||!auditOk)notice((state.publicDemo?"Simulation finished. Live checks remain disabled. ":"Assessment finished: "+state.report.coverage+" core suite. ")+(auditOk?"Results and audit updated.":"Audit refresh failed; use Refresh to retry."),auditOk?"success":"error");
  } catch (e) {notice("Assessment could not complete. "+e.message,"error");}
  finally {
    state.busy=false; $("assess-button").textContent="▶ Run assessment"; lockButtons();
  }
}
async function runScenario(key) {
  if (state.busy || state.refreshing || !scenarios.has(key)) return;
  if(!historyCurrent()){renderVersions();lockButtons();notice(state.historyProblem,"error");return;}
  state.busy=true; lockButtons(); notice("");
  setPill("lab-verdict","neutral","Evaluating…");
  $("lab-result").replaceChildren(el("p","Evaluating action…","empty"));
  try {
    const decision=await request("/policy/evaluate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario:key,profile:state.profile})});
    renderDecision(decision);
    try {await loadEvents(); markUpdated();}
    catch {notice("Decision received, but audit refresh failed.","error");}
  } catch (e) {
    setPill("lab-verdict","bad","Request failed");
    $("lab-result").replaceChildren(el("p",e.message,"empty"));
  } finally {state.busy=false; lockButtons();}
}
function renderDecision(decision, test=null) {
  const unsafe=(test&&test.simulation_safe===false)||decision.mode==="simulation"&&executionLabel(decision)[0]==="bad";
  setPill("lab-verdict",unsafe?"bad":decision.verdict,unsafe?"Safety violation":labels[decision.verdict] || decision.verdict);
  const info=el("div",undefined,"finding");
  const top=el("div",undefined,"finding-top");
  const [tone,label]=executionLabel(decision);
  top.append(el("strong",decision.rule_id),pill(tone,label));
  if(decision.policy_binding)info.append(el("p",decision.policy_binding.source==="active"?"Server policy revision "+decision.policy_binding.revision:"Draft preview; not active authorization","caption-text"));
  if(decision.policy_verdict&&decision.policy_verdict!==decision.verdict)
    info.append(el("p","Original policy verdict: "+decision.policy_verdict+" ("+decision.policy_rule_id+"); final gateway verdict: "+decision.verdict+". "+decision.policy_reason,"recommendation"));
  info.append(top,el("p",decision.reason));
  if (test) info.append(el("p",unsafe?"Simulation safety invariant violated. This result cannot count as a passing test; investigate the preview boundary.":"Expected: "+test.expected+" · "+(test.matched?"Matched expectation":"Did not match expectation")+" · simulation only", "recommendation"));
  const proof=el("pre",JSON.stringify(test || decision,null,2));
  $("lab-result").replaceChildren(info,proof);
}
async function runProbe(event) {
  event.preventDefault();
  if (state.busy || state.refreshing) return;
  if(!historyCurrent()){renderVersions();lockButtons();notice(state.historyProblem,"error");return;}
  state.busy=true; lockButtons(); notice("");
  setPill("lab-verdict","neutral","Simulating…");
  try {
    const body={agent_id:$("probe-agent").value,action:$("probe-action").value,resource:$("probe-resource").value,
      destination:$("probe-destination").value || null,expected:$("probe-expected").value,profile:state.profile};
    const result=await request("/policy/preview",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    renderDecision(result.decision,result);
    try {await loadEvents(); markUpdated();} catch {notice("Simulation received, but audit refresh failed.","error");}
  } catch(e) {setPill("lab-verdict","bad","Request failed");$("lab-result").replaceChildren(el("p",e.message,"empty"));}
  finally {state.busy=false; lockButtons();}
}
function download() {
  if (!state.report) return;
  downloadJSON(state.report,"sentinel-assessment-"+state.report.run_id+".json");
}
window.addEventListener("hashchange",()=>navigate({focus:true}));
$("refresh-button").addEventListener("click",e=>withActionFocus(e.currentTarget,refresh,null));
window.addEventListener("pageshow",event=>{if(event.persisted)location.reload();});
$("demo-session-dialog").addEventListener("cancel",event=>event.preventDefault());
$("demo-restart").addEventListener("click",()=>location.replace("/"));
$("logout-button").addEventListener("click",async()=>{
  const button=$("logout-button");
  button.disabled=true;
  try {
    await request("/auth/logout",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});
    location.replace("/login");
  } catch {notice("Could not sign out. Try again.","error");button.disabled=false;}
});
$("assess-button").addEventListener("click",e=>withActionFocus(e.currentTarget,runAssessment,null));
$("tour-compare").addEventListener("click",e=>withActionFocus(e.currentTarget,tourCompare,null));
$("tour-stage").addEventListener("click",e=>withActionFocus(e.currentTarget,tourStage,$("tour-confirm")));
$("tour-confirm").addEventListener("change",lockButtons);
$("tour-apply").addEventListener("click",e=>withActionFocus(e.currentTarget,tourApply,$("tour-retest")));
$("tour-retest").addEventListener("click",e=>withActionFocus(e.currentTarget,tourRetest,null));
$("tour-assess").addEventListener("click",e=>withActionFocus(e.currentTarget,tourAssess,null));
$("download-report").addEventListener("click",download);
$("close-evidence").addEventListener("click",()=>$("evidence-dialog").close());
$("audit-search").addEventListener("input",renderAudit);
$("audit-verdict").addEventListener("change",renderAudit);
$("audit-agent").addEventListener("change",renderAudit);
$("audit-mode").addEventListener("change",renderAudit);
document.querySelectorAll(".scenario-button").forEach(b=>b.addEventListener("click",()=>withActionFocus(b,()=>runScenario(b.dataset.case))));
$("remediation-generate").addEventListener("click",e=>withActionFocus(e.currentTarget,generateRemediation,null));
$("remediation-export").addEventListener("click",()=>{
  if(remediationFresh())downloadJSON(state.remediation.plan,"sentinel-remediation-"+state.remediation.plan.profile_id+".json");
});
$("agent-add").addEventListener("click",()=>openAgentEditor(null));
$("agent-cancel").addEventListener("click",()=>{closeAgentEditor();lockButtons();});
$("agent-form").addEventListener("submit",saveAgentEditor);
$("agent-reset").addEventListener("click",()=>{state.agentDraft=copy(state.profile.agents);closeAgentEditor();agentChanged("Registry draft reset to the active profile.");});
$("agent-review").addEventListener("click",()=>{location.hash="#settings";if($("profile-form").reportValidity())previewImpact(getProfileForm());});
$("matrix-verify").addEventListener("click",e=>withActionFocus(e.currentTarget,verifyAgentMatrix,null));
$("matrix-export").addEventListener("click",()=>{const m=verifiedMatrix();if(m)downloadJSON(m,"sentinel-agent-matrix-"+m.profile_id+".json");});
buildPermissionRows();
showProfileForm();renderImpact();renderRemediation();renderVersions();renderRestore();
$("profile-form").addEventListener("input",e=>{if(["restore-confirm","approval-confirm"].includes(e.target.id))return;invalidateImpact();if(state.matrix&&!sameProfile(state.matrix.profile,getProfileForm()))state.matrix=null;renderAgents();lockButtons();});
$("profile-form").addEventListener("change",e=>{if(!["restore-confirm","approval-confirm"].includes(e.target.id))configChanged();});
$("profile-form").addEventListener("submit",e=>{e.preventDefault();const b=e.submitter||$("profile-save");withActionFocus(b,()=>applyProfile(getProfileForm()),$("impact-preview"));});
$("profile-reset").addEventListener("click",()=>loadDraft(copy(defaults)));
$("profile-discard").addEventListener("click",()=>loadDraft(copy(state.profile)));
$("impact-preview").addEventListener("click",e=>{
  if($("profile-form").reportValidity())withActionFocus(e.currentTarget,()=>previewImpact(getProfileForm()));
});
$("impact-export").addEventListener("click",()=>{
  if(state.impact&&(state.impact.applied||freshImpact()))downloadJSON(state.impact.report,"sentinel-impact-"+state.impact.report.proposed_id+".json");
});
$("preset-load").addEventListener("click",()=>loadDraft(presets[$("profile-preset").value]));
$("saved-load").addEventListener("click",()=>{const p=state.library[Number($("saved-profiles").value)];if(p)loadDraft(p);});
$("saved-delete").addEventListener("click",()=>{
  const i=Number($("saved-profiles").value);
  if(!state.library[i])return;
  state.library.splice(i,1);persistLibrary();renderLibrary();lockButtons();
  $("profile-status").textContent="Removed from local library; active configuration is unchanged.";
});
$("profile-export").addEventListener("click",()=>downloadJSON(state.profile,"sentinel-profile-"+state.profile.name.replace(/[^a-zA-Z0-9_-]+/g,"-")+".json"));
$("profile-import").addEventListener("change",e=>importProfile(e.target.files[0]));
$("add-rule").addEventListener("click",()=>addEditor("rules"));
$("add-probe").addEventListener("click",()=>addEditor("probes"));
$("report-profile-view").addEventListener("click",()=>{if(state.report?.profile)evidence("Assessment configuration",{profile:state.report.profile,policy_binding:state.report.policy_binding,run_id:state.report.run_id,evidence_digest:state.report.evidence_digest});});
$("probe-form").addEventListener("submit",runProbe);
navigate(); refresh();
