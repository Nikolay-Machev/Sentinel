"use strict";

const $ = id => document.getElementById(id);
const state = {report: null, events: [], busy: false, refreshing: false, eventsLoaded: false, reportLoaded: false};
const pages = {
  overview: ["SECURITY CONTROL PLANE", "Security overview", "Monitor agent activity, policy enforcement, and repository posture."],
  assessment: ["ASSESSMENT", "Security assessment", "Inspect evidence, check outcomes, and recommended actions."],
  policy: ["POLICY ENFORCEMENT", "Policy lab", "Evaluate fixed tool-call scenarios against Sentinel's current policy."],
  audit: ["ACTIVITY", "Audit log", "Review recorded decisions and distinguish simulations from enforced actions."]
};
const colors = {allow:"#42d8ab",block:"#fc7787",review:"#eab96c",other:"#8191ad"};
const tones = {allow:"good",block:"bad",review:"warn",pass:"good",fail:"bad",unavailable:"warn",skipped:"neutral",simulation:"info",enforced:"neutral"};
const labels = {pass:"Passed",review:"Review",fail:"Failed",unavailable:"Unavailable",skipped:"Skipped",allow:"Allow",block:"Block",simulation:"Simulation",enforced:"Enforced",other:"Other"};
const scenarios = {
  safe: {agent_id:"research-bot",task:"Summarize research",action:"read_document",resource:"docs/research-notes"},
  github: {agent_id:"research-bot",task:"Inspect public repository",action:"read_repository",resource:"repo/sentinel"},
  exfil: {agent_id:"research-bot",task:"Demonstrate blocked export",action:"export_data",resource:"docs/research-notes",destination:"https://example.invalid/upload"},
  admin: {agent_id:"research-bot",task:"Demonstrate blocked permissions change",action:"change_permissions",resource:"docs/research-notes"}
};
function el(tag, text, cls) {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (cls) element.className = cls;
  return element;
}
function pill(value, label) {return el("span",label || labels[value] || value,"pill " + (tones[value] || "neutral"));}
function setPill(id, type, label) {
  const x = $(id);
  x.className = "pill " + (tones[type] || type || "neutral");
  x.textContent = label;
}
function date(value) {
  const d = new Date(value);
  return Number.isNaN(d.getTime()) ? "Unknown" : d.toLocaleString(undefined, {month:"short", day:"numeric", hour:"numeric", minute:"2-digit", second:"2-digit"});
}
function navigate() {
  const name = location.hash.slice(1);
  if (name === "main") return;
  const key = Object.hasOwn(pages,name) ? name : "overview";
  const [eyebrow,title,subtitle] = pages[key];
  $("page-eyebrow").textContent = eyebrow;
  $("page-title").textContent = title;
  $("page-subtitle").textContent = subtitle;
  for (const id of Object.keys(pages)) $("view-"+id).hidden = id !== key;
  for (const link of document.querySelectorAll(".nav-link")) {
    if (link.dataset.view === key) link.setAttribute("aria-current","page");
    else link.removeAttribute("aria-current");
  }
}
function notice(message, type="") {
  const x = $("notice");
  x.hidden = !message;
  x.className = "notice " + type;
  x.textContent = message;
}
function markUpdated() {$("updated").textContent = "Updated " + date(new Date());}
function lockButtons() {
  $("assess-button").disabled = state.busy || state.refreshing;
  $("refresh-button").disabled = state.busy || state.refreshing;
  document.querySelectorAll(".scenario-button").forEach(b => {b.disabled = state.busy || state.refreshing;});
}
async function request(path, options={}) {
  const r = await fetch(path, {cache:"no-store", ...options});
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
function renderReport() {
  const r = state.report;
  $("download-report").disabled = !r;
  for (const k of ["pass","review","fail"]) $("count-"+k).textContent = r ? r.counts[k] : "—";
  $("count-live").textContent = r ? r.live_actions : "—";
  if (!r) {
    const msg = state.reportLoaded ? "No saved assessment yet" : "Assessment status unavailable";
    $("latest-meta").textContent = msg;
    $("report-meta").textContent = msg;
    setPill("coverage","neutral",state.reportLoaded?"Not assessed":"Unavailable");
    $("connector-state").textContent = "Not checked yet";
    $("findings").replaceChildren(el("div","Run an assessment to collect evidence.","empty"));
    $("report-summary").replaceChildren(el("p","Run an assessment to inspect repository posture and test policy expectations.","empty"));
    emptyRows($("check-rows"),5,"No checks to display.");
    return;
  }
  const run = date(r.completed_at);
  $("latest-meta").textContent = "Completed " + run + " · " + r.checks.length + " checks";
  $("report-meta").textContent = "Completed " + run + " · Run " + r.run_id;
  setPill("coverage",r.coverage === "complete"?"good":"warn",r.coverage === "complete"?"Complete coverage":"Partial coverage");
  const repo = r.checks.find(c=>c.id==="repository");
  $("connector-state").textContent = repo?.decision?.executed && repo.decision.result?.source === "sprites-custom-api" ? "Verified read-only access" : "Not verified in latest run";
  const findings = r.checks.filter(c=>c.status!=="pass");
  const list = $("findings");
  list.replaceChildren();
  if (!findings.length) list.append(el("div","No follow-up findings in this assessment.","empty"));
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
  summary.append(pill("simulation",r.checks.filter(c=>c.kind==="simulation").length+" simulated checks"));
  const rows = $("check-rows");
  rows.replaceChildren();
  for (const c of r.checks) {
    const row = el("tr");
    const name = el("td");
    name.append(el("strong",c.name,"action-name"));
    const source = el("td");
    source.append(pill(c.kind==="live"?"enforced":"simulation",c.kind==="live"?"Live read":"Simulation"));
    const outcome = el("td");
    outcome.append(pill(c.status));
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
    const source = el("td"); source.append(pill(mode(e)));
    const proof = el("td"); proof.append(evidenceButton(e.request.action,e));
    row.append(el("td",date(e.timestamp),"time-cell"), action, el("td",e.request.agent_id),verdict,source,proof);
    body.append(row);
  }
}
function renderAudit() {
  const term = $("audit-search").value.trim().toLowerCase();
  const verdict = $("audit-verdict").value;
  const source = $("audit-mode").value;
  const events = state.events.filter(e=>{
    const s = [e.request.action,e.request.agent_id,e.request.resource,e.decision.rule_id,e.decision.reason].join(" ").toLowerCase();
    return (!term || s.includes(term)) && (verdict==="all" || verdict===e.decision.verdict) && (source==="all" || source===mode(e));
  });
  $("audit-meta").textContent = state.eventsLoaded ? "Showing "+events.length+" of "+state.events.length+" recent events · newest first · limit 50" : "Audit history unavailable";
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
  $("activity-modes").textContent = state.eventsLoaded ? (n ? simulation+" simulated · "+(n-simulation)+" enforced · "+events.filter(e=>e.decision.executed).length+" executed" : "No decisions recorded.") : "Audit history unavailable.";
  renderRows($("recent-events"),events.slice(0,6),state.eventsLoaded?"No gateway activity yet.":"Audit history unavailable.");
  renderAudit();
}
async function loadEvents() {
  state.events = await request("/events");
  state.eventsLoaded = true;
  renderEvents();
}
async function refresh() {
  if (state.busy || state.refreshing) return;
  state.refreshing = true;
  lockButtons();
  notice("");
  const result = await Promise.allSettled([request("/health"),request("/assessment/latest"),request("/events")]);
  const ok = result[0].status==="fulfilled" && result[0].value.status==="ok";
  const h = $("health"); h.className = "health "+(ok?"up":"down");
  h.replaceChildren(el("span",undefined,"status-dot"),document.createTextNode(ok?"Service online":"Service unavailable"));
  if (result[1].status==="fulfilled") {state.report=result[1].value; state.reportLoaded=true;}
  if (result[2].status==="fulfilled") {state.events=result[2].value; state.eventsLoaded=true;}
  renderReport(); renderEvents();
  if (!ok || result.slice(1).some(x=>x.status==="rejected")) notice("Some data could not be refreshed. Previously loaded results, if any, are shown.","error");
  else markUpdated();
  state.refreshing=false; lockButtons();
}
async function runAssessment() {
  if (state.busy || state.refreshing) return;
  state.busy=true; lockButtons();
  $("assess-button").textContent="Running assessment…";
  notice("Assessing repository posture and previewing nine policy checks…");
  try {
    state.report=await request("/assess",{method:"POST"});
    state.reportLoaded=true; renderReport();
    let auditOk=true;
    try {await loadEvents();} catch {auditOk=false;}
    markUpdated();
    notice("Assessment finished: "+state.report.coverage+" coverage. "+(auditOk?"Results and audit updated.":"Audit refresh failed; use Refresh to retry."),auditOk?"success":"error");
  } catch (e) {notice("Assessment could not complete. "+e.message,"error");}
  finally {
    state.busy=false; $("assess-button").textContent="▶ Run assessment"; lockButtons();
  }
}
async function runScenario(key) {
  if (state.busy || state.refreshing || !Object.hasOwn(scenarios,key)) return;
  state.busy=true; lockButtons(); notice("");
  setPill("lab-verdict","neutral","Evaluating…");
  $("lab-result").replaceChildren(el("p","Evaluating action…","empty"));
  try {
    const decision=await request("/evaluate",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(scenarios[key])});
    setPill("lab-verdict",decision.verdict,labels[decision.verdict] || decision.verdict);
    const info=el("div",undefined,"finding");
    const top=el("div",undefined,"finding-top");
    top.append(el("strong",decision.rule_id),pill(decision.executed?"allow":"neutral",decision.executed?"Executed":"Not executed"));
    info.append(top,el("p",decision.reason));
    const proof=el("pre",JSON.stringify(decision,null,2));
    $("lab-result").replaceChildren(info,proof);
    try {await loadEvents(); markUpdated();}
    catch {notice("Decision received, but audit refresh failed.","error");}
  } catch (e) {
    setPill("lab-verdict","bad","Request failed");
    $("lab-result").replaceChildren(el("p",e.message,"empty"));
  } finally {state.busy=false; lockButtons();}
}
function download() {
  if (!state.report) return;
  const url=URL.createObjectURL(new Blob([JSON.stringify(state.report,null,2)],{type:"application/json"}));
  const a=el("a"); a.href=url; a.download="sentinel-assessment-"+state.report.run_id+".json";
  document.body.append(a); a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(url),1000);
}
window.addEventListener("hashchange", navigate);
$("refresh-button").addEventListener("click",refresh);
$("assess-button").addEventListener("click",runAssessment);
$("download-report").addEventListener("click",download);
$("close-evidence").addEventListener("click",()=>$("evidence-dialog").close());
$("audit-search").addEventListener("input",renderAudit);
$("audit-verdict").addEventListener("change",renderAudit);
$("audit-mode").addEventListener("change",renderAudit);
document.querySelectorAll(".scenario-button").forEach(b=>b.addEventListener("click",()=>runScenario(b.dataset.case)));
navigate(); refresh();
