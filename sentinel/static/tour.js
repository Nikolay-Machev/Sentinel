/* Pure helpers for the public demonstration; never grant or execute permissions. */
(function(root,factory){
  const api=factory();
  if(typeof module==="object"&&module.exports)module.exports=api;
  else root.SentinelTour=api;
})(typeof globalThis!=="undefined"?globalThis:this,()=>{
  "use strict";
  const restriction={action:"read_document",resource:"docs/research-notes",verdict:"block"};
  function restrict(profile){
    const draft=JSON.parse(JSON.stringify(profile));
    const agent=draft.agents?.find(a=>a.agent_id==="research-bot");
    if(!agent||!Array.isArray(agent.restrictions))return null;
    const existing=agent.restrictions.find(r=>r.action===restriction.action&&r.resource===restriction.resource);
    if(existing?.verdict==="block")return null;
    if(existing)existing.verdict="block";
    else {
      if(agent.restrictions.length>=4)return null;
      agent.restrictions.push({...restriction});
    }
    return draft;
  }
  function bound(decision,active){
    const b=decision?.policy_binding;
    return !!active&&!!b&&b.source==="active"&&b.revision===active.revision&&
      b.approval_id===active.approval_id&&b.baseline_digest===active.baseline_digest&&
      decision.profile_id===active.profile_id;
  }
  function approved(target,active,equal){
    return !!target&&!!active&&active.state_id===target.state_id&&
      active.revision===target.revision+1&&!!active.approval_id&&
      equal(active.profile,target.profile);
  }
  function allowed(d){
    return d?.verdict==="allow"&&d.mode==="enforced"&&d.executed===true&&
      d.adapter_kind==="synthetic"&&d.execution_status==="succeeded"&&!d.unexpected_result_redacted;
  }
  function blocked(d){
    return d?.verdict==="block"&&d.executed===false&&
      d.execution_status==="not_attempted"&&!d.adapter_kind&&!d.unexpected_result_redacted;
  }
  // Only these two server-declared public omissions are intentional.
  // Never suppress an unexpected skip, unavailable check, or failure.
  function publicLiveSkip(report,check){
    return report?.environment==="public-demo"&&check?.kind==="live"&&
      check.status==="skipped"&&["repository","branch"].includes(check.id);
  }
  function publicCoverage(report){
    const omitted=(report?.checks||[]).filter(c=>publicLiveSkip(report,c)).length;
    const expectedOnly=omitted>0&&report.coverage==="partial"&&
      !report.simulation_stopped_early&&!report.counts?.unavailable&&
      report.counts?.skipped===omitted;
    return {omitted,expectedOnly};
  }
  function historicalLabel(before,exportDecision){
    const revision=before?.policy_binding?.revision;
    return Number.isInteger(revision)&&revision>=1&&allowed(before)&&blocked(exportDecision)&&
      exportDecision.policy_binding?.revision===revision?
      "Completed on revision "+revision:"Earlier comparison";
  }
  function guidedWarning(warning){
    // Display only: server acknowledgement strings remain unchanged.
    return warning==="Agent registration, lifecycle, metadata or exact resource restrictions would change."?
      "research-bot will lose access to the research notes.":warning;
  }
  function snapshotMetric(evidence){
    const checked=new Date(evidence?.verified_at??NaN);
    if(!evidence||Number.isNaN(checked.getTime()))
      return {value:"—",detail:"No historical snapshot available"};
    return {value:checked.toLocaleDateString(undefined,{month:"short",day:"numeric"}),
      detail:(evidence.main_protected===true?"Main protected":evidence.main_protected===false?
        "Main needs review":"Main protection not checked")+" at snapshot · historical only"};
  }
  return {restrict,bound,approved,allowed,blocked,publicLiveSkip,publicCoverage,historicalLabel,guidedWarning,snapshotMetric};
});
