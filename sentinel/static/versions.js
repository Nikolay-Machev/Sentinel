"use strict";

/* Bounded client-owned journal. Single write contains the active snapshot
   and history. Entries are local records, not signed administrative evidence. */
(function(root){
  const LIMIT=20, MAX_BYTES=2_000_000, KEY="sentinel.policy-journal.v1";
  const copy=value=>JSON.parse(JSON.stringify(value));
  const id=value=>typeof value==="string"&&/^profile-[0-9a-f]{16}$/.test(value);
  const integer=value=>Number.isSafeInteger(value)&&value>=0;
  const fields=["restricted","relaxed","newly_allowed","manual_removed","previous_expectations_broken","evaluated_scopes"];
  const canonical=v=>Array.isArray(v)?v.map(canonical):v&&typeof v==="object"?Object.fromEntries(Object.keys(v).sort().map(k=>[k,canonical(v[k])])):v;
  const equal=(a,b)=>JSON.stringify(canonical(a))===JSON.stringify(canonical(b));
  const first=(profile,legacy=false,at=new Date().toISOString())=>({
    schema:1,entries:[{version:1,parent:null,restored_from:null,source:legacy?"migration":"initial",at,
      profile:copy(profile),profile_id:null,review:null}]
  });
  function parse(raw,normalize){
    if(typeof raw!=="string"||raw.length>MAX_BYTES)return null;
    try{
      const journal=JSON.parse(raw);
      if(!journal||journal.schema!==1||!Array.isArray(journal.entries)||!journal.entries.length||journal.entries.length>LIMIT)return null;
      const entries=[];
      for(const e of journal.entries){
        if(!e||!integer(e.version)||e.version<1||typeof e.at!=="string"||e.at.length>40||!Number.isFinite(Date.parse(e.at)))return null;
        if(e.parent!==(e.version===1?null:e.version-1)||entries.length&&e.version!==entries.at(-1).version+1)return null;
        const p=normalize(e.profile);
        if(!p)return null;
        const initial=e.version===1;
        if(initial){
          if(!["initial","migration"].includes(e.source)||e.profile_id!==null||e.review!==null||e.restored_from!==null)return null;
        }else if(e.source==="sync"){
          if(!id(e.profile_id)||e.review!==null||e.restored_from!==null||
             (entries.length&&equal(entries.at(-1).profile,p)))return null;
        }else{
          if(!["apply","rollback"].includes(e.source)||!id(e.profile_id)||!e.review||!id(e.review.current_id)||
             !fields.every(k=>integer(e.review[k]))||!Array.isArray(e.review.warnings)||e.review.warnings.length>12||
             !e.review.warnings.every(w=>typeof w==="string"&&w.length<=500))return null;
          if(e.source==="rollback"?(!integer(e.restored_from)||e.restored_from<1||e.restored_from>=e.parent):e.restored_from!==null)return null;
          const parent=entries.at(-1),target=entries.find(v=>v.version===e.restored_from);
          if(parent?.profile_id&&e.review.current_id!==parent.profile_id)return null;
          if(parent&&equal(parent.profile,p))return null;
          if(target&&(!equal(target.profile,p)||(target.profile_id&&target.profile_id!==e.profile_id)))return null;
        }
        entries.push({version:e.version,parent:e.parent,restored_from:e.restored_from,source:e.source,at:e.at,
          profile:copy(p),profile_id:e.profile_id,review:initial||e.source==="sync"?null:{current_id:e.review.current_id,
            ...Object.fromEntries(fields.map(k=>[k,e.review[k]])),warnings:copy(e.review.warnings)}});
      }
      return {schema:1,entries};
    }catch{return null;}
  }
  const head=journal=>journal.entries.at(-1);
  function append(journal,profile,comparison,restoredFrom=null,warnings=[],same,at=new Date().toISOString()){
    const previous=head(journal);
    if(!comparison?.proposed_consistent||!same(comparison.current_profile,previous.profile)||!same(comparison.proposed_profile,profile))
      throw new Error("A fresh comparison of the exact applied and proposed profiles is required.");
    if(previous.profile_id&&comparison.current_id!==previous.profile_id)
      throw new Error("The current profile identifier differs from the recorded version.");
    if(same(previous.profile,profile))return journal;
    if(restoredFrom!==null){
      const target=journal.entries.find(e=>e.version===restoredFrom);
      if(!target||target.version===previous.version||!same(target.profile,profile))
        throw new Error("The rollback target is no longer the exact retained version.");
    }
    const summary=comparison.summary;
    const review={current_id:comparison.current_id,restricted:summary.restricted,relaxed:summary.relaxed,
      newly_allowed:summary.newly_allowed,manual_removed:summary.manual_removed,
      previous_expectations_broken:summary.previous_expectations_broken,evaluated_scopes:comparison.evaluated_scopes,warnings:copy(warnings)};
    const entry={version:previous.version+1,parent:previous.version,restored_from:restoredFrom,
      source:restoredFrom===null?"apply":"rollback",at,profile:copy(profile),profile_id:comparison.proposed_id,review};
    return {schema:1,entries:[...journal.entries,entry].slice(-LIMIT)};
  }
  function sync(journal,profile,profileId,at=new Date().toISOString()){
    const previous=head(journal);
    if(equal(previous.profile,profile))return journal;
    const entry={version:previous.version+1,parent:previous.version,restored_from:null,source:"sync",
      at,profile:copy(profile),profile_id:profileId,review:null};
    return {schema:1,entries:[...journal.entries,entry].slice(-LIMIT)};
  }
  function write(storage,expected,journal,normalize){
    // Reject corrupt or stale data before updating the authoritative journal.
    // localStorage has no multi-tab transaction; this is a best-effort stale-tab guard.
    if(storage.getItem(KEY)!==expected)throw new Error("Policy history changed in another tab. Reload before applying.");
    const raw=JSON.stringify(journal);
    if(!parse(raw,normalize))throw new Error("Version history could not be validated.");
    storage.setItem(KEY,raw);
    return raw;
  }
  const api={KEY,LIMIT,MAX_BYTES,first,parse,head,append,sync,write};
  if(typeof module==="object"&&module.exports)module.exports=api;
  else root.SentinelVersions=Object.freeze(api);
})(globalThis);
