"use strict";
/* One read-only presentation of the same sanitized live status used by the
   technical dashboard. No timers, vendor calls, simulated progress or commands. */
(() => {
  // Preserve the internal twelve-state model (including publication gates),
  // but expose only the ten business milestones and eleven panel rows.
  const STEPS = [
    "Release commit validation", "Packaging", "Upload to SODIACS",
    "Security scan", "Security review preparation", "Release approval",
    "Sign release", "Signature verification", "Publish release",
    "Customer notification", "Download software", "Customize deployment"
  ];
  const MILESTONES = [
    [0,"Release ready"],[1,"Packaging"],[2,"Upload to SODIACS"],
    [3,"Security scan"],[4,"Security review"],[5,"Release approval"],
    [6,"Sign release"],[8,"Publish release"],[10,"Download software"],[11,"Customize deployment"]
  ];
  const PANEL_GROUPS = [[0,1,2],[3,4,5],[6,7,8],[10,11]];
  const SCAN_ARCHIVES = ["scan-report.json","vulns.json","vulns.pdf","sbom.json","vex.json",
                         "scan-detail.json","scan-summary.json","upload-file.json"];
  const label = {
    pending: "Pending", complete: "Complete", active: "In progress",
    waiting: "Awaiting action", blocked: "Blocked", failed: "Stopped",
    unknown: "Status unavailable"
  };
  const glyph = {pending:"·", complete:"✓", active:"●", waiting:"!", blocked:"–", failed:"×", unknown:"?"};
  function newerRun(id, previous) {
    if (!/^[1-9][0-9]{0,18}$/.test(String(id||""))) return false;
    if (!/^[1-9][0-9]{0,18}$/.test(String(previous||""))) return true;
    id=String(id); previous=String(previous);
    return id.length>previous.length || (id.length===previous.length && id>previous);
  }
  function freshQueue(listener, build, now) {
    if (build?.building || !["polling","submitting","listening"].includes(listener?.phase)) return null;
    // A snapshot includes historical events; show a newly detected push only
    // while fresh, and only if it is newer than the displayed Jenkins run.
    const latest=(Array.isArray(listener?.events)?listener.events:[]).slice().reverse()
      .find(e=>["run_detected","queued","needs_reconciliation"].includes(e.kind));
    if (!latest || latest.kind==="needs_reconciliation" || !newerRun(latest.run_id,build?.github_run_id)) return null;
    const lifetime=Math.min(600,Math.max(180,(listener.interval_seconds||60)*3));
    if (!Number.isFinite(latest.at) || latest.at>now+15 || now-latest.at>lifetime) return null;
    return latest;
  }
  function derive(build, listener, availability="available", now=Date.now()/1000) {
    const s=Array(12).fill("pending"), notes={10:"Manual",11:"Manual"};
    let status="Waiting for a release", message="Push a commit to start the secure release journey.", tone="idle", connection="Connecting to live pipeline", dot="idle";
    let release="Awaiting a release";
    let archive={state:"pending",note:"Awaiting signing"};
    const make=()=>{
      const milestones=MILESTONES.map(([source,name])=>({source,name,state:s[source],note:notes[source]||label[s[source]]}));
      const panels=PANEL_GROUPS.map(ids=>ids.map(id=>id===7?{id,...archive}:{id,state:s[id],note:notes[id]||label[s[id]]}));
      return {states:s,notes,milestones,panels,status,message,tone,connection,dot,release,
              done:milestones.filter(m=>m.state==="complete").length};
    };
    const queued=freshQueue(listener,build,now);
    if (availability==="connecting" && !queued) {
      status="Connecting…"; message="Waiting for the live pipeline.";
      return make();
    }
    if (queued) {
      s[0]="waiting"; notes[0]=queued.kind==="queued"?"Queued in Jenkins":"Push detected";
      status=queued.kind==="queued"?"Release queued":"GitHub push detected";
      message=availability==="unavailable"?"GitHub push observed; Jenkins monitoring is unavailable.":"Successful GitHub push detected. Waiting for Jenkins to validate the release.";
      tone="waiting"; dot=availability==="unavailable"?"unavailable":"live";
      connection=availability==="unavailable"?"Jenkins monitoring unavailable":"Live GitHub listener";
      release=queued.sha?"Commit "+queued.sha.slice(0,12):"GitHub run "+queued.run_id;
      return make();
    }
    if (!build) {
      connection=availability==="unavailable"?"Live build status unavailable":"Live pipeline";
      dot=availability==="unavailable"?"unavailable":"live";
      if (availability==="unavailable") {
        status="Awaiting live build status"; message="No build status received. Check the technical dashboard if a push has already been made."; tone="waiting";
      }
      return make();
    }
    const marks=new Set(Array.isArray(build.stage_history)?build.stage_history:[]);
    if (build.stage) marks.add(build.stage);
    const events=Array.isArray(build.events)?build.events:[];
    const success=e=>Number.isInteger(e.status)&&e.status>=200&&e.status<300;
    const uploadDone=events.some(e=>e.api==="SODIACS"&&e.method==="POST"&&/\/uploads\/[^/]+\/complete$/.test(e.path)&&success(e));
    const scanTouched=events.some(e=>e.api==="SODIACS"&&(
      (e.method==="POST"&&/\/scans$/.test(e.path)&&success(e)) ||
      (e.method==="GET"&&/\/scans\/[^/]+(?:\/(?:summary|download))?$/.test(e.path)&&success(e)) ||
      (e.method==="POLL"&&e.path==="Scan status")
    ));
    const scanDone=events.some(e=>e.api==="SODIACS"&&(
      (e.method==="POLL"&&e.path==="Scan status"&&e.status==="Completed") ||
      (e.method==="GET"&&/\/scans\/[^/]+\/(?:summary|download)$/.test(e.path)&&success(e))
    ));
    // The archive is created after checkout, before any package creation/upload
    // request. Do not claim packaging completed merely because Git checkout did.
    const packagePrepared=marks.has("SCAN_COMPLETE")||uploadDone||scanTouched||scanDone||
      events.some(e=>e.api==="SODIACS"&&(
        (e.method==="POST"&&e.path==="/SoftwarePackages")||
        /^\/SoftwarePackages\/[^/]+\/uploads(?:\/|$)/.test(e.path)
      ));
    if (marks.has("PUSH_VALIDATED")) {s[0]="complete";notes[0]="Release commit validated";}
    else if (marks.has("VALIDATING_PUSH")) s[0]="active";
    else if (build.stage==="QUEUED") {s[0]="waiting";notes[0]="Queued";}
    if (packagePrepared) {s[1]="complete";notes[1]="Source package prepared";}
    else if (marks.has("CHECKOUT")||marks.has("CHECKOUT_COMPLETE")||marks.has("SCANNING")) s[1]="active";
    if (marks.has("SCAN_COMPLETE")) {s[2]=s[3]=s[4]="complete";notes[4]="Reports ready for security review";}
    else if (marks.has("SCANNING")) {
      // Later scan events prove package availability even when earlier events
      // were truncated or the pipeline resumed an already-uploaded package.
      // Report download-link success alone does not prove report retrieval.
      if (uploadDone||scanTouched||scanDone) s[2]="complete";
      else if (packagePrepared) s[2]="active";
      if (scanDone) {s[3]="complete";s[4]="active";}
      else if (s[2]==="complete") s[3]="active";
      if (s[3]==="active") {
        const lastPoll=events.slice().reverse().find(e=>e.api==="SODIACS"&&e.method==="POLL"&&e.path==="Scan status");
        if (lastPoll && ["Failed","Cancelled","Canceled"].includes(lastPoll.status)) s[3]="failed";
        else if (lastPoll && ["Pending","Queued","Created","InProgress","Running","Processing","Submitted","Preparing","Finalizing"].includes(lastPoll.status)) notes[3]="In progress · "+lastPoll.status;
      }
    }
    if (marks.has("APPROVED")) s[5]="complete";
    else if (marks.has("WAITING_APPROVAL")) {s[5]="waiting";notes[5]="Awaiting approval";}
    if (marks.has("SIGNED_UNVERIFIED")) {s[6]="complete";notes[6]="Signatures received";}
    else if (marks.has("SIGNING")) s[6]="active";
    if (marks.has("PUBLICATION_BLOCKED")||build.publication_status==="blocked") s[7]=s[8]="blocked";
    const published=build.publication_status==="published";
    const notified=published&&build.notification_ready===true;
    if (published) {s[7]=s[8]="complete";s[9]=notified?"complete":"waiting";}
    if (notified) {s[10]="waiting";notes[10]="Manual download ready";}
    // The live pipeline does not observe customer terminal commands.
    // Neither download nor build can be marked complete from signing/publication.
    const scanOnly=build.stop_reason==="Scan-only mode — signing not enabled";
    // Archiving is its own panel row; it must never inherit the old signature
    // verification state. Require the actual archived report files and signing
    // manifest from this build, not just a signing or publication marker.
    const artifacts=new Set(Array.isArray(build.artifacts)?build.artifacts:[]);
    const reportsArchived=marks.has("SCAN_COMPLETE")&&SCAN_ARCHIVES.every(name=>artifacts.has("source/evidence/"+name));
    const signaturesArchived=marks.has("SIGNED_UNVERIFIED")&&artifacts.has("source/signing/signatures.json");
    if (reportsArchived&&signaturesArchived) archive={state:"complete",note:"Scan reports and signing manifest archived"};
    else if (marks.has("SIGNED_UNVERIFIED")) {
      archive=build.building&&!marks.has("PUBLICATION_BLOCKED")&&build.publication_status!=="blocked"
        ?{state:"active",note:"Waiting for archived evidence"}
        :{state:"unknown",note:"Complete archive not confirmed"};
    } else if (scanOnly) {
      archive={state:"blocked",note:reportsArchived?"Scan evidence archived; signing not enabled":"Signing not enabled"};
    } else if (reportsArchived) {
      archive={state:"pending",note:"Scan evidence archived; awaiting signing"};
    }
    if (scanOnly&&marks.has("SCAN_COMPLETE")) {
      s[5]="blocked";notes[5]="Review gate not reached";
      s[6]="blocked";notes[6]="Signing not enabled";
    } else if (!build.building && build.result && build.result!=="SUCCESS") {
        const active=s.findIndex(v=>v==="active"||v==="waiting");
        if (active>=0&&!notified) {s[active]="failed";delete notes[active];}
        else if (!published&&!s.includes("blocked")&&!s.includes("failed")) {
          const next=s.findIndex(v=>v==="pending");
          if (next>=0&&next<9) s[next]="failed";
        }
    }
    // When an internal verification gate stops the pipeline, represent its
    // business consequence on the publication milestone, not a hidden stage.
    if(s[7]==="failed"&&s[8]==="pending"){s[8]="blocked";notes[8]="Release gate not satisfied";}
    // A finished build must never keep a running animation, even if it
    // ended between stage markers.
    if (!build.building) for(let i=0;i<s.length;i++) if(s[i]==="active") {s[i]="unknown";delete notes[i];}
    release=[build.build?"Release #"+build.build:"",build.commit?"commit "+build.commit.slice(0,12):""].filter(Boolean).join(" · ")||"Live release";
    connection="Live Jenkins pipeline";
    dot=build.building&&(s.includes("active")||archive.state==="active")?"active":"live";
    if (scanOnly) {
      status="Scan complete"; message="Security reports are available. Signing is not enabled; software has not been published."; tone="waiting";
    } else if (build.publication_status==="blocked"||marks.has("PUBLICATION_BLOCKED")) {
      status="Publication blocked";message="Release requirements must be satisfied before customer delivery. See details for the blocked gate.";tone="blocked";
    } else if (notified) {
      status="Ready for customer";message="Publication confirmed. The customer can manually download, customize and deploy the software.";tone="complete";
    } else if (published) {
      status="Release published";message="Waiting for customer access to be confirmed.";tone="waiting";
    } else if (!build.building&&build.result&&build.result!=="SUCCESS") {
      status="Release stopped";message=build.stop_reason||"The pipeline stopped. Open the technical dashboard for details.";tone="failed";
    } else if (s.includes("failed")) {
      status="Release stopped";message="A pipeline stage stopped. Open the technical dashboard for details.";tone="failed";
    } else if (build.building&&s.includes("active")) {
      const i=s.indexOf("active");
      status=STEPS[i];message=[
        "Validating the committed release.","Preparing the exact committed source package.",
        "Sending the software package to SODIACS.","SODIACS is scanning the uploaded software.",
        "Collecting the completed security reports.","","PRiSM is signing approved hashes."
      ][i]||"The release pipeline is working.";tone="active";
    } else if (build.building&&s[5]==="waiting") {
      status="Awaiting approval";message="Security reports are ready for human review in Jenkins.";tone="waiting";
    } else if (build.building&&s[0]==="waiting") {
      status="Release queued";message="Waiting for Jenkins to begin validation.";tone="waiting";
    } else if (build.building&&archive.state==="active") {
      status="Archiving release evidence";message="Waiting for the scan and signing evidence to be archived.";tone="active";
    } else if (build.building&&marks.has("SIGNED_UNVERIFIED")) {
      status="Signatures received";message="Waiting for release checks. No publication confirmed.";tone="waiting";
    } else if (build.building&&marks.has("APPROVED")) {
      status="Release approved";message="Waiting for PRiSM signing to begin.";tone="waiting";
    } else if (build.building&&marks.has("SCAN_COMPLETE")) {
      status="Security scan complete";message="Scan reports are ready. Waiting for the next release gate.";tone="waiting";
    } else if (build.building) {
      status="Release in progress";message="Waiting for the next confirmed pipeline stage.";tone="active";
    } else {
      status="Pipeline ended";message="No verified software publication has been confirmed.";tone="waiting";
    }
    if (availability==="unavailable") {
      // Keep only last-confirmed progress; never animate a stale running step.
      for(let i=0;i<s.length;i++) if(["active","waiting"].includes(s[i])) {s[i]="unknown";delete notes[i];}
      if(archive.state==="active"||archive.state==="waiting")archive={state:"unknown",note:"Archive status unavailable"};
      connection="Live monitoring unavailable";dot="unavailable";status="Monitoring interrupted";
      message="Showing last confirmed progress; live verification is temporarily unavailable.";tone="waiting";
      release+=" · last known";
    }
    return make();
  }
  function phaseState(states) {
    if(states.every(v=>v==="complete")) return "complete";
    return ["active","failed","blocked","waiting","unknown"].find(v=>states.includes(v))||"pending";
  }
  let lastBuild=null, lastListener=null, availability="connecting", lastUpdated=null, history=false;
  const get=id=>globalThis.document?.getElementById(id);
  function setText(id,text){const e=get(id);if(e&&e.textContent!==text)e.textContent=text;}
  function setState(id,state){const e=get(id);if(e&&e.getAttribute("data-state")!==state)e.setAttribute("data-state",state);}
  function draw() {
    if (!get("executiveView")) return;
    const m=derive(lastBuild,lastListener,availability);
    setText("execConnection",history?"Historical release · read-only":m.connection);
    setText("execCurrentLabel",history?"Selected release":"Current release");
    setState("execLiveDot",history?"idle":m.dot);
    const current=get("execCurrent");
    if(current.getAttribute("data-tone")!==m.tone)current.setAttribute("data-tone",m.tone);
    setText("execStatus",history&&!lastBuild?"No retained release selected":m.status);
    setText("execMessage",history&&!lastBuild?"Select an available Jenkins build to review previous activity.":m.message);
    setText("execRelease",m.release);
    const total=m.milestones.length;
    setText("execCount",m.done+" of "+total+" complete");
    get("execProgress").setAttribute("aria-valuemax",String(total));
    get("execProgress").setAttribute("aria-valuenow",String(m.done));
    get("execProgressFill").style.width=(m.done*100/total)+"%";
    m.milestones.forEach((stage,i)=>{
      setState("execMilestone"+i,stage.state);
      setState("execMilestoneLabel"+i,stage.state);
      const milestone=get("execMilestone"+i);
      const tooltip=stage.name+" — "+stage.note;
      if(milestone&&milestone.getAttribute("title")!==tooltip)milestone.setAttribute("title",tooltip);
    });
    m.panels.forEach((group,i)=>{
      for(const stage of group){
        setState("execStep"+stage.id,stage.state);
        setText("execNode"+stage.id,glyph[stage.state]);
        setText("execState"+stage.id,stage.note);
      }
      setState("execPhase"+i,phaseState(group.map(stage=>stage.state)));
    });
    setText("execUpdated",history?"Read-only review · retained Jenkins history":
      lastUpdated?"Last confirmed "+lastUpdated.toLocaleTimeString()+" · refresh every 5s":"Live refresh every 5s");
  }
  const api={
    derive,phaseState,
    reset(isHistory=false){lastBuild=null;lastListener=null;availability="connecting";lastUpdated=null;history=isHistory;draw();},
    build(value){lastBuild=value;availability="available";lastUpdated=new Date();draw();},
    listener(value){lastListener=value;draw();},
    unavailable(){availability="unavailable";draw();},
    draw
  };
  globalThis.ExecutiveJourney=api;
  if(typeof module==="object"&&module.exports)module.exports=api;
})();
