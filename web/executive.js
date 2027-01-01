"use strict";
/* One read-only presentation of the same sanitized live status used by the
   technical dashboard. No timers, vendor calls, simulated progress or commands. */
(() => {
  const STEPS = [
    "GitHub push validation", "Retrieving source", "Uploading software",
    "Security scan", "Retrieving scan reports", "Release approval",
    "PRiSM signing", "Signature verification", "Software publication",
    "Customer notification", "Customer download", "Customer build"
  ];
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
    const make=()=>({states:s,notes,status,message,tone,connection,dot,release,done:s.filter(v=>v==="complete").length});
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
    if (marks.has("PUSH_VALIDATED")) s[0]="complete";
    else if (marks.has("VALIDATING_PUSH")) s[0]="active";
    else if (build.stage==="QUEUED") {s[0]="waiting";notes[0]="Queued";}
    if (marks.has("CHECKOUT_COMPLETE")) s[1]="complete";
    else if (marks.has("CHECKOUT")) s[1]="active";
    if (marks.has("SCAN_COMPLETE")) s[2]=s[3]=s[4]="complete";
    else if (marks.has("SCANNING")) {
      // Later scan events prove package availability even when earlier events
      // were truncated or the pipeline resumed an already-uploaded package.
      // Report download-link success alone does not prove report retrieval.
      if (uploadDone||scanTouched||scanDone) s[2]="complete";
      else s[2]="active";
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
    // A finished build must never keep a running animation, even if it
    // ended between stage markers.
    if (!build.building) for(let i=0;i<s.length;i++) if(s[i]==="active") {s[i]="unknown";delete notes[i];}
    release=[build.build?"Release #"+build.build:"",build.commit?"commit "+build.commit.slice(0,12):""].filter(Boolean).join(" · ")||"Live release";
    connection="Live Jenkins pipeline";
    dot=build.building&&s.includes("active")?"active":"live";
    if (scanOnly) {
      status="Scan complete"; message="Security reports are available. Signing is not enabled; software has not been published."; tone="waiting";
    } else if (build.publication_status==="blocked"||marks.has("PUBLICATION_BLOCKED")) {
      status="Publication blocked";message="Signature verification and publication must be completed before customer delivery.";tone="blocked";
    } else if (notified) {
      status="Ready for customer";message="Publication confirmed. The customer can manually retrieve and build the software.";tone="complete";
    } else if (published) {
      status="Software published";message="Waiting for confirmed customer notification.";tone="waiting";
    } else if (!build.building&&build.result&&build.result!=="SUCCESS") {
      status="Release stopped";message=build.stop_reason||"The pipeline stopped. Open the technical dashboard for details.";tone="failed";
    } else if (s.includes("failed")) {
      status="Release stopped";message="A pipeline stage stopped. Open the technical dashboard for details.";tone="failed";
    } else if (build.building&&s.includes("active")) {
      const i=s.indexOf("active");
      status=STEPS[i];message=[
        "Verifying a successful GitHub push.","Retrieving the exact committed revision.",
        "Sending the software package to SODIACS.","SODIACS is scanning the uploaded software.",
        "Collecting the completed security reports.","","PRiSM is signing approved hashes."
      ][i]||"The release pipeline is working.";tone="active";
    } else if (build.building&&s[5]==="waiting") {
      status="Awaiting approval";message="Security reports are ready for human review in Jenkins.";tone="waiting";
    } else if (build.building&&s[0]==="waiting") {
      status="Release queued";message="Waiting for Jenkins to begin validation.";tone="waiting";
    } else if (build.building&&marks.has("SIGNED_UNVERIFIED")) {
      status="Signatures received";message="Waiting for signature verification. No publication confirmed.";tone="waiting";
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
  let lastBuild=null, lastListener=null, availability="connecting", lastUpdated=null;
  const get=id=>globalThis.document?.getElementById(id);
  function setText(id,text){const e=get(id);if(e&&e.textContent!==text)e.textContent=text;}
  function setState(id,state){const e=get(id);if(e&&e.getAttribute("data-state")!==state)e.setAttribute("data-state",state);}
  function draw() {
    if (!get("executiveView")) return;
    const m=derive(lastBuild,lastListener,availability);
    setText("execConnection",m.connection);setState("execLiveDot",m.dot);
    const current=get("execCurrent");
    if(current.getAttribute("data-tone")!==m.tone)current.setAttribute("data-tone",m.tone);
    setText("execStatus",m.status);setText("execMessage",m.message);setText("execRelease",m.release);
    setText("execCount",m.done+" of 12 complete");
    get("execProgress").setAttribute("aria-valuenow",String(m.done));
    get("execProgressFill").style.width=(m.done*100/12)+"%";
    for(let i=0;i<12;i++) {
      setState("execStep"+i,m.states[i]);
      setState("execMilestone"+i,m.states[i]);
      setState("execMilestoneLabel"+i,m.states[i]);
      const milestone=get("execMilestone"+i);
      const tooltip=STEPS[i]+" — "+(m.notes[i]||label[m.states[i]]);
      if(milestone&&milestone.getAttribute("title")!==tooltip)milestone.setAttribute("title",tooltip);
      setText("execNode"+i,glyph[m.states[i]]);
      setText("execState"+i,m.notes[i]||label[m.states[i]]);
    }
    for(let i=0;i<4;i++)setState("execPhase"+i,phaseState(m.states.slice(i*3,i*3+3)));
    setText("execUpdated",lastUpdated?"Last confirmed "+lastUpdated.toLocaleTimeString()+" · refresh every 5s":"Live refresh every 5s");
  }
  const api={
    derive,phaseState,
    build(value){lastBuild=value;availability="available";lastUpdated=new Date();draw();},
    listener(value){lastListener=value;draw();},
    unavailable(){availability="unavailable";draw();},
    draw
  };
  globalThis.ExecutiveJourney=api;
  if(typeof module==="object"&&module.exports)module.exports=api;
})();
