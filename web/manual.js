"use strict";
(() => {
 const $=id=>document.getElementById(id);
 const names=["Manual Git push","Trigger scan","Poll & retrieve","Human review","Code signing","Verify & save","Publish","Notify customer","Manual Git pull","Manual image build"];
 let cfg=null,run=null,record=null,busy=false,live=false,notice=false,retrieved=false,built=false,poll=null,buildUrl=null;
 const shaPattern=/^[0-9a-f]{40}$/;
 let viewMode="live";
 let repositoryData=null,repositoryChoice="active",buildChoice="",catalogError="",activationRequest=null;
 let selectionEpoch=0,refreshing=false,refreshAgain=false,repoOptionKey="",buildOptionKey="";
 const historical=()=>repositoryChoice!=="active";
 const currentTarget=()=>repositoryChoice==="active"
   ?repositoryData?.active||(cfg?{repository:(cfg.github.account+"/"+cfg.github.repository).toLowerCase(),branch:cfg.github.branch}:null)
   :repositoryData?.targets.find(t=>t.id===repositoryChoice)||null;
 const liveRepoUrl=()=> "https://github.com/"+(currentTarget()?.repository||configuredRepo()).split("/").map(encodeURIComponent).join("/");
 const targetLabel=t=>t?t.repository+" · "+t.branch:"Unavailable";
 const liveViews=["liveOverview","live-github","live-release","liveCustomerNotice","liveCustomerHint"];
 const simViews=["simulationOverview","github","simulationPipeline","notificationIndicator","customerHint","simulationCustomerForm","simulationCustomerFooter"];
 function setView(mode){
   viewMode=mode==="simulation"?"simulation":"live";
   for(const id of liveViews)$(id).hidden=viewMode!=="live";
   for(const id of simViews)$(id).hidden=viewMode!=="simulation";
   $("modeLive").setAttribute("aria-pressed",String(viewMode==="live"));
   $("modeSimulation").setAttribute("aria-pressed",String(viewMode==="simulation"));
   $("repositoryBar").hidden=viewMode!=="live";
   $("viewBadge").textContent=viewMode==="live"?(historical()?"History · read-only":"Live · real SSH"):"Simulation · real SSH";
   $("navGitHub").href=viewMode==="live"?"#live-github":"#github";
   $("navGitHub").textContent=viewMode==="live"?"GitHub + listener":"GitHub push";
   $("navJenkins").href=viewMode==="live"?"#live-release":"#jenkins";
   if(viewMode==="live"&&cfg)refreshLive();
 }
 // Keep both views mounted. Switching presentations does not reload SSH
 // iframes or create a second live polling loop.
 function setPresentation(details){
   $("executiveView").hidden=details;
   $("technicalView").hidden=!details;
   $("technicalControls").hidden=!details;
   $("showDetails").setAttribute("aria-expanded",String(details));
   $("showDetails").textContent=details?"Executive view":"Show details";
   if(!details){
     if(viewMode==="simulation")globalThis.ExecutiveJourney?.unavailable();
     setView("live");globalThis.ExecutiveJourney?.draw();
   }
   globalThis.scrollTo?.(0,0);
 }
 const configuredRepo=()=> (cfg.github.account+"/"+cfg.github.repository).toLowerCase();
 const repoUrl=()=> "https://github.com/"+encodeURIComponent(cfg.github.account)+"/"+encodeURIComponent(cfg.github.repository);
 const targetKey=()=> "manual-release:"+JSON.stringify([configuredRepo(),cfg.github.branch]);
 const safeStore=()=>{try{sessionStorage.setItem(targetKey(),JSON.stringify({run,record,notice,retrieved,built,buildUrl}))}catch{}};
 const safeLoad=()=>{try{return JSON.parse(sessionStorage.getItem(targetKey()))}catch{return null}};
 function toast(text){$("toast").textContent=text;$("toast").classList.add("show");setTimeout(()=>$("toast").classList.remove("show"),3500)}
 function badge(id,text,cls="neutral"){$(id).className="pill "+cls;$(id).textContent=text}
 function safeLink(id,url){$(id).href=url}
 async function json(path,options={}){
   const r=await fetch(path,{...options,cache:"no-store"}),data=await r.json();
   if(!r.ok)throw Error(data.error||"Local request failed");return data;
 }
 function option(value,label){
   const el=document.createElement("option");el.value=value;el.textContent=label;return el;
 }
 function renderRepositoryControls(){
   if(!cfg)return;
   const active=repositoryData?.active||{repository:configuredRepo(),branch:cfg.github.branch};
   const selected=currentTarget();
   $("activeRepositoryLabel").textContent=targetLabel(active);
   $("repositoryModeBadge").textContent=historical()?"Historical review · read-only":"Live · following active";
   $("repositoryModeBadge").setAttribute("data-mode",historical()?"history":"live");
   $("viewBadge").textContent=viewMode==="simulation"?"Simulation · real SSH":historical()?"History · read-only":"Live · real SSH";
   const targets=repositoryData?.targets||[];
   const repoOptions=[["active","Follow active · "+targetLabel(active)],...targets.map(t=>[t.id,targetLabel(t)+(t.id===active.id?" (active)":"")])];
   const key=JSON.stringify(repoOptions);
   if(key!==repoOptionKey){repoOptionKey=key;$("repositorySelect").replaceChildren(...repoOptions.map(x=>option(...x)))}
   $("repositorySelect").value=repositoryChoice;
   const builds=targets.find(t=>t.id===selected?.id)?.builds||[];
   const buildOptions=[["",historical()?"Latest retained build":"Latest release (follow active)"],...builds.map(b=>[
     String(b.number),"#"+b.number+" · "+(b.building?"Running":b.result||"Recorded")+(b.commit?" · "+b.commit.slice(0,10):"")
   ])];
   // Keep a manually selected build visible if retention removes it; the
   // exact-build endpoint will report that it is unavailable, never substitute.
   if(buildChoice&&!buildOptions.some(x=>x[0]===buildChoice))buildOptions.push([buildChoice,"#"+buildChoice+" · unavailable"]);
   const bkey=JSON.stringify(buildOptions);
   if(bkey!==buildOptionKey){buildOptionKey=bkey;$("repositoryBuild").replaceChildren(...buildOptions.map(x=>option(...x)))}
   $("repositoryBuild").value=buildChoice;
   const activation=repositoryData?.activation;
   const provisioned=targets.find(t=>t.id===selected?.id)?.provisioned===true;
   $("activateRepository").disabled=!!catalogError||!repositoryData?.activation_enabled||!provisioned
      ||selected?.id===active.id||activation?.status==="pending"||!!activationRequest;
   const note=activationRequest?"Activation requested; waiting for listener confirmation":
      activation?.message||catalogError||repositoryData?.history_error||
      (historical()?(provisioned?"Viewing history does not activate this repository.":"Viewing history only; provision credentials locally to activate."):
        repositoryData?.activation_enabled?"Select a repository to review its history or request activation.":"Read-only history available; activation profiles are not enabled.");
   $("repositoryStatus").textContent=note;
   $("liveRepoMetric").textContent=$("liveGitHubRepo").textContent=targetLabel(selected);
   safeLink("liveRepoLink",liveRepoUrl());
   $("liveCrumb").textContent="Workspace / Secure software / "+(historical()?"Historical release":"Live release");
   $("liveOverviewMode").textContent=historical()?"HISTORICAL RELEASE · READ-ONLY":"LIVE RELEASE";
   $("liveOverviewDescription").textContent=historical()?"Review retained Jenkins builds, API events and archived evidence. The active listener is unchanged.":"Push code in the developer terminal and monitor the actual release pipeline.";
   $("liveProgressHeading").textContent=historical()?"Historical release progression":"Live release progression";
   $("liveJenkinsHeading").textContent=historical()?"Jenkins controller — history":"Jenkins controller — live";
   $("liveAPIHeading").textContent=historical()?"API activity — history":"API activity — live";
   $("liveCustomerHeading").textContent=historical()?"Historical customer release":"Live customer release";
   $("liveCustomerHint").textContent=historical()?"Historical review does not authorize a customer download or build. Both terminals remain manual.":"Use your own Git and build commands. The real customer notification remains pending until verified publication.";
 }
 function clearReleaseView(){
   selectionEpoch++;
   globalThis.ExecutiveJourney?.reset(historical());
   paintLiveProgress(null);renderPublication(null);
   badge("liveJobBadge","Loading","neutral");badge("liveWorkflowBadge","Loading","neutral");
   $("liveCommitMetric").textContent="—";
   $("livePipelineMetric").textContent="Loading";$("livePipelineMetricSub").textContent="Selected repository / branch";
   $("liveJobRef").textContent="Loading selected release";$("liveJobStage").textContent="Waiting for selected build";
   $("liveBuildGithubLink").hidden=true;
   const jobUrl=cfg.jenkins.browser_url.replace(/\/$/,"")+"/job/secure-firmware-live-release/";
   safeLink("liveJenkinsLink",jobUrl);safeLink("liveFullConsole",jobUrl);
   setLog("liveJenkinsConsole","Loading selected build…");showLiveApi();globalThis.EvidenceViewer.clear("Loading selected build…");
   safeLink("liveGithubLink",liveRepoUrl()+"/actions");
   showListener({phase:historical()?"history":"starting",github:"unknown",jenkins:"unknown",events:[]});
 }
 async function refreshRepositories(){
   const oldTarget=currentTarget(),oldChoice=repositoryChoice;
   try{
     const data=await json("/api/repositories");
     if(!data?.active||!Array.isArray(data.targets))throw Error("Repository catalog unavailable");
     repositoryData=data;catalogError="";
     if(activationRequest){
       const result=data.activation;
       if(result?.id===activationRequest.id&&result.status!=="pending"){
         if(result.status==="complete"&&data.active.id===activationRequest.target&&repositoryChoice===activationRequest.target){
           repositoryChoice="active";buildChoice="";
         }
         activationRequest=null;
       }else if(Date.now()-activationRequest.created>185000){
         catalogError="Activation confirmation timed out; check the listener before retrying.";activationRequest=null;
       }
     }
     if(repositoryChoice!=="active"&&!data.targets.some(t=>t.id===repositoryChoice)){
       // Preserve the selected identity if a retention policy removed its
       // last build. Never substitute another project's links or evidence.
       if(oldTarget&&oldTarget.id===repositoryChoice)data.targets.push({...oldTarget,provisioned:false,builds:[]});
       catalogError="Selected repository is no longer in retained history. Choose Follow active or another repository.";
     }
   }catch(e){catalogError="Repository history unavailable; activation disabled."}
   const selected=currentTarget();
   if(oldChoice!==repositoryChoice||oldTarget?.repository!==selected?.repository||oldTarget?.branch!==selected?.branch)
     clearReleaseView();
   renderRepositoryControls();
 }
 function selectRepository(value){
   if(value!=="active"&&!repositoryData?.targets.some(t=>t.id===value))return;
   repositoryChoice=value;buildChoice="";clearReleaseView();renderRepositoryControls();return refreshLive();
 }
 function selectBuild(value){
   if(value&&(!/^[1-9][0-9]{0,9}$/.test(value)||!currentTarget()?.id))return;
   if(value&&repositoryChoice==="active")repositoryChoice=currentTarget().id;
   buildChoice=value;clearReleaseView();renderRepositoryControls();return refreshLive();
 }
 async function activateSelected(){
   const selected=currentTarget(),active=repositoryData?.active;
   if($("activateRepository").disabled||!selected||!active||selected.id===active.id)return;
   const target=repositoryData.targets.find(t=>t.id===selected.id);
   if(!target?.provisioned||!confirm("Activate "+targetLabel(selected)+" ("+(target.signing?"signing enabled":"scan only")+")? Jenkins must be idle. Only future pushes will trigger uploads. Browsing history does not require activation."))return;
   $("activateRepository").disabled=true;
   try{
     const result=await json("/api/repositories/activate",{method:"POST",headers:{"Content-Type":"application/json"},
       body:JSON.stringify({target:selected.id,from:active.id})});
     activationRequest={id:result.id,target:selected.id,created:Date.now()};
     renderRepositoryControls();
   }catch(e){catalogError=e.message;renderRepositoryControls();return;}
   return refreshLive();
 }
 function stageData(){
   const statuses={...(record?.stages||{})};
   if(notice)statuses[7]="COMPLETE";
   if(retrieved)statuses[8]="COMPLETE";else if(notice)statuses[8]="WAITING";
   if(built)statuses[9]="COMPLETE";else if(retrieved)statuses[9]="WAITING";
   return statuses;
 }
 function render(){
   const stages=stageData();
   const done=names.filter((_,i)=>stages[i]==="COMPLETE").length;
   $("manualStages").replaceChildren(...names.map((name,i)=>{
     const x=stages[i]||"PENDING",el=document.createElement("div"),circle=document.createElement("div"),label=document.createElement("div"),status=document.createElement("div");
     el.className="stage "+(x==="COMPLETE"?"complete":x==="WAITING"?"wait":x==="RUNNING"?"active":"");
     circle.className="stage-circle";circle.textContent=x==="COMPLETE"?"✓":String(i+1);
     label.className="stage-name";label.textContent=name;
     status.className="stage-time";status.textContent=x==="COMPLETE"?"Complete":x==="WAITING"?"Manual action":x==="RUNNING"?"Running":"Pending";
     el.append(circle,label,status);return el;
   }));
   $("manualProgress").style.width=done*10+"%";$("manualProgressText").textContent=done+" of 10 stages";
   const releaseSha=record?.commit_sha||"";
   $("pipelineMetric").textContent=record?.status||"Not started";
   $("pipelineMetricSub").textContent=record?.build?"Jenkins build #"+record.build:run?"Waiting in Jenkins queue":"Waiting for a manual Git push";
   $("commitMetric").textContent=releaseSha?releaseSha.slice(0,12):"—";
   $("publishMetric").textContent=notice?"Demo published":"Pending";
   $("buildMetric").textContent=built?"Completed":retrieved?"Ready to build":"Pending";
   badge("workflowBadge",built?"Customer build reported":notice?"Customer action required":record?.status||"Ready",built?"green":notice?"waiting":record?.status==="FAILURE"?"failed":live?"running":"neutral");
   $("notificationIndicator").classList.toggle("ready",notice);
   $("notificationTitle").textContent=notice?"Simulated release available for customer":"Waiting for simulated supplier publication";
   $("notificationText").textContent=notice?"Commit "+releaseSha+" · Manually retrieve the matching GitHub commit and build. No email sent.":"The indicator updates only after a successful Jenkins demo publication. No email is sent.";
   badge("notificationBadge",notice?"Release ready":"Pending",notice?"green":"neutral");
   $("customerHint").textContent=notice?"Manually git fetch/pull (or clone) "+cfg.github.account+"/"+cfg.github.repository+", then verify/check out the approved commit "+releaseSha+". Use your own build commands.":"When notified, manually clone or pull your real GitHub repository, check out the released commit, and run your own build commands.";
   $("customerState").textContent=built?"Manual build reported complete. The dashboard did not execute or verify the build.":retrieved?"Customer reported the matching commit. Run your own build in the terminal.":notice?"Release ready; waiting for manual Git retrieval.":"Awaiting demo release notification.";
   $("startJenkins").disabled=busy||live||!cfg?.jenkins.token_ready||!shaPattern.test($("pushedSha").value.trim().toLowerCase());
   $("pushedSha").disabled=live||busy;
   $("scenario").disabled=live||busy;
   $("markRetrieved").disabled=!notice||retrieved||$("retrievedSha").value.trim().toLowerCase()!==releaseSha;
   $("markBuilt").disabled=!notice||!retrieved||built;
   $("resetTracking").disabled=live||busy;
   $("checkJenkins").disabled=busy||!cfg?.jenkins.token_ready;
   $("refreshJenkins").disabled=!run;
   if(buildUrl){safeLink("jenkinsOpen",buildUrl);$("jenkinsOpen").textContent="Open current Jenkins build ↗"}
   else if(cfg){safeLink("jenkinsOpen",cfg.jenkins.browser_url);$("jenkinsOpen").textContent="Open Jenkins ↗"}
 }
 function showApi(apis=[]){
   $("apiCount").textContent=apis.length+" calls";
   if(!apis.length){$("manualApiLog").textContent="No vendor calls yet.";return}
   $("manualApiLog").replaceChildren(...apis.map(a=>{
     const row=document.createElement("div");row.className="manual-api-row";
     for(const [txt,cls] of [[a.method,"method"],[a.path,"api-path"],[a.status,"code-status"]]){
       const span=document.createElement("span");span.className=cls;span.textContent=txt;row.appendChild(span)
     }
     return row;
   }));
 }
 function paintRecord(r){
   record=r;live=!r.finished;buildUrl=r.build_url||buildUrl;
   // The server owns the notification decision. No client command/log can set it.
   notice=r.notification_ready===true;if(!notice){retrieved=false;built=false;}
   $("jenkinsConsole").textContent=r.console||"Waiting for Jenkins queue…";
   $("jenkinsRunRef").textContent=r.build?"Build #"+r.build:"Queue item #"+(r.queue||"");
   badge("jenkinsBadge",r.status,r.finished?(r.status==="SUCCESS"?"green":"failed"):r.status==="WAITING FOR APPROVAL"?"waiting":"running");
   showApi(r.apis||[]);
   if(r.status==="WAITING FOR APPROVAL")toast("Open the Jenkins build and approve or reject the simulated scan.");
   render();safeStore();
 }
 async function refresh(){
   if(!run)return;clearTimeout(poll);
   try{
     const r=await json("/api/jenkins/status?id="+encodeURIComponent(run));
     paintRecord(r);
     if(!r.finished)poll=setTimeout(refresh,1600);
   }catch(e){
     badge("jenkinsBadge","Monitoring interrupted","failed");
     $("jenkinsConsole").textContent=e.message+" — inspect Jenkins directly before retrying.";
     // A previous successful result must not be silently upgraded from a failed request.
     live=false;render();
   }
 }
 async function check(){
   busy=true;render();
   try{const r=await json("/api/jenkins/check");badge("jenkinsBadge",r.buildable?"Connected":"Job unavailable",r.buildable?"green":"waiting")}
   catch(e){toast(e.message);badge("jenkinsBadge","Connection failed","failed")}
   finally{busy=false;render()}
 }
 async function start(){
   const commit=$("pushedSha").value.trim().toLowerCase();
   if(viewMode!=="simulation"||!shaPattern.test(commit)||busy||live)return;
   if(!confirm("Start the vendor simulation for manually pushed commit "+commit+"? This does not push, clone, sign or publish real software."))return;
   busy=true;render();
   try{
     const r=await json("/api/jenkins/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario:$("scenario").value,commit_sha:commit})});
     run=r.id;record={commit_sha:commit,status:"QUEUED",stages:{},finished:false};live=true;notice=false;retrieved=false;built=false;buildUrl=null;
     $("retrievedSha").value="";$("buildEvidence").value="";safeStore();render();await refresh()
   }catch(e){toast(e.message);badge("jenkinsBadge","Start failed","failed")}finally{busy=false;render()}
 }
 function reset(){
   if(live||busy)return;
   if(!confirm("Clear dashboard tracking? Jenkins build history and your terminal sessions will not be changed."))return;
   run=null;record=null;notice=false;retrieved=false;built=false;buildUrl=null;
   $("pushedSha").value="";$("retrievedSha").value="";$("buildEvidence").value="";
   $("jenkinsConsole").textContent="No build tracked.";showApi([]);safeStore();render()
 }
 const liveLabels={
   QUEUED:"Queued",VALIDATING_PUSH:"Validating GitHub push",PUSH_VALIDATED:"Push validated",
   CHECKOUT:"Fetching commit",CHECKOUT_COMPLETE:"Checkout complete",
   SCANNING:"Uploading / scanning / downloading reports",SCAN_COMPLETE:"Scan complete",
   WAITING_APPROVAL:"Waiting for authenticated Jenkins approval",APPROVED:"Approved",
   SIGNING:"PRiSM signing",SIGNED_UNVERIFIED:"Signatures received (unverified)",
   PUBLICATION_BLOCKED:"Publication blocked — verification and publish API pending"
 };
 const liveStepNames=["Verify push","Exact checkout","Scan & reports","Human review","Sign hashes","Verify signatures","Publish","Notify customer","Manual customer build"];
 function paintLiveProgress(r){
   const marks=new Set(Array.isArray(r?.stage_history)?r.stage_history:[]);
   if(r?.stage)marks.add(r.stage);
   const done="COMPLETE",pending="PENDING",running="RUNNING",waiting="WAITING",blocked="BLOCKED",failed="FAILED";
   const states=[
     marks.has("PUSH_VALIDATED")?done:marks.has("VALIDATING_PUSH")?running:pending,
     marks.has("CHECKOUT_COMPLETE")?done:marks.has("CHECKOUT")?running:pending,
     marks.has("SCAN_COMPLETE")?done:marks.has("SCANNING")?running:pending,
     marks.has("APPROVED")?done:marks.has("WAITING_APPROVAL")?waiting:pending,
     marks.has("SIGNED_UNVERIFIED")?done:marks.has("SIGNING")?running:pending,
     marks.has("PUBLICATION_BLOCKED")?blocked:pending,
     marks.has("PUBLICATION_BLOCKED")?blocked:pending,
     marks.has("PUBLICATION_BLOCKED")?blocked:pending,
     pending
   ];
   if(r&&!r.building&&r.result&&r.result!=="SUCCESS"){
     const active=states.findIndex(x=>x===running||x===waiting);
     if(active>=0)states[active]=failed;
     else if(r.stop_reason&&marks.has("SCAN_COMPLETE")&&!marks.has("APPROVED"))states[3]=blocked;
   }
   if(r?.publication_status==="published"&&r.notification_ready===true){
     for(let i=5;i<=7;i++)states[i]=done;states[8]=waiting;
   }
   $("liveStages").replaceChildren(...liveStepNames.map((name,i)=>{
     const st=states[i],el=document.createElement("div"),circle=document.createElement("div"),label=document.createElement("div"),state=document.createElement("div");
     el.className="stage "+({COMPLETE:"complete",WAITING:"wait",RUNNING:"active",BLOCKED:"blocked",FAILED:"failed"}[st]||"");
     circle.className="stage-circle";circle.textContent=({COMPLETE:"✓",WAITING:"!",RUNNING:"●",BLOCKED:"–",FAILED:"×"}[st]||"·");
     label.className="stage-name";label.textContent=name;
     state.className="stage-time";state.textContent=({COMPLETE:"Complete",WAITING:"Awaiting user",RUNNING:"Running",BLOCKED:"Blocked",FAILED:"Stopped"}[st]||"Pending");
     el.append(circle,label,state);return el;
   }));
   const total=states.filter(x=>x===done).length;
   $("liveProgress").style.width=(total*100/liveStepNames.length)+"%";
   $("liveProgressText").textContent=r?total+" of "+liveStepNames.length+" stages":"Waiting for a push";
 }
 function setLog(id,text){
   const el=$(id);
   if(el.textContent===text)return;
   const follow=!Number.isFinite(el.scrollHeight)||el.scrollHeight-el.scrollTop-el.clientHeight<36;
   el.textContent=text;
   if(follow)el.scrollTop=el.scrollHeight;
 }
 function showLiveApi(events=[],count=0){
   $("liveApiCount").textContent=count>events.length?events.length+" of "+count+" events":count+" events";
   if(!events.length){$("liveApiLog").textContent="No real vendor calls yet.";return}
   $("liveApiLog").replaceChildren(...events.map(e=>{
     const row=document.createElement("div");row.className="live-api-row";
     const method=document.createElement("span");method.textContent=e.method;
     const system=document.createElement("span");system.textContent=e.api;
     const route=document.createElement("span");route.className="api-route";route.textContent=e.path;
     const cell=document.createElement("span");const label=document.createElement("span");
     label.className="api-status "+(typeof e.status==="number"?(e.status<400?"api-ok":"api-failed"):e.status==="Completed"?"api-ok":e.status==="Failed"||e.status==="Canceled"||e.status==="transport-error"?"api-failed":"api-pending");
     label.textContent=String(e.status);cell.appendChild(label);
     if(e.time||Number.isFinite(e.duration_ms)){
       const timing=document.createElement("small");timing.textContent=" "+[e.time,Number.isFinite(e.duration_ms)?e.duration_ms+" ms":null].filter(Boolean).join(" · ");cell.appendChild(timing);
     }
     row.append(method,system,route,cell);return row;
   }));
 }
 function renderPublication(r){
   const ready=r?.notification_ready===true&&r?.publication_status==="published";
   const blocked=r?.publication_status==="blocked";
   $("livePublishMetric").textContent=ready?"Published":blocked?"Blocked":"Not published";
   $("livePublishMetricSub").textContent=ready?"Customer notified":"Customer notification pending";
   $("liveCustomerNotice").classList.toggle("ready",ready);
   badge("liveCustomerBadge",ready?"Release ready":blocked?"Blocked":"Not published",ready?"green":blocked?"waiting":"neutral");
   $("liveCustomerText").textContent=ready?"Verified publication confirmed. Retrieve the released software manually.":blocked?"Verification / publication integration is pending. No customer notification.":"No verified SODIACS publication. Real customer notification remains pending.";
 }
 function showLiveBuild(r){
   const selected=currentTarget();
   if(!selected||r.repository!==selected.repository||r.branch!==selected.branch||(buildChoice&&String(r.build)!==buildChoice))
     throw Error("Waiting for a build of the configured repository and branch");
   const finished=!r.building&&r.result;
   const stopped=finished&&r.result!=="SUCCESS";
   const scanOnly=r.stop_reason==="Scan-only mode — signing not enabled";
   const blocked=r.publication_status==="blocked";
   const state=blocked?"Blocked":scanOnly?"Scan-only stop":r.building?(r.stage==="WAITING_APPROVAL"?"Needs approval":"Running"):(r.result||"Stopped");
   const color=blocked||scanOnly||r.stage==="WAITING_APPROVAL"&&r.building?"waiting":stopped?"failed":r.building?"running":"green";
   badge("liveJobBadge",state,color);badge("liveWorkflowBadge",state,color);
   $("livePipelineMetric").textContent=state;
   $("livePipelineMetricSub").textContent="Jenkins build #"+r.build;
   $("liveCommitMetric").textContent=r.commit?r.commit.slice(0,12):"—";
   $("liveJobRef").textContent="Build #"+r.build+" · "+(r.commit||"Unknown SHA");
   $("liveJobStage").textContent=(liveLabels[r.stage]||"Unknown stage")+(r.stop_reason?" · "+r.stop_reason:"")+(finished?" · Jenkins "+r.result:"");
   safeLink("liveJenkinsLink",r.build_url);
   safeLink("liveFullConsole",r.build_url+"console");
   $("liveBuildGithubLink").hidden=!r.github_run_id;
   if(r.github_run_id)safeLink("liveBuildGithubLink",liveRepoUrl()+"/actions/runs/"+r.github_run_id);
   setLog("liveJenkinsConsole",r.console||"Waiting for trusted Jenkins stage markers…");
   showLiveApi(r.events||[],r.event_count??(r.events||[]).length);
   globalThis.EvidenceViewer.render(r);
   paintLiveProgress(r);renderPublication(r);globalThis.ExecutiveJourney?.build(r);
 }
 async function refreshLiveJob(){
   if(!cfg||viewMode!=="live")return;
   const epoch=selectionEpoch,selected=currentTarget(),inHistory=historical();
   try{
     if(!selected)throw Error("Selected repository is unavailable");
     const path="/api/jenkins/live-status"+(inHistory?"?target="+encodeURIComponent(selected.id)+(buildChoice?"&build="+encodeURIComponent(buildChoice):""):"");
     const r=await json(path);
     if(epoch!==selectionEpoch||viewMode!=="live")return;
     showLiveBuild(r);
   }catch(e){
     if(epoch!==selectionEpoch||viewMode!=="live")return;
     const waiting=e.message==="Waiting for a build of the configured repository and branch";
     const label=waiting?(inHistory?"No retained build":"Waiting for push"):"Unavailable";
     badge("liveJobBadge",label,"waiting");badge("liveWorkflowBadge",label,"waiting");
     $("livePipelineMetric").textContent=label;$("livePipelineMetricSub").textContent=inHistory?"Retained Jenkins history":waiting?"Selected repository / branch":"Check Jenkins directly";
     $("liveCommitMetric").textContent="—";$("liveJobRef").textContent=inHistory?"No selected build available":"No live build available";
     $("liveJobStage").textContent=inHistory?"No matching retained build available. Check Jenkins history.":waiting?e.message:"Check the live Jenkins job and controller connection.";
     $("liveBuildGithubLink").hidden=true;
     const jobUrl=cfg.jenkins.browser_url.replace(/\/$/,"")+"/job/secure-firmware-live-release/";
     safeLink("liveJenkinsLink",jobUrl);safeLink("liveFullConsole",jobUrl);
     setLog("liveJenkinsConsole","Selected Jenkins console unavailable.");showLiveApi();globalThis.EvidenceViewer.clear("No current report links.");
     paintLiveProgress(null);renderPublication(null);globalThis.ExecutiveJourney?.unavailable();
   }
 }
 function clock(value){return Number.isFinite(value)?new Date(value*1000).toLocaleTimeString():"—"}
 function showListener(r){
   const selected=currentTarget();
   if(r.repository&&(!selected||r.repository!==selected.repository||r.branch!==selected.branch))
     r={phase:"target_mismatch",github:"unknown",jenkins:"unknown",events:[]};
   globalThis.ExecutiveJourney?.listener(r);
   const labels={history:"History view",starting:"Starting",checking_jenkins:"Checking Jenkins",polling:"Polling",submitting:"Enqueuing",listening:"Listening",waiting_jenkins:"Jenkins unavailable",error:"Poll error",stopped:"Stopped",stale:"Status stale",target_mismatch:"Target mismatch",unavailable:"Unavailable"};
   const label=labels[r.phase]||"Unavailable",good=["listening","polling","submitting"].includes(r.phase);
   badge("listenerBadge",label,good?"green":r.phase==="error"?"failed":"waiting");
   $("liveListenerMetric").textContent=label;$("liveListenerMetricSub").textContent="Last poll: "+clock(r.last_poll_at);
   for(const [id,val] of [["listenerGitHub",r.github],["listenerJenkins",r.jenkins]]){
     badge(id,({ready:"Connected",unavailable:"Unavailable",checking:"Checking",unknown:"Unknown"}[val]||"Unknown"),val==="ready"?"green":val==="unavailable"?"failed":"neutral");
   }
   $("listenerInterval").textContent=Number.isFinite(r.interval_seconds)?r.interval_seconds+"s":"—";
   $("listenerRecorded").textContent=r.recorded_runs??"—";$("listenerSkipped").textContent=r.skipped_runs??"—";
   $("listenerLastPoll").textContent="Last GitHub poll: "+clock(r.last_poll_at);
   const messages={started:"Listener started",jenkins_ready:"Jenkins live job ready",jenkins_unavailable:"Jenkins unavailable — no run consumed",run_detected:"New successful GitHub push run",queued:"Jenkins queue accepted",needs_reconciliation:"Submission requires reconciliation — not retried",poll_error:"Poll failed — inspect listener logs",stopped:"Listener stopped"};
   const events=Array.isArray(r.events)?r.events:[];
   setLog("listenerLog",r.phase==="history"?"Read-only history. Live listener continues monitoring the active repository shown above.":events.length?events.map(e=>[clock(e.at),messages[e.kind]||"Listener event",e.run_id?"run "+e.run_id:"",e.sha?"commit "+e.sha:"",e.queue?"queue #"+e.queue:"",e.http_status?"HTTP "+e.http_status:""].filter(Boolean).join(" · ")).join("\n"):"No listener events available.");
   const recent=events.slice().reverse().find(e=>e.run_id);
   safeLink("liveGithubLink",liveRepoUrl()+"/actions"+(recent?"/runs/"+recent.run_id:""));
 }
 async function refreshListener(){
   if(!cfg||viewMode!=="live")return;
   if(historical()){showListener({phase:"history",github:"unknown",jenkins:"unknown",events:[]});return;}
   const epoch=selectionEpoch;
   try{
     const result=await json("/api/listener/status");
     if(epoch===selectionEpoch&&viewMode==="live")showListener(result);
   }catch(e){if(epoch===selectionEpoch&&viewMode==="live")showListener({phase:"unavailable",github:"unknown",jenkins:"unknown",events:[]})}
 }
 async function refreshLive(){
   if(!cfg||viewMode!=="live")return;
   if(refreshing){refreshAgain=true;return;}
   refreshing=true;
   try{await refreshRepositories();await Promise.all([refreshListener(),refreshLiveJob()]);}
   finally{
     refreshing=false;
     if(refreshAgain){refreshAgain=false;return refreshLive();}
   }
 }
 async function init(){
   setPresentation(false);render();paintLiveProgress(null);
   try{
     cfg=await json("/api/config");
     const g=cfg.github,dev=cfg.development,customer=cfg.customer,base=cfg.terminal_gateway.browser_url;
     $("repoMetric").textContent=g.account+"/"+g.repository+" · "+g.branch;
     $("repoInfo").textContent=g.account+"/"+g.repository+" · "+g.branch;
     renderRepositoryControls();
     safeLink("repoLink",repoUrl());
     $("devProfile").textContent=dev.ssh_user+"@"+dev.ip+":"+dev.ssh_port+" · "+dev.host_label;
     $("customerProfile").textContent=customer.ssh_user+"@"+customer.ip+":"+customer.ssh_port+" · "+customer.host_label;
     if(cfg.terminal_gateway.enabled){
       for(const [prefix,role] of [["dev","developer"],["customer","customer"]]){
         const url=base+"/terminal/"+role;$(prefix+"Frame").src=url;safeLink(prefix+"Open",url);
       }
     }
     safeLink("liveRepoLink",liveRepoUrl());
     safeLink("liveGithubLink",liveRepoUrl()+"/actions");
     safeLink("liveJenkinsLink",cfg.jenkins.browser_url.replace(/\/$/,"")+"/job/secure-firmware-live-release/");
     safeLink("liveFullConsole",cfg.jenkins.browser_url.replace(/\/$/,"")+"/job/secure-firmware-live-release/");
     refreshLive();setInterval(refreshLive,5000);
     $("jenkinsJob").textContent="secure-firmware-manual-demo";
     badge("jenkinsBadge",cfg.jenkins.token_ready?"Ready to connect":"API token required",cfg.jenkins.token_ready?"neutral":"waiting");
     const saved=safeLoad();
     if(saved?.record){
       // Revalidate a saved release through the server before displaying the indicator.
       run=saved.run;record=saved.record;retrieved=!!saved.retrieved;built=!!saved.built;buildUrl=saved.buildUrl;notice=false;
       $("pushedSha").value=record.commit_sha||"";if(retrieved)$("retrievedSha").value=record.commit_sha||"";
       if(run)await refresh()
     }
     render();
   }catch(e){toast("Configuration failed: "+e.message);badge("jenkinsBadge","Config unavailable","failed");globalThis.ExecutiveJourney?.unavailable()}
 }
 $("repositorySelect").onchange=()=>selectRepository($("repositorySelect").value);
 $("repositoryBuild").onchange=()=>selectBuild($("repositoryBuild").value);
 $("activateRepository").onclick=activateSelected;
 $("showDetails").onclick=()=>setPresentation($("technicalView").hidden);
 $("modeLive").onclick=()=>setView("live");$("modeSimulation").onclick=()=>setView("simulation");$("refreshLive").onclick=refreshLive;
 $("pushedSha").addEventListener("input",render);$("retrievedSha").addEventListener("input",render);
 $("startJenkins").onclick=start;$("checkJenkins").onclick=check;$("refreshJenkins").onclick=refresh;$("resetTracking").onclick=reset;
 $("markRetrieved").onclick=()=>{if(notice&&$("retrievedSha").value.trim().toLowerCase()===record.commit_sha){retrieved=true;safeStore();render();toast("Manual customer Git retrieval reported")}};
 $("markBuilt").onclick=()=>{if(retrieved&&notice&&!built){built=true;record.manual_build_evidence=$("buildEvidence").value.trim();safeStore();render();toast("Manual customer build reported complete")}};
 $("configButton").onclick=()=>{if(!cfg)return;const pre=document.createElement("pre");pre.className="json";pre.textContent=JSON.stringify({github_master_config:cfg.github,active_live_repository:repositoryData?.active||null,selected_view_repository:currentTarget(),development:cfg.development,customer:cfg.customer,terminal_gateway:cfg.terminal_gateway,jenkins:cfg.jenkins,release:cfg.release},null,2);$("modalBody").replaceChildren(pre);$("modal").classList.remove("hidden")};
 $("closeModal").onclick=()=> $("modal").classList.add("hidden");
 init();
})();
