"use strict";
(() => {
 const $=id=>document.getElementById(id);
 const names=["Manual Git push","Trigger scan","Poll & retrieve","Human review","Code signing","Verify & save","Publish","Notify customer","Manual Git pull","Manual image build"];
 let cfg=null,run=null,record=null,busy=false,live=false,notice=false,retrieved=false,built=false,poll=null,buildUrl=null;
 const shaPattern=/^[0-9a-f]{40}$/;
 const safeStore=()=>{try{sessionStorage.setItem("manual-release",JSON.stringify({run,record,notice,retrieved,built,buildUrl}))}catch{}};
 const safeLoad=()=>{try{return JSON.parse(sessionStorage.getItem("manual-release"))}catch{return null}};
 function toast(text){$("toast").textContent=text;$("toast").classList.add("show");setTimeout(()=>$("toast").classList.remove("show"),3500)}
 function badge(id,text,cls="neutral"){$(id).className="pill "+cls;$(id).textContent=text}
 function safeLink(id,url){$(id).href=url}
 async function json(path,options={}){
   const r=await fetch(path,{...options,cache:"no-store"}),data=await r.json();
   if(!r.ok)throw Error(data.error||"Local request failed");return data;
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
   if(!shaPattern.test(commit)||busy||live)return;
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
 let livePollBusy=false;
 async function refreshLiveJob(){
   if(livePollBusy||!cfg)return;
   livePollBusy=true;
   try{
     const r=await json("/api/jenkins/live-status");
     const stages={QUEUED:"Queued",VALIDATING_PUSH:"Validating GitHub push",PUSH_VALIDATED:"Push validated",CHECKOUT:"Fetching commit",CHECKOUT_COMPLETE:"Checkout complete",SCANNING:"Uploading / scanning / downloading reports",SCAN_COMPLETE:"Scan complete",WAITING_APPROVAL:"Waiting for authenticated Jenkins approval",APPROVED:"Approved",SIGNING:"PRiSM signing",SIGNED_UNVERIFIED:"Signatures received (unverified)",PUBLICATION_BLOCKED:"Publication blocked — verification and publish API pending"};
     const status=stages[r.stage]||"Unknown";
     const blocked=r.stage==="PUBLICATION_BLOCKED"||!r.building&&r.result!=="SUCCESS";
     badge("liveJobBadge",r.stage==="PUBLICATION_BLOCKED"?"Blocked":r.building?"Running":r.result||"Stopped",blocked?"waiting":r.building?"neutral":"green");
     $("liveJobRef").textContent="Build #"+r.build+" · "+(r.commit||"Unknown SHA");
     $("liveJobStage").textContent=status+(r.result&&!r.building?" · Jenkins "+r.result:"");
     $("liveCustomerText").textContent=r.stage==="PUBLICATION_BLOCKED"?"Real signatures received but unverified; no SODIACS publication or customer notification.":"No verified SODIACS publication. Real customer notification remains pending.";
     safeLink("liveJenkinsLink",r.build_url);
     if(r.github_run_id)safeLink("liveGithubLink","https://github.com/jni2000/stm32-mw-mcuboot/actions/runs/"+r.github_run_id);
     $("liveApiLog").textContent=r.events.length?r.events.map(e=>e.api+" "+e.method+" "+e.path+" → "+e.status).join("\n"):"No real vendor call events yet.";
     $("liveReports").replaceChildren(...r.artifacts.map(path=>{
       const link=document.createElement("a");link.className="textbtn";link.target="_blank";link.rel="noopener";
       link.textContent=path.split("/").pop();link.href=r.build_url+"artifact/"+path.split("/").map(encodeURIComponent).join("/");return link;
     }));
   }catch(e){
     badge("liveJobBadge","No live build / unavailable","waiting");
     $("liveJobStage").textContent="Configure the separate live Jenkins job and listener, then push to GitHub. Check Jenkins directly for status.";
   }finally{livePollBusy=false}
 }
 async function init(){
   render();
   try{
     cfg=await json("/api/config");
     const g=cfg.github,dev=cfg.development,customer=cfg.customer,base=cfg.terminal_gateway.browser_url;
     $("repoMetric").textContent=g.account+"/"+g.repository+" · "+g.branch;
     $("repoInfo").textContent=g.account+"/"+g.repository+" · "+g.branch;
     safeLink("repoLink","https://github.com/"+encodeURIComponent(g.account)+"/"+encodeURIComponent(g.repository));
     $("devProfile").textContent=dev.ssh_user+"@"+dev.ip+":"+dev.ssh_port+" · "+dev.host_label;
     $("customerProfile").textContent=customer.ssh_user+"@"+customer.ip+":"+customer.ssh_port+" · "+customer.host_label;
     if(cfg.terminal_gateway.enabled){
       for(const [prefix,role] of [["dev","developer"],["customer","customer"]]){
         const url=base+"/terminal/"+role;$(prefix+"Frame").src=url;safeLink(prefix+"Open",url);
       }
     }
     safeLink("liveGithubLink","https://github.com/jni2000/stm32-mw-mcuboot/actions");
     safeLink("liveJenkinsLink",cfg.jenkins.browser_url.replace(/\/$/,"")+"/job/secure-firmware-live-release/");
     refreshLiveJob();setInterval(refreshLiveJob,5000);
     $("jenkinsJob").textContent=cfg.jenkins.job;
     badge("jenkinsBadge",cfg.jenkins.token_ready?"Ready to connect":"API token required",cfg.jenkins.token_ready?"neutral":"waiting");
     const saved=safeLoad();
     if(saved?.record){
       // Revalidate a saved release through the server before displaying the indicator.
       run=saved.run;record=saved.record;retrieved=!!saved.retrieved;built=!!saved.built;buildUrl=saved.buildUrl;notice=false;
       $("pushedSha").value=record.commit_sha||"";if(retrieved)$("retrievedSha").value=record.commit_sha||"";
       if(run)await refresh()
     }
     render();
   }catch(e){toast("Configuration failed: "+e.message);badge("jenkinsBadge","Config unavailable","failed")}
 }
 $("pushedSha").addEventListener("input",render);$("retrievedSha").addEventListener("input",render);
 $("startJenkins").onclick=start;$("checkJenkins").onclick=check;$("refreshJenkins").onclick=refresh;$("resetTracking").onclick=reset;
 $("markRetrieved").onclick=()=>{if(notice&&$("retrievedSha").value.trim().toLowerCase()===record.commit_sha){retrieved=true;safeStore();render();toast("Manual customer Git retrieval reported")}};
 $("markBuilt").onclick=()=>{if(retrieved&&notice&&!built){built=true;record.manual_build_evidence=$("buildEvidence").value.trim();safeStore();render();toast("Manual customer build reported complete")}};
 $("configButton").onclick=()=>{if(!cfg)return;const pre=document.createElement("pre");pre.className="json";pre.textContent=JSON.stringify({github:cfg.github,development:cfg.development,customer:cfg.customer,terminal_gateway:cfg.terminal_gateway,jenkins:cfg.jenkins,release:cfg.release},null,2);$("modalBody").replaceChildren(pre);$("modal").classList.remove("hidden")};
 $("closeModal").onclick=()=> $("modal").classList.add("hidden");
 init();
})();
