// Server-backed, fixed-job Jenkins bridge. No credentials are returned to this script.
"use strict";
(() => {
  const el=id=>document.getElementById(id);
  const labels=["Commit & push","Trigger scan","Poll & retrieve","Human review","Code signing","Verify & save","Publish"];
  let cfg=null,run=null,poll=null,busy=false,buildUrl=null;
  const setBadge=(text,cls="neutral")=>{el("localJenkinsBadge").textContent=text;el("localJenkinsBadge").className="pill "+cls};
  const notice=text=>{el("localJenkinsNotice").textContent=text};
  function stages(statuses={},finished=false){
    el("localStages").replaceChildren(...labels.map((label,i)=>{
      const status=statuses[i]||"PENDING";
      const div=document.createElement("div");
      div.className="stage "+(status==="COMPLETE"?"complete":status==="WAITING"?"wait":status==="RUNNING"?(finished?"error":"active"):"");
      const circle=document.createElement("div");circle.className="stage-circle";circle.textContent=status==="COMPLETE"?"✓":String(i+1);
      const name=document.createElement("div");name.className="stage-name";name.textContent=label;
      const time=document.createElement("div");time.className="stage-time";time.textContent=status==="RUNNING"&&finished?"STOPPED":status;
      div.append(circle,name,time);return div;
    }));
  }
  async function get(url,options={}){
    const response=await fetch(url,{...options,cache:"no-store"});
    const obj=await response.json();
    if(!response.ok)throw new Error(obj.error||"Request failed");
    return obj;
  }
  function controls(){
    el("localStart").disabled=busy||!!run||!cfg?.jenkins.enabled||!cfg?.jenkins.token_ready;
    el("localScenario").disabled=busy||!!run;
    el("localCheck").disabled=busy||!cfg?.jenkins.token_ready;
    el("localOpen").disabled=!cfg?.jenkins.browser_url;
    el("localOpen").textContent=buildUrl?"Open current build":"Open Jenkins";
    el("localRefresh").disabled=!run;
  }
  function fail(e){setBadge("Connection needs attention","failed");notice(e.message||"Connection failed");controls()}
  async function init(){
    stages();controls();
    try{
      cfg=await get("/api/config");
      // Config is authoritative at startup; simulated settings may be changed during this session.
      if(state.status==="idle"){
        config={...config,...cfg.demo_defaults};
        render();
      }
      el("localConfigStatus").textContent=cfg.configuration_source;
      el("localJenkinsInfo").textContent=cfg.github.account+"/"+cfg.github.repository+" · "+cfg.github.branch+" · "+cfg.jenkins.job;
      if(!cfg.jenkins.enabled){setBadge("Disabled");notice("Jenkins is disabled in config.json. The browser simulation is available.");}
      else if(!cfg.jenkins.token_ready){setBadge("API token required","waiting");notice("Complete Jenkins setup, create a scoped API token, and save it to runtime/jenkins-secrets/api_token. Restart or reload the dashboard.");}
      else{setBadge("Ready to connect");notice("Start the real local Jenkins demo or check its connection. Vendor calls remain simulated.");}
      controls();
    }catch(e){setBadge("Configuration unavailable","failed");notice("Local configuration could not be loaded. Verify the server and config.json.");}
  }
  async function check(){
    busy=true;controls();setBadge("Connecting","running");
    try{const result=await get("/api/jenkins/check");setBadge(result.buildable?"Connected":"Job unavailable",result.buildable?"green":"waiting");notice(result.buildable?"Authenticated to Jenkins; fixed demo job is available.":"Jenkins job exists but is not buildable.");}
    catch(e){fail(e)}
    finally{busy=false;controls()}
  }
  async function start(){
    busy=true;controls();setBadge("Queuing","running");stages();
    try{
      const result=await get("/api/jenkins/start",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({scenario:el("localScenario").value})});
      run=result.id;buildUrl=null;sessionStorage.setItem("jenkinsDemoRun",run);
      el("localRunRef").textContent="Jenkins queue accepted";el("localConsole").textContent="Waiting for actual Jenkins execution…";
      await refresh();
    }catch(e){fail(e)}
    finally{busy=false;controls()}
  }
  async function refresh(){
    if(!run)return;
    clearTimeout(poll);
    try{
      const r=await get("/api/jenkins/status?id="+encodeURIComponent(run));
      buildUrl=r.build_url||buildUrl;
      stages(r.stages||{},r.finished);
      el("localConsole").textContent=r.console||"Waiting for Jenkins queue…";
      el("localConsole").scrollTop=el("localConsole").scrollHeight;
      el("localRunRef").textContent=r.build?"Jenkins build #"+r.build:"Queue item #"+r.queue;
      setBadge(r.status,r.finished?(r.status==="SUCCESS"?"green":"failed"):r.status==="WAITING FOR APPROVAL"?"waiting":"running");
      if(r.status==="WAITING FOR APPROVAL")notice("Open current build in Jenkins, sign in as the configured approver, then approve or abort the real Jenkins input gate.");
      else if(r.finished)notice("Jenkins finished the synthetic pipeline. No real vendor signing or publishing occurred.");
      else notice("Live events and stage markers from the local Jenkins controller.");
      if(r.finished){run=null;sessionStorage.removeItem("jenkinsDemoRun")}
      else poll=setTimeout(refresh,1500);
    }catch(e){fail(e);notice(e.message+" — Retry with Refresh build. Check Jenkins directly if the controller restarted.");}
    controls();
  }
  el("localCheck").onclick=check;
  el("localStart").onclick=start;
  el("localRefresh").onclick=refresh;
  el("localOpen").onclick=()=>{if(cfg)window.open(buildUrl||cfg.jenkins.browser_url,"_blank","noopener,noreferrer")};
  el("localConfig").onclick=()=>{
    if(!cfg){toast("No configuration loaded");return}
    const rows=Object.entries(cfg.credential_status).map(([group,values])=>'<div class="sectionlabel">'+esc(group.toUpperCase())+'</div>'+Object.entries(values).map(([key,ok])=>'<div class="history-row"><span>'+esc(key.replaceAll("_"," "))+'</span><span class="pill '+(ok?"green":"neutral")+'">'+(ok?"File configured":"Not available / not mounted")+'</span></div>').join("")).join("");
    modal("Local configuration","Loaded JSON and credential-file presence (values are never returned)",'<div class="note">Edit runtime/config.json and restart the dashboard to apply changes. Only the Jenkins API token is mounted in Docker and read by this demo. GitHub, PRiSM, SODIACS and SSH credentials are not used for vendor operations.</div><pre class="json">'+esc(JSON.stringify({github:cfg.github,development:cfg.development,jenkins:cfg.jenkins,prism:cfg.prism,sodiacs:cfg.sodiacs,release:cfg.release},null,2))+'</pre>'+rows);
  };
  init().then(()=>{
    const saved=sessionStorage.getItem("jenkinsDemoRun");
    if(saved&&cfg?.jenkins.token_ready){run=saved;controls();refresh()}
  });
})();
