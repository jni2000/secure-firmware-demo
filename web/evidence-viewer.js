"use strict";
/* Local, read-only preview of the exact archived report/build clicked.
   Keep the modal independent of the five-second live status poll. */
(() => {
  const $=id=>document.getElementById(id);
  let listKey=null, active=null, objectUrl=null;

  function status(text,error=false){
    const el=$("evidenceStatus");
    el.textContent=text;el.setAttribute("data-error",String(error));
  }
  function resetPreview(){
    if(active)active.controller.abort();
    active=null;
    $("evidenceJson").hidden=true;$("evidenceJson").textContent="";
    $("evidencePdf").hidden=true;$("evidencePdf").removeAttribute("src");
    $("evidenceDownload").hidden=true;$("evidenceDownload").removeAttribute("href");
    $("evidenceOriginal").hidden=true;$("evidenceOriginal").removeAttribute("href");
    if(objectUrl){URL.revokeObjectURL(objectUrl);objectUrl=null;}
  }
  function finishClose(){
    const trigger=active?.trigger;
    resetPreview();
    if(trigger?.isConnected)trigger.focus();
    else $("liveReports").focus();
  }
  function close(){
    const dialog=$("evidenceModal");
    if(dialog.open)dialog.close();
  }
  async function open(build,path,buildUrl,trigger,repository,branch,targetId){
    const name=path.split("/").pop();
    const expected=name.endsWith(".pdf")?"application/pdf":"application/json";
    const dialog=$("evidenceModal");
    resetPreview();
    const request={controller:new AbortController(),trigger};
    active=request;
    $("evidenceTitle").textContent=name;
    $("evidenceMeta").textContent=(repository?repository+" · "+branch+" · ":"")+"Jenkins build #"+build+" · Archived evidence";
    const original=buildUrl+"artifact/"+path.split("/").map(encodeURIComponent).join("/");
    $("evidenceOriginal").href=original;
    status("Loading archived evidence…");
    if(!dialog.open)dialog.showModal();
    $("closeEvidence").focus();
    try{
      const endpoint="/api/jenkins/live-evidence?build="+encodeURIComponent(String(build))+"&path="+encodeURIComponent(path)+(targetId?"&target="+encodeURIComponent(targetId):"");
      const response=await fetch(endpoint,{cache:"no-store",signal:request.controller.signal});
      if(!response.ok){
        let message="Unable to load archived evidence.";
        try{
          const error=await response.json();
          if(typeof error?.error==="string")message=error.error;
        }catch{}
        throw new Error(message);
      }
      const blob=await response.blob();
      if(active!==request)return;
      if(blob.type.split(";")[0].trim().toLowerCase()!==expected)throw new Error("Unexpected evidence content type.");
      let jsonText="";
      if(expected==="application/json"){
        const text=await blob.text();
        if(active!==request)return;
        // Small reports are indented for review. Keep large files verbatim to
        // avoid expanding a potentially very large SBOM in browser memory.
        jsonText=text;
        if(text.length<=2_000_000){
          try{
            const formatted=JSON.stringify(JSON.parse(text),null,2);
            if(typeof formatted==="string"&&formatted.length<=4_000_000)jsonText=formatted;
          }catch{}
        }
      }
      if(active!==request)return;
      objectUrl=URL.createObjectURL(blob);
      const download=$("evidenceDownload");
      download.href=objectUrl;download.download=name;download.hidden=false;
      if(expected==="application/pdf"){
        const frame=$("evidencePdf");
        frame.title=name+" — PDF evidence preview";
        frame.src=objectUrl;frame.hidden=false;
        status("PDF report · Use Download report if your browser cannot display the preview.");
      }else{
        // Reports are data, not HTML. Never inject their contents as markup.
        $("evidenceJson").textContent=jsonText;$("evidenceJson").hidden=false;
        status("JSON report · Scroll to review the archived content.");
      }
    }catch(error){
      if(active!==request||request.controller.signal.aborted)return;
      $("evidenceOriginal").hidden=false;
      status((error?.message||"Unable to load report.")+" You can open the original in Jenkins.",true);
    }
  }
  function render(r){
    const paths=Array.isArray(r.artifacts)?r.artifacts:[];
    const key=JSON.stringify([r.target_id,r.build,r.build_url,paths]);
    if(listKey===key)return;
    listKey=key;
    const container=$("liveReports");
    if(!paths.length){container.textContent="No reports archived yet.";return;}
    container.replaceChildren(...paths.map(path=>{
      const button=document.createElement("button");
      button.type="button";button.className="textbtn evidence-link";
      button.textContent=path.split("/").pop();
      button.setAttribute("aria-haspopup","dialog");
      button.onclick=()=>open(r.build,path,r.build_url,button,r.repository,r.branch,r.target_id);
      return button;
    }));
  }
  function clear(message){listKey=null;$("liveReports").textContent=message;}
  $("closeEvidence").addEventListener("click",close);
  $("evidenceModal").addEventListener("close",finishClose);
  $("evidenceModal").addEventListener("click",event=>{
    if(event.target===$("evidenceModal"))close();
  });
  globalThis.EvidenceViewer={render,clear};
})();
