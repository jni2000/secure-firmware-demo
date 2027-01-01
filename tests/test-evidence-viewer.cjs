const fs=require("fs"),vm=require("vm"),assert=require("assert/strict"),path=require("path");
let focused;
class Node {
  constructor(){this.children=[];this.listeners={};this.attributes={};this.hidden=true;this.open=false;this.isConnected=true;}
  setAttribute(k,v){this.attributes[k]=v;}
  removeAttribute(k){delete this.attributes[k];delete this[k];}
  addEventListener(k,f){this.listeners[k]=f;}
  replaceChildren(...children){this.children.forEach(n=>n.isConnected=false);this.children=children;}
  set textContent(v){this.replaceChildren();this.text=v;}
  get textContent(){return this.text;}
  focus(){focused=this;}
  showModal(){this.open=true;}
  close(){this.open=false;this.listeners.close();}
}
const nodes=new Map(),requests=[],revoked=[],created=[];
const get=id=>{if(!nodes.has(id))nodes.set(id,new Node());return nodes.get(id);};
const ctx=vm.createContext({
  document:{getElementById:get,createElement:()=>new Node()},
  AbortController,Blob,console,
  URL:{createObjectURL(blob){created.push(blob);return "blob:test/"+created.length;},revokeObjectURL(url){revoked.push(url);}},
  fetch(url,options){return new Promise(resolve=>requests.push({url,options,resolve}));}
});
vm.runInContext(fs.readFileSync(path.join(__dirname,"../web/evidence-viewer.js"),"utf8"),ctx);
const viewer=ctx.EvidenceViewer,modal=get("evidenceModal");
const paths=["source/evidence/vulns.json","source/evidence/vulns.pdf"];
const snapshot=build=>({build,build_url:"http://localhost:8080/job/secure-firmware-live-release/"+build+"/",artifacts:paths});
const body=(content,type)=>({ok:true,blob:async()=>new Blob([content],{type})});
(async()=>{
  viewer.render(snapshot(9));
  const first=get("liveReports").children[0];
  assert.equal(first.type,"button");assert.equal(first.attributes["aria-haspopup"],"dialog");
  const json=first.onclick();
  assert.equal(modal.open,true);assert.equal(focused,get("closeEvidence"));
  assert.match(get("evidenceMeta").textContent,/#9/);
  assert.equal(requests[0].url,"/api/jenkins/live-evidence?build=9&path=source%2Fevidence%2Fvulns.json");
  requests[0].resolve(body('{"note":"<script>never execute</script>","count":3}',"application/json"));
  await json;
  assert.equal(get("evidenceJson").hidden,false);
  assert.match(get("evidenceJson").textContent,/\n  "note": "<script>never execute<\/script>"/);
  assert.equal(get("evidenceDownload").href,"blob:test/1");
  assert.equal(get("evidenceDownload").download,"vulns.json");
  assert.equal(get("evidenceOriginal").hidden,true);
  viewer.render(snapshot(9));assert.equal(get("liveReports").children[0],first);
  viewer.render(snapshot(10));assert.match(get("evidenceMeta").textContent,/#9/);
  get("closeEvidence").listeners.click();
  assert.equal(modal.open,false);assert.deepEqual(revoked,["blob:test/1"]);assert.equal(focused,get("liveReports"));
  const pdfButton=get("liveReports").children[1];
  const pdf=pdfButton.onclick();
  requests[1].resolve(body("%PDF-1.7\n","application/pdf"));await pdf;
  assert.equal(get("evidencePdf").hidden,false);assert.equal(get("evidencePdf").src,"blob:test/2");
  assert.equal(get("evidenceJson").hidden,true);
  assert.equal(get("evidenceDownload").download,"vulns.pdf");
  modal.close();assert.equal(focused,pdfButton);assert.equal(get("evidencePdf").src,undefined);
  assert.deepEqual(revoked,["blob:test/1","blob:test/2"]);
  const denied=pdfButton.onclick();
  requests[2].resolve({ok:false,json:async()=>({error:"Not archived"})});await denied;
  assert.match(get("evidenceStatus").textContent,/Not archived/);
  assert.equal(get("evidenceOriginal").hidden,false);
  assert.match(get("evidenceOriginal").href,/10\/artifact\/source\/evidence\/vulns.pdf$/);
  assert.equal(get("evidencePdf").hidden,true);assert.equal(get("evidenceDownload").hidden,true);
  modal.close();
  const pending=pdfButton.onclick();
  modal.close();assert.equal(requests[3].options.signal.aborted,true);
  requests[3].resolve(body("%PDF-1.7","application/pdf"));await pending;
  assert.equal(get("evidencePdf").hidden,true);assert.equal(created.length,2);
  viewer.clear("No current report links.");assert.equal(get("liveReports").textContent,"No current report links.");
  console.log("PASS: JSON/PDF modal previews, pinned build, download, error fallback, focus, cancellation and refresh.");
})().catch(e=>{console.error(e);process.exitCode=1;});
