const fs=require("fs"),vm=require("vm"),assert=require("assert/strict"),path=require("path");
const nodes=new Map(),requests=[],storage=new Map();
class N{
 constructor(){this.value="";this.textContent="";this.hidden=false;this.disabled=false;this.attributes={};this.className="";this.style={};this.children=[];this.classList={add(){},remove(){},toggle(){}};this.listeners={}}
 getAttribute(k){return this.attributes[k]??null}setAttribute(k,v){this.attributes[k]=v}
 append(...children){this.children.push(...children)}appendChild(n){this.children.push(n)}
 replaceChildren(...children){this.children=children}addEventListener(k,f){this.listeners[k]=f}
}
function get(id){if(!nodes.has(id))nodes.set(id,new N());return nodes.get(id)}
const document={getElementById:get,createElement:()=>new N()};
const A={id:"a".repeat(64),repository:"demo/primary",branch:"main",signing:false,provisioned:true,builds:[{number:9,building:false,result:"FAILURE",commit:"a".repeat(40)}]};
const B={id:"b".repeat(64),repository:"demo/second",branch:"release/v2",signing:false,provisioned:true,builds:[{number:7,building:false,result:"FAILURE",commit:"b".repeat(40)},{number:5,building:false,result:"FAILURE",commit:"c".repeat(40)}]};
const C={id:"c".repeat(64),repository:"demo/history-only",branch:"main",provisioned:false,builds:[{number:3,building:false,result:"FAILURE",commit:"d".repeat(40)}]};
let active=A,activation=null,intervalCallback;
const config={github:{account:"demo",repository:"primary",branch:"main"},development:{ssh_user:"developer",ip:"127.0.0.1",ssh_port:22,host_label:"dev"},customer:{ssh_user:"customer",ip:"127.0.0.1",ssh_port:22,host_label:"customer"},terminal_gateway:{enabled:true,browser_url:"http://127.0.0.1:8090"},jenkins:{job:"secure-firmware-live-release",token_ready:true,browser_url:"http://127.0.0.1:8080"},release:{}};
const response=x=>({ok:true,json:async()=>x});
const fetch=async(url,opts={})=>{
 requests.push({url,opts});
 if(url==="/api/config")return response(config);
 if(url==="/api/repositories")return response({active,targets:[A,B,C],activation,activation_enabled:true,history_error:null});
 if(url==="/api/repositories/activate"){
   assert.deepEqual(JSON.parse(opts.body),{target:B.id,from:A.id});
   activation={id:"1".repeat(32),status:"pending",message:"Waiting for listener"};
   return response(activation);
 }
 if(url==="/api/listener/status")return response({phase:"listening",repository:active.repository,branch:active.branch,github:"ready",jenkins:"ready",events:[],interval_seconds:60});
 if(url.startsWith("/api/jenkins/live-status")){
   const q=new URL(url,"http://localhost").searchParams;
   const target=q.has("target")?[A,B,C].find(t=>t.id===q.get("target")):active;
   const build=q.has("build")?target.builds.find(b=>b.number===Number(q.get("build"))):target.builds[0];
   return response({build:build.number,repository:target.repository,branch:target.branch,target_id:target.id,building:false,result:"FAILURE",
     stage:"SCAN_COMPLETE",stage_history:["PUSH_VALIDATED","CHECKOUT_COMPLETE","SCAN_COMPLETE"],stop_reason:"Scan-only mode — signing not enabled",
     commit:build.commit,github_run_id:"123",build_url:"http://127.0.0.1:8080/job/secure-firmware-live-release/"+build.number+"/",
     events:[{api:"SODIACS",method:"GET",path:"/SoftwarePackages/"+build.number+"/scans",status:200}],artifacts:["source/evidence/vulns.pdf"],
     console:"Recorded build #"+build.number,notification_ready:false,publication_status:"not_published"});
 }
 throw Error("Unexpected request: "+url);
};
const ctx=vm.createContext({document,fetch,console,confirm:()=>true,sessionStorage:{setItem(k,v){storage.set(k,v)},getItem(k){return storage.get(k)||null}},setTimeout:()=>1,clearTimeout(){},setInterval:f=>{intervalCallback=f;return 1}});
for(const file of ["executive.js","evidence-viewer.js","manual.js"])
 vm.runInContext(fs.readFileSync(path.join(__dirname,"../web",file),"utf8"),ctx);
const settle=async()=>{await new Promise(setImmediate);await new Promise(setImmediate);};
(async()=>{
 await settle();
 assert.equal(get("repositorySelect").value,"active");
 assert.match(get("activeRepositoryLabel").textContent,/demo\/primary/);
 assert.match(get("execRelease").textContent,/#9/);
 // From the executive page, pick another repository. This is a GET-only
 // selection and never changes the active listener or reuses its events.
 let start=requests.length;
 get("repositorySelect").value=B.id;await get("repositorySelect").onchange();await settle();
 assert.match(get("execConnection").textContent,/Historical/);
 assert.match(get("execRelease").textContent,/#7/);
 assert.match(get("repositoryModeBadge").textContent,/read-only/);
 assert.match(get("activeRepositoryLabel").textContent,/demo\/primary/);
 assert.equal(get("activateRepository").disabled,false);
 assert.equal(requests.slice(start).some(r=>r.opts.method==="POST"||r.url==="/api/listener/status"),false);
 get("showDetails").onclick();await settle();
 assert.equal(get("technicalView").hidden,false);
 assert.equal(get("repositorySelect").value,B.id);
 assert.match(get("liveJobRef").textContent,/#7/);
 assert.match(get("liveGitHubRepo").textContent,/demo\/second/);
 assert.match(get("listenerLog").textContent,/active repository/);
 assert.equal(get("liveBuildGithubLink").href,"https://github.com/demo/second/actions/runs/123");
 get("repositoryBuild").value="5";await get("repositoryBuild").onchange();await settle();
 assert.match(get("liveJobRef").textContent,/#5/);
 assert.equal(get("liveReports").children.length,1);
 get("showDetails").onclick();await settle();
 assert.equal(get("executiveView").hidden,false);
 assert.equal(get("repositorySelect").value,B.id);
 assert.equal(get("repositoryBuild").value,"5");
 assert.match(get("execRelease").textContent,/#5/);
 // Non-provisioned history can be viewed but cannot be activated.
 get("repositorySelect").value=C.id;await get("repositorySelect").onchange();await settle();
 assert.match(get("execRelease").textContent,/#3/);
 assert.equal(get("activateRepository").disabled,true);
 // Explicit activation sends an intent; live selection changes only on ACK.
 get("repositorySelect").value=B.id;await get("repositorySelect").onchange();await settle();
 await get("activateRepository").onclick();await settle();
 assert.equal(get("repositorySelect").value,B.id);
 assert.equal(get("activateRepository").disabled,true);
 assert.match(get("activeRepositoryLabel").textContent,/demo\/primary/);
 assert.match(get("repositoryStatus").textContent,/waiting/i);
 active=B;activation={id:"1".repeat(32),status:"complete",message:"Repository activated; listening for future pushes"};
 await intervalCallback();await settle();
 assert.equal(get("repositorySelect").value,"active");
 assert.match(get("activeRepositoryLabel").textContent,/demo\/second/);
 assert.match(get("execConnection").textContent,/Live Jenkins/);
 get("showDetails").onclick();await settle();
 assert.equal(get("repositorySelect").value,"active");
 assert.match(get("liveJobRef").textContent,/#7/);
 assert.equal(get("listenerBadge").textContent,"Listening");
 assert.equal(get("devFrame").src,"http://127.0.0.1:8090/terminal/developer");
 assert.equal(get("customerFrame").src,"http://127.0.0.1:8090/terminal/customer");
 assert.equal(requests.filter(r=>r.opts.method==="POST").length,1);
 console.log("PASS: shared selector on executive/details, exact build browsing, read-only history, activation acknowledgement, terminal preservation");
})().catch(e=>{console.error(e);process.exitCode=1});
