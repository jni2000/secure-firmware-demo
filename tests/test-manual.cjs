const fs=require('fs'),vm=require('vm'),assert=require('assert/strict'),path=require('path');
const nodes=new Map(),storage=new Map();
class N{constructor(){this.value="";this.textContent="";this.disabled=false;this.hidden=false;this.attributes={};this.className="";this.style={};this.classList={add(){},remove(){},toggle(){}};this.listeners={}}setAttribute(k,v){this.attributes[k]=v}append(){}appendChild(){}replaceChildren(){}addEventListener(k,f){this.listeners[k]=f}}
function getNode(id){if(!nodes.has(id))nodes.set(id,new N());return nodes.get(id)}
const document={getElementById:getNode,createElement:()=>new N()};
const sha="a".repeat(40);
const config={github:{account:"demo",repository:"own-software",branch:"main"},development:{ssh_user:"developer",ip:"127.0.0.1",ssh_port:22,host_label:"dev"},customer:{ssh_user:"customer",ip:"127.0.0.1",ssh_port:22,host_label:"customer"},terminal_gateway:{enabled:true,browser_url:"http://127.0.0.1:8090"},jenkins:{job:"secure-firmware-manual-demo",token_ready:true,browser_url:"http://127.0.0.1:8080"},release:{}};
let published=false,requests=[],liveCompleted=false;
const fetch=async(url,opts={})=>{
 requests.push({url,opts});
 if(url==="/api/config")return {ok:true,json:async()=>config};
 if(url==="/api/listener/status")return {ok:true,json:async()=>({phase:"listening",github:"ready",jenkins:"ready",interval_seconds:15,last_poll_at:1767225600,recorded_runs:1,skipped_runs:1,events:[{kind:"queued",at:1767225600,run_id:"123",sha,queue:42}]})};
 if(url==="/api/jenkins/live-status")return {ok:true,json:async()=>({build:9,building:!liveCompleted,result:liveCompleted?"FAILURE":null,stage:liveCompleted?"SCAN_COMPLETE":"WAITING_APPROVAL",stage_history:["PUSH_VALIDATED","CHECKOUT_COMPLETE","SCAN_COMPLETE",...(liveCompleted?[]:["WAITING_APPROVAL"])],stop_reason:liveCompleted?"Scan-only mode — signing not enabled":null,commit:sha,github_run_id:"123",build_url:"http://127.0.0.1:8080/job/secure-firmware-live-release/9/",events:[],artifacts:["source/evidence/vulns.pdf"],console:"[Jenkins] Scan complete",notification_ready:false,publication_status:"not_published"})};
 if(url==="/api/jenkins/start"){assert.equal(JSON.parse(opts.body).commit_sha,sha);return {ok:true,json:async()=>({id:"run"})}}
 if(url.includes("/api/jenkins/status"))return {ok:true,json:async()=>published?{commit_sha:sha,status:"SUCCESS",stages:Object.fromEntries(Array.from({length:8},(_,i)=>[i,"COMPLETE"])),notification_ready:true,finished:true,console:"Simulated publication complete",apis:[],build:3}:{commit_sha:sha,status:"WAITING FOR APPROVAL",stages:{0:"COMPLETE",3:"WAITING"},notification_ready:false,finished:false,console:"Awaiting review",apis:[],build:3}};
 throw Error("Unexpected API call: "+url)
};
const ctx=vm.createContext({document,fetch,console,confirm:()=>true,sessionStorage:{setItem(k,v){storage.set(k,v)},getItem(k){return storage.get(k)||null}},setTimeout:()=>1,clearTimeout(){},setInterval:()=>1});
vm.runInContext(fs.readFileSync(path.join(__dirname,"../web/manual.js"),"utf8"),ctx);
(async()=>{
 await new Promise(setImmediate);await new Promise(setImmediate);
 assert.equal(getNode("simulationOverview").hidden,true);
 assert.equal(getNode("liveOverview").hidden,false);
 assert.equal(getNode("modeLive").attributes["aria-pressed"],"true");
 assert.equal(getNode("listenerBadge").textContent,"Listening");
 assert.match(getNode("listenerLog").textContent,/queue #42/);
 assert.equal(getNode("liveCustomerBadge").textContent,"Not published");
 assert.equal(getNode("notificationBadge").textContent,"Pending");
 assert.match(getNode("liveJobStage").textContent,/Waiting for authenticated Jenkins approval/);
 assert.equal(getNode("devFrame").src,"http://127.0.0.1:8090/terminal/developer");
 assert.equal(getNode("customerFrame").src,"http://127.0.0.1:8090/terminal/customer");
 liveCompleted=true;await getNode("refreshLive").onclick();
 assert.equal(getNode("liveJobBadge").textContent,"Scan-only stop");
 assert.equal(getNode("liveProgressText").textContent,"3 of 9 stages");
 assert.equal(getNode("liveCustomerBadge").textContent,"Not published");
 await getNode("startJenkins").onclick();
 assert.equal(requests.some(r=>r.url==="/api/jenkins/start"),false);
 getNode("modeSimulation").onclick();
 assert.equal(getNode("liveOverview").hidden,true);
 assert.equal(getNode("simulationOverview").hidden,false);
 assert.equal(getNode("devFrame").src,"http://127.0.0.1:8090/terminal/developer");
 getNode("pushedSha").value=sha;
 getNode("pushedSha").listeners.input();
 assert.equal(getNode("startJenkins").disabled,false);
 await getNode("startJenkins").onclick();
 assert.equal(getNode("notificationBadge").textContent,"Pending");
 assert.equal(getNode("markBuilt").disabled,true);
 published=true;await getNode("refreshJenkins").onclick();
 assert.equal(getNode("notificationBadge").textContent,"Release ready");
 getNode("retrievedSha").value="b".repeat(40);getNode("retrievedSha").listeners.input();
 assert.equal(getNode("markRetrieved").disabled,true);
 getNode("retrievedSha").value=sha;getNode("retrievedSha").listeners.input();
 assert.equal(getNode("markRetrieved").disabled,false);
 getNode("markRetrieved").onclick();assert.equal(getNode("markBuilt").disabled,false);
 getNode("markBuilt").onclick();assert.equal(getNode("buildMetric").textContent,"Completed");
 assert.equal(getNode("manualProgressText").textContent,"10 of 10 stages");
 getNode("modeLive").onclick();
 await new Promise(setImmediate);await new Promise(setImmediate);
 assert.equal(getNode("notificationIndicator").hidden,true);
 assert.equal(getNode("liveCustomerNotice").hidden,false);
 assert.equal(getNode("liveCustomerBadge").textContent,"Not published");
 assert.equal(getNode("liveProgressText").textContent,"3 of 9 stages");
 assert.equal(requests.some(x=>x.url.includes("download")||x.url.includes("build")&&x.url!=="/api/jenkins/start"),false);
 console.log("PASS: Live default, listener events, scan-only stop, isolated Simulation, both SSH profiles, manual acknowledgments; no auto Git/download/build.");
})().catch(e=>{console.error(e);process.exit(1)});
