const fs=require("fs"),vm=require("vm"),assert=require("assert/strict"),path=require("path");
const code=fs.readFileSync(path.join(__dirname,"../terminal/web/terminal.js"),"utf8");
async function run(enabled,role){
  const nodes=new Map(), sockets=[];
  function get(id){
    if(!nodes.has(id))nodes.set(id,{value:"",disabled:false,hidden:id==="local-unlock",querySelector:()=>get("form-submit")});
    return nodes.get(id);
  }
  class Terminal{
    constructor(){this.cols=80;this.rows=24}
    loadAddon(){}open(){}onData(){}reset(){}writeln(){}focus(){}write(){}
  }
  class WebSocket{
    static OPEN=1;
    constructor(url){this.url=url;this.readyState=0;this.sent=[];sockets.push(this)}
    send(value){this.sent.push(value)}
    close(){this.readyState=3;this.onclose?.()}
  }
  const ctx=vm.createContext({document:{getElementById:get},
    location:{origin:"http://127.0.0.1:8090",pathname:"/terminal/"+role},
    Terminal,FitAddon:{FitAddon:class{fit(){}}},ResizeObserver:class{observe(){}},
    WebSocket,TextEncoder,ArrayBuffer,window:{addEventListener(){}},
    fetch:async url=>{assert.equal(url,"/unlock-options");return {ok:true,json:async()=>({local_click_unlock:enabled})}}});
  vm.runInContext(code,ctx);
  await new Promise(setImmediate);
  assert.equal(get("local-unlock").hidden,!enabled);
  get("local-unlock").onclick();
  if(enabled){
    assert.equal(sockets.length,1);
    const ws=sockets[0];ws.readyState=1;ws.onopen();
    assert.equal(ws.url,"ws://127.0.0.1:8090/ws/"+role);
    assert.deepEqual(JSON.parse(ws.sent[0]),{local_unlock:true,cols:80,rows:24});
    assert.equal(get("local-unlock").disabled,true);
    ws.close();
    assert.equal(get("local-unlock").disabled,false);
  }else assert.equal(sockets.length,0);
  get("token").value="fixture-manual-token";
  get("unlock").onsubmit({preventDefault(){}});
  const manual=sockets.at(-1);manual.readyState=1;manual.onopen();
  assert.deepEqual(JSON.parse(manual.sent[0]),{token:"fixture-manual-token",cols:80,rows:24});
  assert.equal(get("token").value,"");
  manual.close();
}
(async()=>{
  await run(false,"developer");await run(true,"developer");await run(true,"customer");
  console.log("PASS: local-click button visibility, both roles, no token in local handshake, manual fallback.");
})().catch(e=>{console.error(e);process.exit(1)});
