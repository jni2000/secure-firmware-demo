"use strict";
(() => {
  const $=id=>document.getElementById(id),role=location.pathname.split("/").pop();
  const status=text=>{$("status").textContent=text};
  $("role").textContent=role==="developer"?"Developer SSH":"Customer SSH";
  if(!globalThis.Terminal||!globalThis.FitAddon){status("Terminal assets missing; rebuild gateway image");return}
  const terminal=new Terminal({cursorBlink:true,convertEol:false,scrollback:3000,fontSize:13,theme:{background:"#0b111a",foreground:"#dbe7f3"},allowProposedApi:false});
  const fit=new FitAddon.FitAddon();terminal.loadAddon(fit);terminal.open($("term"));fit.fit();
  let socket=null,unlocked=false;
  const sendResize=()=>{fit.fit();if(socket?.readyState===WebSocket.OPEN&&unlocked)socket.send(JSON.stringify({type:"resize",cols:terminal.cols,rows:terminal.rows}))};
  new ResizeObserver(sendResize).observe($("term"));
  terminal.onData(data=>{if(socket?.readyState===WebSocket.OPEN&&unlocked)socket.send(new TextEncoder().encode(data))});
  function connected(b){$("token").disabled=b;$("unlock").querySelector("button").disabled=b;$("disconnect").disabled=!b}
  $("unlock").onsubmit=e=>{
    e.preventDefault();if(socket&&socket.readyState<=WebSocket.OPEN)return;
    const token=$("token").value;$("token").value="";if(!token)return;
    terminal.reset();status("Unlocking…");connected(true);
    let ws=new WebSocket(location.origin.replace(/^http/,"ws")+"/ws/"+role);socket=ws;ws.binaryType="arraybuffer";
    ws.onopen=()=>{fit.fit();ws.send(JSON.stringify({token,cols:terminal.cols,rows:terminal.rows}))};
    ws.onmessage=e=>{
      if(e.data instanceof ArrayBuffer){terminal.write(new Uint8Array(e.data));return}
      let m;try{m=JSON.parse(e.data)}catch{return}
      if(m.status==="connecting"){unlocked=true;status("SSH client running");terminal.writeln(m.message);terminal.focus();sendResize()}
      else if(m.status==="error"){status("Unlock / SSH setup failed");terminal.writeln("\r\n"+m.message)}
      else if(m.status==="closed"){status("Closed");terminal.writeln("\r\n"+m.message)}
    };
    ws.onerror=()=>{status("Gateway connection failed");terminal.writeln("\r\nCheck gateway logs and exact loopback URL.")};
    ws.onclose=()=>{unlocked=false;socket=null;connected(false);status("Disconnected");terminal.writeln("\r\n[Session disconnected.]")};
  };
  $("disconnect").onclick=()=>{if(socket?.readyState===WebSocket.OPEN){socket.send(JSON.stringify({type:"disconnect"}));socket.close()}};
  window.addEventListener("pagehide",()=>socket?.close());
  terminal.writeln("Unlock using the local gateway token. Connecting launches the configured SSH client; no Git or build commands are automated.");
})();
