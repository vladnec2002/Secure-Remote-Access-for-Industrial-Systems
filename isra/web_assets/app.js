"use strict";
const $ = id => document.getElementById(id);
const token = document.querySelector('meta[name="lab-token"]').content;
let state = null, revision = -1, mode = "tls", localBusy = false, autoPending = false;
let history = {plain: [], tls: []}, lastReading = {};
let lastRefresh = 0;
const time = value => new Date(value).toLocaleTimeString("ro-RO", {hour:"2-digit",minute:"2-digit",second:"2-digit"});
const title = {panou:["Panou de control","Monitorizare proces și controlul accesului la gateway."],securitate:["Securitate","Politici de acces, certificate și audit operațional."],ghid:["Documentație","Proceduri de operare și diagnostic de rețea."]};
const labels = {start:"Gateway-uri active. Telemetria este disponibilă.",stop:"Gateway-uri oprite. Porturile au fost eliberate.",renew:"Rotația certificatului a fost finalizată. Versiunea anterioară a fost păstrată.",crl:"Lista de revocare a fost actualizată.",rbac:"Politica RBAC este aplicată: Viewer are acces exclusiv la citire.",revocation:"Revocare confirmată. Certificatul clientului de verificare este respins.",professor:"Validare completă finalizată: autentificare, RBAC și revocare confirmate."};
const identityLabel = id => ({operator:"Operator",viewer:"Viewer · citire","demo-viewer":"Client de verificare"}[id] || id);
function notice(text, kind=""){ $("notice").textContent=text; $("notice").className="notice "+kind; }
function view(name){
  if(!title[name]) return;
  for(const key of Object.keys(title)) $("view-"+key).hidden=key!==name;
  for(const button of document.querySelectorAll("[data-view]")){const selected=button.dataset.view===name;button.classList.toggle("active",selected);if(selected)button.setAttribute("aria-current","page");else button.removeAttribute("aria-current");}
  $("page-title").textContent=title[name][0];$("page-subtitle").textContent=title[name][1];
}
function controls(){
  const busy=localBusy||Boolean(state?.busy), running=Boolean(state?.running);
  $("lifecycle").disabled=busy||!state;
  $("lifecycle").textContent=running?"Oprește gateway-urile":"Pornește gateway-urile";
  for(const button of document.querySelectorAll("button[data-running]"))button.disabled=!running||busy;
  for(const button of document.querySelectorAll("[data-action],#renew"))button.disabled=busy||(!running&&button.hasAttribute("data-running"));
  $("identity").disabled=busy;
  $("connection").textContent=busy?"Operație în curs…":running?"Gateway-uri active":"Gateway-uri offline";
  $("connection").className="status-tag"+(running&&!busy?" online":"");
}
async function action(data, automatic=false){
  if(localBusy||state?.busy)return;
  localBusy=true;autoPending=automatic;controls();
  if(["demo","professor","revocation","rbac","tests"].includes(data.action))$("live").checked=false;
  if(!automatic)notice(data.action==="refresh"?"Se citesc valorile pe TCP și TLS…":"Se execută operația…");
  try{
    const response=await fetch("/api/action",{method:"POST",headers:{"Content-Type":"application/json","X-Lab-Token":token},body:JSON.stringify(data)});
    const result=await response.json();
    if(!response.ok)throw Error(result.error||"Cererea a eșuat.");
    await poll();
  }catch(error){autoPending=false;notice(error.message,"error");}
  finally{localBusy=false;controls();}
}
function chart(channel){
  const svg=$(channel+"-chart"), ns="http://www.w3.org/2000/svg";svg.replaceChildren();
  for(const y of [10,43,76]){let line=document.createElementNS(ns,"line");for(const [k,v] of Object.entries({x1:0,x2:480,y1:y,y2:y,class:"grid-line"}))line.setAttribute(k,v);svg.append(line);}
  if(!history[channel].length){let text=document.createElementNS(ns,"text");text.setAttribute("x","240");text.setAttribute("y","48");text.setAttribute("text-anchor","middle");text.textContent="Graficul apare după prima citire";svg.append(text);return;}
  for(const [key,max,cls] of [["temperature_c",50,"temperature"],["pressure_bar",5,"pressure"]]){
    const points=history[channel].map((s,i)=>[i/Math.max(1,history[channel].length-1)*480,80-s[key]/max*65].join(",")).join(" ");
    const line=document.createElementNS(ns,"polyline");line.setAttribute("points",points);line.setAttribute("class",cls);svg.append(line);
  }
}
function renderStates(){
  for(const channel of ["plain","tls"]){
    const entry=state.states[channel], response=entry?.response, reading=response?.ok?response.state:null;
    if(!state.running){$(channel+"-pump").textContent="—";$(channel+"-temp").textContent="—";$(channel+"-pressure").textContent="—";$(channel+"-note").textContent="Gateway offline.";continue;}
    if(reading){
      $(channel+"-pump").textContent=reading.pump?"Pornită":"Oprită";$(channel+"-pump").classList.toggle("pump-on",reading.pump);
      $(channel+"-temp").textContent=reading.temperature_c.toFixed(1)+" °C";$(channel+"-pressure").textContent=reading.pressure_bar.toFixed(2)+" bar";
      const stamp=entry.connection?.timestamp_utc||state.updated;
      $(channel+"-note").textContent="Ultima citire: "+time(stamp);
      if(lastReading[channel]!==stamp){history[channel].push(reading);if(history[channel].length>60)history[channel].shift();lastReading[channel]=stamp;chart(channel);}
    }else{
      $(channel+"-pump").textContent="—";$(channel+"-temp").textContent="—";$(channel+"-pressure").textContent="—";
      $(channel+"-note").textContent=response?.error||"În așteptarea citirii.";
    }
  }
  const session=state.states.tls;
  $("transport").textContent=session?.transport?.tls?session.transport.tls+" · "+session.transport.cipher+" · rol: "+(session.response.principal?.role||"—"):"Sesiune TLS: nicio conexiune validă în ultima citire.";
  const cert=state.certificates[$("identity").value], statuses={valid:"valid",expired:"expirat",revoked:"revocat",unavailable:"indisponibil",not_yet_valid:"încă nevalid"};
  $("certificate").textContent=cert?"Certificat "+(statuses[cert.status]||cert.status)+(cert.expires?" · expiră "+cert.expires.slice(0,10):"")+(cert.days_left<7?" · necesită reînnoire":"")+(cert.crl_current===false?" · CRL necesită actualizare":""):"Certificat: verificare disponibilă după pornirea gateway-urilor.";
}
function events(){
  const tbody=$("events"), all=state.events||[], important=$("filter-events").checked;
  const entries=all.filter(e=>!important||!(e.event==="authentication_succeeded"||(e.command==="get_status"&&e.execution==="succeeded"))).slice(-60).reverse();
  tbody.replaceChildren();
  if(!entries.length){const tr=document.createElement("tr"),td=document.createElement("td");td.colSpan=5;td.textContent="Niciun eveniment de afișat.";tr.append(td);tbody.append(tr);return;}
  const names={authentication_succeeded:"Autentificare",authentication_failed:"Autentificare respinsă",command:"Comandă",command_authorized:"Comandă autorizată",crl_published:"CRL publicată",certificate_renewed:"Certificat reînnoit"};
  for(const e of entries){const tr=document.createElement("tr");for(const value of [time(e.timestamp),(e.transport==="plain"?"TCP":e.transport.toUpperCase()),e.identity?identityLabel(e.identity):"Fără identitate",names[e.event]||e.event,[e.command,e.authorization==="denied"?"Acces refuzat":null,e.execution==="succeeded"?"Executată":null,e.reason].filter(Boolean).join(" · ")||e.execution||"—"]){const td=document.createElement("td");td.textContent=value;tr.append(td);}tbody.append(tr);}
}
function demoResult(result){
  if(!result?.passed||!result.final)return;
  $("demo-results").hidden=false;
  $("demo-summary").replaceChildren();
  for(const [name,text] of [["TCP în clar","Comandă acceptată · pompa pornită"],["TLS securizat","Client respins · pompa a rămas oprită"]]){
    const cell=document.createElement("div");cell.className="result-cell";const strong=document.createElement("strong");strong.textContent=name;cell.append(strong,document.createTextNode(text));$("demo-summary").append(cell);
  }
  const phases={legitimate_on:"Control autorizat",reset_off:"Resetare proces",status_before:"Citire inițială",no_client_certificate:"Acces fără certificat",status_after:"Citire finală"};
  $("demo-flows").textContent=result.steps.map(s=>(s.mode==="plain"?"TCP":"TLS")+" · "+(phases[s.phase]||s.phase)+" · "+s.connection.peer_port+" → "+s.connection.gateway_port+" · "+time(s.connection.timestamp_utc)).join("\n");
}
function completed(){
  const result=state.result, response=result?.response, automatic=autoPending;
  autoPending=false;
  if(state.error){notice(state.error,"error");return;}
  if(state.action==="start"){history={plain:[],tls:[]};lastReading={};$("demo-results").hidden=true;}
  if(!automatic)$("result").textContent=JSON.stringify(result,null,2);
  if(state.action==="refresh"){
    const entries=Object.entries(state.states), failed=entries.filter(([,v])=>!v.response?.ok);
    if(!automatic)notice("Citire la "+time(state.updated)+" · "+entries.map(([k,v])=>(k==="plain"?"TCP":"TLS")+(v.response?.ok?": citit":": nereușit")).join(" · "),failed.length?"error":"success");
    else if(failed.length)notice("Nu s-au putut citi toate canalele. Vezi detaliile din panouri.","error");
  }else if(response?.code==="authentication_failed")notice("Autentificare respinsă · "+response.error,"error");
  else if(response?.code==="authorization_denied")notice("Acces refuzat: certificatul este valid, dar rolul nu permite controlul pompei.","error");
  else if(response?.ok===false)notice("Mesaj respins · "+response.error,"error");
  else if(state.action==="demo"){demoResult(result);notice("Analiză finalizată · Acces fără certificat: acceptat pe TCP, respins pe TLS. Actualizarea live este în pauză.","success");}
  else if(state.action==="pump")notice("Comandă acceptată · pompa este "+(response.state.pump?"pornită.":"oprită."),"success");
  else if(state.action==="inject")notice(result.outcome==="accepted"?"Client fără certificat: comanda a fost acceptată pe TCP.":"Client fără certificat: conexiunea a fost respinsă.",result.outcome==="accepted"?"":"success");
  else if(state.action==="tests"){notice(result.passed?"Diagnostic finalizat. Toate verificările au trecut.":"Diagnostic finalizat cu erori. Consultă rezultatul detaliat.",result.passed?"success":"error");$("result").textContent=result.output;document.querySelector(".raw-result").open=true;}
  else notice(labels[state.action]||"Operația s-a încheiat. Vezi rezultatul tehnic.","success");
}
let polling=false;
async function poll(){
  if(polling)return;
  polling=true;
  try{
    const response=await fetch("/api/state",{headers:{"X-Lab-Token":token},cache:"no-store"});
    if(!response.ok)throw Error("Serverul local nu răspunde. Reîncarcă pagina.");
    state=await response.json();
    const selected=$("identity").value, identities=state.identities||[];
    if(JSON.stringify(identities)!==JSON.stringify([...$("identity").options].map(o=>o.value))){$("identity").replaceChildren(...identities.map(id=>new Option(identityLabel(id),id)));if(identities.includes(selected))$("identity").value=selected;}
    if(state.revision!==revision){revision=state.revision;if(state.updated)completed();renderStates();events();}
    controls();
  }catch(error){notice(error.message,"error");$("connection").textContent="Server indisponibil";}
  finally{polling=false;}
}
for(const button of document.querySelectorAll("[data-view]"))button.addEventListener("click",()=>view(button.dataset.view));
for(const button of document.querySelectorAll("[data-action]"))button.addEventListener("click",()=>action({action:button.dataset.action}));
$("lifecycle").addEventListener("click",()=>action({action:state.running?"stop":"start"}));
for(const channel of ["plain","tls"])$( "mode-"+channel).addEventListener("click",()=>{mode=channel;for(const c of ["plain","tls"]){$("mode-"+c).classList.toggle("selected",c===mode);$("mode-"+c).setAttribute("aria-pressed",String(c===mode));}});
for(const [id,enabled] of [["pump-on",true],["pump-off",false]])$(id).addEventListener("click",()=>action({action:"pump",mode,identity:$("identity").value,enabled}));
$("read").addEventListener("click",()=>action({action:"refresh",identity:$("identity").value}));
$("demo").addEventListener("click",()=>action({action:"demo"}));
$("inject").addEventListener("click",()=>action({action:"inject",mode}));
$("renew").addEventListener("click",()=>action({action:"renew",identity:$("identity").value}));
$("identity").addEventListener("change",()=>{if(state.running)action({action:"refresh",identity:$("identity").value});});
for(const [id,oversized] of [["send-json",false],["oversize",true]])$(id).addEventListener("click",()=>action({action:"probe",mode,identity:$("identity").value,text:$("json").value,oversized}));
$("filter-events").addEventListener("change",()=>{if(state)events();});
for(const channel of ["plain","tls"])chart(channel);
poll();
setInterval(async()=>{await poll();if(state?.running&&!state.busy&&!localBusy&&$("live").checked&&Date.now()-lastRefresh>2200){lastRefresh=Date.now();action({action:"refresh",identity:$("identity").value},true);}},700);
