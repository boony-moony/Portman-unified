"use strict";
const $=id=>document.getElementById(id);
const role=document.body.dataset.role;
const pages=role==="core"?["Overview","Discoveries","Groups","Port forwarding","Connections","Firewall","Cloudflare","Settings","Logs"]:["Pairing","Terminal","System"];
const groups={Discoveries:"Manage",Connections:"Network",Settings:"System"};
let state={}, csrf="", renderId=0, pending=false, dnsRows=null, filter="all", discoveryGroup="", sessionActive=false;
const safe=value=>String(value??"").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const page=()=>pages.find(p=>p===decodeURIComponent(location.hash.slice(1)))||pages[0];
const node=(tag,items)=>`<${tag}>${items}</${tag}>`;
const btn=(title,act,args={},style="")=>`<button type="button" class="${style}" data-act="${safe(act)}" data-args="${safe(JSON.stringify(args))}">${safe(title)}</button>`;
const panel=(title,body,action="")=>`<section class="panel"><div class="head"><h2>${safe(title)}</h2>${action}</div><div class="body">${body}</div></section>`;
const kv=(label,value)=>`<div class="kv"><span>${safe(label)}</span><span>${safe(value??"—")}</span></div>`;
const msg=t=>t?`<p class="notice">${safe(t)}</p>`:"";
const split=(a,b)=>`<div class="split"><div>${a}</div><div>${b}</div></div>`;
const head=(title,actions="")=>`<div class="rule-header"><h1>${safe(title)}</h1>${actions}</div>`;
const help=t=>`<p class="helper">${safe(t)}</p>`;
const foot=body=>`<div class="foot">${body}</div>`;
const table=(headers,rows,empty)=>rows.length?`<div class="tablewrap"><table><thead><tr>${headers.map(h=>node("th",safe(h))).join("")}</tr></thead><tbody>${rows.map(r=>node("tr",r.map(x=>node("td",x)).join(""))).join("")}</tbody></table></div>`:help(empty);
function field(label,k,val="",type="text",optional=false,attrs=""){
  return `<label>${safe(label)}<input type="${type}" name="${safe(k)}" value="${safe(val)}" ${optional?"":"required"} ${attrs}></label>`;
}
function select(label,k,options,val){
  return `<label>${safe(label)}<select name="${safe(k)}">${options.map(([v,t])=>`<option value="${safe(v)}" ${v===val?"selected":""}>${safe(t)}</option>`).join("")}</select></label>`;
}
const check=(label,k,val)=>`<label class="checkbox"><input type="checkbox" name="${safe(k)}" ${val?"checked":""}>${safe(label)}</label>`;
const num=(label,k,v)=>field(label,k,v,"number",false,'min="1" max="65535"');
function form(act,fields,submit,args={}){
  return `<form class="compact-form" data-submit="${safe(act)}" data-args="${safe(JSON.stringify(args))}"><div class="formgrid">${fields}</div><div class="foot"><button class="primary" type="submit">${safe(submit)}</button></div><p class="message" role="status"></p></form>`;
}
function showDialog(title,body){
  $("dialogContent").innerHTML=`<section class="panel"><div class="head"><h2 id="dialogTitle">${safe(title)}</h2>${btn("Close","close")}</div><div class="body">${body}</div></section>`;
  if(!$("dialog").open)$("dialog").showModal();
}
async function api(path,body){
  const init=body===undefined?{}:{method:"POST",headers:{"Content-Type":"application/json","X-Portman":"1","X-CSRF-Token":csrf},body:JSON.stringify(body)};
  const res=await fetch(path,{...init,credentials:"same-origin",cache:"no-store"});
  const data=await res.json();
  if(!res.ok){const err=new Error(data.error||"Request failed");err.status=res.status;throw err;}
  return data;
}
const send=(action,data={})=>api("/api/action",{action,data});
function setNotice(t,error=false){
  $("feedback").className=error?"message error":"message";
  $("feedback").textContent=t;
}
function nav(){
  $("nav").innerHTML=pages.map(p=>(role==="core"&&groups[p]?`<span class="nav-category">${groups[p]}</span>`:"")+`<button data-act="go" data-args="${safe(JSON.stringify({page:p}))}" class="${page()===p?"active":""}" ${page()===p?'aria-current="page"':""}>${safe(p)}</button>`).join("");
  const bar=$("nav"), active=bar.querySelector(".active");
  if(active && bar.scrollWidth>bar.clientWidth){
    const box=active.getBoundingClientRect(), bounds=bar.getBoundingClientRect();
    if(box.left<bounds.left || box.right>bounds.right) bar.scrollLeft+=box.left-bounds.left-(bar.clientWidth-box.width)/2;
  }
}
function signIn(){
  sessionActive=false;csrf="";dnsRows=null;$("dialog").close();$("shell").classList.add("signed-out");
  $("nav").innerHTML="";$("headerTools").innerHTML="";
  $("main").innerHTML=head(role==="core"?"NAS Core":"VPS agent")+panel("Administrator sign-in",form("login",field("Password","password","","password",false,'autocomplete="current-password"'),"Sign in"));
}
const sections={
  Overview: overview, Discoveries:discoveries, Groups:groupPage, "Port forwarding":forwardPage,
  Connections:connectionPage, Pairing:connectionPage, Firewall:firewallPage, Cloudflare:cloudPage,
  Settings:settingsPage, Logs:()=>head("Logs")+panel("Activity",table(["Time","Action","Result"],state.logs.map(l=>[safe(new Date(l.at*1000).toLocaleString()),safe(l.action),safe(l.result)]),"No recorded changes.")),
  Terminal:()=>head("Terminal")+terminal(), System:()=>head("System")+panel("Agent",kv("Version",state.version)+kv("Core authenticated",state.paired?"Yes":"No")+kv("Networking helper",state.local?"Available":state.local_error))+recovery()
};
async function refresh(notice=""){
  const id=++renderId;
  $("busy").textContent="Loading…";
  try{
    const next=await api("/api/state?page="+encodeURIComponent(page()));
    if(id!==renderId)return;
    state=next;csrf=next.csrf;sessionActive=true;$("shell").classList.remove("signed-out");
    $("headerTools").innerHTML=btn("Sign out","logout");nav();
    $("main").innerHTML=sections[page()]();
    $("version").textContent=`Portman ${state.version} · ${role==="core"?"NAS Core":"VPS agent"}`;
    setNotice(notice);
  }catch(err){
    if(id!==renderId)return;
    if(err.status===401){signIn();setNotice("");}
    else {setNotice(err.message,true);$("main").innerHTML=btn("Retry","refresh");}
  }finally{if(id===renderId)$("busy").textContent="";}
}
const go=p=>{if(page()===p)refresh();else location.hash=encodeURIComponent(p);};
const when=ts=>ts?new Date(ts*1000).toLocaleString():"No handshake yet";
const cfHealth=()=>state.cf_health?(state.cf_health.ok?"Verified":"Check failed")+" · "+new Date(state.cf_health.at*1000).toLocaleString():"Configured · unverified";
const wire=()=>{const d=state.local?.diagnostics;return d?.handshake?(Date.now()/1000-d.handshake<180?"Connected":"Last handshake stale"):(state.local?.peer?"Awaiting handshake":"Unconfigured");};
function overview(){
  const ip=state.agent?.diagnostics.public_ip, rules=state.agent?.rules??[];
  const card=(label,n,detail)=>`<div class="status-card"><small>${label}</small><strong>${safe(n)}</strong><small>${safe(detail)}</small></div>`;
  const all=state.services.filter(s=>s.kind!=="watched");
  const services=[...new Map(all.map(s=>[s.container,s])).values()];
  return `<section class="ip"><div><small>VPS public IP</small><code>${safe(ip||"Unavailable")}</code></div>${ip?btn("Copy IP","copy",{value:ip}):btn("Connections","go",{page:"Connections"})}</section>`+
    head("Overview")+`<div class="status-grid">${card("Discovered",state.discovery_error?"—":services.length,"Services")}${card("Forwarding",state.agent?rules.filter(r=>r.enabled).length:"—","Active rules")}${card("WireGuard",wire(),"NAS tunnel")}</div>`+
    split(panel("Services",services.slice(0,4).map(x=>kv(x.name,x.port??x.kind)).join("")||help(state.discovery_error||"No services discovered."),btn("View all →","go",{page:"Discoveries"})),
    panel("Connection",kv("WireGuard",wire())+kv("Agent",state.agent?"Authenticated":state.agent_error)+kv("Cloudflare",state.cf_enabled===false?"Disabled":state.cf_configured?cfHealth():"Unconfigured"),btn("Details →","go",{page:"Connections"})))+
    panel("Port groups",state.groups.map(g=>kv(g.name,g.occupied.length+" used")).join(""),btn("Manage →","go",{page:"Groups"}));
}
function discoveries(){
  const range=state.groups.find(g=>g.id===discoveryGroup);
  function groupFor(p){return p&&(state.groups.find(g=>g.low!==null&&p>=g.low&&p<=g.high)||state.groups.find(g=>g.low===null));}
  const rows=state.services.filter(s=>!range||groupFor(s.port)?.id===range.id).map(s=>{
    const p=state.local?.peer, nonLocal=s.bind&&!["0.0.0.0","::"].includes(s.bind);
    const allowed=s.kind==="published"&&["tcp","udp"].includes(s.protocol)&&(!nonLocal||s.bind===p?.local);
    return [safe(s.name)+`<small class="secondary">${safe(s.project||s.container)}</small>`,safe(s.kind),safe(s.bind||"—"),safe(s.port??"—"),safe(s.internal??"—"),safe(s.protocol||"—"),allowed?btn("Forward","fromDiscovery",{label:s.name,public:s.port,target:s.port,protocol:s.protocol,destination:p?.local||""}):"—"];
  });
  return head("Discoveries",btn("Refresh","refresh"))+msg(state.discovery_error)+panel("Service ports",`<label class="filter">Port group<select id="discoveryGroup"><option value="">All groups</option>${state.groups.map(g=>`<option value="${safe(g.id)}" ${g.id===discoveryGroup?"selected":""}>${safe(g.name)}</option>`).join("")}</select></label>`+table(["Service","Source","Bind address","Host port","Internal","Protocol",""],rows,"No ports match this view."))+
    panel("Watched and ignored ports",form("watch",num("Port","port","")+select("Preference","mode",[["watch","Watch"],["ignore","Ignore"],["normal","Clear preference"]]),"Save preference")+
    Object.entries(state.filters).map(([n,m])=>kv(n,m)).join(""));
}
function groupPage(){
  const list=state.groups.map(g=>`<article class="group-detail"><div class="rowline"><div><h3>${safe(g.name)}</h3><small>${g.low===null?"Outside configured ranges":safe(g.low+"–"+g.high)}</small></div><div class="actions">${btn("Edit","editGroup",{id:g.id})}${!["games","outside"].includes(g.id)?btn("Delete","confirm",{action:"group.delete",id:g.id},"danger"):""}</div></div>
    <div class="group-used">${g.occupied.map(p=>`<span class="port-chip">${safe(p.port)} · ${safe(p.sources.join(", "))}${g.marks.includes(p.port)?btn("×","unmark",{id:g.id,port:p.port}):""}</span>`).join("")||help("No occupied ports.")}</div>${form("mark",num("Manually mark a port","port",""),"Mark used",{id:g.id})}</article>`).join("");
  return head("Groups")+msg(state.agent_error?"Forwarding occupancy unavailable. "+state.agent_error:"")+split(panel("Port groups",list),panel("Add group",groupForm()));
}
function groupForm(g={}){
  return form("group.save",field("Name","name",g.name)+(g.id==="outside"?"":num("First port","low",g.low)+num("Last port","high",g.high)),g.id?"Save changes":"Add group",g.id?{id:g.id}:{});
}
function ruleForm(r={},edit=false){
  showDialog(edit?"Edit forwarding rule":"Create forwarding rule",form("rule.save",
    field("Rule label","label",r.label)+select("Protocol","protocol",[["tcp","TCP"],["udp","UDP"],["both","TCP + UDP"]],r.protocol)+
    num("Public VPS port","public",r.public)+field("Destination IPv4","destination",r.destination)+num("Destination port","target",r.target)+field("Domain association","domain",r.domain,"text",true)+
    check("Steam game server","steam",r.steam)+check("Enabled","enabled",r.enabled!==false),edit?"Save changes":"Create rule",edit?{id:r.id}:{} )+help("Steam outbound routing is configured separately in Settings."));
}
function forwardPage(){
  const rows=(state.agent?.rules||[]).map(r=>[safe(r.label)+(r.steam?" · Steam":""),safe(r.public+" / "+r.protocol),safe(r.destination+":"+r.target),safe(r.domain||"—"),r.enabled?"Enabled":"Disabled",
    btn("Edit","editRule",{id:r.id})+btn(r.enabled?"Disable":"Enable","toggleRule",{id:r.id})+btn("Remove","confirm",{action:"rule.delete",id:r.id},"danger")]);
  return head("Port forwarding",state.agent?btn("+ Create rule","newRule",{},"primary"):"")+msg(state.agent_error)+panel("Existing rules",table(["Rule","Public port","Destination","Domain","State",""],rows,"No forwarding rules available."))+
    panel("Steam routing",kv("Outbound via VPS",state.agent?state.agent.steam.enabled?"Enabled":"Disabled":"Unavailable"),btn("Configure →","go",{page:"Settings"}));
}
function diagnostics(){
  const d=state.local?.diagnostics||{},p=state.local?.peer||{};
  return panel("Connection status",kv("WireGuard",wire())+kv("Agent authentication",role==="agent"?(state.paired?"Paired":"Unpaired"):(state.agent?"Authenticated":state.agent_error))+
    kv("Tunnel addresses",p.local?`${p.local} → ${p.remote}`:"Unconfigured")+kv("Public endpoint",d.endpoint||p.endpoint||"—")+kv("Latest handshake",when(d.handshake))+
    kv("Received / sent",`${d.rx??0} / ${d.tx??0} bytes`)+kv("Peer route",d.route||"Unavailable")+kv("Agent version",role==="agent"?state.version:state.agent?.version||"Unavailable"),btn("Refresh","refresh"));
}
function connectionPage(){
  const l=state.local,p=l?.peer||{},agent=role==="agent";
  const peer=panel("WireGuard peer configuration",l?`<label>${agent?"VPS":"TrueNAS"} public key<input readonly value="${safe(l.public_key)}"></label>${foot(btn("Copy public key","copy",{value:l.public_key}))}`+
    form("peer",field(agent?"TrueNAS public key":"VPS public key","public_key",p.public_key)+field("Managed WireGuard interface","interface",p.interface)+
    field("Local tunnel IPv4","local",p.local)+field("Peer tunnel IPv4","remote",p.remote)+num("Local UDP listen port","listen",p.listen)+
    (agent?field("WAN interface","wan",p.wan)+field("Public IPv4 override","public_ip",p.public_ip,"text",true)+field("Additional NAS destination CIDRs","networks",p.networks,"text",true):field("VPS endpoint (host:port)","endpoint",p.endpoint)),"Save peer"):
    msg(state.local_error));
  const auth=panel(agent?"Agent pairing code":"Agent authentication",agent?foot(btn("Generate pairing code","issue")+btn("Revoke Core access","confirm",{action:"revoke"},"danger")):
    form("pair",field("Single-use code from VPS","code","","password"),"Pair agent"));
  return head(agent?"VPS agent":"Connections")+split(peer+auth,diagnostics()+panel("Existing tunnel inspection",form("inspect",field("Existing interface","interface"),"Inspect public settings")+help("Use a new interface and unused tunnel addresses for the managed connection.")));
}
function firewallPage(){
  const rows=(state.agent?.firewall||[]).map(r=>[safe(r.label),safe(r.action),safe(r.source),safe(r.public+" / "+r.protocol),btn("Edit","fw",{id:r.id})+btn("Remove","confirm",{action:"firewall.delete",id:r.id},"danger")]);
  return head("Firewall",state.agent?btn("+ Add policy","fw",{},"primary"):"")+msg(state.agent_error)+panel("VPS input policies",help("Policies match traffic arriving on the VPS WAN interface in the order shown. Forwarded traffic uses the rules on Port forwarding.")+table(["Label","Action","Source","Port",""],rows,"No managed input policies."))+
    panel("Managed forwarding",table(["Rule","Public port","Destination"],(state.agent?.rules||[]).filter(r=>r.enabled).map(r=>[safe(r.label),safe(r.public+" / "+r.protocol),safe(r.destination+":"+r.target)]),"No active forwarding rules."))+
    (state.kernel?panel("Live VPS chains",`<details><summary>Inspect kernel rules</summary><pre>${safe(Object.entries(state.kernel).map(([table,lines])=>table+"\n"+lines.join("\n")).join("\n\n"))}</pre></details>`,btn("Refresh","refresh")):msg(state.kernel_error));
}
function recovery(){
  return panel("Backup and recovery",foot(btn("Back up configuration","backup")+(state.local?btn("Roll back last local network change","confirm",{action:"rollback"},"danger"):""))+help("Database and network backups are saved privately on this host."));
}
function settingsPage(){
  const s=state.local?.steam||{},remote=state.agent?.steam;
  const recoveryControls=state.steam_pending?msg("A two-host Steam change needs recovery.")+kv("NAS source / table",(s.cidr||"—")+" / "+s.table)+kv("VPS source / table",remote?(remote.cidr||"—")+" / "+remote.table:"Unavailable")+foot(btn("Retry recovery","steam.recover")+btn("Accept current state","confirm",{action:"steam.acknowledge"})):"";
  return head("Settings")+recoveryControls+split(panel("Steam outbound via VPS",msg(state.agent_error)+kv("NAS / VPS",`${s.enabled?"Enabled":"Disabled"} / ${remote?remote.enabled?"Enabled":"Disabled":"Unavailable"}`)+
    (state.agent&&state.local?form("steam",check("Enable Steam outbound routing","enabled",s.enabled)+field("Dedicated game source subnet","cidr",s.cidr,"text",true)+
      field("WireGuard interface","interface",state.local.peer?.interface)+field("Home policy routing table","table",s.table,"number"),"Apply on both hosts"):"")+
    help("Every device in the selected subnet uses this route. The checkbox on each forwarding rule labels a game server.")),
    recovery()+panel("Cloudflare integration",form("integration",check("Enable Cloudflare","enabled",state.cf_enabled),"Save setting")+kv("Credentials",state.cf_configured?"Configured":"Not configured"),btn("Manage →","go",{page:"Cloudflare"})));
}
function terminal(){return panel("Read-only diagnostics",form("diagnostic",select("Command","command",[["tunnel","WireGuard status"],["routes","Peer route"],["firewall","Managed input policies"],["version","Agent version"]]),"Run diagnostic"));}
function cloudPage(){
  if(state.enabled===false)return head("Cloudflare")+panel("Integration disabled",btn("Open Settings","go",{page:"Settings"}));
  if(!state.unlocked)return head("Cloudflare")+panel("Separate authentication",state.enrolled?form("cf.unlock",field("Cloudflare password","password","","password")+field("Authenticator code","code","","text",false,'inputmode="numeric" autocomplete="one-time-code"'),"Unlock"):btn("Set up password and authenticator","cf.begin",{},"primary"));
  const c=state.config||{}, entries=state.entries||[];
  const records=(dnsRows||[]).filter(r=>filter==="all"||r.type===filter).map(r=>[safe(r.type),safe(r.name),safe(r.content||JSON.stringify(r.data)),r.proxied?"Proxied":"DNS only"]);
  return head("Cloudflare",btn("Lock","cf.lock"))+panel("API configuration",form("cf.config",field("API token","token","","password",!!state.configured)+field("Zone ID","zone_id",c.zone_id)+field("Zone name","zone",c.zone)+
    field("Account ID for Tunnel","account_id",c.account_id,"text",true)+field("Tunnel ID","tunnel_id",c.tunnel_id,"text",true),"Save configuration")+(state.configured?kv("API health",cfHealth())+foot(btn("Verify access","cf.verify")):""))+
    (state.configured?split(panel("Zone DNS records",`<label class="filter">Record type<select id="dnsFilter">${["all","A","AAAA","SRV","CNAME","TXT","MX"].map(t=>`<option ${t===filter?"selected":""}>${t}</option>`).join("")}</select></label>`+table(["Type","Name","Value","Mode"],records,dnsRows?"No matching records.":"Load the zone records to view them."),btn("Load records","cf.records"))+
    panel("Saved entries",entries.map(e=>`<article class="entry"><h3>${safe(e.label)}</h3>${kv(e.host,e.kind)}${e.error?msg(e.error):""}${help(e.resources.map(r=>r.kind).join(" · ")||"No confirmed resources")}${foot([["dns","Remove DNS / route"],["forward","Remove forwarding"],["both","Remove both"]].map(([scope,t])=>btn(t,"confirm",{action:"cf.delete",id:e.id,scope},"danger")).join(""))}</article>`).join("")||help("No saved entries.")),
    panel("DNS-only VPS forwarding",btn("Create DNS entry","dnsForm",{},"primary"))+panel("Published HTTP applications",help("A published application combines a proxied CNAME with a remotely managed tunnel ingress rule.")+foot(btn("Add application","dnsForm",{tunnel:true})+btn("Inspect routes","cf.routes")))):"");
}
function dnsForm(tunnel){
  const fields=field("Label","label")+field("Fully qualified hostname","host")+(tunnel?field("Origin URL","service"):select("Record set","kind",[["a","A record"],["minecraft","Minecraft Java (A + SRV)"]])+
    field("VPS public IPv4","ip")+field("SRV target hostname","srv_target","","text",true)+field("Public / Java port","public","","number",true)+check("Add UDP SRV","udp",false)+field("Geyser / Bedrock UDP port","geyser","","number",true)+check("Create corresponding forwarding rules","forward",false)+field("Destination IPv4","destination","","text",true)+field("Destination port","target","","number",true)+select("A-record forwarding protocol","protocol",[["tcp","TCP"],["udp","UDP"],["both","Both"]]));
  const operation=Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,"0")).join("");
  showDialog(tunnel?"Publish HTTP application":"Create DNS entry",form("cf.create",fields,"Create",tunnel?{kind:"tunnel",operation}:{operation}));
}
async function action(act,data){
  if(act==="go"){go(data.page);return;}
  if(act==="close"){$("dialog").close();return;}
  if(act==="refresh"){await refresh();return;}
  if(act==="copy"){await navigator.clipboard.writeText(data.value);setNotice("Copied.");return;}
  if(act==="confirm"){
    showDialog("Confirm change",help({"rollback":"Restore the previous local networking configuration?","revoke":"Revoke the paired Core credential?","group.delete":"Delete this group and its manual marks?","cf.delete":"Remove the selected resources from this saved entry?"}[data.action]||"Remove this managed entry?")+foot(btn("Cancel","close")+btn("Confirm","confirmed",data,"danger")));return;
  }
  if(act==="confirmed"){act=data.action;delete data.action;}
  if(act==="login"){await api("/api/login",data);await refresh();return;}
  if(act==="fromDiscovery"){const agent=await api("/api/state?page=Port%20forwarding");if(!agent.agent)throw new Error(agent.agent_error);state.agent=agent.agent;ruleForm(data);return;}
  if(act==="newRule"){ruleForm();return;}
  if(act==="editRule"){ruleForm(state.agent.rules.find(r=>r.id===data.id),true);return;}
  if(act==="toggleRule"){const r=state.agent.rules.find(r=>r.id===data.id);act="rule.save";data={...r,enabled:!r.enabled};}
  if(act==="editGroup"){showDialog("Edit group",groupForm(state.groups.find(g=>g.id===data.id)));return;}
  if(act==="dnsForm"){dnsForm(data.tunnel);return;}
  if(act==="fw"){
    const r=state.agent.firewall.find(x=>x.id===data.id)||{};
    showDialog(r.id?"Edit input policy":"Add input policy",form("firewall.save",field("Label","label",r.label)+select("Action","action",[["drop","Drop"],["allow","Allow"]],r.action)+field("Source IPv4 CIDR","source",r.source)+num("VPS port","public",r.public)+select("Protocol","protocol",[["tcp","TCP"],["udp","UDP"],["both","Both"]],r.protocol),"Save policy",r.id?{id:r.id}:{}));return;
  }
  data.inventory_revision=state.inventory_revision;
  data.revision=["peer","rollback"].includes(act)?state.local?.revision:state.agent?.revision;
  data.local_revision=state.local?.revision;
  const res=await send(act,data);
  if(act==="cf.begin"){showDialog("Set up Cloudflare protection",help("Add this secret to your authenticator, then confirm with its current code.")+`<pre>${safe(res.secret)}</pre>`+form("cf.enrol",field("Separate Cloudflare password","password","","password")+field("Authenticator code","code"),"Confirm setup"));return;}
  if(act==="issue"){showDialog("Single-use pairing code",help("Enter this on the NAS within five minutes.")+`<pre>${safe(res.code)}</pre>`+btn("Copy code","copy",{value:res.code}));return;}
  if(["diagnostic","inspect","cf.routes"].includes(act)){showDialog("Diagnostic result",`<pre>${safe(JSON.stringify(res.output??res.routes??res,null,2))}</pre>`);return;}
  if(act==="cf.records"){dnsRows=res.records;$("main").innerHTML=cloudPage();return;}
  $("dialog").close();
  if(["cf.lock","logout","cf.config","cf.create","cf.delete"].includes(act))dnsRows=null;
  await refresh(res.message||"Saved.");
}
async function perform(act,data,origin){
  if(pending)return;
  pending=true;origin.disabled=true;
  const feedback=origin.closest("form")?.querySelector(".message");
  if(feedback)feedback.textContent="Working…";
  try{await action(act,data);}
  catch(err){
    if(feedback){feedback.className="message error";feedback.textContent=err.message;}
    else if($("dialog").open){let n=$("dialogContent").querySelector(".operation-error");if(!n){n=document.createElement("p");n.className="message error operation-error";$("dialogContent").append(n);}n.textContent=err.message;}
    else setNotice(err.message,true);
    if(err.status===401&&act!=="login")signIn();
  }finally{pending=false;origin.disabled=false;}
}
document.addEventListener("click",e=>{const b=e.target.closest("[data-act]");if(b)perform(b.dataset.act,JSON.parse(b.dataset.args||"{}"),b);});
document.addEventListener("submit",e=>{
  e.preventDefault();const f=e.target,data={...JSON.parse(f.dataset.args||"{}"),...Object.fromEntries(new FormData(f))};
  f.querySelectorAll('input[type="checkbox"]').forEach(i=>data[i.name]=i.checked);
  perform(f.dataset.submit,data,e.submitter||f);
});
document.addEventListener("change",e=>{
  if(e.target.id==="dnsFilter"){filter=e.target.value;$("main").innerHTML=cloudPage();}
  if(e.target.id==="discoveryGroup"){discoveryGroup=e.target.value;$("main").innerHTML=discoveries();}
});
window.addEventListener("hashchange",()=>{dnsRows=null;$("dialog").close();refresh();});
refresh();
