// Offline DOM integration checks. Fixtures live only in this test process.
import assert from "node:assert/strict";
import fs from "node:fs";
import vm from "node:vm";
import {webcrypto} from "node:crypto";
const {parseHTML}=await import(process.env.PORTMAN_DOM_MODULE || "linkedom");
const template=fs.readFileSync(new URL("../shared/static/index.html",import.meta.url),"utf8");
const script=fs.readFileSync(new URL("../shared/static/ui.js",import.meta.url),"utf8");
const sourceKey="A".repeat(43)+"=";
const rule={id:"123",label:"A <game>",protocol:"both",public:4568,target:5555,destination:"172.24.1.2",steam:true,enabled:true};
const local={public_key:sourceKey,peer:{interface:"pmtest",local:"172.24.1.2",remote:"172.24.1.1",public_key:sourceKey},revision:1,
  diagnostics:{live:true,handshake:0,route:"172.24.1.1 dev pmtest",rx:0,tx:0},steam:{enabled:false,table:33000,cidr:""}};
const agent={...local,version:"0.1.0",diagnostics:{...local.diagnostics,public_ip:"198.51.100.4"},rules:[rule],firewall:[]};
const game={id:"games",name:"Games",low:4000,high:5000,marks:[4568],occupied:[{port:4568,sources:["manual","forwarded"]}]};
const services=[{name:"A <game>",port:4568,internal:5555,container:"abc123",kind:"published",protocol:"tcp",bind:"0.0.0.0"}];
const uiPages={core:["Overview","Discoveries","Groups","Port forwarding","Connections","Firewall","Cloudflare","Settings","Logs"],agent:["Pairing","Terminal","System"]};
function fixture(role,page){
  return {role,page,version:"0.1.0",csrf:"test-csrf",local,agent,services,groups:[game],filters:{},logs:[],unlocked:true,enrolled:true,
    config:{zone:"example.org"},entries:[],configured:true,inventory_revision:1};
}
async function boot(role,page,authorised=true){
  const {window,document}=parseHTML(template.replaceAll("__ROLE__",role));
  const dialog=document.querySelector("dialog");
  dialog.showModal=()=>{dialog.open=true;};
  dialog.close=()=>{dialog.open=false;};
  const location={hash:"#"+encodeURIComponent(page)};
  const requests=[];
  const fetch=async (url,init)=>{
    requests.push([url,init]);
    if(url.startsWith("/api/state"))return {ok:authorised,status:authorised?200:401,json:async()=>authorised?fixture(role,page):{error:"Sign in"}};
    if(url==="/api/action")return {ok:true,status:200,json:async()=>({})};
    throw new Error("Unexpected request: "+url);
  };
  const ctx=vm.createContext({window,document,location,fetch,crypto:webcrypto,console,setTimeout,clearTimeout,FormData:class {
    constructor(form){this.items=[...form.querySelectorAll("input,select")].map(i=>[i.name,i.value]);}
    [Symbol.iterator](){return this.items[Symbol.iterator]();}
  }});
  vm.runInContext(script,ctx);
  await new Promise(r=>setImmediate(r));
  return {document,requests,ctx,click:async btn=>{
    assert.ok(btn);
    btn.dispatchEvent(new window.Event("click",{bubbles:true}));
    await new Promise(r=>setImmediate(r));
  }};
}
let checks=0;
for(const [role,pages] of Object.entries(uiPages)){
  for(const name of pages){
    const {document}=await boot(role,name);
    assert.equal(document.querySelectorAll("nav button").length,pages.length);
    assert.equal(document.querySelector("main h1").textContent,name==="Pairing"?"VPS agent":name);
    assert.doesNotMatch(document.querySelector("main").textContent,/undefined|Demo only|\[object Object\]/);
    checks++;
  }
}
{
  const {document,click}=await boot("core","Port forwarding");
  await click(document.querySelector('[data-act="editRule"]'));
  assert.equal(document.getElementById("dialogTitle").textContent,"Edit forwarding rule");
  assert.equal(document.querySelector('dialog input[name="label"]').value,rule.label);
  assert.equal(document.querySelector('dialog input[name="target"]').value,"5555");
  assert.equal(JSON.parse(document.querySelector("dialog form").dataset.args).id,rule.id);
  await click(document.querySelector('[data-act="close"]'));
  await click(document.querySelector('[data-act="newRule"]'));
  assert.equal(document.getElementById("dialogTitle").textContent,"Create forwarding rule");
  assert.equal(document.querySelector('dialog input[name="label"]').value,"");
  assert.equal(document.querySelector("game"),null);
  checks++;
}
{
  const {document,click}=await boot("core","Discoveries");
  await click(document.querySelector('[data-act="fromDiscovery"]'));
  assert.equal(document.querySelector('dialog input[name="public"]').value,"4568");
  assert.equal(document.querySelector('dialog input[name="target"]').value,"4568");
  assert.equal(document.querySelector('dialog input[name="destination"]').value,local.peer.local);
  checks++;
}
{
  const {document,click,requests}=await boot("core","Groups");
  await click(document.querySelector('[data-act="unmark"]'));
  const request=JSON.parse(requests.find(([p])=>p==="/api/action")[1].body);
  assert.equal(request.action,"unmark");assert.equal(request.data.port,4568);
  assert.equal(request.data.inventory_revision,1);
  checks++;
}
{
  const {document}=await boot("core","Overview",false);
  assert.equal(document.querySelector("form").dataset.submit,"login");
  assert.equal(document.querySelectorAll("nav button").length,0);
  checks++;
}
console.log(checks+" UI scenarios passed.");
