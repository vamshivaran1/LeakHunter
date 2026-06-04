"use strict";

const SEV_COLORS = { critical:"#fb3b6f", high:"#ff8a3d", medium:"#f5c542", low:"#27d3a0", info:"#7e8aa3" };
const SEV_ORDER = ["critical","high","medium","low","info"];
const CAT_TITLES = {
  api_keys:"API Keys & Tokens", secrets_misc:"Other Secrets", credentials:"Credentials",
  info_disclosure:"Information Disclosure",
  xss_vulnerabilities:"XSS Sinks", xss_functions:"XSS-prone Functions",
  api_endpoints:"API Endpoints", parameters:"Parameters", paths_directories:"Paths & Files",
  emails:"Emails", interesting_comments:"Comments"
};
const CAT_ORDER = ["api_keys","secrets_misc","credentials","info_disclosure",
  "xss_vulnerabilities","xss_functions","api_endpoints","parameters","paths_directories",
  "emails","interesting_comments"];

// results currently shown (sorted); cards reference these by index for the detail view
let CURRENT = [];

// ---- tabs ----
document.querySelectorAll(".tab").forEach(btn=>{
  btn.addEventListener("click", ()=>{
    document.querySelectorAll(".tab").forEach(b=>b.classList.remove("active"));
    btn.classList.add("active");
    document.querySelectorAll(".panel").forEach(p=>p.classList.add("hidden"));
    document.getElementById("panel-"+btn.dataset.tab).classList.remove("hidden");
    const t = document.getElementById("mode-title");
    if(t) t.textContent = btn.textContent.trim();
  });
});

function esc(s){ return (s==null?"":String(s)).replace(/[&<>"']/g, c=>(
  {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c])); }

function setStatus(msg, isErr){
  const el = document.getElementById("status");
  el.classList.remove("hidden");
  el.classList.toggle("err", !!isErr);
  el.innerHTML = msg;
}
function busy(msg){ setStatus('<span class="spinner"></span>'+esc(msg)); }
function clearResults(){
  ["dashboard","filters","detail"].forEach(id=>document.getElementById(id).classList.add("hidden"));
  document.getElementById("results").innerHTML="";
  document.getElementById("detail").innerHTML="";
}

async function postJSON(url, body){
  const r = await fetch(url, {method:"POST", headers:{"Content-Type":"application/json"},
    body: JSON.stringify(body)});
  return {ok:r.ok, data: await r.json()};
}

// ---- actions ----
async function analyzeSingle(){
  const u = document.getElementById("single-url").value.trim();
  if(!u) return setStatus("Enter a URL.", true);
  const crawl = document.getElementById("single-crawl").checked;
  const body = {url:u, crawl,
    crawl_pages: parseInt(document.getElementById("single-crawlpages").value||"20",10),
    crawl_depth: parseInt(document.getElementById("single-crawldepth").value||"2",10)};
  const msg = crawl ? "Crawling site & analyzing JS…" : "Fetching & analyzing page + its JS…";
  await run(()=>postJSON("/api/analyze", body), msg, {kind:"single", title:u});
}
async function analyzeMultiple(){
  const urls = document.getElementById("multi-urls").value.split("\n").map(s=>s.trim()).filter(Boolean);
  if(!urls.length) return setStatus("Enter at least one URL.", true);
  await run(()=>postJSON("/api/analyze", {urls}), `Analyzing ${urls.length} files…`,
    {kind:"multiple", title:`${urls.length} URLs`});
}
async function analyzeCode(){
  const code = document.getElementById("code-input").value;
  if(!code.trim()) return setStatus("Paste some JavaScript.", true);
  await run(()=>postJSON("/api/analyze", {code}), "Analyzing pasted code…",
    {kind:"code", title:"Pasted code"});
}
async function analyzeFile(){
  const f = document.getElementById("file-input").files[0];
  if(!f) return setStatus("Choose a file.", true);
  const fd = new FormData(); fd.append("file", f);
  await run(async ()=>{
    const r = await fetch("/api/analyze", {method:"POST", body:fd});
    return {ok:r.ok, data: await r.json()};
  }, "Uploading & analyzing…", {kind:"upload", title:f.name});
}
async function runRecon(){
  const domains = document.getElementById("recon-domains").value.split("\n").map(s=>s.trim()).filter(Boolean);
  if(!domains.length) return setStatus("Enter at least one domain.", true);
  const crawl = document.getElementById("recon-crawl").checked;
  const infoscan = document.getElementById("recon-infoscan").checked;
  const body = {
    domains,
    mode: document.getElementById("recon-mode").value,
    subs: document.getElementById("recon-subs").checked,
    max_js: parseInt(document.getElementById("recon-maxjs").value||"150",10),
    crawl,
    crawl_pages: parseInt(document.getElementById("recon-crawlpages").value||"40",10),
    infoscan
  };
  const how = [crawl?"live crawl":null, infoscan?"info-disclosure scan":null]
    .filter(Boolean).join(" + ") || "passive sources";
  const rtitle = `Recon: ${domains[0]}${domains.length>1?` +${domains.length-1}`:""}`;
  await run(()=>postJSON("/api/recon", body),
    `Collecting JS for ${domains.length} domain(s) via ${how}, then analyzing… (this can take a bit)`,
    {kind:"recon", title:rtitle});
}

async function run(fn, busyMsg, meta){
  clearResults(); busy(busyMsg);
  try{
    const {ok, data} = await fn();
    if(!ok || data.error){ return setStatus("Error: "+esc(data.error||"request failed"), true); }
    render(data);
    if(meta) saveScan(meta, data);
  }catch(e){ setStatus("Error: "+esc(e.message), true); }
}

// ---- rendering ----
function render(data){
  // leaving any open detail view; show the list
  document.getElementById("detail").classList.add("hidden");
  document.getElementById("detail").innerHTML="";
  document.getElementById("results").classList.remove("hidden");
  const results = data.results || [];
  CURRENT = results;
  const stats = data.stats;
  // dashboard
  if(stats){
    renderDashboard(stats, data.collection);
  }else{
    const quick = quickStats(results);
    renderDashboard(quick, null);
  }
  renderFilters();
  const box = document.getElementById("results");
  if(!results.length){ box.innerHTML='<p class="empty">No findings.</p>'; setStatus(`Done — 0 results.`); return; }
  // sort by severity then count
  results.sort((a,b)=>{
    const sa=SEV_ORDER.indexOf(a.highest_severity||"info"), sb=SEV_ORDER.indexOf(b.highest_severity||"info");
    if(sa!==sb) return sa-sb;
    return totalCount(b)-totalCount(a);
  });
  box.innerHTML = results.map((r,i)=>card(r,i)).join("");
  setStatus(`Done — ${results.length} file(s) with findings.`);
}

function quickStats(results){
  const by_sev = {critical:0,high:0,medium:0,low:0,info:0}; let total=0, errors=0;
  const fcats = ["api_keys","secrets_misc","credentials","info_disclosure","xss_vulnerabilities","xss_functions","interesting_comments","api_endpoints"];
  results.forEach(r=>{
    if(r.errors&&r.errors.length) errors++;
    fcats.forEach(c=>(r[c]||[]).forEach(f=>{total++; by_sev[f.severity]=(by_sev[f.severity]||0)+1;}));
  });
  return {domains:0, js_urls:results.length, analyzed:results.length, errors,
    total_findings:total, findings_by_severity:by_sev};
}
function totalCount(r){ return Object.values(r.counts||{}).reduce((a,b)=>a+b,0); }

function renderDashboard(stats, collection){
  const d = document.getElementById("dashboard"); d.classList.remove("hidden");
  const sev = stats.findings_by_severity||{};
  let html = "";
  html += statBox(stats.analyzed!=null?stats.analyzed:stats.js_urls, "ANALYZED", "var(--accent)");
  html += statBox(stats.total_findings||0, "FINDINGS", "var(--green)");
  SEV_ORDER.forEach(s=>{ html += statBox(sev[s]||0, s.toUpperCase(), SEV_COLORS[s]); });
  if(stats.errors!=null) html += statBox(stats.errors, "ERRORS", "var(--high)");
  d.innerHTML = html;
}
function statBox(n,label,color){
  return `<div class="stat" style="border-color:${color}55">
    <div class="num" style="color:${color}">${n}</div><div class="lbl">${esc(label)}</div></div>`;
}

function renderFilters(){
  const f = document.getElementById("filters"); f.classList.remove("hidden");
  f.innerHTML =
    `<button class="active" onclick="filt(this,'all')">All</button>`+
    SEV_ORDER.map(s=>`<button onclick="filt(this,'${s}')">${s[0].toUpperCase()+s.slice(1)}</button>`).join("");
}
function filt(btn, sev){
  document.querySelectorAll("#filters button").forEach(b=>b.classList.remove("active"));
  btn.classList.add("active");
  document.querySelectorAll(".card").forEach(c=>{
    c.style.display = (sev==="all"||c.dataset.sev===sev)?"":"none";
  });
}

function badge(sev){
  const color = SEV_COLORS[sev]||"#8c8c8c";
  return `<span class="sev" style="background:${color}22;color:${color};border:1px solid ${color}55">${esc((sev||"info").toUpperCase())}</span>`;
}
function findingRow(f){
  return `<div class="finding">
    <div class="finding-head">${badge(f.severity)}
      <span class="ftype">${esc(f.type)}</span>
      <span class="fval">${esc(f.value)}</span>
      <span class="fline">L${esc(f.line)}</span></div>
    <details class="fcode"><summary>show code</summary>
      <pre class="code-line">${esc(f.code)}</pre>
      ${f.context?`<pre class="code-ctx">${esc(f.context)}</pre>`:""}
    </details></div>`;
}
function card(r, i){
  const sev = r.highest_severity||"info";
  const counts=r.counts||{};
  const chips=Object.keys(counts).filter(k=>counts[k]).map(k=>
    `<span class="chip">${esc(CAT_TITLES[k]||k)}: ${counts[k]}</span>`).join("");
  return `<div class="card" data-sev="${esc(sev)}">
    <div class="card-head" onclick="openDetail(${i})" title="Open details">
      ${badge(sev)}<span class="url">${esc(r.url)}</span>
      <span class="toggle">›</span></div>
    <div class="chips">${chips}</div></div>`;
}

// ---- drill-in detail view (one tab per finding type) ----
function openDetail(i){
  const r = CURRENT[i];
  if(!r) return;
  const detail = document.getElementById("detail");
  // hide the list view while the detail is open
  ["dashboard","filters","results","history"].forEach(id=>{
    const el=document.getElementById(id); if(el) el.classList.add("hidden");
  });

  const sev = r.highest_severity||"info";
  const cats = CAT_ORDER.filter(c => (r[c]||[]).length);
  const totalFindings = cats.reduce((n,c)=>n+(r[c]||[]).length, 0);
  const hasErr = !!(r.errors && r.errors.length);

  // tab buttons: All + one per finding type present (+ Errors if any)
  let tabBtns = `<button class="dtab active" onclick="detailTab(this,'all')">All <span class="dtab-cnt">${totalFindings}</span></button>`;
  cats.forEach(c=>{
    tabBtns += `<button class="dtab" onclick="detailTab(this,'${c}')">${esc(CAT_TITLES[c]||c)} <span class="dtab-cnt">${(r[c]||[]).length}</span></button>`;
  });
  if(hasErr){
    tabBtns += `<button class="dtab dtab-err" onclick="detailTab(this,'errors')">Errors <span class="dtab-cnt">${r.errors.length}</span></button>`;
  }

  // panes: "all" groups every type with headers; one pane per type; errors pane
  let allBlocks = cats.map(c=>{
    const items=r[c]||[];
    return `<div class="cat"><h4>${esc(CAT_TITLES[c]||c)} <span class="cnt">${items.length}</span></h4>${items.map(findingRow).join("")}</div>`;
  }).join("");
  if(hasErr) allBlocks += `<div class="cat err">⚠ ${esc(r.errors.join("; "))}</div>`;
  if(!allBlocks) allBlocks = '<div class="empty">No findings.</div>';

  let panes = `<div class="dpane" data-pane="all">${allBlocks}</div>`;
  cats.forEach(c=>{
    panes += `<div class="dpane hidden" data-pane="${c}">${(r[c]||[]).map(findingRow).join("")}</div>`;
  });
  if(hasErr){
    panes += `<div class="dpane hidden" data-pane="errors"><div class="cat err">⚠ ${esc(r.errors.join("; "))}</div></div>`;
  }

  detail.innerHTML =
    `<div class="detail-head">
      <button class="back-btn" onclick="closeDetail()">← Back</button>
      ${badge(sev)}
      <span class="detail-url" title="${esc(r.url)}">${esc(r.url)}</span>
      <a class="ext" href="${esc(r.url)}" target="_blank" rel="noopener" title="Open file in new tab">↗</a>
    </div>
    <div class="detail-sub">${totalFindings} finding(s)${hasErr?` · ${r.errors.length} error(s)`:""}</div>
    <div class="dtabs">${tabBtns}</div>
    <div class="dpanes">${panes}</div>`;
  detail.classList.remove("hidden");
  window.scrollTo({top:0, behavior:"smooth"});
}
function detailTab(btn, key){
  const detail = document.getElementById("detail");
  detail.querySelectorAll(".dtab").forEach(b=>b.classList.remove("active"));
  btn.classList.add("active");
  detail.querySelectorAll(".dpane").forEach(p=>p.classList.toggle("hidden", p.dataset.pane!==key));
}
function closeDetail(){
  const detail = document.getElementById("detail");
  detail.classList.add("hidden");
  detail.innerHTML="";
  ["dashboard","filters","results"].forEach(id=>{
    const el=document.getElementById(id); if(el) el.classList.remove("hidden");
  });
  renderScans(); // re-show scan tabs
}

// ===================== saved scans (IndexedDB, localStorage fallback) =====================
// Big scans (hundreds of files) exceed the ~5 MB localStorage quota, which silently
// dropped saved scans on refresh. IndexedDB has effectively no such limit, so scans persist.
const DB_NAME = "leakhunter", DB_STORE = "scans", LS_KEY = "leakhunter.history.v1";
const MAX_SCANS = 50;
const KIND_LABEL = {single:"URL", multiple:"URLs", upload:"File", code:"Code", recon:"Recon"};

let SCANS = [];           // in-memory cache, newest first (full records incl. data)
let ACTIVE_SCAN = null;   // id of the scan currently shown
let USE_IDB = true;       // flips to false if IndexedDB is unavailable

// ---- IndexedDB plumbing ----
let _db = null;
function idbOpen(){
  return new Promise((resolve, reject)=>{
    if(!("indexedDB" in window)) return reject(new Error("no indexedDB"));
    const req = indexedDB.open(DB_NAME, 1);
    req.onupgradeneeded = ()=>{
      const db = req.result;
      if(!db.objectStoreNames.contains(DB_STORE)) db.createObjectStore(DB_STORE, {keyPath:"id"});
    };
    req.onsuccess = ()=>resolve(req.result);
    req.onerror = ()=>reject(req.error);
  });
}
async function idb(){ if(_db) return _db; _db = await idbOpen(); return _db; }
function reqDone(req){ return new Promise((res,rej)=>{ req.onsuccess=()=>res(req.result); req.onerror=()=>rej(req.error); }); }
function txDone(tx){ return new Promise((res,rej)=>{ tx.oncomplete=()=>res(); tx.onerror=()=>rej(tx.error); tx.onabort=()=>rej(tx.error); }); }
async function idbGetAll(){ const d=await idb(); return reqDone(d.transaction(DB_STORE,"readonly").objectStore(DB_STORE).getAll()); }
async function idbPut(rec){ const d=await idb(); const tx=d.transaction(DB_STORE,"readwrite"); tx.objectStore(DB_STORE).put(rec); return txDone(tx); }
async function idbDelete(id){ const d=await idb(); const tx=d.transaction(DB_STORE,"readwrite"); tx.objectStore(DB_STORE).delete(id); return txDone(tx); }
async function idbClear(){ const d=await idb(); const tx=d.transaction(DB_STORE,"readwrite"); tx.objectStore(DB_STORE).clear(); return txDone(tx); }

// localStorage fallback (quota-limited; only used if IndexedDB is missing)
function persistLSAll(){
  const list = SCANS.slice();
  while(list.length){
    try{ localStorage.setItem(LS_KEY, JSON.stringify(list)); SCANS = list; return; }
    catch(e){ list.pop(); }
  }
  try{ localStorage.removeItem(LS_KEY); }catch(e){}
  SCANS = list;
}

// ---- load + migrate on startup ----
async function initScans(){
  let recs = [];
  try{ recs = await idbGetAll(); }
  catch(e){ USE_IDB = false; }
  if(USE_IDB){
    // one-time migration of any legacy localStorage history into IndexedDB
    try{
      const old = JSON.parse(localStorage.getItem(LS_KEY)||"[]");
      if(old.length && !recs.length){
        for(const r of old){ try{ await idbPut(r); }catch(e){} }
        try{ localStorage.removeItem(LS_KEY); }catch(e){}
        recs = await idbGetAll();
      }
    }catch(e){}
  }else{
    try{ recs = JSON.parse(localStorage.getItem(LS_KEY)||"[]"); }catch(e){ recs = []; }
  }
  recs.sort((a,b)=>(b.time||0)-(a.time||0));
  SCANS = recs;
  renderScans();
  if(SCANS.length){ viewScan(SCANS[0].id); }   // restore most recent scan after a refresh
}

function summarize(data){
  const results = (data&&data.results)||[];
  let findings=0; const sevCount={critical:0,high:0,medium:0,low:0,info:0};
  const fcats=["api_keys","secrets_misc","credentials","info_disclosure","xss_vulnerabilities","xss_functions","interesting_comments","api_endpoints"];
  if(data&&data.stats){
    findings=data.stats.total_findings||0;
    Object.assign(sevCount, data.stats.findings_by_severity||{});
  }else{
    results.forEach(r=>fcats.forEach(c=>(r[c]||[]).forEach(f=>{findings++;sevCount[f.severity]=(sevCount[f.severity]||0)+1;})));
  }
  let top="info";
  for(const s of SEV_ORDER){ if(sevCount[s]){ top=s; break; } }
  return {files:results.length, findings, sev:top, sevCount};
}

async function saveScan(meta, data){
  const s=summarize(data);
  const rec={id:String(Date.now())+Math.random().toString(36).slice(2,6),
    kind:meta.kind, title:meta.title, time:Date.now(),
    files:s.files, findings:s.findings, sev:s.sev, data};
  SCANS.unshift(rec);
  const removed=[];
  while(SCANS.length>MAX_SCANS) removed.push(SCANS.pop());
  ACTIVE_SCAN=rec.id;
  if(USE_IDB){
    try{ await idbPut(rec); for(const r of removed){ try{ await idbDelete(r.id); }catch(e){} } }
    catch(e){ USE_IDB=false; persistLSAll(); }
  }else persistLSAll();
  renderScans();
}
async function deleteScan(id){
  SCANS=SCANS.filter(h=>h.id!==id);
  if(USE_IDB){ try{ await idbDelete(id); }catch(e){ USE_IDB=false; persistLSAll(); } }
  else persistLSAll();
  if(ACTIVE_SCAN===id){
    ACTIVE_SCAN=null;
    clearResults();
    document.getElementById("status").classList.add("hidden");
  }
  renderScans();
}
async function clearHistory(){
  if(!confirm("Delete all saved scans?")) return;
  SCANS=[]; ACTIVE_SCAN=null;
  if(USE_IDB){ try{ await idbClear(); }catch(e){ USE_IDB=false; } }
  try{ localStorage.removeItem(LS_KEY); }catch(e){}
  clearResults();
  document.getElementById("status").classList.add("hidden");
  renderScans();
}
function viewScan(id){
  const h=SCANS.find(x=>x.id===id);
  if(!h) return;
  ACTIVE_SCAN=id;
  render(h.data);
  setStatus(`Viewing — ${esc(h.title||"scan")} · ${h.findings} findings · ${new Date(h.time).toLocaleString()}`);
  renderScans();   // refresh active-tab highlight
  document.getElementById("dashboard").scrollIntoView({behavior:"smooth",block:"nearest"});
}
function fname(h){
  return (h.title||"scan").replace(/^https?:\/\//,"").replace(/[^\w.-]+/g,"_").slice(0,60)+"_"+h.id;
}
function downloadBlob(name, text, type){
  const b=new Blob([text],{type}); const u=URL.createObjectURL(b);
  const a=document.createElement("a"); a.href=u; a.download=name; document.body.appendChild(a);
  a.click(); a.remove(); setTimeout(()=>URL.revokeObjectURL(u),1500);
}
function downloadScanJSON(id){
  const h=SCANS.find(x=>x.id===id); if(!h) return;
  downloadBlob(fname(h)+".json", JSON.stringify(h.data,null,2), "application/json");
}
async function downloadScanHTML(id){
  const h=SCANS.find(x=>x.id===id); if(!h) return;
  try{
    const r=await fetch("/api/report",{method:"POST",headers:{"Content-Type":"application/json"},
      body:JSON.stringify({title:h.title, mode:h.kind, data:h.data})});
    if(!r.ok) throw new Error("report failed");
    downloadBlob(fname(h)+".html", await r.text(), "text/html");
  }catch(e){ setStatus("HTML report error: "+esc(e.message), true); }
}

// ---- scan tabs ----
function renderScans(){
  const sec=document.getElementById("history");
  const box=document.getElementById("history-list");
  const cnt=document.getElementById("history-count");
  if(!SCANS.length){ sec.classList.add("hidden"); box.innerHTML=""; return; }
  sec.classList.remove("hidden");
  cnt.textContent=`(${SCANS.length})`;
  box.innerHTML=SCANS.map(h=>{
    const color=SEV_COLORS[h.sev]||"#7e8aa3";
    const active=h.id===ACTIVE_SCAN?" active":"";
    const when=new Date(h.time).toLocaleString();
    return `<div class="scan-tab${active}" data-sev="${esc(h.sev)}" data-id="${esc(h.id)}">
      <span class="st-dot" style="background:${color}"></span>
      <button class="st-main" onclick="viewScan('${h.id}')" title="Open ${esc(h.title||"scan")} — ${esc(when)}">
        <span class="st-title">${esc(h.title||"scan")}</span>
        <span class="st-meta">${h.findings} findings · ${h.files} file(s) · ${esc(KIND_LABEL[h.kind]||h.kind)}</span>
      </button>
      <span class="st-acts">
        <button title="Download JSON" onclick="downloadScanJSON('${h.id}')">json</button>
        <button title="Download HTML report" onclick="downloadScanHTML('${h.id}')">html</button>
        <button class="del" title="Delete scan" onclick="deleteScan('${h.id}')">✕</button>
      </span>
    </div>`;
  }).join("");
}

initScans();
