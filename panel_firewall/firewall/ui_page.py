"""The local console (single page, no external requests). Everything from the ledger is written with textContent, never innerHTML: tool arguments are chosen by the agent."""
PAGE = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Panel</title>
<style>
:root{--fg:#17181a;--dim:#5d6168;--line:#d9dbde;--bg:#fafaf8;--card:#fff;--warn:#9a3412;--ok:#14532d;--bad:#991b1b;--focus:#1d4ed8}
*{box-sizing:border-box}body{font:14px/1.45 system-ui,sans-serif;margin:0;color:var(--fg);background:var(--bg)}
header{display:flex;gap:1rem;align-items:center;padding:.6rem 1rem;border-bottom:1px solid var(--line);background:var(--card)}
header b{font-size:15px}nav{display:flex;gap:.25rem}nav button{border:0;background:none;padding:.4rem .7rem;border-radius:6px;font:inherit;cursor:pointer;color:var(--dim)}
nav button[aria-selected=true]{background:#eceef1;color:var(--fg);font-weight:600}.sp{flex:1}.dim{color:var(--dim)}
button:focus-visible,input:focus-visible,[tabindex]:focus-visible{outline:2px solid var(--focus);outline-offset:2px}
main{padding:1rem;max-width:80rem;margin:0 auto}section[hidden]{display:none}
.split{display:grid;grid-template-columns:19rem 1fr;gap:1rem}@media(max-width:800px){.split{grid-template-columns:1fr}}
.q{list-style:none;margin:0;padding:0;border:1px solid var(--line);border-radius:8px;background:var(--card);overflow:hidden}
.q li{padding:.6rem .75rem;border-bottom:1px solid var(--line);cursor:pointer}.q li:last-child{border:0}.q li[aria-selected=true]{background:#eef3ff;box-shadow:inset 3px 0 0 var(--focus)}
.q .t{font-weight:600}.q .m{font-size:12px;color:var(--dim)}
.card{border:1px solid var(--line);border-radius:8px;background:var(--card);padding:1rem}.card h2{margin:.1rem 0 .6rem;font-size:16px}
dl.kv{display:grid;grid-template-columns:11rem 1fr;gap:.35rem 1rem;margin:.5rem 0}dl.kv dt{color:var(--dim)}dl.kv dd{margin:0}
pre{background:#f3f4f6;border-radius:6px;padding:.6rem;margin:.3rem 0;white-space:pre-wrap;word-break:break-word;font:12px/1.4 ui-monospace,monospace}
.badge{display:inline-block;padding:.05rem .5rem;border-radius:99px;font-size:12px;font-weight:600;border:1px solid var(--line)}.b-bad{color:var(--bad);border-color:var(--bad)}.b-ok{color:var(--ok);border-color:var(--ok)}.b-warn{color:var(--warn);border-color:var(--warn)}
.bar{height:10px;border-radius:5px;background:#e5e7eb;position:relative;overflow:hidden;margin:.25rem 0}.bar i{position:absolute;left:0;top:0;bottom:0;background:#6b7280}.bar i.n{background:#2563eb;opacity:.55}.bar i.x{background:var(--bad);opacity:.8}
.decide{display:flex;gap:.75rem;margin-top:1rem;align-items:center}
.decide button{min-width:9rem;padding:.65rem 1rem;font:600 14px system-ui;border:1px solid #111;border-radius:8px;background:#fff;color:#111;cursor:pointer}.decide button:hover{background:#f1f1f1}.decide button:disabled{opacity:.45;cursor:not-allowed}
kbd{font:11px ui-monospace,monospace;border:1px solid var(--line);border-bottom-width:2px;border-radius:4px;padding:0 .3rem;background:#fff}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid var(--line);vertical-align:top}th{color:var(--dim);font-weight:600;font-size:12px}
.toast{position:fixed;bottom:1rem;left:50%;transform:translateX(-50%);background:#111;color:#fff;padding:.5rem .9rem;border-radius:8px}
.lockrow{display:flex;gap:.5rem;align-items:center}input{font:inherit;padding:.35rem .5rem;border:1px solid #999;border-radius:6px}
</style></head><body>
<header><b>Panel</b><nav role="tablist" aria-label="Views" id="tabs"></nav><span class="sp"></span><span id="lockstate" class="dim"></span><button id="helpbtn" class="dim" style="border:0;background:none;cursor:pointer" aria-label="Keyboard shortcuts">?</button></header>
<main>
<section id="v-inbox"><div class="lockrow" id="lockrow" hidden><label for="pin">Approval PIN, once for this session:</label><input id="pin" type="password" autocomplete="off"><button id="unlock" type="button">Unlock</button><span class="dim" id="lockmsg" role="status"></span></div>
 <div class="split" style="margin-top:.75rem"><ul class="q" id="queue" role="listbox" aria-label="Held actions" tabindex="0"></ul><div id="detail"></div></div><p class="dim" id="stats"></p></section>
<section id="v-timeline" hidden></section><section id="v-rollback" hidden></section><section id="v-policy" hidden></section><section id="v-health" hidden></section>
</main><div class="toast" id="toast" role="status" hidden></div>
<dialog id="help"><h3>Keyboard</h3><p><kbd>j</kbd>/<kbd>k</kbd> next/previous &nbsp; <kbd>a</kbd> approve &nbsp; <kbd>d</kbd> deny &nbsp; <kbd>u</kbd> unlock &nbsp; <kbd>1</kbd>-<kbd>5</kbd> views &nbsp; <kbd>?</kbd> this help</p><p class="dim">Approve and Deny are the same single keypress or click, with no confirmation step for either. Nothing is selected by default.</p><button id="closehelp">Close</button></dialog>
<script>
const T=new URLSearchParams(location.search).get('t')||'';const H={'X-Panel-Token':T};
const $=id=>document.getElementById(id);
const el=(t,txt,c)=>{const e=document.createElement(t);if(txt!==undefined&&txt!==null)e.textContent=String(txt);if(c)e.className=c;return e};
const api=async(p,o)=>{const r=await fetch(p,Object.assign({headers:H},o||{}));return r.json()};
const post=(p,b)=>api(p,{method:'POST',headers:Object.assign({'Content-Type':'application/json'},H),body:JSON.stringify(b||{})});
const money=n=>n==null?'-':(Math.abs(n)>=1000?n.toLocaleString(undefined,{maximumFractionDigits:2}):String(Math.round(n*100)/100));
const when=ts=>ts?new Date(ts*1000).toLocaleString():'-';
const VIEWS=[['inbox','Inbox'],['timeline','Receipts'],['rollback','Rollback'],['policy','Policy'],['health','Health']];
let view='inbox',items=[],sel=-1,unlocked=false,shown=new Set();
function tab(v){view=v;for(const [k] of VIEWS)$('v-'+k).hidden=k!==v;for(const b of $('tabs').children)b.setAttribute('aria-selected',b.dataset.v===v);load()}
for(const [k,l] of VIEWS){const b=el('button',l);b.dataset.v=k;b.setAttribute('role','tab');b.onclick=()=>tab(k);$('tabs').append(b)}
function toast(m){const t=$('toast');t.textContent=m;t.hidden=false;clearTimeout(toast.t);toast.t=setTimeout(()=>t.hidden=true,3500)}
function kv(rows){const d=el('dl',undefined,'kv');for(const [k,v] of rows){d.append(el('dt',k));const dd=el('dd');if(v instanceof Node)dd.append(v);else dd.textContent=v;d.append(dd)}return d}
function cumBlock(c){const w=el('div');const cap=c.cap||1;const used=Math.min(100,c.used/cap*100),add=Math.min(100-used,c.this/cap*100);
 const bar=el('div',undefined,'bar');const a=el('i');a.style.width=used+'%';const b=el('i',undefined,c.over?'x':'n');b.style.left=used+'%';b.style.width=add+'%';bar.append(a,b);
 const u=c.unit==='calls'?' calls':'';w.append(el('div',c.limit+' ('+Math.round(c.window_seconds/60)+' min, '+c.tool+')'));w.append(bar);
 w.append(el('div','Already used '+money(c.used)+u+'  +  this '+money(c.this)+u+'  =  '+money(c.after)+u+'  of '+money(c.cap)+u+(c.over?'  : OVER THE LIMIT':''),c.over?'badge b-bad':'dim'));return w}
function renderDetail(){const box=$('detail');box.textContent='';const a=items[sel];
 if(!a){box.append(el('div','Nothing selected. Use j / k to move through the queue. Nothing here is pre-selected, on purpose.','card dim'));return}
 const c=el('div',undefined,'card');const h=el('h2',a.tool);c.append(h);
 const exp=a.expires_at?(a.expired?'EXPIRED: cannot be approved; the agent must retry':'expires '+when(a.expires_at)+' ('+Math.max(0,Math.round(a.expires_at-Date.now()/1000))+'s left)'):'no expiry';
 c.append(kv([['Rule that fired',(a.rule||'policy')],['Why it is held',(a.reason_text||[]).join('; ')||'-'],
  ['Agent',a.actor&&a.actor.agent_id?a.actor.agent_id:'not stated'],['Acting for',a.actor&&a.actor.on_behalf_of?a.actor.on_behalf_of+(a.actor.attested?'':'  (asserted by the caller, not verified)'):'not stated'],
  ['Authority',a.actor&&a.actor.authority?a.actor.authority:'not stated'],['Held',when(a.ts)],['Expiry',exp]]));
 c.append(el('h3','Exactly what will run'));c.append(el('pre',JSON.stringify(a.args,null,2)));
 c.append(el('h3','Before / after'));
 if(a.diff&&a.diff.captured){const t=el('table');const hr=el('tr');for(const x of['Field','Before','After'])hr.append(el('th',x));t.append(hr);for(const r of a.diff.rows){const tr=el('tr');tr.append(el('td',r.field),el('td',JSON.stringify(r.before)),el('td',JSON.stringify(r.after),r.changed?'badge':''));t.append(tr)}c.append(t)}
 c.append(el('p',(a.diff&&a.diff.note)||'','dim'));
 c.append(el('h3','Running totals against the limit'));
 if(a.cumulative&&a.cumulative.length)for(const x of a.cumulative)c.append(cumBlock(x));else c.append(el('p','No cumulative limit applies to this action.','dim'));
 const r=a.reversibility||{};const bd=el('span',r.badge||'Undo not defined','badge '+(r.kind==='irreversible'||r.kind==='unclassified'?'b-bad':'b-ok'));
 c.append(el('h3','Can it be undone?'));const rr=el('div');rr.append(bd);rr.append(el('span','  '+(r.note||''),'dim'));c.append(rr);
 if(r.preview)c.append(el('pre','if it goes wrong: '+JSON.stringify(r.preview,null,1)));
 const d=el('div',undefined,'decide');const ap=el('button','Approve  (a)'),dn=el('button','Deny  (d)');ap.id='approve';dn.id='deny';
 ap.disabled=dn.disabled=!unlocked;ap.onclick=()=>decide('approve');dn.onclick=()=>decide('deny');d.append(ap,dn);
 d.append(el('span',unlocked?'':'Locked: unlock above to decide (the same for both choices).','dim'));c.append(d);box.append(c);
 if(!shown.has(a.approval_id)){shown.add(a.approval_id);post('/api/viewed/'+a.approval_id)}}
function renderQueue(){const q=$('queue');q.textContent='';if(!items.length){q.append(el('li','Nothing waiting.','dim'));return}
 items.forEach((a,i)=>{const li=el('li');li.setAttribute('role','option');li.setAttribute('aria-selected',i===sel);li.append(el('div',a.tool,'t'));
  li.append(el('div',(a.rule||'')+'  |  '+(a.cumulative_breach?'OVER LIMIT  |  ':'')+(a.expired?'expired':'held '+Math.max(0,Math.round(Date.now()/1000-a.ts))+'s ago'),'m'));li.onclick=()=>{sel=i;renderQueue();renderDetail()};q.append(li)})}
async function decide(what){const a=items[sel];if(!a)return;if(!unlocked){toast('Unlock first (press u)');$('pin').focus();return}
 const r=await post('/api/decide/'+a.approval_id,{decision:what,action_sha:a.action_sha});
 if(r.ok){toast((what==='approve'?'Approved ':'Denied ')+a.tool+' ('+a.approval_id+'). '+(items.length-1)+' left.');sel=-1}else{toast(r.message||'refused');if(r.locked)unlocked=false}
 load()}
async function loadInbox(){const r=await api('/api/inbox');const keep=sel>=0&&items[sel]?items[sel].approval_id:null;items=r.items||[];unlocked=!!r.unlocked;
 sel=keep?items.findIndex(x=>x.approval_id===keep):-1;$('lockrow').hidden=unlocked;$('lockstate').textContent=unlocked?'unlocked ('+r.unlocked_for+'s)':'locked';
 const s=r.stats||{};$('stats').textContent=s.decided?('Last 7 days: '+s.decided+' decided, '+Math.round((s.approve_rate||0)*100)+'% approved. Median time from first view to decision: '+(s.review_s&&s.review_s.p50!=null?s.review_s.p50+'s':'n/a')+'. Approved in under 3s: '+s.approved_under_3s+'.'):'No decisions yet; time-to-decision is measured from the first one.';
 renderQueue();renderDetail()}
$('unlock').onclick=async()=>{const r=await post('/api/unlock',{pin:$('pin').value});$('pin').value='';$('lockmsg').textContent=r.ok?'':(r.message||'refused');load()};
$('pin').onkeydown=e=>{if(e.key==='Enter')$('unlock').click()};
function table(cols,rows,cell){const t=el('table');const hr=el('tr');for(const c of cols)hr.append(el('th',c));t.append(hr);for(const r of rows){const tr=el('tr');for(const c of cell(r)){const td=el('td');if(c instanceof Node)td.append(c);else td.textContent=c==null?'-':String(c);tr.append(td)}t.append(tr)}return t}
async function loadTimeline(){const r=await api('/api/timeline');const s=$('v-timeline');s.textContent='';
 const top=el('div',undefined,'card');top.append(el('span',r.all_verified?'Chain verified, '+r.total+' receipts':'CHAIN BROKEN at receipt #'+(r.first_break+1),'badge '+(r.all_verified?'b-ok':'b-bad')));
 top.append(el('p','Showing the last '+r.window_days+' days ('+r.shown+' of '+r.total+'). Verification is recomputed here from the signed bytes: signature, previous-receipt link and detail hash. It proves what was signed and that nothing was altered, not that the action was wise. Head '+r.head.slice(0,16)+'...','dim'));
 const ex=el('a','Export evidence (JSON)');ex.href='#';ex.onclick=async e=>{e.preventDefault();const t=await fetch('/api/evidence?format=json',{headers:H}).then(x=>x.text());const a=el('a');a.href=URL.createObjectURL(new Blob([t],{type:'application/json'}));a.download='panel-evidence.json';a.click()};
 const ec=el('a','  CSV');ec.href='#';ec.onclick=async e=>{e.preventDefault();const t=await fetch('/api/evidence?format=csv',{headers:H}).then(x=>x.text());const a=el('a');a.href=URL.createObjectURL(new Blob([t],{type:'text/csv'}));a.download='panel-evidence.csv';a.click()};top.append(ex,ec);s.append(top);
 s.append(table(['','When','Tool','Decision','Outcome','Approved by','Enforcement'],r.receipts,x=>[el('span',x.verified?'verified':'FAILED','badge '+(x.verified?'b-ok':'b-bad')),when(x.ts),x.tool,x.verdict,x.outcome,x.approved_by||'',x.enforcement==='unenforced'?el('span','UNENFORCED','badge b-warn'):'enforced']))}
async function loadRollback(){const r=await api('/api/rollback');const s=$('v-rollback');s.textContent='';s.append(el('p','Plans are computed from the signed before/after records. Nothing runs from this page. '+(r.run_with||''),'dim'));
 if(r.error)s.append(el('p',r.error,'dim'));if(!(r.transactions||[]).length)s.append(el('p','No transactions with something to undo.','dim'));
 for(const t of r.transactions||[]){const c=el('div',undefined,'card');c.style.marginBottom='1rem';c.append(el('h2',t.transaction_id));if(t.error){c.append(el('p',t.error,'badge b-bad'));s.append(c);continue}
  c.append(kv([['Scope',t.tools.join(', ')],['Can be undone',t.undoable+' step(s)'],['No true inverse',t.no_inverse+' step(s): manual remediation'],['Records affected',t.affected_count]]));
  c.append(table(['Step','Was','Classification','Undo with'],t.steps,x=>[x.index+1,x.original_tool,el('span',x.classification,'badge '+(x.compensating?'b-ok':'b-bad')),x.compensating?JSON.stringify(x.compensating):x.warning]));
  if(t.affected.length)c.append(el('pre',t.affected.slice(0,20).map(a=>JSON.stringify(a)).join('\n')));s.append(c)}}
async function loadPolicy(){const r=await api('/api/policy');const s=$('v-policy');s.textContent='';const c=el('div',undefined,'card');
 if(r.current){c.append(el('h2','In force: '+r.current.version+'  ('+r.current.sha256.slice(0,12)+'...)  mode '+r.current.mode));c.append(el('pre',r.current.text||''))}else c.append(el('p','Start the UI with --policy to show the current policy.','dim'));s.append(c);
 const h=el('div',undefined,'card');h.style.marginTop='1rem';h.append(el('h2','History (valid from / recorded)'));
 h.append(table(['Version','In force from','Recorded','Hash',''],r.history,x=>[x.version,when(x.valid_from),when(x.recorded_at),x.sha256.slice(0,12),(()=>{const b=el('button','Diff vs current');b.onclick=async()=>{if(!r.current)return;const d=await api('/api/policy?a='+x.sha256+'&b='+r.current.sha256);const p=el('pre',(d.diff||['(no difference)']).join('\n'));h.append(p)};return b})()]));s.append(h);
 const as=el('div',undefined,'card');as.style.marginTop='1rem';as.append(el('h2','What did the policy say at...'));const inp=el('input');inp.type='datetime-local';const go=el('button','Look up');const out=el('pre');out.textContent='';
 go.onclick=async()=>{const t=new Date(inp.value).getTime()/1000;if(!t)return;const d=await api('/api/policy?at='+t);out.textContent=d.as_of?'# '+d.as_of.version+'  in force from '+when(d.as_of.valid_from)+'\n'+d.as_of.text:'No policy record covers that time.'};as.append(inp,go,out);s.append(as);
 const sh=el('div',undefined,'card');sh.style.marginTop='1rem';sh.append(el('h2','Shadow results: what would have happened'));
 sh.append((r.shadow||[]).length?table(['Rule','Would','Tool','Calls'],r.shadow,x=>[x.rule,x.would,x.tool,x.count]):el('p','No shadow-mode decisions recorded.','dim'));s.append(sh)}
async function loadHealth(){const r=await api('/api/health');const s=$('v-health');s.textContent='';const c=el('div',undefined,'card');
 const row=(l,h)=>[l,h.calls,h.p50_ms==null?'-':h.p50_ms+' ms',h.p99_ms==null?'-':h.p99_ms+' ms',h.fail_closed,h.timeouts_or_unknown];
 c.append(el('h2','Enforcement health'));c.append(table(['Window','Decisions','p50','p99','Failed closed','Timeouts / unknown outcome'],[['Last hour',r.last_hour],['Last 24 hours',r.last_24h]],x=>row(x[0],x[1])));
 c.append(kv([['Writes frozen (circuit breaker)',r.frozen?'YES':'no'],['Unenforced receipts (fail-open reads)',r.unenforced_receipts],['Holds waiting',r.pending],
  ['Policy bundle',r.bundle?(r.bundle.stale?'STALE lease; still enforcing the last good bundle':'fresh')+' (v'+r.bundle.version+')':'not using signed bundles'],
  ['Holds decided (7 days)',r.holds.decided+', '+Math.round((r.holds.approve_rate||0)*100)+'% approved, median review '+(r.holds.review_s.p50==null?'n/a':r.holds.review_s.p50+'s')]]));
 c.append(el('p','Latency is Firewall.handle on this machine, from the local ledger. "Failed closed" counts calls blocked because Panel could not decide.','dim'));s.append(c)}
async function load(){({inbox:loadInbox,timeline:loadTimeline,rollback:loadRollback,policy:loadPolicy,health:loadHealth})[view]()}
document.addEventListener('keydown',e=>{const t=e.target.tagName;if(t==='INPUT'||t==='TEXTAREA'||e.metaKey||e.ctrlKey||e.altKey)return;const k=e.key;
 if(k==='?'){$('help').showModal();return}if(/^[1-5]$/.test(k)){tab(VIEWS[+k-1][0]);return}if(view!=='inbox')return;
 if(k==='j'){sel=Math.min(items.length-1,sel+1);renderQueue();renderDetail()}else if(k==='k'){sel=Math.max(0,sel-1);renderQueue();renderDetail()}
 else if(k==='a')decide('approve');else if(k==='d')decide('deny');else if(k==='u'){e.preventDefault();$('pin').focus()}});
$('helpbtn').onclick=()=>$('help').showModal();$('closehelp').onclick=()=>$('help').close();
tab('inbox');setInterval(()=>{if(document.activeElement&&document.activeElement.tagName==='INPUT')return;if(view==='inbox'||view==='health')load()},3000);
</script></body></html>"""
