/* NetOps — Developer tasks: a small code editor and a test runner (real Python 3 via Pyodide in a worker).
   Loaded before app.js; uses M, check(), TL, esc, toast, sfx from app.js at run time. */
'use strict';
(function(){
const X=()=>window.NX,esc=s=>X().esc(s),toast=s=>X().toast(s),check=()=>X().check(),audit=s=>X().audit(s),sfx=s=>X().sfx(s);
Object.defineProperty(window,'__pyM',{get:()=>X().M});
let wk=null,state='off',seq=0,pend=null,timer=null;
const LIMIT=12000;
function boot(){if(wk)return;state='loading';paint();
 try{wk=new Worker('py/worker.mjs?v=20270103a',{type:'module'})}catch(e){state='fail';paint();return}
 /* DV3-3 (backlog, F4 tamper class): Python can postMessage forged replies to this page; lab mode only hurts the player, and
   the test-mode result ids are sequential. Fix with a per-run nonce when the tamper items are done. */
 wk.onmessage=e=>{const m=e.data||{};if(m.send){let r;/* DV3-2: the cap is enforced before the command runs */
  if(LOG&&LOG.length>=5000)r={err:'too many commands in one run (5000)'};else{try{r=LS?X().pySend(m.send.dev,m.send.cmd,LS):{err:'timeout'}}catch(x){r={err:String(x&&x.message||x)}}
  if(LOG&&r.dev)LOG.push({dev:r.dev,cmd:m.send.cmd,cfg:!!r.cfg})}wk.postMessage({reply:{n:m.send.n,out:r.out||'',err:r.err||null}});return}
  if(m.ready){state='ready';paint();return}if(m.fatal){state='fail';paint();console.warn('python',m.fatal);return}
  if(pend&&m.id===pend.id){clearTimeout(timer);const p=pend;pend=null;p.done(m)}};
 wk.onerror=()=>{state='fail';paint()}}
function kill(){if(wk)wk.terminate();wk=null;state='off'}
function run(code,tests){return new Promise(done=>{boot();const id=++seq;pend={id,done};
 timer=setTimeout(()=>{if(pend&&pend.id===id){pend=null;kill();boot();done({err:TL('Vaxt bitdi (')+LIMIT/1000+TL(' san): sonsuz dövr ola bilər. Python yenidən başladıldı.'),res:tests.map(t=>[t[0],false,'timeout'])})}},LIMIT+(state==='ready'?0:25000));
 wk.postMessage({id,code,tests})})}
/* DV3 lab mode: the script runs twice against the simulated devices (apply, then an idempotency check), each run in a fresh
   Python namespace; the lab is restored to its starting state before every click, so each click is a clean test. */
let LS=null,LOG=null;
function runL(code,inv){return new Promise(done=>{boot();const id=++seq;pend={id,done};
 timer=setTimeout(()=>{if(pend&&pend.id===id){pend=null;kill();boot();done({err:TL('Vaxt bitdi (')+LIMIT/1000+TL(' san): sonsuz dövr ola bilər. Python yenidən başladıldı.'),ret:null})}},LIMIT+(state==='ready'?0:25000));
 wk.postMessage({id,code,lab:{inv}})})}
async function lab(code){const M=window.__pyM,p=M.def.py,N=X();if(!M.py.base)M.py.base=N.pySnap();else N.pyRestore(M.py.base);
 const runs=[];for(let k=0;k<2;k++){LS={};LOG=[];const r=await runL(code,p.lab.inv);r.sent=LOG;LS=LOG=null;let v=null;try{v=r.ret==null?null:JSON.parse(r.ret)}catch(e){}r.val=v;runs.push(r);if(r.err)break}
 const after={};Object.entries(N.pySnap()).forEach(([k,j])=>{after[k]=JSON.parse(j)});M.py.lab={runs,after,base:M.py.base};N.renderTerm();return runs}
const KEY=id=>'netops-py-'+id;
function codeOf(){const p=window.__pyM&&window.__pyM.def.py;if(!p)return '';if(window.__pyM.py.code==null){let s=null;try{s=sessionStorage.getItem(KEY(window.__pyM.def.id))}catch(e){}window.__pyM.py.code=s!=null?s:p.starter}return window.__pyM.py.code}
function save(v){window.__pyM.py.code=v;try{sessionStorage.setItem(KEY(window.__pyM.def.id),v)}catch(e){}}
function paint(){const s=document.getElementById('pySt');if(!s)return;s.textContent=state==='ready'?TL('Python 3 hazırdır'):state==='loading'?TL('Python yüklənir… (ilk dəfə ~12 MB)'):state==='fail'?TL('Python yüklənmədi — səhifəni yeniləyin'):'';s.className='pyst '+state}
function render(){const el=document.getElementById('code');if(!el||!window.__pyM||!window.__pyM.def.py)return;const p=window.__pyM.def.py;if(!window.__pyM.py)window.__pyM.py={res:null};
 const res=window.__pyM.py.last;
 el.innerHTML='<div class="pyh"><b>'+esc(p.file||'solution.py')+'</b><span id="pySt" class="pyst"></span><span class="sp"></span>'+
  '<button class="gb" id="pyReset">'+TL('Başlanğıc koda qaytar')+'</button><button class="gb pri" id="pyRun">▶ '+(p.lab?TL('Laboratoriyada işə sal'):TL('Testləri işə sal'))+' <small>Ctrl+Enter</small></button></div>'+
  '<div class="pyw"><div class="pyl" id="pyLn" aria-hidden="true"></div><textarea id="pyEd" spellcheck="false" autocapitalize="off" autocomplete="off" aria-label="Python code">'+esc(codeOf())+'</textarea></div>'+
  '<div class="pyo"><div class="pyt">'+(res?res.res.map(([n,ok,why])=>'<div class="'+(ok?'ok':'bad')+'">'+(ok?'✔':'✘')+' '+esc(n)+(ok||!why?'':'<small>'+esc(why)+'</small>')+'</div>').join(''):'<div class="mut">'+(p.lab?TL('Skript hələ işə salınmayıb. main() funksiyasını yaz və "Laboratoriyada işə sal" düyməsini bas: laboratoriya ilkin vəziyyətə qaytarılır, skript iki dəfə işləyir.'):TL('Testlər hələ işə salınmayıb. Funksiyanı yaz və "Testləri işə sal" düyməsini bas.'))+'</div>')+'</div>'+
  (res&&(res.err||res.out)?'<pre class="pyc">'+(res.err?'<span class="er">'+esc(res.err)+'</span>\n':'')+esc(res.out||'')+'</pre>':'')+'</div>';
 const ed=document.getElementById('pyEd'),ln=document.getElementById('pyLn');
 const lines=()=>{ln.textContent=Array.from({length:ed.value.split('\n').length},(_,i)=>i+1).join('\n')};lines();
 ed.addEventListener('input',()=>{save(ed.value);lines()});ed.addEventListener('scroll',()=>{ln.scrollTop=ed.scrollTop});
 ed.addEventListener('keydown',e=>{
  if(e.key==='Tab'&&!e.shiftKey){e.preventDefault();const a=ed.selectionStart;ed.setRangeText('    ',a,ed.selectionEnd,'end');save(ed.value);lines()}
  else if(e.key==='Enter'&&(e.ctrlKey||e.metaKey)){e.preventDefault();go()}
  else if(e.key==='Enter'){const a=ed.selectionStart,line=ed.value.slice(0,a).split('\n').pop();const ind=(line.match(/^\s*/)||[''])[0]+(/:\s*$/.test(line)?'    ':'');e.preventDefault();ed.setRangeText('\n'+ind,a,ed.selectionEnd,'end');save(ed.value);lines()}});
 document.getElementById('pyRun').onclick=go;
 document.getElementById('pyReset').onclick=()=>{if(!confirm(TL('Yazdığın kod silinib başlanğıc koda qaytarılsın?')))return;save(p.starter);render()};
 paint();boot()}
async function go(){if(!window.__pyM||!window.__pyM.def.py)return;const b=document.getElementById('pyRun');if(b){b.disabled=true;b.textContent=TL('İşləyir…')}
 const p=window.__pyM.def.py;
 if(p.lab){const R=await lab(codeOf());const Mp=window.__pyM.py;const cnt=r=>{const s=r.sent||[];const dv=new Set(s.filter(x=>x.cfg).map(x=>x.dev));return s.length+TL(' əmr, ')+s.filter(x=>x.cfg).length+TL(' konfiqurasiya sətri, ')+dv.size+TL(' cihaz dəyişdi')};
  const res=R.map((r,i)=>[(i?TL('2-ci işləmə (idempotentlik yoxlaması): '):TL('1-ci işləmə (tətbiq): '))+cnt(r),!r.err,r.err?TL('xəta'):'']);if(R.length<2)res.push([TL('2-ci işləmə (idempotentlik yoxlaması)'),false,TL('1-ci işləmə xəta ilə bitdi')]);
  Mp.last={res,err:R.map(r=>r.err).filter(Boolean).join('\n'),out:R.map((r,i)=>'# run '+(i+1)+'\n'+(r.out||'')+'return: '+(r.ret==null?'None':r.ret)).join('\n')};Mp.res=res.map(x=>x[1]);Mp.runs=(Mp.runs||0)+1;
  audit(TL('Avtomatlaşdırma skripti laboratoriyada işlədildi'));sfx(Mp.res.every(Boolean)?'ok':'bad');render();X().changed();return}const r=await run(codeOf(),p.tests);window.__pyM.py.last=r;window.__pyM.py.res=(r.res||[]).map(x=>!!x[1]);window.__pyM.py.runs=(window.__pyM.py.runs||0)+1;
 audit(TL('Python testləri: ')+window.__pyM.py.res.filter(Boolean).length+'/'+p.tests.length);
 sfx(window.__pyM.py.res.length&&window.__pyM.py.res.every(Boolean)?'ok':'bad');render();check()}
window.PYUI={render,boot,run,lab,reset:()=>{if(window.__pyM&&window.__pyM.def.py)window.__pyM.py={res:null}}};
})();
