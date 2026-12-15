/* NetOps — dynamic troubleshooting tickets.
   The simulator builds every scenario itself (random site, people, addressing, device names and a random
   root cause), so each ticket is always solvable and checkable. An AI (Google Gemini with a free API key,
   or Claude inside a claude.ai artifact) only writes the ticket's title and the requester's story.
   The AI is never told the root cause, so it cannot give the answer away. */
(function(){
const LI={az:0,en:1,ru:2},LN={az:'Azerbaijani (Latin script)',en:'English',ru:'Russian'};
const PEOPLE=[['Aysel Quliyeva','Aysel Guliyeva','Айсель Гулиева'],['Rəşad Hüseynov','Rashad Huseynov','Рашад Гусейнов'],['Nigar Abbasova','Nigar Abbasova','Нигяр Аббасова'],
 ['Orxan Əliyev','Orkhan Aliyev','Орхан Алиев'],['Leyla Məmmədova','Leyla Mammadova','Лейла Мамедова'],['Tural İsmayılov','Tural Ismayilov','Турал Исмаилов'],
 ['Günel Həsənova','Gunel Hasanova','Гюнель Гасанова'],['Elçin Babayev','Elchin Babayev','Эльчин Бабаев'],['Səbinə Rəhimova','Sabina Rahimova','Сабина Рагимова'],
 ['Kamran Vəliyev','Kamran Valiyev','Камран Велиев'],['Fidan Cəfərova','Fidan Jafarova','Фидан Джафарова'],['Vüsal Nəbiyev','Vusal Nabiyev','Вюсал Набиев'],
 ['Aynur Kərimova','Aynur Karimova','Айнур Керимова'],['Murad Səfərli','Murad Safarli','Мурад Сафарли'],['Ülviyyə Qasımlı','Ulviyya Gasimli','Ульвия Гасымлы'],
 ['Emil Rzayev','Emil Rzayev','Эмиль Рзаев'],['Könül Bağırova','Konul Baghirova','Кёнуль Багирова'],['Samir Paşayev','Samir Pashayev','Самир Пашаев'],
 ['Nərmin Hacıyeva','Narmin Hajiyeva','Нармин Гаджиева'],['Ruslan Mustafayev','Ruslan Mustafayev','Руслан Мустафаев']];
const DEPTS=[['Maliyyə','Finance','Финансы','MALIYYE','FN'],['Dizayn','Design','Дизайн','DIZAYN','DZ'],['Mühasibat','Accounting','Бухгалтерия','MUHASIBAT','MH'],
 ['Hüquq','Legal','Юридический отдел','HUQUQ','LG'],['Marketinq','Marketing','Маркетинг','MARKETINQ','MK'],['Satınalma','Procurement','Закупки','SATINALMA','PR'],
 ['Logistika','Logistics','Логистика','LOGISTIKA','LO'],['İnsan resursları','HR','HR','HR','HR'],['Müştəri xidmətləri','Customer service','Клиентский сервис','CALLCENTER','CC'],
 ['Planlama','Planning','Планирование','PLANLAMA','PL']];
const SITES=[['Gəncə','Ganja','Гянджа','GNC','GANJA'],['Şəki','Shaki','Шеки','SHK','SHAKI'],['Lənkəran','Lankaran','Ленкорань','LNK','LANKARAN'],
 ['Mingəçevir','Mingachevir','Мингечевир','MNG','MINGACHEVIR'],['Quba','Guba','Губа','QBA','GUBA'],['Şirvan','Shirvan','Ширван','SHV','SHIRVAN'],
 ['Naxçıvan','Nakhchivan','Нахчыван','NAX','NAKHCHIVAN'],['Xırdalan','Khirdalan','Хырдалан','XRD','KHIRDALAN'],['Sumqayıt','Sumgait','Сумгаит','SMQ','SUMGAIT'],
 ['Qəbələ','Gabala','Габала','QBL','GABALA'],['Zaqatala','Zagatala','Загатала','ZQT','ZAGATALA'],['Bərdə','Barda','Барда','BRD','BARDA'],
 ['Şamaxı','Shamakhi','Шамахы','SMX','SHAMAKHI'],['Yevlax','Yevlakh','Евлах','YVL','YEVLAKH']];

/* symptom briefs for the AI writer: what the requester sees, never the cause */
const FAM={
 t1:{lv:1,brief:'{who} from the {dept} department got a new laptop {pc} yesterday, replacing an old PC. This morning they plugged it into desk wall jack {jack}: no network, "Unidentified network", address 169.254.x.x. Colleagues next to them work fine. They already tried another cable.'},
 t2:{lv:1,brief:'{who} ({dept} department) reports that only on PC {pc} files from file server {fs} open extremely slowly (a large file takes minutes); colleagues open the same files in seconds. Someone did cable/switch work in the area recently.'},
 t3:{lv:1,brief:'The internal web portal on server {srv} ({sn}.10) does not open for the whole company since this morning; the browser waits and fails. There was planned overnight server maintenance (patching). Reported by {who} ({dept}).'},
 t4:{lv:2,brief:'In the {site} office, every PC of the Sales department (VLAN 20) has no IP address and cannot open the ERP system ({sn}.10). The Operations department on the same floor works normally. The network team did "small cleanup work" last night. Reported by {who}, the sales manager.'},
 t5:{lv:2,brief:'New employees who started this week cannot get an IP address on their PCs (169.254.x.x), while existing employees\' PCs work normally. Ports were checked and are in the right VLAN. Reported by {who} ({dept}).'},
 t6:{lv:2,brief:'Last night change {chg} applied new security filtering for the {site} branch on the HQ-EDGE router (only required services should stay open). Since this morning nobody in the {site} branch can open the ERP system ({sn}.10); whether e-mail works is unclear. Reported by {who} from the {site} branch.'},
 t7:{lv:3,brief:'Automatic monitoring alarm (no human requester): LAN of branch router {scB}-BR2 is unreachable, OSPF neighbor HQ-CORE <-> {scB}-BR2 is DOWN. Branch {scA}-BR1 ({siteA}) is fine. Overnight change {chg} ("WAN optimization") was done on {scB}-BR2 ({siteB}). Write it as a terse NOC alarm/auto-ticket.'},
 t8:{lv:3,brief:'Monitoring server MON01 shows server SRV-B ({b}.10, data center DC2) as DOWN since last night, but the DC2 team says the server works and local users reach it. SRV-C (DC3) is monitored normally. Planned work happened in DC2 and the core overnight. Reported by {who} from the monitoring team.'},
 b1:{lv:1,build:1,brief:'Request from {who} ({dept}): a new colleague, {who2}, started today; their PC {pc} is plugged into desk wall jack {jack}, but shows "No network access". Facilities confirmed the cable lands on switch {sw}. Urgent: the new person cannot work.'},
 b2:{lv:1,build:1,brief:'Change request from {who} (CTO): the new {site} branch opens tomorrow. Its router is racked and cabled but completely empty (factory default) and must be built from the design document so branch PCs get addresses automatically. Write it as a planned change request, business-oriented.'},
 b3:{lv:1,build:1,brief:'Change request from {who} (Information Security) after an internal audit finding: HR staff sit on the general user network and must be moved to their own separate network segment on switch {sw}. Sales users on the same switch must not be interrupted. Formal, audit-driven tone.'},
 b4:{lv:2,build:1,brief:'Since this morning every PC in the Accounting department shows a 169.254.x.x address and cannot reach the accounting server; it is month-end and reports are late. There was planned network work last night ({chg}). Reported by {who}; stressed tone.'},
 b5:{lv:2,build:1,brief:'Change request from {who} (CTO): the new {site} office switch is ready, but nobody gets an IP yet because the router LAN side is not built. Sales and HR must be in separate networks and still reach each other through the router.'},
 b6:{lv:2,build:1,brief:'Change request from {who} (CTO): the provider has delivered the new WAN circuit between Baku HQ and the {site} branch and the interfaces are up. {site} staff must reach the intranet portal in Baku. Planned work tonight.'},
 b7:{lv:2,build:1,brief:'Change request from {who} (CTO): a new internet provider line was delivered to the {sc} office; the office must go to the internet through it. The provider handover letter lists the public addressing. Planned work tonight.'},
 b8:{lv:3,build:1,brief:'Change request from {who} (NOC): three offices (Baku, {scB}, {scC}) are connected in a triangle. Last month a link failure plus manual static-route changes caused a 40-minute outage, so management decided to migrate to dynamic routing. Planned overnight window.'},
 b9:{lv:3,build:1,brief:'Change request from {who} (Information Security) after a penetration test: the internal file server is directly reachable from the guest Wi-Fi, rated CRITICAL. Guests must only reach the internet; staff work must not be affected. Formal tone.'},
 t9:{lv:4,brief:'Major incident at 02:40 at night: the {site} branch is completely offline, the CRM system ({sn}.10) is unreachable and phone orders have stopped. Three different teams worked in the branch in the evening and their documentation is incomplete. Reported by the duty manager {who}; urgent tone, business impact.'}};

function rng(a){return()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296}}
/* deterministic: the same seed gives the same scenario in every language */
function params(fam,seed,lang){
 const r=rng(seed),I=(a,b)=>a+Math.floor(r()*(b-a+1)),pk=a=>a[Math.floor(r()*a.length)],li=LI[lang]||0;
 const hx=n=>Array.from({length:n},()=>'0123456789abcdef'[I(0,15)]).join('');
 const used=new Set();const o2=()=>{let x;do{x=I(11,250)}while(used.has(x)||x===99);used.add(x);return x};
 const net=()=>'10.'+o2()+'.'+I(0,250);
 const dist=(n,a,b)=>{const s=new Set();while(s.size<n)s.add(I(a,b));return [...s]};
 const pl=pk(PEOPLE),dp=pk(DEPTS),s1=pk(SITES);let s2=pk(SITES);while(s2===s1)s2=pk(SITES);
 const p={who:pl[li],whoF:pl[li].split(' ')[0],dept:dp[li],deptU:dp[3],dc:dp[4],site:s1[li],sc:s1[3],SITEU:s1[4],siteA:s1[li],scA:s1[3],siteB:s2[li],scB:s2[3],
  tk:'INC00'+I(43600,49999),chg:'CHG00'+I(10500,12999),mj:String(I(12,99)).padStart(4,'0'),mac:'0050.79'+hx(2)+'.'+hx(4)};
 const r1=()=>p.sc+'-R'+I(1,4),sw=()=>p.sc+'-ASW'+I(1,9);
 if(fam==='t1'){const fl=I(1,6),u=dist(3,1,9);p.jack=fl+'F-'+I(10,48);p.pc='NB-'+p.jack;[p.u1,p.u2,p.u3]=u.map(x=>'PC-'+fl+'F-0'+x);p.r1=r1();p.sw=sw();p.n=net()}
 else if(fam==='t2'){const u=dist(3,1,9);p.pc='PC-'+p.dc+'-0'+u[0];p.u1='PC-'+p.dc+'-0'+u[1];p.u2='PC-'+p.dc+'-0'+u[2];p.fs=pk(['FS01','FS02','NAS01','FILESRV01']);p.r1=r1();p.sw=sw();p.n=net()}
 else if(fam==='t3'){const u=dist(2,10,40);p.u1='PC-'+p.dc+'-'+u[0];p.u2='PC-'+p.dc+'-'+u[1];p.srv=pk(['INTRANET01','INTRANET02','PORTAL01','PORTAL02']);p.r1=r1();p.sw=sw();p.n=net();p.sn=net();p.sz=I(23,38)+'G'}
 else if(fam==='t4'){const x=o2(),y=dist(2,0,250);p.na='10.'+x+'.'+y[0];p.nb='10.'+x+'.'+y[1];p.sn=net()}
 else if(fam==='t5'){const x=o2(),y=I(0,249);p.n='10.'+x+'.'+y;p.nw='10.'+x+'.'+(y+1);p.r1=r1();p.sw=sw()}
 else if(fam==='t6'){p.bn='192.168.'+I(20,240);p.w='10.255.'+I(1,250);p.sn=net();p.mn=net()}
 else if(fam==='t7'){const l=dist(2,10,240);p.la='192.168.'+l[0];p.lb='192.168.'+l[1];p.wa=net();p.wb=net();p.hq=net();p.ba=I(1,9);p.hv=pk([5,15,20,30]);p.mtu=pk([1400,1450,1476,1492])}
 else if(fam==='t8'){const c=dist(2,16,240);p.mn=net();p.b='172.16.'+c[0];p.c='172.16.'+c[1]}
 else if(fam==='t9'){p.n=net();p.w='10.255.'+I(1,250);p.sn=net()}
 else if(fam==='b1'){const fl=I(1,6);let q=pk(PEOPLE);while(q===pl)q=pk(PEOPLE);p.who2=q[li];p.jack=fl+'F-07';p.pc='PC-'+p.jack;[p.u1,p.u2,p.u3]=[1,2,3].map(x=>'PC-'+fl+'F-0'+x);p.r1=r1();p.sw=sw();p.n=net()}
 else if(fam==='b2'){p.n='192.168.'+I(2,250)}
 else if(fam==='b3'){const x=o2(),y=dist(2,0,250);p.na='10.'+x+'.'+y[0];p.nb='10.'+x+'.'+y[1];p.r1=r1();p.sw=sw()}
 else if(fam==='b4'){p.n=net();p.sn=net();p.w='10.255.'+I(1,250)}
 else if(fam==='b5'){const l=dist(2,2,250);p.na='192.168.'+l[0];p.nb='192.168.'+l[1]}
 else if(fam==='b6'){const l=dist(2,2,250);p.hn='192.168.'+l[0];p.bn='192.168.'+l[1];p.w=net()}
 else if(fam==='b7'){p.n='192.168.'+I(2,250);p.pub=pk(['203.0.113','198.51.100','192.0.2'])}
 else if(fam==='b8'){let s3=pk(SITES);while(s3===s1||s3===s2)s3=pk(SITES);p.scC=s3[3];[p.o1,p.o2,p.o3]=dist(3,2,250);p.l1='192.168.'+p.o1;p.l2='192.168.'+p.o2;p.l3='192.168.'+p.o3}
 else if(fam==='b9'){const l=dist(2,2,250);p.na='192.168.'+l[0];p.ng='192.168.'+l[1];p.sn=net()}
 return p}
const fill=(s,p)=>String(s).replace(/\{(\w+)\}/g,(m,k)=>k in p?String(p[k]):m);

/* ---- saved generated tickets (this browser only) ---- */
const GKEY='netops-gen-v1';const G={list:[]};
function loadG(){try{const s=JSON.parse(localStorage.getItem(GKEY)||'null');if(s&&Array.isArray(s.list))G.list=s.list.filter(r=>r&&FAM[r.fam]&&typeof r.seed==='number')}catch(e){}}
function saveG(){try{localStorage.setItem(GKEY,JSON.stringify({list:G.list}))}catch(e){}}

/* ---- AI settings (this browser only; the key goes only to Google) ---- */
const AKEY='netops-ai-v1';const AI={prov:'auto',key:'',model:''};
try{const s=JSON.parse(localStorage.getItem(AKEY)||'null');if(s&&typeof s==='object')Object.assign(AI,s)}catch(e){}
function saveAI(){try{localStorage.setItem(AKEY,JSON.stringify(AI))}catch(e){}}
const inArtifact=()=>!!(window.claude&&typeof window.claude.use==='function');
let CL;function claudeNs(){if(CL===undefined)CL=inArtifact()?Promise.race([Promise.resolve(window.claude.use('sample')).catch(()=>null),new Promise(r=>setTimeout(()=>r(null),15000))]):Promise.resolve(null);return CL}
/* which writer will be used, decided without waiting (for labels) */
function provGuess(){if(AI.prov==='off')return'off';if(AI.prov==='gemini')return AI.key?'gemini':'off';if(AI.prov==='claude')return inArtifact()?'claude':'off';return AI.key?'gemini':inArtifact()?'claude':'off'}
async function provider(){const g=provGuess();if(g==='claude')return(await claudeNs())?'claude':'off';return g}

function prompt(fam,p,lang){return 'You write realistic IT service-desk ticket text for a network and security engineering training simulator.\n'+
 'Language of the output: '+LN[lang]+'.\n\nFacts of the situation'+(FAM[fam].build?' (a work request)':' (symptoms only)')+':\n'+fill(FAM[fam].brief,p)+'\n\nRules:\n'+
 '- Write as the person or system that opened the ticket: what they see, the business impact, what they already tried. 3 to 6 sentences, natural and varied; you may add small realistic details (time of day, a deadline, a customer waiting, a meeting).\n'+
 '- Do NOT state or guess the technical root cause, do not suggest commands or fixes, do not describe configuration (technical design details are attached separately).\n'+
 '- Use the given names, device names and IP addresses exactly; do not invent other IP addresses, devices or people.\n'+
 '- title: a short ticket summary, at most 70 characters, without a ticket number.\n'+
 'Return only JSON: {"title": string, "story": string}. Variation key: '+p.tk+'.'}
const GURL='https://generativelanguage.googleapis.com/v1beta/';
async function gemini(text){
 const m=AI.model||'gemini-2.5-flash';
 const res=await fetch(GURL+'models/'+encodeURIComponent(m)+':generateContent',{method:'POST',headers:{'Content-Type':'application/json','x-goog-api-key':AI.key},
  body:JSON.stringify({contents:[{role:'user',parts:[{text}]}],generationConfig:{temperature:1,responseMimeType:'application/json',
   responseSchema:{type:'OBJECT',properties:{title:{type:'STRING'},story:{type:'STRING'}},required:['title','story']}}})});
 if(!res.ok){const e=new Error('HTTP '+res.status);e.status=res.status;try{e.detail=(await res.json()).error.message}catch(_){}throw e}
 const j=await res.json();const c=j.candidates&&j.candidates[0];const t=(c&&c.content&&c.content.parts||[]).map(x=>x.text||'').join('');
 return JSON.parse(t.replace(/^```(?:json)?\s*|\s*```$/g,''))}
async function listModels(key){
 const res=await fetch(GURL+'models?pageSize=200',{headers:{'x-goog-api-key':key}});
 if(!res.ok){const e=new Error('HTTP '+res.status);e.status=res.status;try{e.detail=(await res.json()).error.message}catch(_){}throw e}
 const j=await res.json();
 return (j.models||[]).filter(m=>(m.supportedGenerationMethods||[]).includes('generateContent')).map(m=>String(m.name).replace(/^models\//,''))
  .filter(n=>/^gemini-/.test(n)&&/flash/.test(n)&&!/(image|tts|live|audio|embed|thinking|exp|8b)/.test(n))}
/* newest stable "flash" model first: free tier, fast, cheap on quota */
function rankModels(l){const sc=n=>{const v=parseFloat((n.match(/gemini-(\d+(?:\.\d+)?)/)||[0,0])[1])||0;return v*10-(/preview/.test(n)?5:0)-(/lite/.test(n)?1:0)-(/-\d{3}$|-\d{2}-\d{4}/.test(n)?.5:0)};return l.slice().sort((a,b)=>sc(b)-sc(a))}
const clean=(s,n)=>typeof s==='string'?s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g,'').replace(/\s+\n/g,'\n').trim().slice(0,n):'';
async function write(fam,p,lang){
 const pr=await provider();if(pr==='off')return null;const text=prompt(fam,p,lang);
 const v=pr==='gemini'?await gemini(text):await (await claudeNs()).json(text,{modelTier:'quick',cache:false}).catch(e=>{throw Object.assign(new Error(String(e&&e.code)),{status:e&&e.code==='rate_limited'?429:0})});
 const t=clean(v&&v.title,100),story=clean(v&&v.story,1400);
 if(!t||story.length<40)throw Object.assign(new Error('bad answer'),{status:0});
 return {t,story,by:pr}}

window.GEN={FAM,params,fill,G,loadG,saveG,AI,saveAI,provGuess,provider,write,listModels,rankModels,inArtifact};
})();
