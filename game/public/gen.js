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
 t1:{dif:2,dom:'net',lv:1,brief:'{who} from the {dept} department got a new laptop {pc} yesterday, replacing an old PC. This morning they plugged it into desk wall jack {jack}: no network, "Unidentified network", address 169.254.x.x. Colleagues next to them work fine. They already tried another cable.'},
 t2:{dif:2,dom:'net',lv:1,brief:'{who} ({dept} department) reports that only on PC {pc} files from file server {fs} open extremely slowly (a large file takes minutes); colleagues open the same files in seconds. Someone did cable/switch work in the area recently.'},
 t3:{dif:2,dom:'sys',lv:1,brief:'The internal web portal on server {srv} ({sn}.10) does not open for the whole company since this morning; the browser waits and fails. There was planned overnight server maintenance (patching). Reported by {who} ({dept}).'},
 t4:{dif:3,dom:'net',lv:2,brief:'In the {site} office, every PC of the Sales department (VLAN 20) has no IP address and cannot open the ERP system ({sn}.10). The Operations department on the same floor works normally. The network team did "small cleanup work" last night. Reported by {who}, the sales manager.'},
 t5:{dif:3,dom:'net',lv:2,brief:'New employees who started this week cannot get an IP address on their PCs (169.254.x.x), while existing employees\' PCs work normally. Ports were checked and are in the right VLAN. Reported by {who} ({dept}).'},
 t6:{dif:3,dom:'sec',lv:2,brief:'Last night change {chg} applied new security filtering for the {site} branch on the HQ-EDGE router (only required services should stay open). Since this morning nobody in the {site} branch can open the ERP system ({sn}.10); whether e-mail works is unclear. Reported by {who} from the {site} branch.'},
 t7:{dif:4,dom:'net',lv:3,brief:'Automatic monitoring alarm (no human requester): LAN of branch router {scB}-BR2 is unreachable, OSPF neighbor HQ-CORE <-> {scB}-BR2 is DOWN. Branch {scA}-BR1 ({siteA}) is fine. Overnight change {chg} ("WAN optimization") was done on {scB}-BR2 ({siteB}). Write it as a terse NOC alarm/auto-ticket.'},
 t8:{dif:4,dom:'net',lv:3,brief:'Monitoring server MON01 shows server SRV-B ({b}.10, data center DC2) as DOWN since last night, but the DC2 team says the server works and local users reach it. SRV-C (DC3) is monitored normally. Planned work happened in DC2 and the core overnight. Reported by {who} from the monitoring team.'},
 b1:{dif:1,dom:'net',lv:1,build:1,brief:'Request from {who} ({dept}): a new colleague, {who2}, started today; their PC {pc} is plugged into desk wall jack {jack}, but shows "No network access". Facilities confirmed the cable lands on switch {sw}. Urgent: the new person cannot work.'},
 b2:{dif:2,dom:'net',lv:1,build:1,brief:'Change request from {who} (CTO): the new {site} branch opens tomorrow. Its router is racked and cabled but completely empty (factory default) and must be built from the design document so branch PCs get addresses automatically. Write it as a planned change request, business-oriented.'},
 b3:{dif:2,dom:'net',lv:1,build:1,brief:'Change request from {who} (Information Security) after an internal audit finding: HR staff sit on the general user network and must be moved to their own separate network segment on switch {sw}. Sales users on the same switch must not be interrupted. Formal, audit-driven tone.'},
 b4:{dif:3,dom:'net',lv:2,build:1,brief:'Since this morning every PC in the Accounting department shows a 169.254.x.x address and cannot reach the accounting server; it is month-end and reports are late. There was planned network work last night ({chg}). Reported by {who}; stressed tone.'},
 b5:{dif:3,dom:'net',lv:2,build:1,brief:'Change request from {who} (CTO): the new {site} office switch is ready, but nobody gets an IP yet because the router LAN side is not built. Sales and HR must be in separate networks and still reach each other through the router.'},
 b6:{dif:2,dom:'net',lv:2,build:1,brief:'Change request from {who} (CTO): the provider has delivered the new WAN circuit between Baku HQ and the {site} branch and the interfaces are up. {site} staff must reach the intranet portal in Baku. Planned work tonight.'},
 b7:{dif:3,dom:'net',lv:2,build:1,brief:'Change request from {who} (CTO): a new internet provider line was delivered to the {sc} office; the office must go to the internet through it. The provider handover letter lists the public addressing. Planned work tonight.'},
 b8:{dif:4,dom:'net',lv:3,build:1,brief:'Change request from {who} (NOC): three offices (Baku, {scB}, {scC}) are connected in a triangle. Last month a link failure plus manual static-route changes caused a 40-minute outage, so management decided to migrate to dynamic routing. Planned overnight window.'},
 b9:{dif:4,dom:'sec',lv:3,build:1,brief:'Change request from {who} (Information Security) after a penetration test: the internal file server is directly reachable from the guest Wi-Fi, rated CRITICAL. Guests must only reach the internet; staff work must not be affected. Formal tone.'},
 s1:{dif:2,dom:'soc',lv:1,brief:'A day SIEM shift handover note for the SOC analyst: several alerts will arrive (scans, login attacks, web attacks and some false positives). Written by the SOC lead {who}; short, practical, slightly informal.'},
 s2:{dif:3,dom:'soc',lv:2,brief:'A busier SIEM shift handover from the SOC lead {who}: phishing, possible malware and DDoS-type alerts are expected besides the usual noise; remind the analyst to check context before acting.'},
 s3:{dif:4,dom:'soc',lv:3,brief:'A night SIEM shift handover from the SOC lead {who}: threat intel warns about ransomware and data theft campaigns this week; few people on call, the analyst must decide fast.'},
 s4:{dif:5,dom:'soc',lv:4,brief:'A night SIEM shift during an active campaign against the company, handover from the SOC lead {who}: many alerts, short reaction time, management is watching. Urgent tone.'},
 f1:{dif:2,dom:'fw',lv:1,build:1,brief:'Change request from {who} ({dept}): the new server {srv} in the DMZ must be published to the internet for customers ({proto}); right now the firewall {fwn} has no policy for the DMZ at all. Planned work tonight.'},
 f2:{dif:3,dom:'fw',lv:2,brief:'Since this morning customers cannot reach {srv} ({proto}) from the internet; calls are coming in. Last night change {chg} applied a new DMZ policy on firewall {fwn}. Reported by {who} ({dept}).'},
 f3:{dif:3,dom:'fw',lv:2,brief:'SOC escalation from {who}: external address {hk}.66 is brute-forcing SSH and scanning the web service of {srv}. SSH should be reachable from outside only for the vendor {vn}.20. Urgent, P1.'},
 l1:{dif:3,dom:'sys',lv:2,build:1,brief:'Vulnerability ticket from {who} ({dept}): the weekly scan flagged server {dbh}: an insecure clear-text service ({insn}) is running and the {dbs} database port is reachable from the user network; only the application server should reach it. Formal, deadline-driven.'},
 h1:{dif:2,dom:'sec',lv:1,build:1,brief:'Change request from {who} (Information Security) after an audit found a personal Wi-Fi router plugged into a wall jack in the {dept} department; the user ports of switch {sw} have no protection at all. Formal tone.'},
 w1:{dif:3,dom:'waf',lv:2,brief:'SOC ticket from {who}: the public site {site} is being attacked from {hk}.66 and the attack requests still reach the web server although a WAF ({wafn}) was installed last week. Business impact: customer data at risk. Urgent.'},
 w2:{dif:4,dom:'waf',lv:3,brief:'Two problems reported by {who} ({dept}) on {site}: marketing editors get "403 Forbidden" when saving posts in the admin panel, and at the same time a bot hammers the login page with hundreds of attempts per minute.'},
 n1:{dif:3,dom:'nac',lv:2,brief:'Since an overnight NAC policy change ({chg}) some devices in the {site} office do not work or land in an unexpected network (laptops, phones or printers). Reported by {who} ({dept}).'},
 n2:{dif:4,dom:'nac',lv:3,build:1,brief:'Change request from {who} (Information Security) as part of a Zero Trust project: in the {site} office the NAC ({nacn}) lets every device, even an unknown IoT camera, into the corporate network. A full authorization policy must be built.'},
 t9:{dif:5,dom:'net',lv:4,brief:'Major incident at 02:40 at night: the {site} branch is completely offline, the CRM system ({sn}.10) is unreachable and phone orders have stopped. Three different teams worked in the branch in the evening and their documentation is incomplete. Reported by the duty manager {who}; urgent tone, business impact.'}};

function rng(a){return()=>{a|=0;a=a+0x6D2B79F5|0;let t=Math.imul(a^a>>>15,1|a);t=t+Math.imul(t^t>>>7,61|t)^t;return((t^t>>>14)>>>0)/4294967296}}
/* deterministic: the same seed gives the same scenario in every language */
function params(fam,seed,lang){
 const r=rng(seed),I=(a,b)=>a+Math.floor(r()*(b-a+1)),pk=a=>a[Math.floor(r()*a.length)],li=LI[lang]||0;
 const hx=n=>Array.from({length:n},()=>'0123456789abcdef'[I(0,15)]).join('');
 const used=new Set();const o2=()=>{let x;do{x=I(11,250)}while(used.has(x)||x===99);used.add(x);return x};
 const net=()=>'10.'+o2()+'.'+I(0,250);
 const dist=(n,a,b)=>{const s=new Set();while(s.size<n)s.add(I(a,b));return [...s]};
 const pl=pk(PEOPLE),dp=pk(DEPTS),s1=pk(SITES);let s2=pk(SITES);while(s2===s1)s2=pk(SITES);
 const p={li,lang,who:pl[li],whoF:pl[li].split(' ')[0],dept:dp[li],deptU:dp[3],dc:dp[4],site:s1[li],sc:s1[3],SITEU:s1[4],siteA:s1[li],scA:s1[3],siteB:s2[li],scB:s2[3],
  tk:'INC00'+I(43600,49999),chg:'CHG00'+I(10500,12999),mj:String(I(12,99)).padStart(4,'0'),mac:'0050.79'+hx(2)+'.'+hx(4)};
 const r1=()=>p.sc+'-R'+I(1,4),sw=()=>p.sc+'-ASW'+I(1,9);
 if(window.FAM2&&window.FAM2[fam])window.PARAM2(fam,p,{I,pk,net});
 else if(fam==='t1'){const fl=I(1,6),u=dist(3,1,9);p.jack=fl+'F-'+I(10,48);p.pc='NB-'+p.jack;[p.u1,p.u2,p.u3]=u.map(x=>'PC-'+fl+'F-0'+x);p.r1=r1();p.sw=sw();p.n=net()}
 else if(fam==='t2'){const u=dist(3,1,9);p.pc='PC-'+p.dc+'-0'+u[0];p.u1='PC-'+p.dc+'-0'+u[1];p.u2='PC-'+p.dc+'-0'+u[2];p.fs=pk(['FS01','FS02','NAS01','FILESRV01']);p.r1=r1();p.sw=sw();p.n=net()}
 else if(fam==='t3'){const u=dist(2,10,40);p.u1='PC-'+p.dc+'-'+u[0];p.u2='PC-'+p.dc+'-'+u[1];p.srv=pk(['INTRANET01','INTRANET02','PORTAL01','PORTAL02']);p.r1=r1();p.sw=sw();p.n=net();p.sn=net();p.sz=I(23,38)+'G'}
 else if(fam==='t4'){const x=o2(),y=dist(2,0,250);p.na='10.'+x+'.'+y[0];p.nb='10.'+x+'.'+y[1];p.sn=net()}
 else if(fam==='t5'){const x=o2(),y=I(0,249);p.n='10.'+x+'.'+y;p.nw='10.'+x+'.'+(y+1);p.r1=r1();p.sw=sw()}
 else if(fam==='t6'){p.bn='192.168.'+I(20,240);p.w='10.255.'+I(1,250);p.sn=net();p.mn=net()}
 else if(fam==='t7'){const l=dist(2,10,240);p.la='192.168.'+l[0];p.lb='192.168.'+l[1];p.wa=net();p.wb=net();p.hq=net();p.ba=I(1,9);p.hv=pk([5,15,20,30]);p.mtu=pk([1400,1450,1476,1492])}
 else if(fam==='t8'){const c=dist(2,16,240);p.mn=net();p.b='172.16.'+c[0];p.c='172.16.'+c[1]}
 else if(fam==='t9'){p.n=net();p.w='10.255.'+I(1,250);p.sn=net()}
 else if(fam[0]==='s'){const lv=+fam[1];const P1=['scan','brute','sqli','spray','fp_login','fp_scan','fp_backup','fp_pentest'],P2=P1.concat(['phish','c2','ddos','travel','malware','fp_vpn']),P3=P2.concat(['ransom','exfil','dnstun','privesc','miner']);
  const pool=lv===1?P1:lv===2?P2:P3,n=[5,7,9,11][lv-1];const fps=pool.filter(k=>k.startsWith('fp_')),real=pool.filter(k=>!k.startsWith('fp_'));
  const sh=a=>{a=a.slice();for(let i=a.length-1;i>0;i--){const j=I(0,i);[a[i],a[j]]=[a[j],a[i]]}return a};const nf=Math.max(1,Math.round(n/4));
  const al=sh(fps).slice(0,nf).concat(sh(real).slice(0,n-nf));while(al.length<n)al.push(pk(real));p.alerts=sh(al);p.shift='SHIFT-'+I(1000,9999)+'-'+(lv>2?'N':'D')}
 else if(fam[0]==='f'){const k=pk([['WEB','nginx',80,'HTTP'],['PORTAL','nginx',443,'HTTPS'],['MAIL','postfix',25,'SMTP'],['SHOP','nginx',443,'HTTPS'],['API','nginx',443,'HTTPS']]);
  p.srv=k[0]+'0'+I(1,4);p.sv=k[1];p.port=k[2];p.proto=k[3];p.pub='185.'+I(100,199)+'.'+I(1,250);p.inn='172.'+I(16,31)+'.'+I(0,250);p.hk=pk(['45','91','103','141','194'])+'.'+I(10,250)+'.'+I(1,250);p.vn='81.'+I(10,250)+'.'+I(1,250);p.fwn=p.sc+'-FW'+I(1,2)}
 else if(fam==='l1'){const ins=pk([['telnetd',23,'Telnet','Telnet server (inetutils-telnetd)'],['vsftpd',21,'FTP','vsftpd FTP server'],['rsh-server',514,'rsh','rsh server (rshd)']]);const db=pk([['mysql',3306,'MySQL','MySQL 8.0 Community Server'],['postgresql',5432,'PostgreSQL','PostgreSQL 15'],['redis',6379,'Redis','Redis 7 server'],['mongod',27017,'MongoDB','MongoDB 6 server']]);
  [p.ins,p.insp,p.insn,p.insd]=ins;[p.db,p.dbp,p.dbs,p.dbd]=db;p.dbh=pk(['DB','SQL','DATA','CRM-DB'])+'0'+I(1,4);p.usr=net();p.dbn=net();p.scn=net();p.vul=I(7000,9999)}
 else if(fam==='h1'){const fl=I(1,6);[p.u1,p.u2,p.u3]=[1,2,3].map(x=>'PC-'+p.dc+'-'+fl+'0'+x);p.r1=r1();p.sw=sw();p.n=net();p.pmax=pk([1,1,2]);p.pviol=pk(['restrict','shutdown'])}
 else if(fam[0]==='w'){p.wafn=p.sc+'-WAF'+I(1,2);p.webn='WEB0'+I(1,4);p.site=pk(['shop','portal','my','online','kabinet'])+'.'+pk(['netmarket','azkargo','kapitalinvest','sigorta24','turan-tour','bakuexpress'])+'.az';p.ak=pk(['sqli','xss','lfi','rce']);
  p.hk=pk(['45','91','103','141','194'])+'.'+I(10,250)+'.'+I(1,250);p.bn=I(2,250);p.edp=pk(['/admin/editor','/cms/posts','/admin/blog']);p.ofs=I(21,99);p.of2=I(1,250)}
 else if(fam[0]==='n'){p.nacn=p.sc+'-NAC'+I(1,2);p.sw=sw();p.mc=Array.from({length:6},()=>pk(['0050.56','3c52.82','f8b1.56','a44c.c8','001b.78'])+hx(2)+'.'+hx(4));p.mc[2]='0007.0e'+hx(2)+'.'+hx(4);p.mc[3]='0017.c8'+hx(2)+'.'+hx(4);p.mc[5]='b827.eb'+hx(2)+'.'+hx(4);
  p.lt1='LT-'+p.dc+'-0'+I(10,49);p.lt2='LT-'+p.dc+'-0'+I(50,99);p.prn='PRN-'+p.sc+'-'+I(1,6)+'F';p.byod='iPhone-'+p.whoF;p.iot='IPCAM-'+hx(4).toUpperCase()}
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
/* signed in: the server copy (window.NACC) is used; otherwise this browser's storage */
const acct=()=>window.NACC&&window.NACC.user;
function loadG(){try{const sv=window.NACC&&window.NACC.progress;let s;if(acct()){s=sv&&sv.G&&Array.isArray(sv.G.list)&&sv.G.list.length?sv.G:JSON.parse(localStorage.getItem(GKEY)||'null');localStorage.removeItem(GKEY)}else s=JSON.parse(localStorage.getItem(GKEY)||'null');if(s&&Array.isArray(s.list))G.list=s.list.filter(r=>r&&FAM[r.fam]&&typeof r.seed==='number')}catch(e){}}
function saveG(){if(acct()){window.NACC.sync();return}try{localStorage.setItem(GKEY,JSON.stringify({list:G.list}))}catch(e){}}

/* ---- server: AI writer, task catalog and progress live on the game's own /api (the Gemini key never reaches the browser) ---- */
const inArtifact=()=>!!(window.claude&&typeof window.claude.use==='function');
const SRV={ai:false,on:false};let BOOT=null;
const hasApi=()=>/^https?:$/.test(location.protocol)&&!inArtifact();
async function api(path,body){const r=await fetch('/api/'+path,body===undefined?{cache:'no-store'}:{method:'POST',headers:{'Content-Type':'application/json','X-NetOps':'1'},body:JSON.stringify(body),keepalive:true});
 if(!r.ok){const e=new Error('HTTP '+r.status);e.status=r.status;throw e}return r.json()}
/* loads AI availability and the admin's catalog changes (disabled tasks, difficulty, tier) */
function boot(){if(BOOT)return BOOT;BOOT=!hasApi()?Promise.resolve():Promise.race([api('config'),new Promise(r=>setTimeout(()=>r(null),6000))]).then(j=>{if(!j)return;SRV.on=true;SRV.ai=!!j.ai;
  Object.entries(j.fams||{}).forEach(([f,o])=>{if(!FAM[f])return;if(o.on===false)FAM[f].off=true;if(o.dif>=1&&o.dif<=5)FAM[f].dif=o.dif;if(o.lv>=1&&o.lv<=4)FAM[f].lv=o.lv})}).catch(()=>{});return BOOT}
/* anonymous player id for the admin statistics */
const PID=(()=>{try{let s=localStorage.getItem('netops-pid');if(!s||!/^[a-z0-9]{16,40}$/.test(s)){const a=new Uint8Array(12);crypto.getRandomValues(a);s=Array.from(a,x=>x.toString(16).padStart(2,'0')).join('');localStorage.setItem('netops-pid',s)}return s}catch(e){return ''}})();
function track(ev,data){if(!SRV.on||!PID)return;api('event',Object.assign({ev,pid:PID},data)).catch(()=>{})}
let CL;function claudeNs(){if(CL===undefined)CL=inArtifact()?Promise.race([Promise.resolve(window.claude.use('sample')).catch(()=>null),new Promise(r=>setTimeout(()=>r(null),15000))]):Promise.resolve(null);return CL}
/* which writer will be used, decided without waiting */
function provGuess(){return SRV.ai?'server':inArtifact()?'claude':'off'}
async function provider(){const g=provGuess();if(g==='claude')return(await claudeNs())?'claude':'off';return g}

function prompt(fam,p,lang){return 'You write realistic IT service-desk ticket text for a network and security engineering training simulator.\n'+
 'Language of the output: '+LN[lang]+'.\n\nFacts of the situation'+(FAM[fam].build?' (a work request)':' (symptoms only)')+':\n'+fill(FAM[fam].brief,p)+'\n\nRules:\n'+
 '- Write as the person or system that opened the ticket: what they see, the business impact, what they already tried. 3 to 6 sentences, natural and varied; you may add small realistic details (time of day, a deadline, a customer waiting, a meeting).\n'+
 '- Do NOT state or guess the technical root cause, do not suggest commands or fixes, do not describe configuration (technical design details are attached separately).\n'+
 '- Use the given names, device names and IP addresses exactly; do not invent other IP addresses, devices or people.\n'+
 '- title: a short ticket summary, at most 70 characters, without a ticket number.\n'+
 'Return only JSON: {"title": string, "story": string}. Variation key: '+p.tk+'.'}
const clean=(s,n)=>typeof s==='string'?s.replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g,'').replace(/\s+\n/g,'\n').trim().slice(0,n):'';
async function write(fam,p,lang){
 const pr=await provider();if(pr==='off')return null;const text=prompt(fam,p,lang);
 const v=pr==='server'?await api('ai',{kind:'write',fam,lang,facts:fill(FAM[fam].brief,p).slice(0,900),vk:String(p.tk||'')}):await (await claudeNs()).json(text,{modelTier:'quick',cache:false}).catch(e=>{throw Object.assign(new Error(String(e&&e.code)),{status:e&&e.code==='rate_limited'?429:0})});
 const t=clean(v&&v.title,100),story=clean(v&&v.story,1400);
 if(!t||story.length<40)throw Object.assign(new Error('bad answer'),{status:0});
 return {t,story,by:pr}}

/* ---- AI dispatcher: chooses which tasks this player gets next ---- */
const TOPIC={t1:'access port down after laptop swap',t2:'slow file access on one PC',t3:'internal web portal down after patching',t4:'whole VLAN has no IP / no ERP',t5:'new staff get no DHCP address',t6:'branch lost ERP after ACL change',t7:'OSPF neighbor down after WAN change',t8:'monitoring cannot reach a DC server',t9:'major incident: branch offline, several faults',
 b1:'activate access port for new employee',b2:'day-0 branch router with DHCP',b3:'move HR to its own VLAN',b4:'DHCP relay for a department',b5:'router-on-a-stick inter-VLAN routing',b6:'static routes for new WAN link',b7:'internet edge: default route + PAT',b8:'migrate 3 sites to OSPF',b9:'guest Wi-Fi isolation with extended ACL',
 s1:'SIEM day shift, basic alerts',s2:'SIEM shift with phishing/malware/DDoS',s3:'SIEM night shift with ransomware/exfiltration',s4:'SIEM shift during active campaign',
 f1:'publish DMZ server through firewall policy',f2:'firewall policy broke DMZ service',f3:'block attacker on firewall, keep vendor SSH',l1:'Linux server hardening: disable insecure service, restrict DB port',h1:'switch port-security and BPDU guard',w1:'WAF in detection mode, enable prevention and disabled rule group',w2:'WAF false positive exclusion + login rate limiting',n1:'NAC authorization policy broke some devices',n2:'build Zero Trust NAC authorization policy'};
async function direct(prof,allowed,n,lang){
 const pr=await provider();if(pr==='off'||!n)return null;
 if(pr==='server'){const v=await api('ai',{kind:'direct',prof,allowed,n,lang});const out=(v&&Array.isArray(v.picks)?v.picks:[]).filter(x=>x&&allowed.includes(String(x.fam))).map(x=>({fam:String(x.fam),note:clean(x.note,220)})).slice(0,n);return out.length?{picks:out,by:pr}:null}
 const cat=allowed.map(f=>f+' | '+FAM[f].dom+' | difficulty '+FAM[f].dif+'/5 | tier L'+FAM[f].lv+' | '+(FAM[f].dom==='soc'?'shift':FAM[f].build?'build/change':'incident/troubleshooting')+' | '+TOPIC[f]).join('\n');
 const text='You are the shift lead of a network & security operations team in a training simulator. Assign the next '+n+' tasks to this engineer.\n\n'+
  'Engineer profile (JSON): '+JSON.stringify(prof)+'\n\nTask catalog (id | domain | difficulty | tier | kind | topic), only these ids are allowed:\n'+cat+'\n\nRules:\n'+
  '- Return exactly '+n+' picks; an id may repeat only if the catalog is smaller than '+n+'.\n'+
  '- Mix domains (network, firewall, SOC/SIEM, Linux, security hardening) and mix build/change work with incidents.\n'+
  '- Favour domains and tasks where the engineer is weak (low stars, many hints, never done) and avoid ids in "recent" and "inQueue".\n'+
  '- Keep difficulty fitting: mostly the engineer\'s top tier, at most one easier warm-up task.\n'+
  '- note: one short sentence from the shift lead to the engineer explaining why this task is theirs, in '+LN[lang]+'; do not reveal any technical cause or solution.\n'+
  'Return only JSON: {"picks":[{"fam": id, "note": string}]}.';
 const sch={type:'OBJECT',properties:{picks:{type:'ARRAY',items:{type:'OBJECT',properties:{fam:{type:'STRING'},note:{type:'STRING'}},required:['fam','note']}}},required:['picks']};
 const v=await (await claudeNs()).json(text,{modelTier:'quick',cache:false});
 const out=(v&&Array.isArray(v.picks)?v.picks:[]).filter(x=>x&&allowed.includes(String(x.fam).trim())).map(x=>({fam:String(x.fam).trim(),note:clean(x.note,220)})).slice(0,n);
 return out.length?{picks:out,by:pr}:null}

/* profession tracks: every task family belongs to exactly one */
Object.assign(FAM,window.FAM2||{});Object.assign(TOPIC,window.TOPIC2||{});
Object.assign(TOPIC,{wn1:'Windows IIS service disabled after hardening',wn2:'new Windows file server static IP and DNS',wn3:'Windows offboarding: disable leaver account and remove admin rights',
 lx2:'Linux onboarding/offboarding with groups and sudo',wn4:'Windows file server after patch reboot: service, GPO firewall rule, DNS',lx4:'Linux web portal P1: disk, nginx, iptables at once',lx3:'Linux log server: disk full stopped rsyslog',se1:'Windows RDP brute force: events 4625/4624, firewall block, disable account',
 se2:'Windows persistence cleanup: scheduled task, backdoor admin, malicious service',se3:'Linux SSH compromise: auth.log, iptables, lock service account',
 nk1:'branch cannot reach new DC subnet: missing static route',nk2:'OSPF adjacency down: passive-interface on WAN link',
 py1:'Python: count failed SSH logins per IP',py2:'Python: subnet calculator with ipaddress',py3:'Python: parse show ip interface brief',py4:'Python: CSV inventory report',
 py5:'Python: JSON alerts SLA breaches',py6:'Python: shadowed firewall rules',py7:'Python: configuration drift detection'});
const TRK={netops:['t1','t2','t4','t5','t7','t8','t9','b1','b2','b3','b4','b5','b6','b7','b8','f1','f2','n1'],
 secops:['t6','b9','s1','s2','s3','s4','f3','w1','w2','h1','n2'],sysadmin:['t3','l1'],developer:[],devops:['dv1','dv2','dv3','dv4','dv5','dv6','dv7','dv8','dv9','dv10']};
Object.entries(TRK).forEach(([k,a])=>a.forEach(f=>{if(FAM[f])FAM[f].tr=k}));
/* what the ticket looks like to the person working it: the picker keeps one symptom per open queue, so the same story does not repeat */
const SYM={t1:'port',b1:'port',h1:'port',t2:'perf',t3:'server',t4:'vlan',b3:'vlan',b5:'vlan',t5:'dhcp',b2:'dhcp',b4:'dhcp',t6:'acl',b9:'acl',t7:'ospf',b8:'ospf',nk2:'ospf',t8:'route',b6:'route',nk1:'route',b7:'nat',t9:'major',
 f1:'fw',f2:'fw',f3:'fw',n1:'nac',n2:'nac',w1:'waf',w2:'waf',s1:'soc',s2:'soc',s3:'soc',s4:'soc',l1:'lxsec'};
Object.entries(SYM).forEach(([f,y])=>{if(FAM[f]&&!FAM[f].sym)FAM[f].sym=y});
Object.keys(FAM).forEach(f=>{if(!FAM[f].tr)FAM[f].tr='netops'});
window.GEN={TRK,FAM,TOPIC,params,fill,G,loadG,saveG,boot,track,PID,SRV,provGuess,provider,write,direct,inArtifact};
})();
