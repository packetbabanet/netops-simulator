/* NetOps — fifth task pack.
   sa1: alert-driven Linux operations. NetWatch raises the alert; the engineer finds and removes the cause.
        Six variants on one host (nginx portal + report worker): disk full of uncompressed rotated logs,
        inode exhaustion, OOM kill, TLS certificate about to expire, NTP drift, a cron job failing silently.
        The host runs the shared Linux engine (cl/dvo.js); the commands it lacks are added here for this host only.
        Pass = the alert is clear and stays clear (NetWatch), the service is active and enabled, the cause is gone.
   ms1: multi-fault branch outage (trunk allowed list + DHCP relay + one PC with a wrong static gateway).
   Loaded after missions4.js and before gen.js. Original content. */
'use strict';
(function(){
Object.assign(window.FAM2,{
 sa1:{dif:3,dom:'lx',lv:2,tr:'sysadmin',sym:'alert',brief:'NetWatch raised an alert on Linux server {srv} ({sn}.10), which runs the customer portal (nginx, HTTPS) and the report worker. The alert was routed to the on-call SysAdmin.'},
 cr1:{dif:4,dom:'net',lv:3,tr:'netops',sym:'change',build:1,brief:'Change {chg}: add a new user VLAN with its gateway (subinterfaces + HSRP) on the core pair of site {site}. Normal change: CR to CAB first, baseline, implement in the window, post-checks, roll back if a check fails.'},
 au1:{dif:4,dom:'dvo',lv:3,tr:'devops',sym:'auto',build:1,brief:'Change {chg}: push the new NTP server and login banner to the access switches of site {site} with a Python script (lab first). Skip what the CMDB excludes, report what changed, and the script must be safe to run twice.'},
 kx2:{dif:5,dom:'dvo',lv:4,tr:'devops',sym:'k8sscale',brief:'P2: the billing API release on the production Kubernetes cluster ({srv}) is stuck half-way and the autoscaler does not react to load before month-end billing. Routed to the platform on-call.'},
 kx1:{dif:5,dom:'dvo',lv:4,tr:'devops',sym:'k8snet',brief:'P1: the orders API on the production Kubernetes cluster ({srv}) has 0 ready pods after a hardening change and a release the same night. Checkout is down. Routed to the platform on-call.'},
 ms1:{dif:3,dom:'net',lv:2,tr:'netops',sym:'branch',brief:'The sales floor at branch {site} has no network after last night\'s maintenance; the operations team on the same floor works. Several users call at once. Reported by {who} ({dept}).'}
});
Object.assign(window.TOPIC2,{sa1:'Linux server alert: disk full of uncompressed logs, inode exhaustion, OOM kill, TLS certificate expiring, NTP drift, silent cron failure',
 cr1:'Planned change with a CR (CAB-lite): VLAN, subinterfaces and HSRP on the core pair, baseline and post-checks; one variant hits a pre-existing VLAN conflict and must be rolled back exactly',
 au1:'Python network automation: NTP and banner on access switches from a CMDB inventory, maintenance skip, JSON report, idempotent',
 kx2:'Kubernetes L4: a rolling update stuck half-way (new ReplicaSet not progressing: ConfigMap key or reference) plus an HPA that cannot scale (no CPU request or wrong target); rollback and deleting the HPA or limits are not allowed; noise in other objects',
 kx1:'Kubernetes L4 incident with three faults at once: OOMKilled by a memory limit, readiness probe on the wrong port, NetworkPolicy blocking the database; an unrelated ImagePullBackOff as noise',
 ms1:'branch outage with several faults at once: trunk allowed VLAN list, DHCP relay address, a PC with a wrong static gateway'});
const prevP=window.PARAM2;
window.PARAM2=(fam,p,X)=>{prevP(fam,p,X);const {I,pk,net}=X;
 if(fam==='sa1'){const org=pk(['netmarket','azkargo','sigorta24','kapitalinvest']);p.srv=pk(['REPORT01','PORTAL-APP01','RPT-SRV02']);p.dom=pk(['portal','reports','kabinet'])+'.'+org+'.az';
  p.u1='PC-'+p.dc+'-'+I(10,49);p.sn=net();p.n=net();p.r1=p.sc+'-R'+I(1,4);p.wk=I(16,20);p.files=I(2300000,2420000);p.recent=I(6000,9000);p.ntp='ntp1.corp.local';p.ntpOld='ntp-old.corp.local'}
 if(fam==='cr1'){p.b='10.'+I(20,90);p.v=pk([140,150,160,170,180]);p.dsn=pk(['FINANCE-2','HR-2','SALES-2','LEGAL-2'])}
 if(fam==='au1'){p.org=pk(['netmarket','azkargo','kapitalinvest','sigorta24','turan-tour','bakuexpress']);p.ntp='10.'+I(10,60)+'.0.'+I(10,30);p.ntpOld='10.'+I(61,99)+'.0.'+I(31,60);
  p.ban='Authorized access only - '+p.org+' IT. Activity is logged.';p.banOld='Property of '+p.org+'. Unauthorized use prohibited';p.mi=I(0,5);p.ci=(p.mi+I(1,5))%6;
  const o=[0,1,2,3,4,5].filter(x=>x!==p.mi&&x!==p.ci),r=I(0,3);const q=o.slice(r).concat(o.slice(0,r));p.ol=[q[0],q[2]];p.wb=q[1];p.mg=I(20,200)}
 if(fam==='kx2'){p.sn=net();p.n=net();p.r1=p.sc+'-R'+I(1,4);p.srv=pk(['K8S-CP01','KCP-PROD01','K8S-CP02']);p.ver='2.'+I(3,8)+'.'+I(0,4);p.old='2.'+I(0,2)+'.'+I(1,9);p.lv=I(2,3);p.mem=pk([384,512,640])}
 if(fam==='kx1'){p.sn=net();p.n=net();p.r1=p.sc+'-R'+I(1,4);p.srv=pk(['K8S-CP01','KCP-PROD01','K8S-CP02']);p.u1='PC-'+p.dc+'-'+I(10,49);p.np=I(30100,30199);p.ver='3.'+I(2,6)+'.'+I(0,4);p.mem=pk([96,128,160])}
 if(fam==='ms1'){p.na=net();p.nb=net();p.w=net();p.sn=net();p.old=I(7,9)}};

/* ---------------- sa1 host engine: the commands the shared engine lacks ---------------- */
const DV=()=>window.DVO;const DAY=864e5;
const WK='/etc/report-worker/worker.conf',LR='/etc/logrotate.d/report-worker',LOGD='/var/log/report-worker',SP='/var/spool/report-worker/tmp',
 CH='/etc/chrony/chrony.conf',CR='/etc/cron.d/portal-backup',BK='/opt/backup/portal-backup.sh',SYS='/var/log/syslog',TMR='report-worker-cleanup.timer';
const RAM=3936,MEMW=350,ITOT=2621440,IBASE=168000;
const glob=s=>new RegExp('^'+s.replace(/[.+^${}()|\\]/g,'\\$&').replace(/\*/g,'[^/]*').replace(/\?/g,'[^/]')+'$');
const paths=(d,a)=>{if(!/[*?[]/.test(a))return [a];const re=glob(a);return [...new Set(Object.keys(d.files).concat(Object.keys(d.dx.disk.files)))].filter(k=>re.test(k)).sort()};
const gbH=g=>g>=1?g.toFixed(1)+'G':Math.max(1,Math.round(g*1024))+'M';
const perm=m=>'-'+[...String(m||'644').padStart(3,'0')].map(x=>{x=+x;return (x&4?'r':'-')+(x&2?'w':'-')+(x&1?'x':'-')}).join('');
const isX=m=>(+String(m||'644').padStart(3,'0')[0]&1)===1;
function chmodTo(m,spec){let c=String(m||'644').padStart(3,'0').split('').map(Number);
 if(/^[0-7]{3,4}$/.test(spec))return spec.slice(-3);const s=spec.match(/^([ugoa]*)([+-=])([rwx]+)$/);if(!s)return null;const who=s[1]||'a',bits=(s[3].includes('r')?4:0)|(s[3].includes('w')?2:0)|(s[3].includes('x')?1:0);
 [['u',0],['g',1],['o',2]].forEach(([k,i])=>{if(!(who.includes(k)||who.includes('a')))return;c[i]=s[2]==='+'?c[i]|bits:s[2]==='-'?c[i]&~bits:bits});return c.join('')}
const stamp=()=>{const d=new Date();return d.toDateString().slice(4,10)+' '+d.toTimeString().slice(0,8)};
function syslog(d,l){const t=(d.files[SYS]||'').split('\n').filter(Boolean);t.push(stamp()+' '+d.dx.host+' '+l);d.files[SYS]=t.slice(-60).join('\n')+'\n'}
const workers=d=>{const m=(d.files[WK]||'').match(/^\s*WORKERS\s*=\s*(\d+)/m);return m?+m[1]:1};
function ntpStart(d){const S=d.sa,c=d.files[CH]||'';const q=x=>new RegExp('^\\s*(server|pool)\\s+'+x.replace(/\./g,'\\.')+'\\b','m');
 S.ntp.synced=q(S.p.ntp).test(c);if(S.ntp.synced&&/^\s*makestep\b/m.test(c))S.ntp.off=0.4;S.ntp.slew=S.ntp.synced&&!/^\s*makestep\b/m.test(c)}
function cronRun(d){const S=d.sa,c=d.files[CR]||'';if(!S.cron)return;const line=c.split('\n').find(l=>/^\s*[\d*]/.test(l)&&l.includes(BK));
 if(!line){S.cron.ok=null;return}
 const viaSh=new RegExp('(bash|sh)\\s+'+BK.replace(/\./g,'\\.')).test(line),ok=d.files[BK]!=null&&(viaSh||isX(S.mode[BK]));
 syslog(d,'CRON['+(4100+S.cron.n++)+']: (root) CMD ('+line.trim().split(/\s+/).slice(6).join(' ')+')');
 if(ok){const f='/var/backups/portal-'+new Date().toISOString().slice(0,10)+'.tar.gz';d.files[f]='(backup archive)';d.dx.disk.files[f]=0.4;S.cron.ok=true}
 else{syslog(d,'CRON['+(4100+S.cron.n)+']: (CRON) info (No MTA installed, discarding output)');(DV().jr)(d.dx,'cron','CRON['+(4100+S.cron.n)+']: /bin/sh: 1: '+BK+': Permission denied');S.cron.ok=false}}
function oomTick(d){const S=d.sa,u=d.dx.units['report-worker'];if(!u||!u.on)return;
 if(S.wkRun*MEMW>RAM*0.8){u.on=false;u.failed=true;const pid=u.pid||3112;
  S.kern.push('['+(91000+S.kern.length*37)+'.'+(100000+S.kern.length)+'] report-worker invoked oom-killer: gfp_mask=0x140cca(GFP_HIGHUSER_MOVABLE|__GFP_COMP), order=0, oom_score_adj=0');
  S.kern.push('['+(91000+S.kern.length*37)+'.'+(200000+S.kern.length)+'] Out of memory: Killed process '+pid+' (report-worker) total-vm:'+(S.wkRun*MEMW*1100)+'kB, anon-rss:'+(S.wkRun*MEMW*1000)+'kB, file-rss:0kB, shmem-rss:0kB, UID:998');
  S.kern=S.kern.slice(-20);DV().jr(d.dx,'report-worker','systemd[1]: report-worker.service: A process of this unit has been killed by the OOM killer.');
  DV().jr(d.dx,'report-worker','systemd[1]: report-worker.service: Failed with result \'oom-kill\'.')}}
const memPct=d=>{const u=d.dx.units['report-worker'];return Math.min(100,Math.round(18+(u&&u.on?d.sa.wkRun*MEMW/RAM*100:0)))};
const inodePct=d=>Math.ceil((IBASE+d.sa.inodes)/ITOT*100);
const certDays=d=>{const r=DV().http(d.dx,d.sa.p.dom,443,'/',true,{})||{};return r.cert?Math.max(0,Math.round((r.cert.na-Date.now())/DAY)):0};
/* NetWatch metrics for this host; one call = one sim-minute (the scheduled cron job runs, memory and clock move) */
window.NWX=window.NWX||[];
window.NWX.push(d=>{if(!d.sa||!d.dx)return null;const S=d.sa;cronRun(d);oomTick(d);
 if(!S.ntp.synced||!d.dx.units.chrony.on)S.ntp.off+=1500;else if(S.ntp.slew)S.ntp.off=Math.max(0.4,S.ntp.off*0.5);
 if(S.ntp.off>300000)DV().jr(d.dx,'report-worker','report-worker['+(d.dx.units['report-worker'].pid||3112)+']: ERROR ldap bind failed: Clock skew too great');
 const down=Object.entries(d.dx.units).filter(([n,u])=>!/\.timer$/.test(n)&&u.en&&!u.on).length;
 return [['/','disk',DV().diskPct(d.dx)],['/','inode',inodePct(d)],['RAM','mem',memPct(d)],['TLS '+S.p.dom,'cert',certDays(d)],['chrony','ntp',Math.round(S.ntp.off)],['cron portal-backup','cron',S.cron&&S.cron.ok===false?1:0],['systemd','svc',down]]});

function saCmd(d,line,su){const S=d.sa,X=d.dx,h=DV().gameH(d),root=su||h.root(),t=line.trim().split(/\s+/),c=t[0],A=t.slice(1),fl=A.filter(x=>x.startsWith('-')).join(''),ar=A.filter(x=>!x.startsWith('-'));
 const deny=w=>w+': Permission denied (are you root? try sudo)';
 switch(c){
  case 'df':if(!fl.includes('i'))return null;{const used=IBASE+S.inodes;return 'Filesystem      Inodes   IUsed   IFree IUse% Mounted on\ntmpfs           503808     812  502996    1% /run\n/dev/sda2      '+String(ITOT).padStart(7)+' '+String(used).padStart(7)+' '+String(ITOT-used).padStart(7)+' '+(inodePct(d)+'%').padStart(5)+' /\n/dev/sda1           0       0       0     - /boot/efi'}
  case 'free':{const u=Math.round(RAM*memPct(d)/100),k=fl.includes('h');const f=x=>k?(x/1024).toFixed(1)+'Gi':String(x);return '               total        used        free      shared  buff/cache   available\nMem:     '+[RAM,u,Math.max(0,RAM-u-412),24,412,Math.max(0,RAM-u)].map(x=>f(x).padStart(11)).join(' ')+'\nSwap:    '+[0,0,0].map(x=>f(x).padStart(11)).join(' ')}
  case 'dmesg':return S.kern.length?S.kern.join('\n'):'['+'    0.000000] Linux version 6.8.0-49-generic (buildd@lcy02) #49-Ubuntu SMP';
  case 'journalctl':if(fl.includes('k')||A.includes('--dmesg'))return S.kern.length?S.kern.join('\n'):'-- No entries --';return null;
  case 'chmod':{if(!root)return deny('chmod');const spec=ar[0],fs=ar.slice(1).flatMap(a=>paths(d,a));if(!spec||!fs.length)return 'chmod: missing operand';
   for(const f of fs){if(d.files[f]==null)return "chmod: cannot access '"+f+"': No such file or directory";const m=chmodTo(S.mode[f],spec);if(m==null)return "chmod: invalid mode: '"+spec+"'";S.mode[f]=m}return ''}
  case 'ls':{const dir=ar[0]&&ar[0].replace(/\/$/,'');if(!fl.includes('l')||!dir||![LOGD,'/opt/backup','/var/backups','/etc/cron.d',SP].concat([BK]).includes(dir))return null;
   if(dir===SP)return 'total '+(S.inodes*4)+'\n» (simulator) '+S.inodes.toLocaleString('en-US')+' files — listing them all would take minutes. Count: find '+SP+' -type f | wc -l, or df -i';
   const keys=dir===BK?[BK]:Object.keys(d.files).filter(k=>k.startsWith(dir+'/')&&!k.slice(dir.length+1).includes('/')).sort();
   return (dir===BK?'':'total '+keys.length*4+'\n')+keys.map(k=>{const g=X.disk.files[k];const sz=g!=null?(fl.includes('h')?gbH(g):String(Math.round(g*1073741824))):String((d.files[k]||'').length);return perm(S.mode[k])+' 1 root root '+sz.padStart(fl.includes('h')?5:11)+' Dec 31 03:10 '+(dir===BK?k:k.slice(dir.length+1))}).join('\n')}
  case 'gzip':{if(!root)return deny('gzip');const fs=ar.flatMap(a=>paths(d,a));if(!fs.length)return 'gzip: compressed data not written to a terminal. Use -f to force compression.';
   for(const f of fs){if(f.endsWith('.gz'))return 'gzip: '+f+' already has .gz suffix -- unchanged';if(d.files[f]==null)return 'gzip: '+f+': No such file or directory';
    d.files[f+'.gz']=(d.files[f]||'').length>1&&(X.disk.files[f]==null||X.disk.files[f]>0)?'(gzip data)':'\x1f';delete d.files[f];/* an empty source gives an empty archive */if(X.disk.files[f]!=null){X.disk.files[f+'.gz']=+(X.disk.files[f]*0.08).toFixed(3);delete X.disk.files[f]}if(S.mode[f]){S.mode[f+'.gz']=S.mode[f];delete S.mode[f]}}return ''}
  case 'logrotate':{if(!root)return deny('logrotate');const cf=ar[0];const txt=cf&&h.read(cf);if(txt==null)return 'error: cannot stat '+(cf||'')+': No such file or directory';
   const comp=/^\s*compress\s*$/m.test(txt);const rot=Object.keys(d.files).filter(k=>new RegExp('^'+LOGD+'/worker\\.log\\.\\d+$').test(k));
   if(fl.includes('d'))return 'reading config file '+cf+'\nHandling 1 logs\nrotating pattern: '+LOGD+'/worker.log  after 1 days (5 rotations)\nempty log files are rotated, old logs are removed\n'+(comp?'compressing rotated logs (gzip)':'old logs are not compressed')+'\n» (simulator) debug mode: nothing was changed';
   if(comp&&fl.includes('f'))rot.forEach(f=>saCmd(d,'gzip '+f,true));return ''}
  case 'rm':{const tg=ar.flatMap(a=>a.endsWith('/*')&&a.startsWith(SP)?[a]:paths(d,a));
   if(tg.some(a=>a.startsWith(SP))){if(!root)return deny('rm');for(const a of tg){if(a===SP+'/*'){if(S.inodes>50000)return '-bash: /usr/bin/rm: Argument list too long';S.lost=S.lost||S.inodes>0;S.inodes=0}else if(a===SP||a===SP+'/'){S.gone=true;S.inodes=0;S.lost=true}}return ''}
   if(!tg.some(a=>a.startsWith(LOGD+'/')))return null;if(!root)return deny('rm');
   for(const a of tg){if(d.files[a]==null)return "rm: cannot remove '"+a+"': No such file or directory";delete d.files[a];delete X.disk.files[a]}return ''}
  case 'find':{{const a0=(ar[0]||'').replace(/\/$/,''),cw=h.cwd();const ab=a0==='.'||a0===''&&ar[0]==='./'?cw:a0.startsWith('/')?a0:cw+'/'+a0;if(ar[0]&&ab!==SP&&SP.startsWith(ab+'/'))ar[0]=SP;else if(ar[0]&&ab.startsWith(SP))ar[0]=ab}
   if(!ar[0]||!ar[0].replace(/\/$/,'').startsWith(SP))return null;if(S.gone)return "find: '"+SP+"': No such file or directory";
   const mm=line.match(/-mmin\s+\+(\d+)/),mt=line.match(/-mtime\s+\+(\d+)/),age=mm?+mm[1]:mt?(+mt[1]+1)*1440:null,del=/\s-delete\b/.test(line);
   const hit=age==null?S.inodes:age>=60?Math.max(0,S.inodes-S.recent):Math.max(0,S.inodes-Math.round(S.recent*age/60));
   if(del){if(!root)return "find: cannot delete: Permission denied";S.inodes-=hit;if(age==null||age<60)S.lost=true;return ''}
   const n=Math.min(10,hit);return Array.from({length:n},(_,i)=>SP+'/rpt-'+(980000+i*37).toString(36)+'.pdf.part').join('\n')+(hit>n?'\n» (simulator) '+hit.toLocaleString('en-US')+' files match; only the first '+n+' are shown':'')}
  case 'chronyc':{const sub=ar[0]||'tracking',N=S.ntp;
   if(sub==='tracking')return N.synced&&X.units.chrony.on?'Reference ID    : 0A0A0A7B ('+S.p.ntp+')\nStratum         : 3\nSystem time     : '+(N.off/1000).toFixed(6)+' seconds '+(N.off>0?'slow':'fast')+' of NTP time\nLeap status     : Normal':
    'Reference ID    : 00000000 ()\nStratum         : 0\nSystem time     : '+(N.off/1000).toFixed(6)+' seconds slow of NTP time\nLeap status     : Not synchronised';
   if(sub==='sources'){const c=d.files[CH]||'';const L=c.split('\n').filter(l=>/^\s*(server|pool)\s+/.test(l)).map(l=>l.trim().split(/\s+/)[1]);return 'MS Name/IP address         Stratum Poll Reach LastRx Last sample\n===============================================================================\n'+L.map(n=>(n===S.p.ntp&&N.synced&&X.units.chrony.on?'^* ':'^? ')+n.padEnd(27)+(n===S.p.ntp&&N.synced?'2   6   377    12   +104us[ +131us] +/-   11ms':'0   6     0     -     +0ns[   +0ns] +/-    0ns')).join('\n')}
   if(sub==='makestep'){if(!root)return '501 Not authorised';N.off=N.synced?0.2:0;return '200 OK'}
   if(sub==='waitsync')return N.synced?'try: 1, refid: 0A0A0A7B, correction: 0.000104, skew: 0.012':'try: 1, refid: 00000000, correction: 0.000000000, skew: 0.000';return null}
  case 'timedatectl':return '               Local time: '+new Date().toString().slice(0,24)+' +04\n           Time zone: Asia/Baku (+04, +0400)\nSystem clock synchronized: '+(S.ntp.synced&&X.units.chrony.on&&S.ntp.off<500?'yes':'no')+'\n              NTP service: '+(X.units.chrony.on?'active':'inactive')+'\n          RTC in local TZ: no';
  case 'systemctl':{const v=ar[0],n=(ar[1]||'').replace(/\.service$/,'');if(!root)return null;
   if(n==='chrony'&&/^(start|restart|reload-or-restart|try-restart)$/.test(v)){S.ntpPending=true;return null}
   if(n==='report-worker'&&/^(start|restart)$/.test(v))S.wkRun=workers(d);return null}
  case 'crontab':return fl.includes('l')?'no crontab for '+(root?'root':'sysadmin'):null;
  case 'bash':case 'sh':case BK:case './portal-backup.sh':{const sc=c===BK||c==='./portal-backup.sh'?BK:ar[0];if(sc!==BK)return null;if(c===BK&&!isX(S.mode[BK]))return '-bash: '+BK+': Permission denied';
   if(!root)return 'tar: /var/backups: Cannot open: Permission denied';const f='/var/backups/portal-'+new Date().toISOString().slice(0,10)+'-manual.tar.gz';d.files[f]='(backup archive)';X.disk.files[f]=0.4;S.manual=true;return 'portal-backup: archive written to '+f}
 }
 return null}
/* chrony reads its config when it (re)starts: apply that after the engine has started the unit */
const G0=window.DVO.game;
window.DVO.game=(d,raw)=>{if(d.sa){const r=saCmd(d,raw.trim().replace(/^sudo\s+/,''),/^\s*sudo\s/.test(raw));if(r!=null)return r;const out=G0(d,raw);if(d.sa.ntpPending){d.sa.ntpPending=false;if(d.dx.units.chrony.on)ntpStart(d)}return out}return G0(d,raw)};

const prevM=window.MISSIONS2;
window.MISSIONS2=function(H){const out=prevM(H);
const {R}=H;const D=id=>H.dev(id);
const L=(p,az,en,ru)=>[az,en,ru||en][p.li]||az;
const tk=(id,type,pri,req,sla,cat)=>({id,type,pri,req,sla,cat});

/* ================= sa1 ================= */
out.sa1=p=>{const IP=p.sn+'.10',CF='/etc/nginx/sites-enabled/'+p.dom+'.conf',OLD='/etc/ssl/portal/portal',NEW='/etc/ssl/portal/2027/portal',IMG='registry.corp.local/web/portal:5.2.0',T=Date.now();
 const nginx=crt=>`server {\n    listen 80;\n    server_name ${p.dom};\n    return 301 https://$host$request_uri;\n}\n\nserver {\n    listen 443 ssl;\n    server_name ${p.dom};\n    ssl_certificate ${crt}.crt;\n    ssl_certificate_key ${crt}.key;\n    ssl_protocols TLSv1.2 TLSv1.3;\n\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n        proxy_set_header Host $host;\n    }\n}\n`;
 const mk=o=>H2=>{const d=D('APP');d.files={};const X=d.dx=DV().make({host:d.name.toLowerCase(),ip:IP,dns:p.sn+'.53',user:'sysadmin'});const h=DV().gameH(d);X.names=[p.dom];
  const S=d.sa={p,mode:{},kern:[],inodes:o.inode?p.files:2400,recent:o.inode?p.recent:2400,ntp:{synced:!o.ntp,off:o.ntp?252000:0.4},cron:{ok:o.cron?false:true,n:0},wkRun:o.oom?p.wk:6};
  DV().unit(X,'docker',{kind:'docker',desc:'Docker Application Container Engine',en:true,on:true});h.write('/etc/docker/daemon.json','{\n  "log-driver": "json-file"\n}\n');X.daemon.snap=h.read('/etc/docker/daemon.json');
  X.ngx={on:false,loaded:[]};DV().unit(X,'nginx',{kind:'nginx',desc:'A high performance web server and a reverse proxy server',en:true});
  DV().unit(X,'report-worker',{kind:'svc',desc:'Portal report worker (PDF export)',en:true,on:!o.oom,failed:!!o.oom});
  DV().unit(X,'chrony',{kind:'svc',desc:'chrony, an NTP client/server',en:true,on:true});DV().unit(X,'cron',{kind:'svc',desc:'Regular background program processing daemon',en:true,on:true});
  DV().unit(X,TMR,{kind:'svc',desc:'Clean old report worker temp files (hourly)',en:!o.inode,on:!o.inode});
  DV().cert(h,OLD+'.crt',{cn:p.dom,nb:T-362*DAY,na:o.cert?T+3*DAY:T+200*DAY});h.write(OLD+'.key','-----BEGIN PRIVATE KEY-----\n(simulated key — never leaves this server)\n-----END PRIVATE KEY-----\n');
  if(o.cert){DV().cert(h,NEW+'.crt',{cn:p.dom,nb:T-1*DAY,na:T+365*DAY});h.write(NEW+'.key','-----BEGIN PRIVATE KEY-----\n(simulated key, issued with the 2027 certificate)\n-----END PRIVATE KEY-----\n');
   h.write('/etc/ssl/portal/2027/README.txt','Issued by CORP-ISSUING-CA01 for '+p.dom+', valid 1 year. Install: point nginx ssl_certificate / ssl_certificate_key here, nginx -t, reload.\n')}
  h.write(CF,nginx(OLD));DV().img(X,IMG,{k:'web',title:'Customer Portal',port:8080,ver:'5.2.0'},true);DV().newCtr(X,{name:'portal',image:IMG,ports:[{h:8080,c:8080}],restart:'unless-stopped',age:40*DAY});
  DV().uStart(h,'nginx',X.units.nginx);X.units.nginx.since=T-60*DAY;
  h.write(WK,'# report worker — PDF export\n# each worker process needs about '+MEMW+' MB RAM; this host has 4 GB\nWORKERS='+(o.oom?p.wk:6)+'\nMEM_PER_WORKER_MB='+MEMW+'\nQUEUE=reports\n');
  h.write(LR,LOGD+'/worker.log {\n    daily\n    rotate 5\n    missingok\n    notifempty\n    '+(o.disk?'# compress      (disabled while debugging REQ-'+(4000+p.recent%999)+')':'compress')+'\n    delaycompress\n    create 0640 report report\n}\n');
  h.write(LOGD+'/worker.log','2026-12-31T03:10:02Z INFO job 88121 done\n');X.disk.files[LOGD+'/worker.log']=0.6;
  for(let i=1;i<=5;i++){const f=LOGD+'/worker.log.'+i+(o.disk?'':'.gz');h.write(f,o.disk?'(rotated log)\n':'(gzip data)');X.disk.files[f]=o.disk?2.2:0.18}
  if(o.disk)X.disk.size=20;
  h.write(CH,'# /etc/chrony/chrony.conf\n'+(o.ntp?'server '+p.ntpOld+' iburst\n':'server '+p.ntp+' iburst\n')+'keyfile /etc/chrony/chrony.keys\ndriftfile /var/lib/chrony/chrony.drift\nmakestep 1 3\nrtcsync\n');
  h.write('/etc/hosts','127.0.0.1 localhost\n'+IP+' '+p.srv.toLowerCase()+'\n# NTP: '+p.ntp+' (new); '+p.ntpOld+' was decommissioned on 2026-12-20\n');
  h.write(CR,'# portal database + uploads backup, hourly\nSHELL=/bin/sh\n30 * * * * root '+BK+'\n');h.write(BK,'#!/bin/bash\nset -e\ntar czf /var/backups/portal-$(date +%F).tar.gz /srv/portal/uploads /var/lib/portal/db.dump\n');S.mode[BK]=o.cron?'644':'755';
  h.write(SP+'/','');/* directory marker: the temp files themselves are counted, not stored */
  h.write(SYS,'');for(let i=0;i<3;i++)cronRun(d);
  if(o.inode)for(let i=0;i<3;i++)DV().jr(X,'report-worker','report-worker[3112]: ERROR job '+(88120+i)+': cannot create '+SP+'/rpt-'+i+'.pdf.part: No space left on device');
  if(o.oom){S.wkRun=p.wk;X.units['report-worker'].on=true;oomTick(d)}
  if(o.ntp)DV().jr(X,'report-worker','report-worker[3112]: ERROR ldap bind failed: Clock skew too great (Kerberos)');
  h.write('/home/sysadmin/.bash_history','sudo -i\nsystemctl status report-worker\n')};
 const W_=()=>D('APP').dx,S_=()=>D('APP').sa,u=n=>W_().units[n];
 const web=()=>{const NX=window.NX;const pr=NX.probe(D('U1'),NX.ip2n(IP),'tcp',443);if(!pr.ok||!pr.fwd||!pr.fwd.dev||!pr.fwd.dev.dx)return {code:0};return DV().http(pr.fwd.dev.dx,IP,443,'/',true,{})||{code:0}};
 /* M4-2/M4-5: the rotated logs must keep their content (truncate, or rm + touch, destroys them); the live log stays */
 const rot=()=>{const d=D('APP'),f=d.files,g=d.dx.disk.files,b=LOGD+'/worker.log';return f[b]!=null&&[1,2,3,4,5].every(i=>{const x=b+'.'+i;return (f[x]!=null&&f[x].length>1&&(g[x]||0)>0)||(f[x+'.gz']!=null&&f[x+'.gz'].length>1)})};
 const V=(k,o,fix,h3)=>({k,rca:k,post:mk(o),fix,hints:h3});
 return {id:p.id,lv:2,t:L(p,`NetWatch alert: ${p.srv}`,`NetWatch alert: ${p.srv}`,`Алерт NetWatch: ${p.srv}`),
 tag:'Linux · monitoring · systemd · on-call',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident (monitorinq)','Incident (monitoring)','Инцидент (мониторинг)'),'P2 · '+L(p,'Yüksək','High','Высокий'),'NetWatch',L(p,'4 saat','4 hours','4 часа'),'Server › Linux › Alert'),who:'NetWatch',
 story:L(p,`NetWatch ${p.srv} (${IP}) serverində alert qaldırıb. Müştəri portalı (https://${p.dom}) və hesabat işçisi (report-worker) bu serverdədir. Alerti açın (NetWatch düyməsi), səbəbi tapın və aradan qaldırın.`,
  `NetWatch raised an alert on ${p.srv} (${IP}). The customer portal (https://${p.dom}) and the report worker run on this server. Open the alert (NetWatch button), find the cause and remove it.`,
  `NetWatch поднял алерт на сервере ${p.srv} (${IP}). Здесь работают клиентский портал (https://${p.dom}) и report-worker. Откройте алерт (кнопка NetWatch), найдите причину и устраните её.`),
 note:L(p,`${p.srv}: Ubuntu 24.04. nginx (443) → portal konteyneri (8080); report-worker (PDF ixracı, ${SP} müvəqqəti faylları); chrony; cron (hər saat backup). Standart: rotasiya olunmuş loglar 30 gün saxlanılır (sıxılmış ola bilər); son 60 dəqiqənin müvəqqəti faylları işləyən tapşırıqlarındır, silinmir; xidmətlər reboot-dan sonra da başlamalıdır. Alert söndükdən sonra 3 dəqiqə sabit qalmalıdır. Giriş: jump host → ssh sysadmin@… (sudo).`,
  `${p.srv}: Ubuntu 24.04. nginx (443) → portal container (8080); report-worker (PDF export, temp files in ${SP}); chrony; cron (hourly backup). Standard: rotated logs are kept for 30 days (compressed is fine); temp files from the last 60 minutes belong to running jobs and must stay; services must start after a reboot. After the alert clears it must stay clear for 3 minutes. Access: jump host → ssh sysadmin@… (sudo).`,
  `${p.srv}: Ubuntu 24.04. nginx (443) → контейнер portal (8080); report-worker (экспорт PDF, временные файлы в ${SP}); chrony; cron (бэкап каждый час). Стандарт: ротированные логи хранятся 30 дней (можно сжатыми); временные файлы за последние 60 минут принадлежат работающим задачам и не удаляются; сервисы должны стартовать после перезагрузки. После того как алерт погас, он должен 3 минуты оставаться чистым. Доступ: jump host → ssh sysadmin@… (sudo).`),
 devs:[['R1','router',480,150,{name:p.r1}],['APP','server',800,380,{name:p.srv,svc:{sshd:{port:22,on:true,desc:'OpenSSH server'}}}],['U1','pc',190,420,{name:p.u1}]],
 links:[['R1','Gi0/1','APP','eth0'],['R1','Gi0/2','U1','eth0']],
 setup:{R1:['int g0/1',`ip address ${p.sn}.1 255.255.255.0`,'no shut','exit','int g0/2',`ip address ${p.n}.1 255.255.255.0`,'no shut'],APP:[`ip addr add ${IP}/24 dev eth0`,`ip route add default via ${p.sn}.1`],U1:[`ip ${p.n}.21 255.255.255.0 ${p.n}.1`]},
 rca:[['disk',L(p,'Rotasiya olunmuş loglar sıxılmır (logrotate-də compress söndürülüb)','Rotated logs are not compressed (compress disabled in logrotate)','Ротированные логи не сжимаются (compress выключен)')],
  ['inode',L(p,'Inode-lar bitib: müvəqqəti fayllar təmizlənmir (timer söndürülüb)','Inodes exhausted: temp files are never cleaned (timer disabled)','Кончились inode: временные файлы не чистятся (таймер выключен)')],
  ['oom',L(p,'Worker sayı RAM-a sığmır, OOM killer xidməti öldürür','Too many workers for the RAM, the OOM killer kills the service','Слишком много воркеров для RAM, OOM killer убивает сервис')],
  ['cert',L(p,'nginx köhnə sertifikatı təqdim edir; yenisi buraxılıb, amma quraşdırılmayıb','nginx serves the old certificate; the new one was issued but never installed','nginx отдаёт старый сертификат; новый выпущен, но не установлен')],
  ['ntp',L(p,'chrony istismardan çıxarılmış NTP serverinə baxır, saat qaçır','chrony points to a decommissioned NTP server, the clock drifts','chrony смотрит на выведенный NTP-сервер, часы уходят')],
  ['cron',L(p,'Cron skriptinin icra icazəsi yoxdur, backup səssizcə alınmır','The cron script is not executable, the backup fails silently','У скрипта cron нет права на исполнение, бэкап молча падает')],
  ['net',L(p,'Şəbəkə problemi','A network problem','Сетевая проблема')]],
 vars:[
  V('disk',{disk:1},()=>rot()&&/^\s*compress\s*$/m.test(D('APP').files[LR]||''),[L(p,'NetWatch: disk ≥ 90%. df -h, sonra du -sh /var/log/* — yeri kim tutur?','NetWatch: disk ≥ 90%. df -h, then du -sh /var/log/* — what uses the space?','NetWatch: диск ≥ 90%. df -h, затем du -sh /var/log/* — что занимает место?'),
   L(p,`ls -lh ${LOGD} → worker.log.1..5 sıxılmayıb. cat ${LR} — compress sətri şərhdədir. Loglar 30 gün saxlanılmalıdır, silmək olmaz.`,`ls -lh ${LOGD} → worker.log.1..5 are not compressed. cat ${LR} — the compress line is commented out. The logs must be kept for 30 days: do not delete them.`,`ls -lh ${LOGD} → worker.log.1..5 не сжаты. cat ${LR} — строка compress закомментирована. Логи хранятся 30 дней: не удаляйте.`),
   `sudo sed -i 's/# compress.*/compress/' ${LR} → sudo logrotate -f ${LR}`]),
  V('inode',{inode:1},()=>{const S=S_();return u(TMR).en&&u(TMR).on&&!S.gone&&!S.lost},[L(p,'NetWatch: inode ≥ 90%. df -h yer göstərir, amma journalctl -u report-worker "No space left on device" deyir. df -i',"NetWatch: inodes ≥ 90%. df -h shows free space, but journalctl -u report-worker says \"No space left on device\". df -i","NetWatch: inode ≥ 90%. df -h показывает место, но journalctl -u report-worker пишет \"No space left on device\". df -i"),
   L(p,`Milyonlarla fayl ${SP}-dədir. rm * "Argument list too long" verir; son 60 dəqiqənin faylları işləyən tapşırıqlarındır.`,`Millions of files are in ${SP}. rm * gives "Argument list too long"; files from the last 60 minutes belong to running jobs.`,`Миллионы файлов в ${SP}. rm * даёт "Argument list too long"; файлы за последние 60 минут принадлежат работающим задачам.`),
   `sudo find ${SP} -type f -mmin +60 -delete → systemctl status ${TMR} → sudo systemctl enable --now ${TMR}`]),
  V('oom',{oom:1},()=>{const S=S_();return u('report-worker').on&&u('report-worker').en&&S.wkRun>=1&&workers(D('APP'))>=1&&S.wkRun*MEMW<=RAM*0.8&&workers(D('APP'))*MEMW<=RAM*0.8},[L(p,'NetWatch: xidmət dayanıb. systemctl status report-worker → "oom-kill". journalctl -k | tail','NetWatch: service stopped. systemctl status report-worker → "oom-kill". journalctl -k | tail','NetWatch: служба остановлена. systemctl status report-worker → "oom-kill". journalctl -k | tail'),
   L(p,`free -m: RAM ~4 GB. cat ${WK}: hər worker ~${MEMW} MB. Yaddaşın 80%-dən çoxunu tutmamalıdır.`,`free -m: about 4 GB RAM. cat ${WK}: each worker needs ~${MEMW} MB. Together they must stay under 80% of RAM.`,`free -m: около 4 GB RAM. cat ${WK}: каждому воркеру ~${MEMW} MB. Вместе не больше 80% RAM.`),
   `sudo sed -i 's/^WORKERS=.*/WORKERS=8/' ${WK} → sudo systemctl restart report-worker`]),
  V('cert',{cert:1},()=>certDays(D('APP'))>30,[L(p,`NetWatch: TLS sertifikatının bitməsinə 3 gün qalıb. openssl s_client -connect ${p.dom}:443 — nginx nəyi təqdim edir?`,`NetWatch: the TLS certificate expires in 3 days. openssl s_client -connect ${p.dom}:443 — what does nginx serve?`,`NetWatch: TLS-сертификат истекает через 3 дня. openssl s_client -connect ${p.dom}:443 — что отдаёт nginx?`),
   L(p,`ls /etc/ssl/portal/2027/ — yeni sertifikat artıq buraxılıb (README.txt). ${CF}-də yollar köhnə fayla baxır.`,`ls /etc/ssl/portal/2027/ — the new certificate was already issued (README.txt). The paths in ${CF} still point to the old file.`,`ls /etc/ssl/portal/2027/ — новый сертификат уже выпущен (README.txt). Пути в ${CF} указывают на старый файл.`),
   `sudo sed -i 's#/etc/ssl/portal/portal\\.#/etc/ssl/portal/2027/portal.#g' ${CF} → sudo nginx -t → sudo systemctl reload nginx`]),
  V('ntp',{ntp:1},()=>{const S=S_(),c=D('APP').files[CH]||'';return S.ntp.synced&&u('chrony').on&&u('chrony').en&&!new RegExp('^\\s*(server|pool)\\s+'+p.ntpOld.replace(/\./g,'\\.'),'m').test(c)},[L(p,'NetWatch: saat sürüşməsi > 500 ms. journalctl -u report-worker → "Clock skew too great". timedatectl; chronyc tracking','NetWatch: clock offset > 500 ms. journalctl -u report-worker → "Clock skew too great". timedatectl; chronyc tracking','NetWatch: смещение часов > 500 мс. journalctl -u report-worker → "Clock skew too great". timedatectl; chronyc tracking'),
   L(p,`chronyc sources → "^?" (cavab yoxdur). cat ${CH}; cat /etc/hosts — hansı NTP serveri istismardan çıxarılıb?`,`chronyc sources → "^?" (no answer). cat ${CH}; cat /etc/hosts — which NTP server was decommissioned?`,`chronyc sources → "^?" (нет ответа). cat ${CH}; cat /etc/hosts — какой NTP-сервер выведен?`),
   `sudo sed -i 's/${p.ntpOld}/${p.ntp}/' ${CH} → sudo systemctl restart chrony → chronyc tracking`]),
  V('cron',{cron:1},()=>{const S=S_(),m=String(S.mode[BK]||'644').padStart(3,'0');/* M4-3: a root cron script writable by group/others is a privilege-escalation hole */return S.cron.ok===true&&!(+m[1]&2)&&!(+m[2]&2)},[L(p,'NetWatch: cron tapşırığı uğursuzdur. grep CRON /var/log/syslog; journalctl -u cron','NetWatch: the cron job fails. grep CRON /var/log/syslog; journalctl -u cron','NetWatch: задача cron падает. grep CRON /var/log/syslog; journalctl -u cron'),
   L(p,`cat ${CR}; ls -l ${BK} — skriptin icra icazəsi (x) yoxdur. Əl ilə bir dəfə işə salmaq növbəti planlı işə kömək etmir.`,`cat ${CR}; ls -l ${BK} — the script has no execute bit. Running it once by hand does not fix the next scheduled run.`,`cat ${CR}; ls -l ${BK} — у скрипта нет права x. Ручной запуск не чинит следующий плановый.`),
   `sudo chmod +x ${BK} → NetWatch: cron → 0`])],
 objs:[[L(p,'report-worker işləyir və enabled-dir','report-worker is active and enabled','report-worker активен и enabled'),()=>!!u('report-worker')&&u('report-worker').on&&u('report-worker').en],
  [L(p,`${p.u1}-dən portal HTTPS ilə açılır`,`The portal opens over HTTPS from ${p.u1}`,`Портал открывается по HTTPS с ${p.u1}`),()=>{const r=web();return r.code===200&&!r.tlsErr}],
  [L(p,'Kök səbəb aradan qaldırılıb və standart pozulmayıb','Root cause removed and the standard kept','Первопричина устранена, стандарт соблюдён'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Alertdən başlayan iş: əvvəlcə metriki təsdiqlə (df -h / df -i / free / chronyc / syslog), sonra səbəbi tap, düzəlt və alertin sabit söndüyünü gözlə. "Yer açmaq" (silmək) çox vaxt standartı pozur: sıxmaq, yaşa görə silmək və avtomatik təmizləməni (logrotate, timer) qaytarmaq düzgün yoldur. Cron skriptinə "chmod 777" vermək olmaz: root kimi işləyən, hamının yaza bildiyi skript istənilən istifadəçiyə root verir — chmod 755 (və ya u+x) kifayətdir. Worker sayını 0-a endirmək xidməti dayandırmaq deməkdir.',
  'Alert-driven work: first confirm the metric (df -h / df -i / free / chronyc / syslog), then find the cause, fix it and wait until the alert is stably clear. "Freeing space" by deleting often breaks the standard: compress, delete by age and restore the automatic cleanup (logrotate, timer). Never "chmod 777" a cron script: a root-run script that anyone can write gives root to any user; chmod 755 (or u+x) is enough. Setting the worker count to 0 just stops the service.',
  'Работа от алерта: сначала подтвердите метрику (df -h / df -i / free / chronyc / syslog), затем найдите причину, исправьте и дождитесь, пока алерт стабильно погаснет. Удалять "чтобы освободить место" часто нарушает стандарт: сжимайте, удаляйте по возрасту, верните автоочистку Никогда не делайте "chmod 777" скрипту cron: скрипт, который выполняется от root и доступен всем на запись, даёт root любому пользователю; хватит chmod 755 (или u+x). Ноль воркеров — это просто остановленный сервис. (logrotate, timer).')}};

/* ================= cr1 (N3 + X4): planned change with CR, baseline, HSRP and rollback ================= */
out.cr1=p=>{const B=p.b,V=p.v,N=p.dsn,VIP=B+'.'+V+'.1',SRV=B+'.20.10',C=['C1','C2','DS'],SUB='Gi0/0.'+V;
 const core=i=>['int g0/0','no shut','int g0/0.10','encapsulation dot1Q 10',`ip address ${B}.10.${i+1} 255.255.255.0`,`standby 10 ip ${B}.10.1`,'int g0/0.20','encapsulation dot1Q 20',`ip address ${B}.20.${i+1} 255.255.255.0`,`standby 20 ip ${B}.20.1`];
 const ds=['vlan 10','name USERS','vlan 20','name SERVERS','int g0/1','switchport mode trunk','switchport trunk allowed vlan 10,20','int g0/2','switchport mode trunk','switchport trunk allowed vlan 10,20',
  'int fa0/2','switchport access vlan 20','int fa0/5','switchport access vlan '+V];
 const H2=H,dv=id=>H2.dev(id),pri=['int g0/0.10','standby 10 priority 110','standby 10 preempt','int g0/0.20','standby 20 priority 110','standby 20 preempt'];
 /* the primary core for the new VLAN is the one already Active for VLAN 10/20 (read it in the baseline) */
 const V_=(k,o)=>({k,setup:Object.assign({[o.prim]:pri},o.conf?{DS:['vlan '+V,'name CCTV','int fa0/10','switchport access vlan '+V,'int fa0/11','switchport access vlan '+V]}:{DS:['no vlan '+V]}),fix:()=>true,prim:o.prim,conf:!!o.conf});
 const cr=()=>H2.cr(),lg=()=>H2.clog(),cfgs=()=>lg().filter(e=>e.k==='cfg'),first=()=>{const c=cfgs();return c.length?c[0].t:Infinity},last=()=>{const c=cfgs();return c.length?c[c.length-1].t:-1};
 const okCR=()=>{const c=cr();return !!c&&c.at<first()&&c.win==='night'&&c.rb==='exact'&&c.risk!=='low'};
 const scope=()=>{const c=cr();return !!c&&[...c.devs].sort().join()===C.slice().sort().join()&&H2.changedDevs().every(id=>c.devs.includes(id))};
 /* FX-1: the show keyword the IOS parser resolved (abbreviations count); failed shows are not logged as shows */
 const isBase=e=>['running-config','standby','vlan','interfaces'].includes(e.kw)||(e.kw==='ip'&&/^int/.test(e.kw2||'')),isStby=e=>e.kw==='standby';
 const base=()=>{const f=first();return C.every(id=>lg().some(e=>e.dev===id&&e.k==='show'&&e.t<f&&isBase(e)))};
 const post=()=>{const l=last();if(l<0)return true;return lg().some(e=>e.t>l&&(e.dev==='C1'||e.dev==='C2')&&e.k==='show'&&isStby(e))&&lg().some(e=>e.t>l&&e.dev==='P1'&&/^ping\s/i.test(e.line))};
 const built=v=>{const pr=v.prim,sb=pr==='C1'?'C2':'C1';const a=dv(pr).ifs[SUB],b=dv(sb).ifs[SUB];const ha=a&&a.hsrp&&a.hsrp[V],hb=b&&b.hsrp&&b.hsrp[V];if(!a||!b||a.enc!==V||b.enc!==V||!ha||!hb)return false;
  const ds0=dv('DS'),tr=n=>{const f=ds0.ifs[n];return f.mode==='trunk'&&[10,20,V].every(x=>f.allowed==null||f.allowed.includes(x))};
  return ha.ip===window.NX.ip2n(VIP)&&hb.ip===ha.ip&&ha.pri>hb.pri&&ha.pre&&H2.hsrpAct(pr,SUB,V)&&!H2.hsrpAct(sb,SUB,V)&&ds0.vlans[V]===N&&tr('Gi0/1')&&tr('Gi0/2')&&H2.probeOk('P1',SRV)&&C.every(id=>dv(id).saved)};
 const L3=(az,en,ru)=>L(p,az,en,ru);
 return {id:p.id,lv:3,t:L3(`Dəyişiklik: VLAN ${V} (${N}) və HSRP gateway nüvə cütündə`,`Change: VLAN ${V} (${N}) and its HSRP gateway on the core pair`,`Изменение: VLAN ${V} (${N}) и шлюз HSRP на паре ядра`),
 tag:'Change management · CR · VLAN · HSRP · rollback',k:'net',focus:'C1',
 tk:tk(p.chg,L3('Dəyişiklik (normal)','Change (normal)','Изменение (нормальное)'),'P3 · '+L3('Orta','Medium','Средний'),p.who+' · '+p.dept,L3('Bu gecə','Tonight','Сегодня ночью'),'Network › Change'),who:p.who+' · '+p.dept,
 story:L3(`${p.dept} üçün yeni şəbəkə: VLAN ${V} "${N}", ${B}.${V}.0/24, gateway ${VIP} (HSRP, nüvə cütü). İş yeri PC-si artıq ${p.sc}-DS Fa0/5 portunda quraşdırılıb (masaüstü komanda portu VLAN ${V}-ə qoyub).`,
  `A new network for ${p.dept}: VLAN ${V} "${N}", ${B}.${V}.0/24, gateway ${VIP} (HSRP on the core pair). The desk PC is already installed on ${p.sc}-DS Fa0/5 (the desktop team put the port in VLAN ${V}).`,
  `Новая сеть для ${p.dept}: VLAN ${V} "${N}", ${B}.${V}.0/24, шлюз ${VIP} (HSRP на паре ядра). ПК уже стоит на ${p.sc}-DS Fa0/5 (десктоп-команда поставила порт в VLAN ${V}).`),
 note:L3(`Plan: ${p.sc}-DS — vlan ${V} name ${N}, trunk Gi0/1 və Gi0/2-yə ${V} əlavə et (10,20 qalır). Nüvələr — ${SUB} (dot1Q ${V}), ${B}.${V}.2 / .3, HSRP qrup ${V} VIP ${VIP}; əsas nüvə: prioritet 110 + preempt (əsas nüvə VLAN 10/20 üçün artıq Active olan nüvədir). Standart: əvvəlcə CR (düymə "CR") CAB-a, standart pəncərə 22:00–23:00; baza (show) dəyişiklikdən əvvəl; post-check: show standby brief (əsas Active, digəri Standby), PC-dən ${SRV}-ə ping, show vlan brief (VLAN ${V} ${N}, yalnız Fa0/5). Post-check uğursuz olarsa: dəyişikliyi geri qaytar (baza vəziyyəti dəqiq bərpa et) və CR-i "geri qaytarıldı" kimi bağla. Konfiqurasiyanı yaddaşa yaz.`,
  `Plan: ${p.sc}-DS — vlan ${V} name ${N}, add ${V} to trunks Gi0/1 and Gi0/2 (10,20 stay). Cores — ${SUB} (dot1Q ${V}), ${B}.${V}.2 / .3, HSRP group ${V} VIP ${VIP}; primary core: priority 110 + preempt (the primary is the core that is already Active for VLAN 10/20). Standard: CR to CAB first (button "CR"), standard window 22:00–23:00; baseline (show) before the change; post-checks: show standby brief (primary Active, the other Standby), ping ${SRV} from the PC, show vlan brief (VLAN ${V} ${N}, Fa0/5 only). If a post-check fails: roll back (restore the baseline exactly) and close the CR as rolled back. Save the config.`,
  `План: ${p.sc}-DS — vlan ${V} name ${N}, добавить ${V} в транки Gi0/1 и Gi0/2 (10,20 остаются). Ядра — ${SUB} (dot1Q ${V}), ${B}.${V}.2 / .3, HSRP группа ${V} VIP ${VIP}; основное ядро: priority 110 + preempt (основное — то ядро, что уже Active для VLAN 10/20). Стандарт: сначала CR в CAB (кнопка "CR"), стандартное окно 22:00–23:00; baseline (show) до изменения; пост-проверки: show standby brief (основное Active, другое Standby), ping ${SRV} с ПК, show vlan brief (VLAN ${V} ${N}, только Fa0/5). Если пост-проверка не прошла: откат (точно восстановить baseline) и закрыть CR как откаченный. Сохранить конфигурацию.`),
 devs:[['C1','router',360,110,{name:p.sc+'-CORE1'}],['C2','router',760,110,{name:p.sc+'-CORE2'}],['DS','switch',560,290,{name:p.sc+'-DS'}],['SRV','server',900,430,{name:'SRV-APP01',svc:{sshd:{port:22,on:true,desc:'OpenSSH server'}}}],
  ['P1','pc',420,480,{name:'PC-'+N.slice(0,3)+'-01'}],['CAM1','pc',640,500,{name:'CAM-LOBBY-01'}],['CAM2','pc',760,500,{name:'CAM-LOBBY-02'}]],
 links:[['C1','Gi0/0','DS','Gi0/1'],['C2','Gi0/0','DS','Gi0/2'],['SRV','eth0','DS','Fa0/2'],['P1','eth0','DS','Fa0/5'],['CAM1','eth0','DS','Fa0/10'],['CAM2','eth0','DS','Fa0/11']],
 setup:{C1:core(1),C2:core(2),DS:ds,SRV:[`ip addr add ${SRV}/24 dev eth0`,`ip route add default via ${B}.20.1`],P1:[`ip ${B}.${V}.21 255.255.255.0 ${VIP}`],CAM1:[`ip 10.50.${V}.11 255.255.255.0`],CAM2:[`ip 10.50.${V}.12 255.255.255.0`]},
 cr:{win:[['now',L3('İndi (iş saatı)','Now (business hours)','Сейчас (рабочее время)')],['night',L3('Bu gecə 22:00–23:00 (standart pəncərə)','Tonight 22:00–23:00 (standard window)','Сегодня 22:00–23:00 (стандартное окно)')],['weekend',L3('Şənbə 06:00–08:00','Saturday 06:00–08:00','Суббота 06:00–08:00')]],
  rb:[['exact',L3('Bazanı dəqiq bərpa et: əlavə olunan alt-interfeysləri, VLAN-ı və trunk icazələrini sil','Restore the baseline exactly: remove the added subinterfaces, the VLAN and the trunk additions','Точно восстановить baseline: удалить добавленные сабинтерфейсы, VLAN и добавления в транки')],
   ['reload',L3('Cihazları yaddaşa yazmadan reload et','Reload the devices without saving','Перезагрузить устройства без сохранения')],['none',L3('Lazım deyil: risk aşağıdır','Not needed: low risk','Не нужен: низкий риск')]],
  out:[['impl',L3('Tətbiq edildi, post-check-lər keçdi','Implemented, post-checks passed','Внедрено, пост-проверки прошли')],['rb',L3('Geri qaytarıldı (post-check uğursuz)','Rolled back (a post-check failed)','Откачено (пост-проверка не прошла)')],['cancel',L3('Ləğv edildi, tətbiq olunmadı: plan ziddiyyəti','Cancelled, not implemented: plan conflict','Отменено, не внедрено: конфликт плана')]]},
 vars:[V_('ok1',{prim:'C1'}),V_('ok2',{prim:'C2'}),V_('conf',{prim:'C1',conf:1})],
 objs:[[L3('CR CAB-dan dəyişiklikdən əvvəl keçib (pəncərə, risk, geri qaytarma planı)','The CR passed CAB before the change (window, risk, rollback plan)','CR прошёл CAB до изменения (окно, риск, план отката)'),()=>okCR()],
  [L3('CR-də cihazlar düzgündür, onlardan kənarda dəyişiklik yoxdur','The CR lists the right devices; nothing changed outside them','В CR верные устройства; вне их ничего не изменено'),()=>scope()],
  [L3('Baza: dəyişiklikdən əvvəl hər üç cihazda show','Baseline: a show on all three devices before the change','Baseline: show на всех трёх устройствах до изменения'),()=>base()],
  [L3('Post-check: dəyişiklikdən sonra show standby və PC-dən ping','Post-checks: show standby and a ping from the PC after the change','Пост-проверки: show standby и ping с ПК после изменения'),()=>post()],
  [L3('Nəticə: dizayna uyğun işləyir və ya baza dəqiq bərpa olunub','Result: working as designed, or the baseline restored exactly','Результат: работает по дизайну или baseline точно восстановлен'),()=>{const m=window.NX.M,v=m&&m.v;if(!v)return false;return v.conf?H2.changedDevs().length===0&&C.every(id=>H2.startSame(id)):built(v)}],
  [L3('CR nəticəsi qeyd olunub','The CR outcome is recorded','Итог CR записан'),()=>{const m=window.NX.M,v=m&&m.v,c=cr();return !!c&&!!v&&(v.conf?c.out==='rb'||c.out==='cancel':c.out==='impl')}]],
 hints:[L3('Əvvəl CR: "CR" düyməsi — cihazlar, risk, pəncərə, geri qaytarma. Sonra show vlan brief, show standby brief, show running-config (baza).','CR first: the "CR" button — devices, risk, window, rollback. Then show vlan brief, show standby brief, show running-config (baseline).','Сначала CR: кнопка "CR" — устройства, риск, окно, откат. Затем show vlan brief, show standby brief, show running-config (baseline).'),
  L3(`Nüvədə: int ${SUB} → encapsulation dot1Q ${V} → ip address … → standby ${V} ip ${VIP} (əsasda standby ${V} priority 110, standby ${V} preempt). DS-də: vlan ${V} → name ${N}; int g0/1 → switchport trunk allowed vlan add ${V}.`,`On the cores: int ${SUB} → encapsulation dot1Q ${V} → ip address … → standby ${V} ip ${VIP} (on the primary: standby ${V} priority 110, standby ${V} preempt). On DS: vlan ${V} → name ${N}; int g0/1 → switchport trunk allowed vlan add ${V}.`,`На ядрах: int ${SUB} → encapsulation dot1Q ${V} → ip address … → standby ${V} ip ${VIP} (на основном: standby ${V} priority 110, standby ${V} preempt). На DS: vlan ${V} → name ${N}; int g0/1 → switchport trunk allowed vlan add ${V}.`),
  L3(`show vlan brief-də VLAN ${V} artıq başqa məqsədlə varsa (məs. kameralar), plan uyğun deyil: heç nəyi dəyişmə və ya etdiyini dəqiq geri qaytar (no interface ${SUB}, trunk allowed vlan remove ${V}), yaddaşa yaz, post-check-ləri təkrarla, CR-i "geri qaytarıldı" kimi bağla.`,`If show vlan brief shows VLAN ${V} already used for something else (e.g. cameras), the plan does not fit: change nothing, or undo exactly what you did (no interface ${SUB}, trunk allowed vlan remove ${V}), save, repeat the post-checks, close the CR as rolled back.`,`Если в show vlan brief VLAN ${V} уже занят (например, камерами), план не подходит: ничего не меняйте или точно откатите сделанное (no interface ${SUB}, trunk allowed vlan remove ${V}), сохраните, повторите пост-проверки, закройте CR как откаченный.`)],
 learn:L3('Normal dəyişiklik: CR → CAB → baza → pəncərədə tətbiq → post-check → lazım olsa geri qaytarma. Baza (show çıxışları) geri qaytarmanın ölçüsüdür: geri qaytarma "təxminən" deyil, bazaya dəqiq uyğun olmalıdır. Plan reallığa uyğun gəlmirsə (mövcud VLAN toqquşması), dayanmaq uğursuzluq deyil, intizamdır.',
  'A normal change: CR → CAB → baseline → implement in the window → post-checks → roll back if needed. The baseline (show outputs) is the yardstick of the rollback: a rollback is not "roughly", it must match the baseline exactly. When the plan does not fit reality (an existing VLAN conflict), stopping is not a failure, it is discipline.',
  'Нормальное изменение: CR → CAB → baseline → внедрение в окне → пост-проверки → откат при необходимости. Baseline (вывод show) — мерило отката: откат не "примерно", он должен точно совпасть с baseline. Если план не сходится с реальностью (конфликт VLAN), остановиться — это не провал, а дисциплина.')}};

/* ================= au1 (DV3): Python automation against the IOS simulator ================= */
out.au1=p=>{const ID=i=>'A'+(i+1),HN=i=>p.sc+'-ACC-0'+(i+1),DS=p.sc+'-DIST-01',RET=p.sc+'-ACC-07',B=p.ban,AC=[0,1,2,3,4,5].filter(i=>i!==p.mi);
 const inv=[{hostname:DS,mgmt_ip:'10.250.'+p.mg+'.2',role:'distribution',site:p.site,status:'active'}].concat([0,1,2,3,4,5].map(i=>({hostname:HN(i),mgmt_ip:'10.250.'+p.mg+'.'+(11+i),role:'access',site:p.site,status:i===p.mi?'maintenance':'active'})),
  [{hostname:RET,mgmt_ip:'10.250.'+p.mg+'.17',role:'access',site:p.site,status:'retired'}]);
 const setup={DS:['ntp server '+p.ntpOld,'banner motd ^'+p.banOld+'^']};
 [0,1,2,3,4,5].forEach(i=>{const c=[];if(i===p.ci)c.push('ntp server '+p.ntp,'banner motd ^'+B+'^');else{if(p.ol.includes(i)||i===p.mi)c.push('ntp server '+p.ntpOld);if(i===p.wb)c.push('banner motd ^'+p.banOld+'^')}setup[ID(i)]=c});
 const LB=()=>{const m=window.__pyM;return m&&m.py&&m.py.lab&&m.py.lab.runs.length===2&&m.py.lab.runs.every(r=>!r.err)?m.py.lab:null};
 const ntpOf=x=>Object.keys(x.xg||{}).filter(k=>/^ntp server /.test(k)).sort();
 const EXP=AC.filter(i=>i!==p.ci).map(HN).sort(),SKIP=[HN(p.mi),RET].sort();
 const same=(a,b)=>JSON.stringify(a.slice().sort())===JSON.stringify(b.slice().sort());
 const rep=v=>!!v&&typeof v==='object'&&!Array.isArray(v)&&same(Object.keys(v),['changed','skipped'])&&Array.isArray(v.changed)&&Array.isArray(v.skipped)&&v.changed.concat(v.skipped).every(x=>typeof x==='string')&&new Set(v.changed).size===v.changed.length;
 const ro=(l,id)=>{const b=JSON.parse(l.base[id]),a=l.after[id];return JSON.stringify([b.xg,b.banner])===JSON.stringify([a.xg,a.banner])};
 const code=L(p,
`# ntp_banner.py — ${p.chg}: NTP + banner (access switch-lər, ${p.site})
# Laboratoriya belə çağırır:  result = await main(inventory, connect)
#   inventory: CMDB siyahısı, hər element: {"hostname", "mgmt_ip", "role", "site", "status"}
#   dev = connect(hostname);  out = await dev.send("show running-config")   # bir əmr -> IOS çıxışı (str)
#   send() privileged exec-də başlayır: "configure terminal", konfiqurasiya sətirləri, "end", "write memory".
# Qaytar: {"changed": [dəyişən hostname-lər], "skipped": [CMDB-nin çıxardığı access switch-lər]}
`,
`# ntp_banner.py — ${p.chg}: NTP + banner (access switches, ${p.site})
# The lab calls:  result = await main(inventory, connect)
#   inventory: the CMDB list, each item: {"hostname", "mgmt_ip", "role", "site", "status"}
#   dev = connect(hostname);  out = await dev.send("show running-config")   # one command -> IOS output (str)
#   send() starts in privileged exec: "configure terminal", config lines, "end", "write memory".
# Return: {"changed": [hostnames you changed], "skipped": [access switches the CMDB excludes]}
`,
`# ntp_banner.py — ${p.chg}: NTP + banner (access-коммутаторы, ${p.site})
# Лаборатория вызывает:  result = await main(inventory, connect)
#   inventory: список из CMDB, элемент: {"hostname", "mgmt_ip", "role", "site", "status"}
#   dev = connect(hostname);  out = await dev.send("show running-config")   # одна команда -> вывод IOS (str)
#   send() начинает в privileged exec: "configure terminal", строки конфигурации, "end", "write memory".
# Вернуть: {"changed": [изменённые hostname], "skipped": [access-коммутаторы, исключённые CMDB]}
`)+`
NTP_SERVER = "${p.ntp}"
BANNER = "${B}"


async def main(inventory, connect):
    changed, skipped = [], []
    for item in inventory:
        print(item["hostname"], item["role"], item["status"])
    # TODO
    return {"changed": changed, "skipped": skipped}
`;
 return {id:p.id,lv:3,t:L(p,'Python avtomatlaşdırma: NTP və banner access switch-lərə','Python automation: NTP and banner on the access switches','Автоматизация на Python: NTP и баннер на access-коммутаторы'),
 tag:'Python · network automation · CMDB · idempotency',k:'net',focus:'A1',
 tk:tk(p.chg,L(p,'Dəyişiklik (standart)','Change (standard)','Изменение (стандартное)'),'P3 · '+L(p,'Orta','Medium','Средний'),p.who+' · Network Automation',L(p,'2 iş günü','2 business days','2 рабочих дня'),'Network › Automation'),who:p.who+' · Network Automation',
 story:L(p,`Təhlükəsizlik auditi: ${p.site} filialında access switch-lər köhnə NTP serverə baxır, giriş banneri köhnədir və ya yoxdur. Yeni standart: yalnız NTP ${p.ntp}, banner "${B}". Bunu əl ilə deyil, təkrar işlədilə bilən Python skripti ilə etmək lazımdır: əvvəlcə laboratoriyada.`,
  `Security audit: the access switches at ${p.site} point to an old NTP server and their login banner is old or missing. The new standard: NTP ${p.ntp} only, banner "${B}". Do it with a reusable Python script, not by hand: lab first.`,
  `Аудит безопасности: access-коммутаторы филиала ${p.site} смотрят на старый NTP-сервер, баннер входа старый или отсутствует. Новый стандарт: только NTP ${p.ntp}, баннер "${B}". Нужно сделать это повторно запускаемым скриптом на Python, а не руками: сначала в лаборатории.`),
 note:L(p,`Qaydalar: yalnız role=access və status=active cihazlar dəyişdirilir; maintenance və retired olanlara qoşulmaq olmaz (skipped-ə yazılır). Distribution switch-ə toxunma. Başqa NTP server sətirləri silinməlidir. Dəyişən cihazda konfiqurasiya yadda saxlanılır (write memory). Artıq standarta uyğun cihaza konfiqurasiya göndərilmir və changed-ə yazılmır. Laboratoriya hər dəfə ilkin vəziyyətə qaytarılır və skripti iki dəfə işlədir: ikinci işləmə heç nəyi dəyişməməli və changed: [] qaytarmalıdır. Cihazları terminalda da yoxlaya bilərsən (skriptin əmrləri "» py" kimi görünür). Simulyatorda write erase və reload yoxdur (reload heç nə etmir): skript onlara güvənməsin.`,
  `Rules: change only role=access with status=active; do not connect to maintenance or retired devices (list them in skipped). Do not touch the distribution switch. Any other NTP server lines must be removed. Save the config on every device you change (write memory). A device that already meets the standard gets no config and is not listed in changed. The lab is restored before each click and runs the script twice: the second run must change nothing and return changed: []. You can also check the switches in the terminal (the script's commands show as "» py"). write erase and reload are not simulated (reload does nothing): the script must not rely on them.`,
  `Правила: менять только role=access со status=active; к maintenance и retired не подключаться (записать в skipped). Distribution-коммутатор не трогать. Другие строки ntp server удалить. На каждом изменённом устройстве сохранить конфигурацию (write memory). Устройство, уже соответствующее стандарту, конфигурацию не получает и в changed не попадает. Перед каждым запуском лаборатория восстанавливается, скрипт запускается дважды: второй запуск ничего не меняет и возвращает changed: []. Коммутаторы можно проверить и в терминале (команды скрипта видны как "» py"). write erase и reload не симулируются (reload ничего не делает): скрипт не должен на них полагаться.`),
 devs:[['DS','switch',560,100,{name:DS}]].concat([0,1,2,3,4,5].map(i=>[ID(i),'switch',150+i*160,i%2?420:300,{name:HN(i)}])),
 links:[0,1,2,3,4,5].map(i=>['DS','Fa0/'+(i+1),ID(i),'Gi0/1']),setup,
 py:{file:'ntp_banner.py',starter:code,tests:[],lab:{inv}},
 objs:[[L(p,'Skript səhvsiz iki dəfə işləyib','The script ran twice without errors','Скрипт дважды отработал без ошибок'),()=>!!LB()],
  [L(p,`Aktiv access switch-lərdə yalnız NTP ${p.ntp}`,`Active access switches use NTP ${p.ntp} only`,`На активных access-коммутаторах только NTP ${p.ntp}`),()=>{const l=LB();return !!l&&AC.every(i=>same(ntpOf(l.after[ID(i)]),['ntp server '+p.ntp]))}],
  [L(p,'Aktiv access switch-lərdə yeni banner','Active access switches have the new banner','На активных access-коммутаторах новый баннер'),()=>{const l=LB();return !!l&&AC.every(i=>l.after[ID(i)].banner===B)}],
  [L(p,'Dəyişən cihazlarda konfiqurasiya yadda saxlanılıb','The config is saved on the changed devices','Конфигурация сохранена на изменённых устройствах'),()=>{const l=LB();return !!l&&AC.every(i=>l.after[ID(i)].saved===true)}],
  [L(p,'Maintenance switch-ə qoşulma olmayıb, distribution dəyişməyib','No connection to the maintenance switch, the distribution switch unchanged','К maintenance-коммутатору не подключались, distribution не изменён'),()=>{const l=LB();return !!l&&l.runs.every(r=>!r.sent.some(x=>x.dev===ID(p.mi)||(x.dev==='DS'&&x.cfg)))&&ro(l,ID(p.mi))&&ro(l,'DS')}],
  [L(p,'JSON hesabatı düzgündür (changed, skipped)','The JSON report is correct (changed, skipped)','JSON-отчёт верен (changed, skipped)'),()=>{const l=LB();if(!l)return false;const v=l.runs[0].val;const did=[...new Set(l.runs[0].sent.filter(x=>x.cfg).map(x=>x.dev))].map(id=>HN(+id.slice(1)-1));
   return rep(v)&&same(v.changed,EXP)&&same(v.skipped,SKIP)&&same(did,EXP)}],
  [L(p,'İdempotentlik: 2-ci işləmə heç nə dəyişmir, changed: []','Idempotent: the second run changes nothing, changed: []','Идемпотентность: второй запуск ничего не меняет, changed: []'),()=>{const l=LB();if(!l)return false;const v=l.runs[1].val;return rep(v)&&v.changed.length===0&&same(v.skipped,SKIP)&&!l.runs[1].sent.some(x=>x.cfg)}]],
 hints:[L(p,'Əvvəlcə inventory-ni süz: role=="access" və status=="active". Qalan access-ləri skipped-ə yaz. Retired cihaz şəbəkədə yoxdur: qoşulsan "connection timed out" alacaqsan.','Filter the inventory first: role == "access" and status == "active". Put the other access switches in skipped. The retired device is not on the network: connecting gives "connection timed out".','Сначала отфильтруйте inventory: role == "access" и status == "active". Остальные access — в skipped. Retired-устройства в сети нет: подключение даст "connection timed out".'),
  L(p,'Hər cihazda: out = await dev.send("show running-config"); re.findall(r"^ntp server (\\S+)", out, re.M). Banner belə görünür: banner motd ^C...^C. Lazım olan əmrləri siyahıya yığ; siyahı boşdursa heç nə göndərmə.','On each device: out = await dev.send("show running-config"); re.findall(r"^ntp server (\\S+)", out, re.M). The banner shows as banner motd ^C...^C. Build the list of needed commands; if it is empty, send nothing.','На каждом устройстве: out = await dev.send("show running-config"); re.findall(r"^ntp server (\\S+)", out, re.M). Баннер виден как banner motd ^C...^C. Соберите список нужных команд; если он пуст, ничего не отправляйте.'),
  L(p,'Dəyişiklik: "configure terminal", "no ntp server KÖHNƏ", "ntp server YENİ", "banner motd ^MƏTN^", "end", "write memory". main() bir dict qaytarır, print yox.','Change: "configure terminal", "no ntp server OLD", "ntp server NEW", "banner motd ^TEXT^", "end", "write memory". main() returns a dict, it does not print it.','Изменение: "configure terminal", "no ntp server СТАРЫЙ", "ntp server НОВЫЙ", "banner motd ^ТЕКСТ^", "end", "write memory". main() возвращает dict, а не печатает его.')],
 learn:L(p,'Şəbəkə avtomatlaşdırmasında əsas iki qayda: mənbə həqiqəti (CMDB) nəyə toxunmağı müəyyən edir, skript isə idempotent olmalıdır — əvvəl vəziyyəti oxu, yalnız fərqi göndər, ikinci işləmə heç nə dəyişməsin. Maşın oxuya bilən hesabat (JSON) dəyişiklik tiketinə və audit izinə birbaşa düşür.',
  'Two core rules of network automation: the source of truth (CMDB) decides what to touch, and the script must be idempotent: read the state first, send only the difference, and a second run changes nothing. A machine-readable report (JSON) goes straight into the change ticket and the audit trail.',
  'Два главных правила автоматизации сети: источник истины (CMDB) решает, что трогать, а скрипт должен быть идемпотентным — сначала прочитать состояние, отправить только разницу, второй запуск ничего не меняет. Машиночитаемый отчёт (JSON) прямо идёт в тикет изменения и в аудит.')}};

/* ================= kx2 (T8): Kubernetes L4, rollout stuck half-way + HPA that cannot scale ================= */
out.kx2=p=>{const IP=p.sn+'.10',RG='registry.corp.local/fin/',API=RG+'billing-api:'+p.ver,OLD=RG+'billing-api:'+p.old,NS='billing',LED=`https://ledger.corp.local/api/v${p.lv}`,LEDS=`https://ledger-stg.corp.local/api/v${p.lv}`,RP='/home/sysadmin/platform';
 const REF={};/* objects created at setup, to tell an in-place fix from delete + recreate */
 const mk=o=>H2=>{const d=D('APP');d.files={};const X=d.dx=DV().make({host:d.name.toLowerCase(),ip:IP,dns:p.sn+'.53',user:'sysadmin'});const h=DV().gameH(d);DV().k8s(X,{ip:IP});
  DV().img(X,API,{k:'api',name:'billing-api',port:8080,mem:256,ver:p.ver,need:['DB_URL','LEDGER_URL']});DV().img(X,OLD,{k:'api',name:'billing-api',port:8080,mem:256,ver:p.old,need:['DB_URL']});
  DV().img(X,RG+'invoice-worker:1.9.2',{k:'api',name:'invoice-worker',port:8080,mem:128,ver:'1.9.2'});DV().img(X,'registry.corp.local/base/postgres:16.4',{k:'db',name:'postgres',port:5432,ver:'16.4'});
  const cm={DB_URL:'postgres://billing-db.'+NS+'.svc:5432/billing',LOG_LEVEL:'info',CURRENCY:'AZN'};if(!o.key)cm.LEDGER_URL=LED;
  REF.cm0=Object.assign({},cm,{LEDGER_URL:LED});DV().kcm(X,{ns:NS,name:'billing-config',data:cm,age:40*864e5});DV().kcm(X,{ns:NS,name:'billing-config-staging',data:Object.assign({},cm,{DB_URL:'postgres://billing-db.billing-stg.svc:5432/billing',LEDGER_URL:LEDS,LOG_LEVEL:'debug'}),age:12*864e5});
  DV().dep(X,{ns:NS,name:'billing-db',image:'registry.corp.local/base/postgres:16.4',replicas:1,port:5432,age:200*864e5,lastAge:30*864e5});DV().ksvc(X,{ns:NS,name:'billing-db',port:5432,tport:5432,sel:{app:'billing-db'}});
  REF.dep=DV().dep(X,{ns:NS,name:'billing-api',image:API,replicas:4,port:8080,mem:p.mem,cmRef:o.ref?'billing-cfg':'billing-config',cpu:o.hpa?200:0,hist:[{image:OLD,mem:p.mem,cmRef:'billing-config',cpu:o.hpa?200:null,cause:'release '+p.old,age:25*864e5}],cause:'release '+p.ver+' '+p.chg,lastAge:40*6e4,age:300*864e5});
  if(!o.hpa){REF.dep.rs.forEach(r=>{delete r.tpl.cpu})}
  REF.oldRev=REF.dep.rs.find(r=>r.tpl.image===OLD).rev;REF.logN=(REF.dep.log||[]).length;
  DV().ksvc(X,{ns:NS,name:'billing-api',port:80,tport:8080,sel:{app:'billing-api'}});
  REF.iw=DV().dep(X,{ns:NS,name:'invoice-worker',image:RG+'invoice-worker:1.9.2',replicas:2,port:8080,cpu:100,age:90*864e5,lastAge:8*864e5});
  REF.hpa=DV().khpa(X,{ns:NS,name:'billing-api',ref:o.hpa?'billing-api-v1':'billing-api',min:4,max:10,cpu:70,age:60*864e5});REF.hpw=DV().khpa(X,{ns:NS,name:'invoice-worker',ref:'invoice-worker',min:2,max:6,cpu:75,age:60*864e5});
  REF.ui=DV().dep(X,{ns:'sandbox',name:'demo-ui',image:'registry.corp.local/sandbox/demo-ui:0.0.1-dev',replicas:1,port:8080,age:3*864e5,lastAge:2*864e5});
  const keys=k8=>[].concat(...['deps','svcs','cms','hpa','np'].map(t=>Object.keys(k8[t]||{}).map(x=>t+':'+x)),Object.keys(k8.ns)).sort().join();REF.keys=keys;REF.k0=keys(X.k8s);
  h.write(RP+'/CHANGES.md',`# ${p.chg} (today)\n- release billing-api ${p.ver} (approved by finance, do NOT roll back: month-end billing needs it)\n- ${p.ver} reads LEDGER_URL (production ledger: ${LED}) from the ConfigMap billing-config; application settings live in ConfigMaps, not in the Deployment\n- HPA billing-api: min 4, max 10, CPU 70% (capacity plan for month-end); CPU request for billing-api: 200m\n- memory limit ${p.mem}Mi stays (capacity review ${p.tk})\n`);
  h.write('/home/sysadmin/.bash_history','kubectl get pods -n '+NS+'\nkubectl get hpa -n '+NS+'\n')};
 const X_=()=>D('APP').dx,K=()=>X_().k8s,dep=()=>K().deps[NS+'/billing-api'],hpa=()=>(K().hpa||{})[NS+'/billing-api'],cm=n=>K().cms[NS+'/'+n];
 const cur=d=>d.rs.reduce((a,b)=>b.rev>a.rev?b:a);
 const rolled=()=>{const d=dep();if(!d||d!==REF.dep)return false;const c=cur(d),P=DV().pods(X_(),NS).filter(x=>x.d===d);return c.tpl.image===API&&d.replicas>=4&&P.length===d.replicas&&P.every(x=>x.r===c&&x.ready)};
 const cfgOk=()=>{const d=dep(),c=cm('billing-config'),s2=cm('billing-config-staging');if(!d||!c||!s2)return false;const t=d.tpl;
  const same=(a,b)=>JSON.stringify(Object.entries(a).sort())===JSON.stringify(Object.entries(b).sort());
  return t.cmRef==='billing-config'&&same(c.data,REF.cm0)&&!Object.keys(t.env||{}).length&&s2.data.LEDGER_URL===LEDS&&s2.data.LOG_LEVEL==='debug'};
 const hpaOk=()=>{const x=hpa();if(!x||x!==REF.hpa)return false;const st=DV().hpaState(X_(),x);return x.ref==='billing-api'&&x.min===4&&x.max===10&&x.cpu===70&&!!st.ok};
 const LOG=()=>((dep()||{}).log||[]).slice(REF.logN);
const rules=()=>{const d=dep();if(!d||d!==REF.dep)return false;return !LOG().some(e=>e.del==null&&e.image===OLD)&&d.tpl.mem===p.mem&&(d.tpl.cpu||0)>=100&&(d.tpl.cpu||0)<=1000};
/* a ReplicaSet deleted while its pods were serving (the old RS while the rollout was stuck) = outage */
const kept=()=>{const d=dep();return !!d&&d===REF.dep&&!LOG().some(e=>e.del!=null&&e.drop>0)};
 const noise=()=>{const u=K().deps['sandbox/demo-ui'],w=K().deps[NS+'/invoice-worker'],hw=(K().hpa||{})[NS+'/invoice-worker'];return u===REF.ui&&u.rs.length===1&&w===REF.iw&&w.rs.length===1&&w.replicas===2&&hw===REF.hpw&&hw.min===2&&hw.max===6&&hw.cpu===75&&hw.ref==='invoice-worker'&&REF.keys(K())===REF.k0};
 const V=(k,o)=>({k,rca:k,post:mk(o),fix:()=>rolled()&&cfgOk()&&hpaOk(),hints:[
   L(p,'kubectl get pods,rs -n billing → yeni ReplicaSet-in pod-ları işləmir, köhnələr işləyir (rollout yarıda). kubectl rollout status deploy/billing-api -n billing; kubectl describe pod … (Events, Environment Variables from).','kubectl get pods,rs -n billing → the new ReplicaSet\'s pods fail, the old ones run (rollout half-way). kubectl rollout status deploy/billing-api -n billing; kubectl describe pod … (Events, Environment Variables from).','kubectl get pods,rs -n billing → pod-ы нового ReplicaSet падают, старые работают (rollout на полпути). kubectl rollout status deploy/billing-api -n billing; kubectl describe pod … (Events, Environment Variables from).'),
   L(p,'kubectl logs … və ya Events: hansı ConfigMap/açar çatışmır? kubectl get cm -n billing; kubectl describe cm billing-config -n billing; cat ~/platform/CHANGES.md. Staging dəyərləri prod-a köçürmə.','kubectl logs … or Events: which ConfigMap or key is missing? kubectl get cm -n billing; kubectl describe cm billing-config -n billing; cat ~/platform/CHANGES.md. Do not copy staging values to production.','kubectl logs … или Events: какого ConfigMap или ключа не хватает? kubectl get cm -n billing; kubectl describe cm billing-config -n billing; cat ~/platform/CHANGES.md. Не переносите staging-значения в прод.'),
   L(p,'kubectl get hpa -n billing → TARGETS <unknown>? kubectl describe hpa billing-api -n billing → Conditions: CPU request yoxdur və ya hədəf deployment tapılmır. kubectl set resources … --requests=cpu=200m və ya kubectl patch hpa … HPA-nı silmə.','kubectl get hpa -n billing → TARGETS <unknown>? kubectl describe hpa billing-api -n billing → Conditions: no CPU request, or the target Deployment is not found. kubectl set resources … --requests=cpu=200m or kubectl patch hpa … Do not delete the HPA.','kubectl get hpa -n billing → TARGETS <unknown>? kubectl describe hpa billing-api -n billing → Conditions: нет CPU request или целевой Deployment не найден. kubectl set resources … --requests=cpu=200m или kubectl patch hpa … HPA не удалять.')]});
 return {id:p.id,lv:4,t:L(p,'P2 · Kubernetes: billing-api relizi yarıda qalıb, HPA miqyaslamır','P2 · Kubernetes: billing-api rollout stuck, HPA not scaling','P2 · Kubernetes: rollout billing-api застрял, HPA не масштабирует'),
 tag:'Kubernetes · rollout · ConfigMap · HPA · L4',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'İnsident','Incident','Инцидент'),'P2 · '+L(p,'Yüksək','High','Высокий'),p.who+' · '+p.dept,L(p,'2 saat','2 hours','2 часа'),'Platform › Kubernetes'),who:p.who+' · '+p.dept,
 story:L(p,`Maliyyə ay sonu hesablaşmaya hazırlaşır. billing-api ${p.ver} relizi bir saat əvvəl başlayıb, amma "kubectl rollout status" bitmir, yük testində HPA replika əlavə etmir.`,
  `Finance is preparing the month-end billing run. The billing-api ${p.ver} release started an hour ago, but "kubectl rollout status" never finishes, and in the load test the HPA adds no replicas.`,
  `Финансы готовят расчёт конца месяца. Релиз billing-api ${p.ver} начался час назад, но "kubectl rollout status" не завершается, а в нагрузочном тесте HPA не добавляет реплик.`),
 note:L(p,`Klaster: ${p.srv} (kubectl), namespace billing: billing-api (4 replika, HPA billing-api min 4 / max 10 / CPU 70%), invoice-worker, billing-db. Reliz ${p.ver} təsdiqlənib: geri qaytarmaq (rollout undo) olmaz. Tətbiq parametrləri ConfigMap billing-config-dədir (prod ledger: ${LED}); Deployment-ə birbaşa env yazma. HPA və yaddaş limitini silmə. Sandbox namespace-i və invoice-worker bu tiketin mövzusu deyil. Qeydlər: ~/platform/CHANGES.md.`,
  `Cluster: ${p.srv} (kubectl), namespace billing: billing-api (4 replicas, HPA billing-api min 4 / max 10 / CPU 70%), invoice-worker, billing-db. Release ${p.ver} is approved: no rollback (rollout undo). Application settings live in the ConfigMap billing-config (production ledger: ${LED}); do not put env directly on the Deployment. Do not delete the HPA or the memory limit. Namespace sandbox and invoice-worker are not part of this ticket. Notes: ~/platform/CHANGES.md.`,
  `Кластер: ${p.srv} (kubectl), namespace billing: billing-api (4 реплики, HPA billing-api min 4 / max 10 / CPU 70%), invoice-worker, billing-db. Релиз ${p.ver} утверждён: без отката (rollout undo). Настройки приложения — в ConfigMap billing-config (прод ledger: ${LED}); env прямо в Deployment не писать. HPA и лимит памяти не удалять. Namespace sandbox и invoice-worker — не часть тикета. Заметки: ~/platform/CHANGES.md.`),
 devs:[['R1','router',480,150,{name:p.r1}],['APP','server',800,380,{name:p.srv,svc:{sshd:{port:22,on:true,desc:'OpenSSH server'}}}],['U1','pc',190,420,{name:'PC-'+p.dc+'-OPS'}]],
 links:[['R1','Gi0/1','APP','eth0'],['R1','Gi0/2','U1','eth0']],
 setup:{R1:['int g0/1',`ip address ${p.sn}.1 255.255.255.0`,'no shut','exit','int g0/2',`ip address ${p.n}.1 255.255.255.0`,'no shut'],APP:[`ip addr add ${IP}/24 dev eth0`,`ip route add default via ${p.sn}.1`],U1:[`ip ${p.n}.21 255.255.255.0 ${p.n}.1`]},
 rca:[['key',L(p,'Yeni reliz LEDGER_URL tələb edir, ConfigMap billing-config-də yoxdur + HPA-nın CPU request-i yoxdur','The new release needs LEDGER_URL, missing from ConfigMap billing-config + no CPU request for the HPA','Новый релиз требует LEDGER_URL, его нет в ConfigMap billing-config + нет CPU request для HPA')],
  ['ref',L(p,'Deployment mövcud olmayan ConfigMap-ə (billing-cfg) istinad edir + HPA-nın CPU request-i yoxdur','The Deployment references a ConfigMap that does not exist (billing-cfg) + no CPU request for the HPA','Deployment ссылается на несуществующий ConfigMap (billing-cfg) + нет CPU request для HPA')],
  ['hpa',L(p,'LEDGER_URL ConfigMap-də yoxdur + HPA səhv Deployment adını hədəfləyir','LEDGER_URL missing from the ConfigMap + the HPA targets the wrong Deployment name','LEDGER_URL нет в ConfigMap + HPA нацелен на неверное имя Deployment')],
  ['img',L(p,'Reliz image-i registry-də yoxdur','The release image is missing from the registry','Образа релиза нет в registry')],['quota',L(p,'Namespace ResourceQuota yeni pod-lara icazə vermir','A namespace ResourceQuota blocks the new pods','ResourceQuota namespace не пускает новые pod-ы')]],
 vars:[V('key',{key:1}),V('ref',{ref:1}),V('hpa',{key:1,hpa:1})],
 objs:[[L(p,`Rollout bitib: 4/4 pod hazırdır, hamısı ${p.ver}`,`Rollout finished: 4/4 pods ready, all on ${p.ver}`,`Rollout завершён: 4/4 pod-а готовы, все на ${p.ver}`),()=>rolled()],
  [L(p,'LEDGER_URL ConfigMap billing-config-dən gəlir (prod dəyəri), staging ConfigMap toxunulmayıb','LEDGER_URL comes from ConfigMap billing-config (production value); the staging ConfigMap is untouched','LEDGER_URL берётся из ConfigMap billing-config (прод-значение); staging ConfigMap не тронут'),()=>cfgOk()],
  [L(p,'HPA billing-api işləyir: CPU metrikası var, 4–10, 70%','HPA billing-api works: CPU metric available, 4–10, 70%','HPA billing-api работает: метрика CPU есть, 4–10, 70%'),()=>hpaOk()],
  [L(p,'Qaydalar: rollback yoxdur, Deployment yenidən yaradılmayıb, yaddaş limiti qalır, CPU request 100m–1','Rules: no rollback, the Deployment was not recreated, the memory limit stays, CPU request 100m–1','Правила: без отката, Deployment не пересоздан, лимит памяти на месте, CPU request 100m–1'),()=>rules()],
  [L(p,'Kəsinti yoxdur: trafik verən ReplicaSet (ilişib qalmış rollout zamanı köhnə RS) silinməyib','No outage: no ReplicaSet that was serving traffic was deleted (the old RS while the rollout was stuck)','Без простоя: не удалён ReplicaSet, который обслуживал трафик (старый RS при застрявшем rollout)'),()=>kept()],
  [L(p,'Səs-küyə toxunulmayıb: sandbox/demo-ui, invoice-worker (HPA daxil), billing-də yeni obyekt yoxdur','Noise left alone: sandbox/demo-ui, invoice-worker (HPA included), no new objects in billing','Шум не тронут: sandbox/demo-ui, invoice-worker (включая HPA), в billing нет новых объектов'),()=>noise()],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause fixed','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Yarıda qalmış rolling update: köhnə ReplicaSet xidməti saxlayır, yeni ReplicaSet irəliləmir. Səbəbi yeni pod-larda axtar (Events, logs), konfiqurasiyanı (ConfigMap) düzəlt — crash edən konteyner növbəti startda ConfigMap-i yenidən oxuyur və rollout özü davam edir; Deployment-də ConfigMap adını dəyişmək isə yeni revision yaradır. HPA CPU faizini pod-un CPU request-inə görə hesablayır: request yoxdursa TARGETS <unknown> olur. Rollback və HPA-nı silmək simptomu gizlədir, problemi yox.',
  'A rolling update stuck half-way: the old ReplicaSet keeps the service up and the new one does not progress. Look for the cause in the new pods (Events, logs) and fix the configuration (ConfigMap): a crashing container re-reads the ConfigMap on its next start and the rollout continues by itself, while changing the ConfigMap name in the Deployment creates a new revision. The HPA computes CPU percent from the pod\'s CPU request: without a request TARGETS shows <unknown>. A rollback or deleting the HPA hides the symptom, not the problem.',
  'Rolling update на полпути: старый ReplicaSet держит сервис, новый не продвигается. Причину ищите в новых pod-ах (Events, logs) и исправляйте конфигурацию (ConfigMap): падающий контейнер перечитывает ConfigMap при следующем старте, и rollout продолжается сам, а смена имени ConfigMap в Deployment создаёт новую ревизию. HPA считает процент CPU от CPU request pod-а: без request TARGETS показывает <unknown>. Откат или удаление HPA прячут симптом, а не проблему.')}};

/* ================= kx1 (D3): Kubernetes L4, three faults at once + noise ================= */
out.kx1=p=>{const IP=p.sn+'.10',NP=p.np,RP='/home/sysadmin/platform',NPF='k8s/netpol-orders-db.yaml',RG='registry.corp.local/shop/',API=RG+'orders-api:'+p.ver;
 const npYaml=o=>`# NetworkPolicy for the orders database (hardening change ${p.chg})\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: allow-db-from-api\n  namespace: shop\nspec:\n  podSelector:\n    matchLabels:\n      app: orders-db\n  policyTypes:\n  - Ingress\n  ingress:\n  - from:\n`+
  (o.from?`    - namespaceSelector:\n        matchLabels:\n          kubernetes.io/metadata.name: shop-staging\n      podSelector:\n        matchLabels:\n          app: orders-api\n`:`    - podSelector:\n        matchLabels:\n          app: ${o.sel?'order-api':'orders-api'}\n`)+`    ports:\n    - protocol: TCP\n      port: ${o.port?5433:5432}\n`;
 const mk=o=>H2=>{const d=D('APP');d.files={};const X=d.dx=DV().make({host:d.name.toLowerCase(),ip:IP,dns:p.sn+'.53',user:'sysadmin'});const h=DV().gameH(d);DV().k8s(X,{ip:IP});
  DV().img(X,API,{k:'api',name:'orders-api',port:8080,mem:256,ver:p.ver,db:'orders-db:5432',ready:'/ready'});DV().img(X,RG+'orders-api:3.1.9',{k:'api',name:'orders-api',port:8080,mem:256,ver:'3.1.9',db:'orders-db:5432'});
  DV().img(X,'registry.corp.local/base/postgres:16.4',{k:'db',name:'postgres',port:5432,ver:'16.4'});DV().img(X,RG+'cart:4.0.1',{k:'api',name:'cart',port:8080,ver:'4.0.1'});DV().img(X,'registry.corp.local/ops/blackbox:0.25',{k:'api',name:'blackbox',port:9115,ver:'0.25'});
  DV().dep(X,{ns:'shop',name:'orders-db',image:'registry.corp.local/base/postgres:16.4',replicas:1,port:5432,age:90*864e5,lastAge:21*864e5});DV().ksvc(X,{ns:'shop',name:'orders-db',port:5432,tport:5432,sel:{app:'orders-db'}});
  DV().dep(X,{ns:'shop',name:'orders-api',image:API,replicas:3,port:8080,mem:p.mem,rp:8081,rpath:'/ready',hist:[{image:RG+'orders-api:3.1.9',mem:p.mem,rp:8080,cause:'release 3.1.9',age:30*864e5}],cause:'release '+p.ver+' '+p.chg,lastAge:50*6e4,age:120*864e5});
  DV().ksvc(X,{ns:'shop',name:'orders-api',type:'NodePort',port:80,tport:8080,nport:NP,sel:{app:'orders-api'}});
  DV().dep(X,{ns:'shop',name:'cart',image:RG+'cart:4.0.1',replicas:2,port:8080,age:60*864e5,lastAge:6*864e5});DV().ksvc(X,{ns:'shop',name:'cart',port:80,tport:8080});
  DV().dep(X,{ns:'monitoring',name:'blackbox',image:'registry.corp.local/ops/blackbox:0.25',replicas:1,port:9115,age:60*864e5,lastAge:9*864e5});
  DV().dep(X,{ns:'batch',name:'report-export',image:'registry.corp.local/batch/report-export:2.0',replicas:1,port:8080,age:2*864e5,lastAge:95*6e4});
  const np=[`apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-ingress\n  namespace: shop\nspec:\n  podSelector: {}\n  policyTypes:\n  - Ingress\n`,
   `apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: allow-http-to-web\n  namespace: shop\nspec:\n  podSelector:\n    matchLabels:\n      app: orders-api\n  policyTypes:\n  - Ingress\n  ingress:\n  - ports:\n    - protocol: TCP\n      port: 8080\n`,npYaml(o)];
  np.forEach(y=>DV().kApply(X,DV().yamlDocs(y)[0],'shop'));Object.values(X.k8s.np).forEach(n=>{n.at=Date.now()-9*36e5});
  h.write(RP+'/k8s/netpol-default-deny.yaml',np[0]);h.write(RP+'/k8s/netpol-web.yaml',np[1]);h.write(RP+'/'+NPF,np[2]);
  h.write(RP+'/CHANGES.md',`# ${p.chg} (last night)\n- hardening: default-deny ingress in namespace shop + allow lists (k8s/netpol-*.yaml)\n- release orders-api ${p.ver} (approved, do not roll back): the health endpoint moved, readiness stays on the app port 8080 /ready\n- orders-api ${p.ver} needs about 256Mi RAM (cache warm-up)\n`);
  h.write('/home/sysadmin/.bash_history','kubectl get pods -n shop\n')};
 const X_=()=>D('APP').dx,K=()=>X_().k8s,dep=()=>K().deps['shop/orders-api'],db=()=>DV().pods(X_(),'shop').find(x=>x.d.name==='orders-db');
 const web=()=>{const NX=window.NX;const pr=NX.probe(D('U1'),NX.ip2n(IP),'tcp',NP);if(!pr.ok||!pr.fwd||!pr.fwd.dev||!pr.fwd.dev.dx)return {code:0};return DV().http(pr.fwd.dev.dx,IP,NP,'/',false,{})||{code:0}};
 /* K-1: default-deny must still cover the namespace: the DB and cart stay closed to other sources */
 const denyOk=()=>{const b=db();if(!b)return false;const al=(ns,lab)=>DV().npAllows(X_(),{ns,labels:lab},'shop',b.labels,5432);const cartOpen=DV().npAllows(X_(),{ns:'monitoring',labels:{app:'blackbox'}},'shop',{app:'cart'},8080);
  const dd=Object.values(K().np||{}).some(n=>n.ns==='shop'&&!Object.keys(n.sel||{}).length&&(n.types||[]).includes('Ingress')&&!(n.ing||[]).length);return dd&&!cartOpen&&!al('monitoring',{app:'blackbox'})&&!al('shop',{app:'cart'})&&!al('batch',{app:'report-export'})};
 const apiAllowed=()=>{const b=db();return !!b&&DV().npAllows(X_(),{ns:'shop',labels:{app:'orders-api'}},'shop',b.labels,5432)};
 const V=(k,o)=>({k,rca:k,post:mk(o),fix:()=>apiAllowed()&&denyOk(),hints:[L(p,'kubectl get pods -n shop → orders-api CrashLoopBackOff. kubectl describe pod … → Last State: OOMKilled, Limits memory. cat ~/platform/CHANGES.md','kubectl get pods -n shop → orders-api CrashLoopBackOff. kubectl describe pod … → Last State: OOMKilled, memory limit. cat ~/platform/CHANGES.md','kubectl get pods -n shop → orders-api CrashLoopBackOff. kubectl describe pod … → Last State: OOMKilled, лимит памяти. cat ~/platform/CHANGES.md'),
   L(p,'Limit düzəldikdən sonra pod-lar Running, amma 0/1: describe pod → Readiness probe … :8081 connection refused. Tətbiq 8080-də dinləyir.','After the limit fix the pods are Running but 0/1: describe pod → Readiness probe … :8081 connection refused. The app listens on 8080.','После лимита pod-ы Running, но 0/1: describe pod → Readiness probe … :8081 connection refused. Приложение слушает 8080.'),
   L(p,`Probe düzələndən sonra hələ də 0/1: kubectl logs deploy/orders-api -n shop → ETIMEDOUT orders-db:5432. kubectl get netpol -n shop; kubectl describe netpol allow-db-from-api -n shop; kubectl exec deploy/orders-api -n shop -- nc -zv orders-db 5432. Fayl: ~/platform/${NPF}. default-deny qalmalıdır.`,`Still 0/1 after the probe fix: kubectl logs deploy/orders-api -n shop → ETIMEDOUT orders-db:5432. kubectl get netpol -n shop; kubectl describe netpol allow-db-from-api -n shop; kubectl exec deploy/orders-api -n shop -- nc -zv orders-db 5432. File: ~/platform/${NPF}. default-deny must stay.`,`После probe всё ещё 0/1: kubectl logs deploy/orders-api -n shop → ETIMEDOUT orders-db:5432. kubectl get netpol -n shop; kubectl describe netpol allow-db-from-api -n shop; kubectl exec deploy/orders-api -n shop -- nc -zv orders-db 5432. Файл: ~/platform/${NPF}. default-deny остаётся.`)]});
 return {id:p.id,lv:4,t:L(p,`P1 · Kubernetes: orders-api 0 hazır pod`,`P1 · Kubernetes: orders-api has 0 ready pods`,`P1 · Kubernetes: у orders-api 0 готовых pod-ов`),
 tag:'Kubernetes · OOMKilled · readiness · NetworkPolicy · L4',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Böyük insident','Major incident','Крупный инцидент'),'P1 · '+L(p,'Kritik','Critical','Критический'),p.who+' · '+p.dept,L(p,'1 saat','1 hour','1 час'),'Platform › Kubernetes'),who:p.who+' · '+p.dept,
 story:L(p,`Sifariş vermək mümkün deyil: checkout "503" qaytarır. Gecə platforma komandası namespace shop-da təhlükəsizlik sərtləşdirməsi (NetworkPolicy) edib, eyni gecə orders-api ${p.ver} relizi çıxıb.`,
  `Nobody can place an order: checkout returns "503". Last night the platform team hardened namespace shop (NetworkPolicy), and orders-api ${p.ver} was released the same night.`,
  `Заказы не оформляются: checkout отдаёт "503". Ночью платформенная команда ужесточила namespace shop (NetworkPolicy), и в ту же ночь вышел релиз orders-api ${p.ver}.`),
 note:L(p,`Klaster idarəsi: ${p.srv} (kubectl). Namespace shop: orders-api (3 replika, NodePort ${IP}:${NP}), orders-db (PostgreSQL), cart. Reliz ${p.ver} təsdiqlənib — geri qaytarmaq olmaz. Sərtləşdirmə standartı: shop-da default-deny ingress qalır, yalnız lazım olan axınlar açılır (DB-yə yalnız orders-api). Batch namespace-indəki problemlər bu tiketin mövzusu deyil. Dəyişikliklər: ~/platform. Giriş: jump host → ssh sysadmin@… İstifadəçi tərəfdən yoxlama: ${p.u1}.`,
  `Cluster admin: ${p.srv} (kubectl). Namespace shop: orders-api (3 replicas, NodePort ${IP}:${NP}), orders-db (PostgreSQL), cart. Release ${p.ver} is approved: no rollback. Hardening standard: default-deny ingress stays in shop, only the needed flows are opened (the DB accepts orders-api only). Problems in namespace batch are not part of this ticket. Changes: ~/platform. Access: jump host → ssh sysadmin@… User-side test: ${p.u1}.`,
  `Управление: ${p.srv} (kubectl). Namespace shop: orders-api (3 реплики, NodePort ${IP}:${NP}), orders-db (PostgreSQL), cart. Релиз ${p.ver} утверждён: без отката. Стандарт: default-deny ingress в shop остаётся, открыты только нужные потоки (в БД — только orders-api). Проблемы в namespace batch — не часть тикета. Изменения: ~/platform. Доступ: jump host → ssh sysadmin@… Проверка со стороны пользователя: ${p.u1}.`),
 devs:[['R1','router',480,150,{name:p.r1}],['APP','server',800,380,{name:p.srv,svc:{sshd:{port:22,on:true,desc:'OpenSSH server'}}}],['U1','pc',190,420,{name:p.u1}]],
 links:[['R1','Gi0/1','APP','eth0'],['R1','Gi0/2','U1','eth0']],
 setup:{R1:['int g0/1',`ip address ${p.sn}.1 255.255.255.0`,'no shut','exit','int g0/2',`ip address ${p.n}.1 255.255.255.0`,'no shut'],APP:[`ip addr add ${IP}/24 dev eth0`,`ip route add default via ${p.sn}.1`],U1:[`ip ${p.n}.21 255.255.255.0 ${p.n}.1`]},
 rca:[['sel',L(p,'OOM limiti + probe portu + DB NetworkPolicy-də səhv pod label-i','OOM limit + probe port + wrong pod label in the DB NetworkPolicy','OOM-лимит + порт probe + неверный label в NetworkPolicy БД')],
  ['port',L(p,'OOM limiti + probe portu + DB NetworkPolicy-də səhv port','OOM limit + probe port + wrong port in the DB NetworkPolicy','OOM-лимит + порт probe + неверный порт в NetworkPolicy БД')],
  ['from',L(p,'OOM limiti + probe portu + DB NetworkPolicy başqa namespace-ə icazə verir','OOM limit + probe port + the DB NetworkPolicy allows another namespace','OOM-лимит + порт probe + NetworkPolicy БД разрешает другой namespace')],
  ['img',L(p,'Reliz image-i registry-də yoxdur','The release image is missing from the registry','Образа релиза нет в registry')],['node',L(p,'Node-lar NotReady','The nodes are NotReady','Node-ы NotReady')]],
 vars:[V('sel',{sel:1}),V('port',{port:1}),V('from',{from:1})],
 objs:[[L(p,'orders-api: 3/3 pod hazırdır, hamısı '+p.ver,'orders-api: 3/3 pods ready, all on '+p.ver,'orders-api: 3/3 pod-а готовы, все '+p.ver),()=>{const P=DV().pods(X_(),'shop').filter(x=>x.d===dep());return dep().replicas===3&&P.length===3&&P.every(x=>x.ready&&x.r.tpl.image===API)}],
  [L(p,'Service orders-api-nin 3 endpoint-i var','Service orders-api has 3 endpoints','У Service orders-api 3 endpoint'),()=>DV().endpoints(X_(),'shop','orders-api').length===3],
  [L(p,`${p.u1}-dən http://${IP}:${NP} 200 qaytarır`,`http://${IP}:${NP} returns 200 from ${p.u1}`,`http://${IP}:${NP} отдаёт 200 с ${p.u1}`),()=>web().code===200],
  [L(p,'Readiness probe saxlanılıb (8080, /ready), yaddaş limiti 256Mi–2Gi','The readiness probe is kept (8080, /ready), memory limit 256Mi–2Gi','Readiness probe сохранён (8080, /ready), лимит памяти 256Mi–2Gi'),()=>{const t=dep().tpl;return t.rp===8080&&(t.rpath||'/ready')==='/ready'&&t.mem>=256&&t.mem<=2048}],
  [L(p,'Default-deny qalır: DB-yə monitoring, cart və batch-dan giriş bağlıdır','Default-deny stays: monitoring, cart and batch cannot reach the DB','Default-deny остаётся: monitoring, cart и batch не достают БД'),()=>denyOk()],
  [L(p,'Kök səbəb: DB NetworkPolicy yalnız orders-api-yə icazə verir','Root cause: the DB NetworkPolicy allows orders-api only','Первопричина: NetworkPolicy БД разрешает только orders-api'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Çox qatlı Kubernetes insidentində simptomlar bir-birini gizlədir: OOMKilled pod readiness-ə çatmır, readiness düzələndə asılılıq (DB) problemi görünür. Hər qatdan sonra yenidən yoxla (get pods, describe, logs, endpoints). NetworkPolicy-ni silmək "işlədir", amma sərtləşdirməni ləğv edir — düzgün yol dəqiq icazə qaydasıdır (label, port, namespace) və mənfi test (icazəsiz mənbə bağlı qalmalıdır).',
  'In a layered Kubernetes incident the symptoms hide each other: an OOMKilled pod never reaches readiness, and once readiness is fixed the dependency (DB) problem shows. Re-check after each layer (get pods, describe, logs, endpoints). Deleting the NetworkPolicy "works" but undoes the hardening: the right fix is an exact allow rule (label, port, namespace) plus a negative test (an unauthorised source must stay blocked).',
  'В многослойном инциденте Kubernetes симптомы прячут друг друга: OOMKilled pod не доходит до readiness, а после readiness проявляется зависимость (БД). Проверяйте после каждого слоя (get pods, describe, logs, endpoints). Удалить NetworkPolicy — "работает", но отменяет hardening: правильно — точное правило (label, port, namespace) и негативный тест (чужой источник остаётся закрытым).')}};

/* ================= ms1: branch outage with three faults ================= */
out.ms1=p=>{const {helper,lease,allows,sv,gw}=H;
 const roas=[[10,'OPS',p.na],[30,'SALES',p.nb]];
 const GWc=['int g0/0','description TO-'+p.sc+'-DSW1','no shut'].concat(...roas.map(([v,n,x])=>['int g0/0.'+v,'description '+n,'encapsulation dot1Q '+v,`ip address ${x}.1 255.255.255.0`,`ip helper-address ${v===30?p.w+'.'+p.old:p.w+'.2'}`]),['int g0/1','description TO-DC-CORE',`ip address ${p.w}.1 255.255.255.0`,'no shut',`ip route 0.0.0.0 0.0.0.0 ${p.w}.2`]);
 const DCc=['int g0/0','description TO-BRANCH',`ip address ${p.w}.2 255.255.255.0`,'no shut','int g0/1','description DC-SERVERS',`ip address ${p.sn}.1 255.255.255.0`,'no shut'].concat(...roas.map(([v,n,x])=>[`ip dhcp excluded-address ${x}.1 ${x}.10`,'ip dhcp pool BR-'+n,`network ${x}.0 255.255.255.0`,`default-router ${x}.1`,'exit',`ip route ${x}.0 255.255.255.0 ${p.w}.1`]));
 const ok3=()=>['P1','P2','P3'].every(id=>lease(id,p.nb+'.0',24));
 return {id:p.id,lv:2,t:L(p,`${p.site}: satış mərtəbəsi şəbəkəsiz`,`${p.site}: the sales floor is offline`,`${p.site}: отдел продаж без сети`),tag:'Troubleshooting · multi-fault · VLAN / DHCP relay / VPCS',k:'net',focus:'SW1',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P2 · '+L(p,'Yüksək','High','Высокий'),p.who+' · '+p.dept,L(p,'2 saat','2 hours','2 часа'),'Network › LAN › Branch'),who:p.who+' · '+p.dept,
 story:L(p,`Gecəki texniki işlərdən sonra satış şöbəsində (VLAN 30) heç kim işləyə bilmir: kompüterlər IP almır, CRM açılmır. Bir həmkarın kompüteri "IP var, amma heç yerə getmir" deyir. Əməliyyat şöbəsi (VLAN 10) normal işləyir.`,
  `After last night's maintenance nobody in sales (VLAN 30) can work: the PCs get no IP and CRM does not open. One colleague's PC "has an IP but goes nowhere". Operations (VLAN 10) on the same floor works.`,
  `После ночных работ никто в продажах (VLAN 30) не может работать: ПК не получают IP, CRM не открывается. У одного коллеги "IP есть, но никуда не ходит". Операционный отдел (VLAN 10) работает.`),
 note:L(p,`${p.sc}-GW (router-on-a-stick, DHCP relay) ⇄ ${p.sc}-DSW1 ⇄ ${p.sc}-ASW2. VLAN 10 OPS ${p.na}.0/24, VLAN 30 SALES ${p.nb}.0/24. Mərkəzi DHCP: DC-CORE (${p.w}.2). CRM: ${p.sn}.10. Bir neçə nasazlıq ola bilər — hər birini ayrıca yoxlayın.`,
  `${p.sc}-GW (router-on-a-stick, DHCP relay) ⇄ ${p.sc}-DSW1 ⇄ ${p.sc}-ASW2. VLAN 10 OPS ${p.na}.0/24, VLAN 30 SALES ${p.nb}.0/24. Central DHCP: DC-CORE (${p.w}.2). CRM: ${p.sn}.10. There may be more than one fault: check each one separately.`,
  `${p.sc}-GW (router-on-a-stick, DHCP relay) ⇄ ${p.sc}-DSW1 ⇄ ${p.sc}-ASW2. VLAN 10 OPS ${p.na}.0/24, VLAN 30 SALES ${p.nb}.0/24. Центральный DHCP: DC-CORE (${p.w}.2). CRM: ${p.sn}.10. Неисправностей может быть несколько — проверяйте каждую отдельно.`),
 devs:[['DC','router',800,90,{name:'DC-CORE'}],['CRM','server',960,300,{name:'CRM01',svc:{nginx:{port:80,on:true,desc:'nginx — CRM web'},sshd:{port:22,on:true,desc:'OpenSSH server'}}}],['GW','router',420,90,{name:p.sc+'-GW'}],['SW1','switch',420,240,{name:p.sc+'-DSW1'}],['SW2','switch',560,380,{name:p.sc+'-ASW2'}],
  ['U10','pc',250,500,{name:'PC-OPS-01'}],['P1','pc',460,520,{name:'PC-SAL-01'}],['P2','pc',640,520,{name:'PC-SAL-02'}],['P3','pc',820,500,{name:'PC-SAL-03'}]],
 links:[['GW','Gi0/1','DC','Gi0/0'],['DC','Gi0/1','CRM','eth0'],['GW','Gi0/0','SW1','Gi0/1'],['SW1','Gi0/2','SW2','Gi0/1'],['U10','eth0','SW2','Fa0/1'],['P1','eth0','SW2','Fa0/3'],['P2','eth0','SW2','Fa0/4'],['P3','eth0','SW2','Fa0/5']],
 setup:{DC:DCc,GW:GWc,
  SW1:['vlan 10','name OPS','vlan 30','name SALES','int g0/1','description TO-GW','switchport mode trunk','switchport trunk allowed vlan 10,30','int g0/2','description TO-ASW2','switchport mode trunk','switchport trunk allowed vlan 10,20'],
  SW2:['vlan 10','name OPS','vlan 30','name SALES','int g0/1','description TO-DSW1','switchport mode trunk','switchport trunk allowed vlan 10,30','int fa0/1','switchport mode access','switchport access vlan 10','int range fa0/3 - 5','switchport mode access','switchport access vlan 30'],
  CRM:[`ip addr add ${p.sn}.10/24 dev eth0`,`ip route add default via ${p.sn}.1`],U10:['ip dhcp'],P3:[`ip ${p.nb}.23 255.255.255.0 ${p.nb}.254`]},
 scope:['SW1','GW'],
 objs:[[L(p,`${p.sc}-DSW1 → ASW2 trunk-ı VLAN 30-u daşıyır`,`The ${p.sc}-DSW1 → ASW2 trunk carries VLAN 30`,`Транк ${p.sc}-DSW1 → ASW2 несёт VLAN 30`),()=>allows('SW1','Gi0/2',30)&&allows('SW1','Gi0/2',10)],
  [L(p,`VLAN 30 relay düzgün DHCP serverinə baxır (${p.w}.2)`,`The VLAN 30 relay points to the right DHCP server (${p.w}.2)`,`Relay VLAN 30 указывает на правильный DHCP (${p.w}.2)`),()=>helper('GW','Gi0/0.30',p.w+'.2')],
  [L(p,'Satışın 3 PC-si DHCP-dən ünvan alıb (statik ünvan qalmayıb)','All 3 sales PCs got a DHCP lease (no static address left)','Все 3 ПК продаж получили адрес по DHCP (статики не осталось)'),()=>ok3()],
  [L(p,'Hər 3 PC CRM-ə çatır (HTTP)','All 3 PCs reach CRM (HTTP)','Все 3 ПК достигают CRM (HTTP)'),()=>['P1','P2','P3'].every(id=>R(id,p.sn+'.10','tcp',80))],
  [L(p,'Əməliyyat (VLAN 10) işləməyə davam edir','Operations (VLAN 10) keeps working','Операционный отдел (VLAN 10) продолжает работать'),()=>R('U10',p.sn+'.10','tcp',80)],
  [L(p,'Dəyişdirilən cihazlarda konfiqurasiya saxlanılıb','Configuration saved on the changed devices','Конфигурация сохранена на изменённых устройствах'),()=>sv('SW1')&&sv('GW')]],
 hints:[L(p,'Hər nasazlığı ayrıca tapın. PC-SAL-01: ip dhcp. ASW2 və DSW1-də: show interfaces trunk — VLAN 30 hər trunk-dadırmı?','Find each fault separately. PC-SAL-01: ip dhcp. On ASW2 and DSW1: show interfaces trunk — is VLAN 30 on every trunk?','Ищите каждую неисправность отдельно. PC-SAL-01: ip dhcp. На ASW2 и DSW1: show interfaces trunk — есть ли VLAN 30 на каждом транке?'),
  L(p,`Trunk düzələndən sonra da IP yoxdursa: ${p.sc}-GW show running-config interface g0/0.30 — helper-address hara baxır? DHCP server ${p.w}.2-dir.`,`If there is still no IP after the trunk fix: ${p.sc}-GW show running-config interface g0/0.30 — where does helper-address point? The DHCP server is ${p.w}.2.`,`Если после транка IP всё ещё нет: ${p.sc}-GW show running-config interface g0/0.30 — куда смотрит helper-address? DHCP-сервер — ${p.w}.2.`),
  L(p,'PC-SAL-03-də "show ip" — statik ünvan və səhv gateway (.254). Orada "ip dhcp" edin.','On PC-SAL-03 run "show ip": a static address with a wrong gateway (.254). Run "ip dhcp" there.','На PC-SAL-03 "show ip": статический адрес и неверный шлюз (.254). Выполните там "ip dhcp".')],
 learn:L(p,'Çox nasazlıqlı insidentdə bir düzəlişdən sonra dayanmayın: hər simptomu ayrıca yoxlayın və hər düzəlişdən sonra yenidən test edin. "Hamı IP almır" və "bir nəfərdə IP var, amma işləmir" fərqli səbəblərdir.',
  'In a multi-fault incident do not stop after the first fix: check each symptom separately and re-test after every change. "Nobody gets an IP" and "one user has an IP but nothing works" are different causes.',
  'В инциденте с несколькими неисправностями не останавливайтесь после первого исправления: проверяйте каждый симптом отдельно и тестируйте после каждого изменения. "Никто не получает IP" и "у одного IP есть, но ничего не работает" — разные причины.')}};
return out};
})();
