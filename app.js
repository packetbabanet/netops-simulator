{
'use strict';
const $=s=>document.querySelector(s);
const esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const rnd=(a,b)=>a+Math.floor(Math.random()*(b-a+1)), pick=a=>a[rnd(0,a.length-1)];

/* ---------- IP helpers ---------- */
const ip2n=s=>{if(s==null)return null;const p=String(s).split('.');if(p.length!==4)return null;let n=0;for(const x of p){if(!/^\d{1,3}$/.test(x)||+x>255)return null;n=n*256+(+x)}return n};
const n2ip=n=>[n>>>24&255,n>>>16&255,n>>>8&255,n&255].join('.');
const isMask=n=>{const inv=(~n)>>>0;return ((inv+1)&inv)===0};
const mlen=n=>{let c=0;for(let i=31;i>=0;i--){if(n>>>i&1)c++;else break}return c};
const lmask=l=>l<=0?0:(0xFFFFFFFF<<(32-l))>>>0;
const net=(ip,m)=>(ip&m)>>>0;
const same=(a,b,m)=>net(a,m)===net(b,m);
const wmatch=(x,ip)=>(((ip^x.a)&~x.w)>>>0)===0;
const PORTS={www:80,http:80,https:443,ssh:22,telnet:23,domain:53,ftp:21,smtp:25,mysql:3306};
const portOf=s=>{if(s==null)return null;s=String(s).toLowerCase();if(PORTS[s])return PORTS[s];return /^\d+$/.test(s)&&+s<65536?+s:null};
const range=(a,b)=>{const r=[];for(let i=a;i<=b;i++)r.push(i);return r};
const parseVl=s=>{if(!s)return null;const out=new Set();for(const p of String(s).split(',')){const m=p.match(/^(\d+)(?:-(\d+))?$/);if(!m)return null;const a=+m[1],b=m[2]?+m[2]:a;if(a<1||b>4094||a>b)return null;range(a,b).forEach(v=>out.add(v))}return [...out].sort((a,b)=>a-b)};
const fmtVl=l=>{if(!l.length)return'none';const r=[];let s=l[0],p=l[0];for(const v of l.slice(1).concat([null])){if(v===p+1){p=v;continue}r.push(s===p?''+s:s+'-'+p);s=p=v}return r.join(',')};
const defName=v=>v===1?'default':'VLAN'+String(v).padStart(4,'0');
const longIf=n=>n.replace(/^Gi/,'GigabitEthernet').replace(/^Fa/,'FastEthernet');
const pad=(s,n)=>String(s).padEnd(n);

/* ---------- world ---------- */
let W=null,M=null,MI=0,cur=null,view='cli';
const P={xp:0,stars:{},last:0};
const RTR=['router','fw','cloud'],HOST=['pc','server','attacker'];
const isR=d=>RTR.includes(d.type), isH=d=>HOST.includes(d.type), isLx=d=>d.type==='server'||d.type==='attacker';
const mkIf=(n,shut)=>({name:n,ip:null,mask:null,helper:null,nat:null,shut,mode:'access',av:1,allowed:null,native:1,enc:null,aclIn:null,aclOut:null,desc:''});
function mkDev(id,type,x,y,o){o=o||{};
 const d={id,type,x,y,name:TL(o.name||id),ifs:{},routes:[],acls:{},vlans:{1:'default'},ospf:null,gw:null,extra:(o.extra||[]).map(ip2n),
  svc:JSON.parse(JSON.stringify(o.svc||{})),pools:{},excl:[],leases:{},nat:{},natRule:null,dhcp:false,ipt:[],files:o.files||{},saved:true,cli:{mode:'user',ctx:null},log:[],arp:new Set(),iso:false,os:o.os||''};
 if(type==='router'||type==='fw')['Gi0/0','Gi0/1','Gi0/2'].forEach(n=>d.ifs[n]=mkIf(n,true));
 else if(type==='switch'){for(let i=1;i<=8;i++)d.ifs['Fa0/'+i]=mkIf('Fa0/'+i,false);d.ifs['Gi0/1']=mkIf('Gi0/1',false);d.ifs['Gi0/2']=mkIf('Gi0/2',false)}
 else if(type==='cloud')['eth0','eth1','eth2'].forEach(n=>d.ifs[n]=mkIf(n,false));
 else d.ifs.eth0=mkIf('eth0',false);
 return d}
function build(def){
 const w={devs:{},pm:{},links:def.links.map(l=>({a:l[0],ai:l[1],b:l[2],bi:l[3]})),ver:1};
 W=w;
 def.devs.forEach(([id,t,x,y,o])=>w.devs[id]=mkDev(id,t,x,y,o));
 w.links.forEach(l=>{w.pm[l.a+'|'+l.ai]={d:l.b,p:l.bi};w.pm[l.b+'|'+l.bi]={d:l.a,p:l.ai}});
 for(const [id,cmds] of Object.entries(def.setup||{})){const d=w.devs[id];
  if(isH(d))cmds.forEach(c=>hostExec(d,c));
  else{d.cli.mode='conf';cmds.forEach(c=>{const r=ios(d,c);if(isErr(r))console.warn(id,c,r)});d.cli={mode:'user',ctx:null}}
  d.saved=true;w.ver++}
 w.ver++;
}

/* ---------- link / L2 ---------- */
function adminUp(d,n){const f=d.ifs[n];if(!f||f.shut)return false;if(n.includes('.')){const p=d.ifs[n.split('.')[0]];return !!p&&!p.shut}return true}
function lineUp(d,n){if(!adminUp(d,n)||d.iso)return false;const nb=W.pm[d.id+'|'+n.split('.')[0]];if(!nb)return false;const nd=W.devs[nb.d];return !nd.ifs[nb.p].shut&&!nd.iso}
const allowed=(f,v)=>!f.allowed||f.allowed.includes(v);
function segment(d,n){
 const out=[];if(!lineUp(d,n))return out;const f=d.ifs[n];const sub=n.includes('.');if(sub&&f.enc==null)return out;
 const seen=new Set();const q=[{from:d.id,port:n.split('.')[0],tag:sub?f.enc:null,path:[d.id]}];
 while(q.length){const {from,port,tag,path}=q.shift();const nb=W.pm[from+'|'+port];if(!nb)continue;const nd=W.devs[nb.d],np=nb.p,pf=nd.ifs[np];if(pf.shut||nd.iso)continue;const pth=path.concat(nd.id);
  if(nd.type==='switch'){let v;if(pf.mode==='trunk'){v=tag==null?pf.native:tag;if(!allowed(pf,v))continue}else{if(tag!=null)continue;v=pf.av}
   if(!nd.vlans[v])continue;const k=nd.id+'|'+v;if(seen.has(k))continue;seen.add(k);
   for(const qn in nd.ifs){if(qn===np)continue;const qf=nd.ifs[qn];if(qf.shut||!W.pm[nd.id+'|'+qn])continue;
    if(qf.mode==='trunk'){if(allowed(qf,v))q.push({from:nd.id,port:qn,tag:v===qf.native?null:v,path:pth})}
    else if(qf.av===v)q.push({from:nd.id,port:qn,tag:null,path:pth})}
  }else{const tn=tag==null?np:Object.keys(nd.ifs).find(k=>k.startsWith(np+'.')&&nd.ifs[k].enc===tag);
   if(tn&&adminUp(nd,tn)&&nd.ifs[tn].ip!=null&&!(nd.id===d.id&&tn===n))out.push({d:nd,n:tn,path:pth})}}
 return out}

/* ---------- L3 ---------- */
function ospfAll(){
 if(W._ov===W.ver)return W._o;const en={};
 for(const d of Object.values(W.devs)){if(!d.ospf||!isR(d))continue;en[d.id]=[];
  for(const n in d.ifs){const f=d.ifs[n];if(f.ip==null||!lineUp(d,n))continue;const st=d.ospf.nets.find(s=>wmatch(s,f.ip));if(st)en[d.id].push({n,ip:f.ip,mask:f.mask,area:st.area})}}
 const adj={};
 for(const id in en){adj[id]=[];for(const e of en[id])for(const ep of segment(W.devs[id],e.n)){const o=en[ep.d.id];if(!o)continue;const oe=o.find(x=>x.n===ep.n);
  if(oe&&oe.area===e.area&&oe.mask===e.mask&&same(e.ip,oe.ip,e.mask))adj[id].push({nb:ep.d.id,ifn:e.n,nh:oe.ip,nbIf:ep.n})}}
 const routes={};
 for(const id in en){const dist={[id]:0},first={};const q=[id];
  while(q.length){const u=q.shift();for(const a of adj[u])if(dist[a.nb]==null){dist[a.nb]=dist[u]+1;first[a.nb]=u===id?a:first[u];q.push(a.nb)}}
  const rs=[];Object.keys(dist).sort((a,b)=>dist[a]-dist[b]).forEach(o=>{if(o===id)return;for(const e of en[o]){const nt=net(e.ip,e.mask);if(rs.some(x=>x.net===nt&&x.m===e.mask))continue;rs.push({net:nt,m:e.mask,t:'O',nh:first[o].nh,ifn:first[o].ifn,ad:110,metric:dist[o]+1})}});
  routes[id]=rs}
 W._ov=W.ver;W._o={routes,adj};return W._o}
function rtable(d){
 if(d._rv===W.ver)return d._rt;const r=[];
 for(const n in d.ifs){const f=d.ifs[n];if(f.ip==null||!lineUp(d,n))continue;r.push({net:net(f.ip,f.mask),m:f.mask,t:'C',ifn:n,ad:0,ip:f.ip})}
 for(const s of d.routes){if(s.ifn){if(lineUp(d,s.ifn))r.push({net:s.net,m:s.m,t:'S',ifn:s.ifn,ad:s.ad||1});continue}
  const c=r.find(x=>x.t==='C'&&same(x.net,s.nh,x.m));if(c)r.push({net:s.net,m:s.m,t:'S',nh:s.nh,ifn:c.ifn,ad:s.ad||1})}
 if(d.ospf){for(const o of (ospfAll().routes[d.id]||[]))if(!r.some(x=>x.t==='C'&&x.net===o.net&&x.m===o.m))r.push(o)}
 d._rv=W.ver;d._rt=r;return r}
function lookup(d,dst){let b=null;for(const x of rtable(d))if(same(dst,x.net,x.m)){const l=mlen(x.m);if(!b||l>b.l||(l===b.l&&x.ad<b.ad))b=Object.assign({l},x)}return b}
function ownIp(d,ip){if(d.extra.includes(ip))return true;for(const n in d.ifs){const f=d.ifs[n];if(f.ip===ip&&adminUp(d,n))return true}return false}
function ruleMatch(r,pk){
 if(r.std)return wmatch(r.s,pk.src);
 if(r.p!=='ip'&&r.p!==pk.p)return false;
 if(!wmatch(r.s,pk.src)||!wmatch(r.d,pk.dst))return false;
 if(r.port!=null&&pk.dp!==r.port)return false;
 if(r.sp!=null&&pk.sp!==r.sp)return false;
 if(r.est&&!pk.ack)return false;
 return true}
function aclOk(d,num,pk){if(num==null)return true;const a=d.acls[num];if(!a||!a.length)return true;for(const r of a)if(ruleMatch(r,pk))return r.act==='permit';return false}
function iptOk(d,pk){for(const r of d.ipt){if(r.s&&!same(pk.src,r.s.a,r.s.m))continue;if(r.p&&r.p!==pk.p)continue;if(r.port!=null&&pk.dp!==r.port)continue;return r.j==='ACCEPT'}return true}
function send(src,pk){
 let d=src,inIf=null;const path=[src.id],hops=[];
 const fail=(at,why,acl)=>({ok:false,path,hops,at:at.id,why,acl});
 for(let ttl=0;ttl<20;ttl++){
  if(inIf&&isR(d)&&!aclOk(d,d.ifs[inIf].aclIn,pk))return fail(d,'ACL '+d.ifs[inIf].aclIn+TL(' paketi blokladı (')+d.name+' '+inIf+' in)',true);
  if(inIf&&isR(d)&&d.natRule&&d.ifs[inIf].nat==='out'&&d.nat[pk.src]&&d.ifs[d.natRule.ifn].ip===pk.dst){pk.dst=d.nat[pk.src].ins}
  else if(ownIp(d,pk.dst)){if(isH(d)&&inIf&&!iptOk(d,pk))return fail(d,d.name+TL(' üzərində iptables paketi DROP etdi'),true);return {ok:true,path,hops,dev:d,pk}}
  let eg,nh;
  if(isH(d)){if(inIf)return fail(d,d.name+TL(' marşrutlaşdırma etmir'));const f=d.ifs.eth0;if(f.ip==null)return fail(d,d.name+TL(' cihazında IP ünvanı yoxdur'));if(f.shut)return fail(d,d.name+TL(' interfeysi söndürülüb'));
   if(same(pk.dst,f.ip,f.mask))nh=pk.dst;else{if(d.gw==null)return fail(d,d.name+TL(' üçün default gateway təyin edilməyib'));if(!same(d.gw,f.ip,f.mask))return fail(d,d.name+TL(' gateway-i (')+n2ip(d.gw)+TL(') öz şəbəkəsində deyil'));nh=d.gw}eg='eth0'}
  else if(isR(d)){const r=lookup(d,pk.dst);if(!r)return fail(d,d.name+TL(' marşrut cədvəlində ')+n2ip(pk.dst)+TL(' üçün yol yoxdur'));eg=r.ifn;nh=r.nh!=null?r.nh:pk.dst;
   if(!aclOk(d,d.ifs[eg].aclOut,pk))return fail(d,'ACL '+d.ifs[eg].aclOut+TL(' paketi blokladı (')+d.name+' '+eg+' out)',true);
   const nr=d.natRule;if(nr&&inIf&&d.ifs[inIf].nat==='in'&&d.ifs[eg].nat==='out'&&eg===nr.ifn&&d.acls[nr.acl]&&d.acls[nr.acl].some(x=>x.act==='permit'&&ruleMatch(x,pk))){d.nat[pk.dst]={ins:pk.src,p:pk.p};pk.src=d.ifs[eg].ip}}
  else return fail(d,TL('switch L3 paket göndərmir'));
  const t=segment(d,eg).find(e=>e.d.ifs[e.n].ip===nh);
  if(!t)return fail(d,d.name+' '+n2ip(nh)+TL(' ünvanına ARP cavabı almadı (L2 yol yoxdur: kabel, VLAN, trunk və ya shutdown yoxla)'));
  for(const x of t.path.slice(1))path.push(x);
  hops.push({id:t.d.id,ip:t.d.ifs[t.n].ip});d=t.d;inIf=t.n}
 return fail(d,TL('TTL bitdi: marşrut dövrəsi (routing loop)'))}
function svcUp(d,port){if(d.type==='cloud')return port===80||port===443;return Object.values(d.svc).some(s=>s.on&&s.port===port)}
function probe(src,dst,p,port){
 p=p||'icmp';let sip;
 if(isH(src)){const f=src.ifs.eth0;if(f.ip==null)return{ok:false,why:TL('Bu cihazda IP ünvanı yoxdur'),fwd:{path:[src.id],at:src.id}};sip=f.ip}
 else{if(ownIp(src,dst))return{ok:true,fwd:{path:[src.id],hops:[]},back:{path:[]}};const r=lookup(src,dst);if(!r)return{ok:false,why:TL('Marşrut yoxdur'),fwd:{path:[src.id],at:src.id}};sip=src.ifs[r.ifn].ip}
 const f=send(src,{src:sip,dst,p,dp:port,ack:false});if(!f.ok)return{ok:false,why:f.why,acl:f.acl,fwd:f};
 const t=f.dev;if(p!=='icmp'&&!svcUp(t,port))return{ok:false,refused:true,why:t.name+': port '+port+TL(' bağlıdır (xidmət işləmir)'),fwd:f};
 const b=send(t,{src:dst,dst:f.pk.src,p,sp:port,dp:p==='icmp'?null:49152,ack:true});
 if(!b.ok)return{ok:false,why:TL('Cavab geri qayıtmadı: ')+b.why,acl:b.acl,fwd:f,back:b};
 return{ok:true,fwd:f,back:b}}

/* ---------- IOS CLI ---------- */
const INV="% Invalid input detected at '^' marker.",INC='% Incomplete command.',AMB=t=>'% Ambiguous command:  "'+t+'"';
const KW=(t,list)=>{t=String(t||'').toLowerCase();if(!t)return null;if(list.includes(t))return t;const m=list.filter(w=>w.startsWith(t));return m.length===1?m[0]:(m.length>1?'?amb':null)};
function normIf(d,s,create){
 s=String(s||'').replace(/\s+/g,'').toLowerCase();if(!s)return null;
 for(const k in d.ifs)if(k.toLowerCase()===s)return k;
 const m=s.match(/^([a-z]+)(\d+\/\d+)(\.(\d+))?$/);if(!m)return null;
 const p='gigabitethernet'.startsWith(m[1])?'Gi':'fastethernet'.startsWith(m[1])?'Fa':null;if(!p)return null;
 const base=p+m[2];if(!d.ifs[base])return null;
 if(m[3]){if(d.type==='switch')return null;const n=base+m[3];if(!d.ifs[n]){if(!create)return null;d.ifs[n]=mkIf(n,false)}return n}
 return base}
function parseRange(d,rest){const s=rest.join('').toLowerCase();const m=s.match(/^([a-z]+)(\d+)\/(\d+)-(?:[a-z]+\d+\/)?(\d+)$/);if(!m)return null;const out=[];for(let i=+m[3];i<=+m[4];i++){const n=normIf(d,m[1]+m[2]+'/'+i);if(!n)return null;out.push(n)}return out.length?out:null}
const isErr=r=>!!r&&/^%( |[A-Z][a-z])/.test(r)&&!r.includes('Creating vlan');
const isCfg=m=>!['user','priv'].includes(m);
function prompt(d){
 if(d.type==='pc')return d.name+'> ';
 if(isLx(d)){if(d.type==='attacker')return 'root@kali:~# ';const u=d.root||!d.lxu?'root':d.lxu;return u+'@'+d.name.toLowerCase()+(u==='root'?':~# ':':~$ ')}
 const c=d.cli,m=c.mode;
 const s={user:'>',priv:'#',conf:'(config)#',vlan:'(config-vlan)#',router:'(config-router)#',dhcp:'(dhcp-config)#'}[m]||(c.ctx&&c.ctx.length>1?'(config-if-range)#':c.ctx&&c.ctx[0].includes('.')?'(config-subif)#':'(config-if)#');
 return d.name+s}
function ios(d,line){
 const t=line.trim().split(/\s+/).filter(Boolean);if(!t.length)return'';
 const c=d.cli,Mo=c.mode;
 if(!isCfg(Mo))return execMode(d,t,false);
 if(KW(t[0],['do'])==='do')return execMode(d,t.slice(1),true);
 const w=KW(t[0],['end','exit']);
 if(w==='end'&&t.length===1){c.mode='priv';c.ctx=null;return''}
 if(w==='exit'&&t.length===1){c.mode=Mo==='conf'?'priv':'conf';c.ctx=null;return''}
 let r;
 if(Mo==='if'){r=cIf(d,t);if(r!==undefined)return r}
 if(Mo==='vlan'){r=cVlan(d,t);if(r!==undefined)return r}
 if(Mo==='router'){r=cRouter(d,t);if(r!==undefined)return r}
 if(Mo==='dhcp'){r=cDhcp(d,t);if(r!==undefined)return r}
 r=cConf(d,t);if(r!==undefined)return r;
 return INV}
function execMode(d,t,isDo){
 const c=d.cli,pr=isDo||c.mode!=='user';if(!t.length)return isDo?INC:'';
 const k=KW(t[0],pr?['enable','disable','configure','show','ping','traceroute','write','copy','exit','logout','clear','help','reload','terminal']:['enable','show','ping','traceroute','exit','logout','help','clear']);
 if(k==='?amb')return AMB(t[0]);
 switch(k){
  case 'enable':c.mode='priv';return'';
  case 'disable':c.mode='user';return'';
  case 'configure':if(!t[1]||KW(t[1],['terminal'])==='terminal'){c.mode='conf';c.ctx=null;return 'Enter configuration commands, one per line.  End with CNTL/Z.'}return INV;
  case 'show':return show(d,t.slice(1));
  case 'ping':return iosPing(d,t[1]);
  case 'traceroute':return iosTrace(d,t[1]);
  case 'write':d.saved=true;return 'Building configuration...\n[OK]';
  case 'copy':if(t[1]&&/^run/i.test(t[1])){d.saved=true;return 'Destination filename [startup-config]?\nBuilding configuration...\n[OK]'}return INV;
  case 'exit':case 'logout':c.mode='user';return'';
  case 'clear':return '\x00clear';
  case 'help':return help(d);
  case 'terminal':return'';
  case 'reload':return TL('» Simulyatorda reload lazım deyil: dəyişikliklər dərhal tətbiq olunur.');
 }
 if(!pr&&KW(t[0],['configure','write','copy','disable'])&&KW(t[0],['configure','write','copy','disable'])!=='?amb')return TL('% Bu əmr üçün əvvəlcə "enable" yazın.');
 return INV}
function cConf(d,t){
 const c=d.cli;const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;if(!a.length)return INC;
 const k=KW(a[0],['hostname','interface','vlan','ip','router','access-list','enable','service','banner','line','spanning-tree','cdp','lldp','username']);
 if(k==='?amb')return AMB(a[0]);
 switch(k){
  case 'hostname':if(!a[1])return INC;d.name=a[1].slice(0,20);return'';
  case 'interface':{if(!a[1])return INC;
   if(a[1].length>1&&KW(a[1],['range'])==='range'){const l=parseRange(d,a.slice(2));if(!l)return INV;c.mode='if';c.ctx=l;return''}
   if(no){const n=normIf(d,a.slice(1).join(''));if(n&&n.includes('.')){delete d.ifs[n];return''}return INV}
   const n=normIf(d,a.slice(1).join(''),true);if(!n)return INV;c.mode='if';c.ctx=[n];return''}
  case 'vlan':{if(d.type!=='switch')return INV;const ids=parseVl(a[1]);if(!ids)return INV;
   if(no){ids.forEach(v=>{if(v!==1)delete d.vlans[v]});return''}
   ids.forEach(v=>{if(!d.vlans[v])d.vlans[v]=defName(v)});c.mode='vlan';c.ctx=ids;return''}
  case 'ip':{const k2=KW(a[1],['route','routing','domain-name','default-gateway','ssh','name-server','dhcp','nat']);if(k2==='route')return ipRoute(d,a.slice(2),no);
   if((k2==='dhcp'||k2==='nat')&&d.type==='switch')return INV;
   if(k2==='dhcp'){const k3=KW(a[2],['excluded-address','pool']);
    if(k3==='pool'){if(!a[3])return INC;if(no){delete d.pools[a[3]];return''}d.pools[a[3]]=d.pools[a[3]]||{name:a[3],net:null,m:null,gw:null,dns:null};c.mode='dhcp';c.ctx=a[3];return''}
    if(k3==='excluded-address'){const x=ip2n(a[3]),y=a[4]?ip2n(a[4]):x;if(x==null||y==null)return a[3]?INV:INC;if(no){d.excl=d.excl.filter(e=>!(e[0]===x&&e[1]===y));return''}if(!d.excl.some(e=>e[0]===x&&e[1]===y))d.excl.push([x,y]);return''}
    return INV}
   if(k2==='nat'){if(no){d.natRule=null;d.nat={};return''}
    if(KW(a[2],['inside'])!=='inside'||KW(a[3],['source'])!=='source'||KW(a[4],['list'])!=='list'||!/^\d+$/.test(a[5]||'')||KW(a[6],['interface'])!=='interface')return a.length<8?INC:INV;
    const n=normIf(d,a[7]);if(!n)return INV;d.natRule={acl:+a[5],ifn:n,ovl:KW(a[8]||'',['overload'])==='overload'};return''}if(k2&&k2!=='?amb')return'';return INV}
  case 'router':{if(d.type==='switch'||KW(a[1],['ospf'])!=='ospf')return INV;if(!/^\d+$/.test(a[2]||''))return INC;if(no){d.ospf=null;return''}if(!d.ospf)d.ospf={pid:+a[2],nets:[]};c.mode='router';return''}
  case 'access-list':return aclCmd(d,a.slice(1),no);
  case 'enable':case 'service':case 'banner':case 'line':case 'spanning-tree':case 'cdp':case 'lldp':case 'username':return'';
 }
 return undefined}
function ipRoute(d,a,no){
 const n=ip2n(a[0]),m=ip2n(a[1]);if(n==null||m==null||!isMask(m))return INV;
 if(net(n,m)!==n)return '%Inconsistent address and mask';
 if(no){const nh=ip2n(a[2]);d.routes=d.routes.filter(r=>!(r.net===n&&r.m===m&&(nh==null||r.nh===nh)));return''}
 if(!a[2])return INC;const nh=ip2n(a[2]);let r;
 if(nh!=null)r={net:n,m,nh};else{const ifn=normIf(d,a[2]);if(!ifn)return INV;r={net:n,m,ifn}}
 if(a[3]&&/^\d+$/.test(a[3]))r.ad=+a[3];
 d.routes=d.routes.filter(x=>!(x.net===r.net&&x.m===r.m&&x.nh===r.nh&&x.ifn===r.ifn));d.routes.push(r);return''}
function aclCmd(d,a,no){
 if(!/^\d+$/.test(a[0]||''))return INV;const num=+a[0];
 if(no){delete d.acls[num];return''}
 const std=num>=1&&num<=99,ext=num>=100&&num<=199;if(!std&&!ext)return INV;
 const act=KW(a[1],['permit','deny','remark']);if(act==='remark')return'';if(act!=='permit'&&act!=='deny')return INV;
 let i=2;const r={act,txt:a.slice(1).join(' ')};
 const addr=()=>{const x=a[i];if(!x)return null;const k=KW(x,['any','host']);if(k==='any'){i++;return{a:0,w:0xFFFFFFFF}}if(k==='host'){const h=ip2n(a[i+1]);if(h==null)return null;i+=2;return{a:h,w:0}}const h=ip2n(x);if(h==null)return null;const w=ip2n(a[i+1]);if(w!=null){i+=2;return{a:h,w}}i++;return{a:h,w:0}};
 if(std){r.std=true;r.s=addr();if(!r.s||i<a.length&&KW(a[i],['log'])!=='log')return INV}
 else{r.p=KW(a[i],['ip','tcp','udp','icmp']);if(!r.p||r.p==='?amb')return INV;i++;
  r.s=addr();if(!r.s)return INV;
  if(a[i]&&KW(a[i],['eq'])==='eq'){if(r.p!=='tcp'&&r.p!=='udp')return INV;r.sp=portOf(a[i+1]);if(r.sp==null)return INV;i+=2}
  r.d=addr();if(!r.d)return INV;
  if(a[i]&&KW(a[i],['eq'])==='eq'){if(r.p!=='tcp'&&r.p!=='udp')return INV;r.port=portOf(a[i+1]);if(r.port==null)return INV;i+=2}
  if(r.p==='icmp'&&a[i]&&/^echo/i.test(a[i]))i++;
  if(a[i]&&KW(a[i],['established'])==='established'){r.est=true;i++}
  if(a[i]&&KW(a[i],['log'])==='log')i++;
  if(i<a.length)return INV}
 (d.acls[num]=d.acls[num]||[]).push(r);return''}
function cIf(d,t){
 const L=d.cli.ctx;const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;if(!a.length)return INC;
 const k=KW(a[0],['ip','shutdown','switchport','encapsulation','description','duplex','speed','spanning-tree','cdp','negotiation']);
 if(k==='?amb')return AMB(a[0]);
 const each=fn=>{for(const n of L){const r=fn(d.ifs[n],n);if(r)return r}return''};
 switch(k){
  case 'shutdown':{const ms=[];for(const n of L){const f=d.ifs[n];const was=f.shut;f.shut=!no;if(was===f.shut)continue;const ln=longIf(n);
    if(no){const u=lineUp(d,n);ms.push('%LINK-3-UPDOWN: Interface '+ln+', changed state to '+(u?'up':'down'));if(u)ms.push('%LINEPROTO-5-UPDOWN: Line protocol on Interface '+ln+', changed state to up')}
    else ms.push('%LINK-5-CHANGED: Interface '+ln+', changed state to administratively down','%LINEPROTO-5-UPDOWN: Line protocol on Interface '+ln+', changed state to down')}
   return ms.join('\n')}
  case 'description':return each(f=>{f.desc=no?'':a.slice(1).join(' ')});
  case 'duplex':case 'speed':case 'spanning-tree':case 'cdp':case 'negotiation':return'';
  case 'ip':{const k2=KW(a[1],['address','access-group','helper-address','ospf','nat']);if(!k2)return undefined;if(d.type==='switch')return INV;
   if(k2==='address'){if(no)return each(f=>{f.ip=null;f.mask=null});
    const ip=ip2n(a[2]),m=ip2n(a[3]);if(ip==null)return INV;if(m==null)return INC;if(!isMask(m)||m===0)return '% Bad mask '+a[3]+' for address '+a[2];
    if(L.length>1)return INV;const n=L[0],f=d.ifs[n];
    if(n.includes('.')&&f.enc==null)return TL('% Configuring IP routing on a LAN subinterface is only allowed if that\nsubinterface is already configured as part of an IEEE 802.10, IEEE 802.1Q,\nor ISL vLAN.  (Əvvəlcə: encapsulation dot1Q <vlan>)');
    const hb=(ip&~m)>>>0;if(mlen(m)<31&&(hb===0||hb===((~m)>>>0)))return '% Bad mask /'+mlen(m)+' for address '+a[2];
    for(const o in d.ifs){if(o===n)continue;const g=d.ifs[o];if(g.ip!=null&&same(g.ip,ip,g.mask<m?g.mask:m))return '% '+n2ip(net(ip,m))+' overlaps with '+longIf(o)}
    f.ip=ip;f.mask=m;return''}
   if(k2==='helper-address'){if(no)return each(f=>{f.helper=null});const h=ip2n(a[2]);if(h==null)return a[2]?INV:INC;return each(f=>{f.helper=h})}
   if(k2==='nat'&&a.length>3)return undefined;
   if(k2==='nat'){const dd=KW(a[2],['inside','outside']);if(!dd||dd==='?amb')return INC;return each(f=>{f.nat=no?null:(dd==='inside'?'in':'out')})}
   if(k2==='access-group'){
    if(no){const dd=KW(a[a.length-1],['in','out']);return each(f=>{if(dd==='in')f.aclIn=null;else if(dd==='out')f.aclOut=null})}
    const dir=KW(a[3],['in','out']);if(!/^\d+$/.test(a[2]||'')||!dir||dir==='?amb')return INV;return each(f=>{if(dir==='in')f.aclIn=+a[2];else f.aclOut=+a[2]})}
   if(k2==='?amb')return AMB(a[1]);return''}
  case 'switchport':{if(d.type!=='switch')return INV;const k2=KW(a[1],['mode','access','trunk','nonegotiate','port-security']);
   if(k2==='mode'){const md=KW(a[2],['access','trunk','dynamic']);if(md==='access'||md==='trunk')return each(f=>{f.mode=md});if(md==='dynamic')return each(f=>{f.mode='access'});return INV}
   if(k2==='access'){if(KW(a[2],['vlan'])!=='vlan')return INV;if(no)return each(f=>{f.av=1});const v=+a[3];if(!(v>=1&&v<=4094))return INV;let msg='';if(!d.vlans[v]){d.vlans[v]=defName(v);msg='% Access VLAN does not exist. Creating vlan '+v}each(f=>{f.av=v});return msg}
   if(k2==='trunk'){const k3=KW(a[2],['allowed','native','encapsulation']);if(k3==='encapsulation')return'';
    if(k3==='native'){if(no)return each(f=>{f.native=1});const v=+a[4];if(KW(a[3],['vlan'])!=='vlan'||!(v>=1&&v<=4094))return INV;return each(f=>{f.native=v})}
    if(k3==='allowed'){if(no)return each(f=>{f.allowed=null});if(KW(a[3],['vlan'])!=='vlan')return INV;const op=(a[4]||'').toLowerCase();
     if(op==='all')return each(f=>{f.allowed=null});if(op==='none')return each(f=>{f.allowed=[]});
     if(['add','remove','except'].includes(op)){const l=parseVl(a[5]);if(!l)return INV;return each(f=>{
      if(op==='add'){if(f.allowed)f.allowed=[...new Set(f.allowed.concat(l))].sort((x,y)=>x-y)}
      else{const s=new Set(op==='remove'&&f.allowed?f.allowed:range(1,4094));l.forEach(v=>s.delete(v));f.allowed=[...s]}})}
     const l=parseVl(a[4]);if(!l)return INV;return each(f=>{f.allowed=l})}
    return INV}
   if(k2&&k2!=='?amb')return'';return INV}
  case 'encapsulation':{const n=L[0];if(!n.includes('.'))return TL('% Encapsulation is not supported on this interface (alt-interfeys lazımdır, məs. Gi0/0.10)');if(KW(a[1],['dot1q'])!=='dot1q')return INV;const v=+a[2];if(!(v>=1&&v<=4094))return INV;d.ifs[n].enc=v;return''}
 }
 return undefined}
function cDhcp(d,t){const p=d.pools[d.cli.ctx];const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;const k=KW(a[0],['network','default-router','dns-server','domain-name','lease']);
 if(k==='network'){const n=ip2n(a[1]);const m=a[2]&&a[2].startsWith('/')?lmask(+a[2].slice(1)):ip2n(a[2]);if(n==null||m==null||!isMask(m))return a.length<3?INC:INV;p.net=net(n,m);p.m=m;return''}
 if(k==='default-router'){if(no){p.gw=null;return''}const g=ip2n(a[1]);if(g==null)return a[1]?INV:INC;p.gw=g;return''}
 if(k==='dns-server'){if(no){p.dns=null;return''}const g=ip2n(a[1]);if(g==null)return a[1]?INV:INC;p.dns=g;return''}
 if(k==='domain-name'||k==='lease')return'';return undefined}
function cVlan(d,t){const k=KW(t[0],['name','no']);if(k==='name'){if(!t[1])return INC;d.cli.ctx.forEach(v=>d.vlans[v]=t.slice(1).join('_').slice(0,32));return''}if(k==='no'&&KW(t[1],['name'])==='name'){d.cli.ctx.forEach(v=>d.vlans[v]=defName(v));return''}return undefined}
function cRouter(d,t){const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;const k=KW(a[0],['network','router-id','passive-interface','default-information','log-adjacency-changes','auto-cost']);
 if(k==='network'){const ad=ip2n(a[1]),w=ip2n(a[2]);if(ad==null||w==null||KW(a[3],['area'])!=='area'||!/^\d+$/.test(a[4]||''))return a.length<5?INC:INV;
  const st={a:(ad&~w)>>>0,w,area:+a[4]};d.ospf.nets=d.ospf.nets.filter(s=>!(s.a===st.a&&s.w===st.w));if(!no)d.ospf.nets.push(st);return''}
 if(k&&k!=='?amb')return'';return undefined}

/* show */
function show(d,a){
 const k=KW(a[0],['running-config','startup-config','ip','vlan','interfaces','access-lists','version','arp','clock','cdp','mac','mac-address-table','logging']);
 if(k==='?amb')return AMB(a[0]);if(!k)return a[0]?INV:INC;
 if(k==='running-config'||k==='startup-config')return runcfg(d);
 if(k==='version')return 'Cisco IOS Software, NetOps Simulator Software (C2900-UNIVERSALK9-M), Version 15.7(3)M\n'+d.name+' uptime is 42 days, 3 hours\nProcessor board ID FTX1842A0B1';
 if(k==='clock')return '*'+new Date().toTimeString().slice(0,8)+'.000 AZT '+new Date().toDateString();
 if(k==='arp')return showArp(d);
 if(k==='vlan')return d.type==='switch'?showVlan(d):INV;
 if(k==='cdp')return KW(a[1],['neighbors'])==='neighbors'?showCdp(d):'Global CDP information:\n        Sending CDP packets every 60 seconds';
 if(k==='mac'||k==='mac-address-table')return d.type==='switch'?showMac(d):INV;
 if(k==='logging')return 'Syslog logging: enabled\n    Console logging: level debugging\n    Buffer logging:  level informational\n\nLog Buffer (8192 bytes):\n'+(d.log.filter(l=>/^%[A-Z]+-\d-/.test(l[1])).slice(-15).map(l=>'*Dec 15 '+new Date().toTimeString().slice(0,8)+': '+l[1]).join('\n'));
 if(k==='access-lists')return showAcl(d);
 if(k==='interfaces'){const s=KW(a[1],['trunk','status','brief','description']);if(s==='trunk')return showTrunk(d);if(s==='status')return showStatus(d);if(s==='description')return showDesc(d);return brief(d)}
 if(k==='ip'){const s=KW(a[1],['interface','route','ospf','arp','protocols','dhcp','nat']);
  if(s==='dhcp'){const s2=KW(a[2],['binding','pool']);return s2==='pool'?showPool(d):s2==='binding'?showBind(d):INC}
  if(s==='nat')return showNat(d);
  if(s==='interface')return brief(d);if(s==='route')return d.type==='switch'?'Default gateway is not set':showRoute(d);
  if(s==='ospf')return KW(a[2],['neighbor'])==='neighbor'?showNb(d):(d.ospf?' Routing Process "ospf '+d.ospf.pid+'"\n Number of areas in this router is 1. 1 normal 0 stub 0 nssa':'%OSPF: Router process not running');
  if(s==='protocols')return d.ospf?'Routing Protocol is "ospf '+d.ospf.pid+'"':'*** IP Routing is NSF aware ***';
  if(s==='arp')return show(d,['arp']);return INC}
 return INV}
function showArp(d){const L=['Protocol  Address          Age (min)  Hardware Addr   Type   Interface'];
 for(const n of srt(d)){const f=d.ifs[n];if(f.ip==null||!lineUp(d,n))continue;L.push('Internet  '+pad(n2ip(f.ip),17)+pad('-',11)+pad(macOf(d.id,n),16)+'ARPA   '+longIf(n));
  for(const e of segment(d,n)){if(e.d===d)continue;const g=e.d.ifs[e.n];if(!g||g.ip==null||!same(g.ip,f.ip,f.mask))continue;L.push('Internet  '+pad(n2ip(g.ip),17)+pad(String(rnd(0,9)),11)+pad(macOf(e.d.id,e.n),16)+'ARPA   '+longIf(n))}}
 return L.join('\n')}
function ifStat(d,n){const f=d.ifs[n];if(f.shut)return['administratively down','down'];const u=lineUp(d,n);return[u?'up':'down',u?'up':'down']}
function brief(d){const L=['Interface                  IP-Address      OK? Method Status                Protocol'];
 for(const n of Object.keys(d.ifs).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true}))){const f=d.ifs[n],s=ifStat(d,n);L.push(pad(longIf(n),27)+pad(f.ip!=null?n2ip(f.ip):'unassigned',16)+'YES '+pad(f.ip!=null?'manual':'unset',7)+pad(s[0],22)+s[1])}
 return L.join('\n')}
function runcfg(d){
 const L=['Building configuration...','','Current configuration : '+(1200+rnd(0,600))+' bytes','!','hostname '+d.name,'!'];
 if(d.type==='switch')Object.keys(d.vlans).map(Number).sort((a,b)=>a-b).forEach(v=>{if(v===1)return;L.push('vlan '+v);if(d.vlans[v]!==defName(v))L.push(' name '+d.vlans[v]);L.push('!')});
 d.excl.forEach(e=>L.push('ip dhcp excluded-address '+n2ip(e[0])+(e[1]!==e[0]?' '+n2ip(e[1]):'')));if(d.excl.length)L.push('!');
 Object.values(d.pools).forEach(p=>{L.push('ip dhcp pool '+p.name);if(p.net!=null)L.push(' network '+n2ip(p.net)+' '+n2ip(p.m));if(p.gw!=null)L.push(' default-router '+n2ip(p.gw));if(p.dns!=null)L.push(' dns-server '+n2ip(p.dns));L.push('!')});
 for(const n of Object.keys(d.ifs).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true}))){const f=d.ifs[n];L.push('interface '+longIf(n));if(f.desc)L.push(' description '+f.desc);
  if(d.type==='switch'){if(f.mode==='trunk'){if(f.native!==1)L.push(' switchport trunk native vlan '+f.native);if(f.allowed)L.push(' switchport trunk allowed vlan '+fmtVl(f.allowed));L.push(' switchport mode trunk')}else{if(f.av!==1)L.push(' switchport access vlan '+f.av);L.push(' switchport mode access')}}
  else{if(f.enc!=null)L.push(' encapsulation dot1Q '+f.enc);L.push(f.ip!=null?' ip address '+n2ip(f.ip)+' '+n2ip(f.mask):' no ip address');if(f.helper!=null)L.push(' ip helper-address '+n2ip(f.helper));if(f.nat)L.push(' ip nat '+(f.nat==='in'?'inside':'outside'));if(f.aclIn!=null)L.push(' ip access-group '+f.aclIn+' in');if(f.aclOut!=null)L.push(' ip access-group '+f.aclOut+' out')}
  if(f.shut)L.push(' shutdown');L.push('!')}
 if(d.ospf){L.push('router ospf '+d.ospf.pid);d.ospf.nets.forEach(s=>L.push(' network '+n2ip(s.a)+' '+n2ip(s.w)+' area '+s.area));L.push('!')}
 if(d.natRule)L.push('ip nat inside source list '+d.natRule.acl+' interface '+longIf(d.natRule.ifn)+(d.natRule.ovl?' overload':''));
 d.routes.forEach(r=>L.push('ip route '+n2ip(r.net)+' '+n2ip(r.m)+' '+(r.ifn?longIf(r.ifn):n2ip(r.nh))+(r.ad?' '+r.ad:'')));
 for(const [n,a] of Object.entries(d.acls))a.forEach(r=>L.push('access-list '+n+' '+r.txt));
 L.push('!','line vty 0 4',' login local',' transport input ssh','!','end');return L.join('\n')}
function showRoute(d){
 const r=rtable(d).slice().sort((a,b)=>a.net-b.net||b.m-a.m);const def=r.find(x=>x.net===0&&x.m===0);
 const L=['Codes: L - local, C - connected, S - static, O - OSPF','       * - candidate default','',def?'Gateway of last resort is '+(def.nh!=null?n2ip(def.nh):longIf(def.ifn))+' to network 0.0.0.0':'Gateway of last resort is not set',''];
 for(const x of r){const p=n2ip(x.net)+'/'+mlen(x.m);
  if(x.t==='C'){L.push(pad('C',9)+p+' is directly connected, '+longIf(x.ifn));L.push(pad('L',9)+n2ip(x.ip)+'/32 is directly connected, '+longIf(x.ifn))}
  else if(x.t==='S')L.push(pad(x.net===0&&x.m===0?'S*':'S',9)+p+' ['+x.ad+'/0] '+(x.nh!=null?'via '+n2ip(x.nh):'is directly connected, '+longIf(x.ifn)));
  else L.push(pad('O',9)+p+' [110/'+(x.metric+1)+'] via '+n2ip(x.nh)+', 00:0'+rnd(1,9)+':'+rnd(10,59)+', '+longIf(x.ifn))}
 return L.join('\n')}
const macOf=(id,n)=>{let h=7;for(const c of id+'|'+n)h=(h*31+c.charCodeAt(0))>>>0;const x=h.toString(16).padStart(8,'0');return '00'+x.slice(0,2)+'.'+x.slice(2,6)+'.'+x.slice(6,8)+'0'+(n.length%10)};
const srt=d=>Object.keys(d.ifs).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true}));
function showStatus(d){const L=['Port      Name               Status       Vlan       Duplex  Speed  Type'];
 for(const n of srt(d)){if(n.includes('.'))continue;const f=d.ifs[n];const st=f.shut?'disabled':lineUp(d,n)?'connected':'notconnect';
  L.push(pad(n,10)+pad((f.desc||'').slice(0,18),19)+pad(st,13)+pad(d.type==='switch'?(f.mode==='trunk'?'trunk':f.av):'routed',11)+pad(st==='connected'?'a-full':'auto',8)+pad(st==='connected'?(n.startsWith('Gi')?'a-1000':'a-100'):'auto',7)+(n.startsWith('Gi')?'10/100/1000BaseTX':'10/100BaseTX'))}return L.join('\n')}
function showDesc(d){return ['Interface                      Status         Protocol Description',...srt(d).map(n=>{const s=ifStat(d,n);return pad(n,31)+pad(s[0]==='administratively down'?'admin down':s[0],15)+pad(s[1],9)+(d.ifs[n].desc||'')})].join('\n')}
function showMac(d){const L=['          Mac Address Table','-------------------------------------------','','Vlan    Mac Address       Type        Ports','----    -----------       --------    -----'];let c=0;
 for(const n of srt(d)){const f=d.ifs[n];if(!lineUp(d,n))continue;const nb=W.pm[d.id+'|'+n];const nd=W.devs[nb.d];
  const vls=f.mode==='trunk'?Object.keys(d.vlans).map(Number).filter(v=>allowed(f,v)):[f.av];
  vls.forEach(v=>{L.push(pad(String(v).padStart(4),8)+pad(macOf(nd.id,nb.p),18)+pad('DYNAMIC',12)+n);c++})}
 L.push('Total Mac Addresses for this criterion: '+c);return L.join('\n')}
function showCdp(d){const L=['Capability Codes: R - Router, S - Switch, H - Host, I - IGMP','','Device ID        Local Intrfce     Holdtme    Capability  Platform     Port ID'];
 for(const n of srt(d)){if(n.includes('.'))continue;const nb=W.pm[d.id+'|'+n];if(!nb||!lineUp(d,n))continue;const nd=W.devs[nb.d];if(!['router','fw','switch'].includes(nd.type))continue;
  const sh=x=>x.replace(/^Gi/,'Gig ').replace(/^Fa/,'Fas ');L.push(pad(nd.name,17)+pad(sh(n),18)+pad(String(120+rnd(10,59)),11)+pad(nd.type==='switch'?'S I':'R B S I',12)+pad(nd.type==='switch'?'WS-C2960X':'ISR4331',13)+sh(nb.p))}
 return L.join('\n')}
function showPool(d){const ps=Object.values(d.pools);if(!ps.length)return '';return ps.map(p=>{const used=Object.keys(d.leases).filter(ip=>p.net!=null&&same(+ip,p.net,p.m)).length;const tot=p.m!=null?((~p.m)>>>0)-1:0;
 return 'Pool '+p.name+' :\n Utilization mark (high/low)    : 100 / 0\n Total addresses                : '+tot+'\n Leased addresses               : '+used+'\n Network                        : '+(p.net!=null?n2ip(p.net)+'/'+mlen(p.m):TL('(təyin edilməyib)'))+'\n Default router                 : '+(p.gw!=null?n2ip(p.gw):TL('(yoxdur)'))+'\n DNS server                     : '+(p.dns!=null?n2ip(p.dns):TL('(yoxdur)'))}).join('\n\n')}
function showBind(d){const L=['Bindings from all pools not associated with VRF:','IP address      Client-ID/              Lease expiration        Type','                Hardware address','----------------------------------------------------------------------'];
 Object.entries(d.leases).forEach(([ip,id])=>L.push(pad(n2ip(+ip),16)+pad('01'+macOf(id,'eth0'),24)+pad('Dec 16 2026 09:00 AM',24)+'Automatic'));return L.join('\n')}
function showNat(d){const L=['Pro  Inside global         Inside local          Outside local         Outside global'];if(!d.natRule)return '';const g=d.ifs[d.natRule.ifn].ip;
 Object.entries(d.nat).forEach(([o,x],i)=>{const pt=1024+i;L.push(pad(x.p,5)+pad(n2ip(g)+':'+pt,22)+pad(n2ip(x.ins)+':'+pt,22)+pad(n2ip(+o)+':'+pt,22)+n2ip(+o)+':'+pt)});return L.join('\n')}
function showVlan(d){const L=['VLAN Name                             Status    Ports','---- -------------------------------- --------- -------------------------------'];
 Object.keys(d.vlans).map(Number).sort((a,b)=>a-b).forEach(v=>{const ps=Object.keys(d.ifs).filter(n=>d.ifs[n].mode==='access'&&d.ifs[n].av===v);L.push(pad(v,5)+pad(d.vlans[v],33)+pad('active',10)+ps.join(', '))});return L.join('\n')}
function showTrunk(d){const tr=Object.keys(d.ifs).filter(n=>d.ifs[n].mode==='trunk');if(!tr.length)return '';
 return ['Port        Mode         Encapsulation  Status        Native vlan',...tr.map(n=>pad(n,12)+pad('on',13)+pad('802.1q',15)+pad(lineUp(d,n)?'trunking':'not-trunking',14)+d.ifs[n].native),'','Port        Vlans allowed on trunk',...tr.map(n=>pad(n,12)+(d.ifs[n].allowed?fmtVl(d.ifs[n].allowed):'1-4094'))].join('\n')}
function showAcl(d){const L=[];for(const [n,a] of Object.entries(d.acls)){L.push((+n<100?'Standard':'Extended')+' IP access list '+n);a.forEach((r,i)=>L.push('    '+(i+1)*10+' '+r.txt))}return L.join('\n')}
function showNb(d){const o=ospfAll().adj[d.id]||[];const L=['Neighbor ID     Pri   State           Dead Time   Address         Interface'];
 o.forEach(a=>{const nd=W.devs[a.nb];const rid=Math.max(...Object.values(nd.ifs).filter(f=>f.ip!=null).map(f=>f.ip));L.push(pad(n2ip(rid),16)+pad('1',6)+pad('FULL/  -',16)+pad('00:00:3'+rnd(1,9),12)+pad(n2ip(a.nh),16)+longIf(a.ifn))});return L.join('\n')}
function iosPing(d,arg){
 const ip=ip2n(arg);if(ip==null)return arg?'% Unrecognized host or address, or protocol not running.':INC;
 const r=probe(d,ip);animProbe(r);
 let s='Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to '+arg+', timeout is 2 seconds:\n';
 if(r.ok){const first=!d.arp.has(ip)&&!ownIp(d,ip);d.arp.add(ip);s+=first?'.!!!!\nSuccess rate is 80 percent (4/5), round-trip min/avg/max = 1/2/4 ms':'!!!!!\nSuccess rate is 100 percent (5/5), round-trip min/avg/max = 1/1/3 ms'}
 else s+=(r.acl?'U.U.U':'.....')+'\nSuccess rate is 0 percent (0/5)\n» '+r.why;
 return s}
function iosTrace(d,arg){const ip=ip2n(arg);if(ip==null)return INC;const r=probe(d,ip);animProbe(r);
 const L=['Type escape sequence to abort.','Tracing the route to '+arg,''];(r.fwd.hops||[]).forEach((h,i)=>L.push(pad(' '+(i+1),4)+n2ip(h.ip)+' '+rnd(1,4)+' msec '+rnd(1,4)+' msec '+rnd(1,4)+' msec'));
 if(!r.ok){const n=(r.fwd.hops||[]).length;L.push(pad(' '+(n+1),4)+'*  *  *',pad(' '+(n+2),4)+'*  *  *','» '+r.why)}return L.join('\n')}


/* ---------- access: jump host, SSH, console, sudo, PAM ---------- */
const JMP={id:'JUMP',type:'jump',name:'noc-jump01',log:[],ifs:{},cli:{mode:'user'}};
let AUTH=null;
const CD=()=>cur==='JUMP'?JMP:W.devs[cur];
const gated=d=>!!d&&['router','fw','switch','server'].includes(d.type);
const TYP={router:'router',fw:'firewall',switch:'switch',pc:'PC',server:'Linux server',attacker:'Kali Linux',cloud:'ISP'};
function creds(){const n=((M&&M.def.tk.id.match(/\d+/))||['0'])[0].slice(-4);return {net:{u:'netadmin',p:'Nt#'+n+'!Az'},lx:{u:'sysadmin',p:'Lx#'+n+'!Az'}}}
const credOf=d=>creds()[d&&d.type==='server'?'lx':'net'];
function findDev(h){h=String(h||'').toLowerCase().replace(/\.corp\.az$/,'');const ip=ip2n(h);return Object.values(W.devs).find(d=>gated(d)&&((ip!=null&&d.mg===ip)||d.name.toLowerCase()===h))}
function audit(t){if(M)M.audit.push([new Date().toTimeString().slice(0,5),t])}
function inv(){const L=[TL('CI (hostname)        Növ            İdarəetmə IP     Giriş'),'-------------------  -------------  ---------------  ------------------------------'];
 Object.values(W.devs).forEach(d=>L.push(pad(d.name,21)+pad(TYP[d.type],15)+pad(d.mg!=null?n2ip(d.mg):'—',17)+(d.type==='cloud'?TL('provayder (giriş yoxdur)'):d.type==='pc'?TL('uzaq dəstək: xəritədə klik'):d.type==='attacker'?TL('pentest VM: xəritədə klik'):d.mg!=null?'ssh '+credOf(d).u+'@'+n2ip(d.mg):'console '+d.name+(d.fresh?'  (factory default)':''))));
 return L.join('\n')+TL('\n\nParollar: NetDesk tiketində "PAM" bölməsi (və ya iş sahəsində PAM düyməsi).')}
const HELPJ=[['inventory',TL('Tiketə bağlı CI-lər (CMDB) və idarəetmə IP-ləri')],[TL('ssh <istifadəçi>@<ip|host>'),TL('SSH sessiyası, məs: ssh netadmin@10.99.1.11')],['console <hostname>',TL('Konsol serveri (IP-si olmayan cihazlar) / vSphere konsolu')],['nslookup <host>',TL('Ad → idarəetmə IP')],['ping <host>',TL('OOB şəbəkədə əlçatanlıq')],['clear',TL('Ekranı təmizlə')]].map(([a,b])=>'  '+pad(a,32)+b).join('\n');
function jumpExec(line){
 const t=line.trim().split(/\s+/).filter(Boolean);if(!t.length)return'';const c=t[0].toLowerCase();
 switch(c){
  case 'help':case '?':return HELPJ;
  case 'clear':return '\x00clear';
  case 'whoami':return 'netadmin';
  case 'hostname':return 'noc-jump01';
  case 'inventory':case 'cmdb':return inv();
  case 'ls':return 'inventory.txt  runbooks/';
  case 'cat':return t[1]==='inventory.txt'?inv():'cat: '+(t[1]||'')+': No such file or directory';
  case 'nslookup':case 'host':case 'dig':{if(!t[1])return 'Usage: nslookup HOST';const d=findDev(t[1]);if(!d||d.mg==null)return "** server can't find "+t[1]+': NXDOMAIN';return 'Server:   10.99.0.53\nName:     '+d.name.toLowerCase()+'.corp.az\nAddress:  '+n2ip(d.mg)}
  case 'ping':{const a=t.filter(x=>!x.startsWith('-')).slice(1)[0];if(!a)return 'Usage: ping HOST';const d=findDev(a);if(!d||d.mg==null)return 'PING '+a+' 56(84) bytes of data.\n--- '+a+TL(' ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss\n» Bu ünvan idarəetmə (OOB) şəbəkəsində cavab vermir. "inventory" yazın.');
   return 'PING '+n2ip(d.mg)+' 56(84) bytes of data.\n'+range(1,3).map(i=>'64 bytes from '+n2ip(d.mg)+': icmp_seq='+i+' ttl=254 time='+(Math.random()+.6).toFixed(2)+' ms').join('\n')}
  case 'ssh':{let a=t.filter(x=>!x.startsWith('-')).slice(1).pop();if(!a)return 'usage: ssh [user@]hostname';let u='netadmin';if(a.includes('@'))[u,a]=a.split('@');
   const d=findDev(a);if(!d)return 'ssh: Could not resolve hostname '+a+TL(': Name or service not known\n» "inventory" ilə düzgün IP-yə baxın.');
   if(d.mg==null)return 'ssh: connect to host '+a+' port 22: No route to host\n» '+d.name+TL(' idarəetmə şəbəkəsində deyil. Konsolla qoşulun: console ')+d.name;
   if(d.sess){cur=d.id;return ''}
   AUTH={kind:'ssh',d,u,stage:'pw',tries:0};
   return (d.known?'':"The authenticity of host '"+n2ip(d.mg)+"' can't be established.\nED25519 key fingerprint is SHA256:"+btoa(d.id+d.name+'nx').replace(/=/g,'').slice(0,22)+".\nWarning: Permanently added '"+n2ip(d.mg)+"' (ED25519) to the list of known hosts.")+(d.type==='server'?'':TL('\n\n*** AUTHORIZED ACCESS ONLY · Bütün sessiyalar qeydə alınır ***\n'))}
  case 'console':{const a=t[1];if(!a)return 'usage: console <hostname>';const d=findDev(a);if(!d)return 'console: '+a+TL(' konsol serverində tapılmadı');
   if(d.sess){cur=d.id;return ''}
   const port=7001+Object.keys(W.devs).indexOf(d.id);
   if(d.fresh){openSess(d,'console');return 'Connected to '+d.name+' via cons-srv01:'+port+'. Escape: ~.'}
   AUTH={kind:'console',d,u:null,stage:'user',tries:0};
   return 'Connected to '+d.name+(d.type==='server'?' (vSphere web console)':' via cons-srv01:'+port)+'. Escape: ~.\n'}
 }
 return t[0]+TL(': command not found  ("help" yazın)')}
function authPrompt(){const a=AUTH,d=a.d;
 if(a.kind==='sudo')return '[sudo] password for '+d.lxu+': ';
 if(a.kind==='ssh')return a.u+'@'+n2ip(d.mg)+"'s password: ";
 return a.stage==='user'?(d.type==='server'?d.name.toLowerCase()+' login: ':'Username: '):'Password: '}
function authInput(v){const a=AUTH,d=a.d,host=a.kind==='sudo'?d:JMP,c=credOf(d);
 if(a.stage==='user'){print(host,authPrompt()+v,'in');a.u=v.trim();a.stage='pw';return}
 print(host,authPrompt(),'in');
 if(a.u===undefined)a.u=d.lxu;
 if((a.kind==='sudo'||a.u===c.u)&&v===c.p){AUTH=null;
  if(a.kind==='sudo'){d.sudoOk=true;audit('sudo: '+d.name);if(a.root){d.root=true}else{const r=hostExec(d,a.cmd);if(r==='\x00clear')d.log=[];else print(d,r)}return}
  openSess(d,a.kind);return}
 a.tries++;audit(TL('Uğursuz giriş cəhdi: ')+d.name+' ('+(a.u||'?')+')');sfx('bad');
 const msg=a.kind==='sudo'?'Sorry, try again.':a.kind==='ssh'?'Permission denied, please try again.':d.type==='server'?'Login incorrect':'% Login invalid';
 if(a.tries>=3){AUTH=null;print(host,a.kind==='sudo'?'sudo: 3 incorrect password attempts':a.kind==='ssh'?a.u+'@'+n2ip(d.mg)+': Permission denied (publickey,password).':msg,'er');print(host,TL('» İstifadəçi/parolu NetDesk tiketindəki PAM bölməsindən götürün')+(a.kind==='ssh'&&a.u!==c.u?TL(' (istifadəçi: ')+c.u+')':'')+'.','sim');return}
 print(host,msg,'er');if(a.kind==='console'){a.stage='user'}}
function openSess(d,how,stay){d.sess=true;d.known=true;audit((how==='https'?'Veb panel':how==='console'?TL('Konsol'):'SSH')+TL(' sessiyası açıldı: ')+d.name+(d.mg!=null?' ('+n2ip(d.mg)+')':''));
 if(d.type==='server'){d.root=false;print(d,'Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\nLast login: '+new Date().toDateString().slice(0,10)+' 08:02:11 2026 from 10.99.0.5','sys')}
 else{d.cli={mode:'user',ctx:null};print(d,d.fresh?TL('\nPress RETURN to get started!\n» Factory default: konfiqurasiya yoxdur, parol yoxdur.'):'\n*** '+d.name+' · AUTHORIZED ACCESS ONLY ***\n','sys')}
 if(how!=='https')print(JMP,how==='console'?'» '+d.name+TL(' konsoluna qoşuldunuz.'):'» '+d.name+TL(' ilə SSH sessiyası quruldu.'),'sim');
 if(!stay)cur=d.id;sfx('ok');renderMap();renderTerm();if(view==='gui')renderGui()}
function closeSess(d){d.sess=false;d.root=false;if(d.type!=='server')d.cli={mode:'user',ctx:null};audit(TL('Sessiya bağlandı: ')+d.name);
 print(d,'logout','o');print(JMP,'Connection to '+(d.mg!=null?n2ip(d.mg):d.name)+' closed.','o');cur='JUMP';changed();renderTerm()}
function needRoot(L){
 if(/^ip\s+(a|addr|address|r|route|link)\s+(add|del|set|flush)\b/.test(L)||/^ip\s+link\s+set\b/.test(L))return TL('RTNETLINK answers: Operation not permitted\n» Root hüququ lazımdır: əmrin əvvəlinə sudo yazın (və ya sudo -i).');
 if(/^(systemctl\s+(start|stop|restart|reload|enable|disable)|service\s+\S+\s+(start|stop|restart))\b/.test(L)){const sv=L.split(/\s+/)[2]||'';return 'Failed to '+L.split(/\s+/)[1]+' '+sv+TL('.service: Access denied\n» Root hüququ lazımdır: sudo ')+L}
 if(/^(iptables|iptables-save|netfilter-persistent|dhclient)\b/.test(L))return L.split(/\s+/)[0]+': Permission denied (you must be root)\n» sudo '+L;
 return null}
function guiLogin(d){const https='https://'+(d.mg!=null?n2ip(d.mg):d.name.toLowerCase());
 return '<div class="glog"><div class="gurl">'+esc(https)+'</div><div class="gbox"><b>'+esc(d.type==='fw'?'NGFW Manager':d.type==='server'?'Cockpit':d.type==='switch'?'Switch Web Console':'Router Web Console')+'</b><span>'+esc(d.name)+'</span>'+
  (d.mg==null?TL('<p class="gerr">Cihazın idarəetmə IP-si yoxdur — veb panel əlçatmazdır. Terminalda konsoldan istifadə edin.</p>'):
  TL('<label>İstifadəçi<input id="glu" autocomplete="off" value=""></label><label>Parol<input id="glp" type="password" autocomplete="off"></label><button class="gb" data-a="login">Daxil ol</button><p class="gerr" id="glerr"></p><small>Parol: NetDesk → tiket → PAM</small>'))+'</div></div>'}
function pamModal(){if(!M)return;const c=creds(),has=t=>Object.values(W.devs).some(d=>t(d));audit(TL('PAM: parol götürüldü (check-out)'));
 modal('<div class="hero"><small>CyberArk PAM · '+esc(M.def.tk.id)+TL('</small><h2>Giriş məlumatları</h2></div><div class="bd"><p>Parollar tiket müddətinə verilir və hər istifadə qeydə alınır.</p>')+
  (has(d=>gated(d)&&d.type!=='server')?TL('<div class="cred"><span>Şəbəkə cihazları</span><code>')+c.net.u+'</code><code>'+esc(c.net.p)+'</code></div>':'')+
  (has(d=>d.type==='server')?TL('<div class="cred"><span>Linux serverlər (sudo)</span><code>')+c.lx.u+'</code><code>'+esc(c.lx.p)+'</code></div>':'')+
  TL('<div class="row"><button class="pri" data-m="stay">Bağla</button></div></div>'),false)}

/* ---------- PC (VPCS) and Linux shells ---------- */
function hostExec(d,line){return isLx(d)?linux(d,line):vpcs(d,line)}
function setIp(d,ip,m,gw){d.ifs.eth0.ip=ip;d.ifs.eth0.mask=m;if(gw!==undefined)d.gw=gw;d.dhcp=false}
const poolFor=(d,gi)=>Object.values(d.pools).find(p=>p.net!=null&&same(gi,p.net,p.m));
function dhcpReq(pc){
 const segs=segment(pc,'eth0');let why=TL('DHCP serveri tapılmadı: bu VLAN-da nə DHCP pool, nə də ip helper-address (relay) var. Portun VLAN-ını və trunk-ı yoxlayın.');
 if(!lineUp(pc,'eth0'))why=TL('Link yoxdur: switch portu söndürülüb (shutdown) və ya qoşulmayıb.');
 for(const e of segs){if(!isR(e.d))continue;const gi=e.d.ifs[e.n].ip;let srv=null;
  if(poolFor(e.d,gi))srv=e.d;
  else if(e.d.ifs[e.n].helper!=null){const h=e.d.ifs[e.n].helper;const s=Object.values(W.devs).find(x=>isR(x)&&ownIp(x,h));
   if(!s||!probe(e.d,h).ok){why='Relay ('+e.d.name+TL(') DHCP serverə (')+n2ip(h)+TL(') çata bilmir.');continue}
   if(!poolFor(s,gi)){why=s.name+TL(' serverində ')+n2ip(net(gi,e.d.ifs[e.n].mask))+TL(' üçün pool yoxdur.');continue}
   if(!probe(s,gi).ok){why=TL('DHCP OFFER geri qayıtmır: ')+s.name+TL(' relay ünvanına (')+n2ip(gi)+TL(') marşrut bilmir.');continue}srv=s}
  if(!srv)continue;const p=poolFor(srv,gi);
  let ip=+(Object.keys(srv.leases).find(k=>srv.leases[k]===pc.id&&same(+k,p.net,p.m))||0);
  if(!ip){const used=new Set();Object.values(W.devs).forEach(x=>Object.values(x.ifs).forEach(f=>{if(f.ip!=null)used.add(f.ip)}));
   const last=((p.net|~p.m)>>>0)-1;for(let c=p.net+1;c<=last;c++){if(used.has(c)||srv.leases[c]||srv.excl.some(e=>c>=e[0]&&c<=e[1]))continue;ip=c;break}}
  if(!ip)return{err:'Pool '+p.name+TL(' tükənib')};srv.leases[ip]=pc.id;
  pc.ifs.eth0.ip=ip;pc.ifs.eth0.mask=p.m;pc.gw=p.gw;pc.dhcp=true;pc.dns=p.dns;return{ip,m:p.m,gw:p.gw,srv}}
 return{err:why}}
function dhcpCmd(d){const r=dhcpReq(d);if(r.err)return (d.type==='pc'?"DDD\nCan't find dhcp server":'DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3\nNo DHCPOFFERS received.')+'\n» '+r.err;
 return d.type==='pc'?'DDORA IP '+n2ip(r.ip)+'/'+mlen(r.m)+(r.gw!=null?' GW '+n2ip(r.gw):''):'DHCPDISCOVER on eth0\nDHCPOFFER of '+n2ip(r.ip)+' from '+r.srv.name+'\nDHCPACK of '+n2ip(r.ip)+'\nbound to '+n2ip(r.ip)}
function vpcs(d,line){
 const t=line.trim().split(/\s+/).filter(Boolean);if(!t.length)return'';
 const k=KW(t[0],['ip','show','ipconfig','ping','trace','tracert','curl','ssh','clear','help','?','dhcp']);
 if(k==='dhcp')return dhcpCmd(d);
 if(k==='?amb')return AMB(t[0]);
 if(k==='ip'){if(!t[1])return TL('Usage: ip ADDRESS MASK [GATEWAY]   məs: ip 192.168.1.10 255.255.255.0 192.168.1.1');
  if(KW(t[1],['dhcp'])==='dhcp')return dhcpCmd(d);
  let [a,l]=t[1].split('/');const ip=ip2n(a);if(ip==null)return 'Invalid address';let m=l?lmask(+l):null,gw=null;
  for(const x of t.slice(2)){if(/^\d{1,2}$/.test(x))m=lmask(+x);else{const v=ip2n(x);if(v==null)return 'Invalid address '+x;if(m==null&&isMask(v)&&v>0x80000000)m=v;else gw=v}}
  if(m==null)m=lmask(24);
  if(gw!=null&&!same(gw,ip,m))return 'Gateway '+n2ip(gw)+TL(' bu şəbəkədə deyil');
  setIp(d,ip,m,gw);return 'Checking for duplicate address...\n'+d.name+' : '+n2ip(ip)+' '+n2ip(m)+(gw!=null?' gateway '+n2ip(gw):'')}
 if(k==='show'||k==='ipconfig'){const f=d.ifs.eth0;return 'NAME   IP/MASK              GATEWAY           MAC\n'+pad(d.name,7)+pad(f.ip!=null?n2ip(f.ip)+'/'+mlen(f.mask):'0.0.0.0/0',21)+pad(d.gw!=null?n2ip(d.gw):'0.0.0.0',18)+macOf(d.id,'eth0')+(d.dhcp?'\nDHCP: yes'+(d.dns!=null?'   DNS: '+n2ip(d.dns):''):'')}
 if(k==='ping'){const ip=ip2n(t[1]);if(ip==null)return 'Usage: ping IP';const r=probe(d,ip);animProbe(r);
  if(r.ok){const ttl=64-Math.max(0,(r.fwd.hops||[]).length-1);return range(1,4).map(i=>'84 bytes from '+t[1]+' icmp_seq='+i+' ttl='+ttl+' time='+(Math.random()*3+.4).toFixed(3)+' ms').join('\n')}
  if(r.acl)return range(1,4).map(i=>'*'+t[1]+' icmp_seq='+i+' ttl=255 (ICMP type:3, code:13, Communication administratively prohibited)').join('\n')+'\n» '+r.why;
  return (d.ifs.eth0.ip==null?'host ('+t[1]+') not reachable':range(1,4).map(i=>t[1]+' icmp_seq='+i+' timeout').join('\n'))+'\n» '+r.why}
 if(k==='trace'||k==='tracert'){const ip=ip2n(t[1]);if(ip==null)return 'Usage: trace IP';const r=probe(d,ip);animProbe(r);
  const L=['trace to '+t[1]+', 8 hops max, press Ctrl+C to stop'];(r.fwd.hops||[]).forEach((h,i)=>L.push(' '+(i+1)+'   '+n2ip(h.ip)+'   '+rnd(1,6)+'.'+rnd(100,999)+' ms'));if(!r.ok)L.push(' '+((r.fwd.hops||[]).length+1)+'   *  *  *','» '+r.why);return L.join('\n')}
 if(k==='curl'||k==='ssh')return appCmd(d,k,t[1]);
 if(k==='clear')return '\x00clear';
 if(k==='help'||k==='?')return help(d);
 return 'Bad command: "'+line.trim()+TL('". "help" yazın.')}
function appCmd(d,k,host){
 const h=String(host||'').replace(/^https?:\/\//,'').replace(/\/.*$/,'').replace(/^.*@/,'');const ip=ip2n(h);
 if(ip==null)return k==='curl'?'curl: (3) URL rejected: Bad hostname':'usage: ssh [user@]host';
 const port=k==='curl'?80:22;const r=probe(d,ip,'tcp',port);animProbe(r);
 if(r.ok){const t=Object.values(W.devs).find(x=>ownIp(x,ip));
  return k==='curl'?'HTTP/1.1 200 OK\nServer: nginx/1.24.0\nContent-Type: text/html\n\n<html><title>'+(t?t.name:'site')+'</title><h1>'+(t&&t.type==='cloud'?'Welcome':TL('Salam! ')+t.name+TL(' işləyir'))+'</h1></html>':
   'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\n'+h+TL('\'s password: \n» Bağlantı quruldu (simulyasiya: sessiya bağlandı).')}
 if(r.refused)return (k==='curl'?'curl: (7) Failed to connect to '+h+' port 80: Connection refused':'ssh: connect to host '+h+' port 22: Connection refused')+'\n» '+r.why;
 return (k==='curl'?'curl: (28) Failed to connect to '+h+' port 80 after 2000 ms: Timeout was reached':'ssh: connect to host '+h+' port 22: Connection timed out')+'\n» '+r.why}
function linux(d,line){
 let raw=line.trim().replace(/^sudo\s+/,'');if(!raw)return'';
 const parts=raw.split('|').map(s=>s.trim());let out=lx1(d,parts[0]);
 for(const p of parts.slice(1)){if(out==='\x00clear')break;const t=p.split(/\s+/);let L=out.split('\n');
  if(t[0]==='grep'){const inv=t.includes('-v'),ic=t.includes('-i');const pat=t.filter(x=>!x.startsWith('-')).slice(1).join(' ').replace(/^["']|["']$/g,'');L=L.filter(l=>(ic?l.toLowerCase().includes(pat.toLowerCase()):l.includes(pat))!==inv)}
  else if(t[0]==='head'||t[0]==='tail'){const n=+(t.find(x=>/^-?\d+$/.test(x.replace('-n','')))||'-10').replace('-','')||10;L=t[0]==='head'?L.slice(0,n):L.slice(-n)}
  else if(t[0]==='sort')L=L.sort();
  else if(t[0]==='uniq'){const c={};const o=[];L.forEach(l=>{if(!(l in c)){c[l]=0;o.push(l)}c[l]++});L=t.includes('-c')?o.map(l=>String(c[l]).padStart(7)+' '+l):o}
  else if(t[0]==='wc')L=[String(L.filter(Boolean).length)];
  else if(t[0]==='awk'){const m=p.match(/\$(\d+)/);if(m)L=L.map(l=>l.split(/\s+/)[+m[1]-1]||'')}
  else return t[0]+': command not found';
  out=L.join('\n')}
 return out}
function lx1(d,raw){
 const t=raw.split(/\s+/);const c=t[0];
 const f=d.ifs.eth0;
 switch(c){
  case 'help':case '?':return help(d);
  case 'clear':return '\x00clear';
  case 'whoami':return d.root||!d.lxu?'root':d.lxu;
  case 'netfilter-persistent':if(t[1]==='save'){d.iptSaved=true;return 'run-parts: executing /usr/share/netfilter-persistent/plugins.d/15-ip4tables save'}return 'Usage: netfilter-persistent save';
  case 'iptables-save':if(raw.includes('>')){if(/rules\.v4/.test(raw)){d.iptSaved=true;return''}return 'bash: permission denied'}return '# Generated by iptables-save v1.8.10\n*filter\n:INPUT ACCEPT [0:0]\n'+d.ipt.map(x=>'-A INPUT'+(x.s?' -s '+n2ip(x.s.a)+'/'+mlen(x.s.m):'')+(x.p?' -p '+x.p:'')+(x.port!=null?' -m '+x.p+' --dport '+x.port:'')+' -j '+x.j).join('\n')+'\nCOMMIT';
  case 'dhclient':return dhcpCmd(d);
  case 'hostname':return d.name.toLowerCase();
  case 'uname':return 'Linux '+d.name.toLowerCase()+' 6.8.0-45-generic #45-Ubuntu SMP x86_64 GNU/Linux';
  case 'pwd':return '/root';
  case 'ls':{const p=t[1]||'';const fs=Object.keys(d.files);if(!p||p==='.')return 'notes.txt';const dir=p.replace(/\/$/,'')+'/';const l=fs.filter(x=>x.startsWith(dir)).map(x=>x.slice(dir.length));return l.length?l.join('  '):'ls: cannot access \''+p+'\': No such file or directory'}
  case 'cat':case 'tail':case 'head':case 'less':case 'more':{const p=t.slice(1).filter(x=>!x.startsWith('-')&&!/^\d+$/.test(x)).pop();if(p==='notes.txt')return d.files['notes.txt']||'TODO: serveri qoru.';if(!p)return c+': missing file operand';const x=d.files[p];if(x==null)return c+': '+p+': No such file or directory';
   if(c==='tail'||c==='head'){const nn=t.find(v=>/^-?\d+$/.test(v));const n=nn?Math.abs(+nn):10;const L=x.split('\n');return (c==='tail'?L.slice(-n):L.slice(0,n)).join('\n')}return x}
  case 'grep':{const p=t[t.length-1];const pat=t.slice(1,-1).filter(x=>!x.startsWith('-')).join(' ').replace(/^["']|["']$/g,'');const x=d.files[p];if(x==null)return 'grep: '+p+': No such file or directory';const ic=t.includes('-i');return x.split('\n').filter(l=>ic?l.toLowerCase().includes(pat.toLowerCase()):l.includes(pat)).join('\n')}
  case 'ifconfig':return lx1(d,'ip a');
  case 'ip':{const s=t[1]||'';
   if(/^a(ddr(ess)?)?$/.test(s)&&(!t[2]||t[2]==='show'))return '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST'+(f.shut?'':',UP,LOWER_UP')+'> mtu 1500 state '+(f.shut?'DOWN':'UP')+'\n    link/ether 52:54:00:'+(d.id.length*7%90+10)+':ab:cd'+(f.ip!=null?'\n    inet '+n2ip(f.ip)+'/'+mlen(f.mask)+' brd '+n2ip((f.ip|~f.mask)>>>0)+' scope global eth0':'');
   if(/^a(ddr(ess)?)?$/.test(s)&&(t[2]==='add'||t[2]==='del')){const [a,l]=(t[3]||'').split('/');const ip=ip2n(a);if(ip==null||!l)return 'Error: any valid prefix is expected rather than "'+(t[3]||'')+'".';if(t[2]==='del'){f.ip=null;f.mask=null;return''}if(f.ip!=null)return TL('RTNETLINK answers: File exists (əvvəlcə: ip addr del ')+n2ip(f.ip)+'/'+mlen(f.mask)+' dev eth0)';setIp(d,ip,lmask(+l));return''}
   if(s==='link'&&t[2]==='set'){if(t[4]==='up')f.shut=false;else if(t[4]==='down')f.shut=true;else return 'Usage: ip link set eth0 up|down';return''}
   if(/^r(oute)?$/.test(s)){if(!t[2]||t[2]==='show'){const L=[];if(d.gw!=null)L.push('default via '+n2ip(d.gw)+' dev eth0 proto static');if(f.ip!=null)L.push(n2ip(net(f.ip,f.mask))+'/'+mlen(f.mask)+' dev eth0 proto kernel scope link src '+n2ip(f.ip));return L.join('\n')}
    if(t[2]==='add'&&t[3]==='default'&&t[4]==='via'){const g=ip2n(t[5]);if(g==null)return 'Error: inet address is expected rather than "'+(t[5]||'')+'".';if(f.ip==null||!same(g,f.ip,f.mask))return 'Error: Nexthop has invalid gateway.';if(d.gw!=null)return 'RTNETLINK answers: File exists';d.gw=g;return''}
    if(t[2]==='del'&&t[3]==='default'){d.gw=null;return''}return 'Usage: ip route [add default via GW | del default]'}
   return 'Usage: ip [ addr | route | link ] ...'}
  case 'ping':{const a=t.filter(x=>!x.startsWith('-')&&!/^\d+$/.test(x)).slice(1)[0];const ip=ip2n(a);if(ip==null)return 'ping: '+(a||'')+': Name or service not known';const r=probe(d,ip);animProbe(r);
   if(r.ok)return 'PING '+a+' 56(84) bytes of data.\n'+range(1,4).map(i=>'64 bytes from '+a+': icmp_seq='+i+' ttl='+(64-Math.max(0,(r.fwd.hops||[]).length-1))+' time='+(Math.random()*2+.3).toFixed(2)+' ms').join('\n')+'\n--- '+a+' ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss';
   return 'PING '+a+' 56(84) bytes of data.\n'+(r.acl?'From '+a+' icmp_seq=1 Packet filtered\n':'')+'--- '+a+' ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss\n» '+r.why}
  case 'traceroute':{const ip=ip2n(t[1]);if(ip==null)return 'Usage: traceroute HOST';const r=probe(d,ip);animProbe(r);const L=['traceroute to '+t[1]+', 30 hops max'];(r.fwd.hops||[]).forEach((h,i)=>L.push(' '+(i+1)+'  '+n2ip(h.ip)+'  '+(Math.random()*3).toFixed(3)+' ms'));if(!r.ok)L.push(' '+((r.fwd.hops||[]).length+1)+'  * * *','» '+r.why);return L.join('\n')}
  case 'curl':case 'wget':return appCmd(d,'curl',t.filter(x=>!x.startsWith('-')).slice(1)[0]);
  case 'ssh':return appCmd(d,'ssh',t[t.length-1]);
  case 'nmap':{const ip=ip2n(t[t.length-1]);if(ip==null)return 'Usage: nmap HOST';const res=[[22,'ssh'],[23,'telnet'],[80,'http'],[443,'https'],[3306,'mysql']].map(([p,n])=>{const r=probe(d,ip,'tcp',p);return {p,n,st:r.ok?'open':r.refused?'closed':'filtered'}});const up=res.some(x=>x.st!=='filtered')||probe(d,ip).ok;
   return 'Starting Nmap 7.94 ( https://nmap.org )\nNmap scan report for '+t[t.length-1]+(up?'\nHost is up.\nPORT     STATE    SERVICE\n'+res.map(x=>pad(x.p+'/tcp',9)+pad(x.st,9)+x.n).join('\n'):'\nNote: Host seems down. If it is really up, but blocking our ping probes, try -Pn')}
  case 'systemctl':case 'service':{let act=t[1],sv=t[2];if(c==='service'){sv=t[1];act=t[2]}sv=(sv||'').replace('.service','');if(sv==='ssh')sv='sshd';
   const s=d.svc[sv];if(!act)return 'Usage: systemctl start|stop|restart|status SERVICE';if(!s)return 'Unit '+sv+'.service could not be found.';
   if(act==='start'||act==='restart'){s.on=true;return''}if(act==='stop'){s.on=false;return''}if(act==='enable'||act==='disable')return 'Synchronizing state of '+sv+'.service with SysV service script...';
   if(act==='status')return '● '+sv+'.service - '+s.desc+'\n     Loaded: loaded (/lib/systemd/system/'+sv+'.service; enabled)\n     Active: '+(s.on?'active (running) since today; 2h ago':'inactive (dead)')+'\n   Main PID: '+(s.on?rnd(800,2000)+' ('+sv+')':'—');
   return 'Unknown command verb '+act+'.'}
  case 'ss':case 'netstat':{const l=Object.entries(d.svc).filter(([,s])=>s.on);return 'State   Recv-Q  Send-Q   Local Address:Port   Peer Address:Port  Process\n'+l.map(([n,s])=>'LISTEN  0       511            0.0.0.0:'+pad(s.port,6)+'       0.0.0.0:*      users:(("'+n+'"))').join('\n')}
  case 'iptables':return ipt(d,t.slice(1));
  case 'ufw':return TL('ufw bu serverdə quraşdırılmayıb. iptables istifadə edin.');
  case 'nslookup':case 'dig':return ';; connection timed out; no servers could be reached';
  case 'exit':case 'logout':return TL('logout\n» Simulyatorda sessiya açıq qalır.');
 }
 return c+TL(': command not found  (help yazın)')}
function ipt(d,a){
 const has=x=>a.includes(x),val=x=>{const i=a.indexOf(x);return i>=0?a[i+1]:null};
 if(!a.length)return 'iptables v1.8.10: no command specified';
 if(has('-L')||has('--list')){const L=['Chain INPUT (policy ACCEPT)',(has('--line-numbers')?'num  ':'')+'target     prot opt source               destination'];
  d.ipt.forEach((r,i)=>L.push((has('--line-numbers')?pad(i+1,5):'')+pad(r.j,11)+pad(r.p||'all',5)+pad('--',4)+pad(r.s?n2ip(r.s.a)+(r.s.m===0xFFFFFFFF?'':'/'+mlen(r.s.m)):'0.0.0.0/0',21)+'0.0.0.0/0'+(r.port!=null?'            '+r.p+' dpt:'+r.port:'')));
  L.push('','Chain FORWARD (policy ACCEPT)','','Chain OUTPUT (policy ACCEPT)');return L.join('\n')}
 if(has('-F')){d.ipt=[];return''}
 if(has('-D')){const n=+a[a.indexOf('-D')+2];if(n>=1&&n<=d.ipt.length){d.ipt.splice(n-1,1);return''}return 'iptables: Index of deletion too big.'}
 const ap=has('-A'),ins=has('-I');if(!ap&&!ins)return TL('iptables: unknown option. Nümunə: iptables -A INPUT -s 1.2.3.4 -j DROP');
 const ch=val(ap?'-A':'-I');if(ch!=='INPUT')return TL('iptables: yalnız INPUT zənciri simulyasiya olunur');
 const r={};const s=val('-s');if(s){const [x,l]=s.split('/');const ip=ip2n(x);if(ip==null)return 'iptables v1.8.10: host/network `'+s+'\' not found';const m=lmask(l?+l:32);r.s={a:net(ip,m),m}}
 const p=val('-p');if(p){if(!['tcp','udp','icmp'].includes(p))return 'iptables: unknown protocol '+p;r.p=p}
 const dp=val('--dport');if(dp){if(!r.p||r.p==='icmp')return TL('iptables: --dport üçün -p tcp lazımdır');r.port=portOf(dp)}
 const j=val('-j');if(!['DROP','ACCEPT','REJECT'].includes(j))return TL('iptables: -j DROP|ACCEPT|REJECT lazımdır');r.j=j==='REJECT'?'DROP':j;
 d.iptSaved=false;if(ins)d.ipt.unshift(r);else d.ipt.push(r);return''}

/* ---------- help ---------- */
const HELP={
 user:[['enable',TL('Privileged EXEC rejiminə keç')],['ping <ip>',TL('Əlaqəni yoxla')],['traceroute <ip>',TL('Yolu izlə')],['show ...',TL('Vəziyyətə bax')]],
 priv:[['configure terminal','Konfiqurasiya rejimi'],['show interfaces status',TL('Portlar: status, VLAN, description')],['show mac address-table',TL('MAC cədvəli (switch)')],['show cdp neighbors',TL('Qonşu cihazlar')],['show ip dhcp binding|pool',TL('DHCP icarələri')],['show ip nat translations',TL('NAT cədvəli')],['show logging','Syslog'],['show running-config','Cari konfiqurasiya'],['show ip interface brief',TL('İnterfeyslər və IP-lər')],['show ip route',TL('Marşrut cədvəli')],['show vlan brief','VLAN-lar (switch)'],['show interfaces trunk','Trunk portlar (switch)'],['show access-lists',TL('ACL-lər')],['show ip ospf neighbor',TL('OSPF qonşuları')],['ping / traceroute <ip>','Test'],['write memory',TL('Konfiqurasiyanı yadda saxla')],['disable',TL('User rejiminə qayıt')]],
 conf:[['hostname <ad>',TL('Cihaz adı')],['ip dhcp pool <ad>','DHCP pool (router)'],['ip dhcp excluded-address <ilk> <son>',TL('DHCP-dən çıxarılan ünvanlar')],['ip nat inside source list <acl> interface <if> overload','PAT (NAT overload)'],['interface <if>',TL('məs: interface g0/0, int g0/0.10, int fa0/1')],['interface range fa0/1 - 4',TL('Bir neçə port')],['vlan <id>','VLAN yarat (switch)'],[TL('ip route <şəbəkə> <maska> <next-hop>'),TL('Statik marşrut')],['router ospf <pid>','OSPF prosesi'],['access-list <n> permit|deny ...','ACL: 1-99 standart, 100-199 extended'],[TL('do <əmr>'),TL('Konfiq rejimindən show/ping')],['end / exit',TL('Çıx')]],
 if:[['ip address <ip> <maska>',TL('IP təyin et')],['ip helper-address <ip>','DHCP relay'],['ip nat inside|outside',TL('NAT zonası')],['no shutdown / shutdown',TL('İnterfeysi aç / bağla')],['switchport mode access|trunk','Port rejimi (switch)'],['switchport access vlan <id>',TL('Portu VLAN-a sal')],[TL('switchport trunk allowed vlan <siyahı>'),TL('Trunk-da icazəli VLAN-lar')],['encapsulation dot1Q <vlan>','Alt-interfeys VLAN teqi (router)'],['ip access-group <n> in|out',TL('ACL-i interfeysə tətbiq et')],[TL('description <mətn>'),TL('Təsvir')],['exit / end',TL('Çıx')]],
 vlan:[['name <ad>',TL('VLAN adı')],['exit',TL('Çıx')]],
 dhcp:[['network <ip> <maska>',TL('Pool şəbəkəsi')],['default-router <ip>','Gateway'],['dns-server <ip>','DNS'],['exit',TL('Çıx')]],
 router:[['network <ip> <wildcard> area <n>',TL('OSPF-ə şəbəkə əlavə et')],['router-id <ip>','Router ID'],['exit',TL('Çıx')]],
 pc:[['ip dhcp',TL('DHCP-dən IP al (ipconfig /renew)')],['ip <ip> <maska> [gateway]',TL('Statik IP, məs: ip 192.168.1.10 255.255.255.0 192.168.1.1')],['show ip',TL('IP konfiqurasiyası')],['ping <ip>','Ping'],['trace <ip>','Traceroute'],['curl <ip>',TL('Veb səhifə (TCP 80)')],['ssh <ip>','SSH (TCP 22)'],['clear',TL('Ekranı təmizlə')]],
 lx:[['ip a',TL('İnterfeyslər')],['ip addr add <ip>/<len> dev eth0',TL('IP təyin et')],['ip route',TL('Marşrutlar')],['ip route add default via <gw>','Default gateway'],[TL('systemctl status|start|stop <xidmət>'),'nginx, sshd, mysql'],['ss -tlnp',TL('Dinlənilən portlar')],['cat|tail|grep <fayl>',TL('məs: tail /var/log/auth.log')],['... | grep X | sort | uniq -c','Log analizi'],['iptables -A INPUT -s <ip> -j DROP','Host firewall'],['iptables -L --line-numbers',TL('Qaydalar')],['ping / curl / ssh / nmap / traceroute',TL('Test alətləri')]]
};
function help(d){const k=d.type==='pc'?'pc':isLx(d)?'lx':d.cli.mode;const l=HELP[k]||HELP.priv;return l.map(([a,b])=>'  '+pad(a,38)+b).join('\n')}

/* ---------- terminal UI ---------- */
const out=$('#out'),cmd=$('#cmd');let hist=[],hi=0;
function print(d,text,cls){if(text==null||text==='')return;String(text).split('\n').forEach(l=>d.log.push([cls||(l.startsWith('»')?'sim':/^%[A-Z]+-\d-/.test(l)?'sl':l.startsWith('%')?'er':'o'),l]));if(d.log.length>600)d.log.splice(0,d.log.length-600)}
function PR(d){return d===JMP?'netadmin@noc-jump01:~$ ':d.type==='cloud'?'':prompt(d)}
function renderTerm(){const d=CD();if(!d)return;out.innerHTML=d.log.map(([c,l])=>'<div class="'+c+'">'+(esc(l)||' ')+'</div>').join('');out.scrollTop=out.scrollHeight;$('#prompt').textContent=AUTH?authPrompt():PR(d);cmd.type=AUTH&&AUTH.stage==='pw'?'password':'text';$('#devSel').value=cur;renderQk()}
function renderQk(){const d=CD();let q;
 if(AUTH)q=[];else if(d===JMP){q=['inventory','help'];Object.values(W.devs).filter(x=>gated(x)&&!x.sess).slice(0,3).forEach(x=>q.push(x.mg!=null?'ssh '+credOf(x).u+'@'+n2ip(x.mg):'console '+x.name))}
 else if(d.type==='pc')q=['ip dhcp','show ip','ping ','help'];else if(isLx(d))q=d.type==='server'&&!d.root?['ip a','ss -tlnp','sudo -i','exit']:['ip a','ip route','ss -tlnp','help'];else if(d.type==='cloud')q=[];
 else{const m=d.cli.mode;q=m==='user'?['enable','show ip interface brief']:m==='priv'?['configure terminal','show ip interface brief','show interfaces status','show running-config','show ip route','write memory']:['exit','end','do show ip interface brief']}
 $('#qk').innerHTML=q.map(x=>'<button data-q="'+esc(x)+'">'+esc(x.trim())+'</button>').join('')}
function run(line){
 const d=CD();if(!d)return;sfx('key');
 if(AUTH){authInput(line);changed();renderTerm();return}
 print(d,PR(d)+line,'in');if(line.trim()){hist.push(line);if(hist.length>80)hist.shift();hi=hist.length}
 let r;const L=line.trim();
 if(d===JMP)r=jumpExec(line);
 else if(d.type==='cloud')r=TL('% ISP avadanlığına girişiniz yoxdur — bu cihaz provayderə məxsusdur.');
 else if(gated(d)&&!d.sess)r=TL('» Bu cihazla sessiya yoxdur. Jump host-dan qoşulun.');
 else if(isH(d)){
  if(d.type==='server'&&/^(exit|logout)$/.test(L)){if(d.root){d.root=false;r='logout'}else{closeSess(d);return}}
  else if(d.type==='server'&&d.lxu&&!d.root){
   if(/^sudo\s+(-i|-s|su)\b/.test(L)||/^su\s*(-|root)?$/.test(L)){if(d.sudoOk){d.root=true;r=''}else{AUTH={kind:'sudo',d,stage:'pw',tries:0,root:true};renderTerm();return}}
   else if(/^sudo\s+/.test(L)){if(d.sudoOk)r=hostExec(d,L);else{AUTH={kind:'sudo',d,stage:'pw',tries:0,cmd:L};renderTerm();return}}
   else r=needRoot(L)||hostExec(d,line)}
  else r=hostExec(d,line)}
 else if(/\?\s*$/.test(line))r=help(d);
 else if(d.sess&&gated(d)&&['user','priv'].includes(d.cli.mode)&&/^(exit|logout|quit)$/i.test(L)){closeSess(d);return}
 else{const before=d.cli.mode;r=ios(d,line);if(isCfg(before)&&!/^\s*(do|end|exit)\b/i.test(line))d.saved=false}
 if(isH(d)&&/^(ip|systemctl|service|iptables)/.test(L.replace(/^sudo\s+/,''))&&!/^ip\s+(a|r|route|addr)?\s*$/.test(L))d.saved=false;
 if(r==='\x00clear')d.log=[];else print(d,r);
 changed();renderTerm()}
function changed(){W.ver++;renderMap();if(view==='gui')renderGui();check()}
cmd.addEventListener('keydown',e=>{
 if(e.key==='Enter'){const v=cmd.value;cmd.value='';run(v)}
 else if(e.key==='ArrowUp'){if(hi>0){hi--;cmd.value=hist[hi];e.preventDefault()}}
 else if(e.key==='ArrowDown'){if(hi<hist.length-1){hi++;cmd.value=hist[hi]}else{hi=hist.length;cmd.value=''}e.preventDefault()}
 else if(e.key==='Tab'){e.preventDefault();tabComplete()}});
function tabComplete(){const d=CD();const v=cmd.value;const parts=v.split(' ');const lst=parts[parts.length-1].toLowerCase();if(!lst)return;
 const words=['helper-address','dhcp','pool','default-router','dns-server','excluded-address','nat','inside','outside','overload','source','description','status','neighbors','enable','configure','terminal','interface','shutdown','switchport','access','trunk','encapsulation','dot1Q','address','show','running-config','route','brief','vlan','hostname','router','ospf','network','area','access-list','access-group','permit','deny','host','any','established','write','memory','traceroute','ping','allowed','native','mode','name','iptables','systemctl','status','restart'];
 const m=words.filter(w=>w.toLowerCase().startsWith(lst));if(m.length===1){parts[parts.length-1]=m[0];cmd.value=parts.join(' ')+' '}}
$('#qk').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const q=b.dataset.q;if(q.endsWith(' ')){cmd.value=q;cmd.focus()}else{run(q);cmd.focus()}});
out.addEventListener('click',()=>{if(!getSelection().toString())cmd.focus()});

/* ---------- GUI (web management) ---------- */
function gcfg(d,cmds,note){const c=Object.assign({},d.cli);d.cli={mode:'conf',ctx:null};const errs=[];for(const x of cmds){const r=ios(d,x);if(isErr(r))errs.push(x+'  →  '+r)}d.cli=c;d.saved=false;
 print(d,'» GUI '+(note||TL('dəyişiklik'))+' — ekvivalent CLI:','sim');cmds.forEach(x=>print(d,'   '+x,'sys'));errs.forEach(x=>print(d,'% '+x,'er'));if(errs.length)toast(TL('Xəta: ')+errs[0],'bad');changed()}
const opt=(v,l,s)=>'<option value="'+esc(v)+'"'+(s?' selected':'')+'>'+esc(l)+'</option>';
function cidr(s){s=String(s||'').trim().toLowerCase();if(!s||s==='any')return 'any';const [a,l]=s.split('/');const ip=ip2n(a);if(ip==null)return null;if(!l||+l===32)return 'host '+a;const m=lmask(+l);return n2ip(net(ip,m))+' '+n2ip((~m)>>>0)}
function renderGui(){
 const g=$('#gui'),d=CD();if(!d)return;
 if(d===JMP){g.innerHTML=TL('<div class="gnone"><h3>noc-jump01</h3><p>Jump host-un veb paneli yoxdur. Xəritədə cihaz seçin.</p></div>');return}
 if(gated(d)&&!d.sess){g.innerHTML=guiLogin(d);return}
 if(d.type==='cloud'||d.type==='pc'){g.innerHTML='<div class="gnone"><h3>'+esc(d.name)+TL('</h3><p>Bu cihazın veb idarəetmə paneli yoxdur. ')+(d.type==='pc'?TL('PC-ni Terminal ilə konfiqurasiya edin.'):TL('Provayder avadanlığıdır.'))+'</p></div>';return}
 if(isLx(d)){g.innerHTML=lxGui(d);return}
 const brand=d.type==='fw'?'NGFW Manager':d.type==='switch'?'Switch Web Console':'Router Web Console';
 let h='<div class="gh '+d.type+'"><b>'+brand+'</b><span>'+esc(d.name)+' · '+(d.saved?TL('konfiqurasiya saxlanılıb'):TL('<em>saxlanılmamış dəyişikliklər</em>'))+TL('</span><button class="gb" data-a="save">Yadda saxla</button></div>');
 if(d.type==='switch'){
  h+=TL('<h4>VLAN-lar</h4><table class="gt"><tr><th>ID</th><th>Ad</th><th></th></tr>')+Object.keys(d.vlans).map(Number).sort((a,b)=>a-b).map(v=>'<tr><td>'+v+'</td><td>'+esc(d.vlans[v])+'</td><td>'+(v===1?'':'<button class="gx" data-a="delvlan" data-v="'+v+TL('">Sil</button>'))+'</td></tr>').join('')+
   TL('<tr><td><input id="gvid" inputmode="numeric" placeholder="10" size="4"></td><td><input id="gvname" placeholder="SALES"></td><td><button class="gb" data-a="addvlan">Əlavə et</button></td></tr></table>');
  const vl=Object.keys(d.vlans).map(Number).sort((a,b)=>a-b);
  h+=TL('<h4>Portlar</h4><table class="gt"><tr><th>Port</th><th>Status</th><th>Rejim</th><th>VLAN</th></tr>')+Object.keys(d.ifs).map(n=>{const f=d.ifs[n],st=ifStat(d,n);
   return '<tr><td><b>'+n+'</b></td><td><button class="sw '+(f.shut?'off':st[0]==='up'?'on':'dn')+'" data-a="tog" data-i="'+n+'">'+(f.shut?TL('söndürülüb'):st[0])+'</button></td><td><select data-a="mode" data-i="'+n+'">'+opt('access','access',f.mode==='access')+opt('trunk','trunk',f.mode==='trunk')+'</select></td><td>'+
    (f.mode==='access'?'<select data-a="av" data-i="'+n+'">'+vl.map(v=>opt(v,v+' '+d.vlans[v],v===f.av)).join('')+'</select>':'<input data-a="allow" data-i="'+n+'" value="'+(f.allowed?fmtVl(f.allowed):'all')+TL('" size="8" title="İcazəli VLAN-lar">'))+'</td></tr>'}).join('')+'</table>';
 }else{
  h+=TL('<h4>İnterfeyslər</h4><table class="gt"><tr><th>İnterfeys</th><th>Status</th><th>IP / prefix</th><th>VLAN teq</th></tr>')+Object.keys(d.ifs).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true})).map(n=>{const f=d.ifs[n],st=ifStat(d,n);
   return '<tr><td><b>'+n+'</b></td><td><button class="sw '+(f.shut?'off':st[0]==='up'?'on':'dn')+'" data-a="tog" data-i="'+n+'">'+(f.shut?TL('söndürülüb'):st[0])+'</button></td><td><input data-a="ip" data-i="'+n+'" value="'+(f.ip!=null?n2ip(f.ip)+'/'+mlen(f.mask):'')+'" placeholder="192.168.1.1/24" size="16"></td><td>'+(n.includes('.')?(f.enc!=null?f.enc:'—'):'')+'</td></tr>'}).join('')+
   '<tr><td colspan="4"><input id="gsub" placeholder="Gi0/0.10" size="9"> <input id="gsubv" placeholder="VLAN" size="4" inputmode="numeric"> <button class="gb" data-a="addsub">Alt-interfeys yarat</button></td></tr></table>';
  h+=TL('<h4>Statik marşrutlar</h4><table class="gt"><tr><th>Təyinat</th><th>Next-hop</th><th></th></tr>')+d.routes.map((r,i)=>'<tr><td>'+n2ip(r.net)+'/'+mlen(r.m)+'</td><td>'+(r.ifn||n2ip(r.nh))+'</td><td><button class="gx" data-a="delrt" data-r="'+i+TL('">Sil</button></td></tr>')).join('')+
   TL('<tr><td><input id="grnet" placeholder="0.0.0.0/0" size="14"></td><td><input id="grnh" placeholder="10.0.0.2" size="12"></td><td><button class="gb" data-a="addrt">Əlavə et</button></td></tr></table>');
  const ifl=zones(d);const zi=zoneOf(d);const an=d.ifs[zi].aclIn;const rules=an!=null&&d.acls[an]?d.acls[an]:[];
  h+='<h4>'+(d.type==='fw'?TL('Təhlükəsizlik siyasətləri (Security Policy)'):TL('Giriş ACL qaydaları'))+TL('</h4><p class="gp">Daxil olan trafik üçün interfeys (zona): <select data-a="zone">')+ifl.map(n=>opt(n,n+(d.ifs[n].ip!=null?' · '+n2ip(d.ifs[n].ip):''),n===zi)).join('')+'</select> '+(an!=null?'ACL '+an+TL(' tətbiq olunub'):TL('<em>qayda yoxdur — hər şey icazəlidir</em>'))+'</p>'+
   TL('<table class="gt"><tr><th>#</th><th>Əməl</th><th>Protokol</th><th>Mənbə</th><th>Təyinat</th><th>Port</th><th></th></tr>')+rules.map((r,i)=>'<tr><td>'+(i+1)+'</td><td><span class="pill '+r.act+'">'+r.act+'</span></td><td>'+(r.std?'ip':r.p)+'</td><td>'+aTxt(r.s)+'</td><td>'+(r.std?'any':aTxt(r.d))+'</td><td>'+(r.port!=null?r.port:'any')+'</td><td><button class="gx" data-a="delrule" data-r="'+i+TL('">Sil</button></td></tr>')).join('')+
   '<tr class="nr"><td>+</td><td><select id="pact">'+opt('permit','permit')+opt('deny','deny')+'</select></td><td><select id="pp">'+['ip','tcp','udp','icmp'].map(p=>opt(p,p)).join('')+TL('</select></td><td><input id="psrc" placeholder="any" size="13"></td><td><input id="pdst" placeholder="172.16.0.10" size="13"></td><td><input id="pport" placeholder="80" size="4"></td><td><button class="gb" data-a="addrule">Əlavə et</button></td></tr></table>')+
   TL('<p class="gp">Qeyd: siyahının sonunda gizli <b>deny any</b> var. Qaydalar yuxarıdan aşağı yoxlanılır.</p>');
 }
 g.innerHTML=h}
function zones(d){return Object.keys(d.ifs).filter(n=>!(d.ifs[n].enc==null&&Object.keys(d.ifs).some(k=>k.startsWith(n+'.')))).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true}))}
function zoneOf(d){const l=zones(d);return d._gz&&l.includes(d._gz)?d._gz:l[0]}
function aTxt(x){if(!x)return 'any';if(x.w===0xFFFFFFFF)return 'any';if(x.w===0)return n2ip(x.a);return n2ip(x.a)+'/'+mlen((~x.w)>>>0)}
function lxGui(d){
 return '<div class="gh lx"><b>Cockpit · '+esc(d.name.toLowerCase())+'</b><span>Ubuntu 24.04 LTS · '+(d.ifs.eth0.ip!=null?n2ip(d.ifs.eth0.ip):TL('IP yoxdur'))+'</span></div>'+
 TL('<h4>Xidmətlər</h4><table class="gt"><tr><th>Xidmət</th><th>Port</th><th>Vəziyyət</th></tr>')+Object.entries(d.svc).map(([n,s])=>'<tr><td><b>'+n+'</b><br><small>'+esc(s.desc)+'</small></td><td>'+s.port+'</td><td><button class="sw '+(s.on?'on':'off')+'" data-a="svc" data-s="'+n+'">'+(s.on?TL('işləyir'):TL('dayanıb'))+'</button></td></tr>').join('')+'</table>'+
 TL('<h4>Host firewall (iptables INPUT)</h4><table class="gt"><tr><th>#</th><th>Mənbə</th><th>Protokol</th><th>Port</th><th>Hədəf</th></tr>')+(d.ipt.length?d.ipt.map((r,i)=>'<tr><td>'+(i+1)+'</td><td>'+(r.s?n2ip(r.s.a)+'/'+mlen(r.s.m):'any')+'</td><td>'+(r.p||'all')+'</td><td>'+(r.port!=null?r.port:'any')+'</td><td><span class="pill '+(r.j==='ACCEPT'?'permit':'deny')+'">'+r.j+'</span></td></tr>').join(''):TL('<tr><td colspan="5">Qayda yoxdur (policy ACCEPT)</td></tr>'))+'</table>'+
 TL('<p class="gp">Şəbəkə ayarları və iptables qaydaları üçün Terminal-dan istifadə edin — real Linux admin kimi.</p>')}
function guiEvt(e){
 const el=e.target.closest('[data-a]');if(!el)return;const d=CD();const a=el.dataset.a,n=el.dataset.i;
 if(a==='login'){if(e.type!=='click')return;const u=$('#glu').value.trim(),pw=$('#glp').value,c=credOf(d);if(u===c.u&&pw===c.p){openSess(d,'https',true);toast(d.name+TL(': veb panelə daxil oldunuz'))}else{audit(TL('Uğursuz veb giriş: ')+d.name+' ('+u+')');$('#glerr').textContent=TL('Yanlış istifadəçi adı və ya parol.');sfx('bad')}return}
 if(d===JMP||(gated(d)&&!d.sess))return;
 if(e.type==='click'&&el.tagName!=='BUTTON')return;
 if(e.type==='change'&&el.tagName==='BUTTON')return;
 const isub=n&&n.includes('.');
 switch(a){
  case 'save':d.saved=true;print(d,TL('» GUI: konfiqurasiya yadda saxlanıldı (write memory)'),'sim');changed();toast(d.name+TL(': konfiqurasiya saxlanıldı'));break;
  case 'tog':gcfg(d,['interface '+n,d.ifs[n].shut?'no shutdown':'shutdown'],'interfeys statusu');break;
  case 'mode':gcfg(d,['interface '+n,'switchport mode '+el.value],'port rejimi');break;
  case 'av':gcfg(d,['interface '+n,'switchport access vlan '+el.value],TL('VLAN təyinatı'));break;
  case 'allow':gcfg(d,['interface '+n,'switchport trunk allowed vlan '+(el.value.trim()||'all')],TL('trunk VLAN-ları'));break;
  case 'addvlan':{const v=$('#gvid').value.trim(),nm=$('#gvname').value.trim().replace(/\s+/g,'_');if(!/^\d+$/.test(v))return toast(TL('VLAN ID rəqəm olmalıdır'),'bad');gcfg(d,['vlan '+v].concat(nm?['name '+nm]:[]),'VLAN');break}
  case 'delvlan':gcfg(d,['no vlan '+el.dataset.v],'VLAN silindi');break;
  case 'ip':{const v=el.value.trim();if(!v){gcfg(d,['interface '+n,'no ip address'],'IP silindi');break}const [x,l]=v.split('/');if(ip2n(x)==null||!(+l>=1&&+l<=32))return toast('Format: 192.168.1.1/24','bad');gcfg(d,['interface '+n,'ip address '+x+' '+n2ip(lmask(+l))],TL('IP ünvanı'));break}
  case 'addsub':{const s=$('#gsub').value.trim(),v=$('#gsubv').value.trim();if(!s.includes('.')||!/^\d+$/.test(v))return toast(TL('Məs: Gi0/0.10 və VLAN 10'),'bad');gcfg(d,['interface '+s,'encapsulation dot1Q '+v],'alt-interfeys');break}
  case 'addrt':{const [x,l]=$('#grnet').value.trim().split('/');const nh=$('#grnh').value.trim();if(ip2n(x)==null||l==null||!(+l>=0&&+l<=32)||ip2n(nh)==null)return toast(TL('Format: 10.0.0.0/24 və next-hop IP'),'bad');gcfg(d,['ip route '+n2ip(net(ip2n(x),lmask(+l)))+' '+n2ip(lmask(+l))+' '+nh],TL('statik marşrut'));break}
  case 'delrt':{const r=d.routes[+el.dataset.r];gcfg(d,['no ip route '+n2ip(r.net)+' '+n2ip(r.m)+(r.nh!=null?' '+n2ip(r.nh):'')],TL('marşrut silindi'));break}
  case 'zone':d._gz=el.value;renderGui();break;
  case 'addrule':case 'delrule':{
   const zi=zoneOf(d);let num=d.ifs[zi].aclIn;
   if(num==null||num<100){num=150;while(d.acls[num]&&!Object.values(d.ifs).some(f=>f.aclIn===num&&f===d.ifs[zi]))num++}
   const old=(d.acls[num]||[]).map(r=>r.txt);let nl=old.slice();
   if(a==='delrule')nl.splice(+el.dataset.r,1);
   else{const s=cidr($('#psrc').value),t=cidr($('#pdst').value),p=$('#pp').value,pt=$('#pport').value.trim();
    if(!s||!t)return toast(TL('Ünvan formatı: any, 1.2.3.4 və ya 10.0.0.0/24'),'bad');if(pt&&(p==='ip'||p==='icmp'))return toast(TL('Port yalnız tcp/udp üçündür'),'bad');if(pt&&portOf(pt)==null)return toast(TL('Port düzgün deyil'),'bad');
    nl.push($('#pact').value+' '+p+' '+s+' '+t+(pt?' eq '+pt:''))}
   gcfg(d,['no access-list '+num].concat(nl.map(x=>'access-list '+num+' '+x),nl.length?['interface '+zi,'ip access-group '+num+' in']:['interface '+zi,'no ip access-group '+num+' in']),TL('təhlükəsizlik siyasəti'));break}
  case 'svc':{const s=d.svc[el.dataset.s];hostExec(d,'systemctl '+(s.on?'stop':'start')+' '+el.dataset.s);print(d,'» Cockpit: systemctl '+(s.on?'start':'stop')+' '+el.dataset.s,'sim');d.saved=false;changed();break}
 }}

/* ---------- map ---------- */
const SPR={router:[135,108],fw:[130,104],switch:[170,85],server:[88,116],pc:[120,102],attacker:[124,102],cloud:[210,132]};
const DEFS=`<defs>
<pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse"><path d="M40 0H0V40" fill="none" stroke="#ffffff" stroke-opacity=".05"/></pattern>
<linearGradient id="gR" x1="0" x2="1"><stop offset="0" stop-color="#5fd3e6"/><stop offset="1" stop-color="#127084"/></linearGradient>
<linearGradient id="gS" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#7aa6ff"/><stop offset="1" stop-color="#2d52b0"/></linearGradient>
<linearGradient id="gF" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ff8f70"/><stop offset="1" stop-color="#b83a1c"/></linearGradient>
<linearGradient id="gV" x1="0" x2="1"><stop offset="0" stop-color="#eef3f5"/><stop offset="1" stop-color="#9fb0b6"/></linearGradient>
<linearGradient id="gScr" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#8ff0fb"/><stop offset="1" stop-color="#2a6fd0"/></linearGradient>
<linearGradient id="gHk" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#ff7a5c"/><stop offset="1" stop-color="#5a0f0f"/></linearGradient>
<linearGradient id="gC" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="#ffffff"/><stop offset="1" stop-color="#a9d6e2"/></linearGradient>
<symbol id="s-router" viewBox="0 0 100 80"><ellipse cx="50" cy="70" rx="46" ry="8" fill="#021015" opacity=".5"/><path d="M8 30v24c0 8 19 14 42 14s42-6 42-14V30z" fill="url(#gR)"/><path d="M50 68c23 0 42-6 42-14V30H62v38z" fill="#0b4a59" opacity=".35"/><ellipse cx="50" cy="30" rx="42" ry="14" fill="#a9f1fb"/><path d="M8 30a42 14 0 0 1 84 0" fill="none" stroke="#fff" stroke-opacity=".7" stroke-width="1.5"/><g fill="#0d5566"><path d="M24 29l10-5v3h9v4h-9v3z"/><path d="M76 31l-10 5v-3h-9v-4h9v-3z"/><path d="M47 22l3-6 3 6h-2v4h-2v-4z"/><path d="M53 38l-3 6-3-6h2v-4h2v4z"/></g><g fill="#7fe3f0"><circle cx="22" cy="52" r="2"/><circle cx="30" cy="54" r="2"/></g></symbol>
<symbol id="s-fw" viewBox="0 0 100 80"><ellipse cx="50" cy="72" rx="46" ry="7" fill="#021015" opacity=".5"/><path d="M6 22l14-12h78l-14 12z" fill="#ffb19c"/><path d="M84 22l14-12v48l-14 12z" fill="#8e2c14"/><rect x="6" y="22" width="78" height="48" fill="url(#gF)"/><g stroke="#6f1d0b" stroke-width="2" opacity=".75"><path d="M6 34h78M6 46h78M6 58h78"/><path d="M26 22v12M52 22v12M74 22v12M16 34v12M40 34v12M64 34v12M26 46v12M52 46v12M74 46v12M16 58v12M40 58v12M64 58v12"/></g><path d="M6 22h78" stroke="#fff" stroke-opacity=".6" stroke-width="1.5"/></symbol>
<symbol id="s-switch" viewBox="0 0 120 60"><ellipse cx="60" cy="54" rx="56" ry="6" fill="#021015" opacity=".5"/><path d="M4 22l16-12h96l-16 12z" fill="#b9cdff"/><path d="M100 22l16-12v26l-16 12z" fill="#1f3a80"/><rect x="4" y="22" width="96" height="26" fill="url(#gS)"/><g fill="#0d1b3f">${range(0,7).map(i=>`<rect x="${10+i*11}" y="33" width="8" height="7" rx="1"/>`).join('')}</g><g fill="#7fe3f0">${range(0,7).map(i=>`<rect x="${11+i*11}" y="28" width="3" height="2"/>`).join('')}</g><g fill="#1f3a80"><path d="M40 15l8-3v2h14v2H48v2zM80 17l-8 3v-2H58v-2h14v-2z"/></g></symbol>
<symbol id="s-server" viewBox="0 0 64 84"><ellipse cx="32" cy="78" rx="28" ry="5" fill="#021015" opacity=".5"/><path d="M8 14l10-8h40l-10 8z" fill="#ffffff"/><path d="M48 14l10-8v62l-10 8z" fill="#6f7f85"/><rect x="8" y="14" width="40" height="62" fill="url(#gV)"/><g fill="#22343a"><rect x="13" y="20" width="30" height="8" rx="1.5"/><rect x="13" y="32" width="30" height="8" rx="1.5"/><rect x="13" y="44" width="30" height="8" rx="1.5"/></g><g fill="#7fe3f0"><circle cx="38" cy="24" r="1.6"/><circle cx="38" cy="36" r="1.6"/></g><circle cx="38" cy="48" r="1.6" fill="#ff6b4a"/><rect x="13" y="60" width="30" height="2" fill="#7d8c91"/><rect x="13" y="65" width="30" height="2" fill="#7d8c91"/></symbol>
<symbol id="s-pc" viewBox="0 0 90 76"><ellipse cx="45" cy="70" rx="34" ry="5" fill="#021015" opacity=".5"/><rect x="6" y="4" width="78" height="50" rx="5" fill="#1b2b31"/><rect x="11" y="9" width="68" height="40" rx="2" fill="url(#gScr)"/><path d="M11 9h68L11 40z" fill="#fff" opacity=".12"/><g fill="#06323b" opacity=".7"><rect x="16" y="16" width="26" height="3"/><rect x="16" y="23" width="40" height="3"/><rect x="16" y="30" width="18" height="3"/></g><path d="M38 54h14l3 10H35z" fill="#3a4b51"/><rect x="26" y="63" width="38" height="5" rx="2" fill="#53666c"/></symbol>
<symbol id="s-attacker" viewBox="0 0 92 76"><ellipse cx="46" cy="70" rx="40" ry="5" fill="#021015" opacity=".5"/><path d="M30 8c0-6 32-6 32 0l6 24H24z" fill="#14181b"/><ellipse cx="46" cy="24" rx="9" ry="8" fill="#000"/><circle cx="42" cy="23" r="1.5" fill="#ff6b4a"/><circle cx="50" cy="23" r="1.5" fill="#ff6b4a"/><path d="M14 28h64l-4 32H18z" fill="#22292d"/><path d="M18 32h56l-3 24H21z" fill="url(#gHk)"/><text x="24" y="48" font-family="JetBrains Mono,monospace" font-size="10" fill="#ffd3c7">&gt;_ exploit</text><path d="M6 60h80l-6 8H12z" fill="#3b464b"/></symbol>
<symbol id="s-cloud" viewBox="0 0 160 100"><ellipse cx="80" cy="92" rx="66" ry="7" fill="#021015" opacity=".45"/><path d="M38 84c-18 0-30-12-30-26s12-25 27-25c4-16 18-27 35-27 15 0 28 9 33 22 4-2 8-3 13-3 16 0 28 12 28 27 0 2 0 3-.5 5C153 60 156 66 156 72c0 7-6 12-14 12z" fill="url(#gC)"/><path d="M38 84c-18 0-30-12-30-26 10 12 60 16 134 4 8 2 14 6 14 10 0 7-6 12-14 12z" fill="#7fb6c6" opacity=".45"/><g fill="none" stroke="#2c6b80" stroke-width="2" opacity=".7"><circle cx="80" cy="52" r="20"/><path d="M60 52h40M80 32c-9 10-9 30 0 40M80 32c9 10 9 30 0 40"/></g></symbol>
</defs>`;
const svg=$('#map');
function devAt(id){return W.devs[id]}
function renderMap(){
 if(!W)return;const L=[];
 for(const l of W.links){const a=W.devs[l.a],b=W.devs[l.b];const upA=lineUp(a,l.ai)||(!isR(a)&&!a.ifs[l.ai].shut&&lineUp(b,l.bi));
  const up=!a.ifs[l.ai].shut&&!b.ifs[l.bi].shut&&!a.iso&&!b.iso;
  const tr=(a.type==='switch'&&a.ifs[l.ai].mode==='trunk')||(b.type==='switch'&&b.ifs[l.bi].mode==='trunk');
  L.push('<line x1="'+a.x+'" y1="'+a.y+'" x2="'+b.x+'" y2="'+b.y+'" stroke="'+(up?(tr?'#ffd36b':'#7fe3f0'):'#ff6b4a')+'" stroke-opacity="'+(up?.75:.6)+'" stroke-width="'+(tr?5:3)+'" '+(up?'':'stroke-dasharray="8 7"')+' stroke-linecap="round"/>');
  const lab=(d,o,n)=>{const dx=o.x-d.x,dy=o.y-d.y,len=Math.hypot(dx,dy)||1;const k=Math.min(85,len*.36);const x=d.x+dx/len*k,y=d.y+dy/len*k;const s=lineUp(d,n)||(d.type==='switch'&&!d.ifs[n].shut&&up);
   return '<g><circle cx="'+x+'" cy="'+y+'" r="6" fill="'+(s?'#7fe3f0':'#ff6b4a')+'" stroke="#06222b" stroke-width="2"/><text x="'+(x+8)+'" y="'+(y-7)+'" font-size="15" fill="#bfe6ec" font-family="JetBrains Mono,monospace" paint-order="stroke" stroke="#0a2530" stroke-width="4">'+esc(n)+'</text></g>'};
  L.push(lab(a,b,l.ai),lab(b,a,l.bi));void upA}
 const D=[];
 for(const d of Object.values(W.devs)){const [w,h]=SPR[d.type];const ip=Object.keys(d.ifs).map(n=>d.ifs[n]).find(f=>f.ip!=null);
  const sel=d.id===cur;
  D.push('<g class="dev" data-id="'+d.id+'" transform="translate('+d.x+','+d.y+')" tabindex="0" role="button" aria-label="'+esc(d.name)+'">'+
   (sel?'<ellipse class="selr" cx="0" cy="'+(h/2-6)+'" rx="'+(w/2+12)+'" ry="14" fill="none" stroke="#ff6b4a" stroke-width="3" stroke-dasharray="10 10"/>':'')+
   (d.iso?'<circle r="'+(w/2+6)+'" fill="#ff6b4a" fill-opacity=".15" stroke="#ff6b4a" stroke-width="2"/>':'')+
   '<use href="#s-'+d.type+'" x="'+(-w/2)+'" y="'+(-h/2)+'" width="'+w+'" height="'+h+'"/>'+
   '<text class="lbl" y="'+(h/2+18)+'" text-anchor="middle" font-family="Space Grotesk,sans-serif" font-weight="700" font-size="21" fill="#e8f4f6" paint-order="stroke" stroke="#0a2530" stroke-width="4">'+esc(d.name)+(d.iso?TL(' · TƏCRİD'):'')+'</text>'+
   (d.type!=='switch'&&ip?'<text y="'+(h/2+38)+'" text-anchor="middle" font-family="JetBrains Mono,monospace" font-size="16" fill="#93b6be" paint-order="stroke" stroke="#0a2530" stroke-width="4">'+(d.type==='cloud'?'ISP':n2ip(ip.ip))+'</text>':'')+
   (gated(d)?'<g transform="translate('+(-w/2-4)+','+(-h/2-2)+')"><rect width="'+(d.sess?46:30)+'" height="22" rx="11" fill="'+(d.sess?'#2bb673':'#0a2530')+'" stroke="'+(d.sess?'#2bb673':'#5d8691')+'" stroke-width="1.5"/><text x="'+(d.sess?23:15)+'" y="15.5" text-anchor="middle" font-family="JetBrains Mono,monospace" font-size="12" font-weight="700" fill="'+(d.sess?'#fff':'#93b6be')+'">'+(d.sess?'SSH':'⊘')+'</text><title>'+(d.sess?TL('Sessiya açıqdır'):TL('Sessiya yoxdur — jump host-dan qoşulun'))+'</title></g>':'')+
   (!d.saved&&!isH(d)&&d.type!=='cloud'?'<circle cx="'+(w/2-2)+'" cy="'+(-h/2+4)+TL('" r="6" fill="#ffd36b"><title>Saxlanılmamış konfiqurasiya</title></circle>'):'')+
   '</g>')}
 svg.innerHTML=DEFS+'<rect width="1000" height="600" fill="url(#grid)"/><g>'+L.join('')+'</g><g>'+D.join('')+'</g><g id="pk"></g>';
}
svg.addEventListener('click',e=>{const g=e.target.closest('.dev');if(g)select(g.dataset.id)});
svg.addEventListener('keydown',e=>{if(e.key==='Enter'){const g=e.target.closest('.dev');if(g)select(g.dataset.id)}});
function select(id){const d=id==='JUMP'?JMP:W.devs[id];sfx('click');
 if(d!==JMP&&gated(d)&&!d.sess&&view!=='gui'){cur='JUMP';if(!AUTH)cmd.value=d.mg!=null?'ssh '+credOf(d).u+'@'+n2ip(d.mg):'console '+d.name;toast(d.name+TL(': əvvəlcə jump host-dan qoşulun'),'gold')}else cur=id;
 renderMap();renderTerm();if(view==='gui')renderGui();if(view!=='soc')cmd.focus({preventScroll:true})}

/* packet animation */
const anims=[];let raf=0;const RM=matchMedia('(prefers-reduced-motion: reduce)').matches;
function anim(ids,col,done,stopAt){if(!ids||ids.length<2||RM){done&&done();return}const pts=ids.map(i=>W.devs[i]).filter(Boolean).map(d=>[d.x,d.y]);anims.push({pts,col,t0:performance.now(),seg:200,done});if(!raf)raf=requestAnimationFrame(tick)}
function xmark(id,ok){const d=W.devs[id];const g=$('#pk');if(!d||!g)return;const e=document.createElementNS('http://www.w3.org/2000/svg','g');e.setAttribute('class','xm');e.setAttribute('transform','translate('+d.x+','+(d.y-50)+')');
 e.innerHTML=ok?'<circle r="16" fill="#7fe3f0"/><path d="M-7 0l5 5 9-10" stroke="#06222b" stroke-width="4" fill="none" stroke-linecap="round"/>':'<circle r="16" fill="#ff6b4a"/><path d="M-6-6l12 12M6-6l-12 12" stroke="#fff" stroke-width="4" stroke-linecap="round"/>';g.appendChild(e);setTimeout(()=>e.remove(),1700)}
function animProbe(r){if(!W)return;const f=r.fwd||{};const p=f.path||[];
 if(r.ok)anim(p,'#ff6b4a',()=>anim((r.back||{}).path,'#7fe3f0',()=>{const l=(r.back||{}).path;xmark(l&&l.length?l[l.length-1]:p[0],true)}));
 else anim(p,'#ff6b4a',()=>xmark(f.at||p[p.length-1],false))}
function tick(now){
 const g=$('#pk');let s='';
 for(let i=anims.length-1;i>=0;i--){const a=anims[i];const n=a.pts.length-1;const t=(now-a.t0)/a.seg;
  if(t>=n){anims.splice(i,1);a.done&&a.done();continue}
  const k=Math.floor(t),u=t-k;const [x1,y1]=a.pts[k],[x2,y2]=a.pts[k+1];const x=x1+(x2-x1)*u,y=y1+(y2-y1)*u;
  s+='<circle cx="'+x+'" cy="'+y+'" r="13" fill="'+a.col+'" fill-opacity=".25"/><circle cx="'+x+'" cy="'+y+'" r="6.5" fill="'+a.col+'" stroke="#fff" stroke-width="2"/>'}
 if(g){g.querySelectorAll('circle.pkt').forEach(c=>c.remove());const tmp=document.createElementNS('http://www.w3.org/2000/svg','g');tmp.innerHTML=s;[...tmp.children].forEach(c=>{c.classList.add('pkt');g.appendChild(c)})}
 raf=anims.length?requestAnimationFrame(tick):0}

/* ---------- sound / toast ---------- */
let AC=null,mute=false;
function sfx(k){if(mute)return;try{AC=AC||new(window.AudioContext||window.webkitAudioContext)();const o=AC.createOscillator(),g=AC.createGain(),t=AC.currentTime;
 const f={ok:[660,990,.08],bad:[240,120,.07],alert:[880,620,.06],win:[523,1046,.09],click:[900,900,.025],key:[1400,1400,.012],lvl:[392,1568,.09]}[k]||[440,440,.04];
 o.type=k==='bad'?'sawtooth':'triangle';o.frequency.setValueAtTime(f[0],t);o.frequency.exponentialRampToValueAtTime(f[1],t+.15);g.gain.setValueAtTime(f[2],t);g.gain.exponentialRampToValueAtTime(.0001,t+(k==='key'?.04:.28));o.connect(g).connect(AC.destination);o.start(t);o.stop(t+.3)}catch(e){}}
$('#snd').onclick=()=>{mute=!mute;$('#snd').textContent=TL('Səs: ')+(mute?TL('bağlı'):TL('açıq'))};
function toast(m,c){const e=document.createElement('div');e.className='toast '+(c||'');e.textContent=m;$('#toasts').appendChild(e);setTimeout(()=>e.remove(),3600)}

/* ---------- progress / ranks ---------- */
const RANKS=[[0,TL('Təcrübəçi')],[300,'Junior Network Engineer'],[800,'Network Engineer'],[1500,'Senior Network Engineer'],[2400,'Security Engineer'],[3400,'Security Architect'],[4400,'CISO']];
const rankOf=x=>{let r=RANKS[0],nx=null;for(let i=0;i<RANKS.length;i++)if(x>=RANKS[i][0]){r=RANKS[i];nx=RANKS[i+1]||null}return{r,nx}};
const KEY='netops-sim-v1';
function loadP(){try{const s=JSON.parse(localStorage.getItem(KEY)||'null');if(s&&typeof s==='object')Object.assign(P,s)}catch(e){}}
function saveP(){try{localStorage.setItem(KEY,JSON.stringify(P))}catch(e){}}
function renderHud(){const {r,nx}=rankOf(P.xp);$('#rankName').textContent=r[1];$('#xpTxt').textContent=P.xp+' XP'+(nx?' / '+nx[0]:'');$('#xpFill').style.width=(nx?Math.min(100,(P.xp-r[0])/(nx[0]-r[0])*100):100)+'%'}

/* ---------- missions ---------- */
const H={
 dev:id=>W.devs[id],
 R:(a,ip,p,port)=>probe(W.devs[a],ip2n(ip),p,port).ok,
 ip:(id,n,addr,len)=>{const f=W.devs[id].ifs[n];return !!f&&f.ip===ip2n(addr)&&f.mask===lmask(len)},
 gw:(id,addr)=>W.devs[id].gw===ip2n(addr),
 up:(id,n)=>!!W.devs[id].ifs[n]&&lineUp(W.devs[id],n),
 sv:id=>W.devs[id].saved,
 rt:(id,dst)=>!!lookup(W.devs[id],ip2n(dst)),
 def:id=>W.devs[id].routes.some(r=>r.net===0&&r.m===0),
 vl:(id,v,nm)=>{const d=W.devs[id];return !!d.vlans[v]&&(!nm||d.vlans[v].toUpperCase()===nm)},
 tr:(id,n)=>W.devs[id].ifs[n].mode==='trunk',
 sub:(id,n,v,addr)=>{const f=W.devs[id].ifs[n];return !!f&&f.enc===v&&f.ip===ip2n(addr)},
 nb:(id,c)=>(ospfAll().adj[id]||[]).length>=c,
 svc:(id,s)=>!!W.devs[id].svc[s]&&W.devs[id].svc[s].on,
 ipt:(id,src)=>W.devs[id].ipt.some(r=>r.j==='DROP'&&r.s&&same(ip2n(src),r.s.a,r.s.m)),
 acl:(id,n)=>W.devs[id].ifs[n].aclIn!=null,
 acc:(id,n,v)=>{const f=W.devs[id].ifs[n];return f.mode==='access'&&f.av===v},
 desc:(id,n,s)=>(W.devs[id].ifs[n].desc||'').toUpperCase().includes(s.toUpperCase()),
 allow:(id,n,l)=>{const f=W.devs[id].ifs[n];return f.mode==='trunk'&&!!f.allowed&&f.allowed.length===l.length&&l.every(v=>f.allowed.includes(v))},
 allows:(id,n,v)=>{const f=W.devs[id].ifs[n];return f.mode==='trunk'&&allowed(f,v)},
 lease:(id,nt,len)=>{const d=W.devs[id];return d.dhcp&&d.ifs.eth0.ip!=null&&same(d.ifs.eth0.ip,ip2n(nt),lmask(len))},
 above:(id,last)=>{const d=W.devs[id];return d.ifs.eth0.ip!=null&&(d.ifs.eth0.ip&255)>last},
 host:(id,nm)=>W.devs[id].name.toUpperCase()===nm,
 helper:(id,n,h)=>W.devs[id].ifs[n].helper===ip2n(h),
 shut:(id,n)=>!!W.devs[id].ifs[n].shut,
 native:(id,n,v)=>W.devs[id].ifs[n].native===v,
 iptsv:id=>!!W.devs[id].iptSaved,
 nat:(id,i,o)=>{const d=W.devs[id];return d.ifs[i].nat==='in'&&d.ifs[o].nat==='out'&&!!d.natRule&&d.natRule.ifn===o}
};
const MS=window.MISSIONS(H);
(function(){const T=window.MI18N&&window.MI18N[LANG];MS.forEach(m=>{m.tk.cat0=m.tk.cat;const x=T&&T[m.id];if(!x)return;['t','tag','story','note','learn','who'].forEach(k=>{if(x[k]!=null)m[k]=x[k]});if(x.hints)m.hints=x.hints;if(x.objs&&m.objs)x.objs.forEach((t,i)=>{if(m.objs[i])m.objs[i][0]=t});if(x.tk)Object.assign(m.tk,x.tk);if(x.files)m.devs.forEach(d=>{const f=x.files[d[0]];if(f&&d[4]&&d[4].files)d[4].files=Object.assign({},d[4].files,f)})})})();
function unlocked(i){return i===0||(P.stars[MS[i-1].id]||0)>0||(P.stars[MS[i].id]||0)>0}
function renderList(){$('#mlist').innerHTML=MS.map((m,i)=>{const s=P.stars[m.id]||0,lk=!unlocked(i);
 return '<li class="'+(i===MI?'cur ':'')+(lk?'lock ':'')+(m.k==='soc'?'soc':'')+'"><button data-i="'+i+'"'+(lk?' aria-disabled="true"':'')+'><span class="n">'+(i+1)+'</span><span class="t">'+esc(m.t)+'<small>'+esc(m.tk.id)+' · '+esc(m.tag)+'</small></span><span class="st">'+(s?'★'.repeat(s):lk?'':'')+'</span></button></li>'}).join('')}
$('#mlist').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const i=+b.dataset.i;if(!unlocked(i)){toast(TL('Əvvəlki missiyanı tamamlayın'),'bad');return}loadMission(i,true)});
function loadMission(i){
 stopSoc();MI=i;P.last=i;saveP();const def=MS[i];
 M={def,done:def.objs?def.objs.map(()=>false):[],ever:[],hints:0,finished:false,audit:[]};AUTH=null;
 build(def);let k=0;
 def.devs.forEach(([id,,,,o])=>{const d=W.devs[id];o=o||{};d.sess=!gated(d);d.fresh=!!o.fresh;d.mg=gated(d)&&o.mg!==null?ip2n('10.99.'+(i+1)+'.'+(10+k++)):null;if(d.type==='server')d.lxu='sysadmin'});
 cur='JUMP';JMP.log=[];
 print(JMP,'noc-jump01 · Ubuntu 24.04 LTS · NetOps jump host\nTiket: '+def.tk.id+' — '+def.t+TL('\nCihazlara giriş yalnız bu hostdan (OOB idarəetmə şəbəkəsi 10.99.')+(i+1)+'.0/24):','sys');
 print(JMP,HELPJ+TL('\nPC-lər: xəritədə klikləyin (istifadəçinin icazəsi ilə uzaq dəstək sessiyası).'),'sys');
 for(const d of Object.values(W.devs)){d.log=[];if(!gated(d))print(d,d.type==='pc'?TL('Uzaq dəstək sessiyası (BeyondTrust) — istifadəçi icazə verdi. VPCS: "help" yazın'):d.type==='attacker'?'Kali GNU/Linux Rolling — '+d.name+' (pentest VM)':TL('ISP şəbəkəsi'),'sys')}
 $('#mTitle').innerHTML='<small>'+esc(def.tk.id)+' · '+esc(def.tk.pri)+' · '+esc(def.tag)+'</small>'+esc(def.t);
 $('#devSel').innerHTML=opt('JUMP','noc-jump01 (jump host)')+Object.values(W.devs).map(d=>opt(d.id,d.name+' ('+TYP[d.type]+')')).join('');
 $('#tabS').hidden=def.k!=='soc';
 setView(def.k==='soc'?'soc':'cli');
 renderList();renderMap();renderTerm();renderObjs();
 if(def.k==='soc'){initSoc(def);SOC.paused=false}
 showWork();
}
function renderObjs(){
 const def=M.def;let items;
 if(def.k==='soc'){const s=SOC;items=[[TL('Bütün həyəcanları emal et (')+(s?s.handled:0)+'/'+def.soc.length+')',s&&s.handled>=def.soc.length],[TL('Xidmət sağlamlığını 0%-dan yuxarı saxla'),s&&s.hp>0],[TL('Dəqiqlik ən azı 70%'),s&&s.handled&&s.correct/s.handled>=.7]]}
 else items=def.objs.map((o,i)=>[o[0],M.done[i]]);
 const n=items.filter(x=>x[1]).length;
 $('#objs').innerHTML=TL('<h3><span>Tapşırıqlar · ')+n+'/'+items.length+TL('</span><button id="objT" aria-label="Siyahını gizlət/göstər">gizlət</button></h3><ul>')+items.map(([t,ok])=>'<li class="'+(ok?'ok':'')+'">'+esc(t)+'</li>').join('')+'</ul>'}
$('#objs').addEventListener('click',e=>{if(e.target.id==='objT'){$('#objs').classList.toggle('min');e.target.textContent=$('#objs').classList.contains('min')?TL('göstər'):TL('gizlət')}});
function check(){
 if(!M||M.def.k!=='net'||M.finished)return;let all=true;
 M.def.objs.forEach((o,i)=>{let ok=false;try{ok=!!o[1]()}catch(e){ok=false}if(ok&&!M.ever[i]){M.ever[i]=true;toast(TL('Tapşırıq: ')+o[0]);sfx('ok')}M.done[i]=ok;if(!ok)all=false});
 renderObjs();if(all){M.finished=true;const m0=M;setTimeout(()=>{if(M===m0)win(Math.max(1,3-M.hints))},900)}}
function win(stars,extra){
 const def=M.def,prev=P.stars[def.id]||0;const before=rankOf(P.xp).r;
 const gain=(prev?0:100)+Math.max(0,stars-prev)*60;P.xp+=gain;P.stars[def.id]=Math.max(prev,stars);saveP();renderHud();renderList();sfx('win');
 const after=rankOf(P.xp).r;const up=after!==before;if(up)setTimeout(()=>sfx('lvl'),400);
 const nx=MI+1<MS.length;
 modal('<div class="hero"><small>'+esc(def.tk.id)+' · '+(def.k==='soc'?TL('Növbə tamamlandı'):/^CHG/.test(def.tk.id)?TL('Dəyişiklik uğurla icra edildi (Closed)'):TL('Tiket həll edildi (Resolved)'))+'</small><h2>'+esc(def.t)+'</h2></div><div class="bd"><div class="stars">'+[1,2,3].map(i=>i<=stars?'★':'<span class="off">★</span>').join('')+'</div><p class="big">+'+gain+' XP'+(up?TL(' · Yeni rütbə: ')+esc(after[1]):'')+'</p>'+(extra||'')+
  TL('<div class="how"><b>Nə öyrəndiniz:</b> ')+esc(def.learn||'')+'</div>'+(M.hints?TL('<p style="color:var(--mut);font-size:14px">İpucu istifadə edildi: ')+M.hints+TL(' (hər ipucu 1 ulduz)</p>'):'')+
  TL('<div class="row"><button class="sec" data-m="stay">Şəbəkədə qal</button><button class="sec" data-m="retry">Yenidən oyna</button><button class="pri" data-m="resolve">')+(def.k==='soc'?TL('Növbəni təhvil ver → NetDesk'):TL('Tiketi həll et → NetDesk'))+'</button></div></div>',false);
 P.notes=P.notes||{};P.notes[def.id]={a:M.audit.slice(-14),h:M.hints,st:stars};saveP();void nx}
function showBrief(){openTicket(MI)}
function modal(html,isBrief){const m=$('#modal');$('#mcard').innerHTML=html;m.hidden=false;m.dataset.b=isBrief?'1':'';const b=$('#mcard .pri');b&&b.focus()}
$('#modal').addEventListener('click',e=>{const b=e.target.closest('[data-m]');if(!b)return;const a=b.dataset.m;$('#modal').hidden=true;sfx('click');
 if(a==='go'){if(SOC)SOC.paused=false;if(view!=='soc')cmd.focus()}
 else if(a==='resolve')openTicket(MI);else if(a==='retry')loadMission(MI);else if(a==='stay'){if(SOC)SOC.paused=false}});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('#modal').hidden&&$('#modal').dataset.b){$('#modal').hidden=true;if(SOC)SOC.paused=false}});
$('#bBrief').onclick=showBrief;
$('#bHint').onclick=()=>{const h=M.def.hints||[];const d=CD();if(!h.length)return;const i=Math.min(M.hintIdx||0,h.length-1);if((M.hintIdx||0)<h.length){M.hints=Math.min(2,M.hints+(M.hintIdx>=h.length?0:1));M.hintIdx=(M.hintIdx||0)+1}
 print(d,TL('» İpucu ')+(i+1)+'/'+h.length+': '+h[i],'sim');renderTerm();toast(TL('İpucu ')+(i+1)+': '+h[i],'gold')};
let rs=0;$('#bReset').onclick=()=>{const b=$('#bReset');if(rs){clearTimeout(rs);rs=0;b.textContent=TL('Sıfırla');loadMission(MI);toast(TL('Missiya sıfırlandı'));return}b.textContent=TL('Təsdiqlə?');rs=setTimeout(()=>{rs=0;b.textContent=TL('Sıfırla')},3000)};
$('#devSel').onchange=e=>select(e.target.value);
$('#bDesk').onclick=()=>openDesk();$('#bPam').onclick=()=>pamModal();
function setView(v){view=v;$('#tabT').classList.toggle('on',v==='cli');$('#tabG').classList.toggle('on',v==='gui');$('#tabS').classList.toggle('on',v==='soc');$('#term').hidden=v!=='cli';$('#gui').hidden=v!=='gui';$('#soc').hidden=v!=='soc';if(v==='gui')renderGui();if(v==='cli')renderTerm()}
$('#tabT').onclick=()=>{setView('cli');cmd.focus()};$('#tabG').onclick=()=>setView('gui');$('#tabS').onclick=()=>setView('soc');
$('#gui').addEventListener('click',guiEvt);$('#gui').addEventListener('change',guiEvt);
$('#gui').addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.tagName==='INPUT'){const b=e.target.closest('tr')&&e.target.closest('tr').querySelector('button.gb');if(e.target.dataset.a)e.target.blur();else if(b)b.click()}});

/* ---------- SOC / SIEM ---------- */
const ACT={block:TL('Mənbə IP-ni firewall-da blokla'),isolate:TL('Hostu şəbəkədən təcrid et (EDR)'),disable:TL('Hesabı dondur və şifrəni sıfırla'),ratelimit:TL('DoS qorumasını aktivləşdir (SYN cookies, rate-limit)'),fp:TL('Yalançı həyəcan — qeyd et və bağla')};
const extIp=()=>pick(['45.155.205.','185.220.101.','91.240.118.','103.145.13.','194.26.29.','5.188.206.','141.98.11.'])+rnd(2,254);
const USERS=['aysel.m','kamran.h','nigar.a','elvin.r','tural.q','lale.s'];
const INT={PCA:'10.0.0.21',PCB:'10.0.0.22'};
let clock=0;const ts=()=>{const s=clock;return '2026-12-15 '+String(Math.floor(s/3600)%24).padStart(2,'0')+':'+String(Math.floor(s/60)%60).padStart(2,'0')+':'+String(s%60).padStart(2,'0')};
const TPL={
 scan:{t:TL('Port skanı'),sev:'Orta',ans:'block',src:'ext',tgt:'WEB',ev:x=>[...[21,22,23,25,80,110,443,445,3306,3389].map(p=>'TRAFFIC deny  src='+x.ip+':'+rnd(40000,60000)+' dst=203.0.113.2:'+p+' flags=S app=incomplete'),'THREAT scan   src='+x.ip+' name="TCP Port Scan" count=1024/10s severity=medium action=alert'],
  why:TL('Bir xarici IP 10 saniyədə 1000+ fərqli porta SYN göndərir — hücumun kəşfiyyat (reconnaissance) mərhələsidir. Mənbəni bloklamaq növbəti addımın qarşısını alır.')},
 brute:{t:'SSH brute-force',sev:'Yüksək',ans:'block',src:'ext',tgt:'WEB',ev:x=>[...range(1,5).map(()=>'AUTH  sshd[2'+rnd(100,999)+']: Failed password for '+pick(['root','admin','ubuntu','test'])+' from '+x.ip+' port '+rnd(40000,60000)+' ssh2'),'THREAT brute-force src='+x.ip+' dst=172.16.0.10:22 name="SSH2 Login Attempt" count=312/60s severity=high'],
  why:TL('Eyni IP-dən dəqiqədə yüzlərlə uğursuz SSH girişi, müxtəlif istifadəçi adları ilə — klassik brute-force. Mənbə IP bloklanmalıdır (və ideal halda SSH xaricə açıq olmamalıdır).')},
 ddos:{t:'SYN flood (DDoS)',sev:'Kritik',ans:'ratelimit',src:'ext',tgt:'WEB',ev:x=>['THREAT flood  src=multiple(1 284 IP) dst=203.0.113.2:443 name="TCP SYN Flood" rate=48 200 pps severity=critical','TRAFFIC allow src='+x.ip+':'+rnd(1024,65000)+' dst=203.0.113.2:443 flags=S bytes=60','TRAFFIC allow src='+extIp()+':'+rnd(1024,65000)+' dst=203.0.113.2:443 flags=S bytes=60','TRAFFIC allow src='+extIp()+':'+rnd(1024,65000)+' dst=203.0.113.2:443 flags=S bytes=60','SYSTEM session table utilization 94% (warning)'],
  why:TL('Min-dən çox fərqli IP-dən SYN axını — paylanmış hücumdur. Tək IP-ni bloklamaq kömək etmir; SYN cookies / rate-limit (Zone Protection) və ya provayder DDoS qoruması lazımdır.')},
 c2:{t:TL('C2 beacon şübhəsi'),sev:'Kritik',ans:'isolate',src:'int',host:'PCA',ev:x=>['DNS   query src='+INT.PCA+' qname=upd-'+rnd(1000,9999)+'.x9f3k2.top type=A','TRAFFIC allow src='+INT.PCA+':'+rnd(50000,60000)+' dst='+x.ip+':8443 bytes=312 interval=60s','TRAFFIC allow src='+INT.PCA+':'+rnd(50000,60000)+' dst='+x.ip+':8443 bytes=308 interval=60s','TRAFFIC allow src='+INT.PCA+':'+rnd(50000,60000)+' dst='+x.ip+':8443 bytes=315 interval=60s','THREAT spyware src='+INT.PCA+' name="Cobalt Strike Beacon C2" severity=critical'],
  why:TL('Daxili PC hər 60 saniyədən bir eyni ölçülü paketlərlə şübhəli domenə qoşulur — zərərli proqramın komanda serverinə "beacon"udur. Host dərhal təcrid olunmalıdır ki, yayılmasın.')},
 sqli:{t:TL('SQL injection cəhdi'),sev:'Yüksək',ans:'block',src:'ext',tgt:'WEB',ev:x=>["HTTP  "+x.ip+" GET /login.php?user=admin'--&pass=x 500","HTTP  "+x.ip+" GET /products.php?id=1 UNION SELECT username,password FROM users-- 200","HTTP  "+x.ip+" GET /products.php?id=1;DROP TABLE orders-- 403",'THREAT vulnerability src='+x.ip+' name="SQL Injection Attempt" severity=high'],
  why:TL("URL-də ' OR, UNION SELECT, DROP TABLE kimi SQL ifadələri — veb tətbiqə SQL injection hücumudur. Mənbə IP-ni bloklayın, sonra tətbiqdə parametrli sorğuları yoxlayın.")},
 phish:{t:TL('Phishing: hesab ələ keçirilib?'),sev:'Yüksək',ans:'disable',src:'ext',tgt:'WEB',ev:x=>['MAIL  from=it-support@micros0ft-help.com to='+x.u+TL('@corp.az subject="Şifrənizin vaxtı bitir!" verdict=delivered'),'URL   user='+x.u+' clicked https://micros0ft-help.com/login','AUTH  O365 login SUCCESS user='+x.u+' src='+x.ip+' geo=NG device=new','AUTH  mailbox rule created user='+x.u+' forward-to=ext.box@proton.me'],
  why:TL('İstifadəçi saxta domenə (micros0ft) şifrəsini daxil edib, sonra xarici ölkədən yeni cihazla giriş və poçt yönləndirmə qaydası yaradılıb. Hesab dərhal dondurulmalı, şifrə və sessiyalar sıfırlanmalıdır.')},
 exfil:{t:TL('Gecə məlumat sızması'),sev:'Kritik',ans:'isolate',src:'int',host:'PCB',ev:x=>['TRAFFIC allow src='+INT.PCB+' dst=mega.nz:443 bytes=4.2GB time=03:12 app=mega','DLP   src='+INT.PCB+TL(' file=customer_db_export.csv pattern="FIN kodu, kart nömrəsi" matches=18 400'),'AUTH  user='+x.u+TL(' last logoff 18:05 (istifadəçi ofisdə deyil)')],
  why:TL('İşçi evə gedib, amma onun kompüteri gecə 3-də müştəri bazasını bulud xidmətinə yükləyir — host ya ələ keçirilib, ya da daxili təhdiddir. Hostu təcrid edin, sübutları qoruyun.')},
 ransom:{t:'Ransomware aktivliyi',sev:'Kritik',ans:'isolate',src:'int',host:'PCA',ev:x=>['FILE  host='+INT.PCA+TL(' SMB write \\\\fs01\\share\\*.locked rate=1 200 fayl/dəq'),'FILE  host='+INT.PCA+' created README_DECRYPT.txt','PROC  host='+INT.PCA+' vssadmin.exe delete shadows /all /quiet','THREAT host='+INT.PCA+' name="Ransomware.LockBit behaviour" severity=critical'],
  why:TL('Shadow copy-lərin silinməsi və dəqiqədə minlərlə faylın .locked ilə şifrələnməsi — ransomware-dir. Saniyələr önəmlidir: hostu dərhal şəbəkədən təcrid edin.')},
 fp_scan:{t:TL('Daxili port skanı'),sev:'Orta',ans:'fp',src:'int2',ev:x=>['TRAFFIC allow src=10.0.0.250 (IT-NESSUS) dst=10.0.0.0/24 ports=1-1024','THREAT scan src=10.0.0.250 name="TCP Port Scan" severity=medium',TL('CHANGE ticket CHG-4471 approved: "Həftəlik zəiflik skanı, Bazar ertəsi 10:00-12:00"')],
  why:TL('Mənbə IT komandasının Nessus skaneridir və təsdiqlənmiş dəyişiklik tiketi var. Bu, planlı fəaliyyətdir — yalançı həyəcan. (Yaxşı SOC təcrübəsi: belə skanerləri allowlist-ə əlavə etmək.)')},
 fp_backup:{t:TL('Böyük həcmli ötürmə'),sev:'Orta',ans:'fp',src:'int2',ev:x=>['TRAFFIC allow src=10.0.0.20 (DB01) dst=10.0.5.5 (BACKUP-SRV) bytes=82GB time=02:00 app=rsync','SCHED job="nightly-db-backup" owner=dba-team status=running','ANOMALY volume 40x baseline src=10.0.0.20'],
  why:TL('Ötürmə daxili backup serverinə, hər gecə 02:00-da işləyən planlı rsync tapşırığıdır. Həcm anomaliyası normaldır — yalançı həyəcan.')},
 fp_login:{t:TL('Uğursuz girişlər'),sev:'Aşağı',ans:'fp',src:'int2',ev:x=>['AUTH  Failed login user='+x.u+' src=10.0.1.44 (ofis, '+x.u+'-PC)','AUTH  Failed login user='+x.u+' src=10.0.1.44','AUTH  Successful login user='+x.u+' src=10.0.1.44 mfa=passed','HELPDESK  '+x.u+TL(': "Caps Lock açıq qalmışdı"')],
  why:TL('İki uğursuz cəhd, sonra öz ofis kompüterindən MFA ilə uğurlu giriş. Brute-force əlaməti yoxdur — yalançı həyəcan.')}
};
let SOC=null;
function initSoc(def){
 clock=def.night?2*3600+rnd(0,1800):9*3600+rnd(0,1800);
 SOC={plan:def.soc.slice(),alerts:[],hp:100,handled:0,correct:0,sel:null,next:3,every:def.every||10,lim:def.lim||45,paused:true,logs:[],q:'',iv:0,lv:0,fwN:0};
 SOC.iv=setInterval(socTick,1000);SOC.lv=setInterval(()=>{if(SOC&&!SOC.paused&&$('#modal').hidden)bgLog()},850);
 for(let i=0;i<14;i++)bgLog(true);renderSoc()}
function stopSoc(){if(SOC){clearInterval(SOC.iv);clearInterval(SOC.lv)}SOC=null}
function bgLog(silent){clock+=rnd(1,4);const h=pick(['10.0.0.21','10.0.0.22','10.0.0.34','10.0.1.44','10.0.0.47']);
 const l=pick([()=>'TRAFFIC allow src='+h+':'+rnd(49152,65000)+' dst='+pick(['142.250.184.','52.97.146.','104.18.32.','13.107.42.'])+rnd(2,250)+':443 app='+pick(['ssl','office365','google-base','ms-teams','web-browsing'])+' bytes='+rnd(800,90000),
  ()=>'DNS   query src='+h+' qname='+pick(['outlook.office365.com','www.google.com','update.microsoft.com','api.github.com','login.microsoftonline.com']),
  ()=>'AUTH  Successful login user='+pick(USERS)+' src='+h+' mfa=passed',
  ()=>'TRAFFIC deny  src='+extIp()+':'+rnd(1024,65000)+' dst=203.0.113.2:'+pick([23,445,3389,5900])+' app=incomplete',
  ()=>'SYSTEM ha-state active peer=FW-02 sync=ok']);
 socLog(l(),'',silent)}
function socLog(t,c,silent){if(!SOC)return;SOC.logs.push([ts()+' '+t,c||(/^THREAT/.test(t)?'th':/^AUTH|^MAIL|^DLP|^FILE|^PROC/.test(t)?'au':/^POLICY/.test(t)?'po':'')]);if(SOC.logs.length>400)SOC.logs.shift();if(!silent)renderLogs()}
function renderLogs(){const q=SOC.q.toLowerCase();const L=(q?SOC.logs.filter(l=>l[0].toLowerCase().includes(q)):SOC.logs).slice(-60);$('#logs').innerHTML=L.map(l=>'<div class="'+l[1]+'">'+esc(l[0])+'</div>').join('');$('#logs').scrollTop=1e9;$('#lcount').textContent=q?L.length+TL(' nəticə'):SOC.logs.length+TL(' hadisə')}
function spawn(){const k=SOC.plan.shift();const tp=TPL[k];const x={ip:extIp(),u:pick(USERS)};
 const a={id:SOC.alerts.length+1,k,tp,x,left:SOC.lim,st:'open',ev:tp.ev(x),at:ts()};SOC.alerts.unshift(a);a.ev.forEach(l=>{clock+=1;socLog(l)});
 if(!SOC.sel)SOC.sel=a.id;sfx('alert');toast(TL('Yeni həyəcan: ')+tp.t,'bad')}
function socTick(){
 const s=SOC;if(!s||s.paused||!$('#modal').hidden)return;clock++;
 if(s.plan.length){s.next--;if(s.next<=0){spawn();s.next=s.every}}
 const sa=s.alerts.find(z=>z.id===s.sel);if(sa&&sa.st!=='open'&&Date.now()-(sa.t||0)>6000){const o=s.alerts.slice().reverse().find(z=>z.st==='open');if(o)s.sel=o.id}
 for(const a of s.alerts){if(a.st!=='open')continue;a.left--;if(a.tp.ans!=='fp')s.hp=Math.max(0,s.hp-.35);
  if(a.tp.ans!=='fp'&&a.left%3===0)attackAnim(a);
  if(a.left<=0){a.st='missed';a.t=Date.now();s.handled++;if(a.tp.ans!=='fp')s.hp=Math.max(0,s.hp-15);a.res=TL('Vaxt bitdi. Düzgün cavab: ')+ACT[a.tp.ans]+'. '+a.tp.why;toast(TL('Həyəcan vaxtı bitdi: ')+a.tp.t,'bad');sfx('bad')}}
 renderSoc();renderObjs();
 if(s.hp<=0){stopSoc();sfx('bad');modal(TL('<div class="hero"><small>Növbə uğursuz oldu</small><h2>Xidmətlər çökdü</h2></div><div class="bd"><p>Hücumlar vaxtında dayandırılmadı və xidmət sağlamlığı 0%-a düşdü. Murad: "Narahat olma, hər SOC analitiki bunu yaşayıb. Sübutlara diqqətlə bax və yenidən cəhd et."</p><div class="row"><button class="pri" data-m="retry">Yenidən cəhd et</button></div></div>'));return}
 if(!s.plan.length&&s.alerts.every(a=>a.st!=='open')){const acc=s.handled?s.correct/s.handled:0;stopSoc();const st=acc>=.9&&s.hp>=50?3:acc>=.7?2:1;
  if(acc<.7){sfx('bad');modal(TL('<div class="hero"><small>Növbə bitdi</small><h2>Dəqiqlik aşağıdır</h2></div><div class="bd"><p class="big">Dəqiqlik: ')+Math.round(acc*100)+TL('%</p><p>Missiyanı keçmək üçün ən azı 70% dəqiqlik lazımdır. Həyəcanların izahlarını oxuyun — hər birində ipucu var.</p><div class="row"><button class="pri" data-m="retry">Yenidən cəhd et</button></div></div>'));return}
  win(st,TL('<p style="text-align:center">Dəqiqlik: <b>')+Math.round(acc*100)+TL('%</b> · Xidmət sağlamlığı: <b>')+Math.round(s.hp)+'%</b></p>')}}
function attackAnim(a){if(!W)return;
 if(a.tp.src==='ext'){const p=['HACK','NET','FW','CORE',a.tp.tgt||'WEB'].filter(i=>W.devs[i]);const blocked=W.devs.FW&&W.devs.FW._blk&&W.devs.FW._blk.includes(a.x.ip);anim(blocked?p.slice(0,3):p,'#ff3d2e',()=>blocked&&xmark('FW',false))}
 else if(a.tp.src==='int'){const h=a.tp.host;if(W.devs[h]&&!W.devs[h].iso)anim([h,'CORE','FW','NET'],'#ff3d2e')}}
function renderSoc(){const s=SOC;if(!s)return;
 $('#hp').style.width=s.hp+'%';$('#hp').style.background=s.hp>50?'var(--ice)':s.hp>25?'var(--gold)':'var(--acc)';$('#hpTxt').textContent=Math.round(s.hp)+'%';
 $('#hd').textContent=s.handled+'/'+M.def.soc.length;$('#acc').textContent=s.handled?Math.round(s.correct/s.handled*100)+'%':'—';
 $('#queue').innerHTML=s.alerts.length?s.alerts.map(a=>'<button class="'+(a.id===s.sel?'sel ':'')+(a.st!=='open'?'dn':'')+'" data-al="'+a.id+'"><b>'+esc(a.tp.t)+'</b>'+(a.st==='open'?'<span class="tm">'+a.left+TL(' san')+'</span> · '+esc(TL(a.tp.sev)):a.st==='ok'?TL('düzgün'):a.st==='bad'?TL('səhv'):TL('vaxt bitdi'))+'</button>').join(''):TL('<p style="color:var(--mut);margin:6px 0">Hələ həyəcan yoxdur. Log axınına baxın — ilk alert tezliklə gələcək…</p>');
 const a=s.alerts.find(z=>z.id===s.sel);
 if(!a){$('#detail').innerHTML=TL('<h3>SIEM növbəsi başlayır</h3><p style="color:var(--mut)">Həyəcanlar burada açılacaq. Aşağıdakı axtarış ilə logları süzə bilərsiniz (məs. IP ünvanı).</p>');return}
 const src=a.tp.src==='ext'?a.x.ip:a.tp.src==='int'?INT[a.tp.host]:'daxili';
 $('#detail').innerHTML='<h3>'+esc(a.tp.t)+'</h3><span class="sev '+esc(a.tp.sev)+'">'+esc(TL(a.tp.sev))+'</span><span style="color:var(--mut);font-size:13px">#'+a.id+' · '+a.at+TL(' · mənbə ')+esc(src)+'</span>'+(a.st==='open'?'<div class="tbar"><i style="width:'+(a.left/s.lim*100)+'%"></i></div>':'')+
  '<div class="ev">'+a.ev.map(l=>'<div class="'+(/^THREAT/.test(l)?'th':'')+'">'+esc(l)+'</div>').join('')+'</div>'+
  (a.st==='open'?TL('<b style="font-size:14px">Hansı addımı atırsınız?</b><div class="acts">')+Object.entries(ACT).map(([k,v])=>'<button data-act="'+k+'">'+esc(v)+'</button>').join('')+'</div>':'<div class="res '+(a.st==='ok'?'good':'bad')+'">'+esc(a.res)+'</div>')}
$('#queue').addEventListener('click',e=>{const b=e.target.closest('[data-al]');if(b&&SOC){SOC.sel=+b.dataset.al;renderSoc()}});
$('#detail').addEventListener('click',e=>{const b=e.target.closest('[data-act]');if(!b||!SOC)return;const a=SOC.alerts.find(z=>z.id===SOC.sel);if(!a||a.st!=='open')return;const k=b.dataset.act;
 const ok=k===a.tp.ans;a.st=ok?'ok':'bad';SOC.handled++;if(ok){SOC.correct++;SOC.hp=Math.min(100,SOC.hp+4);sfx('ok')}else{SOC.hp=Math.max(0,SOC.hp-10);sfx('bad')}
 a.res=(ok?TL('Düzgün! '):TL('Səhv. Düzgün cavab: ')+ACT[a.tp.ans]+'. ')+a.tp.why;
 if(k==='block'&&a.tp.src==='ext'){const fw=W.devs.FW;if(fw){fw._blk=(fw._blk||[]).concat(a.x.ip);const old=(fw.acls[199]||[]).filter(r=>r.act==='deny').map(r=>r.txt);gcfg(fw,['no access-list 199'].concat(old.map(t=>'access-list 199 '+t),['access-list 199 deny ip host '+a.x.ip+' any','access-list 199 permit ip any any','interface Gi0/0','ip access-group 199 in']),'SOC bloklama');fw.saved=true}
  socLog('POLICY deny src='+a.x.ip+' added to FW ACL 199 (in, Gi0/0) by analyst')}
 if(k==='isolate'&&a.tp.host&&W.devs[a.tp.host]){W.devs[a.tp.host].iso=true;socLog('POLICY EDR isolation applied host='+INT[a.tp.host]);changed()}
 if(k==='disable')socLog('POLICY account '+a.x.u+' disabled, sessions revoked, password reset forced');
 if(k==='ratelimit')socLog('POLICY Zone Protection: SYN cookies enabled, activate=10000 pps');
 a.t=Date.now();
 renderSoc();renderObjs()});
$('#lq').addEventListener('input',e=>{if(SOC){SOC.q=e.target.value;renderLogs()}});

window.__nx={run:(id,cmds)=>{const x=W.devs[id];if(gated(x)){x.sess=true;x.root=true;x.sudoOk=true}select(id);cmds.forEach(c=>run(c))},load:i=>loadMission(i),jrun:cmds=>{cur='JUMP';cmds.forEach(c=>run(c))},cred:()=>creds(),cur:()=>cur,desk:()=>openDesk(),st:()=>({done:M.done,fin:M.finished}),log:id=>W.devs[id].log.map(l=>l[1]).join('\n')};

/* ---------- NetDesk (ITSM portal) ---------- */
let DF='mine',DT=null;
const grpOf=m=>m.tk.grp||(m.k==='soc'?'Security Operations (SOC)':/Security/.test(m.tk.cat0||m.tk.cat)?'Security Engineering':/Server/.test(m.tk.cat0||m.tk.cat)?'Linux / Server Ops':'Network Operations (NOC)');
const pcl=m=>'p'+((m.tk.pri.match(/P(\d)/)||[0,3])[1]);
function stOf(i){const m=MS[i];if(P.stars[m.id])return['done',m.k==='soc'?TL('Təhvil verilib'):/^CHG/.test(m.tk.id)?'Closed':'Resolved'];if(M&&MI===i&&W&&!M.finished)return['wip',TL('İcrada')];if(unlocked(i))return['new',TL('Yeni')];return['wait',TL('Gözləmədə')]}
function showWork(){$('#desk').hidden=true;$('main.game').hidden=false;renderMap()}
function openDesk(){DT=null;$('main.game').hidden=true;$('#desk').hidden=false;if(SOC)SOC.paused=true;renderDesk()}
function openTicket(i){DT=i;$('main.game').hidden=true;$('#desk').hidden=false;if(SOC)SOC.paused=true;renderDesk();$('#desk').scrollTop=0}
function renderDesk(){
 const all=MS.map((m,i)=>({m,i,st:stOf(i)}));
 const kp=[[TL('Açıq tiketlər'),all.filter(x=>x.st[0]!=='done').length],[TL('Növbəmdə (yeni)'),all.filter(x=>x.st[0]==='new'||x.st[0]==='wip').length],[TL('P1 / P2 açıq'),all.filter(x=>x.st[0]!=='done'&&/P[12]/.test(x.m.tk.pri)).length],[TL('Həll edilib'),all.filter(x=>x.st[0]==='done').length]];
 $('#dkKpi').innerHTML=kp.map(([a,b])=>'<div><b>'+b+'</b><span>'+a+'</span></div>').join('');
 document.querySelectorAll('#desk nav button').forEach(b=>b.classList.toggle('on',b.dataset.f===DF&&DT==null));
 if(DT!=null){$('#dkList').hidden=true;$('#dkForm').hidden=false;$('#dkForm').innerHTML=ticketHtml(DT);return}
 $('#dkList').hidden=false;$('#dkForm').hidden=true;
 const rows=all.filter(x=>DF==='all'||(DF==='done'?x.st[0]==='done':x.st[0]==='new'||x.st[0]==='wip'));
 const ago=i=>[12,34,58,75,96,130,160,190,240,280,320,365,410,470,520,600,700,820,900][i%19];
 $('#dkList').innerHTML=(DF==='mine'&&MI===0&&!P.stars[MS[0].id]?TL('<div class="dk-tip"><b>Xoş gəldin, mühəndis!</b> Bu sənin NetDesk növbəndir. Tiketi aç → <b>Özümə təyin et</b> → jump host terminalından cihaza <code>ssh</code> ilə qoşul (parol tiketin PAM bölməsindədir) → işi gör. Qəbul meyarları yerinə yetiriləndə tiketi həll edirsən.</div>'):'')+
  (rows.length?TL('<div class="dk-tw"><table class="dk"><thead><tr><th>Nömrə</th><th>Qısa təsvir</th><th class="hs">Prioritet</th><th class="hm">Növ</th><th>Vəziyyət</th><th class="hm">Təyinat qrupu</th><th class="hm">Sorğu edən</th><th class="hm">Yenilənib</th></tr></thead><tbody>')+
  rows.map(({m,i,st})=>'<tr class="r'+(st[0]==='wait'?' lk':'')+'" data-t="'+i+'" tabindex="0"><td><span class="num">'+esc(m.tk.id)+'</span></td><td><b>'+esc(m.t)+'</b><small>'+esc(m.tag)+'</small></td><td class="hs"><span class="pc '+pcl(m)+'">'+esc(m.tk.pri)+'</span></td><td class="hm">'+esc(m.tk.type)+'</td><td><span class="stc s-'+st[0]+'">'+st[1]+'</span>'+(P.stars[m.id]?' <span class="dst">'+'★'.repeat(P.stars[m.id])+'</span>':'')+'</td><td class="hm">'+esc(grpOf(m))+'</td><td class="hm">'+esc(m.tk.req)+'</td><td class="hm">'+ago(i)+TL(' dəq əvvəl</td></tr>')).join('')+'</tbody></table></div>':TL('<div class="dk-empty">Bu siyahıda tiket yoxdur.</div>'))}
function ticketHtml(i){
 const m=MS[i],T=m.tk,st=stOf(i),chg=/^CHG/.test(T.id),soc=m.k==='soc',c=(()=>{const n=(T.id.match(/\d+/)||['0'])[0].slice(-4);return{net:{u:'netadmin',p:'Nt#'+n+'!Az'},lx:{u:'sysadmin',p:'Lx#'+n+'!Az'}}})();
 const cis=m.devs.filter(d=>d[1]!=='cloud');let k=0;const ci=cis.map(([id,t,,,o])=>{o=o||{};const g=['router','fw','switch','server'].includes(t);const ip=g&&o.mg!==null?'10.99.'+(i+1)+'.'+(10+k++):null;return [TL(o.name||id),TYP[t],ip,t==='pc'?TL('Uzaq dəstək'):t==='attacker'?'Pentest VM':ip?'SSH':TL('Konsol')+(o.fresh?' (factory default)':'')]});
 const wn=(P.notes&&P.notes[m.id])||null,live=M&&MI===i&&!st[0].startsWith('done')?M.audit:[];
 const crit=soc?[TL('Hər alert üçün sübutlara bax və düzgün cavab addımını seç'),TL('Xidmət sağlamlığını qoru'),TL('Dəqiqlik ≥ 70%')]:m.objs.map(o=>o[0]);
 const doneC=(M&&MI===i)?M.done:[];
 const act=[[TL('Sorğu edən'),T.req+TL(' tiketi yaratdı')],[TL('Sistem'),TL('Təyinat qrupu: ')+grpOf(m)]].concat(live.map(x=>[TL('Siz · ')+x[0],x[1]])).concat(st[0]==='done'&&wn?wn.a.map(x=>[TL('Siz · ')+x[0],x[1]]):[]);
 let btn='';
 if(st[0]==='new')btn='<button class="dbtn" data-d="start" data-i="'+i+TL('">Özümə təyin et və işə başla</button>');
 else if(st[0]==='wip')btn=TL('<button class="dbtn" data-d="work">İş sahəsinə qayıt</button>');
 else if(st[0]==='done')btn='<button class="dbtn sec" data-d="start" data-i="'+i+TL('">Yenidən aç (təkrar oyna)</button>');
 else btn=TL('<span class="dk-lock">Komanda rəhbəri: əvvəlcə ')+esc(MS[i-1].tk.id)+TL(' bağlanmalıdır</span>');
 const fld=(l,v)=>'<div><label>'+l+'</label><div>'+esc(v)+'</div></div>';
 return TL('<div class="dk-form"><div class="dk-fh"><button class="dbtn sec" data-d="back">← Siyahı</button><span class="num">')+esc(T.id)+'</span><h2>'+esc(m.t)+'</h2><span class="pc '+pcl(m)+'">'+esc(T.pri)+'</span><span class="stc s-'+st[0]+'">'+st[1]+'</span>'+btn+'</div>'+
 '<div class="dk-fb"><div>'+
  '<div class="fld">'+fld(TL('Növ'),T.type)+fld(TL('Sorğu edən'),T.req)+fld('Kateqoriya',T.cat)+fld(chg?TL('Dəyişiklik pəncərəsi'):soc?TL('Növbə'):TL('SLA (həll müddəti)'),T.sla)+fld(TL('Təyinat qrupu'),grpOf(m))+fld(TL('Təyin edilib'),st[0]==='new'||st[0]==='wait'?'—':TL('netadmin (siz)'))+'</div>'+
  TL('<div class="dk-sec"><h4>Təsvir</h4><div class="desc">')+esc(m.story)+'</div></div>'+
  (m.note?'<div class="dk-sec"><h4>'+(chg?TL('Texniki plan / LLD'):TL('Texniki qeyd / standart'))+'</h4><div class="note">'+esc(m.note)+'</div></div>':'')+
  '<div class="dk-sec"><h4>'+(chg?TL('Uğur meyarları (post-check)'):TL('Qəbul meyarları'))+'</h4><ul class="crit">'+crit.map((x,j)=>'<li class="'+(st[0]==='done'||doneC[j]?'ok':'')+'">'+esc(x)+'</li>').join('')+'</ul></div>'+
  (st[0]==='done'&&!soc?TL('<div class="dk-sec"><h4>Həll qeydi</h4><div class="note"><b>Həll kodu:</b> ')+(chg?TL('Successful — dəyişiklik planlaşdırıldığı kimi icra edildi'):'Solved (Permanently)')+'<br>'+esc(m.learn||'')+'</div></div>':'')+
 '</div><aside>'+
  (soc?'':TL('<div class="dk-sec"><h4>Konfiqurasiya elementləri (CMDB)</h4><table class="ci"><tr><th>CI</th><th>Növ</th><th>İdarəetmə</th></tr>')+ci.map(x=>'<tr><td><b>'+esc(x[0])+'</b></td><td>'+esc(x[1])+'</td><td>'+(x[2]?'<code>'+x[2]+'</code>':esc(x[3]))+'</td></tr>').join('')+'</table></div>')+
  (soc?'':TL('<div class="dk-sec"><h4>Giriş məlumatları · PAM</h4><div class="pam">')+
   (ci.some(x=>['router','firewall','switch'].includes(x[1]))?TL('<div class="acc"><span>Şəbəkə cihazları</span><code>')+c.net.u+'</code><code class="pw" data-p="'+esc(c.net.p)+TL('">••••••••</code><button class="dbtn sec sm" data-d="pw">Göstər</button></div>'):'')+
   (ci.some(x=>x[1]==='Linux server')?TL('<div class="acc"><span>Linux (sudo)</span><code>')+c.lx.u+'</code><code class="pw" data-p="'+esc(c.lx.p)+TL('">••••••••</code><button class="dbtn sec sm" data-d="pw">Göstər</button></div>'):'')+
   TL('<small>Bütün cihazlara giriş jump host-dan: <code>noc-jump01</code></small></div></div>'))+
  TL('<div class="dk-sec"><h4>Fəaliyyət jurnalı</h4><ul class="act">')+act.slice(-12).map(x=>'<li><b>'+esc(x[0])+'</b>'+esc(x[1])+'</li>').join('')+'</ul></div>'+
 '</aside></div></div>'}
$('#desk').addEventListener('click',e=>{const nb=e.target.closest('nav button');if(nb){DF=nb.dataset.f;DT=null;sfx('click');renderDesk();return}
 const tr=e.target.closest('tr.r');if(tr){DT=+tr.dataset.t;sfx('click');renderDesk();$('#desk').scrollTop=0;return}
 const b=e.target.closest('[data-d]');if(!b)return;const a=b.dataset.d;sfx('click');
 if(a==='back'){DT=null;renderDesk()}
 else if(a==='work'){showWork();if(SOC)SOC.paused=false;if(view!=='soc')cmd.focus()}
 else if(a==='start'){loadMission(+b.dataset.i);audit(TL('Tiket özünə təyin edildi, iş başladı'));toast(MS[MI].tk.id+TL(' · İcrada'))}
 else if(a==='pw'){const c=b.parentNode.querySelector('.pw');const sh=c.textContent.startsWith('•');c.textContent=sh?c.dataset.p:'••••••••';b.textContent=sh?TL('Gizlət'):TL('Göstər');if(sh)audit(TL('PAM: parol götürüldü (check-out)'))}});
$('#desk').addEventListener('keydown',e=>{if(e.key==='Enter'){const tr=e.target.closest('tr.r');if(tr)tr.click()}});

/* ---------- boot ---------- */
function applyLang(){document.documentElement.lang=LANG;document.querySelectorAll('[data-i]').forEach(e=>{e.textContent=TL(e.textContent.trim())});
 document.querySelectorAll('[aria-label],[placeholder]').forEach(e=>{['aria-label','placeholder'].forEach(k=>{const v=e.getAttribute(k);if(v&&k!=='aria-label'||v&&e.id!=='lang')e.setAttribute(k,TL(v))})});
 const ls=$('#lang');ls.value=LANG;ls.onchange=()=>{try{localStorage.setItem('netops-lang',ls.value)}catch(e){}location.reload()}}
function start(data){
 applyLang();
 loadP();if(data&&data.P)Object.assign(P,data.P);renderHud();
 window.claude&&window.claude.hot&&window.claude.hot.snapshot&&window.claude.hot.snapshot(()=>({P}));
 openDesk()}
if(window.claude&&window.claude.hot&&window.claude.hot.ready)window.claude.hot.ready(start);else start(window.claude&&window.claude.hot&&window.claude.hot.data||{});
}
