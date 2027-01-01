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
  svc:JSON.parse(JSON.stringify(o.svc||{})),pools:{},excl:[],leases:{},nat:{},natRule:null,dhcp:false,ipt:[],files:JSON.parse(JSON.stringify(o.files||{})),saved:true,svi:{},lines:{},xg:{},aclType:{},cli:{mode:'user',ctx:null},log:[],arp:new Set(),iso:false,os:o.os||'',app:o.app||'',ac:o.cfg?JSON.parse(JSON.stringify(o.cfg)):null,ad:o.cfg?JSON.parse(JSON.stringify(o.cfg)):null,adirty:false,reqs:o.reqs||null,eps:o.eps||null};
 if(o.os==='win')window.winInit(d,o);else if(o.users){d.users=JSON.parse(JSON.stringify(o.users));d.groups=JSON.parse(JSON.stringify(o.groups||{}))}
 if(type==='router'||type==='fw')['Gi0/0','Gi0/1','Gi0/2'].forEach(n=>d.ifs[n]=mkIf(n,true));
 else if(type==='switch'){for(let i=1;i<=24;i++)d.ifs['Fa0/'+i]=mkIf('Fa0/'+i,false);d.ifs['Gi0/1']=mkIf('Gi0/1',false);d.ifs['Gi0/2']=mkIf('Gi0/2',false)}
 else if(type==='cloud')['eth0','eth1','eth2','eth3'].forEach(n=>d.ifs[n]=mkIf(n,false));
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
function adminUp(d,n){const f=d.ifs[n];if(!f||f.shut||f.errdis)return false;if(n.includes('.')){const p=d.ifs[n.split('.')[0]];return !!p&&!p.shut&&!p.errdis}return true}
function lineUp(d,n){if(!adminUp(d,n)||d.iso)return false;const nb=W.pm[d.id+'|'+n.split('.')[0]];if(!nb)return false;const nd=W.devs[nb.d];return !nd.ifs[nb.p].shut&&!nd.ifs[nb.p].errdis&&!nd.iso}
const allowed=(f,v)=>!f.allowed||f.allowed.includes(v);
/* switch management interface (SVI): up when not shut, its VLAN exists and some port carries that VLAN */
function sviUp(d,v){const s=d.svi&&d.svi[v];return !!s&&!s.shut&&!!d.vlans[v]&&Object.keys(d.ifs).some(n=>lineUp(d,n)&&(d.ifs[n].mode==='trunk'?allowed(d.ifs[n],v):d.ifs[n].av===v))}
const epIp=e=>e.svi!=null?e.d.svi[e.svi].ip:e.d.ifs[e.n].ip;
 /* HSRP (N3): per interface f.hsrp = {<group>: {ip, pri, pre, hello, hold, auth, track:[]}}, f.hsrpv = 2 for version 2.
    Election among the same group + virtual IP on one L2 segment: highest priority, then highest interface IP. The result is
    kept (HSA, outside the device objects so it never shows in the diff): a router that took over stays Active when the
    old one comes back, unless that one has preempt and a higher priority (X4-5). */
 const epVip=e=>{if(e.svi!=null||!e.n)return [];const f=e.d.ifs[e.n];if(!f||!f.hsrp)return [];return Object.keys(f.hsrp).filter(g=>f.hsrp[g].ip!=null&&hsrpActive(e.d,e.n,+g)).map(g=>f.hsrp[g].ip)};
 let hsrpDepth=0;const HSA=new WeakMap();
 function hsrpPeers(d,n,g){const f=d.ifs[n],h=f&&f.hsrp&&f.hsrp[g];if(!h||h.ip==null||f.ip==null||!lineUp(d,n.split('.')[0])||f.shut)return [];if(hsrpDepth>2)return [{d,n,f,h}];hsrpDepth++;
  try{const o=[{d,n,f,h}];for(const e of segment(d,n)){if(e.svi!=null||!e.n||e.d===d)continue;const q=e.d.ifs[e.n],x=q&&q.hsrp&&q.hsrp[g];if(x&&x.ip===h.ip&&!q.shut&&q.ip!=null)o.push({d:e.d,n:e.n,f:q,h:x})}return o}finally{hsrpDepth--}}
 function hsrpRank(P){return P.slice().sort((x,y)=>(y.h.pri-x.h.pri)||((y.f.ip>>>0)-(x.f.ip>>>0)))}
 function hsrpElect(P,g){if(!P.length)return null;const R=hsrpRank(P),best=R[0];const hk=M||W;let m=HSA.get(hk);if(!m)HSA.set(hk,m=new Map());const key=g+'|'+best.h.ip;
  const was=m.get(key),cur=was&&P.find(x=>x.d.id===was.d&&x.n===was.n);let win=best;if(cur&&cur!==best&&!(best.h.pre&&best.h.pri>cur.h.pri))win=cur;
  m.set(key,{d:win.d.id,n:win.n});return win}
 function hsrpActive(d,n,g){if(g==null){const f=d.ifs[n];g=f&&f.hsrp?+Object.keys(f.hsrp)[0]:0}const P=hsrpPeers(d,n,g);if(!P.length)return false;const w=hsrpElect(P,g);return w.d===d&&w.n===n}
 function cStandby(d,L,a,no){if(d.type!=='router')return INV;
  if(KW(a[1],['version'])==='version'){const v=no?1:+a[2];if(!no&&!(v===1||v===2))return a[2]?INV:INC;L.forEach(n=>{const f=d.ifs[n];if(v===2)f.hsrpv=2;else delete f.hsrpv});return''}
  let i=1;const g=/^\d+$/.test(a[1]||'')?+a[1]:(i=0,0);if(g>255)return INV;const sub=KW(a[i+1],['authentication','ip','preempt','priority','timers','track']);
  if(!a[i+1]){if(no){L.forEach(n=>{const f=d.ifs[n];if(f.hsrp){delete f.hsrp[g];if(!Object.keys(f.hsrp).length)delete f.hsrp}});return''}return INC}if(sub==='?amb')return AMB(a[i+1]);if(!sub)return INV;
  for(const n of L){const f=d.ifs[n];f.hsrp=f.hsrp||{};const h=f.hsrp[g]||(f.hsrp[g]={ip:null,pri:100,pre:false});
   if(sub==='ip'){if(no){h.ip=null}else{const ip=ip2n(a[i+2]);if(ip==null)return a[i+2]?INV:INC;if(f.ip==null||!same(ip,f.ip,f.mask))return '% Warning: address is not within a subnet on this interface';if(ip===f.ip)return '% address '+a[i+2]+' in group '+g+' is the same as the interface address';h.ip=ip}}
   if(sub==='priority'){if(no)h.pri=100;else{const v=+a[i+2];if(!(v>=0&&v<=255))return a[i+2]?INV:INC;h.pri=v}}
   if(sub==='preempt')h.pre=!no;
   if(sub==='timers'){if(no){delete h.hello;delete h.hold}else{const x=+a[i+2],y=+a[i+3];if(!(x>=1&&x<=254&&y>x&&y<=255))return a[i+3]?INV:INC;h.hello=x;h.hold=y}}
   if(sub==='authentication'){if(no)delete h.auth;else{const r=a.slice(i+2).join(' ');if(!r)return INC;h.auth=r}}
   if(sub==='track'){if(no)h.track=[];else{const r=a.slice(i+2).join(' ');if(!r)return INC;h.track=(h.track||[]).filter(x=>x.split(' ')[0]!==r.split(' ')[0]).concat([r])}}
   if(h.ip==null&&h.pri===100&&!h.pre&&!h.hello&&!h.auth&&!(h.track||[]).length)delete f.hsrp[g];if(!Object.keys(f.hsrp).length)delete f.hsrp}
  return''}
 function hsrpLines(f){const o=[];if(f.hsrpv)o.push(' standby version 2');for(const g of Object.keys(f.hsrp||{})){const h=f.hsrp[g];if(h.ip!=null)o.push(' standby '+g+' ip '+n2ip(h.ip));if(h.hello)o.push(' standby '+g+' timers '+h.hello+' '+h.hold);if(h.pri!==100)o.push(' standby '+g+' priority '+h.pri);if(h.pre)o.push(' standby '+g+' preempt');if(h.auth)o.push(' standby '+g+' authentication '+h.auth);(h.track||[]).forEach(t=>o.push(' standby '+g+' track '+t))}return o}
 function showStandby(d,brief){const rows=[];for(const n of srt(d)){const f=d.ifs[n];if(!f.hsrp)continue;for(const g0 of Object.keys(f.hsrp)){const g=+g0,h=f.hsrp[g0];const P=hsrpPeers(d,n,g),R=hsrpRank(P),w=P.length?hsrpElect(P,g):null;
   const act=!!w&&w.d===d&&w.n===n,st=!P.length?'Init':act?'Active':'Standby';const other=R.find(x=>!(x.d===d&&x.n===n));const actIp=act?'local':w?n2ip(w.f.ip):'unknown',sbIp=act?(other?n2ip(other.f.ip):'unknown'):'local';
   const mac=f.hsrpv?'0000.0c9f.f'+g.toString(16).padStart(3,'0'):'0000.0c07.ac'+g.toString(16).padStart(2,'0');
   rows.push(brief?[n,String(g),String(h.pri),h.pre?'P':' ',st,actIp,sbIp,h.ip!=null?n2ip(h.ip):'unknown']:
    longIf(n)+' - Group '+g+(f.hsrpv?' (version 2)':'')+'\n  State is '+st+'\n  Virtual IP address is '+(h.ip!=null?n2ip(h.ip):'unknown')+'\n  Active virtual MAC address is '+mac+'\n  Hello time '+(h.hello||3)+' sec, hold time '+(h.hold||10)+' sec\n  Preemption '+(h.pre?'enabled':'disabled')+(h.auth?'\n  Authentication '+(/^md5\b/i.test(h.auth)?'MD5':'text')+', configured':'')+'\n  Active router is '+actIp+'\n  Standby router is '+sbIp+'\n  Priority '+h.pri+' (configured '+h.pri+')'+(h.track||[]).map(t=>{const q=t.split(/\s+/),dm=t.match(/decrement\s+(\d+)/i);return '\n    Track object '+q[0]+' state Up decrement '+(dm?dm[1]:10)}).join(''))}}
  if(!brief)return rows.join('\n');if(!rows.length)return '';const pad=(x,w)=>String(x).padEnd(w);
 return '                     P indicates configured to preempt.\n                     |\n'+pad('Interface',11)+pad('Grp',5)+pad('Pri',4)+'P '+pad('State',8)+pad('Active',16)+pad('Standby',16)+'Virtual IP\n'+rows.map(r=>pad(r[0],11)+pad(r[1],5)+pad(r[2],4)+r[3]+' '+pad(r[4],8)+pad(r[5],16)+pad(r[6],16)+r[7]).join('\n')}
/* source SVI and next hop a switch uses to reach dst (its own subnet, else ip default-gateway) */
function sviSrc(d,dst){const up=Object.keys(d.svi||{}).map(Number).filter(v=>d.svi[v].ip!=null&&sviUp(d,v));if(!up.length)return null;
 for(const v of up){const s=d.svi[v];if(same(dst,s.ip,s.mask))return{v,ip:s.ip,nh:dst}}
 const g=d.xg['ip default-gateway']?ip2n(d.xg['ip default-gateway'].split(' ')[2]):null;
 if(g!=null)for(const v of up){const s=d.svi[v];if(same(g,s.ip,s.mask))return{v,ip:s.ip,nh:g}}
 return{v:up[0],ip:d.svi[up[0]].ip,nh:null}}
function segment(d,n,vq){
 const out=[];const seen=new Set();let q;
 if(vq!=null){seen.add(d.id+'|'+vq);q=[];for(const qn in d.ifs){const qf=d.ifs[qn];if(!W.pm[d.id+'|'+qn]||!lineUp(d,qn))continue;
   if(qf.mode==='trunk'){if(allowed(qf,vq))q.push({from:d.id,port:qn,tag:vq===qf.native?null:vq,path:[d.id]})}else if(qf.av===vq)q.push({from:d.id,port:qn,tag:null,path:[d.id]})}}
 else{if(!lineUp(d,n))return out;const f=d.ifs[n];const sub=n.includes('.');if(sub&&f.enc==null)return out;q=[{from:d.id,port:n.split('.')[0],tag:sub?f.enc:null,path:[d.id]}]}
 while(q.length){const {from,port,tag,path}=q.shift();const nb=W.pm[from+'|'+port];if(!nb)continue;const nd=W.devs[nb.d],np=nb.p,pf=nd.ifs[np];if(pf.shut||pf.errdis||nd.iso)continue;const pth=path.concat(nd.id);
  if(nd.type==='switch'){let v;if(pf.mode==='trunk'){v=tag==null?pf.native:tag;if(!allowed(pf,v))continue}else{if(tag!=null)continue;v=pf.av}
   if(!nd.vlans[v])continue;const k=nd.id+'|'+v;if(seen.has(k))continue;seen.add(k);
   if(nd.svi&&nd.svi[v]&&nd.svi[v].ip!=null&&sviUp(nd,v))out.push({d:nd,n:'Vlan'+v,svi:v,path:pth});
   for(const qn in nd.ifs){if(qn===np)continue;const qf=nd.ifs[qn];if(qf.shut||qf.errdis||!W.pm[nd.id+'|'+qn])continue;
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
 const adj={},bad=[];
 for(const id in en){adj[id]=[];for(const e of en[id])for(const ep of segment(W.devs[id],e.n)){const o=en[ep.d.id];if(!o)continue;const oe=o.find(x=>x.n===ep.n);
  if(!oe||oe.mask!==e.mask||!same(e.ip,oe.ip,e.mask))continue;const d1=W.devs[id],d2=ep.d,f1=d1.ifs[e.n],f2=d2.ifs[ep.n];
  if(ospfPassive(d1,e.n)||ospfPassive(d2,ep.n))continue;
  if(oe.area!==e.area){bad.push({a:id,b:d2.id,ifn:e.n,nh:oe.ip,why:'area',x:oe.area});continue}
  if((f1.hello||10)!==(f2.hello||10)||(f1.dead||(f1.hello||10)*4)!==(f2.dead||(f2.hello||10)*4)){bad.push({a:id,b:d2.id,ifn:e.n,nh:oe.ip,why:'hello'});continue}
  if((f1.mtu||1500)!==(f2.mtu||1500)){bad.push({a:id,b:d2.id,ifn:e.n,nh:oe.ip,why:'mtu'});continue}
  adj[id].push({nb:ep.d.id,ifn:e.n,nh:oe.ip,nbIf:ep.n})}}
 const routes={};
 for(const id in en){const dist={[id]:0},first={};const q=[id];
  while(q.length){const u=q.shift();for(const a of adj[u])if(dist[a.nb]==null){dist[a.nb]=dist[u]+1;first[a.nb]=u===id?a:first[u];q.push(a.nb)}}
  const rs=[];Object.keys(dist).sort((a,b)=>dist[a]-dist[b]).forEach(o=>{if(o===id)return;for(const e of en[o]){const nt=net(e.ip,e.mask);if(rs.some(x=>x.net===nt&&x.m===e.mask))continue;rs.push({net:nt,m:e.mask,t:'O',nh:first[o].nh,ifn:first[o].ifn,ad:110,metric:dist[o]+1})}});
  routes[id]=rs}
 W._ov=W.ver;W._o={routes,adj,bad};return W._o}
const ospfPassive=(d,n)=>!!d.ospf&&(d.ospf.pdef?!(d.ospf.npass||[]).includes(n):(d.ospf.passive||[]).includes(n));
function rtable(d){
 if(d._rv===W.ver)return d._rt;const r=[];
 for(const n in d.ifs){const f=d.ifs[n];if(f.ip==null||!lineUp(d,n))continue;r.push({net:net(f.ip,f.mask),m:f.mask,t:'C',ifn:n,ad:0,ip:f.ip})}
 for(const s of d.routes){if(s.ifn){if(lineUp(d,s.ifn))r.push({net:s.net,m:s.m,t:'S',ifn:s.ifn,ad:s.ad||1});continue}
  const c=r.find(x=>x.t==='C'&&same(x.net,s.nh,x.m));if(c)r.push({net:s.net,m:s.m,t:'S',nh:s.nh,ifn:c.ifn,ad:s.ad||1})}
 if(d.ospf){for(const o of (ospfAll().routes[d.id]||[]))if(!r.some(x=>x.t==='C'&&x.net===o.net&&x.m===o.m))r.push(o)}
 d._rv=W.ver;d._rt=r;return r}
function lookup(d,dst){let b=null;for(const x of rtable(d))if(same(dst,x.net,x.m)){const l=mlen(x.m);if(!b||l>b.l||(l===b.l&&x.ad<b.ad))b=Object.assign({l},x)}return b}
function ownIp(d,ip){if(d.extra.includes(ip))return true;if(d.type==='router'){for(const n in d.ifs){const H0=d.ifs[n].hsrp;if(H0)for(const g in H0)if(H0[g].ip===ip&&hsrpActive(d,n,+g))return true}}if(d.type==='switch'&&d.svi){for(const v in d.svi)if(d.svi[v].ip===ip&&sviUp(d,+v))return true}for(const n in d.ifs){const f=d.ifs[n];if(f.ip===ip&&adminUp(d,n))return true}return false}
function ruleMatch(r,pk){
 if(r.std)return wmatch(r.s,pk.src);
 if(r.p!=='ip'&&r.p!==pk.p)return false;
 if(!wmatch(r.s,pk.src)||!wmatch(r.d,pk.dst))return false;
 if(r.port!=null&&pk.dp!==r.port)return false;
 if(r.sp!=null&&pk.sp!==r.sp)return false;
 if(r.est&&!pk.ack)return false;
 return true}
function aclOk(d,num,pk){if(num==null)return true;const a=d.acls[num];if(!a||!a.length)return true;for(const r of a)if(ruleMatch(r,pk))return r.act==='permit';return false}
function iptOk(d,pk){if(d.os==='win')return window.winFwOk(d,pk);for(const r of d.ipt){if(r.s&&!same(pk.src,r.s.a,r.s.m))continue;if(r.p&&r.p!==pk.p)continue;if(r.port!=null&&pk.dp!==r.port)continue;return r.j==='ACCEPT'}return true}
function send(src,pk){
 let d=src,inIf=null;const path=[src.id],hops=[];
 const fail=(at,why,acl)=>({ok:false,path,hops,at:at.id,why,acl});
 for(let ttl=0;ttl<20;ttl++){
  if(inIf&&isR(d)&&!aclOk(d,d.ifs[inIf].aclIn,pk))return fail(d,'ACL '+d.ifs[inIf].aclIn+TL(' paketi blokladı (')+d.name+' '+inIf+' in)',true);
  if(inIf&&isR(d)&&d.natRule&&d.ifs[inIf].nat==='out'&&d.nat[pk.src]&&d.ifs[d.natRule.ifn].ip===pk.dst){pk.dst=d.nat[pk.src].ins}
  else if(ownIp(d,pk.dst)){if(isH(d)&&inIf&&!iptOk(d,pk))return fail(d,d.name+(d.os==='win'?TL(' üzərində Windows Defender Firewall paketi blokladı'):TL(' üzərində iptables paketi DROP etdi')),true);return {ok:true,path,hops,dev:d,pk}}
  let eg,nh,seg=null;
  if(isH(d)){if(inIf)return fail(d,d.name+TL(' marşrutlaşdırma etmir'));const f=d.ifs.eth0;if(f.ip==null)return fail(d,d.name+TL(' cihazında IP ünvanı yoxdur'));if(f.shut)return fail(d,d.name+TL(' interfeysi söndürülüb'));
   if(same(pk.dst,f.ip,f.mask))nh=pk.dst;else{if(d.gw==null)return fail(d,d.name+TL(' üçün default gateway təyin edilməyib'));if(!same(d.gw,f.ip,f.mask))return fail(d,d.name+TL(' gateway-i (')+n2ip(d.gw)+TL(') öz şəbəkəsində deyil'));nh=d.gw}eg='eth0'}
  else if(isR(d)){const r=lookup(d,pk.dst);if(!r)return fail(d,d.name+TL(' marşrut cədvəlində ')+n2ip(pk.dst)+TL(' üçün yol yoxdur'));eg=r.ifn;nh=r.nh!=null?r.nh:pk.dst;
   if(!aclOk(d,d.ifs[eg].aclOut,pk))return fail(d,'ACL '+d.ifs[eg].aclOut+TL(' paketi blokladı (')+d.name+' '+eg+' out)',true);
   const nr=d.natRule;if(nr&&inIf&&d.ifs[inIf].nat==='in'&&d.ifs[eg].nat==='out'&&eg===nr.ifn&&d.acls[nr.acl]&&d.acls[nr.acl].some(x=>x.act==='permit'&&ruleMatch(x,pk))){d.nat[pk.dst]={ins:pk.src,p:pk.p};pk.src=d.ifs[eg].ip}}
  else if(d.type==='switch'&&!inIf){const sv=sviSrc(d,pk.dst);if(!sv)return fail(d,d.name+TL(': idarəetmə IP-si yoxdur (interface vlan)'));if(sv.nh==null)return fail(d,d.name+TL(' üçün ip default-gateway təyin edilməyib'));nh=sv.nh;seg=segment(d,null,sv.v)}
  else return fail(d,TL('switch L3 paket göndərmir'));
  const t=(seg||segment(d,eg)).find(e=>epIp(e)===nh||epVip(e).includes(nh));
  if(!t)return fail(d,d.name+' '+n2ip(nh)+TL(' ünvanına ARP cavabı almadı (L2 yol yoxdur: kabel, VLAN, trunk və ya shutdown yoxla)'));
  for(const x of t.path.slice(1))path.push(x);
  hops.push({id:t.d.id,ip:epIp(t)});d=t.d;inIf=t.n}
 return fail(d,TL('TTL bitdi: marşrut dövrəsi (routing loop)'))}
/* IOS management: SSH needs RSA keys and a vty that allows ssh; telnet needs a vty that allows telnet */
function vtyIn(d,proto){const ord=d.lineOrd||{};const ks=Object.keys(d.lines||{}).filter(k=>/^vty 0\b/.test(k)).sort((a,b)=>(ord[b]||0)-(ord[a]||0));const L=ks.length?d.lines[ks[0]]:[' login local',' transport input ssh'];
 const t=L.find(x=>x.startsWith(' transport input'));const v=t?t.split(' ').slice(3):['ssh'];return v.includes('all')||v.includes(proto)}
function svcUp(d,port){if(d.type==='cloud')return port===80||port===443;
 if(d.type==='router'||d.type==='switch'){if(port===22)return !!d.rsa&&vtyIn(d,'ssh');if(port===23)return vtyIn(d,'telnet');return false}
 if(d.dx&&window.DVO&&window.DVO.listen(d.dx,port))return true;return Object.values(d.svc).some(s=>s.on&&s.port===port)}
function probe(src,dst,p,port){
 p=p||'icmp';let sip;
 if(isH(src)){const f=src.ifs.eth0;if(f.ip==null)return{ok:false,why:TL('Bu cihazda IP ünvanı yoxdur'),fwd:{path:[src.id],at:src.id}};sip=f.ip}
 else if(src.type==='switch'){if(ownIp(src,dst))return{ok:true,fwd:{path:[src.id],hops:[]},back:{path:[]}};const sv=sviSrc(src,dst);if(!sv)return{ok:false,why:src.name+TL(': idarəetmə IP-si yoxdur (interface vlan)'),fwd:{path:[src.id],at:src.id}};sip=sv.ip}
 else{if(ownIp(src,dst))return{ok:true,fwd:{path:[src.id],hops:[]},back:{path:[]}};const r=lookup(src,dst);if(!r)return{ok:false,why:TL('Marşrut yoxdur'),fwd:{path:[src.id],at:src.id}};sip=src.ifs[r.ifn].ip}
 const f=send(src,{src:sip,dst,p,dp:port,ack:false});if(!f.ok)return{ok:false,why:f.why,acl:f.acl,fwd:f};
 const t=f.dev;if(p!=='icmp'&&!svcUp(t,port)){const ios=t.type==='router'||t.type==='switch';
  const why=ios&&port===22&&!t.rsa?t.name+TL(': SSH server işləmir (RSA açarı yaradılmayıb)'):ios&&(port===22||port===23)?t.name+TL(': line vty bu protokolu qəbul etmir (transport input)'):t.name+': port '+port+TL(' bağlıdır (xidmət işləmir)');
  return{ok:false,refused:true,why,fwd:f}}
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
function parseRange(d,rest){const parts=rest.join('').toLowerCase().split(',');if(parts.length>5)return null;const out=[];
 for(const s of parts){const m=s.match(/^([a-z]+)(\d+)\/(\d+)(?:-(?:([a-z]+)(\d+)\/)?(\d+))?$/);if(!m)return null;const a=+m[3],b=m[6]!=null?+m[6]:a;if(b<a)return null;
  if(m[4]){const s0=normIf(d,m[1]+m[2]+'/'+a),e0=normIf(d,m[4]+m[5]+'/'+b);if(!s0||!e0||s0.slice(0,2)!==e0.slice(0,2)||m[2]!==m[5])return null}
  for(let i=a;i<=b;i++){const n=normIf(d,m[1]+m[2]+'/'+i);if(!n)return null;if(!out.includes(n))out.push(n)}}return out.length?out:null}
const isErr=r=>!!r&&/^%( |[A-Z][a-z])/.test(r)&&!r.includes('Creating vlan');
const isCfg=m=>!['user','priv'].includes(m);
function prompt(d){
 if(d.type==='pc')return d.name+'> ';
 if(d.os==='win')return 'PS C:\\Users\\winadmin> ';
 if(isLx(d)){if(d.type==='attacker')return 'root@kali:~# ';const u=d.root||!d.lxu?'root':d.lxu;const h=lxHome(d),cw=d.cwd||h;const w=cw===h?'~':cw.startsWith(h+'/')?'~'+cw.slice(h.length):cw;return u+'@'+d.name.toLowerCase()+':'+w+(u==='root'?'# ':'$ ')}
 const c=d.cli,m=c.mode;
 const s={user:'>',priv:'#',conf:'(config)#',vlan:'(config-vlan)#',router:'(config-router)#',dhcp:'(dhcp-config)#',line:'(config-line)#',svi:'(config-if)#',nacl:c.ctx&&c.ctx.ext?'(config-ext-nacl)#':'(config-std-nacl)#'}[m]||(c.ctx&&c.ctx.length>1?'(config-if-range)#':c.ctx&&c.ctx[0].includes('.')?'(config-subif)#':'(config-if)#');
 return d.name+s}
const cfgMsg=d=>'%SYS-5-CONFIG_I: Configured from console by '+(d.fresh?'console':'netadmin on vty0 (10.99.0.5)');
function ios(d,line){
 const t=line.trim().split(/\s+/).filter(Boolean);if(!t.length)return'';
 const c=d.cli,Mo=c.mode;
 if(!isCfg(Mo))return execMode(d,t,false);
 if(KW(t[0],['do'])==='do')return execMode(d,t.slice(1),true);
 const w=KW(t[0],['end','exit']);
 if(w==='end'&&t.length===1){c.mode='priv';c.ctx=null;return cfgMsg(d)}
 if(w==='exit'&&t.length===1){c.mode=Mo==='conf'?'priv':'conf';c.ctx=null;return Mo==='conf'?cfgMsg(d):''}
 let r;
 if(Mo==='if'){r=cIf(d,t);if(r!==undefined)return r}
 if(Mo==='vlan'){r=cVlan(d,t);if(r!==undefined)return r}
 if(Mo==='router'){r=cRouter(d,t);if(r!==undefined)return r}
 if(Mo==='dhcp'){r=cDhcp(d,t);if(r!==undefined)return r}
 if(Mo==='line'){r=cLine(d,t);if(r!==undefined)return r}
 if(Mo==='svi'){r=cSvi(d,t);if(r!==undefined)return r}
 if(Mo==='nacl'){r=cNacl(d,t);if(r!==undefined)return r}
 const pc=c.ctx;r=cConf(d,t);if(r!==undefined){if(Mo!=='conf'&&c.mode===Mo&&c.ctx===pc&&!isErr(r)&&r!==INC){c.mode='conf';c.ctx=null}return r}
 return INV}
function execMode(d,t,isDo){
 const c=d.cli,pr=isDo||c.mode!=='user';if(!t.length)return isDo?INC:'';
 const k=KW(t[0],pr?['clear','configure','copy','debug','disable','enable','exit','help','logout','no','ping','reload','show','terminal','traceroute','undebug','write']:['clear','enable','exit','help','logout','ping','show','terminal','traceroute']);
 if(k==='?amb')return AMB(t[0]);
 switch(k){
  case 'enable':{if(c.mode==='priv'||isDo)return'';const p=enPass(d);if(p==null||d.enOk){c.mode='priv';return''}AUTH={kind:'enable',d,stage:'pw',tries:0};return''}
  case 'disable':c.mode='user';return'';
  case 'configure':if(!t[1]||KW(t[1],['terminal'])==='terminal'){if(isDo)return INV;c.mode='conf';c.ctx=null;return 'Enter configuration commands, one per line.  End with CNTL/Z.'}return INV;
  case 'show':return show(d,t.slice(1),pr);
  case 'ping':return iosPing(d,t.slice(1));
  case 'traceroute':return iosTrace(d,t[1]);
  case 'write':{const s=t[1]?KW(t[1],['memory','terminal']):'memory';if(s==='?amb')return AMB(t[1]);if(s==='terminal')return runcfg(d);if(s!=='memory')return INV;d.saved=true;d.startup=cfgBody(d);return 'Building configuration...\n[OK]'}
  case 'copy':{if(KW(t[1],['running-config'])==='running-config'&&(!t[2]||KW(t[2],['startup-config'])==='startup-config')){d.saved=true;d.startup=cfgBody(d);return 'Destination filename [startup-config]? \nBuilding configuration...\n[OK]'}return t[1]?INV:INC}
  case 'exit':case 'logout':c.mode='user';return'';
  case 'clear':{if(!t[1])return '\x00clear';const s=KW(t[1],['arp-cache','counters','ip','mac','mac-address-table','port-security']);if(s==='?amb')return AMB(t[1]);if(s==='arp-cache'){d.arp=new Set();return''}if(s==='counters')return 'Clear "show interface" counters on all interfaces [confirm]';if(s==='port-security'){const w=KW(t[2],['all','sticky','dynamic']);if(!w||w==='?amb')return t[2]?INV:INC;let only=null;if(KW(t[3],['interface'])==='interface'){const p=ifArg(d,t.slice(4));if(!p)return t[4]?INV:INC;only=p.n}srt(d).forEach(n=>{const f=d.ifs[n];if(f.psec&&(!only||n===only)){f.psec.mac=null}});W.ver++;return''}
  if(s==='ip'){const s3=KW(t[2],['nat','dhcp']);if(s3==='dhcp'){if(KW(t[3],['binding'])!=='binding')return t[3]?INV:INC;if(!t[4])return INC;if(t[4]==='*')d.leases={};else{const ip=ip2n(t[4]);if(ip==null)return INV;delete d.leases[ip]}return''}if(s3!=='nat')return t[2]?INV:INC;d.nat={};return''}if(s==='mac'||s==='mac-address-table')return'';return INV}
  case 'debug':{const s=t.slice(1).join(' ').toLowerCase();if(!s)return INC;if(/^a/.test(s))return 'This may severely impact network performance. Continue? (yes/[no]): yes\nAll possible debugging has been turned on';if(/^ip\s+p/.test(s))return 'IP packet debugging is on';if(/^ip\s+o/.test(s))return 'OSPF adjacency events debugging is on';return INV}
  case 'undebug':case 'no':{if(k==='no'&&KW(t[1],['debug'])!=='debug')return INV;return 'All possible debugging has been turned off'}
  case 'help':return help(d);
  case 'terminal':return'';
  case 'reload':return TL('» Simulyatorda reload lazım deyil: dəyişikliklər dərhal tətbiq olunur.');
 }
 const PV=['configure','copy','debug','disable','reload','undebug','write'];
 if(!pr&&KW(t[0],PV)&&KW(t[0],PV)!=='?amb')return INV+'\n'+TL('% Bu əmr üçün əvvəlcə "enable" yazın.');
 if(!k&&t.length===1&&!isDo)return 'Translating "'+t[0]+'"'+(d.noLookup?'':'...domain server (255.255.255.255)')+'\n% Unknown command or computer name, or unable to find computer address';
 return INV}
function cConf(d,t){
 const c=d.cli;const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;if(!a.length)return INC;
 const k=KW(a[0],['access-list','banner','cdp','clock','crypto','enable','hostname','interface','ip','line','lldp','logging','ntp','router','service','snmp-server','spanning-tree','username','vlan']);
 if(k==='?amb')return AMB(a[0]);
 switch(k){
  case 'hostname':if(!a[1])return INC;if(!/^[A-Za-z]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(a[1]))return '% Hostname contains one or more illegal characters.';d.name=a[1].slice(0,20);return'';
  case 'interface':{if(!a[1])return INC;
   if(a[1].length>1&&KW(a[1],['range'])==='range'){const l=parseRange(d,a.slice(2));if(!l)return INV;c.mode='if';c.ctx=l;return''}
   {const sv=a.slice(1).join('').match(/^v(?:l(?:a(?:n)?)?)?(\d+)$/i);if(sv){if(d.type!=='switch')return INV;const v=+sv[1];if(!(v>=1&&v<=4094))return INV;if(no){delete d.svi[v];return''}if(!d.svi[v])d.svi[v]={ip:null,mask:null,shut:false,desc:''};c.mode='svi';c.ctx=v;return''}}
   if(no){const n=normIf(d,a.slice(1).join(''));if(n&&n.includes('.')){delete d.ifs[n];return''}return INV}
   const n=normIf(d,a.slice(1).join(''),true);if(!n)return INV;c.mode='if';c.ctx=[n];return''}
  case 'vlan':{if(d.type!=='switch')return INV;const ids=parseVl(a[1]);if(!ids)return INV;
   if(no){ids.forEach(v=>{if(v!==1)delete d.vlans[v]});return''}
   ids.forEach(v=>{if(!d.vlans[v])d.vlans[v]=defName(v)});c.mode='vlan';c.ctx=ids;return''}
  case 'ip':{const k2=KW(a[1],['access-list','default-gateway','dhcp','domain','domain-lookup','domain-name','ftp','http','name-server','nat','route','routing','scp','ssh']);if(!a[1])return INC;if(k2==='?amb')return AMB(a[1]);if(k2==='route')return ipRoute(d,a.slice(2),no);
   if(k2==='domain'){const s2=KW(a[2],['name','lookup']);if(s2==='name'){if(no){d.dom=null;return''}if(!a[3])return INC;d.dom=a[3];return''}if(s2==='lookup'){d.noLookup=no;return''}return a[2]?INV:INC}
   if(k2==='domain-name'){if(no){d.dom=null;return''}if(!a[2])return INC;d.dom=a[2];return''}
   if(k2==='domain-lookup'){d.noLookup=no;return''}
   if(k2==='name-server'){const ip=ip2n(a[2]);if(ip==null)return a[2]?INV:INC;return xset(d,'ip name-server','ip name-server '+n2ip(ip),no)}
   if(k2==='ssh'){const s2=KW(a[2],['version','time-out','authentication-retries']);if(!s2||s2==='?amb')return a[2]?INV:INC;if(!no&&!a[3])return INC;if(s2==='version'&&!no&&!['1','2'].includes(a[3]))return INV;return xset(d,'ip ssh '+s2,'ip ssh '+s2+' '+a[3],no)}
   if(k2==='default-gateway'){if(d.type!=='switch')return INV;const g=ip2n(a[2]);if(g==null&&!no)return a[2]?INV:INC;return xset(d,'ip default-gateway','ip default-gateway '+n2ip(g),no)}
   if(k2==='access-list'){const s2=KW(a[2],['standard','extended']);if(!s2||s2==='?amb')return a[2]?INV:INC;const nm=a[3];if(!nm)return INC;const num=/^\d+$/.test(nm);if(no){delete d.acls[num?+nm:nm];delete d.aclType[nm];return''}
    if(num&&(s2==='standard'?!(+nm>=1&&+nm<=99):!(+nm>=100&&+nm<=199)))return '% Invalid access list number';if(!num)d.aclType[nm]=s2==='standard'?'std':'ext';const key=num?+nm:nm;d.acls[key]=d.acls[key]||[];c.mode='nacl';c.ctx={name:key,ext:s2==='extended'};return''}
   if(['ftp','http','scp','routing'].includes(k2))return'';
   if((k2==='dhcp'||k2==='nat')&&d.type==='switch')return INV;
   if(k2==='dhcp'){const k3=KW(a[2],['excluded-address','pool']);
    if(k3==='pool'){if(!a[3])return INC;if(no){delete d.pools[a[3]];return''}d.pools[a[3]]=d.pools[a[3]]||{name:a[3],net:null,m:null,gw:null,dns:null};c.mode='dhcp';c.ctx=a[3];return''}
    if(k3==='excluded-address'){const x=ip2n(a[3]),y=a[4]?ip2n(a[4]):x;if(x==null||y==null)return a[3]?INV:INC;if(no){d.excl=d.excl.filter(e=>!(e[0]===x&&e[1]===y));return''}if(!d.excl.some(e=>e[0]===x&&e[1]===y))d.excl.push([x,y]);return''}
    return INV}
   if(k2==='nat'){if(no){d.natRule=null;d.nat={};return''}
    if(KW(a[2],['inside'])!=='inside'||KW(a[3],['source'])!=='source'||KW(a[4],['list'])!=='list'||!/^\S+$/.test(a[5]||'')||KW(a[6],['interface'])!=='interface')return a.length<8?INC:INV;
    const n=normIf(d,a[7]);if(!n)return INV;d.natRule={acl:/^\d+$/.test(a[5])?+a[5]:a[5],ifn:n,ovl:KW(a[8]||'',['overload'])==='overload'};return''}if(k2&&k2!=='?amb')return'';return INV}
  case 'router':{if(d.type==='switch'||KW(a[1],['ospf'])!=='ospf')return INV;if(!/^\d+$/.test(a[2]||''))return INC;if(no){d.ospf=null;return''}if(!d.ospf)d.ospf={pid:+a[2],nets:[]};c.mode='router';return''}
  case 'access-list':return aclCmd(d,a.slice(1),no);
  case 'enable':{const s2=KW(a[1],['secret','password']);if(!s2)return a[1]?INV:INC;if(no){d.enSec=null;return''}let p=a.slice(2);if(p.length>1&&/^[0-9]$/.test(p[0]))p=p.slice(1);if(!p.length)return INC;d.enSec=p.join(' ');return''}
  case 'service':{if(!a[1])return INC;const s2=KW(a[1],['password-encryption','timestamps','pad','tcp-keepalives-in','tcp-keepalives-out']);if(!s2)return INV;if(s2==='?amb')return AMB(a[1]);return xset(d,'service '+s2,'service '+s2,no)}
  case 'banner':{const s2=KW(a[1],['motd','login','exec']);if(!s2)return a[1]?INV:INC;if(no){d.banner=null;return''}const tx=a.slice(2).join(' ');if(tx.length<2)return INC;const e=tx.indexOf(tx[0],1);d.banner=e>0?tx.slice(1,e):tx.slice(1);return''}
  case 'cdp':if(KW(a[1],['run'])!=='run')return a[1]?INV:INC;return xset(d,'cdp run','no cdp run',!no);
  case 'lldp':if(KW(a[1],['run'])!=='run')return a[1]?INV:INC;return xset(d,'lldp run','lldp run',no);
  case 'clock':if(KW(a[1],['timezone'])!=='timezone')return a[1]?INV:INC;if(!no&&!a[2])return INC;return xset(d,'clock timezone','clock timezone '+a.slice(2).join(' '),no);
  case 'crypto':{const s2=a.slice(1).join(' ').toLowerCase();if(/^k\w*\s+z\w*\s+rsa/.test(s2)){d.rsa=false;return '% All RSA keys will be removed.\n% All router certs issued using these keys will also be removed.'}if(!/^k\w*\s+g\w*\s+rsa/.test(s2))return a[1]?INV:INC;
   if(!d.dom)return '% Please define a domain-name first.';if(/^(router|switch)$/i.test(d.name))return '% Please define a hostname other than '+d.name+'.';const m=(s2.match(/mod\w*\s+(\d+)/)||[])[1]||'2048';d.rsa=true;
   return 'The name for the keys will be: '+d.name+'.'+d.dom+'\n% The key modulus size is '+m+' bits\n% Generating '+m+' bit RSA keys, keys will be non-exportable...\n[OK] (elapsed time was 1 seconds)\n%SSH-5-ENABLED: SSH 1.99 has been enabled'}
  case 'line':{const ty=KW(a[1],['console','vty','aux']);if(ty==='?amb')return AMB(a[1]);if(!ty)return a[1]?INV:INC;const n1=a[2];if(!/^\d+$/.test(n1||''))return n1?INV:INC;if(ty==='aux'||ty==='console'&&+n1!==0)return INV;if(ty==='vty'&&(+n1>15||(a[3]&&(!/^\d+$/.test(a[3])||+a[3]>15||+a[3]<+n1))))return INV;
   if(no)return'';c.mode='line';c.ctx=ty==='console'?'con 0':'vty '+n1+(a[3]?' '+a[3]:'');return''}
  case 'logging':{if(!a[1])return INC;const s2=KW(a[1],['buffered','console','host','monitor','trap']);let ip=null;if(s2==='?amb')return AMB(a[1]);if(!s2){ip=ip2n(a[1]);if(ip==null)return INV}if(s2==='host'){ip=ip2n(a[2]);if(ip==null)return a[2]?INV:INC}
   if(ip!=null)return xset(d,'logging host '+n2ip(ip),'logging host '+n2ip(ip),no);return xset(d,'logging '+s2,'logging '+a.slice(1).join(' '),no)}
  case 'ntp':{if(KW(a[1],['server'])!=='server')return a[1]?INV:INC;const ip=ip2n(a[2]);if(ip==null)return a[2]?INV:INC;return xset(d,'ntp server '+n2ip(ip),'ntp server '+n2ip(ip),no)}
  case 'snmp-server':{const s2=KW(a[1],['community','contact','enable','host','location']);if(!s2)return a[1]?INV:INC;if(s2==='?amb')return AMB(a[1]);if(!no&&!a[2])return INC;return xset(d,'snmp-server '+s2+(s2==='community'||s2==='host'?' '+(a[2]||''):''),'snmp-server '+a.slice(1).join(' '),no)}
  case 'username':{if(!a[1])return INC;const key='username '+a[1];if(no)return xset(d,key,'',true);let i=2,pv=null,sec=null,pl=null;while(i<a.length){const w=KW(a[i],['privilege','secret','password']);if(w==='privilege'){pv=a[i+1];if(!/^\d+$/.test(pv||''))return pv?INV:INC;i+=2}else if(w==='secret'||w==='password'){let r=a.slice(i+1);if(r.length>1&&/^[0-9]$/.test(r[0]))r=r.slice(1);if(!r.length)return INC;if(w==='secret')sec=r.join(' ');else pl=r.join(' ');break}else return INV}
   if(sec==null&&pl==null)return INC;return xset(d,key,'username '+a[1]+(pv?' privilege '+pv:'')+(sec!=null?' secret 9 '+secretHash(sec,a[1]):' password 7 '+btoa(pl).slice(0,14).toUpperCase()),false)}
  case 'spanning-tree':{if(d.type!=='switch')return INV;const s2=KW(a[1],['extend','mode','portfast','vlan']);if(!s2)return a[1]?INV:INC;if(s2==='?amb')return AMB(a[1]);if(s2==='mode'){const m=KW(a[2],['mst','pvst','rapid-pvst']);if(!m||m==='?amb')return a[2]?INV:INC;return xset(d,'spanning-tree mode','spanning-tree mode '+m,no)}if(s2==='portfast'){if(!KW(a[2],['default','bpduguard']))return a[2]?INV:INC;return xset(d,'spanning-tree portfast default','spanning-tree portfast '+a.slice(2).join(' '),no)}return''}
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
 if(!/^\d+$/.test(a[0]||''))return a[0]?INV:INC;const num=+a[0];
 if(no){delete d.acls[num];return''}
 const std=num>=1&&num<=99,ext=num>=100&&num<=199;if(!std&&!ext)return INV;if(!a[1])return INC;
 return aclAdd(d,num,std,a.slice(1),null,false)}
function aclAdd(d,key,std,a,seq,no){
 const act=KW(a[0],['permit','deny','remark']);if(act==='remark')return'';if(act!=='permit'&&act!=='deny')return a[0]?INV:INC;
 let i=1;const r={act,txt:[act,...a.slice(1)].join(' ')};
 const addr=()=>{const x=a[i];if(!x)return null;const k=KW(x,['any','host']);if(k==='any'){i++;return{a:0,w:0xFFFFFFFF}}if(k==='host'){const h=ip2n(a[i+1]);if(h==null)return null;i+=2;return{a:h,w:0}}const h=ip2n(x);if(h==null)return null;const w=ip2n(a[i+1]);if(w!=null){i+=2;return{a:h,w}}i++;return{a:h,w:0}};
 if(std){r.std=true;r.s=addr();if(!r.s)return i>=a.length?INC:INV;if(i<a.length&&KW(a[i],['log'])!=='log')return INV}
 else{if(!a[i])return INC;r.p=KW(a[i],['ip','tcp','udp','icmp']);if(!r.p||r.p==='?amb')return INV;i++;
  r.s=addr();if(!r.s)return i>=a.length?INC:INV;
  if(a[i]&&KW(a[i],['eq'])==='eq'){if(r.p!=='tcp'&&r.p!=='udp')return INV;r.sp=portOf(a[i+1]);if(r.sp==null)return a[i+1]?INV:INC;i+=2}
  r.d=addr();if(!r.d)return i>=a.length?INC:INV;
  if(a[i]&&KW(a[i],['eq'])==='eq'){if(r.p!=='tcp'&&r.p!=='udp')return INV;r.port=portOf(a[i+1]);if(r.port==null)return a[i+1]?INV:INC;i+=2}
  if(r.p==='icmp'&&a[i]&&/^echo/i.test(a[i]))i++;
  if(a[i]&&KW(a[i],['established'])==='established'){r.est=true;i++}
  if(a[i]&&KW(a[i],['log'])==='log')i++;
  if(i<a.length)return INV}
 const L=d.acls[key]=d.acls[key]||[];
 if(no){d.acls[key]=L.filter(x=>x.txt!==r.txt);return''}
 if(L.some(x=>x.txt===r.txt))return'';
 L.forEach((x,j)=>{if(x.seq==null)x.seq=(j+1)*10});const mx=L.reduce((m,x)=>Math.max(m,x.seq),0);
 if(seq!=null){if(L.some(x=>x.seq===seq))return '% Duplicate sequence number';r.seq=seq;L.push(r);L.sort((x,y)=>x.seq-y.seq)}else{r.seq=mx+10;L.push(r)}
 return''}
function showAcl(d,f){const L=[];for(const [n,a] of Object.entries(d.acls)){if(f!=null&&String(n)!==String(f))continue;const t=d.aclType[n]||(+n<100?'std':'ext');L.push((t==='std'?'Standard':'Extended')+' IP access list '+n);
 a.forEach((r,i)=>L.push('    '+(r.seq||(i+1)*10)+' '+(r.std&&/^\w+ \d+\.\d+\.\d+\.\d+ \d+\.\d+\.\d+\.\d+$/.test(r.txt)?r.txt.replace(/^(\w+) (\S+) (\S+)$/,'$1 $2, wildcard bits $3'):r.txt)))}
 if(f!=null&&!L.length)return '';return L.join('\n')}
function cIf(d,t){
 const L=d.cli.ctx;const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;if(!a.length)return INC;
 const k=KW(a[0],['cdp','description','duplex','encapsulation','ip','negotiation','shutdown','spanning-tree','speed','standby','switchport']);
 if(k==='?amb')return AMB(a[0]);
 if(k==='standby')return cStandby(d,L,a,no);
 const each=fn=>{for(const n of L){const r=fn(d.ifs[n],n);if(r)return r}return''};
 switch(k){
  case 'shutdown':{const ms=[];for(const n of L){const f=d.ifs[n];const was=f.shut;f.shut=!no;if(!no&&f.errdis)f.errdis=null;if(was===f.shut)continue;const ln=longIf(n);
    if(no){const v=psecCheck(d,n);if(v){ms.push(...v);continue}}
    if(no){const u=lineUp(d,n);ms.push('%LINK-3-UPDOWN: Interface '+ln+', changed state to '+(u?'up':'down'));if(u)ms.push('%LINEPROTO-5-UPDOWN: Line protocol on Interface '+ln+', changed state to up')}
    else ms.push('%LINK-5-CHANGED: Interface '+ln+', changed state to administratively down','%LINEPROTO-5-UPDOWN: Line protocol on Interface '+ln+', changed state to down')}
   return ms.join('\n')}
  case 'description':return each(f=>{f.desc=no?'':a.slice(1).join(' ')});
  case 'duplex':{if(no)return each(f=>{f.duplex=null});const v=KW(a[1],['auto','full','half']);if(!v||v==='?amb')return a[1]?INV:INC;return each(f=>{f.duplex=v==='auto'?null:v})}
  case 'speed':{if(no)return each(f=>{f.speed=null});if(!a[1])return INC;const v=String(a[1]).toLowerCase();if(!['10','100','1000','auto'].includes(v))return INV;if(v==='1000'&&L.some(n=>n.startsWith('Fa')))return INV;return each(f=>{f.speed=v==='auto'?null:v})}
  case 'spanning-tree':{if(d.type!=='switch')return INV;const s2=KW(a[1],['bpduguard','cost','port-priority','portfast']);if(!s2)return a[1]?INV:INC;if(s2==='?amb')return AMB(a[1]);
   if(s2==='portfast'){each(f=>{f.stp=Object.assign(f.stp||{},{portfast:!no})});return no?'':'%Warning: portfast should only be enabled on ports connected to a single\n host. Connecting hubs, concentrators, switches, bridges, etc... to this\n interface  when portfast is enabled, can cause temporary bridging loops.\n Use with CAUTION\n\n%Portfast has been configured on '+L.map(longIf).join(',')+' but will only\n have effect when the interface is in a non-trunking mode.'}
   if(s2==='bpduguard'){const v=no?'disable':KW(a[2],['enable','disable']);if(!v||v==='?amb')return a[2]?INV:INC;return each(f=>{f.stp=Object.assign(f.stp||{},{bpdu:v==='enable'})})}return''}
  case 'cdp':case 'negotiation':return'';
  case 'ip':{const k2=KW(a[1],['address','access-group','helper-address','mtu','ospf','nat']);if(!k2)return undefined;if(d.type==='switch')return INV;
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
    const dir=KW(a[3],['in','out']);if(!a[2]||!a[3])return INC;if(!dir||dir==='?amb')return INV;const an=/^\d+$/.test(a[2])?+a[2]:a[2];return each(f=>{if(dir==='in')f.aclIn=an;else f.aclOut=an})}
   if(k2==='mtu'){if(no)return each(f=>{f.mtu=null});const v=+a[2];if(!(v>=68&&v<=1500))return a[2]?INV:INC;return each(f=>{f.mtu=v===1500?null:v})}
   if(k2==='ospf'){const s3=KW(a[2],['cost','hello-interval','dead-interval','network','priority']);if(s3==='hello-interval'||s3==='dead-interval'){const key=s3==='hello-interval'?'hello':'dead';if(no)return each(f=>{f[key]=null});const v=+a[3];if(!(v>=1&&v<=65535))return a[3]?INV:INC;return each(f=>{f[key]=v})}
    if(KW(a[2],['cost'])==='cost'){if(no)return each(f=>{f.cost=null});if(!/^\d+$/.test(a[3]||''))return a[3]?INV:INC;return each(f=>{f.cost=+a[3]})}return a[2]?'':INC}
   if(k2==='?amb')return AMB(a[1]);return''}
  case 'switchport':{if(d.type!=='switch')return INV;const k2=KW(a[1],['access','host','mode','nonegotiate','port-security','trunk','voice']);if(!a[1])return INC;if(k2==='?amb')return AMB(a[1]);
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
   if(k2==='voice'){if(KW(a[2],['vlan'])!=='vlan')return a[2]?INV:INC;if(no)return each(f=>{f.voice=null});const v=+a[3];if(!(v>=1&&v<=4094))return a[3]?INV:INC;return each(f=>{f.voice=v})}
   if(k2==='port-security'){const tr=L.find(n=>d.ifs[n].mode==='trunk');if(tr&&!no)return 'Command rejected: '+longIf(tr)+' is a trunk port.';if(!a[2])return each(f=>{f.psec=no?null:(f.psec||{max:1,viol:'shutdown'})});
    const s2=KW(a[2],['mac-address','maximum','violation']);if(!s2)return INV;if(s2==='?amb')return AMB(a[2]);
    if(s2==='maximum'){const v=+a[3];if(!no&&!(v>=1&&v<=132))return a[3]?INV:INC;return each(f=>{f.psec=Object.assign(f.psec||{viol:'shutdown'},{max:no?1:v})})}
    if(s2==='violation'){const v=no?'shutdown':KW(a[3],['protect','restrict','shutdown']);if(!v||v==='?amb')return a[3]?INV:INC;return each(f=>{f.psec=Object.assign(f.psec||{max:1},{viol:v})})}
    return each(f=>{f.psec=Object.assign(f.psec||{max:1,viol:'shutdown'},{sticky:!no})})}
   if(k2==='host')return each(f=>{f.mode='access';f.stp=Object.assign(f.stp||{},{portfast:true})});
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
 if(k==='passive-interface'){if(KW(a[1],['default'])==='default'){d.ospf.pdef=!no;d.ospf.npass=[];return''}const n=normIf(d,a.slice(1).join(''));if(!n)return a[1]?INV:INC;
  if(d.ospf.pdef){d.ospf.npass=(d.ospf.npass||[]).filter(x=>x!==n);if(no)d.ospf.npass.push(n);return''}d.ospf.passive=(d.ospf.passive||[]).filter(x=>x!==n);if(!no)d.ospf.passive.push(n);return''}
 if(k&&k!=='?amb')return'';return undefined}

/* show */
function showArp(d){const L=['Protocol  Address          Age (min)  Hardware Addr   Type   Interface'];
 for(const n of srt(d)){const f=d.ifs[n];if(f.ip==null||!lineUp(d,n))continue;L.push('Internet  '+pad(n2ip(f.ip),17)+pad('-',11)+pad(macOf(d.id,n),16)+'ARPA   '+longIf(n));
  for(const e of segment(d,n)){if(e.d===d)continue;const gi=epIp(e);if(gi==null||!same(gi,f.ip,f.mask))continue;L.push('Internet  '+pad(n2ip(gi),17)+pad(String(rnd(0,9)),11)+pad(macOf(e.d.id,e.n),16)+'ARPA   '+longIf(n))}}
 return L.join('\n')}
function ifStat(d,n){const f=d.ifs[n];if(f.shut)return['administratively down','down'];if(f.errdis)return['down','down'];const u=lineUp(d,n);return[u?'up':'down',u?'up':'down']}
function brief(d){const L=['Interface                  IP-Address      OK? Method Status                Protocol'];
 for(const n of Object.keys(d.ifs).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true}))){const f=d.ifs[n],s=ifStat(d,n);L.push(pad(longIf(n),27)+pad(f.ip!=null?n2ip(f.ip):'unassigned',16)+'YES '+pad(f.ip!=null?'manual':'unset',7)+pad(s[0],22)+s[1])}
 /* switch SVIs: administratively down when shut, down when no port carries the VLAN */
 if(d.type==='switch')Object.keys(d.svi||{}).map(Number).sort((a,b)=>a-b).forEach(v=>{const x=d.svi[v];const st=x.shut?['administratively down','down']:sviUp(d,v)?['up','up']:['up','down'];
  L.push(pad('Vlan'+v,27)+pad(x.ip!=null?n2ip(x.ip):'unassigned',16)+'YES '+pad(x.ip!=null?'manual':'unset',7)+pad(st[0],22)+st[1])});
 return L.join('\n')}
function showRoute(d,flt){
 const r=rtable(d).slice().sort((a,b)=>a.net-b.net||b.m-a.m);const def=r.find(x=>x.net===0&&x.m===0);
 const L=['Codes: L - local, C - connected, S - static, O - OSPF','       * - candidate default','',def?'Gateway of last resort is '+(def.nh!=null?n2ip(def.nh):longIf(def.ifn))+' to network 0.0.0.0':'Gateway of last resort is not set',''];
 for(const x of r){if(flt&&x.t!==flt)continue;const p=n2ip(x.net)+'/'+mlen(x.m);
  if(x.t==='C'){L.push(pad('C',9)+p+' is directly connected, '+longIf(x.ifn));L.push(pad('L',9)+n2ip(x.ip)+'/32 is directly connected, '+longIf(x.ifn))}
  else if(x.t==='S')L.push(pad(x.net===0&&x.m===0?'S*':'S',9)+p+' ['+x.ad+'/0] '+(x.nh!=null?'via '+n2ip(x.nh):'is directly connected, '+longIf(x.ifn)));
  else L.push(pad('O',9)+p+' [110/'+(x.metric+1)+'] via '+n2ip(x.nh)+', 00:0'+rnd(1,9)+':'+rnd(10,59)+', '+longIf(x.ifn))}
 return L.join('\n')}
const macOf=(id,n)=>{let h=7;for(const c of id+'|'+n)h=(h*31+c.charCodeAt(0))>>>0;const x=h.toString(16).padStart(8,'0');return '00'+x.slice(0,2)+'.'+x.slice(2,6)+'.'+x.slice(6,8)+'0'+(n.length%10)};
const srt=d=>Object.keys(d.ifs).sort((x,y)=>x.localeCompare(y,undefined,{numeric:true}));
function showStatus(d,only){const L=['Port      Name               Status       Vlan       Duplex  Speed  Type'];
 for(const n of srt(d)){if(n.includes('.')||only&&only!=='err-disabled'&&n!==only)continue;const f=d.ifs[n];const st=f.shut?'disabled':f.errdis?'err-disabled':lineUp(d,n)?'connected':'notconnect';if(only==='err-disabled'&&st!=='err-disabled')continue;
  L.push(pad(n,10)+pad((f.desc||'').slice(0,18),19)+pad(st,13)+pad(d.type==='switch'?(f.mode==='trunk'?'trunk':f.av):'routed',11)+pad(st==='connected'?(f.duplex?f.duplex:'a-full'):(f.duplex||'auto'),8)+pad(st==='connected'?(f.speed?f.speed:n.startsWith('Gi')?'a-1000':'a-100'):(f.speed||'auto'),7)+(n.startsWith('Gi')?'10/100/1000BaseTX':'10/100BaseTX'))}return L.join('\n')}
function showDesc(d,only){return ['Interface                      Status         Protocol Description',...srt(d).filter(n=>!only||n===only).map(n=>{const s=ifStat(d,n);return pad(n,31)+pad(s[0]==='administratively down'?'admin down':s[0],15)+pad(s[1],9)+(d.ifs[n].desc||'')})].join('\n')}
/* hosts whose frames reach switch port n in VLAN v: a switch learns every MAC behind a trunk, not only its neighbour's */
function l2Far(d,n,v){const out=[],f=d.ifs[n];const seen=new Set([d.id+'|'+v]);const q=[{from:d.id,port:n,tag:f.mode==='trunk'&&v!==f.native?v:null}];
 while(q.length){const {from,port,tag}=q.shift();const nb=W.pm[from+'|'+port];if(!nb)continue;const nd=W.devs[nb.d],np=nb.p,pf=nd.ifs[np];if(!pf||pf.shut||pf.errdis||nd.iso)continue;
  if(nd.type!=='switch'){out.push({d:nd,p:np});continue}
  const vv=pf.mode==='trunk'?(tag==null?pf.native:tag):(tag!=null?null:pf.av);if(vv!==v||(pf.mode==='trunk'&&!allowed(pf,v))||!nd.vlans[v])continue;
  out.push({d:nd,p:np});const k=nd.id+'|'+v;if(seen.has(k))continue;seen.add(k);
  for(const qn in nd.ifs){if(qn===np)continue;const qf=nd.ifs[qn];if(qf.shut||qf.errdis||!W.pm[nd.id+'|'+qn])continue;
   if(qf.mode==='trunk'){if(allowed(qf,v))q.push({from:nd.id,port:qn,tag:v===qf.native?null:v})}else if(qf.av===v)q.push({from:nd.id,port:qn,tag:null})}}
 return out}
const macNorm=s=>{const h=String(s||'').toLowerCase().replace(/[^0-9a-f]/g,'');return h.length===12?h.slice(0,4)+'.'+h.slice(4,8)+'.'+h.slice(8):null};
function showMac(d,b){b=b||[];let fi=null,fv=null,fa=null;
 for(let i=0;i<b.length;){const k=KW(b[i],['address','dynamic','interface','vlan']);if(!k)return INV;if(k==='?amb')return AMB(b[i]);
  if(k==='dynamic'){i++;continue}
  if(k==='address'){fa=macNorm(b[i+1]);if(!fa)return b[i+1]?INV:INC;i+=2;continue}
  if(k==='interface'){const p=ifArg(d,b.slice(i+1));if(!p)return b[i+1]?INV:INC;fi=p.n;i+=1+p.used;continue}
  if(k==='vlan'){if(!/^\d+$/.test(b[i+1]||''))return b[i+1]?INV:INC;fv=+b[i+1];i+=2}}
 const L=['          Mac Address Table','-------------------------------------------','','Vlan    Mac Address       Type        Ports','----    -----------       --------    -----'];let c=0;
 for(const n of srt(d)){const f=d.ifs[n];if(!lineUp(d,n)||fi&&n!==fi)continue;
  const vls=f.mode==='trunk'?Object.keys(d.vlans).map(Number).filter(v=>allowed(f,v)):[f.av];
  vls.filter(v=>fv==null||v===fv).forEach(v=>{const seen=new Set();l2Far(d,n,v).forEach(e=>{const m=macOf(e.d.id,e.p);if(seen.has(m)||fa&&m!==fa)return;seen.add(m);L.push(pad(String(v).padStart(4),8)+pad(m,18)+pad('DYNAMIC',12)+n);c++})})}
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
function showVlan(d,only){const L=['VLAN Name                             Status    Ports','---- -------------------------------- --------- -------------------------------'];
 Object.keys(d.vlans).map(Number).sort((a,b)=>a-b).filter(v=>only==null||v===only).forEach(v=>{const ps=Object.keys(d.ifs).filter(n=>d.ifs[n].mode==='access'&&d.ifs[n].av===v);L.push(pad(v,5)+pad(d.vlans[v],33)+pad('active',10)+ps.join(', '))});if(only==null)L.push('1002 fddi-default                     act/unsup ','1003 token-ring-default               act/unsup ','1004 fddinet-default                  act/unsup ','1005 trnet-default                    act/unsup ');return L.join('\n')}
function showTrunk(d){const tr=Object.keys(d.ifs).filter(n=>d.ifs[n].mode==='trunk');if(!tr.length)return '';
 return ['Port        Mode         Encapsulation  Status        Native vlan',...tr.map(n=>pad(n,12)+pad('on',13)+pad('802.1q',15)+pad(lineUp(d,n)?'trunking':'not-trunking',14)+d.ifs[n].native),'','Port        Vlans allowed on trunk',...tr.map(n=>pad(n,12)+(d.ifs[n].allowed?fmtVl(d.ifs[n].allowed):'1-4094'))].join('\n')}
function showNb(d){const o=ospfAll().adj[d.id]||[];const L=['Neighbor ID     Pri   State           Dead Time   Address         Interface'];
 o.forEach(a=>{const nd=W.devs[a.nb];const rid=Math.max(...Object.values(nd.ifs).filter(f=>f.ip!=null).map(f=>f.ip));L.push(pad(n2ip(rid),16)+pad('1',6)+pad('FULL/  -',16)+pad('00:00:3'+rnd(1,9),12)+pad(n2ip(a.nh),16)+longIf(a.ifn))});
 (ospfAll().bad||[]).filter(b=>b.a===d.id&&b.why==='mtu').forEach(b=>{const nd=W.devs[b.b];L.push(pad(n2ip(ridOf(nd)),16)+pad('1',6)+pad('EXSTART/  -',16)+pad('00:00:3'+rnd(1,9),12)+pad(n2ip(b.nh),16)+longIf(b.ifn))});return L.join('\n')}
function iosPing(d,a){const arg=a[0];if(!arg)return INC;const ip=ip2n(arg);if(ip==null)return 'Translating "'+arg+'"'+(d.noLookup?'':'...domain server (255.255.255.255)')+'\n% Unrecognized host or address, or protocol not running.';
 let cnt=5,size=100;for(let i=1;i<a.length;i++){const k=KW(a[i],['repeat','size','source','timeout','df-bit']);if(k==='repeat'){cnt=+a[++i];if(!(cnt>=1))return a[i]?INV:INC;cnt=Math.min(cnt,100)}else if(k==='size'){size=+a[++i];if(!(size>=36&&size<=18024))return a[i]?INV:INC}else if(k==='source'){const p=ifArg(d,a.slice(i+1));if(p)i+=p.used;else if(ip2n(a[i+1])!=null)i++;else return a[i+1]?INV:INC}else if(k==='timeout'){i++}else if(k==='df-bit'){}else return INV}
 const r=probe(d,ip);animProbe(r);
 let s='Type escape sequence to abort.\nSending '+cnt+', '+size+'-byte ICMP Echos to '+arg+', timeout is 2 seconds:\n';
 if(r.ok){const first=!d.arp.has(ip)&&!ownIp(d,ip);d.arp.add(ip);const ok=first?cnt-1:cnt;s+=(first?'.':'')+'!'.repeat(ok)+'\nSuccess rate is '+Math.floor(ok*100/cnt)+' percent ('+ok+'/'+cnt+')'+(ok?', round-trip min/avg/max = 1/'+(first?2:1)+'/4 ms':'')}
 else s+=(r.acl?'U.'.repeat(cnt).slice(0,cnt):'.'.repeat(cnt))+'\nSuccess rate is 0 percent (0/'+cnt+')\n» '+r.why;
 return s}
function iosTrace(d,arg){if(!arg)return INC;const ip=ip2n(arg);if(ip==null)return 'Translating "'+arg+'"'+(d.noLookup?'':'...domain server (255.255.255.255)')+'\n% Unrecognized host or address, or protocol not running.';const r=probe(d,ip);animProbe(r);
 const L=['Type escape sequence to abort.','Tracing the route to '+arg,''];(r.fwd.hops||[]).forEach((h,i)=>L.push(pad(' '+(i+1),4)+n2ip(h.ip)+' '+rnd(1,4)+' msec '+rnd(1,4)+' msec '+rnd(1,4)+' msec'));
 if(!r.ok){const n=(r.fwd.hops||[]).length;L.push(pad(' '+(n+1),4)+'*  *  *',pad(' '+(n+2),4)+'*  *  *','» '+r.why)}return L.join('\n')}


/* ---------- IOS command trees: context help (?), Tab completion, ^ marker ---------- */
function N(h,c,cr,o){return Object.assign({h:h||'',c:c||null,cr:!!cr},o||{})}
const IFK=['FastEthernet','GigabitEthernet','Vlan'];
const isArgK=k=>k[0]==='<'||k==='A.B.C.D'||k==='WORD'||k==='LINE'||k==='IFNUM'||k==='*';
function argOk(k,s){if(k==='A.B.C.D')return ip2n(s)!=null;if(k==='WORD')return /^\S+$/.test(s);if(k==='LINE')return true;if(k==='*')return s==='*';if(k==='IFNUM')return /^\d+\/\d+(\.\d+)?$/.test(s);
 const m=k.match(/^<(\d+)-(\d+)>$/);return !!m&&/^\d+$/.test(s)&&+s>=+m[1]&&+s<=+m[2]}
function kids(n){let c=n&&n.c;if(typeof c==='function')c=c();const o={};if(c)for(const k in c)if(c[k])o[k]=c[k];return o}
const LN=h=>N(h,null,true,{line:true});
function ifSet(d,next,cr,opt){const o={};const ty=new Set(Object.keys(d.ifs).map(n=>n.slice(0,2)));const nn=N('interface number',next,cr,opt);
 if(ty.has('Fa'))o.FastEthernet=N('FastEthernet IEEE 802.3',{IFNUM:nn});if(ty.has('Gi'))o.GigabitEthernet=N('GigabitEthernet IEEE 802.3z',{IFNUM:nn});return o}
function pipeT(){const l=LN('Regular Expression');return {begin:N('Begin with the line that matches',{LINE:l}),count:N('Count number of lines which match regexp',{LINE:l}),exclude:N('Exclude lines that match',{LINE:l}),include:N('Include lines that match',{LINE:l}),section:N('Filter a section of output',{LINE:l})}}
function showT(d,pr){const sw=d.type==='switch';const S=(h,c)=>N(h,c,true,{pipe:true});
 const o={arp:S('ARP table'),cdp:S('CDP information',{neighbors:S('CDP neighbor entries',{detail:S('Show detailed information')})}),clock:S('Display the system clock'),history:S('Display the session command history'),
  interfaces:S('Interface status and configuration',Object.assign({description:S('Show interface description'),status:S('Show interface line status'),trunk:S('Show interface trunk information')},sw?{switchport:S('Show interface switchport information')}:{},ifSet(d,Object.assign({description:S('Show interface description'),status:S('Show interface line status')},sw?{switchport:S('Show interface switchport information')}:{}),true,{pipe:true}))),
  ip:N('IP information',Object.assign({'access-lists':S('List IP access lists',{WORD:S('Access list name or number')}),arp:S('IP ARP table'),interface:S('IP interface status and configuration',Object.assign({brief:S('Brief summary of IP status and configuration')},ifSet(d,null,true,{pipe:true}))),
   route:S('IP routing table',sw?null:{'A.B.C.D':S('Network to display information about or host'),connected:S('Connected networks'),ospf:S('Open Shortest Path First (OSPF)'),static:S('Static routes')}),ssh:S('Information on SSH')},
   sw?{}:{dhcp:N('Show items in the DHCP database',{binding:S('DHCP address bindings'),conflict:S('DHCP address conflicts'),pool:S('DHCP pools information')}),nat:N('IP NAT information',{statistics:S('Translation statistics'),translations:S('Translation entries')}),
    ospf:S('OSPF information',{database:S('Database summary'),interface:S('Interface information',{brief:S('Brief summary of OSPF interface information')}),neighbor:S('Neighbor list')}),protocols:S('IP routing protocol process parameters and statistics')})),
  ssh:S('Status of SSH server connections'),users:S('Display information about terminal lines'),version:S('System hardware and software status')};
 if(pr)Object.assign(o,{'access-lists':S('List access lists',{WORD:S('ACL name or number')}),logging:S('Show the contents of logging buffers'),'running-config':S('Current operating configuration',{interface:N('Show interface configuration',Object.assign(ifSet(d,null,true,{pipe:true}),sw?{Vlan:N('Catalyst Vlans',{'<1-4094>':S('Vlan interface number')})}:{}))}),'startup-config':S('Contents of startup configuration')});
 if(sw)Object.assign(o,{mac:N('MAC configuration',{'address-table':S('MAC forwarding table',{address:N('address keyword',{'H.H.H':S('48 bit mac address')}),dynamic:S('dynamic entry type'),interface:N('interface keyword',ifSet(d,null,true,{pipe:true})),vlan:N('VLAN keyword',{'<1-4094>':S('VLAN number')})})}),
  'port-security':S('Show secure port information'),'spanning-tree':S('Spanning tree topology',{vlan:N('VLAN Switch Spanning Trees',{'<1-4094>':S('VLAN number')})}),vlan:S('VTP VLAN status',{brief:S('VTP all VLAN status in brief'),id:N('VTP VLAN status by VLAN id',{'<1-4094>':S('VLAN id')})})});
 return o}
function execT(d,pr){const cr=h=>N(h,null,true);
 const pingOpt={repeat:N('specify repeat count',{'<1-2147483647>':N('Repeat count',null,true)}),size:N('specify datagram size',{'<36-18024>':N('Datagram size',null,true)}),source:N('specify source address or name',Object.assign({'A.B.C.D':cr('Source address')},ifSet(d,null,true)))};
 const o={enable:cr('Turn on privileged commands'),exit:cr('Exit from the EXEC'),logout:cr('Exit from the EXEC'),ping:N('Send echo messages',{'A.B.C.D':N('Ping destination address or hostname',pingOpt,true)}),show:N('Show running system information',showT(d,pr)),
  terminal:N('Set terminal line parameters',{length:N('Set number of lines on a screen',{'<0-512>':cr('Number of lines on screen (0 for no pausing)')}),monitor:cr('Copy debug output to the current terminal line')}),traceroute:N('Trace route to destination',{'A.B.C.D':cr('Trace route to destination address or hostname')})};
 if(pr)Object.assign(o,{clear:N('Reset functions',Object.assign({'arp-cache':cr('Clear the entire ARP cache'),counters:cr('Clear counters on one or all interfaces')},d.type==='switch'?{'port-security':N('Clear secure MAC addresses',{all:cr('Clear all secure MAC addresses'),sticky:N('Clear sticky secure MAC addresses',{interface:N('Interface',ifSet(d,null,true))})})}:{},d.type!=='switch'?{ip:N('IP',{dhcp:N('Delete items from the DHCP database',{binding:N('DHCP address bindings',{'*':cr('Clear all bindings')})}),nat:N('Clear NAT',{translation:N('Clear dynamic translation',{'*':cr('Delete all dynamic translations')})})})}:{mac:N('MAC forwarding table',{'address-table':N('MAC forwarding table',{dynamic:cr('dynamic entry type')})})})),
  configure:N('Enter configuration mode',{terminal:cr('Configure from the terminal')},true),copy:N('Copy from one file to another',{'running-config':N('Copy from current system configuration',{'startup-config':cr('Copy to startup configuration')})}),
  debug:N('Debugging functions (see also \'undebug\')',{all:cr('Enable all debugging'),ip:N('IP information',{ospf:N('OSPF information',{adj:cr('OSPF adjacency events')}),packet:cr('General IP debugging and IPSO security transactions')})}),
  disable:cr('Turn off privileged commands'),reload:cr('Halt and perform a cold restart'),undebug:N('Disable debugging functions (see also \'debug\')',{all:cr('Disable all debugging')}),
  write:N('Write running configuration to memory, network, or terminal',{memory:cr('Write to NV memory'),terminal:cr('Write to terminal')},true)});
 return o}
function aclT(ext){const cr=h=>N(h,null,true);const tail=()=>({log:cr('Log matches against this entry')});
 const portT=next=>({eq:N('Match only packets on a given port number',Object.assign({'<0-65535>':N('Port number',next,true)},Object.fromEntries(['domain','ftp','pop3','smtp','ssh','telnet','www'].map(p=>[p,N(p==='www'?'World Wide Web (HTTP, 80)':p==='ssh'?'Secure Shell (22)':p==='telnet'?'Telnet (23)':p==='domain'?'Domain Name Service (53)':p==='smtp'?'Simple Mail Transport Protocol (25)':p==='ftp'?'File Transfer Protocol (21)':'Post Office Protocol v3 (110)',next,true)]))))});
 const dstEnd=Object.assign({established:cr('Match established connections')},tail());
 const dst={'A.B.C.D':N('Destination address',{'A.B.C.D':N('Destination wildcard bits',Object.assign(portT(dstEnd),dstEnd),true)}),any:N('Any destination host',Object.assign(portT(dstEnd),dstEnd),true),host:N('A single destination host',{'A.B.C.D':N('Destination address',Object.assign(portT(dstEnd),dstEnd),true)})};
 if(!ext)return {'A.B.C.D':N('Address to match',Object.assign({'A.B.C.D':N('Wildcard bits',tail(),true)},tail()),true),any:N('Any source host',tail(),true),host:N('A single host address',{'A.B.C.D':N('Host address',tail(),true)})};
 const src=Object.assign({},portT(dst),dst);
 const srcT={'A.B.C.D':N('Source address',{'A.B.C.D':N('Source wildcard bits',src)}),any:N('Any source host',src),host:N('A single source host',{'A.B.C.D':N('Source address',src)})};
 return {icmp:N('Internet Control Message Protocol',srcT),ip:N('Any Internet Protocol',srcT),tcp:N('Transmission Control Protocol',srcT),udp:N('User Datagram Protocol',srcT)}}
const modeCommon=d=>({do:N('To run exec commands in config mode',execT(d,true)),end:N('Exit from configure mode',null,true),exit:N('Exit from this submode',null,true)});
function withNo(o){const x={};for(const k in o)if(!['do','end','exit'].includes(k))x[k]=o[k];o.no=N('Negate a command or set its defaults',x);return o}
function confT(d){const sw=d.type==='switch';const cr=h=>N(h,null,true);const LL=h=>({LINE:LN(h||'')});
 const o={'access-list':N('Add an access list entry',{'<1-99>':N('IP standard access list',{deny:N('Specify packets to reject',aclT(false)),permit:N('Specify packets to forward',aclT(false)),remark:N('Access list entry comment',LL('Comment up to 100 characters'))}),'<100-199>':N('IP extended access list',{deny:N('Specify packets to reject',aclT(true)),permit:N('Specify packets to forward',aclT(true)),remark:N('Access list entry comment',LL('Comment up to 100 characters'))})}),
  banner:N('Define a login banner',{motd:N('Set Message of the Day banner',LL("c banner-text c, where 'c' is a delimiting character"))}),
  cdp:N('Global CDP configuration subcommands',{run:cr('Enable CDP')}),clock:N('Configure time-of-day clock',{timezone:N('Configure time zone',LL('name of time zone and hours offset from UTC'))}),
  crypto:N('Encryption module',{key:N('Long term key operations',{generate:N('Generate new keys',{rsa:N('Generate RSA keys',{'general-keys':cr('Generate a general purpose RSA key pair for signing and encryption'),modulus:N('Provide number of modulus bits on the command line',{'<360-4096>':cr('size of the key modulus')})},true)}),zeroize:N('Remove keys',{rsa:cr('Remove RSA keys')})})}),
  enable:N('Modify enable password parameters',{password:N('Assign the privileged level password',LL('The UNENCRYPTED (cleartext) \'enable\' password')),secret:N('Assign the privileged level secret',LL('The UNENCRYPTED (cleartext) \'enable\' secret'))}),
  hostname:N("Set system's network name",{WORD:cr("This system's network name")}),
  interface:N('Select an interface to configure',Object.assign({range:N('interface range command',LL('Interface range, e.g. fa0/1 - 4'))},sw?{Vlan:N('Catalyst Vlans',{'<1-4094>':cr('Vlan interface number')})}:{},ifSet(d,null,true))),
  ip:N('Global IP configuration subcommands',Object.assign({'access-list':N('Named access list',{extended:N('Extended Access List',{WORD:cr('Access-list name')}),standard:N('Standard Access List',{WORD:cr('Access-list name')})}),
   'domain-lookup':cr('Enable IP Domain Name System hostname translation'),'domain-name':N('Define the default domain name',{WORD:cr('Default domain name')}),'name-server':N('Specify address of name server to use',{'A.B.C.D':cr('Domain server IP address')}),
   ssh:N('Configure ssh options',{version:N('Specify protocol version supported',{'<1-2>':cr('Protocol version')}),'time-out':N('Specify SSH time-out interval',{'<1-120>':cr('SSH time-out interval (secs)')}),'authentication-retries':N('Specify number of SSH authentication retries',{'<0-5>':cr('Number of SSH authentication retries')})})},
   sw?{'default-gateway':N('Specify default gateway (if not routing IP)',{'A.B.C.D':cr('IP address of default gateway')})}:{
    dhcp:N('Configure DHCP server and relay parameters',{'excluded-address':N('Prevent DHCP from assigning certain addresses',{'A.B.C.D':N('Low IP address',{'A.B.C.D':cr('High IP address')},true)}),pool:N('Configure DHCP address pools',{WORD:cr('Pool name')})}),
    nat:N('NAT configuration commands',{inside:N('Inside address translation',{source:N('Source address translation',{list:N('Specify access list describing local addresses',{WORD:N('Access list name or number',{interface:N('Specify interface for global address',ifSet(d,{overload:cr('Overload an address translation')},true))})})})})}),
    route:N('Establish static routes',{'A.B.C.D':N('Destination prefix',{'A.B.C.D':N('Destination prefix mask',Object.assign({'A.B.C.D':N("Forwarding router's address",{'<1-255>':cr('Distance metric for this route')},true)},ifSet(d,null,true)))})}),routing:cr('Enable IP routing')})),
  line:N('Configure a terminal line',{console:N('Primary terminal line',{'<0-0>':cr('First Line number')}),vty:N('Virtual terminal',{'<0-15>':N('First Line number',{'<1-15>':cr('Last Line number')},true)})}),
  logging:N('Modify message logging facilities',{'A.B.C.D':cr('IP address of the logging host'),buffered:cr('Set buffered logging parameters'),console:cr('Set console logging parameters'),host:N('Set syslog server IP address and parameters',{'A.B.C.D':cr('IP address of the syslog server')})}),
  ntp:N('Configure NTP',{server:N('Configure NTP server',{'A.B.C.D':cr('IP address of peer')})}),
  service:N('Modify use of network based services',{'password-encryption':cr('Encrypt system passwords'),timestamps:cr('Timestamp debug/log messages')}),
  'snmp-server':N('Modify SNMP engine parameters',{community:N('Enable SNMP; set community string and access privs',{WORD:N('SNMP community string',{RO:cr('Read-only access with this community string'),RW:cr('Read-write access with this community string')},true)}),contact:N('Text for mib object sysContact',LL()),location:N('Text for mib object sysLocation',LL())}),
  username:N('Establish User Name Authentication',{WORD:N('User name',{password:N('Specify the password for the user',LL()),privilege:N('Set user privilege level',{'<0-15>':N('User privilege level',{password:N('Specify the password for the user',LL()),secret:N('Specify the secret for the user',LL())})}),secret:N('Specify the secret for the user',LL())})})};
 if(!sw)o.router=N('Enable a routing process',{ospf:N('Open Shortest Path First (OSPF)',{'<1-65535>':cr('Process ID')})});
 if(sw)Object.assign(o,{'spanning-tree':N('Spanning Tree Subsystem',{mode:N('Spanning tree operating mode',{pvst:cr('Per-Vlan spanning tree mode'),'rapid-pvst':cr('Per-Vlan rapid spanning tree mode')}),portfast:N('Spanning tree portfast options',{default:cr('Enable portfast by default on all access ports')})}),vlan:N('Vlan commands',{WORD:cr('ISL VLAN IDs 1-4094')})});
 return Object.assign(withNo(o),modeCommon(d))}
function ifT(d){const sw=d.type==='switch';const cr=h=>N(h,null,true);const sub=(d.cli.ctx||[]).some(n=>String(n).includes('.'));
 const o={cdp:N('CDP interface subcommands',{enable:cr('Enable CDP on interface')}),description:N('Interface specific description',{LINE:LN('Up to 240 characters describing this interface')}),
  duplex:N('Configure duplex operation.',{auto:cr('Enable AUTO duplex configuration'),full:cr('Force full duplex operation'),half:cr('Force half-duplex operation')}),shutdown:cr('Shutdown the selected interface'),
  speed:N('Configure speed operation.',{'10':cr('Force 10 Mbps operation'),'100':cr('Force 100 Mbps operation'),'1000':cr('Force 1000 Mbps operation'),auto:cr('Enable AUTO speed configuration')})};
 if(!sw){o.ip=N('Interface Internet Protocol config commands',{'access-group':N('Specify access control for packets',{WORD:N('Access-list name or number',{in:cr('inbound packets'),out:cr('outbound packets')})}),address:N('Set the IP address of an interface',{'A.B.C.D':N('IP address',{'A.B.C.D':cr('IP subnet mask')})}),
  'helper-address':N('Specify a destination address for UDP broadcasts',{'A.B.C.D':cr('IP destination address')}),nat:N('NAT interface commands',{inside:cr('Inside interface for address translation'),outside:cr('Outside interface for address translation')}),mtu:N('Set IP Maximum Transmission Unit',{'<68-1500>':cr('MTU (bytes)')}),ospf:N('OSPF interface commands',{cost:N('Interface cost',{'<1-65535>':cr('Cost')}),'dead-interval':N('Interval after which a neighbor is declared dead',{'<1-65535>':cr('Seconds')}),'hello-interval':N('Time between HELLO packets',{'<1-65535>':cr('Seconds')})})});
  if(sub)o.encapsulation=N('Set encapsulation type for an interface',{dot1Q:N('IEEE 802.1Q Virtual LAN',{'<1-4094>':N('IEEE 802.1Q VLAN ID',{native:cr('Make this as native vlan')},true)})})}
 else{const vl={WORD:cr('VLAN IDs of the allowed VLANs when this port is in trunking mode')};
  o['spanning-tree']=N('Spanning Tree Subsystem',{bpduguard:N("Don't accept BPDUs on this interface",{disable:cr('Disable BPDU guard for this interface'),enable:cr('Enable BPDU guard for this interface')}),portfast:N('Portfast options for the interface',{trunk:cr('Enable portfast on the interface even in trunk mode')},true)});
  o.switchport=N('Set switching mode characteristics',{access:N('Set access mode characteristics of the interface',{vlan:N('Set VLAN when interface is in access mode',{'<1-4094>':cr('VLAN ID of the VLAN when this port is in access mode')})}),
   mode:N('Set trunking mode of the interface',{access:cr('Set trunking mode to ACCESS unconditionally'),dynamic:N('Set trunking mode to dynamically negotiate access or trunk mode',{auto:cr('Set trunking mode dynamic negotiation parameter to AUTO'),desirable:cr('Set trunking mode dynamic negotiation parameter to DESIRABLE')}),trunk:cr('Set trunking mode to TRUNK unconditionally')}),
   nonegotiate:cr('Device will not engage in negotiation protocol on this interface'),
   'port-security':N('Security related command',{'mac-address':N('Secure mac address',{sticky:cr('Configure dynamic secure addresses as sticky')}),maximum:N('Max secure addresses',{'<1-132>':cr('Maximum addresses')}),violation:N('Security violation mode',{protect:cr('Security violation protect mode'),restrict:cr('Security violation restrict mode'),shutdown:cr('Security violation shutdown mode')})},true),
   trunk:N('Set trunking characteristics of the interface',{allowed:N('Set allowed VLAN characteristics when interface is in trunking mode',{vlan:N('Set allowed VLANs when interface is in trunking mode',Object.assign({add:N('add VLANs to the current list',vl),all:cr('all VLANs'),except:N('all VLANs except the following',vl),none:cr('no VLANs'),remove:N('remove VLANs from the current list',vl)},vl))}),
    encapsulation:N('Set trunking encapsulation when interface is in trunking mode',{dot1q:cr('Interface uses only 802.1q trunking encapsulation when trunking')}),native:N('Set trunking native characteristics when interface is in trunking mode',{vlan:N('Set native VLAN when interface is in trunking mode',{'<1-4094>':cr('VLAN ID of the native VLAN when this port is in trunking mode')})})}),
   voice:N('Voice appliance attributes',{vlan:N('Vlan for voice traffic',{'<1-4094>':cr('Vlan for voice traffic')})})})}
 return Object.assign(withNo(o),modeCommon(d))}
function subT(d){const cr=h=>N(h,null,true);const m=d.cli.mode;let o;
 if(m==='svi')o={description:N('Interface specific description',{LINE:LN('Up to 240 characters describing this interface')}),ip:N('Interface Internet Protocol config commands',{address:N('Set the IP address of an interface',{'A.B.C.D':N('IP address',{'A.B.C.D':cr('IP subnet mask')})})}),shutdown:cr('Shutdown the selected interface')};
 else if(m==='vlan')o={name:N('Ascii name of the VLAN',{WORD:cr('The ascii name for the VLAN')})};
 else if(m==='dhcp')o={'default-router':N('Default routers',{'A.B.C.D':cr('Router\'s IP address')}),'dns-server':N('DNS servers',{'A.B.C.D':cr('Server\'s name or IP address')}),'domain-name':N('Domain name',{WORD:cr('Domain name')}),lease:N('Address lease time',{'<0-365>':cr('Days')}),network:N('Network number and mask',{'A.B.C.D':N('Network number in dotted-decimal notation',{'A.B.C.D':cr('Network mask')})})};
 else if(m==='router')o={'auto-cost':N('Calculate OSPF interface cost according to bandwidth',{'reference-bandwidth':N('Use reference bandwidth method to assign OSPF cost',{'<1-4294967>':cr('The reference bandwidth in terms of Mbits per second')})},true),'default-information':N('Control distribution of default information',{originate:cr('Distribute a default route')}),'log-adjacency-changes':cr('Log changes in adjacency state'),
  network:N('Enable routing on an IP network',{'A.B.C.D':N('Network number',{'A.B.C.D':N('OSPF wild card bits',{area:N('Set the OSPF area ID',{'<0-4294967295>':cr('OSPF area ID as a decimal value')})})})}),'passive-interface':N('Suppress routing updates on an interface',Object.assign({default:cr('Suppress routing updates on all interfaces')},ifSet(d,null,true))),'router-id':N('router-id for this OSPF process',{'A.B.C.D':cr('OSPF router-id in IP address format')})};
 else if(m==='line')o={'access-class':N('Filter connections based on an IP access list',{WORD:N('IP access list',{in:cr('Filter incoming connections')})}),'exec-timeout':N('Set the EXEC timeout',{'<0-35791>':N('Timeout in minutes',{'<0-2147483>':cr('Timeout in seconds')},true)}),logging:N('Modify message logging facilities',{synchronous:cr('Synchronized message output')}),
  login:N('Enable password checking',{local:cr('Local password checking')},true),password:N('Set a password',{LINE:LN('The UNENCRYPTED (cleartext) line password')}),privilege:N('Change privilege level for line',{level:N('Assign default privilege level for line',{'<0-15>':cr('Default privilege level for line')})}),
  transport:N('Define transport protocols for line',{input:N('Define which protocols to use when connecting to the terminal server',{all:cr('All protocols'),none:cr('No protocols'),ssh:N('TCP/IP SSH protocol',{telnet:cr('TCP/IP Telnet protocol')},true),telnet:N('TCP/IP Telnet protocol',{ssh:cr('TCP/IP SSH protocol')},true)})})};
 else if(m==='nacl'){const ext=d.cli.ctx&&d.cli.ctx.ext;const r={deny:N('Specify packets to reject',aclT(ext)),permit:N('Specify packets to forward',aclT(ext))};o=Object.assign({'<1-2147483647>':N('Sequence Number',r),remark:N('Access list entry comment',{LINE:LN('Comment up to 100 characters')})},r)}
 return Object.assign(withNo(o||{}),modeCommon(d))}
function treeFor(d,full){const m=d.cli.mode;if(m==='user'||m==='priv')return execT(d,m==='priv');if(m==='conf')return confT(d);const t=m==='if'?ifT(d):subT(d);if(!full)return t;const g=confT(d);delete g.no;return Object.assign(g,t)}
function walk(root,toks){let node=N('',root);
 for(let i=0;i<toks.length;i++){const t=toks[i];
  if(t==='|'&&node.pipe){node=N('',pipeT());continue}
  const ch=kids(node),lt=t.toLowerCase(),ks=Object.keys(ch);
  const kw=ks.filter(k=>!isArgK(k)&&k.toLowerCase().startsWith(lt));const ex=kw.find(k=>k.toLowerCase()===lt);
  if(ex||kw.length===1){node=ch[ex||kw[0]];continue}
  const m=t.match(/^([a-z-]+)(\d+(?:\/\d+)?(?:\.\d+)?)$/i);
  if(m&&!kw.length){const ty=ks.filter(k=>IFK.includes(k)&&k.toLowerCase().startsWith(m[1].toLowerCase()));if(ty.length===1){const c2=kids(ch[ty[0]]);const a=Object.keys(c2)[0];if(a&&argOk(a,m[2])){node=c2[a];continue}}}
  if(kw.length>1)return{amb:true,i,node,kw};
  const ak=ks.find(k=>isArgK(k)&&argOk(k,t));
  if(ak){node=ch[ak];if(node.line)return{node,i:toks.length,line:true};continue}
  return{fail:true,i,node}}
 return{node,i:toks.length}}
const tokPos=line=>{const r=[];const re=/\S+/g;let m;while((m=re.exec(line)))r.push([m[0],m.index]);return r};
function caretFor(d,line,promptLen){const tp=tokPos(line);if(!tp.length)return null;let w;try{w=walk(treeFor(d,true),tp.map(x=>x[0]))}catch(e){return null}
 const i=w.fail||w.amb?w.i:tp.length-1;return ' '.repeat(promptLen+tp[Math.min(i,tp.length-1)][1])+'^'}
function ctxHelp(d,line){const root=treeFor(d,line.trim()!=='');const toks=line.trim().split(/\s+/).filter(Boolean);const partial=line!==''&&!/\s$/.test(line);
 if(partial){const w=walk(root,toks.slice(0,-1));if(w.fail||w.line)return '% Unrecognized command';if(w.amb)return AMB(toks.slice(0,w.i+1).join(' '));
  const last=toks[toks.length-1].toLowerCase();const ch=kids(w.node);const m=Object.keys(ch).filter(k=>!isArgK(k)&&k.toLowerCase().startsWith(last));
  if(!m.length){const mm=last.match(/^([a-z-]+)\d/);if(mm){const ty=Object.keys(ch).filter(k=>IFK.includes(k)&&k.toLowerCase().startsWith(mm[1]));if(ty.length)return ty.join('  ')}}
  return m.length?m.sort().join('  '):'% Unrecognized command'}
 const w=walk(root,toks);if(w.amb)return AMB(toks.slice(0,w.i+1).join(' '));if(w.fail)return null;
 const ch=kids(w.node);const ks=Object.keys(ch);const kw=ks.filter(k=>!isArgK(k)).sort((a,b)=>a.toLowerCase()<b.toLowerCase()?-1:1);const ar=ks.filter(isArgK);
 const disp=k=>k==='IFNUM'?'<0-9>':k;const rows=[...ar,...kw].map(k=>[disp(k),ch[k].h]);if(w.node.pipe&&w.node.cr)rows.push(['|','Output modifiers']);if(w.node.cr&&!w.line)rows.push(['<cr>','']);if(w.line)rows.push(['<cr>','']);
 if(!rows.length)return '% Unrecognized command';const wd=Math.max(16,...rows.map(r=>r[0].length+2));return rows.map(r=>('  '+pad(r[0],wd)+r[1]).trimEnd()).join('\n')}
function iosTab(d,v){const toks=v.split(/\s+/);const last=toks[toks.length-1];if(!last)return null;let w;try{w=walk(treeFor(d,true),toks.slice(0,-1).filter(Boolean))}catch(e){return null}if(w.fail||w.amb||w.line)return null;
 const ch=kids(w.node),lt=last.toLowerCase();let m=Object.keys(ch).filter(k=>!isArgK(k)&&k.toLowerCase().startsWith(lt));const ex=m.find(k=>k.toLowerCase()===lt);if(ex)m=[ex];
 const head=v.slice(0,v.length-last.length);if(m.length===1)return head+m[0]+' ';
 const mm=last.match(/^([a-z-]+)(\d.*)$/i);if(mm){const ty=Object.keys(ch).filter(k=>IFK.includes(k)&&k.toLowerCase().startsWith(mm[1].toLowerCase()));if(ty.length===1)return head+ty[0]+mm[2]+' '}
 return null}

/* ---------- IOS: show commands ---------- */
const hashN=s=>{let h=7;for(const c of String(s))h=(h*31+c.charCodeAt(0))>>>0;return h};
const secretHash=(s,salt)=>'$9$'+btoa(String(hashN(s+salt))).replace(/[^A-Za-z0-9]/g,'').slice(0,14)+'$'+btoa(String(hashN(salt+s)*7)).replace(/[^A-Za-z0-9]/g,'').slice(0,40);
function ifArg(d,a){if(!a.length)return null;let n=normIf(d,a[0]);if(n&&d.ifs[n])return{n,used:1};if(a[1]){n=normIf(d,a[0]+a[1]);if(n&&d.ifs[n])return{n,used:2}}return null}
function pipeF(r,flt){const op=KW(flt[0],['begin','count','exclude','include','section']);if(!op)return flt[0]?INV:INC;if(op==='?amb')return AMB(flt[0]);const pat=flt.slice(1).join(' ');if(!pat)return INC;
 let re;try{re=new RegExp(pat)}catch(e){re={test:s=>s.includes(pat)}}const L=String(r).split('\n');
 if(op==='include')return L.filter(l=>re.test(l)).join('\n');if(op==='exclude')return L.filter(l=>!re.test(l)).join('\n');
 if(op==='count')return 'Number of lines which match regexp = '+L.filter(l=>re.test(l)).length;
 if(op==='begin'){const i=L.findIndex(l=>re.test(l));return i<0?'':L.slice(i).join('\n')}
 const g=[];L.forEach(l=>{if(/^\s/.test(l)&&g.length)g[g.length-1].push(l);else g.push([l])});return g.filter(s=>s.some(l=>re.test(l))).map(s=>s.join('\n')).join('\n')}
function show(d,a,pr){if(pr===undefined)pr=true;const pi=a.indexOf('|');if(pi<0)return show0(d,a,pr);const r=show0(d,a.slice(0,pi),pr);if(isErr(r))return r;return pipeF(r,a.slice(pi+1))}
function show0(d,a,pr){const sw=d.type==='switch';
 const k=KW(a[0],SHOWKW);
 if(k==='standby'){if(sw)return INV;return showStandby(d,KW(a[1],['brief'])==='brief')}
 if(k==='?amb')return AMB(a[0]);if(!k)return a[0]?INV:INC;
 if(!pr&&['access-lists','logging','running-config','startup-config'].includes(k))return INV;
 switch(k){
  case 'running-config':{if(!a[1])return runcfg(d);if(KW(a[1],['interface'])!=='interface')return INV;if(!a[2])return INC;
   const sv=a.slice(2).join('').match(/^vlan(\d+)$/i);if(sv&&sw&&d.svi[+sv[1]])return ['Building configuration...','','Current configuration : '+(50+rnd(0,40))+' bytes','!',...sviBlock(d,+sv[1]),'end'].join('\n');
   const p=ifArg(d,a.slice(2));if(!p)return INV;const b=ifBlock(d,p.n);return ['Building configuration...','','Current configuration : '+b.join('\n').length+' bytes','!',...b,'end'].join('\n')}
  case 'startup-config':return d.startup?'Using '+(d.startup.length)+' out of 65536 bytes\n'+d.startup:'startup-config is not present';
  case 'version':return 'Cisco IOS Software, '+(sw?'C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8':'ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.7(3)M8')+', RELEASE SOFTWARE (fc1)\nTechnical Support: http://www.cisco.com/techsupport\nCopyright (c) 1986-2024 by Cisco Systems, Inc.\n\nROM: Bootstrap program is IOSv\n\n'+d.name+' uptime is 42 days, 3 hours, 17 minutes\nSystem returned to ROM by power-on\nSystem image file is "flash:/'+(sw?'c2960x-universalk9-mz.152-7.E8.bin':'isr4300-universalk9.16.09.08.SPA.bin')+'"\n\n'+(sw?'cisco WS-C2960X-24TS-L (APM86XXX) processor':'cisco ISR4331/K9 (1RU) processor')+' with 1795999K/6147K bytes of memory.\nProcessor board ID FOC'+(hashN(d.id)%90000000+10000000)+'\n'+Object.keys(d.ifs).filter(n=>!n.includes('.')).length+' Ethernet interfaces\n\nConfiguration register is 0x2102';
  case 'clock':return '*'+new Date().toTimeString().slice(0,8)+'.'+String(rnd(100,999))+' AZT '+new Date().toDateString().replace(/^(\w+) (\w+) (\d+) (\d+)$/,'$1 $2 $3 $4');
  case 'history':return (d.hist||[]).slice(-10).map(x=>'  '+x).join('\n');
  case 'users':return '    Line       User       Host(s)              Idle       Location\n*  2 vty 0     netadmin   idle                 00:00:00 10.99.0.5\n\n  Interface    User               Mode         Idle     Peer Address';
  case 'ssh':return 'Connection Version Mode Encryption  Hmac         State                 Username\n0          2.0     IN   aes256-ctr  hmac-sha2-256 Session started       netadmin\n0          2.0     OUT  aes256-ctr  hmac-sha2-256 Session started       netadmin\n%No SSHv1 server connections running.';
  case 'arp':return showArp(d);
  case 'logging':return 'Syslog logging: enabled (0 messages dropped, 0 flushes, 0 overruns)\n    Console logging: level debugging\n    Monitor logging: level debugging\n    Buffer logging:  level informational\n'+Object.values(d.xg).filter(l=>/^logging host/.test(l)).map(l=>'    Logging to '+l.split(' ')[2]+'  (udp port 514, audit disabled, link up)').join('\n')+'\n\nLog Buffer (8192 bytes):\n'+dynLog(d).map(x=>x+'\n').join('')+(d.log.filter(l=>/^%[A-Z]+-\d-/.test(l[1])).slice(-15).map(l=>'*Dec 15 '+new Date().toTimeString().slice(0,8)+': '+l[1]).join('\n'));
  case 'access-lists':return showAcl(d,a[1]);
  case 'vlan':{if(!sw)return INV;const s=a[1]?KW(a[1],['brief','id']):null;if(a[1]&&!s)return INV;if(s==='?amb')return AMB(a[1]);if(s==='id'){if(!a[2])return INC;const v=+a[2];if(!d.vlans[v])return 'VLAN id '+a[2]+' not found in current VLAN database';return showVlan(d,v)}return showVlan(d)}
  case 'cdp':{if(!a[1])return 'Global CDP information:\n        Sending CDP packets every 60 seconds\n        Sending a holdtime value of 180 seconds\n        Sending CDPv2 advertisements is  enabled';if(KW(a[1],['neighbors'])!=='neighbors')return INV;if(a[2]){if(KW(a[2],['detail'])!=='detail')return INV;return showCdpDet(d)}return showCdp(d)}
  case 'mac':case 'mac-address-table':{if(!sw)return INV;let b=a.slice(1);if(k==='mac'){if(KW(b[0],['address-table'])!=='address-table')return b[0]?INV:INC;b=b.slice(1)}return showMac(d,b)}
  case 'port-security':if(!sw)return INV;if(a[1]){const s2=KW(a[1],['address','interface']);if(s2==='address')return showPsecAddr(d);if(s2==='interface'){const p=ifArg(d,a.slice(2));if(!p)return a[2]?INV:INC;return showPsecIf(d,p.n)}return INV}return showPsec(d);
  case 'spanning-tree':return sw?showStp(d,a.slice(1)):INV;
  case 'interfaces':{const s=a[1]?KW(a[1],['description','status','switchport','trunk']):null;if(s==='?amb'&&!ifArg(d,a.slice(1)))return AMB(a[1]);
   if(s==='trunk')return showTrunk(d);if(s==='status')return showStatus(d,KW(a[2],['err-disabled'])==='err-disabled'?'err-disabled':undefined);if(s==='description')return showDesc(d);if(s==='switchport')return sw?srt(d).map(n=>swport(d,n)).join('\n\n'):INV;
   if(!a[1])return srt(d).map(n=>ifDetail(d,n)).join('\n');
   const p=ifArg(d,a.slice(1));if(!p)return INV;const rest=a.slice(1+p.used);if(!rest.length)return ifDetail(d,p.n);
   const s2=KW(rest[0],['description','status','switchport']);if(s2==='status')return showStatus(d,p.n);if(s2==='description')return showDesc(d,p.n);if(s2==='switchport'&&sw)return swport(d,p.n);return INV}
  case 'ip':{const s=KW(a[1],['access-lists','arp','dhcp','interface','nat','ospf','protocols','route','ssh']);if(s==='?amb')return AMB(a[1]);if(!s)return a[1]?INV:INC;
   if(sw&&['dhcp','nat','ospf','protocols'].includes(s))return INV;
   switch(s){
    case 'access-lists':return showAcl(d,a[2]);
    case 'arp':return showArp(d);
    case 'ssh':if(!d.rsa)return '%SSH has not been enabled';return 'SSH Enabled - version '+(/version 2/.test(d.xg['ip ssh version']||'')?'2.0':'1.99')+'\nAuthentication methods:publickey,keyboard-interactive,password\nAuthentication timeout: 120 secs; Authentication retries: 3';
    case 'dhcp':{const s2=KW(a[2],['binding','conflict','pool']);if(s2==='pool')return showPool(d);if(s2==='binding')return showBind(d);if(s2==='conflict')return 'IP address        Detection method   Detection time          VRF';return a[2]?INV:INC}
    case 'nat':{const s2=KW(a[2],['statistics','translations']);if(s2==='translations')return showNat(d);if(s2==='statistics')return natStats(d);return a[2]?INV:INC}
    case 'interface':{if(!a[2])return srt(d).map(n=>ipIfDetail(d,n)).join('\n');if(KW(a[2],['brief'])==='brief')return brief(d);const p=ifArg(d,a.slice(2));if(!p)return INV;return ipIfDetail(d,p.n)}
    case 'route':{if(sw){const g=d.xg['ip default-gateway'];return (g?'Default gateway is '+g.split(' ')[2]:'Default gateway is not set')+'\n\nHost               Gateway           Last Use    Total Uses  Interface\nICMP redirect cache is empty'}
     if(!a[2])return showRoute(d);const f=KW(a[2],['connected','ospf','static']);if(f&&f!=='?amb')return showRoute(d,{static:'S',connected:'C',ospf:'O'}[f]);const ip=ip2n(a[2]);if(ip==null)return INV;return routeEntry(d,ip,a[3]?ip2n(a[3]):null)}
    case 'ospf':{if(!d.ospf)return '%OSPF: Router process not running';const s2=a[2]?KW(a[2],['database','interface','neighbor']):null;if(s2==='neighbor')return showNb(d);if(s2==='interface'){if(a[3]){const p=ifArg(d,a.slice(3));if(!p)return INV;return ospfIfDet(d,p.n)}return ospfIfBrief(d)}if(s2==='database')return ospfDb(d);if(a[2])return INV;
     return ' Routing Process "ospf '+d.ospf.pid+'" with ID '+n2ip(ridOf(d))+'\n Start time: 00:01:12.345, Time elapsed: 2d03h\n Supports only single TOS(TOS0) routes\n Router is not originating router-LSAs with maximum metric\n Number of areas in this router is 1. 1 normal 0 stub 0 nssa\n    Area BACKBONE(0)\n        Number of interfaces in this area is '+ospfIfs(d).length+'\n        SPF algorithm executed '+rnd(3,9)+' times'}
    case 'protocols':return d.ospf?'*** IP Routing is NSF aware ***\n\nRouting Protocol is "ospf '+d.ospf.pid+'"\n  Outgoing update filter list for all interfaces is not set\n  Incoming update filter list for all interfaces is not set\n  Router ID '+n2ip(ridOf(d))+'\n  Number of areas in this router is 1. 1 normal 0 stub 0 nssa\n  Maximum path: 4\n  Routing for Networks:\n'+d.ospf.nets.map(s=>'    '+n2ip(s.a)+' '+n2ip(s.w)+' area '+s.area).join('\n')+(d.ospf.passive&&d.ospf.passive.length?'\n  Passive Interface(s):\n'+d.ospf.passive.map(n=>'    '+longIf(n)).join('\n'):'')+'\n  Distance: (default is 110)':'*** IP Routing is NSF aware ***\n\nRouting Protocol is "application"\n  Sending updates every 0 seconds\n  Invalid after 0 seconds, hold down 0, flushed after 0\n  Maximum path: 32\n  Routing for Networks:\n  Routing Information Sources:\n    Gateway         Distance      Last Update\n  Distance: (default is 4)';
   }}
 }
 return INV}
function ridOf(d){if(d.ospf&&d.ospf.rid!=null)return d.ospf.rid;const l=Object.values(d.ifs).filter(f=>f.ip!=null).map(f=>f.ip);return l.length?Math.max(...l):0}
function ospfIfs(d){if(!d.ospf)return[];return srt(d).filter(n=>{const f=d.ifs[n];return f.ip!=null&&d.ospf.nets.some(s=>((f.ip&~s.w)>>>0)===s.a)})}
function ospfIfBrief(d){const adj=ospfAll().adj[d.id]||[];return ['Interface    PID   Area            IP Address/Mask    Cost  State Nbrs F/C',...ospfIfs(d).map(n=>{const f=d.ifs[n];const nb=adj.filter(x=>x.ifn===n).length;return pad(n,13)+pad(d.ospf.pid,6)+pad('0',16)+pad(n2ip(f.ip)+'/'+mlen(f.mask),19)+pad('1',6)+pad(lineUp(d,n)?(nb?'DR':'DR'):'DOWN',6)+nb+'/'+nb})].join('\n')}
function ospfIfDet(d,n){const f=d.ifs[n];if(!ospfIfs(d).includes(n))return '%OSPF: OSPF not enabled on '+longIf(n);const st=d.ospf.nets.find(x=>((f.ip&~x.w)>>>0)===x.a);const h=f.hello||10,dd=f.dead||h*4;const nb=(ospfAll().adj[d.id]||[]).filter(x=>x.ifn===n).length;
 return [longIf(n)+' is '+ifStat(d,n)[0]+', line protocol is '+ifStat(d,n)[1],'  Internet Address '+n2ip(f.ip)+'/'+mlen(f.mask)+', Area '+st.area+', Attached via Network Statement','  Process ID '+d.ospf.pid+', Router ID '+n2ip(ridOf(d))+', Network Type BROADCAST, Cost: '+(f.cost||1),'  Transmit Delay is 1 sec, State '+(nb?'DR':'WAITING')+', Priority 1','  Timer intervals configured, Hello '+h+', Dead '+dd+', Wait '+dd+', Retransmit 5',...(ospfPassive(d,n)?['    No Hellos (Passive interface)']:['    Hello due in 00:00:0'+rnd(1,9)]),'  IP MTU '+(f.mtu||1500),'  Neighbor Count is '+nb+', Adjacent neighbor count is '+nb].join('\n')}
function ospfDb(d){const rs=Object.values(W.devs).filter(x=>x.ospf);return '\n            OSPF Router with ID ('+n2ip(ridOf(d))+') (Process ID '+d.ospf.pid+')\n\n                Router Link States (Area 0)\n\nLink ID         ADV Router      Age         Seq#       Checksum Link count\n'+rs.map(x=>pad(n2ip(ridOf(x)),16)+pad(n2ip(ridOf(x)),16)+pad(String(rnd(30,900)),12)+pad('0x8000000'+rnd(2,9),11)+pad('0x00'+(hashN(x.id)%0xFFFF).toString(16).toUpperCase().padStart(4,'0'),9)+ospfIfs(x).length).join('\n')}
function routeEntry(d,ip,mask){const r=rtable(d);let c=r.filter(x=>mask!=null?(x.net===ip&&x.m===mask):(x.m!==0||ip===0)&&same(ip,x.net,x.m));if(!c.length)return '% Network not in table';c.sort((x,y)=>y.m-x.m);const best=c.filter(x=>x.m===c[0].m);const x=best[0];
 const p=n2ip(x.net)+'/'+mlen(x.m);const how=x.t==='C'?'"connected", distance 0, metric 0 (connected, via interface)':x.t==='S'?'"static", distance '+x.ad+', metric 0'+(x.m===0?', candidate default path':''):'"ospf '+d.ospf.pid+'", distance 110, metric '+(x.metric+1)+', type intra area';
 return 'Routing entry for '+p+(x.m===0?', supernet':'')+'\n  Known via '+how+'\n  Routing Descriptor Blocks:\n'+best.map(y=>'  * '+(y.t==='C'?'directly connected, via '+longIf(y.ifn):y.nh!=null?n2ip(y.nh)+(y.t==='O'?', from '+n2ip(y.nh)+', 00:0'+rnd(1,9)+':'+rnd(10,59)+' ago, via '+longIf(y.ifn):''):'directly connected, via '+longIf(y.ifn))+'\n      Route metric is '+(y.t==='O'?y.metric+1:0)+', traffic share count is 1').join('\n')}
function ifCounters(d,n,up,bad){const h=hashN(d.id+n);const pin=up?h%900000+12000:0,pout=up?(h>>>3)%800000+9000:0;const ce=bad?(h%4000)+2611:0,lc=bad==='half'?(h%900)+377:0;
 return ['  5 minute input rate '+(up?(h%9+1)*1000:0)+' bits/sec, '+(up?h%7+1:0)+' packets/sec','  5 minute output rate '+(up?((h>>>4)%9+1)*1000:0)+' bits/sec, '+(up?(h>>>4)%7+1:0)+' packets/sec','     '+pin+' packets input, '+pin*412+' bytes, 0 no buffer','     Received '+(pin>>>4)+' broadcasts ('+(pin>>>6)+' multicasts)','     0 runts, 0 giants, 0 throttles','     '+ce+' input errors, '+ce+' CRC, '+(bad?ce>>3:0)+' frame, 0 overrun, 0 ignored','     0 watchdog, '+(pin>>>6)+' multicast, 0 pause input','     '+pout+' packets output, '+pout*380+' bytes, 0 underruns','     '+lc+' output errors, '+(lc*3)+' collisions, '+(up?1:0)+' interface resets','     0 unknown protocol drops','     0 babbles, '+lc+' late collision, '+(lc>>1)+' deferred','     0 lost carrier, 0 no carrier, 0 pause output','     0 output buffer failures, 0 output buffers swapped out']}
function ifDetail(d,n){const f=d.ifs[n],s=ifStat(d,n),sw=d.type==='switch',sub=n.includes('.'),fe=n.startsWith('Fa'),up=s[1]==='up';
 const lp=s[1]+(sw?(f.shut?' (disabled)':f.errdis?' (err-disabled)':up?' (connected)':' (notconnect)'):'');const mac=macOf(d.id,n.split('.')[0]);
 const L=[longIf(n)+' is '+s[0]+', line protocol is '+lp,'  Hardware is '+(sub?'ISR4331-3x1GE':fe?'Fast Ethernet':sw?'Gigabit Ethernet':'ISR4331-3x1GE')+', address is '+mac+' (bia '+mac+')'];
 if(f.desc)L.push('  Description: '+f.desc);if(!sw&&f.ip!=null)L.push('  Internet address is '+n2ip(f.ip)+'/'+mlen(f.mask));
 L.push('  MTU 1500 bytes, BW '+(fe?'100000':'1000000')+' Kbit/sec, DLY '+(fe?'100':'10')+' usec,','     reliability 255/255, txload 1/255, rxload 1/255');
 L.push(sub&&f.enc!=null?'  Encapsulation 802.1Q Virtual LAN, Vlan ID  '+f.enc+'.':'  Encapsulation ARPA, loopback not set');if(sub)return L.join('\n');
 L.push('  Keepalive set (10 sec)',up?'  '+(f.duplex==='half'?'Half':'Full')+'-duplex, '+(f.speed?f.speed+'Mb/s':(fe?'100Mb/s':'1000Mb/s'))+', media type is '+(fe?'10/100BaseTX':sw?'10/100/1000BaseTX':'RJ45'):'  Auto-duplex, Auto-speed, media type is '+(fe?'10/100BaseTX':sw?'10/100/1000BaseTX':'RJ45'),
  '  input flow-control is off, output flow-control is unsupported','  ARP type: ARPA, ARP Timeout 04:00:00','  Last input '+(up?'00:00:0'+rnd(0,9):'never')+', output '+(up?'00:00:0'+rnd(0,9):'never')+', output hang never','  Last clearing of "show interface" counters never','  Input queue: 0/75/0/0 (size/max/drops/flushes); Total output drops: 0','  Queueing strategy: fifo','  Output queue: 0/40 (size/max)',...ifCounters(d,n,up,dupBad(d,n)));
 return L.join('\n')}
function ipIfDetail(d,n){const f=d.ifs[n],s=ifStat(d,n);const L=[longIf(n)+' is '+s[0]+', line protocol is '+s[1]];
 if(d.type==='switch'||f.ip==null){L.push('  Internet protocol processing disabled');return L.join('\n')}
 const acl=x=>x==null?'not set':String(x);
 L.push('  Internet address is '+n2ip(f.ip)+'/'+mlen(f.mask),'  Broadcast address is 255.255.255.255','  Address determined by non-volatile memory','  MTU is 1500 bytes','  Helper address is '+(f.helper!=null?n2ip(f.helper):'not set'),'  Directed broadcast forwarding is disabled',
  ...(d.ospf&&ospfIfs(d).includes(n)?['  Multicast reserved groups joined: 224.0.0.5 224.0.0.6']:[]),'  Outgoing Common access list is not set','  Outgoing access list is '+acl(f.aclOut),'  Inbound Common access list is not set','  Inbound  access list is '+acl(f.aclIn),'  Proxy ARP is enabled','  Local Proxy ARP is disabled','  Security level is default','  Split horizon is enabled','  ICMP redirects are always sent','  ICMP unreachables are always sent','  ICMP mask replies are never sent','  IP fast switching is enabled','  IP CEF switching is enabled','  Network address translation is '+(f.nat?'enabled, interface in domain '+(f.nat==='in'?'inside':'outside'):'disabled'),'  BGP Policy Mapping is disabled','  Input features: '+(f.aclIn!=null?'Access List, ':'')+(f.nat?'NAT Inside, ':'')+'MCI Check');
 return L.join('\n')}
function swport(d,n){const f=d.ifs[n];const tr=f.mode==='trunk',up=lineUp(d,n);const vn=v=>v+' ('+(d.vlans[v]||'Inactive')+')';
 return ['Name: '+n,'Switchport: Enabled','Administrative Mode: '+(tr?'trunk':'static access'),'Operational Mode: '+(!up?'down':tr?'trunk':'static access'),'Administrative Trunking Encapsulation: dot1q','Operational Trunking Encapsulation: '+(tr&&up?'dot1q':'native'),'Negotiation of Trunking: '+(tr?'On':'Off'),
  'Access Mode VLAN: '+vn(f.av),'Trunking Native Mode VLAN: '+vn(f.native||1),'Administrative Native VLAN tagging: enabled','Voice VLAN: '+(f.voice?vn(f.voice):'none'),'Administrative private-vlan host-association: none','Operational private-vlan: none','Trunking VLANs Enabled: '+(f.allowed?fmtVl(f.allowed):'ALL'),'Pruning VLANs Enabled: 2-1001','Capture Mode Disabled','Capture VLANs Allowed: ALL','','Protected: false','Unknown unicast blocked: disabled','Unknown multicast blocked: disabled','Appliance trust: none'].join('\n')}
function natStats(d){const r=d.natRule;const n=Object.keys(d.nat).length;const ins=srt(d).filter(x=>d.ifs[x].nat==='in'),outs=srt(d).filter(x=>d.ifs[x].nat==='out');
 return 'Total active translations: '+n+' (0 static, '+n+' dynamic; '+n+' extended)\nPeak translations: '+n+'\nOutside interfaces:\n'+(outs.map(x=>'  '+longIf(x)).join('\n')||'  (none)')+'\nInside interfaces:\n'+(ins.map(x=>'  '+longIf(x)).join('\n')||'  (none)')+'\nHits: '+n*12+'  Misses: '+n+'\nCEF Translated packets: '+n*12+', CEF Punted packets: 0\nExpired translations: 0\nDynamic mappings:\n'+(r?'-- Inside Source\n[Id: 1] access-list '+r.acl+' interface '+longIf(r.ifn)+' refcount '+n:'')}
function cdpNbrs(d){const o=[];for(const n of srt(d)){if(n.includes('.'))continue;const nb=W.pm[d.id+'|'+n];if(!nb||!lineUp(d,n))continue;const nd=W.devs[nb.d];if(!['router','fw','switch'].includes(nd.type))continue;o.push({n,nd,p:nb.p})}return o}
function showCdpDet(d){return cdpNbrs(d).map(({n,nd,p})=>{const g=nd.ifs[p];const ip=g&&g.ip!=null?g.ip:nd.mg;const sw=nd.type==='switch';
 return '-------------------------\nDevice ID: '+nd.name+'\nEntry address(es): '+(ip!=null?'\n  IP address: '+n2ip(ip):'')+'\nPlatform: cisco '+(sw?'WS-C2960X-24TS-L':'ISR4331/K9')+',  Capabilities: '+(sw?'Switch IGMP':'Router Switch IGMP')+'\nInterface: '+longIf(n)+',  Port ID (outgoing port): '+longIf(p)+'\nHoldtime : '+(120+rnd(10,59))+' sec\n\nVersion :\nCisco IOS Software, '+(sw?'C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E8':'ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.7(3)M8')+', RELEASE SOFTWARE (fc1)\n\nadvertisement version: 2\n'+(sw&&nd.ifs[p]&&nd.ifs[p].mode==='trunk'?'Native VLAN: '+(nd.ifs[p].native||1)+'\n':'')+'Duplex: full'+(nd.mg!=null?'\nManagement address(es): \n  IP address: '+n2ip(nd.mg):'')}).join('\n\n')||''}
/* ---------- fault mechanics: port-security, duplex, OSPF, syslog ---------- */
function peerOf(d,n){const nb=W.pm[d.id+'|'+n.split('.')[0]];return nb?{d:W.devs[nb.d],p:nb.p}:null}
function psecCheck(d,n){const f=d.ifs[n];if(!f||!f.psec||!lineUp(d,n))return null;const pe=peerOf(d,n);if(!pe||!isH(pe.d))return null;const mac=macOf(pe.d.id,'eth0');
 if(!f.psec.mac){if(f.psec.sticky)f.psec.mac=mac;return null}
 if(f.psec.mac===mac||(f.psec.max||1)>=2)return null;
 f.errdis='psecure-violation';f.psec.vc=(f.psec.vc||0)+1;f.psec.last=mac;W.ver++;
 return ['%PM-4-ERR_DISABLE: psecure-violation error detected on '+longIf(n).replace('FastEthernet','Fa').replace('GigabitEthernet','Gi')+', putting '+n+' in err-disable state','%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address '+mac+' on port '+longIf(n)+'.','%LINEPROTO-5-UPDOWN: Line protocol on Interface '+longIf(n)+', changed state to down','%LINK-3-UPDOWN: Interface '+longIf(n)+', changed state to down']}
function dupBad(d,n){const f=d.ifs[n];if(!f||!lineUp(d,n))return null;if(f.duplex==='half')return 'half';if(f.speed==='10')return 'speed';const pe=peerOf(d,n);if(pe&&pe.d.ifs[pe.p]&&pe.d.ifs[pe.p].duplex==='half')return 'half';return null}
function hostDegraded(h){const pe=peerOf(h,'eth0');if(!pe)return null;const f=pe.d.ifs[pe.p];if(!f)return null;if(f.duplex==='half')return 'half';if(f.speed==='10')return 'speed';return null}
function dynLog(d){const L=[];const T=()=>'*Dec 15 0'+rnd(6,8)+':'+rnd(10,59)+':'+rnd(10,59)+'.'+rnd(100,999)+': ';
 srt(d).forEach(n=>{const f=d.ifs[n];if(f.errdis){const mac=f.psec&&f.psec.last||'0050.7966.68b3';L.push(T()+'%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address '+mac+' on port '+longIf(n)+'.',T()+'%PM-4-ERR_DISABLE: psecure-violation error detected on '+n+', putting '+n+' in err-disable state')}});
 if(d.ospf){(ospfAll().bad||[]).filter(b=>b.a===d.id).forEach(b=>{const nd=W.devs[b.b];
  if(b.why==='area')L.push(T()+'%OSPF-4-ERRRCV: Received invalid packet: mismatched area ID, from backbone area must be virtual-link but not found from '+n2ip(b.nh)+', '+longIf(b.ifn));
  else if(b.why==='hello')L.push(T()+'%OSPF-4-ERRRCV: Received invalid packet: mismatched hello parameters from '+n2ip(b.nh)+', '+longIf(b.ifn));
  else L.push(T()+'%OSPF-5-ADJCHG: Process '+d.ospf.pid+', Nbr '+n2ip(ridOf(nd))+' on '+longIf(b.ifn)+' from EXSTART to DOWN, Neighbor Down: Too many retransmissions')})}
 if(d.type==='switch')cdpNbrs(d).forEach(({n,nd,p})=>{const a=d.ifs[n],b=nd.ifs[p];if(a.mode==='trunk'&&b&&b.mode==='trunk'&&(a.native||1)!==(b.native||1))L.push(T()+'%CDP-4-NATIVE_VLAN_MISMATCH: Native VLAN mismatch discovered on '+longIf(n)+' ('+(a.native||1)+'), with '+nd.name+' '+longIf(p)+' ('+(b.native||1)+').')});
 Object.values(d.pools||{}).forEach(p=>{if(p.net==null)return;const tot=((~p.m)>>>0)-1;const used=Object.keys(d.leases).filter(ip=>same(+ip,p.net,p.m)).length+d.excl.reduce((a,e)=>a+(same(e[0],p.net,p.m)?e[1]-e[0]+1:0),0);if(used>=tot-1)L.push(T()+'%DHCPD-4-POOL_EXHAUSTED: Pool '+p.name+' has no free addresses (utilization 100%)')});
 return L}
function showPsecIf(d,n){const f=d.ifs[n];if(!f.psec)return 'Port Security              : Disabled\nPort Status                : Secure-down\nViolation Mode             : Shutdown';
 return ['Port Security              : Enabled','Port Status                : '+(f.errdis?'Secure-shutdown':lineUp(d,n)?'Secure-up':'Secure-down'),'Violation Mode             : '+(f.psec.viol||'shutdown').replace(/^./,c=>c.toUpperCase()),'Aging Time                 : 0 mins','Aging Type                 : Absolute','SecureStatic Address Aging : Disabled','Maximum MAC Addresses      : '+(f.psec.max||1),'Total MAC Addresses        : '+(f.psec.mac?1:0),'Configured MAC Addresses   : 0','Sticky MAC Addresses       : '+(f.psec.sticky&&f.psec.mac?1:0),'Last Source Address:Vlan   : '+(f.psec.last||f.psec.mac||'0000.0000.0000')+':'+f.av,'Security Violation Count   : '+(f.psec.vc||0)].join('\n')}
function showPsecAddr(d){const L=['               Secure Mac Address Table','-----------------------------------------------------------------------------','Vlan    Mac Address       Type                          Ports   Remaining Age','                                                                   (mins)','----    -----------       ----                          -----   -------------'];
 srt(d).forEach(n=>{const f=d.ifs[n];if(f.psec&&f.psec.mac)L.push(pad(String(f.av).padStart(4),8)+pad(f.psec.mac,18)+pad(f.psec.sticky?'SecureSticky':'SecureDynamic',30)+pad(n,8)+'    -')});L.push('-----------------------------------------------------------------------------');return L.join('\n')}
function showPsec(d){const L=['Secure Port  MaxSecureAddr  CurrentAddr  SecurityViolation  Security Action','                (Count)       (Count)          (Count)','---------------------------------------------------------------------------'];
 srt(d).forEach(n=>{const f=d.ifs[n];if(!f.psec)return;L.push(pad(n.padStart(11),13)+pad(String(f.psec.max||1).padStart(14),15)+pad(String(lineUp(d,n)||f.errdis?1:0).padStart(11),13)+pad(String(f.errdis?f.psec.vc||1:0).padStart(18),19)+(f.psec.viol||'shutdown').replace(/^./,c=>c.toUpperCase()))});
 L.push('---------------------------------------------------------------------------','Total Addresses in System (excluding one mac per port)     : 0','Max Addresses limit in System (excluding one mac per port) : 4096');return L.join('\n')}
function stpPorts(d,v){return srt(d).filter(n=>{const f=d.ifs[n];if(!lineUp(d,n))return false;return f.mode==='trunk'?allowed(f,v)&&d.vlans[v]:f.av===v})}
function showStp(d,a){let vs=Object.keys(d.vlans).map(Number).sort((x,y)=>x-y);if(a.length){if(KW(a[0],['vlan'])!=='vlan')return INV;if(!a[1])return INC;const v=+a[1];vs=vs.filter(x=>x===v);if(!vs.length||!stpPorts(d,v).length)return 'Spanning tree instance(s) for vlan '+a[1]+' does not exist.'}
 const myMac=macOf(d.id,'bridge');const rapid=(d.xg['spanning-tree mode']||'').includes('rapid');const out=[];
 for(const v of vs){const ps=stpPorts(d,v);if(!ps.length)continue;const pri=32768+v;
  let root={mac:myMac,port:null};for(const n of ps){const f=d.ifs[n];if(f.mode!=='trunk')continue;const nb=W.pm[d.id+'|'+n];const nd=nb&&W.devs[nb.d];if(nd&&nd.type==='switch'){const m=macOf(nd.id,'bridge');if(m<root.mac)root={mac:m,port:n}}}
  const isRoot=root.port==null;const L=['VLAN'+String(v).padStart(4,'0'),'  Spanning tree enabled protocol '+(rapid?'rstp':'ieee'),'  Root ID    Priority    '+pri,'             Address     '+root.mac];
  if(isRoot)L.push('             This bridge is the root');else L.push('             Cost        4','             Port        '+(srt(d).indexOf(root.port)+1)+' ('+longIf(root.port)+')');
  L.push('             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec','','  Bridge ID  Priority    '+pri+'  (priority 32768 sys-id-ext '+v+')','             Address     '+myMac,'             Hello Time   2 sec  Max Age 20 sec  Forward Delay 15 sec','             Aging Time  300 sec','','Interface           Role Sts Cost      Prio.Nbr Type','------------------- ---- --- --------- -------- --------------------------------');
  ps.forEach(n=>{const f=d.ifs[n];const edge=f.mode!=='trunk'&&f.stp&&f.stp.portfast;L.push(pad(n,20)+pad(n===root.port?'Root':'Desg',5)+pad('FWD',4)+pad(n.startsWith('Gi')?'4':'19',10)+pad('128.'+(srt(d).indexOf(n)+1),9)+'P2p'+(edge?' Edge':''))});
  out.push(L.join('\n'))}
 return out.length?out.join('\n\n'):'No spanning tree instance exists.'}

/* ---------- IOS: running / startup config ---------- */
function ifBlock(d,n){const f=d.ifs[n];const L=['interface '+longIf(n)];if(f.desc)L.push(' description '+f.desc);
 if(d.type==='switch'){if(f.mode==='trunk'){if((f.native||1)!==1)L.push(' switchport trunk native vlan '+f.native);if(f.allowed)L.push(' switchport trunk allowed vlan '+fmtVl(f.allowed));L.push(' switchport mode trunk')}else{if(f.av!==1)L.push(' switchport access vlan '+f.av);L.push(' switchport mode access');if(f.voice)L.push(' switchport voice vlan '+f.voice)}
  if(f.psec){L.push(' switchport port-security');if((f.psec.max||1)!==1)L.push(' switchport port-security maximum '+f.psec.max);if(f.psec.viol&&f.psec.viol!=='shutdown')L.push(' switchport port-security violation '+f.psec.viol);if(f.psec.sticky)L.push(' switchport port-security mac-address sticky')}
  if(f.stp&&f.stp.portfast)L.push(' spanning-tree portfast');if(f.stp&&f.stp.bpdu)L.push(' spanning-tree bpduguard enable')}
 else{if(f.enc!=null)L.push(' encapsulation dot1Q '+f.enc);L.push(f.ip!=null?' ip address '+n2ip(f.ip)+' '+n2ip(f.mask):' no ip address');if(f.helper!=null)L.push(' ip helper-address '+n2ip(f.helper));if(f.hsrp||f.hsrpv)L.push(...hsrpLines(f));if(f.aclIn!=null)L.push(' ip access-group '+f.aclIn+' in');if(f.aclOut!=null)L.push(' ip access-group '+f.aclOut+' out');if(f.nat)L.push(' ip nat '+(f.nat==='in'?'inside':'outside'));if(f.cost)L.push(' ip ospf cost '+f.cost)}
 if(f.speed)L.push(' speed '+f.speed);if(f.duplex)L.push(' duplex '+f.duplex);if(f.shut)L.push(' shutdown');L.push('!');return L}
function sviBlock(d,v){const s=d.svi[v];const L=['interface Vlan'+v];if(s.desc)L.push(' description '+s.desc);L.push(s.ip!=null?' ip address '+n2ip(s.ip)+' '+n2ip(s.mask):' no ip address');if(s.shut)L.push(' shutdown');L.push('!');return L}
function enPass(d){return d.enSec!==undefined?d.enSec:(gated(d)&&!d.fresh?credOf(d).p:null)}
function cfgBody(d){const X=d.xg,sw=d.type==='switch';const L=['!','version '+(sw?'15.2':'15.7')];
 L.push('no service pad','service timestamps debug datetime msec','service timestamps log datetime msec');if(X['service password-encryption'])L.push('service password-encryption');else L.push('no service password-encryption');
 L.push('!','hostname '+d.name,'!','boot-start-marker','boot-end-marker','!');const ep=enPass(d);if(ep!=null)L.push('enable secret 9 '+secretHash(ep,d.id));L.push('!');
 Object.keys(X).filter(k=>/^username /.test(k)).forEach(k=>L.push(X[k]));if(gated(d)&&!d.fresh)L.push('username netadmin privilege 15 secret 9 '+secretHash(credOf(d).p,'u'+d.id));L.push('!');
 if(!sw)L.push('aaa new-model','!');if(d.noLookup)L.push('no ip domain lookup');if(d.dom)L.push('ip domain name '+d.dom);['ip name-server','ip ssh version','ip ssh time-out','ip ssh authentication-retries'].forEach(k=>{if(X[k])L.push(X[k])});L.push('!');
 if(sw){if(X['spanning-tree mode'])L.push(X['spanning-tree mode']);else L.push('spanning-tree mode pvst');if(X['spanning-tree portfast default'])L.push(X['spanning-tree portfast default']);L.push('spanning-tree extend system-id','!');Object.keys(d.vlans).map(Number).sort((a,b)=>a-b).forEach(v=>{if(v===1)return;L.push('vlan '+v);if(d.vlans[v]!==defName(v))L.push(' name '+d.vlans[v]);L.push('!')})}
 d.excl.forEach(e=>L.push('ip dhcp excluded-address '+n2ip(e[0])+(e[1]!==e[0]?' '+n2ip(e[1]):'')));if(d.excl.length)L.push('!');
 Object.values(d.pools).forEach(p=>{L.push('ip dhcp pool '+p.name);if(p.net!=null)L.push(' network '+n2ip(p.net)+' '+n2ip(p.m));if(p.gw!=null)L.push(' default-router '+n2ip(p.gw));if(p.dns!=null)L.push(' dns-server '+n2ip(p.dns));L.push('!')});
 srt(d).forEach(n=>L.push(...ifBlock(d,n)));Object.keys(d.svi).map(Number).sort((a,b)=>a-b).forEach(v=>L.push(...sviBlock(d,v)));
 if(d.ospf){L.push('router ospf '+d.ospf.pid);if(d.ospf.rid!=null)L.push(' router-id '+n2ip(d.ospf.rid));if(d.ospf.pdef){L.push(' passive-interface default');(d.ospf.npass||[]).forEach(n=>L.push(' no passive-interface '+longIf(n)))}else(d.ospf.passive||[]).forEach(n=>L.push(' passive-interface '+longIf(n)));d.ospf.nets.forEach(s=>L.push(' network '+n2ip(s.a)+' '+n2ip(s.w)+' area '+s.area));if(d.ospf.dio)L.push(' default-information originate');L.push('!')}
 if(!sw)L.push('ip forward-protocol nd','no ip http server','ip http secure-server','!');
 if(d.natRule)L.push('ip nat inside source list '+d.natRule.acl+' interface '+longIf(d.natRule.ifn)+(d.natRule.ovl?' overload':''));
 d.routes.forEach(r=>L.push('ip route '+n2ip(r.net)+' '+n2ip(r.m)+' '+(r.ifn?longIf(r.ifn):n2ip(r.nh))+(r.ad?' '+r.ad:'')));if(sw&&X['ip default-gateway'])L.push(X['ip default-gateway']);
 if(d.natRule||d.routes.length)L.push('!');
 for(const [n,a] of Object.entries(d.acls)){if(d.aclType[n]){L.push('ip access-list '+(d.aclType[n]==='std'?'standard ':'extended ')+n);a.forEach(r=>L.push(' '+r.txt));L.push('!')}else a.forEach(r=>L.push('access-list '+n+' '+r.txt))}
 Object.keys(X).filter(k=>/^(logging|snmp-server|ntp|clock|cdp)/.test(k)).sort().forEach(k=>L.push(X[k]));L.push('!');
 if(d.banner!=null)L.push('banner motd ^C'+d.banner+'^C','!');
 const ln=d.lines;const def={'con 0':[' logging synchronous'],'vty 0 4':[' login local',' transport input ssh']};
 const keys=[...new Set(['con 0','vty 0 4',...Object.keys(ln)])];keys.forEach(k=>{L.push('line '+k);(ln[k]||def[k]||[]).forEach(x=>L.push(x))});L.push('!');
 L.push('end');return L.join('\n')}
function runcfg(d){const b=cfgBody(d);return 'Building configuration...\n\nCurrent configuration : '+b.length+' bytes\n'+b}

/* ---------- IOS: extra config modes ---------- */
function xset(d,key,line,no){if(no)delete d.xg[key];else d.xg[key]=line;return''}
function cLine(d,t){const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;if(!a.length)return INC;const k=KW(a[0],['access-class','exec-timeout','logging','login','password','privilege','transport','history','length']);if(k==='?amb')return AMB(a[0]);if(!k)return undefined;
 const key=d.cli.ctx;d.lineOrd=d.lineOrd||{};d.lineOrd[key]=(d.lineSeq=(d.lineSeq||0)+1);const L=d.lines[key]=d.lines[key]||(key==='con 0'?[' logging synchronous']:key==='vty 0 4'?[' login local',' transport input ssh']:[]);
 const id=k==='logging'?'logging':k;const rm=()=>{d.lines[key]=L.filter(x=>!x.startsWith(' '+id))};
 if(no){rm();return''}
 if(k==='password'){if(!a[1])return INC;rm();d.lines[key].push(' password 7 '+btoa(a.slice(1).join(' ')).slice(0,12).toUpperCase());return''}
 if(k==='login'){if(a[1]&&KW(a[1],['local'])!=='local')return INV;rm();d.lines[key].push(a[1]?' login local':' login');return''}
 if(k==='transport'){if(KW(a[1],['input','output'])!=='input')return a[1]?INV:INC;const ps=a.slice(2).map(x=>KW(x,['all','none','ssh','telnet']));if(!ps.length)return INC;if(ps.some(x=>!x||x==='?amb'))return INV;rm();d.lines[key].push(' transport input '+ps.join(' '));return''}
 if(k==='exec-timeout'){if(!/^\d+$/.test(a[1]||''))return a[1]?INV:INC;rm();d.lines[key].push(' exec-timeout '+a[1]+' '+(a[2]||'0'));return''}
 if(k==='logging'){if(KW(a[1],['synchronous'])!=='synchronous')return a[1]?INV:INC;rm();d.lines[key].push(' logging synchronous');return''}
 if(k==='access-class'){if(!a[1]||KW(a[2],['in','out'])==null)return a[2]?INV:INC;rm();d.lines[key].push(' access-class '+a[1]+' '+KW(a[2],['in','out']));return''}
 if(k==='privilege'){if(KW(a[1],['level'])!=='level'||!/^\d+$/.test(a[2]||''))return INC;rm();d.lines[key].push(' privilege level '+a[2]);return''}
 return''}
const vlanUp=(d,v)=>!!d.vlans[v]&&srt(d).some(n=>{const f=d.ifs[n];return lineUp(d,n)&&(f.mode==='trunk'?allowed(f,v):f.av===v)});
function cSvi(d,t){const s=d.svi[d.cli.ctx];const v=d.cli.ctx;const no=KW(t[0],['no'])==='no';const a=no?t.slice(1):t;if(!a.length)return INC;const k=KW(a[0],['description','ip','shutdown']);if(k==='?amb')return AMB(a[0]);
 if(k==='description'){s.desc=no?'':a.slice(1).join(' ');return''}
 if(k==='shutdown'){const was=s.shut;s.shut=!no;if(was===s.shut)return'';if(no){const u=vlanUp(d,v);return '%LINK-3-UPDOWN: Interface Vlan'+v+', changed state to up'+(u?'\n%LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan'+v+', changed state to up':'')}return '%LINK-5-CHANGED: Interface Vlan'+v+', changed state to administratively down\n%LINEPROTO-5-UPDOWN: Line protocol on Interface Vlan'+v+', changed state to down'}
 if(k==='ip'){if(KW(a[1],['address'])!=='address')return a[1]?INV:INC;if(no){s.ip=null;s.mask=null;return''}const ip=ip2n(a[2]),m=ip2n(a[3]);if(ip==null)return a[2]?INV:INC;if(m==null)return INC;if(!isMask(m)||m===0)return '% Bad mask '+a[3]+' for address '+a[2];s.ip=ip;s.mask=m;return''}
 return undefined}
function cNacl(d,t){const c=d.cli.ctx;const no=KW(t[0],['no'])==='no';let a=no?t.slice(1):t;if(!a.length)return INC;let seq=null;
 if(/^\d+$/.test(a[0])){seq=+a[0];a=a.slice(1);if(no){const L=d.acls[c.name]||[];d.acls[c.name]=L.filter(r=>r.seq!==seq);return''}if(!a.length)return INC}
 const k=KW(a[0],['permit','deny','remark']);if(k==='?amb')return AMB(a[0]);if(!k)return undefined;if(k==='remark')return'';
 return aclAdd(d,c.name,!c.ext,a,seq,no)}

/* ---------- access: jump host, SSH, console, sudo, PAM ---------- */
const JMP={id:'JUMP',type:'jump',name:'noc-jump01',log:[],ifs:{},cli:{mode:'user'}};
let AUTH=null;
const CD=()=>cur==='JUMP'?JMP:W.devs[cur];
const gated=d=>!!d&&['router','fw','switch','server'].includes(d.type);
const TYP={router:'router',fw:'firewall',switch:'switch',pc:'PC',server:'Linux server',attacker:'Kali Linux',cloud:'ISP'};
function creds(){const n=((M&&M.def.tk.id.match(/\d+/))||['0'])[0].slice(-4);return {net:{u:'netadmin',p:'Nt#'+n+'!Az'},lx:{u:'sysadmin',p:'Lx#'+n+'!Az'},win:{u:'winadmin',p:'Wn#'+n+'!Az'}}}
const credOf=d=>creds()[d&&d.os==='win'?'win':d&&d.type==='server'?'lx':'net'];
function findDev(h){h=String(h||'').toLowerCase().replace(/\.corp\.az$/,'');const ip=ip2n(h);return Object.values(W.devs).find(d=>gated(d)&&((ip!=null&&d.mg===ip)||d.name.toLowerCase()===h))}
function audit(t){if(M)M.audit.push([new Date().toTimeString().slice(0,5),t])}
function inv(){const L=[TL('CI (hostname)        Növ            İdarəetmə IP     Giriş'),'-------------------  -------------  ---------------  ------------------------------'];
 Object.values(W.devs).forEach(d=>L.push(pad(d.name,21)+pad(typOf(d.type,d.app||d.os),15)+pad(d.mg!=null?n2ip(d.mg):'—',17)+(d.type==='cloud'?TL('provayder (giriş yoxdur)'):d.type==='pc'?TL('uzaq dəstək: xəritədə klik'):d.type==='attacker'?TL('pentest VM: xəritədə klik'):d.mg!=null?'ssh '+n2ip(d.mg):'console '+d.name+(d.fresh?'  (factory default)':''))));
 return L.join('\n')+TL('\n\nParollar: NetDesk tiketində "PAM" bölməsi (və ya iş sahəsində PAM düyməsi).')}
const HELPJ=[['inventory',TL('Tiketə bağlı CI-lər (CMDB) və idarəetmə IP-ləri')],['ssh <ip|host>',TL('SSH sessiyası: istifadəçi adı və parol soruşulacaq, məs: ssh 10.99.1.11')],[TL('ssh <istifadəçi>@<ip|host>'),TL('SSH sessiyası, məs: ssh netadmin@10.99.1.11')],['console <hostname>',TL('Konsol serveri (IP-si olmayan cihazlar) / vSphere konsolu')],['nslookup <host>',TL('Ad → idarəetmə IP')],['ping <host>',TL('OOB şəbəkədə əlçatanlıq')],['clear',TL('Ekranı təmizlə')]].map(([a,b])=>'  '+pad(a,32)+b).join('\n');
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
  case 'ssh':{const ar=t.slice(1);let u=null,a=null;for(let i=0;i<ar.length;i++){if(ar[i]==='-l'){u=ar[++i]||null;continue}if(ar[i]==='-p'){i++;continue}if(ar[i].startsWith('-'))continue;a=ar[i]}
   if(!a)return 'usage: ssh [-l login_name] [-p port] [user@]hostname';if(a.includes('@'))[u,a]=a.split('@');
   const d=findDev(a);if(!d)return 'ssh: Could not resolve hostname '+a+TL(': Name or service not known\n» "inventory" ilə düzgün IP-yə baxın.');
   if(d.mg==null)return 'ssh: connect to host '+a+' port 22: No route to host\n» '+d.name+TL(' idarəetmə şəbəkəsində deyil. Konsolla qoşulun: console ')+d.name;
   if(d.sess){cur=d.id;return ''}
   AUTH={kind:'ssh',d,u:u||null,stage:u?'pw':'user',tries:0};
   return (d.known?'':"The authenticity of host '"+n2ip(d.mg)+"' can't be established.\nED25519 key fingerprint is SHA256:"+btoa(d.id+d.name+'nx').replace(/=/g,'').slice(0,22)+".\nWarning: Permanently added '"+n2ip(d.mg)+"' (ED25519) to the list of known hosts.")+(d.type==='server'?'':TL('\n\n*** AUTHORIZED ACCESS ONLY · Bütün sessiyalar qeydə alınır ***\n'))}
  case 'console':{const a=t[1];if(!a)return 'usage: console <hostname>';const d=findDev(a);if(!d)return 'console: '+a+TL(' konsol serverində tapılmadı');
   if(d.sess){cur=d.id;return ''}
   const port=7001+Object.keys(W.devs).indexOf(d.id);
   if(d.fresh){openSess(d,'console');return 'Connected to '+d.name+' via cons-srv01:'+port+'. Escape: ~.'}
   AUTH={kind:'console',d,u:null,stage:'user',tries:0};
   return 'Connected to '+d.name+(d.type==='server'?' (vSphere web console)':' via cons-srv01:'+port)+'. Escape: ~.\n'+(d.type==='server'?'':'\nUser Access Verification\n')}
 }
 return t[0]+TL(': command not found  ("help" yazın)')}
function authPrompt(){const a=AUTH,d=a.d;
 if(a.kind==='sudo')return '[sudo] password for '+d.lxu+': ';
 if(a.kind==='enable')return 'Password: ';
 if(a.kind==='ssh')return a.stage==='user'?'login as: ':a.u+'@'+n2ip(d.mg)+"'s password: ";
 return a.stage==='user'?(d.type==='server'?d.name.toLowerCase()+' login: ':'Username: '):'Password: '}
function authInput(v){const a=AUTH,d=a.d,host=a.kind==='sudo'||a.kind==='enable'?d:JMP,c=credOf(d);
 if(a.stage==='user'){print(host,authPrompt()+v,'in');a.u=v.trim();if(a.u)a.stage='pw';return}
 print(host,authPrompt(),'in');
 if(a.kind==='enable'){if(v===enPass(d)){AUTH=null;d.cli.mode='priv';audit('enable: '+d.name);return}a.tries++;sfx('bad');if(a.tries>=3){AUTH=null;print(d,'% Bad secrets','er');print(d,TL('» enable parolu PAM-dakı parolla eynidir.'),'sim')}return}
 if(a.u===undefined)a.u=d.lxu;
 if((a.kind==='sudo'||a.u===c.u)&&v===c.p){AUTH=null;
  if(a.kind==='sudo'){d.sudoOk=true;audit('sudo: '+d.name);if(a.root){d.root=true;d.cwd=null}else{const r=hostExec(d,a.cmd);if(r==='\x00clear')d.log=[];else print(d,r)}return}
  openSess(d,a.kind);return}
 a.tries++;audit(TL('Uğursuz giriş cəhdi: ')+d.name+' ('+(a.u||'?')+')');sfx('bad');
 const msg=a.kind==='sudo'?'Sorry, try again.':a.kind==='ssh'?'Permission denied, please try again.':d.type==='server'?'Login incorrect':'% Login invalid';
 if(a.tries>=3){AUTH=null;print(host,a.kind==='sudo'?'sudo: 3 incorrect password attempts':a.kind==='ssh'?a.u+'@'+n2ip(d.mg)+': Permission denied (publickey,password).':msg,'er');print(host,TL('» İstifadəçi/parolu NetDesk tiketindəki PAM bölməsindən götürün')+(a.kind==='ssh'&&a.u!==c.u?TL(' (istifadəçi: ')+c.u+')':'')+'.','sim');return}
 print(host,msg,'er');if(a.kind==='console'){a.stage='user'}}
function openSess(d,how,stay){d.sess=true;d.known=true;audit((how==='https'?'Veb panel':how==='console'?TL('Konsol'):'SSH')+TL(' sessiyası açıldı: ')+d.name+(d.mg!=null?' ('+n2ip(d.mg)+')':''));
 if(d.os==='win'){print(d,'Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved.\n\nInstall the latest PowerShell for new features and improvements! https://aka.ms/PSWindows\n'+TL('» "Get-Help" — əmrlər. GUI tabında Server Manager var.'),'sys')}
 else if(d.type==='server'){d.root=false;print(d,'Welcome to Ubuntu 24.04.1 LTS (GNU/Linux 6.8.0-45-generic x86_64)\nLast login: '+new Date().toDateString().slice(0,10)+' 08:02:11 2026 from 10.99.0.5','sys')}
 else{d.cli={mode:'user',ctx:null};print(d,d.fresh?TL('\nPress RETURN to get started!\n» Factory default: konfiqurasiya yoxdur, parol yoxdur.'):d.banner!=null?'\n'+d.banner+'\n':'\n*** '+d.name+' · AUTHORIZED ACCESS ONLY ***\n','sys')}
 if(how!=='https')print(JMP,how==='console'?'» '+d.name+TL(' konsoluna qoşuldunuz.'):'» '+d.name+TL(' ilə SSH sessiyası quruldu.'),'sim');
 if(!stay)cur=d.id;sfx('ok');renderMap();renderTerm();if(view==='gui')renderGui()}
function closeSess(d){d.sess=false;d.root=false;if(d.type!=='server')d.cli={mode:'user',ctx:null};audit(TL('Sessiya bağlandı: ')+d.name);
 print(d,'logout','o');print(JMP,'Connection to '+(d.mg!=null?n2ip(d.mg):d.name)+' closed.','o');cur='JUMP';changed();renderTerm()}
function needRoot(L){
 if(/^(useradd|adduser|userdel|deluser|usermod|gpasswd|chage)\b/.test(L)||/^passwd\s+-l\b/.test(L))return L.split(/\s+/)[0]+': Permission denied.\n'+L.split(/\s+/)[0]+TL(': cannot lock /etc/passwd; try again later.\n» Root hüququ lazımdır: sudo ')+L;
 if(/^(apt|apt-get)\s+(install|remove|purge|update|upgrade)\b/.test(L))return 'E: Could not open lock file /var/lib/dpkg/lock-frontend - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?';
 if(/^ip\s+(a|addr|address|r|route|link)\s+(add|del|set|flush|replace)\b/.test(L)||/^ip\s+link\s+set\b/.test(L))return TL('RTNETLINK answers: Operation not permitted\n» Root hüququ lazımdır: əmrin əvvəlinə sudo yazın (və ya sudo -i).');
 if(/^(systemctl\s+(start|stop|restart|reload|enable|disable)|service\s+\S+\s+(start|stop|restart))\b/.test(L)){const sv=L.split(/\s+/)[2]||'';return 'Failed to '+L.split(/\s+/)[1]+' '+sv+TL('.service: Access denied\n» Root hüququ lazımdır: sudo ')+L}
 if(/^(iptables|iptables-save|netfilter-persistent|dhclient)\b/.test(L))return L.split(/\s+/)[0]+': Permission denied (you must be root)\n» sudo '+L;
 return null}
function guiLogin(d){const https='https://'+(d.mg!=null?n2ip(d.mg):d.name.toLowerCase());
 return '<div class="glog"><div class="gurl">'+esc(https)+'</div><div class="gbox"><b>'+esc(d.type==='fw'?'NGFW Manager':d.os==='win'?'Windows Admin Center':d.type==='server'?'Cockpit':d.type==='switch'?'Switch Web Console':'Router Web Console')+'</b><span>'+esc(d.name)+'</span>'+
  (d.mg==null?TL('<p class="gerr">Cihazın idarəetmə IP-si yoxdur — veb panel əlçatmazdır. Terminalda konsoldan istifadə edin.</p>'):
  TL('<label>İstifadəçi<input id="glu" autocomplete="off" value=""></label><label>Parol<input id="glp" type="password" autocomplete="off"></label><button class="gb" data-a="login">Daxil ol</button><p class="gerr" id="glerr"></p><small>Parol: NetDesk → tiket → PAM</small>'))+'</div></div>'}
function pamModal(){if(!M)return;const c=creds(),has=t=>Object.values(W.devs).some(d=>t(d));audit(TL('PAM: parol götürüldü (check-out)'));
 modal('<div class="hero"><small>CyberArk PAM · '+esc(M.def.tk.id)+TL('</small><h2>Giriş məlumatları</h2></div><div class="bd"><p>Parollar tiket müddətinə verilir və hər istifadə qeydə alınır.</p>')+
  (has(d=>gated(d)&&d.type!=='server')?TL('<div class="cred"><span>Şəbəkə cihazları</span><code>')+c.net.u+'</code><code>'+esc(c.net.p)+'</code></div><div class="cred"><span>enable secret</span><code>—</code><code>'+esc(c.net.p)+'</code></div>':'')+
  (has(d=>d.type==='server'&&d.os!=='win')?TL('<div class="cred"><span>Linux serverlər (sudo)</span><code>')+c.lx.u+'</code><code>'+esc(c.lx.p)+'</code></div>':'')+
  (has(d=>d.os==='win')?TL('<div class="cred"><span>Windows serverlər (lokal admin)</span><code>')+c.win.u+'</code><code>'+esc(c.win.p)+'</code></div>':'')+
  TL('<div class="row"><button class="pri" data-m="stay">Bağla</button></div></div>'),false)}

/* ---------- PC (VPCS) and Linux shells ---------- */
function hostExec(d,line){return d.os==='win'?window.psExec(d,line):isLx(d)?linux(d,line):vpcs(d,line)}
function setIp(d,ip,m,gw){d.ifs.eth0.ip=ip;d.ifs.eth0.mask=m;if(gw!==undefined)d.gw=gw;d.dhcp=false;d.dhcpSrv=null;d.dhcpBy=null}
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
  let ip=+(Object.keys(srv.leases).find(k=>srv.leases[k]===pc.id&&same(+k,p.net,p.m))||0),nak=false;
  if(ip&&srv.excl.some(e=>ip>=e[0]&&ip<=e[1])){delete srv.leases[ip];ip=0;nak=true}
  if(!ip){const used=new Set();Object.values(W.devs).forEach(x=>{Object.values(x.ifs).forEach(f=>{if(f.ip!=null)used.add(f.ip)});Object.values(x.svi||{}).forEach(f=>{if(f.ip!=null)used.add(f.ip)})});
   const last=((p.net|~p.m)>>>0)-1;for(let c=p.net+1;c<=last;c++){if(used.has(c)||srv.leases[c]||srv.excl.some(e=>c>=e[0]&&c<=e[1]))continue;ip=c;break}}
  if(!ip)return{err:'Pool '+p.name+TL(' tükənib')};srv.leases[ip]=pc.id;
  const sip=srv===e.d?gi:e.d.ifs[e.n].helper;pc.ifs.eth0.ip=ip;pc.ifs.eth0.mask=p.m;pc.gw=p.gw;pc.dhcp=true;pc.dns=p.dns;pc.dhcpSrv=sip;pc.dhcpBy=srv.name;return{ip,m:p.m,gw:p.gw,srv,sip,nak}}
 return{err:why}}
function dhcpCmd(d){const r=dhcpReq(d);if(!r.err){const nk=r.nak?(d.type==='pc'?'DHCPNAK from '+n2ip(r.sip)+' (old lease is excluded now)\n':'DHCPNAK from '+n2ip(r.sip)+'\n'):'';
  return nk+(d.type==='pc'?'DDORA IP '+n2ip(r.ip)+'/'+mlen(r.m)+(r.gw!=null?' GW '+n2ip(r.gw):''):'DHCPDISCOVER on eth0\nDHCPOFFER of '+n2ip(r.ip)+' from '+n2ip(r.sip)+' ('+r.srv.name+')\nDHCPREQUEST for '+n2ip(r.ip)+' on eth0\nDHCPACK of '+n2ip(r.ip)+' from '+n2ip(r.sip)+'\nbound to '+n2ip(r.ip))}
 if(r.err)return (d.type==='pc'?"DDD\nCan't find dhcp server":'DHCPDISCOVER on eth0 to 255.255.255.255 port 67 interval 3\nNo DHCPOFFERS received.')+'\n» '+r.err}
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
 if((k==='show'&&/^ip$/i.test(t[1]||''))){const f=d.ifs.eth0;return ['NAME        : '+d.name,'IP/MASK     : '+(f.ip!=null?n2ip(f.ip)+'/'+mlen(f.mask):'0.0.0.0/0'),'GATEWAY     : '+(d.gw!=null?n2ip(d.gw):'0.0.0.0'),'DNS         : '+(d.dns!=null?n2ip(d.dns):''),
   ...(d.dhcp&&d.dhcpSrv!=null?['DHCP SERVER : '+n2ip(d.dhcpSrv)+'  ('+d.dhcpBy+')','DHCP LEASE  : 86392, 86400/43200/75600']:[]),'MAC         : '+macOf(d.id,'eth0'),'LPORT       : 20000','RHOST:PORT  : 127.0.0.1:30000','MTU         : 1500'].join('\n')}
 if(k==='show'||k==='ipconfig'){const f=d.ifs.eth0,nw=Math.max(7,d.name.length+2);return pad('NAME',nw)+'IP/MASK              GATEWAY           MAC\n'+pad(d.name,nw)+pad(f.ip!=null?n2ip(f.ip)+'/'+mlen(f.mask):'0.0.0.0/0',21)+pad(d.gw!=null?n2ip(d.gw):'0.0.0.0',18)+macOf(d.id,'eth0')+(d.dhcp?'\nDHCP: yes'+(d.dhcpSrv!=null?'   SERVER: '+n2ip(d.dhcpSrv)+' ('+d.dhcpBy+')':'')+(d.dns!=null?'   DNS: '+n2ip(d.dns):''):'')}
 if(k==='ping'){const ip=ip2n(t[1]);if(ip==null)return 'Usage: ping IP';const r=probe(d,ip);animProbe(r);
  if(r.ok){const ttl=64-Math.max(0,(r.fwd.hops||[]).length-1);const dg=hostDegraded(d);return range(1,4).map(i=>dg&&i===2?t[1]+' icmp_seq='+i+' timeout':'84 bytes from '+t[1]+' icmp_seq='+i+' ttl='+ttl+' time='+(dg?(Math.random()*180+90):(Math.random()*3+.4)).toFixed(3)+' ms').join('\n')+(dg?TL('\n» Cavab gəlir, amma gecikmə çox yüksəkdir və paket itkisi var. Switch portunda interfeys xətalarına baxın.'):'')}
  if(r.acl)return range(1,4).map(i=>'*'+t[1]+' icmp_seq='+i+' ttl=255 (ICMP type:3, code:13, Communication administratively prohibited)').join('\n')+'\n» '+r.why;
  return (d.ifs.eth0.ip==null?'host ('+t[1]+') not reachable':range(1,4).map(i=>t[1]+' icmp_seq='+i+' timeout').join('\n'))+'\n» '+r.why}
 if(k==='trace'||k==='tracert'){const ip=ip2n(t[1]);if(ip==null)return 'Usage: trace IP';const r=probe(d,ip);animProbe(r);
  const L=['trace to '+t[1]+', 8 hops max, press Ctrl+C to stop'];(r.fwd.hops||[]).forEach((h,i)=>L.push(' '+(i+1)+'   '+n2ip(h.ip)+'   '+rnd(1,6)+'.'+rnd(100,999)+' ms'));if(!r.ok)L.push(' '+((r.fwd.hops||[]).length+1)+'   *  *  *','» '+r.why);return L.join('\n')}
 if(k==='curl'||k==='ssh')return appCmd(d,k,k==='curl'?t.slice(1).filter(x=>!x.startsWith('-')).pop():t[1],t.slice(1).join(' '));
 if(k==='clear')return '\x00clear';
 if(k==='help'||k==='?')return help(d);
 return 'Bad command: "'+line.trim()+TL('". "help" yazın.')}
function appCmd(d,k,host,args){
 const raw=String(host||'');const h=raw.replace(/^https?:\/\//,'').replace(/\/.*$/,'').replace(/^.*@/,'').replace(/:\d+$/,'');const ip=ip2n(h);
 if(ip==null)return k==='curl'?'curl: (3) URL rejected: Bad hostname':'usage: ssh [user@]host';
 const pm=raw.match(/^(?:https?:\/\/)?[^/:]+:(\d+)/);const port=k==='curl'?(pm?+pm[1]:/^https:/i.test(raw)?443:80):22;const r=probe(d,ip,'tcp',port);animProbe(r);
 if(r.ok){const t=Object.values(W.devs).find(x=>ownIp(x,ip));
  if(k==='curl'&&t&&t.dx&&window.DVO){const o=window.DVO.gameCurl(d,t,raw,args);if(o!=null)return o}
  const dg=hostDegraded(d);if(k==='curl'&&dg)return 'HTTP/1.1 200 OK\nServer: nginx/1.24.0\n\n  % Total    % Received   Time    Speed\n  100 48.2M  100 48.2M   0:06:41  '+(dg==='speed'?'122k':'61k')+TL('\n» Fayl yüklənir, amma çox yavaş (normalda bir neçə saniyə).');
  return k==='curl'?'HTTP/1.1 200 OK\nServer: nginx/1.24.0\nContent-Type: text/html\n\n<html><title>'+(t?t.name:'site')+'</title><h1>'+(t&&t.type==='cloud'?'Welcome':TL('Salam! ')+t.name+TL(' işləyir'))+'</h1></html>':
   (t&&(t.type==='router'||t.type==='switch')?'SSH-2.0-Cisco-1.25\n':'SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13\n')+h+TL('\'s password: \n» Bağlantı quruldu (simulyasiya: sessiya bağlandı).')}
 if(r.refused)return (k==='curl'?'curl: (7) Failed to connect to '+h+' port '+port+': Connection refused':'ssh: connect to host '+h+' port 22: Connection refused')+'\n» '+r.why;
 return (k==='curl'?'curl: (28) Failed to connect to '+h+' port '+port+' after 2000 ms: Timeout was reached':'ssh: connect to host '+h+' port 22: Connection timed out')+'\n» '+r.why}
const lxHome=d=>(d.root||!d.lxu)?'/root':'/home/'+d.lxu;
function lxPath(d,p){const home=lxHome(d);const cwd=d.cwd||home;if(!p||p==='~')return home;if(p.startsWith('~/'))p=home+p.slice(1);else if(!p.startsWith('/'))p=cwd.replace(/\/$/,'')+'/'+p;const o=[];p.split('/').forEach(x=>{if(!x||x==='.')return;if(x==='..')o.pop();else o.push(x)});return '/'+o.join('/')}
function lxFile(d,p){const a=lxPath(d,p);if(a==='/dev/null')return'';if(d.files[a]!=null)return d.files[a];if(d.files['notes.txt']!=null&&a===lxHome(d)+'/notes.txt')return d.files['notes.txt'];
 if(a==='/etc/hostname')return d.name.toLowerCase();if(a==='/etc/hosts')return '127.0.0.1 localhost\n127.0.1.1 '+d.name.toLowerCase();if(a==='/etc/os-release')return 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nVERSION="24.04.1 LTS (Noble Numbat)"\nID=ubuntu\nID_LIKE=debian';
 if(a==='/etc/iptables/rules.v4')return d.iptSaved?lx1(d,'iptables-save'):'# Generated by iptables-save v1.8.10\n*filter\n:INPUT ACCEPT [0:0]\nCOMMIT';return null}
function lxDirs(d){const s=new Set(['/','/etc','/etc/ssh','/etc/iptables','/home','/home/'+(d.lxu||'sysadmin'),'/root','/tmp','/usr','/opt','/var','/var/log']);Object.keys(d.files).forEach(f=>{if(!f.startsWith('/'))return;const p=f.split('/');for(let i=2;i<p.length;i++)s.add(p.slice(0,i).join('/'))});return s}
function lxLs(d,p){const a=lxPath(d,p);const ds=lxDirs(d);if(!ds.has(a))return lxFile(d,p)!=null?[a.split('/').pop()]:null;const pre=a==='/'?'/':a+'/';const it=new Set();
 Object.keys(d.files).forEach(f=>{const full=f.startsWith('/')?f:lxHome(d)+'/'+f;if(full.startsWith(pre)){const r=full.slice(pre.length);if(r)it.add(r.split('/')[0]+(r.includes('/')?'/':''))}});
 ds.forEach(x=>{if(x!==a&&x.startsWith(pre)){const r=x.slice(pre.length);if(!r.includes('/'))it.add(r+'/')}});if(a==='/etc')['hostname','hosts','os-release'].forEach(x=>it.add(x));if(a==='/etc/iptables')it.add('rules.v4');
 return [...it].sort()}
const svcBin=n=>({nginx:'nginx: master process /usr/sbin/nginx',sshd:'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups',mysql:'/usr/sbin/mysqld',telnetd:'/usr/sbin/inetutils-telnetd',squid:'/usr/sbin/squid -sYC'}[n]||'/usr/sbin/'+n);
function iptParse(d,a,i0){const val=x=>{const i=a.indexOf(x,i0);return i>=0?a[i+1]:null};const r={};const s=val('-s');if(s){const [x,l]=s.split('/');const ip=ip2n(x);if(ip==null)return 'iptables v1.8.10: host/network `'+s+"' not found";const m=lmask(l?+l:32);r.s={a:net(ip,m),m}}
 const p=val('-p');if(p){if(!['tcp','udp','icmp'].includes(p))return "iptables v1.8.10: unknown protocol `"+p+"' specified";r.p=p}
 const dp=val('--dport');if(dp){if(!r.p||r.p==='icmp')return TL('iptables: --dport üçün -p tcp lazımdır');r.port=portOf(dp);if(r.port==null)return "iptables v1.8.10: invalid port/service `"+dp+"' specified"}
 const j=val('-j');if(!['DROP','ACCEPT','REJECT'].includes(j))return TL('iptables: -j DROP|ACCEPT|REJECT lazımdır');r.j=j==='REJECT'?'DROP':j;return r}
const iptLine=x=>'-A INPUT'+(x.s?' -s '+n2ip(x.s.a)+'/'+mlen(x.s.m):'')+(x.p?' -p '+x.p:'')+(x.port!=null?' -m '+x.p+' --dport '+x.port:'')+' -j '+x.j;
/* "sudo <cmd>" runs that one command as root */
/* small file edits on the core Linux hosts: echo/printf > or >> FILE, and sed -i with /RE/d or s/A/B/[g] */
function lxEdit(d,raw){const canW=a=>d.root||a.startsWith(lxHome(d)+'/');
 let m=raw.match(/^(echo|printf)(?:\s+(-e|-n))?\s+(.*?)\s*(>>?)\s*(\S+)$/);
 if(m&&!/^(["']).*\1$/.test(m[5])){const a=lxPath(d,m[5]);if(!canW(a))return '-bash: '+m[5]+': Permission denied';let x=m[3].trim().replace(/^(["'])([\s\S]*)\1$/,'$2');
  if(m[1]==='printf'||m[2]==='-e')x=x.replace(/\\n/g,'\n').replace(/\\t/g,'\t');if(m[1]==='echo'&&m[2]!=='-n')x+='\n';d.files[a]=(m[4]==='>>'&&d.files[a]!=null?d.files[a]:'')+x;return ''}
 m=raw.match(/^sed\s+-i(?:\s+-e)?\s+(["'])(.+?)\1\s+(\S+)$/);if(!m)return null;
 const a=lxPath(d,m[3]);if(d.files[a]==null)return "sed: can't read "+m[3]+': No such file or directory';if(!canW(a))return 'sed: couldn\'t open temporary file '+a.replace(/[^/]*$/,'')+'sedXXXXXX: Permission denied';
 const ex=m[2];let L=d.files[a].split('\n');const end=d.files[a].endsWith('\n');if(end)L.pop();
 try{let q=ex.match(/^\/(.+)\/d$/);if(q){const re=new RegExp(q[1]);L=L.filter(l=>!re.test(l))}
  else{q=ex.match(/^s(.)(.*?)\1(.*?)\1(g?)$/);if(!q)return 'sed: -e expression #1, char '+ex.length+': unknown command: `'+ex[0]+"'";const re=new RegExp(q[2],q[4]?'g':'');L=L.map(l=>l.replace(re,q[3].replace(/\\\//g,'/').replace(/&/g,()=>'$&')))}}
 catch(e){return 'sed: -e expression #1, char '+ex.length+': Invalid preceding regular expression'}
 d.files[a]=L.join('\n')+(end?'\n':'');return ''}
/* d._su: root only through this line's sudo; a shell redirect still opens as the calling user (FK-4) */
function linux(d,line){if(d.root||!/^\s*sudo\s/.test(line))return linux0(d,line);d.root=true;d._su=1;try{return linux0(d,line)}finally{d.root=false;delete d._su}}
function linux0(d,line){
 let raw=line.trim().replace(/^sudo\s+/,'');if(!raw)return'';
 {const u=d.users&&!raw.includes('|')?window.lxUsers(d,raw):null;if(u!=null)return u}
 {const m=raw.match(/^:?\s*>\s*(\S+)$/);if(m)return lx1(d,'truncate -s 0 '+m[1])}
 if(!d.dx){const e=lxEdit(d,raw);if(e!=null)return e}
 if(d.dx&&window.DVO&&(raw.includes('>')||/\|\s*(sudo\s+)?tee\s/.test(raw))){const x=window.DVO.game(d,raw);if(x!=null)return x}
 const parts=raw.split('|').map(s=>s.trim());let out=lx1(d,parts[0]);
 for(const p of parts.slice(1)){if(out==='\x00clear')break;const o=lxPipe1(p,out);if(o==null)return p.split(/\s+/)[0]+': command not found';out=o}
 return out}
/* one pipe filter (grep, head, sort, ...) over text; null = unknown command. DVO uses it for pipelines with redirects */
function lxPipe1(p,out){const t=p.split(/\s+/);let L=out.split('\n');
  if(t[0]==='grep'||t[0]==='egrep'){const fl=t.filter(x=>/^-[a-zA-Z]+$/.test(x)).join('');const inv=fl.includes('v'),ic=fl.includes('i'),cnt=fl.includes('c');const pat=t.filter(x=>!/^-[a-zA-Z]+$/.test(x)).slice(1).join(' ').replace(/^["']|["']$/g,'');let re;try{re=new RegExp(pat,ic?'i':'')}catch(e){re={test:l=>(ic?l.toLowerCase().includes(pat.toLowerCase()):l.includes(pat))}}L=L.filter(l=>re.test(l)!==inv);if(cnt)L=[String(L.length)]}
  else if(t[0]==='head'||t[0]==='tail'){const n=+(t.find(x=>/^-?\d+$/.test(x.replace('-n','')))||'-10').replace('-','')||10;L=t[0]==='head'?L.slice(0,n):L.slice(-n)}
  else if(t[0]==='sort'){const fl=t.slice(1).join('');const num=fl.includes('n'),rev=fl.includes('r');L=L.slice().sort(num?(x,y)=>parseFloat(x)-parseFloat(y):undefined);if(rev)L.reverse()}
  else if(t[0]==='cut'){const dm=(p.match(/-d\s*["']?(.)["']?/)||[])[1]||'\t';const fm=(p.match(/-f\s*(\d+)/)||[])[1];if(fm)L=L.map(l=>l.split(dm)[+fm-1]||'')}
  else if(t[0]==='less'||t[0]==='more'||t[0]==='cat'){}
  else if(t[0]==='uniq'){const c={};const o=[];L.forEach(l=>{if(!(l in c)){c[l]=0;o.push(l)}c[l]++});L=t.includes('-c')?o.map(l=>String(c[l]).padStart(7)+' '+l):o}
  else if(t[0]==='wc')L=[String(L.filter(Boolean).length)];
  else if(t[0]==='tr'||t[0]==='xargs'){}
  else if(t[0]==='awk'){const m=p.match(/\$(\d+)/);if(m)L=L.map(l=>l.split(/\s+/)[+m[1]-1]||'')}
  else return null;
 return L.join('\n')}
window.lxSeg=(d,s)=>lx1(d,s);window.lxFilt=(p,x)=>{p=p.trim();const o=lxPipe1(p,String(x));return o==null?{err:p.split(/\s+/)[0]+': command not found'}:{out:o}};
/* what a service writes when it cannot start on a full disk */
const diskFail=sv=>sv==='nginx'?{proc:'ExecStartPre=/usr/sbin/nginx -t -q -g daemon on; master_process on;',log:['nginx[1187]: nginx: [emerg] write() to "/var/log/nginx/error.log" failed (28: No space left on device)','systemd[1]: nginx.service: Control process exited, code=exited, status=1/FAILURE']}
 :sv==='rsyslog'?{proc:'ExecStart=/usr/sbin/rsyslogd -n -iNONE',log:['rsyslogd[1187]: imtcp: listening on port 514','rsyslogd[1187]: file \'/var/log/remote/messages\': write error - see https://www.rsyslog.com/solving-rsyslog-write-errors/ for help OS error: No space left on device [v8.2312.0 try https://www.rsyslog.com/e/2027 ]','rsyslogd[1187]: action \'action-1-builtin:omfile\' suspended (module \'builtin:omfile\'), retry 0. [v8.2312.0]','systemd[1]: rsyslog.service: Main process exited, code=exited, status=1/FAILURE']}
 :{proc:'ExecStart=/usr/sbin/'+sv,log:[sv+'[1187]: write error: No space left on device','systemd[1]: '+sv+'.service: Main process exited, code=exited, status=1/FAILURE']};

function lx1(d,raw){
 /* backlog (F4, server-side grading): window.DVO is a page global, so a console user can still wrap it; hiding it needs grading off the client */
 if(d.dx&&window.DVO){const x=window.DVO.game(d,raw);if(x!=null)return x}
 const t=raw.split(/\s+/);const c=t[0];
 const f=d.ifs.eth0;
 switch(c){
  case 'help':case '?':return help(d);
  case 'clear':return '\x00clear';
  case '-l':return 'Matching Defaults entries for '+(d.lxu||'root')+' on '+d.name.toLowerCase()+':\n    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin, use_pty\n\nUser '+(d.lxu||'root')+' may run the following commands on '+d.name.toLowerCase()+':\n    (ALL : ALL) ALL';
  case 'cd':{const a=lxPath(d,t[1]||'~');if(!lxDirs(d).has(a))return lxFile(d,t[1])!=null?'bash: cd: '+t[1]+': Not a directory':'bash: cd: '+(t[1]||'')+': No such file or directory';d.cwd=a;return''}
  case 'du':{const ps=t.slice(1).filter(x=>!x.startsWith('-'));const tg=ps.length?ps:['.'];const o=[];const big=d.diskFull,bs=d.fsize&&big?d.fsize[big]:null;
   const sz=a=>{if(big&&(a===big||big.startsWith(a.replace(/\/$/,'')+'/')))return bs||'37G';return (hashN(a)%90+4)+'K'};
   for(const p of tg){if(p.endsWith('/*')||p==='*'){const base=lxPath(d,p==='*'?'.':p.slice(0,-2));const l=lxLs(d,base)||[];l.forEach(x=>{const a=(base==='/'?'':base)+'/'+x.replace(/\/$/,'');o.push(pad(sz(a),8)+a)})}else{const a=lxPath(d,p);if(!lxDirs(d).has(a)&&lxFile(d,p)==null)o.push("du: cannot access '"+p+"': No such file or directory");else o.push(pad(sz(a),8)+(p==='.'?'.':a))}}
   return o.join('\n')}
  case 'rm':case 'truncate':{const ps=t.slice(1).filter(x=>!x.startsWith('-')&&!/^\d+$/.test(x));if(!ps.length)return c+': missing operand';const o=[];
   for(const p of ps){const a=lxPath(d,p);if(lxFile(d,p)==null){o.push(c+": cannot "+(c==='rm'?'remove':'open')+" '"+p+"': No such file or directory");continue}
    if(!d.root&&/^\/(var|etc)\//.test(a)){o.push(c+": cannot "+(c==='rm'?'remove':'open')+" '"+p+"': Permission denied");continue}
    if(c==='rm'){if(lxDirs(d).has(a)){o.push("rm: cannot remove '"+p+"': Is a directory");continue}delete d.files[a]}else d.files[a]='';
    if(d.fsize)delete d.fsize[a];if(d.diskFull===a)d.diskFull=null}return o.join('\n')}
  case 'find':{const big=d.diskFull;if(/-size/.test(raw))return big||'';return lxDirs(d).has(lxPath(d,t[1]||'.'))?[...lxDirs(d)].filter(x=>x.startsWith(lxPath(d,t[1]||'.'))).slice(0,20).join('\n'):"find: '"+t[1]+"': No such file or directory"}
  case 'uptime':return ' '+new Date().toTimeString().slice(0,8)+' up 42 days,  3:17,  1 user,  load average: 0.08, 0.03, 0.01';
  case 'id':{const u=d.root||!d.lxu?'root':d.lxu;return u==='root'?'uid=0(root) gid=0(root) groups=0(root)':'uid=1000('+u+') gid=1000('+u+') groups=1000('+u+'),4(adm),27(sudo)'}
  case 'date':return new Date().toString().replace(/\s*\(.*\)$/,'');
  case 'echo':return raw.replace(/^echo\s*/,'').replace(/^(["'])(.*)\1$/,'$2');
  case 'history':return (d.hist||[]).map((x,i)=>String(i+1).padStart(5)+'  '+x).join('\n');
  case 'df':{const S=d.dsz||40,av=Math.round(S-8.1-S*.05);return 'Filesystem      Size  Used Avail Use% Mounted on\ntmpfs           392M  1.2M  391M   1% /run\n'+'/dev/sda2       '+(S+'G').padStart(4)+(d.diskFull?(S+'G').padStart(6)+'0'.padStart(6)+' 100% /':'8.1G'.padStart(6)+(av+'G').padStart(6)+(Math.ceil(8.1/(8.1+av)*100)+'%').padStart(5)+' /')+'\ntmpfs           1.9G     0  1.9G   0% /dev/shm\n/dev/sda1       1.1G  6.1M  1.1G   1% /boot/efi'}
  case 'free':return '               total        used        free      shared  buff/cache   available\nMem:           3.8Gi       1.1Gi       1.6Gi        12Mi       1.1Gi       2.5Gi\nSwap:          2.0Gi          0B       2.0Gi';
  case 'w':case 'who':return (c==='w'?' '+new Date().toTimeString().slice(0,8)+' up 42 days,  1 user,  load average: 0.08, 0.03, 0.01\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n':'')+pad(d.lxu||'root',9)+'pts/0    10.99.0.5        08:02    0.00s  0.04s  0.00s '+(c==='w'?'w':'')+Object.entries(d.users||{}).filter(([,x])=>x.sess).map(([u,x],i)=>'\n'+pad(u,9)+'pts/'+(i+1)+'    '+pad(x.from||'10.0.0.5',17)+'02:03    5:58m  0.02s  0.02s '+(c==='w'?'-bash':'')).join('');
  case 'last':return pad(d.lxu||'root',9)+'pts/0        10.99.0.5        Tue Dec 15 08:02   still logged in\nreboot   system boot  6.8.0-45-generic Mon Nov  3 05:44   still running\n\nwtmp begins Mon Nov  3 05:44:01 2026';
  case 'ps':case 'top':{const ps=[['root',1,'/sbin/init'],['root',412,'/usr/lib/systemd/systemd-journald'],['root',688,'/usr/sbin/cron -f'],['syslog',701,'/usr/sbin/rsyslogd -n -iNONE'],...Object.entries(d.svc).filter(([,v])=>v.on).map(([n],i)=>[n==='mysql'?'mysql':n==='nginx'?'www-data':n==='squid'?'proxy':'root',900+i*137,svcBin(n)]),[d.lxu||'root',2211,'-bash'],[d.lxu||'root',2290,c==='top'?'top':'ps aux']];
   if(c==='top')return 'top - '+new Date().toTimeString().slice(0,8)+' up 42 days,  1 user,  load average: 0.08, 0.03, 0.01\nTasks: '+ps.length+' total,   1 running, '+(ps.length-1)+' sleeping,   0 stopped,   0 zombie\n%Cpu(s):  1.3 us,  0.7 sy,  0.0 ni, 97.9 id,  0.1 wa\nMiB Mem :   3891.2 total,   1622.4 free,   1103.6 used,   1165.2 buff/cache\n\n    PID USER      %CPU %MEM COMMAND\n'+ps.map(([u,p,x])=>String(p).padStart(7)+' '+pad(u,9)+String((p%9)/10).padStart(5)+String((p%7)/10).padStart(5)+' '+x.split(' ')[0].split('/').pop()).join('\n');
   if(!/a|e/.test(t[1]||''))return '    PID TTY          TIME CMD\n   2211 pts/0    00:00:00 bash\n   2290 pts/0    00:00:00 ps';
   return 'USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n'+ps.map(([u,p,x])=>pad(u,10)+String(p).padStart(5)+'  0.'+(p%9)+'  0.'+(p%7)+' '+String(p*31%90000+10000).padStart(6)+' '+String(p*13%9000+1000).padStart(5)+' '+(x==='-bash'||/^ps|^top/.test(x)?'pts/0   ':'?       ')+' Ss   08:02   0:00 '+x).join('\n')}
  case 'journalctl':{const ui=t.indexOf('-u');const host=d.name.toLowerCase();if(ui<0)return 'Dec 15 08:02:11 '+host+' sshd[2190]: Accepted password for '+(d.lxu||'root')+' from 10.99.0.5 port 51812 ssh2\nDec 15 08:02:11 '+host+' sshd[2190]: pam_unix(sshd:session): session opened for user '+(d.lxu||'root')+'(uid=1000)';
   let u=(t[ui+1]||'').replace('.service','');if(u==='ssh')u='sshd';const v=d.svc[u];if(!v)return '-- No entries --';const tm=new Date().toTimeString().slice(0,8);return 'Dec 15 06:00:01 '+host+' systemd[1]: Starting '+u+'.service - '+v.desc+'...\nDec 15 06:00:01 '+host+' systemd[1]: Started '+u+'.service - '+v.desc+'.'+(v.on?'':v.failed?'\n'+diskFail(u).log.filter(x=>!/^systemd/.test(x)).map(x=>'Dec 15 06:00:03 '+host+' '+x).join('\n')+'\nDec 15 06:00:03 '+host+' systemd[1]: '+u+'.service: Control process exited, code=exited, status=1/FAILURE\nDec 15 06:00:03 '+host+' systemd[1]: '+u+'.service: Failed with result \'exit-code\'.\nDec 15 06:00:03 '+host+' systemd[1]: Failed to start '+u+'.service - '+v.desc+'.':'\nDec 15 '+tm+' '+host+' systemd[1]: Stopping '+u+'.service - '+v.desc+'...\nDec 15 '+tm+' '+host+' systemd[1]: '+u+'.service: Deactivated successfully.\nDec 15 '+tm+' '+host+' systemd[1]: Stopped '+u+'.service - '+v.desc+'.')}
  case 'man':return 'No manual entry for '+(t[1]||'')+TL('\n» Simulyatorda man səhifələri yoxdur: "help" yazın.');
  case 'vi':case 'vim':case 'nano':return TL('» Simulyatorda mətn redaktoru yoxdur: konfiqurasiyanı əmrlərlə dəyişin (məs. systemctl, iptables, ip).');
  case 'apt':case 'apt-get':{const op=t[1];const pk=t.slice(2).filter(x=>!x.startsWith('-'));if(!op)return 'apt 2.7.14 (amd64)\nUsage: apt [options] command';if(op==='update')return 'Hit:1 http://archive.ubuntu.com/ubuntu noble InRelease\nHit:2 http://security.ubuntu.com/ubuntu noble-security InRelease\nReading package lists... Done';
   if(op==='remove'||op==='purge'){if(!pk.length)return '0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.';const o=[];for(const p of pk){const sv=p.replace(/^inetutils-/,'').replace(/^openbsd-inetd$/,'');if(d.svc[sv]&&!d.svc[sv].gone){Object.assign(d.svc[sv],{on:false,en:false,gone:true});o.push('Removing '+p+' (2:2.5-3ubuntu4) ...\nProcessing triggers for man-db (2.12.0-4build2) ...')}else o.push("Package '"+p+"' is not installed, so not removed")}return 'Reading package lists... Done\nBuilding dependency tree... Done\nReading state information... Done\n'+o.join('\n')}
   if(op==='install')return 'Reading package lists... Done\nE: Unable to locate package '+(pk[0]||'')+TL('\n» Simulyatorda paket quraşdırılması deaktivdir.');if(op==='list')return 'Listing... Done';return 'E: Invalid operation '+op}
  case 'nc':case 'ncat':case 'netcat':{const a=t.slice(1).filter(x=>!x.startsWith('-'));const ip=ip2n(a[0]);const port=+a[1];if(ip==null||!port)return 'usage: nc [-46CDdFhklNnrStUuvZz] [-I length] [-i interval] [-p source_port] destination port';const r=probe(d,ip,'tcp',port);animProbe(r);
   return r.ok?'Connection to '+a[0]+' '+port+' port [tcp/*] succeeded!':r.refused?'nc: connect to '+a[0]+' port '+port+' (tcp) failed: Connection refused':'nc: connect to '+a[0]+' port '+port+' (tcp) timed out: Operation now in progress'}
  case 'telnet':{const ip=ip2n(t[1]);const port=+(t[2]||23);if(ip==null)return 'usage: telnet [-l user] [host [port]]';const r=probe(d,ip,'tcp',port);animProbe(r);
   return 'Trying '+t[1]+'...\n'+(r.ok?'Connected to '+t[1]+".\nEscape character is '^]'."+(port===23?'\n\nUbuntu 24.04.1 LTS\n'+(r.fwd&&W.devs[r.fwd.dev&&r.fwd.dev.id]?r.fwd.dev.name.toLowerCase():'host')+' login: \n'+TL('» Telnet açıqdır: parol şəbəkədə açıq mətnlə ötürülür!'):'')+'\nConnection closed by foreign host.':r.refused?'telnet: Unable to connect to remote host: Connection refused':'telnet: Unable to connect to remote host: Connection timed out')}
  case 'which':return t.slice(1).map(x=>(LXCMDS.includes(x)?'/usr/bin/'+x:'')).filter(Boolean).join('\n');
  case 'reboot':case 'shutdown':case 'poweroff':return TL('» Simulyatorda serveri yenidən başlatmaq deaktivdir.');
  case 'whoami':return d.root||!d.lxu?'root':d.lxu;
  case 'netfilter-persistent':if(t[1]==='save'){d.iptSaved=true;return 'run-parts: executing /usr/share/netfilter-persistent/plugins.d/15-ip4tables save'}return 'Usage: netfilter-persistent save';
  case 'iptables-save':if(raw.includes('>')){if(/rules\.v4/.test(raw)){d.iptSaved=true;return''}return 'bash: permission denied'}return '# Generated by iptables-save v1.8.10 on '+new Date().toDateString()+'\n*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n'+d.ipt.map(iptLine).join('\n')+(d.ipt.length?'\n':'')+'COMMIT\n# Completed on '+new Date().toDateString();
  case 'dhclient':return dhcpCmd(d);
  case 'hostname':return d.name.toLowerCase();
  case 'uname':return 'Linux '+d.name.toLowerCase()+' 6.8.0-45-generic #45-Ubuntu SMP x86_64 GNU/Linux';
  case 'pwd':return d.cwd||lxHome(d);
  case 'ls':case 'll':{const fl=t.slice(1).filter(x=>/^-/.test(x)).join('');const lg=c==='ll'||fl.includes('l'),all=c==='ll'||fl.includes('a');const p=t.slice(1).find(x=>!/^-/.test(x));const l=lxLs(d,p||'.');if(l==null)return "ls: cannot access '"+p+"': No such file or directory";
   const it=all?['./','../',...l]:l;if(!lg)return it.map(x=>x.replace(/\/$/,'')).join('  ');
   return 'total '+it.length*4+'\n'+it.map(x=>{const dir=x.endsWith('/');const nm=x.replace(/\/$/,'');const f=dir?null:lxFile(d,(p?p.replace(/\/$/,'')+'/':'')+nm);const full=lxPath(d,(p?p.replace(/\/$/,'')+'/':'')+nm);const bsz=!dir&&d.fsize&&d.fsize[full]&&(/G$/.test(d.fsize[full])?Math.round(parseFloat(d.fsize[full])*1073741824):d.fsize[full]);return (dir?'drwxr-xr-x 2':'-rw-r--r-- 1')+' root root '+String(dir?4096:bsz||(f||'').length).padStart(6)+' Dec 15 08:02 '+nm}).join('\n')}
  case 'cat':case 'tail':case 'head':case 'less':case 'more':{const p=t.slice(1).filter(x=>!x.startsWith('-')&&!/^\d+$/.test(x)).pop();if(!p)return c+': missing file operand';const x=lxFile(d,p);
   if(x==null)return lxDirs(d).has(lxPath(d,p))?c+': '+p+': Is a directory':c+': '+p+': No such file or directory';
   if(c==='tail'||c==='head'){const nn=t.find(v=>/^-?\d+$/.test(v));const n=nn?Math.abs(+nn):10;const L=x.split('\n');return (c==='tail'?L.slice(-n):L.slice(0,n)).join('\n')}return x}
  case 'grep':case 'egrep':{const fl=t.filter(x=>/^-[a-zA-Z]+$/.test(x)).join('');const rest=t.slice(1).filter(x=>!/^-[a-zA-Z]+$/.test(x));if(rest.length<2)return 'Usage: grep [OPTION]... PATTERNS [FILE]...';const p=rest[rest.length-1];const pat=rest.slice(0,-1).join(' ').replace(/^["']|["']$/g,'');const x=lxFile(d,p);if(x==null)return 'grep: '+p+': No such file or directory';
   const ic=fl.includes('i'),inv=fl.includes('v');let re;try{re=new RegExp(pat,ic?'i':'')}catch(e){re={test:l=>(ic?l.toLowerCase().includes(pat.toLowerCase()):l.includes(pat))}}const L=x.split('\n').map((l,i)=>[l,i+1]).filter(([l])=>re.test(l)!==inv);
   if(fl.includes('c'))return String(L.length);return L.map(([l,n])=>(fl.includes('n')?n+':':'')+l).join('\n')}
  case 'ifconfig':return lx1(d,'ip a');
  case 'ip':{if(t[1]==='-br'||t[1]==='-brief'||t[1]==='-c'){const q=t.slice(2);if(t[1]==='-c')return lx1(d,'ip '+q.join(' '));if(/^a/.test(q[0]||''))return 'lo               UNKNOWN        127.0.0.1/8 ::1/128\neth0             '+(f.shut?'DOWN           ':'UP             ')+(f.ip!=null?n2ip(f.ip)+'/'+mlen(f.mask):'');if(/^l/.test(q[0]||''))return 'lo               UNKNOWN        00:00:00:00:00:00 <LOOPBACK,UP,LOWER_UP>\neth0             '+(f.shut?'DOWN':'UP  ')+'           52:54:00:'+(d.id.length*7%90+10)+':ab:cd <BROADCAST,MULTICAST,UP,LOWER_UP>';return 'Usage: ip -br [ addr | link ]'}
   const s=t[1]||'';
   if(/^l(ink)?$/.test(s)&&(!t[2]||t[2]==='show'))return '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\n    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\n2: eth0: <BROADCAST,MULTICAST'+(f.shut?'':',UP,LOWER_UP')+'> mtu 1500 qdisc fq_codel state '+(f.shut?'DOWN':'UP')+' mode DEFAULT group default qlen 1000\n    link/ether 52:54:00:'+(d.id.length*7%90+10)+':ab:cd brd ff:ff:ff:ff:ff:ff';
   if(/^a(ddr(ess)?)?$/.test(s)&&(!t[2]||t[2]==='show'))return '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n    inet 127.0.0.1/8 scope host lo\n2: eth0: <BROADCAST,MULTICAST'+(f.shut?'':',UP,LOWER_UP')+'> mtu 1500 state '+(f.shut?'DOWN':'UP')+'\n    link/ether 52:54:00:'+(d.id.length*7%90+10)+':ab:cd'+(f.ip!=null?'\n    inet '+n2ip(f.ip)+'/'+mlen(f.mask)+' brd '+n2ip((f.ip|~f.mask)>>>0)+' scope global eth0':'');
   if(/^a(ddr(ess)?)?$/.test(s)&&(t[2]==='add'||t[2]==='del')){const [a,l]=(t[3]||'').split('/');const ip=ip2n(a);if(ip==null||!l)return 'Error: any valid prefix is expected rather than "'+(t[3]||'')+'".';if(t[2]==='del'){f.ip=null;f.mask=null;return''}if(f.ip!=null)return TL('RTNETLINK answers: File exists (əvvəlcə: ip addr del ')+n2ip(f.ip)+'/'+mlen(f.mask)+' dev eth0)';setIp(d,ip,lmask(+l));return''}
   if(s==='link'&&t[2]==='set'){if(t[4]==='up')f.shut=false;else if(t[4]==='down')f.shut=true;else return 'Usage: ip link set eth0 up|down';return''}
   if(/^r(oute)?$/.test(s)){if(!t[2]||t[2]==='show'){const L=[];if(d.gw!=null)L.push('default via '+n2ip(d.gw)+' dev eth0 proto static');if(f.ip!=null)L.push(n2ip(net(f.ip,f.mask))+'/'+mlen(f.mask)+' dev eth0 proto kernel scope link src '+n2ip(f.ip));return L.join('\n')}
    if((t[2]==='add'||t[2]==='replace')&&t[3]==='default'&&t[4]==='via'){const g=ip2n(t[5]);if(g==null)return 'Error: inet address is expected rather than "'+(t[5]||'')+'".';if(f.ip==null||!same(g,f.ip,f.mask))return 'Error: Nexthop has invalid gateway.';if(d.gw!=null&&t[2]==='add')return 'RTNETLINK answers: File exists';d.gw=g;return''}
    if(t[2]==='del'&&t[3]==='default'){d.gw=null;return''}return 'Usage: ip route [add|replace default via GW | del default]'}
   return 'Usage: ip [ addr | route | link ] ...'}
  case 'ping':{const a=t.filter(x=>!x.startsWith('-')&&!/^\d+$/.test(x)).slice(1)[0];const ip=ip2n(a);if(ip==null)return 'ping: '+(a||'')+': Name or service not known';const r=probe(d,ip);animProbe(r);
   if(r.ok)return 'PING '+a+' 56(84) bytes of data.\n'+range(1,4).map(i=>'64 bytes from '+a+': icmp_seq='+i+' ttl='+(64-Math.max(0,(r.fwd.hops||[]).length-1))+' time='+(Math.random()*2+.3).toFixed(2)+' ms').join('\n')+'\n--- '+a+' ping statistics ---\n4 packets transmitted, 4 received, 0% packet loss';
   return 'PING '+a+' 56(84) bytes of data.\n'+(r.acl?'From '+a+' icmp_seq=1 Packet filtered\n':'')+'--- '+a+' ping statistics ---\n4 packets transmitted, 0 received, 100% packet loss\n» '+r.why}
  case 'traceroute':{const ip=ip2n(t[1]);if(ip==null)return 'Usage: traceroute HOST';const r=probe(d,ip);animProbe(r);const L=['traceroute to '+t[1]+', 30 hops max'];(r.fwd.hops||[]).forEach((h,i)=>L.push(' '+(i+1)+'  '+n2ip(h.ip)+'  '+(Math.random()*3).toFixed(3)+' ms'));if(!r.ok)L.push(' '+((r.fwd.hops||[]).length+1)+'  * * *','» '+r.why);return L.join('\n')}
  case 'curl':case 'wget':return appCmd(d,'curl',t.filter(x=>!x.startsWith('-')).slice(1)[0],t.slice(1).join(' '));
  case 'ssh':return appCmd(d,'ssh',t[t.length-1]);
  case 'nmap':{const ip=ip2n(t[t.length-1]);if(ip==null)return 'Usage: nmap [Scan Type(s)] [Options] {target specification}';const pi=t.indexOf('-p');const want=pi>=0?String(t[pi+1]||'').split(',').map(Number).filter(Boolean):null;const VER={22:'OpenSSH 9.6p1 Ubuntu 3ubuntu13.5',23:'Linux telnetd',80:'nginx 1.24.0 (Ubuntu)',443:'nginx 1.24.0',3306:'MySQL 8.0.39-0ubuntu0.24.04.2'};const sv=t.includes('-sV')||t.includes('-A');
   const res=(want?want.map(p=>[p,{22:'ssh',23:'telnet',80:'http',443:'https',3306:'mysql',53:'domain',25:'smtp',3389:'ms-wbt-server'}[p]||'unknown']):[[22,'ssh'],[23,'telnet'],[80,'http'],[443,'https'],[3306,'mysql']]).map(([p,n])=>{const r=probe(d,ip,'tcp',p);return {p,n,st:r.ok?'open':r.refused?'closed':'filtered'}});const up=res.some(x=>x.st!=='filtered')||probe(d,ip).ok;
   return 'Starting Nmap 7.94 ( https://nmap.org )\nNmap scan report for '+t[t.length-1]+(up?'\nHost is up (0.00'+rnd(10,90)+'s latency).\nPORT     STATE    SERVICE'+(sv?'  VERSION':'')+'\n'+res.map(x=>pad(x.p+'/tcp',9)+pad(x.st,9)+(sv&&x.st==='open'?pad(x.n,9)+(VER[x.p]||''):x.n)).join('\n')+'\n\nNmap done: 1 IP address (1 host up) scanned in '+(rnd(12,80)/10)+' seconds':'\nNote: Host seems down. If it is really up, but blocking our ping probes, try -Pn')}
  /* the sim clock is the real clock (date, journal, certificates): unit start times are two hours before now */
  case 'systemctl':case 'service':{const tt=t.filter(x=>x!=='--now'),now=tt.length<t.length;let act=tt[1],sv=tt[2];if(c==='service'){sv=tt[1];act=tt[2]}
   if(c==='systemctl'&&/^list-unit/.test(act||''))return 'UNIT                       LOAD   ACTIVE   SUB     DESCRIPTION\n'+[['cron','Regular background program processing daemon',true],['rsyslog','System Logging Service',true],...Object.entries(d.svc).filter(([,v])=>!v.gone).map(([n,v])=>[n,v.desc,v.on?true:v.failed?null:false])].map(([n,ds,on])=>pad(n+'.service',27)+'loaded '+pad(on?'active':on===null?'failed':'inactive',9)+pad(on?'running':on===null?'failed':'dead',8)+ds).join('\n');
   if(c==='systemctl'&&act==='daemon-reload')return'';
   sv=(sv||'').replace('.service','');if(sv==='ssh')sv='sshd';const v=d.svc[sv];if(!act)return 'Usage: systemctl start|stop|restart|status|enable|disable|is-active|is-enabled SERVICE';
   if(!v||v.gone)return act==='status'?'Unit '+sv+'.service could not be found.':act==='is-active'?'inactive':'Failed to '+act+' '+sv+'.service: Unit '+sv+'.service not found.';
   const en=v.en!==false; /* read-only verbs never write state: a unit without an explicit setting is enabled */
   switch(act){
    case 'start':case 'restart':case 'reload':if(v.masked)return 'Failed to '+act+' '+sv+'.service: Unit '+sv+'.service is masked.';if(d.diskFull&&v.disk){v.on=false;v.failed=true;return 'Job for '+sv+'.service failed because the control process exited with error code.\nSee "systemctl status '+sv+'.service" and "journalctl -xeu '+sv+'.service" for details.'}v.failed=false;v.on=true;return'';
    case 'stop':v.on=false;return'';
    case 'enable':if(v.masked)return 'Failed to enable unit: Unit file /etc/systemd/system/'+sv+'.service is masked.';v.en=true;if(now&&!(d.diskFull&&v.disk)){v.on=true;v.failed=false}return 'Synchronizing state of '+sv+'.service with SysV service script with /usr/lib/systemd/systemd-sysv-install.\nExecuting: /usr/lib/systemd/systemd-sysv-install enable '+sv+'\nCreated symlink /etc/systemd/system/multi-user.target.wants/'+sv+'.service → /usr/lib/systemd/system/'+sv+'.service.';
    case 'disable':v.en=false;if(now)v.on=false;return 'Synchronizing state of '+sv+'.service with SysV service script with /usr/lib/systemd/systemd-sysv-install.\nExecuting: /usr/lib/systemd/systemd-sysv-install disable '+sv+'\nRemoved "/etc/systemd/system/multi-user.target.wants/'+sv+'.service".';
    case 'is-active':return v.on?'active':'inactive';
    case 'is-enabled':return v.masked?'masked':en?'enabled':'disabled';
    case 'mask':v.masked=true;v.en=false;if(now)v.on=false;return 'Created symlink /etc/systemd/system/'+sv+'.service → /dev/null.';
    case 'unmask':v.masked=false;return 'Removed "/etc/systemd/system/'+sv+'.service".';
    case 'status':return (v.on?'● ':'○ ')+sv+'.service - '+v.desc+'\n     Loaded: loaded (/usr/lib/systemd/system/'+sv+'.service; '+(en?'enabled':'disabled')+'; preset: enabled)\n     Active: '+(v.on?'active (running) since '+since2h(1)+' +04; 2h ago':v.failed?'failed (Result: exit-code) since '+since2h(3)+' +04; 2h ago':'inactive (dead)')+(v.failed&&!v.on?'\n    Process: 1187 '+diskFail(sv).proc+' (code=exited, status=1/FAILURE)\n\n'+diskFail(sv).log.map(x=>'Dec 15 06:00:03 '+d.name.toLowerCase()+' '+x).join('\n')+'\nDec 15 06:00:03 '+d.name.toLowerCase()+' systemd[1]: '+sv+'.service: Failed with result \'exit-code\'.':'')+(v.on?'\n   Main PID: '+(hashN(sv)%1200+800)+' ('+sv+')\n      Tasks: '+(hashN(sv)%9+1)+' (limit: 4557)\n     Memory: '+(hashN(sv)%90+5)+'.4M (peak: '+(hashN(sv)%90+9)+'.1M)\n        CPU: '+(hashN(sv)%900)+'ms\n     CGroup: /system.slice/'+sv+'.service\n             └─'+(hashN(sv)%1200+800)+' '+svcBin(sv):'');
   }
   return 'Unknown command verb '+act+'.'}
  case 'ss':case 'netstat':{const l=Object.entries(d.svc).filter(([,s])=>s.on);return 'State   Recv-Q  Send-Q   Local Address:Port   Peer Address:Port  Process\n'+l.map(([n,s])=>'LISTEN  0       511            0.0.0.0:'+pad(s.port,6)+'       0.0.0.0:*      users:(("'+n+'"))').join('\n')}
  case 'iptables':return ipt(d,t.slice(1));
  case 'ufw':return TL('ufw bu serverdə quraşdırılmayıb. iptables istifadə edin.');
  case 'nslookup':case 'dig':return ';; connection timed out; no servers could be reached';
  case 'exit':case 'logout':return TL('logout\n» Simulyatorda sessiya açıq qalır.');
 }
 return c+TL(': command not found  (help yazın)')}
function ipt(d,a){
 const has=x=>a.includes(x);
 if(!a.length)return "iptables v1.8.10 (nf_tables): no command specified\nTry `iptables -h' or 'iptables --help' for more information.";
 if(has('-S')||has('--list-rules'))return '-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT'+(d.ipt.length?'\n'+d.ipt.map(iptLine).join('\n'):'');
 if(has('-L')||has('--list')){const ln=has('--line-numbers'),vb=has('-v');const L=['Chain INPUT (policy ACCEPT'+(vb?' 0 packets, 0 bytes':'')+')',(ln?'num  ':'')+(vb?' pkts bytes ':'')+'target     prot opt source               destination'];
  d.ipt.forEach((r,i)=>L.push((ln?pad(i+1,5):'')+(vb?'    0     0 ':'')+pad(r.j,11)+pad(r.p||'all',5)+pad('--',4)+pad(r.s?n2ip(r.s.a)+(r.s.m===0xFFFFFFFF?'':'/'+mlen(r.s.m)):'0.0.0.0/0',21)+'0.0.0.0/0'+(r.port!=null?'            '+r.p+' dpt:'+r.port:'')));
  L.push('','Chain FORWARD (policy ACCEPT)',(ln?'num  ':'')+'target     prot opt source               destination','','Chain OUTPUT (policy ACCEPT)',(ln?'num  ':'')+'target     prot opt source               destination');return L.join('\n')}
 if(has('-F')||has('--flush')){d.ipt=[];d.iptSaved=false;return''}
 if(has('-P'))return TL('» Simulyatorda default policy ACCEPT-dir; bloklamaq üçün DROP qaydası əlavə edin.');
 if(has('-D')){const k=a.indexOf('-D');if(a[k+1]!=='INPUT')return TL('iptables: yalnız INPUT zənciri simulyasiya olunur');if(/^\d+$/.test(a[k+2]||'')){const n=+a[k+2];if(n>=1&&n<=d.ipt.length){d.ipt.splice(n-1,1);d.iptSaved=false;return''}return 'iptables: Index of deletion too big.'}
  const r=iptParse(d,a,k);if(typeof r==='string')return r;const idx=d.ipt.findIndex(x=>iptLine(x)===iptLine(r));if(idx<0)return 'iptables: Bad rule (does a matching rule exist in that chain?).';d.ipt.splice(idx,1);d.iptSaved=false;return''}
 const ap=has('-A'),ins=has('-I');if(!ap&&!ins)return TL('iptables: unknown option. Nümunə: iptables -A INPUT -s 1.2.3.4 -j DROP');
 const k=a.indexOf(ap?'-A':'-I');if(a[k+1]!=='INPUT')return TL('iptables: yalnız INPUT zənciri simulyasiya olunur');
 const r=iptParse(d,a,k);if(typeof r==='string')return r;
 d.iptSaved=false;if(ins){const pos=/^\d+$/.test(a[k+2]||'')?Math.min(+a[k+2],d.ipt.length+1):1;d.ipt.splice(pos-1,0,r)}else d.ipt.push(r);return''}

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
function print(d,text,cls){if(text==null||text==='')return;if(M&&M.outs)evRec(text,cls,d);String(text).split('\n').forEach(l=>d.log.push([cls||(l.startsWith('»')?'sim':/^%[A-Z]+-\d-/.test(l)?'sl':l.startsWith('%')?'er':'o'),l]));if(d.log.length>600)d.log.splice(0,d.log.length-600)}
function PR(d){return d===JMP?'netadmin@noc-jump01:~$ ':d.type==='cloud'?'':prompt(d)}
function renderTerm(){const d=CD();if(!d)return;out.innerHTML=d.log.map(([c,l])=>'<div class="'+c+'">'+(esc(l)||' ')+'</div>').join('');out.scrollTop=out.scrollHeight;$('#prompt').textContent=AUTH?authPrompt():PR(d);cmd.type=AUTH&&AUTH.stage==='pw'?'password':'text';$('#devSel').value=cur;renderQk()}
function renderQk(){const d=CD();let q;
 if(AUTH)q=[];else if(d===JMP){q=['inventory','help'];Object.values(W.devs).filter(x=>gated(x)&&!x.sess).slice(0,3).forEach(x=>q.push(x.mg!=null?'ssh '+n2ip(x.mg):'console '+x.name))}
 else if(d.type==='pc')q=['ip dhcp','show ip','ping ','help'];else if(d.os==='win')q=['Get-Service','Get-LocalUser','Get-NetIPAddress','Get-Help'];else if(isLx(d))q=d.type==='server'&&!d.root?['ip a','ss -tlnp','sudo -i','exit']:['ip a','ip route','ss -tlnp','help'];else if(d.type==='cloud')q=[];
 else{const m=d.cli.mode;q=m==='user'?['enable','show ip interface brief']:m==='priv'?['configure terminal','show ip interface brief','show interfaces status','show running-config','show ip route','write memory']:['exit','end','do show ip interface brief']}
 $('#qk').innerHTML=q.map(x=>'<button data-q="'+esc(x)+'">'+esc(x.trim())+'</button>').join('')}
function run(line){
 const d=CD();if(!d)return;sfx('key');
 if(AUTH){authInput(line);changed();renderTerm();return}
 print(d,PR(d)+line,'in');if(!(gated(d)&&!d.sess))crLog(d,line);if(M&&line.trim())M.cmds=(M.cmds||0)+1;if(line.trim()){if(!d.hist)d.hist=[];d.hist.push(line);if(d.hist.length>100)d.hist.shift();d.hi=d.hist.length;d.draft=''}
 let r;const L=line.trim();
 if(d===JMP)r=jumpExec(line);
 else if(d.type==='cloud')r=TL('% ISP avadanlığına girişiniz yoxdur — bu cihaz provayderə məxsusdur.');
 else if(gated(d)&&!d.sess)r=TL('» Bu cihazla sessiya yoxdur. Jump host-dan qoşulun.');
 else if(isH(d)){
  if(d.type==='server'&&/^(exit|logout)$/.test(L)){if(d.root){d.root=false;d.cwd=null;r='logout'}else{closeSess(d);return}}
  else if(d.type==='server'&&d.lxu&&!d.root){
   if(/^sudo\s+(-i|-s|su)\b/.test(L)||/^su\s*(-|root)?$/.test(L)){if(d.sudoOk){d.root=true;d.cwd=null;r=''}else{AUTH={kind:'sudo',d,stage:'pw',tries:0,root:true};renderTerm();return}}
   else if(/^sudo\s+/.test(L)){if(d.sudoOk)r=hostExec(d,L);else{AUTH={kind:'sudo',d,stage:'pw',tries:0,cmd:L};renderTerm();return}}
   else r=needRoot(L)||hostExec(d,line)}
  else r=hostExec(d,line)}
 else if(/\?$/.test(line.trimEnd())&&isIOS(d)){r=ctxHelp(d,line.trimEnd().slice(0,-1));if(r==null){const cp=caretFor(d,line.trimEnd().slice(0,-1),PR(d).length);r=(cp?cp+'\n':'')+INV}}
 else if(d.sess&&gated(d)&&['user','priv'].includes(d.cli.mode)&&/^(exit|logout|quit)$/i.test(L)){closeSess(d);return}
 else{const before=d.cli.mode,pl=PR(d).length;const rc0=M&&M.clog&&isCfg(before)?runcfg(d):null;r=ios(d,line);if(M&&M.clog&&M.clog.length){const e=M.clog[M.clog.length-1];if(e.dev===d.id){if(rc0!=null&&e.k==='cfg'&&runcfg(d)===rc0)e.k='cmd';
   if(e.k==='show'){const w=e.line.replace(/^do\s+/i,'').split(/\s+/).slice(1);if(/^%\s*(Invalid|Incomplete|Ambiguous)/m.test(String(r||'')))e.k='cmd';else{e.kw=KW(w[0]||'',SHOWKW)||'';e.kw2=(w[1]||'').toLowerCase()}}}}if(isCfg(before)&&!/^\s*(do|end|exit)\b/i.test(line))d.saved=false;
  if(typeof r==='string'&&(r===INV||r.startsWith(INV+'\n'))&&d.cli.mode===before){const cp=caretFor(d,line,pl);if(cp)r=cp+'\n'+r}}
 if(isH(d)&&/^(ip|systemctl|service|iptables)/.test(L.replace(/^sudo\s+/,''))&&!/^ip\s+(a|r|route|addr)?\s*$/.test(L))d.saved=false;
 EVC=evCmd(line);if(r==='\x00clear')d.log=[];else print(d,r);EVC=null;
 changed();renderTerm()}
function hsrpTick(){for(const d of Object.values(W.devs)){if(d.type!=='router')continue;for(const n in d.ifs){const H0=d.ifs[n].hsrp;if(H0)for(const g in H0)hsrpActive(d,n,+g)}}}
function changed(){W.ver++;hsrpTick();renderMap();if(view==='gui')renderGui();check()}
const isIOS=d=>!!d&&d!==JMP&&['router','fw','switch'].includes(d.type)&&!!d.cli&&!AUTH&&(!gated(d)||!!d.sess);
function histMove(dir){const d=CD();if(!d||AUTH)return;const H=d.hist||[];if(!H.length)return;if(d.hi==null||d.hi>H.length)d.hi=H.length;if(d.hi===H.length&&dir<0)d.draft=cmd.value;
 d.hi=Math.max(0,Math.min(H.length,d.hi+dir));cmd.value=d.hi===H.length?(d.draft||''):H[d.hi];const n=cmd.value.length;requestAnimationFrame(()=>cmd.setSelectionRange(n,n))}
function qHelp(){const d=CD();if(!d)return;const v=cmd.value;print(d,PR(d)+v+'?','in');let r=ctxHelp(d,v);if(r==null){const cp=caretFor(d,v,PR(d).length);r=(cp?cp+'\n':'')+INV}print(d,r,/^\s*\^|^%/.test(r)?'er':'o');renderTerm();cmd.value=v;cmd.focus()}
function ctrlC(){const d=CD();if(!d)return;if(AUTH){const h=AUTH.kind==='sudo'||AUTH.kind==='enable'?AUTH.d:JMP;print(h,authPrompt()+'^C','in');AUTH=null;cmd.value='';renderTerm();return}
 print(d,PR(d)+cmd.value+'^C','in');cmd.value='';if(isIOS(d)&&isCfg(d.cli.mode)){d.cli.mode='priv';d.cli.ctx=null}renderTerm()}
function ctrlZ(){const d=CD();if(!d||AUTH)return;if(!isIOS(d)){print(d,PR(d)+cmd.value+'^Z','in');cmd.value='';renderTerm();return}
 const v=cmd.value;cmd.value='';if(v.trim())run(v);if(isCfg(d.cli.mode)){print(d,PR(d)+'^Z','in');d.cli.mode='priv';d.cli.ctx=null;print(d,cfgMsg(d))}renderTerm()}
cmd.addEventListener('keydown',e=>{const d=CD();if(!d)return;const k=e.key,ctl=e.ctrlKey&&!e.altKey&&!e.metaKey;
 if(k==='Enter'){e.preventDefault();const v=cmd.value;cmd.value='';run(v);return}
 if(k==='?'&&isIOS(d)){e.preventDefault();qHelp();return}
 if(k==='ArrowUp'||(ctl&&k.toLowerCase()==='p')){e.preventDefault();histMove(-1);return}
 if(k==='ArrowDown'||(ctl&&k.toLowerCase()==='n')){e.preventDefault();histMove(1);return}
 if(k==='Tab'){e.preventDefault();tabComplete();return}
 if(!ctl)return;const c=k.toLowerCase();const p=cmd.selectionStart;
 if(c==='c'){if(cmd.selectionStart!==cmd.selectionEnd)return;e.preventDefault();ctrlC();return}
 if(c==='z'){e.preventDefault();ctrlZ();return}
 if(c==='a'){e.preventDefault();cmd.setSelectionRange(0,0);return}
 if(c==='e'){e.preventDefault();const n=cmd.value.length;cmd.setSelectionRange(n,n);return}
 if(c==='u'){e.preventDefault();cmd.value=cmd.value.slice(p);cmd.setSelectionRange(0,0);return}
 if(c==='k'){e.preventDefault();cmd.value=cmd.value.slice(0,p);return}
 if(c==='b'){e.preventDefault();const q=Math.max(0,p-1);cmd.setSelectionRange(q,q);return}
 if(c==='f'){e.preventDefault();const q=Math.min(cmd.value.length,p+1);cmd.setSelectionRange(q,q);return}
 if(c==='w'){e.preventDefault();const L=cmd.value.slice(0,p).replace(/\S+\s*$/,'');cmd.value=L+cmd.value.slice(p);cmd.setSelectionRange(L.length,L.length);return}
 if(c==='l'){e.preventDefault();if(!isIOS(d)){d.log=[];renderTerm()}return}
 if(c==='d'){if(!cmd.value&&d!==JMP&&isLx(d)&&d.type==='server'){e.preventDefault();run('exit')}return}});
cmd.addEventListener('input',()=>{const d=CD();if(isIOS(d)&&cmd.value.endsWith('?')){cmd.value=cmd.value.slice(0,-1);qHelp()}});
const LXCMDS=['apt','cat','cd','certbot','clear','curl','date','df','docker','du','echo','find','exit','git','glab','kubectl','nginx','openssl','sed','vi','free','grep','head','help','history','hostname','id','ip','iptables','iptables-save','journalctl','last','less','ls','man','nc','netfilter-persistent','nmap','nslookup','ping','ps','pwd','rm','service','ss','ssh','sudo','systemctl','tail','telnet','top','traceroute','truncate','uname','uptime','w','wget','whoami'];
function tabComplete(){const d=CD();if(!d||AUTH)return;const v=cmd.value;
 if(isIOS(d)){const r=iosTab(d,v);if(r!=null)cmd.value=r;else sfx('bad');return}
 const parts=v.split(' ');const last=parts[parts.length-1];const first=parts.length===1;let cands=[];
 if(d===JMP)cands=first?['cat','clear','console','help','hostname','inventory','ls','nslookup','ping','ssh','whoami']:Object.values(W.devs).filter(gated).flatMap(x=>[x.name,x.mg!=null?n2ip(x.mg):null]).filter(Boolean).concat(['inventory.txt']);
 else if(isLx(d)){if(first)cands=LXCMDS;else{const di=last.lastIndexOf('/');const dir=di>=0?last.slice(0,di+1):'';const l=lxLs(d,dir||'.')||[];cands=l.map(x=>dir+x).concat(Object.keys(d.svc),['INPUT','ACCEPT','DROP','REJECT','status','start','stop','restart','enable','disable','--dport','--line-numbers','tcp','udp','icmp'])}}
 else cands=first?['clear','curl','help','ip','ping','show','ssh','trace']:['dhcp','ip'];
 const m=[...new Set(cands)].filter(w=>w.toLowerCase().startsWith(last.toLowerCase()));if(!m.length){sfx('bad');return}
 const set=x=>{parts[parts.length-1]=x;cmd.value=parts.join(' ')};
 if(m.length===1){set(m[0]+(m[0].endsWith('/')?'':' '));return}
 let lcp=m[0];m.forEach(w=>{while(!w.toLowerCase().startsWith(lcp.toLowerCase()))lcp=lcp.slice(0,-1)});
 if(lcp.length>last.length){set(lcp);return}
 print(d,PR(d)+v,'in');print(d,m.join('  '),'o');renderTerm();cmd.value=v}
$('#kbar').addEventListener('mousedown',e=>e.preventDefault());
$('#kbar').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const k=b.dataset.k,d=CD();
 if(k==='tab')tabComplete();else if(k==='?'){if(isIOS(d))qHelp();else cmd.value+='?'}else if(k==='up')histMove(-1);else if(k==='down')histMove(1);else if(k==='c')ctrlC();else if(k==='z')ctrlZ();cmd.focus({preventScroll:true})});
$('#qk').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const q=b.dataset.q;if(q.endsWith(' ')){cmd.value=q;cmd.focus()}else{run(q);cmd.focus()}});
out.addEventListener('click',()=>{if(!getSelection().toString())cmd.focus()});

/* ---------- GUI (web management) ---------- */
function gcfg(d,cmds,note){if(M&&M.clog)M.clog.push({t:++crSeq,dev:d.id,k:'cfg',line:'GUI'});const c=Object.assign({},d.cli);d.cli={mode:'conf',ctx:null};const errs=[];for(const x of cmds){const r=ios(d,x);if(isErr(r))errs.push(x+'  →  '+r)}d.cli=c;d.saved=false;
 print(d,'» GUI '+(note||TL('dəyişiklik'))+' — ekvivalent CLI:','sim');cmds.forEach(x=>print(d,'   '+x,'sys'));errs.forEach(x=>print(d,'% '+x,'er'));if(errs.length)toast(TL('Xəta: ')+errs[0],'bad');changed()}
const typOf=(t,app)=>app==='waf'?'WAF':app==='nac'?'NAC (RADIUS)':app==='win'?'Windows Server':TYP[t];
const opt=(v,l,s)=>'<option value="'+esc(v)+'"'+(s?' selected':'')+'>'+esc(l)+'</option>';
function cidr(s){s=String(s||'').trim().toLowerCase();if(!s||s==='any')return 'any';const [a,l]=s.split('/');const ip=ip2n(a);if(ip==null)return null;if(!l||+l===32)return 'host '+a;const m=lmask(+l);return n2ip(net(ip,m))+' '+n2ip((~m)>>>0)}
/* ---------- security appliances with a web panel: WAF and NAC ---------- */
/* d.ac = candidate config (edited in the GUI), d.ad = deployed config (what is live), d.adirty = undeployed changes */
const WAFR={sqli:['942100','SQL Injection'],xss:['941100','Cross-Site Scripting (XSS)'],lfi:['930100','Path Traversal / LFI'],rce:['932100','Remote Command Execution'],bot:['913100','Scanner / bad bot']};
function wafVerdict(c,r){if(!c||c.mode!=='block')return {ok:true,why:c&&r.kind!=='ok'?'detect':''};
 if(r.kind==='brute'){const on=c.rate&&c.rate.on&&r.path.startsWith(c.rate.path||'/__');return on&&r.n>(c.rate.limit||1e9)?{ok:false,why:'RATE '+c.rate.path}:{ok:true,why:''}}
 if(WAFR[r.kind]&&c.rules[r.kind]&&!(c.exc||[]).some(x=>x.rule===r.kind&&r.path.startsWith(x.path)))return {ok:false,why:WAFR[r.kind][0]};
 return {ok:true,why:WAFR[r.kind]&&c.rules[r.kind]?'exception':''}}
function wafGui(d){const c=d.ac,on=(k)=>c.rules[k];
 let h='<div class="gh waf"><b>WAF Manager</b><span>'+esc(d.name)+' · '+(d.adirty?TL('<em>tətbiq olunmamış dəyişikliklər</em>'):TL('siyasət tətbiq olunub'))+TL('</span><button class="gb" data-a="xdeploy">Tətbiq et (Deploy)</button></div>');
 h+=TL('<h4>Rejim</h4><p class="gp">')+'<select data-a="xmode">'+opt('detect',TL('Detection only (yalnız qeyd et)'),c.mode==='detect')+opt('block',TL('Prevention (blokla)'),c.mode==='block')+'</select></p>';
 h+=TL('<h4>Qayda qrupları (OWASP CRS)</h4><table class="gt"><tr><th>ID</th><th>Qrup</th><th>Vəziyyət</th></tr>')+Object.entries(WAFR).map(([k,v])=>'<tr><td>'+v[0]+'</td><td>'+esc(v[1])+'</td><td><button class="sw '+(on(k)?'on':'off')+'" data-a="xrule" data-k="'+k+'">'+(on(k)?TL('aktiv'):TL('söndürülüb'))+'</button></td></tr>').join('')+'</table>';
 h+=TL('<h4>Sorğu limiti (rate limiting)</h4><table class="gt"><tr><th>Yol</th><th>Limit / dəq / IP</th><th>Vəziyyət</th></tr>')+'<tr><td><input data-a="xrpath" value="'+esc(c.rate.path||'')+'" placeholder="/login" size="14"></td><td><input data-a="xrlim" value="'+(c.rate.limit||'')+'" placeholder="10" size="5" inputmode="numeric"></td><td><button class="sw '+(c.rate.on?'on':'off')+'" data-a="xrate">'+(c.rate.on?TL('aktiv'):TL('söndürülüb'))+'</button></td></tr></table>';
 h+=TL('<h4>İstisnalar (exclusions)</h4><table class="gt"><tr><th>Yol (prefix)</th><th>Qayda qrupu</th><th></th></tr>')+(c.exc||[]).map((x,i)=>'<tr><td><code>'+esc(x.path)+'</code></td><td>'+WAFR[x.rule][0]+' '+esc(WAFR[x.rule][1])+'</td><td><button class="gx" data-a="xdelexc" data-r="'+i+TL('">Sil</button></td></tr>')).join('')+
  '<tr class="nr"><td><input id="xepath" placeholder="/admin/editor" size="16"></td><td><select id="xerule">'+Object.entries(WAFR).map(([k,v])=>opt(k,v[0]+' '+v[1])).join('')+TL('</select></td><td><button class="gb" data-a="xaddexc">Əlavə et</button></td></tr></table>');
 const L=d.reqs||[];h+=TL('<h4>Sorğu jurnalı (canlı siyasətlə)</h4><table class="gt"><tr><th>Mənbə</th><th>Sorğu</th><th>Nəticə</th></tr>')+L.map(r=>{const v=wafVerdict(d.ad,r);return '<tr><td>'+esc(r.ip)+(r.n>1?' ×'+r.n:'')+'</td><td><code>'+esc(r.m+' '+r.path+(r.q?'?'+r.q:''))+'</code>'+(r.body?'<br><small>'+esc(r.body)+'</small>':'')+'</td><td><span class="pill '+(v.ok?'permit':'deny')+'">'+(v.ok?(v.why==='detect'?'200 · LOG':'200'):'403 · '+esc(v.why))+'</span></td></tr>'}).join('')+'</table>';
 return h}
const NACV={CORP:'VLAN 10 CORP',VOICE:'VLAN 20 VOICE',PRINTER:'VLAN 30 PRINTER',GUEST:'VLAN 40 GUEST',QUAR:'VLAN 99 QUARANTINE',DENY:'Access-Reject'};
const NACP={any:'any',laptop:'Corporate laptop',phone:'Cisco IP Phone',printer:'Printer',iot:'IoT / unknown',byod:'Personal device'};
function nacMatch(r,e){return (r.m==='any'||r.m===e.m)&&(r.g==='any'||r.g===e.g)&&(r.pr==='any'||r.pr===e.pr)&&(r.ps==='any'||r.ps===e.ps)}
function nacResult(c,e){if(!c)return 'DENY';if(e.m==='dot1x'&&e.cert!=='valid')return 'DENY';const r=c.rules.find(x=>nacMatch(x,e));return r?r.res:c.def}
function nacGui(d){const c=d.ac;const sel=(id,list,cur)=>'<select id="'+id+'">'+list.map(([v,t])=>opt(v,t,v===cur)).join('')+'</select>';
 const M=[['any','any'],['dot1x','802.1X'],['mab','MAB']],G=[['any','any'],['Domain Computers','Domain Computers'],['Employees','Employees'],['Contractors','Contractors']],PR=Object.entries(NACP),PS=[['any','any'],['compliant','Compliant'],['noncompliant','NonCompliant']],RS=Object.entries(NACV);
 let h='<div class="gh nac"><b>NAC Policy Manager</b><span>'+esc(d.name)+' · '+(d.adirty?TL('<em>tətbiq olunmamış dəyişikliklər</em>'):TL('siyasət tətbiq olunub'))+TL('</span><button class="gb" data-a="xdeploy">Tətbiq et (Deploy)</button></div>');
 h+=TL('<h4>Avtorizasiya siyasəti (yuxarıdan aşağı, ilk uyğunluq)</h4><table class="gt"><tr><th>#</th><th>Ad</th><th>Metod</th><th>Qrup</th><th>Profil</th><th>Posture</th><th>Nəticə</th><th></th></tr>')+
  c.rules.map((r,i)=>'<tr><td>'+(i+1)+'</td><td>'+esc(r.n)+'</td><td>'+(r.m==='dot1x'?'802.1X':r.m==='mab'?'MAB':'any')+'</td><td>'+esc(r.g)+'</td><td>'+esc(NACP[r.pr])+'</td><td>'+esc(r.ps)+'</td><td><span class="pill '+(r.res==='DENY'||r.res==='QUAR'?'deny':'permit')+'">'+NACV[r.res]+'</span></td><td><button class="gx" data-a="xnup" data-r="'+i+'">↑</button> <button class="gx" data-a="xndel" data-r="'+i+TL('">Sil</button></td></tr>')).join('')+
  '<tr class="nr"><td>+</td><td><input id="xnn" placeholder="'+TL('Qayda adı')+'" size="10"></td><td>'+sel('xnm',M,'any')+'</td><td>'+sel('xng',G,'any')+'</td><td>'+sel('xnp',PR,'any')+'</td><td>'+sel('xns',PS,'any')+'</td><td>'+sel('xnr',RS,'CORP')+TL('</td><td><button class="gb" data-a="xnadd">Əlavə et</button></td></tr></table>')+
  TL('<p class="gp">Heç bir qayda uyğun gəlməsə (default): ')+'<select data-a="xndef">'+RS.map(([v,t])=>opt(v,t,v===c.def)).join('')+TL('</select> · 802.1X üçün etibarlı sertifikat tələb olunur.</p>');
 const E=d.eps||[];h+=TL('<h4>Endpoint-lər (canlı siyasətlə)</h4><table class="gt"><tr><th>Cihaz</th><th>MAC</th><th>Metod</th><th>Qrup / profil</th><th>Posture</th><th>Nəticə</th></tr>')+E.map(e=>{const r=nacResult(d.ad,e);return '<tr><td><b>'+esc(e.name)+'</b></td><td><code>'+e.mac+'</code></td><td>'+(e.m==='dot1x'?'802.1X'+(e.cert!=='valid'?' ('+TL('sertifikat: ')+e.cert+')':''):'MAB')+'</td><td>'+esc(e.g)+' · '+esc(NACP[e.pr])+'</td><td>'+esc(e.ps)+'</td><td><span class="pill '+(r==='DENY'||r==='QUAR'?'deny':'permit')+'">'+NACV[r]+'</span></td></tr>'}).join('')+'</table>';
 return h}
function appEvt(d,el,e){const a=el.dataset.a,c=d.ac;const val=x=>(document.getElementById(x)||{}).value||'';let ch=true;
 if(a==='xdeploy'){if(e.type!=='click')return;d.ad=JSON.parse(JSON.stringify(c));d.adirty=false;d.saved=true;audit(d.name+TL(': siyasət tətbiq edildi (deploy)'));toast(d.name+TL(': siyasət tətbiq edildi'));sfx('ok');renderGui();check();return}
 if(e.type==='click'&&el.tagName!=='BUTTON')return;if(e.type==='change'&&el.tagName==='BUTTON')return;
 if(a==='xmode')c.mode=el.value;
 else if(a==='xrule')c.rules[el.dataset.k]=!c.rules[el.dataset.k];
 else if(a==='xrate')c.rate.on=!c.rate.on;
 else if(a==='xrpath')c.rate.path=el.value.trim();
 else if(a==='xrlim')c.rate.limit=Math.max(1,parseInt(el.value,10)||0)||null;
 else if(a==='xaddexc'){const p=val('xepath').trim();if(!p.startsWith('/')){toast(TL('Yol "/" ilə başlamalıdır'),'bad');return}c.exc=(c.exc||[]).concat([{path:p,rule:val('xerule')}])}
 else if(a==='xdelexc')c.exc.splice(+el.dataset.r,1);
 else if(a==='xnadd'){c.rules.push({n:val('xnn').trim()||('Rule-'+(c.rules.length+1)),m:val('xnm'),g:val('xng'),pr:val('xnp'),ps:val('xns'),res:val('xnr')})}
 else if(a==='xnup'){const i=+el.dataset.r;if(i>0){const t=c.rules[i];c.rules[i]=c.rules[i-1];c.rules[i-1]=t}}
 else if(a==='xndel')c.rules.splice(+el.dataset.r,1);
 else if(a==='xndef')c.def=el.value;
 else ch=false;
 if(ch){d.adirty=true;d.saved=false;audit(d.name+': '+a.slice(1));renderGui()}}
function renderGui(){
 const g=$('#gui'),d=CD();if(!d)return;
 if(d===JMP){g.innerHTML=TL('<div class="gnone"><h3>noc-jump01</h3><p>Jump host-un veb paneli yoxdur. Xəritədə cihaz seçin.</p></div>');return}
 if(gated(d)&&!d.sess){g.innerHTML=guiLogin(d);return}
 if(d.type==='cloud'||d.type==='pc'){g.innerHTML='<div class="gnone"><h3>'+esc(d.name)+TL('</h3><p>Bu cihazın veb idarəetmə paneli yoxdur. ')+(d.type==='pc'?TL('PC-ni Terminal ilə konfiqurasiya edin.'):TL('Provayder avadanlığıdır.'))+'</p></div>';return}
 if(d.app){g.innerHTML=d.app==='waf'?wafGui(d):nacGui(d);return}
 if(d.os==='win'){g.innerHTML=window.winGui(d);return}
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
 if(d.app&&a[0]==='x'){appEvt(d,el,e);return}
 if(d.os==='win'&&a[0]==='w'){window.winEvt(d,el,e);return}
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
   (isR(d)&&Object.values(d.pools||{}).some(p=>p.net!=null)?'<g transform="translate('+(w/2-40)+','+(h/2-24)+')"><rect width="48" height="20" rx="10" fill="#14324a" stroke="#7fe3f0" stroke-width="1.5"/><text x="24" y="14.5" text-anchor="middle" font-family="JetBrains Mono,monospace" font-size="11" font-weight="700" fill="#7fe3f0">DHCP</text><title>'+esc(TL('DHCP server: ')+Object.values(d.pools).filter(p=>p.net!=null).map(p=>p.name+' '+n2ip(p.net)+'/'+mlen(p.m)).join(', '))+'</title></g>':'')+
   (isR(d)&&Object.values(d.ifs).some(f=>f.helper!=null)?'<g transform="translate('+(w/2-40)+','+(h/2-2)+')"><rect width="48" height="20" rx="10" fill="#14324a" stroke="#ffd36b" stroke-width="1.5"/><text x="24" y="14.5" text-anchor="middle" font-family="JetBrains Mono,monospace" font-size="10" font-weight="700" fill="#ffd36b">RELAY</text><title>'+esc(TL('DHCP relay (ip helper-address)'))+'</title></g>':'')+
   (!d.saved&&!isH(d)&&d.type!=='cloud'?'<circle cx="'+(w/2-2)+'" cy="'+(-h/2+4)+TL('" r="6" fill="#ffd36b"><title>Saxlanılmamış konfiqurasiya</title></circle>'):'')+
   '</g>')}
 svg.innerHTML=DEFS+'<rect width="1000" height="600" fill="url(#grid)"/><g>'+L.join('')+'</g><g>'+D.join('')+'</g><g id="pk"></g>';
}
svg.addEventListener('click',e=>{const g=e.target.closest('.dev');if(g)select(g.dataset.id)});
svg.addEventListener('keydown',e=>{if(e.key==='Enter'){const g=e.target.closest('.dev');if(g)select(g.dataset.id)}});
function select(id){const d=id==='JUMP'?JMP:W.devs[id];sfx('click');
 if(d!==JMP&&gated(d)&&!d.sess&&view!=='gui'){cur='JUMP';if(!AUTH)cmd.value=d.mg!=null?'ssh '+n2ip(d.mg):'console '+d.name;toast(d.name+TL(': əvvəlcə jump host-dan qoşulun'),'gold')}else cur=id;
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
  const k=Math.floor(t),u=t-k;if(!a.pts[k]||!a.pts[k+1]){anims.splice(i,1);continue}/* the map changed under a running animation (new ticket) */const [x1,y1]=a.pts[k],[x2,y2]=a.pts[k+1];const x=x1+(x2-x1)*u,y=y1+(y2-y1)*u;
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
/* career per profession: eight positions. A position opens step by step: enough XP and enough tickets
   solved at the position before it. The position you hold is your title and opens its harder tasks. */
const CAREER={
 netops:{r:['Junior NOC Operator','NOC Operator','Junior Network Engineer','Network Engineer','Senior Network Engineer','Lead Network Engineer','Network Architect','Head of Network Infrastructure']},
 secops:{r:['Junior SOC Analyst','SOC Analyst · Tier 1','SOC Analyst · Tier 2','Incident Responder','Senior Security Engineer','Threat Hunting Lead','Security Architect','CISO']},
 sysadmin:{r:['IT Helpdesk Specialist','Junior System Administrator','System Administrator','Senior System Administrator','Infrastructure Engineer','Lead Infrastructure Engineer','Infrastructure Architect','Head of IT Operations']},
 developer:{r:['Junior Developer','Developer','Backend Developer','Senior Developer','Automation / DevOps Engineer','Lead Developer','Software Architect','CTO']},
 devops:{r:['Junior DevOps Engineer','DevOps Engineer','Site Reliability Engineer','Senior DevOps Engineer','Platform Engineer','Lead SRE','Platform Architect','Head of Platform Engineering']}};
let TSPLIT=null;
/* xp: XP needed; need: tickets solved at the position before; mult: XP multiplier (kept small so XP grows slowly) */
const TIERS=[{l:1,n:'',xp:0,need:0,hints:3,sla:0,mult:1},{l:2,n:'',xp:250,need:3,hints:3,sla:30,mult:1.1},{l:3,n:'',xp:650,need:3,hints:2,sla:30,mult:1.2},{l:4,n:'',xp:1200,need:4,hints:2,sla:25,mult:1.3},
 {l:5,n:'',xp:2000,need:4,hints:1,sla:25,mult:1.4},{l:6,n:'',xp:3000,need:5,hints:1,sla:20,mult:1.5},{l:7,n:'',xp:4300,need:5,hints:0,sla:20,mult:1.6},{l:8,n:'',xp:6000,need:6,hints:0,sla:15,mult:1.8}];
function setCareer(tr){const c=CAREER[tr]||CAREER.netops;TIERS.forEach((t,i)=>t.n='L'+(i+1)+' · '+c.r[i]);TSPLIT=null}
setCareer('netops');
const DIFN=['','Asan','Orta','Çətin','Çox çətin','Ekspert'];
const difOf=m=>m.gen&&GEN.FAM[m.gen.fam]?GEN.FAM[m.gen.fam].dif:Math.min(5,(m.lv||1)+(m.k==='soc'?1:0));
const difHtml=m=>{const n=difOf(m);return '<span class="dif d'+n+'" title="'+TL('Çətinlik')+'">'+'●'.repeat(n)+'<i>'+'●'.repeat(5-n)+'</i> '+TL(DIFN[n])+'</span>'};
/* each task level (1-4) is split in two positions by difficulty, so the eight positions all get tasks */
const tierKey=m=>m.gen?'f:'+m.gen.fam:'m:'+m.id;
function buildSplit(){const it=[];MS.forEach(m=>{if(!m.gen)it.push({k:'m:'+m.id,lv:m.lv||1,d:difOf(m)})});Object.keys(GEN.FAM).filter(famOk).forEach(f=>it.push({k:'f:'+f,lv:GEN.FAM[f].lv||1,d:GEN.FAM[f].dif||1}));
 TSPLIT={_n:MS.filter(m=>!m.gen).length,_t:myTrack()};for(let lv=1;lv<=4;lv++){const g=it.filter(x=>Math.min(4,Math.max(1,x.lv))===lv).sort((a,b)=>a.d-b.d);const h=Math.ceil(g.length/2);g.forEach((x,i)=>TSPLIT[x.k]=2*lv-1+(i<h?0:1))}}
const tierNum=k=>{if(!TSPLIT||TSPLIT._t!==myTrack()||TSPLIT._n!==MS.filter(m=>!m.gen).length)buildSplit();return TSPLIT[k]||1};
const tierOf=m=>TIERS[tierNum(tierKey(m))-1];
const famTier=f=>tierNum('f:'+f);
/* P1: rank by breadth, not grind. A position opens when at least half of the previous position's distinct tasks (story
   missions and live families of this track) have been solved at 2 stars or more; solving one family many times counts once.
   P1-2 (CIO): never fewer than 2 tasks: need = max(2, ceil(0.5 x tasks of the previous position)). A thin position (under 2
   tasks) is pooled: all of its tasks solved, and 2 distinct tasks solved across it and the lower positions of the track
   (capped at how many exist), so every position stays reachable.
   XP stays for the leaderboard. P.hold keeps the position a player already held under the old XP rule (no demotion). */
const BREADTH=.5;
const tierKeys=l=>{tierNum('m:');return Object.keys(TSPLIT).filter(k=>k[1]===':'&&TSPLIT[k]===l&&(k[0]==='m'?MS.some(m=>!m.gen&&'m:'+m.id===k):famOk(k.slice(2))))};
function bestOf(k){if(k[0]==='m')return P.stars[k.slice(2)]||0;const f=k.slice(2),o=(P.fs||{})[f];let b=(P.fb||{})[f]||0;if(o&&o.n&&o.st/o.n>=2)b=Math.max(b,2);MS.forEach(m=>{if(m.gen&&m.gen.fam===f)b=Math.max(b,P.stars[m.id]||0)});return b}
const tierSolved=l=>tierKeys(l).filter(k=>bestOf(k)>=2).length;
const MINREQ=2;
/* what opening position l asks: need/have (distinct tasks >=2 stars), pool = counted with the lower positions */
const tierReq=l=>{if(l<2)return{need:0,have:0,pool:false};const K=tierKeys(l-1),sv=K.filter(k=>bestOf(k)>=2).length;
 if(K.length>=MINREQ)return{need:Math.max(MINREQ,Math.ceil(BREADTH*K.length)),have:sv,pool:false};
 let all=[];for(let j=1;j<l;j++)all=all.concat(tierKeys(j));const need=Math.min(MINREQ,all.length),ps=all.filter(k=>bestOf(k)>=2).length;
 return{need,have:sv<K.length?Math.min(ps,need-1):ps,pool:true}};
const tierNeed=l=>tierReq(l).need;
/* the old XP rule, used once to set P.hold for players who already held a position */
const legacyNeed=l=>{const st=MS.filter(m=>!m.gen&&tierOf(m).l===l-1).length,gf=Object.keys(GEN.FAM).filter(f=>famOk(f)&&famTier(f)===l-1).length;return gf?TIERS[l-1].need:Math.min(TIERS[l-1].need,st)};
const legacyOpen=l=>l<=1||(P.xp>=TIERS[l-1].xp&&MS.filter(m=>P.stars[m.id]&&tierOf(m).l===l-1).length>=legacyNeed(l)&&legacyOpen(l-1));
function rankMigrate(){let ch=false;if(typeof P.hold==='number'){P.hold={[trKey()]:P.hold};ch=true}if(!P.hold||typeof P.hold!=='object'){P.hold={};ch=true}
 if(P.rk!==1){let k=1;while(k<TIERS.length&&legacyOpen(k+1))k++;if(k>(P.hold[trKey()]||0))P.hold[trKey()]=k;P.rk=1;ch=true}if(holdUp())ch=true;if(ch)saveP()}
const trKey=()=>myTrack()||'_all';const holdOf=()=>(P.hold&&typeof P.hold==='object'&&P.hold[trKey()])||0;
const tierOpen=l=>{if(l<=1||l<=holdOf())return true;const q=tierReq(l);return q.have>=q.need&&tierOpen(l-1)};
/* P1-1: the position held only ratchets up (after each win and on load), per track (P1-3) */
function holdUp(){if(!P.hold||typeof P.hold!=='object')P.hold={};const h=tierHeld();if(h>(P.hold[trKey()]||0)){P.hold[trKey()]=h;return true}return false}
const tierHeld=()=>{let k=1;while(k<TIERS.length&&tierOpen(k+1))k++;return k};
const tierWhy=t=>{const a=[];const q=tierReq(t.l);if(q.have<q.need)a.push((q.pool?'L1–L'+(t.l-1)+TL(' (hamısı L')+(t.l-1)+TL(' daxil)'):'L'+(t.l-1))+': '+q.have+'/'+q.need+TL(' fərqli tapşırıq ≥2★'));if(!a.length&&!tierOpen(t.l-1))a.push(TL('əvvəlki vəzifə açılmalıdır'));return a.join(' · ')};
/* title = the position you hold; the ring shows XP towards the next one */
const rankOf=x=>{const h=tierHeld(),t=TIERS[h-1],n=TIERS[h]||null;return{r:[t.xp,t.n.replace(/^L\d+ · /,'')],nx:n?[n.xp,n.n.replace(/^L\d+ · /,'')]:null}};
const KEY='netops-sim-v1';
const ACC=()=>window.NACC&&window.NACC.user;
/* first sign-in on a browser that has old (pre-account) progress: it moves to the account once and leaves this browser */
function legacy(k){try{const v=JSON.parse(localStorage.getItem(k)||'null');localStorage.removeItem(k);return v}catch(e){return null}}
function loadP(){try{const sv=window.NACC&&window.NACC.progress;const s=ACC()?(sv&&sv.P&&Object.keys(sv.P).length?sv.P:legacy(KEY)):JSON.parse(localStorage.getItem(KEY)||'null');if(s&&typeof s==='object'&&!Array.isArray(s))Object.assign(P,s)}catch(e){}}
function saveP(){if(ACC()){window.NACC.sync();return}try{localStorage.setItem(KEY,JSON.stringify(P))}catch(e){}}
const lvOf=x=>tierHeld();
/* the ring shows breadth towards the next position */
const brk=()=>{const h=tierHeld();if(h>=TIERS.length)return null;const q=tierReq(h+1);return [Math.min(q.have,q.need),q.need]};
const xpFrac=x=>{const b=brk();return b&&b[1]?Math.max(0,Math.min(1,b[0]/b[1])):1};
const brTxt=()=>{const b=brk();return b?' · '+b[0]+'/'+b[1]+' ≥2★':''};
function renderHud(){const {r,nx}=rankOf(P.xp);$('#rankName').textContent=r[1];$('#xpTxt').textContent=P.xp+' XP'+brTxt();$('#lvNum').textContent=lvOf(P.xp);
 $('#xpRing').style.strokeDashoffset=(131.95*(1-xpFrac(P.xp))).toFixed(1);$('#prof').title=TL('Səviyyə ')+lvOf(P.xp)+' · '+r[1]+' · '+P.xp+' XP'}
/* small level-up celebration */
function lvlUp(gain){const {r,nx}=rankOf(P.xp);document.querySelectorAll('.lvup').forEach(e=>e.remove());const e=document.createElement('div');e.className='lvup';e.setAttribute('role','status');
 const cols=['#ffd36b','#ff6b4a','#7fe3f0','#e8f4f6'];
 e.innerHTML=Array.from({length:18},(_,k)=>'<i style="left:'+(4+k*5.3)+'%;background:'+cols[k%4]+';animation-delay:'+(k%6)*.08+'s"></i>').join('')+
  '<div class="av" aria-hidden="true"><svg viewBox="0 0 48 48"><circle class="tr" cx="24" cy="24" r="21"/><circle class="pg" cx="24" cy="24" r="21"/></svg><svg class="who" viewBox="0 0 24 24"><circle cx="12" cy="8.5" r="4.2"/><path d="M3.8 20.5c.9-4.2 4.2-6.6 8.2-6.6s7.3 2.4 8.2 6.6"/></svg><b class="lv">'+lvOf(P.xp)+'</b></div>'+
  '<div><small>'+TL('Səviyyə yüksəldi!')+'</small><h3>'+TL('Səviyyə ')+lvOf(P.xp)+' · '+esc(r[1])+'</h3><p><b>+'+gain+' XP</b> · '+P.xp+' XP'+brTxt()+'</p></div>';
 const bye=()=>{e.classList.add('out');setTimeout(()=>e.remove(),400)};e.addEventListener('click',bye);document.body.appendChild(e);setTimeout(bye,5200)}

/* ---------- missions ---------- */
const H={
 cr:()=>M&&M.cr,startSame:id=>{const d=W.devs[id];return !!M&&!!M.st0&&(d.startup==null?null:String(d.startup))===M.st0[id]},clog:()=>(M&&M.clog)||[],changedDevs:()=>x1Changed(),hsrpAct:(id,n,g)=>hsrpActive(W.devs[id],n,g),probeOk:(a,b)=>probe(W.devs[a],ip2n(b)).ok,
 waf:(id,r)=>wafVerdict(W.devs[id].ad,r).ok,nac:(id,e)=>nacResult(W.devs[id].ad,e),dep:id=>!W.devs[id].adirty,
 dev:id=>W.devs[id],
 /* failover test: take a link down for one check, then restore it exactly */
 down:(id,n,fn)=>{const f=W.devs[id].ifs[n];const o=f.shut;f.shut=true;W.ver++;try{return fn()}finally{f.shut=o;W.ver++}},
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
 nat:(id,i,o)=>{const d=W.devs[id];return d.ifs[i].nat==='in'&&d.ifs[o].nat==='out'&&!!d.natRule&&d.natRule.ifn===o},
 fix:()=>!M||!M.v||!M.v.fix||!!M.v.fix(),
 wsvc:(id,n,st)=>{const s=W.devs[id].svc[n];return !!s&&s.on&&(!st||s.start===st)},
 wsvcOff:(id,n)=>{const s=W.devs[id].svc[n];return !s||(!s.on&&s.start==='Disabled')},
 uEn:(id,u)=>{const x=W.devs[id].users[u];return !!x&&!!x.en},
 uOff:(id,u)=>{const x=W.devs[id].users[u];return !x||!x.en},
 uIn:(id,g,u)=>{const m=W.devs[id].groups[g];return !!m&&m.some(x=>x.toLowerCase()===u.toLowerCase())},
 uHas:(id,u)=>!!W.devs[id].users[u],
 wblk:(id,src)=>W.devs[id].wfw.some(r=>r.en&&r.act==='Block'&&r.dir==='Inbound'&&r.ra&&same(ip2n(src),r.ra.a,r.ra.m)),
 wtask:(id,n)=>!!W.devs[id].tasks[n]&&W.devs[id].tasks[n].st!=='Disabled',
 dns:(id,a)=>(W.devs[id].dns||[]).includes(a),
 py:i=>!!(M&&M.py&&M.py.res&&M.py.res[i]),
 adj:(a,b)=>(ospfAll().adj[a]||[]).some(x=>x.nb===b),
 orte:(id,dst)=>{const r=lookup(W.devs[id],ip2n(dst));return !!r&&r.t==='O'},
 x1changed:only=>x1Changed(only),
 aclOn:(id,n)=>{const f=W.devs[id].ifs[n];return !!f&&f.aclIn!=null},
 psec:(id,n)=>!!W.devs[id].ifs[n].psec,
 duplexOk:(id,n)=>{const f=W.devs[id].ifs[n];return !f.errdis&&f.duplex!=='half'&&f.speed!=='10'},
 svcEn:(id,s)=>{const v=W.devs[id].svc[s];return !!v&&v.on&&v.en!==false},
 disk:id=>!W.devs[id].diskFull,
 gwIs:(id,g)=>W.devs[id].gw===ip2n(g),
 noDrop:(id,port)=>!W.devs[id].ipt.some(r=>r.j==='DROP'&&(r.port==null||r.port===port)&&!r.s),
 excl:(id,a,b)=>W.devs[id].excl.some(e=>e[0]<=ip2n(a)&&e[1]>=ip2n(b)),
 exclMax:(id,last)=>W.devs[id].excl.every(e=>(e[1]&255)<=last),
 poolNet:(id,nt)=>Object.values(W.devs[id].pools).some(p=>p.net===ip2n(nt)),
 F:{
  errdis:(id,n,old)=>{const d=W.devs[id],f=d.ifs[n],pe=peerOf(d,n);f.psec={max:1,viol:'shutdown',sticky:true,mac:old||'0050.7966.68a1',vc:1,last:pe?macOf(pe.d.id,'eth0'):null};f.errdis='psecure-violation';W.ver++},
  delVlan:(id,v)=>{delete W.devs[id].vlans[v];W.ver++},
  fillPool:id=>{const d=W.devs[id];const used=new Set();Object.values(W.devs).forEach(x=>{Object.values(x.ifs).forEach(f=>{if(f.ip!=null)used.add(f.ip)});Object.values(x.svi||{}).forEach(f=>{if(f.ip!=null)used.add(f.ip)})});let k=0;
   Object.values(d.pools).forEach(p=>{if(p.net==null)return;const last=((p.net|~p.m)>>>0)-1;for(let c=p.net+1;c<=last;c++){if(used.has(c)||d.leases[c]||d.excl.some(e=>c>=e[0]&&c<=e[1]))continue;d.leases[c]='old-'+(k++)}})},
  disk:(id,path,size,svcs)=>{const d=W.devs[id];d.files[path]='[binary log data]';d.fsize=Object.assign(d.fsize||{},{[path]:size});d.diskFull=path;d.dsz=Math.ceil(parseFloat(size)+8.1);(svcs||[]).forEach(n=>{Object.assign(d.svc[n],{on:false,failed:true,disk:true})})},
  svc:(id,n,o)=>{Object.assign(W.devs[id].svc[n],o)},
  iptSaved:id=>{W.devs[id].iptSaved=true},
  lease:(id)=>{dhcpReq(W.devs[id])},
  gw:(id,g)=>{W.devs[id].gw=ip2n(g);W.ver++},
  setExcl:(id,l)=>{W.devs[id].excl=l.map(([a,b])=>[ip2n(a),ip2n(b)])},
  poolNet:(id,nm,nt,len)=>{const p=W.devs[id].pools[nm];p.net=ip2n(nt);p.m=lmask(len)}
 }
};
/* bridge for win.js / py.js (this file's names live inside a block, so they are not globals) */
/* DV3: Python automation bridge for py.js. Each script run gets its own SSH-like session per device (S[id] = cli state,
   starting in privileged exec as a netmiko-style login would), so the player's terminal mode is not disturbed.
   Sessions are logged in the device terminal as "» py ..." lines (not evidence). */
const pyIOS=d=>!!d&&['router','switch'].includes(d.type)&&!!d.cli;
function pyFind(n){n=String(n||'').trim().toLowerCase();return Object.entries(W.devs).find(([,d])=>pyIOS(d)&&String(d.name||'').toLowerCase()===n)}
function pySend(name,cmd,S){const e=pyFind(name);if(!e)return {err:'timeout'};const [id,d]=e;const L=String(cmd==null?'':cmd).replace(/\r?\n$/,'');
 if(/[\r\n]/.test(L))return {err:'send(): one command per call'};
 const own=d.cli;const c=S[id]||(S[id]={mode:'priv',ctx:null});d.cli=c;const before=c.mode;let r;try{r=ios(d,L)}finally{d.cli=own}
 const cfg=isCfg(before)&&L.trim()!==''&&!/^\s*(do|end|exit)\b/i.test(L);if(cfg)d.saved=false;r=typeof r==='string'?r:'';
 d.log.push(['sim','» py '+L]);if(r)String(r).split('\n').forEach(l=>d.log.push(['o',l]));if(d.log.length>600)d.log.splice(0,d.log.length-600);
 return {out:r,cfg,dev:id}}
const PYSKIP=new Set(['log','hist','hi','draft']);
function pySnap(){const o={};for(const [id,d] of Object.entries(W.devs))if(pyIOS(d))o[id]=JSON.stringify(d,(k,v)=>PYSKIP.has(k)?undefined:v);return o}
function pyRestore(o){for(const [id,j] of Object.entries(o||{})){const d=W.devs[id];if(!d)continue;const v=JSON.parse(j);for(const k of Object.keys(d))if(!PYSKIP.has(k)&&!(k in v))delete d[k];Object.assign(d,v)}W.ver++}
window.NX={get W(){return W},get M(){return M},probe,setIp,ip2n,n2ip,lmask,mlen,same,esc,print,toast,changed,audit,animProbe,check,sfx,pySend,pySnap,pyRestore,renderTerm:()=>renderTerm()};
const MS=window.MISSIONS(H);Object.assign(window.GENF,window.MISSIONS2(H));
function applyTr(m,x){['t','tag','story','note','learn','who'].forEach(k=>{if(x[k]!=null)m[k]=x[k]});if(x.hints)m.hints=x.hints;if(x.objs&&m.objs)x.objs.forEach((t,i)=>{if(m.objs[i])m.objs[i][0]=t});if(x.tk)Object.assign(m.tk,x.tk);if(x.rca&&m.rca)x.rca.forEach((t,i)=>{if(m.rca[i])m.rca[i][1]=t});if(x.vars&&m.vars)m.vars.forEach(v=>{const y=x.vars[v.k];if(y&&y.hints)v.hints=y.hints});if(x.files)m.devs.forEach(d=>{const f=x.files[d[0]];if(f&&d[4]&&d[4].files)d[4].files=Object.assign({},d[4].files,f)})}
/* X1: least-privilege grading shared by every ticket.
   m.deny / v.deny: [[from, ip, proto, port]] probes that must FAIL after the fix.
   m.scope / v.scope: device ids allowed to change; any other managed device that changed is collateral.
   The baseline is taken when the ticket is loaded (after setup and the variant's fault). */
const X1SKIP=new Set(['x','y','cli','log','hi','draft','arp','leases','nat','saved','sess','fresh','mg','startup','adirty','ac','reqs','eps','hist','cwd','lxu','root','sudoOk','enOk','dhcpSrv','dhcpBy','xg','iso','os','app','_blk']);
function x1Ser(d){if(!d||['pc','cloud','attacker'].includes(d.type))return null;const seen=new WeakSet(),o={};
 Object.keys(d).sort().forEach(k=>{if(!X1SKIP.has(k)&&k[0]!=='_'&&typeof d[k]!=='function')o[k]=d[k]});
 try{return JSON.stringify(o,(k,v)=>{if(k==='log'||k==='hist'||k[0]==='_'||typeof v==='function')return undefined;if(v&&typeof v==='object'){if(seen.has(v))return '[ref]';seen.add(v)}return v})}catch(e){return null}}
function x1Snap(){const b={};Object.values(W.devs).forEach(d=>{const v=x1Ser(d);if(v!=null)b[d.id]=v});return b}
function x1Changed(only){const b=M&&M.base;if(!b)return [];return Object.keys(b).filter(id=>(!only||only.includes(id))&&W.devs[id]&&x1Ser(W.devs[id])!==b[id])}
/* ---------- X8 evidence closure, X11 practice / on-call modes, X10 debrief card ---------- */
function famOf(){return MS[MI]&&MS[MI].gen?MS[MI].gen.fam:M&&M.def.id}
function DBF(){return window.DEBRIEF&&DEBRIEF[famOf()]||null}
function li(){const i=['az','en','ru'].indexOf(LANG);return i<0?0:i}
function evNeed(){const b=DBF();return !!(b&&b.ev&&M&&M.def.k==='net')}
function since2h(x){const d=new Date(Date.now()-72e5+x*1e3);return ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'][d.getDay()]+' '+d.getFullYear()+'-'+String(d.getMonth()+1).padStart(2,'0')+'-'+String(d.getDate()).padStart(2,'0')+' '+d.toTimeString().slice(0,8)}
function evNorm(l){return String(l==null?'':l).replace(/\s+/g,' ').trim()}
/* X8 evidence: only output the sim produced for a real command counts. Output of commands that print the player's own text
   (echo/printf/cat of a file, shells, interpreters, PowerShell literals and computed properties) is never recorded, nor is a line
   that repeats a quoted argument of the command. Each line keeps where it was printed and the command that printed it. */
const EVTXT=/^(sudo\s+)?(echo|printf|write-output|write-host|write-information|out-host|cat|tac|type|get-content|gc|more|less|head|tail|tee|rev|nl|awk|sed|tr|paste|xargs|python3?|perl|ruby|node|bash|sh|zsh|eval|exec|source|\.|alias|printenv|env|set-content|add-content|vi|vim|nano)(\s|$)/i;
const EVPIPE=/^(grep|egrep|fgrep|head|tail|sort|uniq|wc|less|more|findstr|select-string|sls|format-table|ft|format-list|fl|select-object|select)(\s|$)/i;
/* M4-1: evidence only from engine-generated output of diagnostic commands (allow-list); never from file contents:
   a pipe filter may take a pattern but no file argument, and IOS output filters (| include ...) are allowed */
const EVDIAG=/^(sudo\s+)?(ping|ping6|traceroute|tracert|tracepath|trace|mtr|curl|wget|nc|ncat|telnet|nslookup|dig|host|ip|ifconfig|ss|netstat|route|arp|ipconfig|iptables|ip6tables|nft|ufw|firewall-cmd|systemctl|service|journalctl|df|du|free|uptime|top|ps|pgrep|chronyc|timedatectl|id|getent|passwd|chage|lastlog|last|who|w|docker|kubectl|openssl|crontab|stat|getfacl|lsblk|mount|findmnt|show|do|test-netconnection|tnc|resolve-dnsname|invoke-webrequest|iwr|get-service|get-netipaddress|get-netroute|get-nettcpconnection|get-localuser|get-localgroupmember|get-netfirewallrule|get-scheduledtask|get-dnsclientserveraddress|get-smbshare|get-process|get-winevent)(\s|$)/i;
const EVIOSP=/^(include|exclude|begin|section|i|e|b|s)(\s|$)/i;
const evPipeOk=x=>EVIOSP.test(x)||(EVPIPE.test(x)&&!/\s[^-\s"'][^\s]*[\/\\]|\s\S+\.(log|txt|conf|out|tmp|json|ya?ml)\b/i.test(x)&&x.trim().split(/\s+/).filter(w=>!w.startsWith('-')).length<=2);
let EVC=null;
/* DV3-1: commands that print configuration the player typed (running/startup config, archive, history, banners, interface
   descriptions) never count as proof, and output lines that echo a configured description or banner are not recorded */
const EVCFGSHOW=/^(do\s+)?sh(o(w)?)?\s+(run|running-config|start|startup-config|archive|history|banner|conf|configuration|int\S*\s+desc|tech)/i;
function evUserText(){const o=[];for(const d of Object.values(W.devs)){for(const f of Object.values(d.ifs||{}))if(f.desc&&String(f.desc).trim().length>=4)o.push(evNorm(f.desc).toLowerCase());if(d.banner)String(d.banner).split('\n').forEach(x=>{x=evNorm(x);if(x.length>=4)o.push(x.toLowerCase())})}
 for(const r of (M&&M.def&&M.def.devs)||[]){const d=W.devs[r[0]],o0=r[4]&&r[4].name;if(d&&o0&&d.name!==o0&&d.name.length>=3)o.push(d.name.toLowerCase())}return o}
function evCmd(line){const l=String(line||'').trim();if(!l||/^["'$@({]/.test(l)||/@\{|-expression\b|\$\(|`|[<>]/i.test(l))return null;if(EVCFGSHOW.test(l))return null;
 const segs=l.split(/\s*(?:;|&&|\|\|)\s*/);for(const sg of segs){const ps=sg.split(/\s*\|\s*/);if(EVTXT.test(ps[0])||!EVDIAG.test(ps[0]))return null;if(ps.slice(1).some(x=>!evPipeOk(x)))return null}
 return {cmd:l,q:[...l.matchAll(/(["'])(.{3,}?)\1/g)].map(m=>evNorm(m[2]).toLowerCase())}}
function evRec(text,cls,d){String(text).split('\n').forEach(l=>{const k=evNorm(l);if(!k)return;if(cls==='in'){M.ins.add(k);return}
 const c=EVC;if(!c||c.q.some(q=>k.toLowerCase().includes(q)))return;if(d&&isIOS(d)&&evUserText().some(u=>k.toLowerCase().includes(u)))return;
 M.outs.delete(k);M.outs.set(k,{t:Date.now(),dev:d?d.id:null,cmd:c.cmd});if(M.outs.size>4000)M.outs.delete(M.outs.keys().next().value)})}
/* the proof must be about this ticket: reach to its target, service/route/firewall state printed on its devices, the right account */
function evBound(l,rec,kind){const b=DBF(),tg=b&&b.tg;if(!tg)return true;const blob=(l+' '+(rec.cmd||'')).toLowerCase();
 const ipsOf=ids=>(ids||[]).flatMap(id=>{const d=W.devs[id];return d?Object.values(d.ifs||{}).filter(f=>f.ip!=null).map(f=>n2ip(f.ip)):[]});
 const toks=((MS[MI]&&MS[MI].evTok)||[]).filter(Boolean).map(x=>String(x).toLowerCase());
 const hasTok=()=>toks.some(x=>blob.includes(x)),hasIp=()=>ipsOf(tg.to).some(x=>new RegExp('(^|[^\\d.])'+x.replace(/\./g,'\\.')+'(?![\\d])').test(blob));
 if(kind==='user')return hasTok();
 if(kind==='reach')return hasIp()||hasTok()||(tg.rf||[]).includes(rec.dev);
 return (tg.dev||[]).includes(rec.dev)||hasTok()}
/* a partial paste must be anchored at the start of a genuine output line (DV3-1) */
function evFind(l){const e=M.outs.get(l);if(e)return [l,e];if(l.length<12)return null;let hit=null;for(const [k,v] of M.outs)if(k.startsWith(l)&&(!hit||v.t>=hit[1].t))hit=[k,v];return hit}
function evCheck(text){const b=DBF();if(!b)return{ok:true,lines:[]};
 const L=String(text||'').split('\n').map(evNorm).filter(l=>l&&!M.ins.has(l));
 if(!L.length)return{ok:false,why:TL('Ən azı bir çıxış sətri yapışdırın (əmrin özü yox, nəticəsi).')};
 if(L.length>6)return{ok:false,why:TL('Ən çox 6 sətir yapışdırın.')};
 const F=[];for(const l of L){const h=evFind(l);if(!h)return{ok:false,why:TL('Bu sətir bu sessiyanın çıxışında yoxdur: ')+l.slice(0,90)};if(!(M.tFix&&h[1].t>=M.tFix))return{ok:false,why:TL('Bu sətir düzəlişdən ƏVVƏL alınıb; düzəlişdən sonra yoxlamanı təkrarlayın: ')+l.slice(0,90)};F.push([l,h])}
 const pf=F.filter(([l,[full,rec]])=>b.ev.some(k=>window.EVK[k]&&(EVK[k].test(l)||EVK[k].test(full))&&evBound(full,rec,k)));
 if(!pf.length)return{ok:false,why:TL('Bu sətirlər düzəlişi sübut etmir. ')+b.evh[li()]};
 return{ok:true,lines:pf.map(x=>x[0]).concat(L.filter(l=>!pf.some(x=>x[0]===l)))}}
function evModal(err,prev){const b=DBF();
 modal(TL('<div class="hero"><small>Tiketi bağlamaq</small><h2>Həllin sübutu</h2></div><div class="bd"><p>Düzəlişdən sonra terminalda aldığınız 1-2 çıxış sətrini bura yapışdırın. Sətirlər bu sessiyada həqiqətən alınmış olmalıdır.</p>')+
  '<p style="color:var(--mut);font-size:13px">'+esc(b.evh[li()])+'</p><button class="sec" data-m="evlast" style="margin:0 0 6px;min-height:44px">'+TL('Son əmrin çıxışını əlavə et')+'</button><textarea id="evTxt" rows="4" spellcheck="false" style="width:100%;box-sizing:border-box;font-family:monospace;font-size:13px">'+esc(prev||'')+'</textarea>'+
  (err?'<div class="how rbad">'+esc(err)+'</div>':'')+TL('<div class="row"><button class="sec" data-m="evback">Terminala qayıt</button><button class="pri" data-m="evid">Sübutu təsdiqlə və tiketi bağla</button></div></div>'),false);
 const t=document.getElementById('evTxt');if(t)t.focus()}
function closeTicket(){if(!M||M.finished||M.def.k!=='net')return;check();if(M.finished)return;
 if(!M.allOk){if(M.mode==='oncall'){M.cf=(M.cf||0)+1;audit(TL('Bağlama rədd edildi'));toast(TL('Tiket hələ həll olunmayıb (−1 ulduz)'),'bad');sfx('bad') /* on-call: no count of failed checks, so closing cannot be used to probe */}
  else toast(TL('Hələ bütün yoxlamalar keçməyib'),'bad');return}
 if(evNeed()){evModal('');return}
 M.finished=true;finish()}
/* mobile helper: put the output of the last command on the current device into the box (it is still checked like a paste) */
function evLast(){const t=document.getElementById('evTxt'),d=CD();if(!t||!d||!d.log)return;let k=d.log.length-1;const o=[];while(k>=0&&d.log[k][0]!=='in'){o.unshift(d.log[k][1]);k--}
 t.value=(t.value?t.value.replace(/\s+$/,'')+'\n':'')+o.filter(x=>x.trim()).slice(-6).join('\n');t.focus()}
function evSubmit(){const t=document.getElementById('evTxt'),v=t?t.value:'';const r=evCheck(v);
 if(!r.ok){evModal(r.why,v);sfx('bad');return}
 $('#modal').hidden=true;M.evid=r.lines;audit(TL('Sübut əlavə edildi: ')+r.lines[0].slice(0,80));M.finished=true;finish()}
function fmtMS(s){s=Math.max(0,Math.round(s));return Math.floor(s/60)+':'+String(s%60).padStart(2,'0')}
function debriefHtml(){if(!M||M.def.k!=='net')return '';const b=DBF(),secs=((M.tEnd||Date.now())-M.t0)/1000,k=M.v?M.v.k:'_';
 const row=(a,c)=>'<li>'+a+': <b>'+c+'</b></li>';let h='';
 h+=row(TL('Vaxt'),fmtMS(secs)+(b&&b.min?' / par '+b.min+':00'+(secs<=b.min*60?' ✔':''):''));
 const par=b&&b.par&&(b.par[k]||b.par._);
 h+=row(TL('Əmrlər'),(M.cmds||0)+(par?TL(' (ən qısa düzəliş: ')+par+TL(' konfiqurasiya əmri + diaqnostika)'):''));
 if(M.def.rca&&M.v&&M.rcaOk!=null)h+=row(TL('İlk diaqnoz (RCA)'),M.rcaOk?TL('düzgün'):TL('səhv'));
 h+=row(TL('Rejim'),M.mode==='oncall'?TL('Növbətçi (yoxlama bağlananda)')+(M.cf?TL(' · rədd edilən bağlama: ')+M.cf:''):TL('Təcrübə (canlı yoxlama)'));
 if(M.evid&&M.evid.length)h+=row(TL('Sübut'),esc(M.evid[0].slice(0,70)));
 let ex='';if(b){ex='<p><b>'+TL('Alternativ həllər:')+'</b> '+esc(b.alt[li()])+'</p><p><b>'+TL('Prodda nə ağrıdar:')+'</b> '+esc(b.prod[li()])+'</p>'}
 return '<div class="how dbr"><b>'+TL('Debrif')+'</b><ul style="margin:6px 0 4px 18px;padding:0">'+h+'</ul>'+ex+'</div>'}
/* NetWatch (X2) is loaded only when needed: the HUD button, or a ticket graded on an alert (NWDEF in debrief.js).
   NWV is its only version: bump it when netwatch.js changes. */
const NWV='20270103b';let nwP=null;
/* NetWatch bridge: read-only copies of the metric inputs only (no world, mission, variant or check access).
   Host-metric providers (window.NWX, from the task packs loaded before this file) are taken once and the global removed. */
let NWR=null,nwMid=0,nwLoading=false;const NWX0=(window.NWX||[]).slice();try{delete window.NWX}catch(e){}
function nwDevs(){if(!M||!W)return [];return Object.values(W.devs).map(d=>{const o={id:d.id,name:d.name,type:d.type};
 if(['router','switch','fw'].includes(d.type))o.ports=Object.keys(d.ifs||{}).filter(n=>!n.includes('.')&&lineUp(d,n)).map(n=>({n,b:dupBad(d,n)||null}));
 else if(d.type==='server'){const ext=NWX0.map(f=>{try{return f(d)}catch(e){return null}}).find(Boolean);if(ext)o.ext=ext.map(([a,b,c])=>[String(a),String(b),+c]);
  else{o.win=d.os==='win';o.dsz=d.dsz||40;o.full=!!d.diskFull;o.down=Object.values(d.svc||{}).filter(x=>x&&!x.on&&(d.os==='win'?x.start==='Automatic':x.en===true)).length}}
 return o})}
Object.defineProperty(window,'NWAPI',{configurable:false,writable:false,value:Object.freeze({
 mid:()=>nwMid,nw:()=>M&&M.nw?M.nw.map(x=>x.slice()):null,act:()=>!!(M&&M.nw&&!M.finished&&!$('main.game').hidden),devs:nwDevs,esc:x=>esc(x),
 reg:api=>{if(NWR||!nwLoading)return false;NWR=api;return true}})});
document.addEventListener('nw:sample',()=>{if(M&&M.nw&&!M.finished)check()});
function nwLoad(){if(NWR)return Promise.resolve();if(!nwP)nwP=new Promise((ok,bad)=>{const s=document.createElement('script');s.src='netwatch.js?v='+NWV;nwLoading=true;s.onload=()=>{nwLoading=false;NWR?ok():(s.remove(),nwP=null,bad(new Error('netwatch')))};s.onerror=()=>{nwLoading=false;s.remove();nwP=null;bad(new Error('netwatch'))};document.head.appendChild(s)});return nwP}
function nwHud(){const h=document.querySelector('header.hud');if(!h||document.getElementById('nwBtn'))return;const b=document.createElement('button');b.className='ib';b.id='nwBtn';b.textContent='NetWatch';b.title=TL('Monitorinq: metriklər və alertlər');
 b.onclick=()=>nwLoad().then(()=>{const p=document.getElementById('nwPanel');if(p&&!p.hidden)NWR.close();else NWR.open()}).catch(()=>toast(TL('NetWatch yüklənmədi. Şəbəkəni yoxlayın.'),'bad'));h.insertBefore(b,document.getElementById('lang'))}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',nwHud);else nwHud();
function x1Wrap(m,fam){if(!m||m._x1||!m.objs)return;m._x1=true;{const f=fam||(m.gen?m.gen.fam:m.id);if(!m.scope&&window.DEBRIEF_SCOPE&&DEBRIEF_SCOPE[f])m.scope=DEBRIEF_SCOPE[f];const nw=window.NWDEF&&NWDEF[f];if(nw){m.nw=nw;m.objs.push([TL('NetWatch: alert söndü və ')+'3'+TL(' sim-dəqiqə sabit qalır'),()=>!!(NWR&&NWR.stable(nw))])}}const nm=id=>{const d=(m.devs||[]).find(x=>x[0]===id);return d&&d[4]&&d[4].name||id};
 const sc=()=>(M&&M.v&&M.v.scope)||m.scope,dn=()=>(M&&M.v&&M.v.deny)||m.deny;
 if(m.deny||(m.vars||[]).some(v=>v.deny))m.objs.push([TL('Ən az imtiyaz: lazım olmayan giriş bağlıdır (mənfi yoxlamalar)'),()=>{const l=dn();return !l||l.every(([a,ip,pr,port])=>!H.R(a,ip,pr,port))}]);
 if(m.scope||(m.vars||[]).some(v=>v.scope)){const all=[...new Set([].concat(m.scope||[],...(m.vars||[]).map(v=>v.scope||[])))];
  m.objs.push([TL('Dəyişiklik yalnız icazə verilən cihazlardadır: ')+all.map(nm).join(', '),()=>{const s=sc();if(!s)return true;const out=Object.keys((M&&M.base)||{}).filter(id=>!s.includes(id));return x1Changed(out).length===0}])}}
(function(){const T=window.MI18N&&window.MI18N[LANG];MS.forEach(m=>{m.tk.cat0=m.tk.cat;const x=T&&T[m.id];if(x)applyTr(m,x);x1Wrap(m)})})();
/* ---- generated troubleshooting tickets (gen.js) ---- */
const fillDeep=(x,p)=>typeof x==='string'?GEN.fill(x,p):Array.isArray(x)?x.map(y=>fillDeep(y,p)):x&&typeof x==='object'?Object.fromEntries(Object.entries(x).map(([k,v])=>[k,fillDeep(v,p)])):x;
/* profession track of the signed-in player; admins (and the offline build) see every track */
const MTR={m8:'secops',m12:'secops',m15:'secops',m16:'secops',m18:'secops',m13:'sysadmin',m19:'sysadmin'};
const myTrack=()=>{const u=ACC();return !u||u.role==='admin'?'':(u.prof||'')};
const famOk=f=>{const t=myTrack();return !!GEN.FAM[f]&&(!t||GEN.FAM[f].tr===t)};
const inTrack=m=>{const t=myTrack();if(!t)return true;return (m.gen?(GEN.FAM[m.gen.fam]||{}).tr:(MTR[m.id]||'netops'))===t};
function genMake(rec){const p=GEN.params(rec.fam,rec.seed,LANG);p.id=rec.id;const m=window.GENF[rec.fam](p);m.tk.cat0=m.tk.cat;const T=window.MI18N&&window.MI18N[LANG];if(LANG!=='az'&&T&&T[rec.fam])applyTr(m,fillDeep(T[rec.fam],p));x1Wrap(m,rec.fam);{const b=window.DEBRIEF&&DEBRIEF[rec.fam];if(b&&b.tg&&b.tg.tok)m.evTok=b.tg.tok.map(k=>p[k])}
 const a=rec.ai&&rec.ai[LANG];if(a){m.t=a.t;m.story=a.story;m.ai=a.by}m.gen=rec;m.gvi=rec.vi;return m}
/* this browser tab's session: unstarted tickets from an earlier session are replaced */
const SID=(()=>{try{let s=sessionStorage.getItem('netops-sid');if(!s){s=Date.now().toString(36)+Math.floor(Math.random()*1296).toString(36);sessionStorage.setItem('netops-sid',s)}return s}catch(e){return 'p'+Date.now().toString(36)}})();
/* queue size grows with the position you hold: L1-L2 3, L3-L4 4, L5-L6 5, L7-L8 6 */
const qSize=()=>2+Math.ceil(tierHeld()/2);
function genNew(ai,force,note){let fams=Object.keys(GEN.FAM).filter(f=>famOk(f)&&!GEN.FAM[f].off&&tierOpen(famTier(f)));if(!fams.length)fams=Object.keys(GEN.FAM).filter(f=>famOk(f)&&tierOpen(famTier(f)));if(!fams.length)return -1;
 /* variety: never two tickets of one family in the open queue, not the last few families again, and one symptom at a time */
 const opn=MS.filter(m=>m.gen&&!P.stars[m.id]),inQ=new Set(opn.map(m=>m.gen.fam)),symQ=new Set(opn.map(m=>(GEN.FAM[m.gen.fam]||{}).sym).filter(Boolean));
 const recent=GEN.G.list.slice(-Math.min(6,Math.max(2,Math.floor(fams.length/2)))).map(r=>r.fam);const fresh=f=>!inQ.has(f)&&!recent.includes(f);
 let pool=fams.filter(fresh);if(!pool.length)pool=fams.filter(f=>!inQ.has(f));if(!pool.length)pool=fams;const nsym=pool.filter(f=>!GEN.FAM[f].sym||!symQ.has(GEN.FAM[f].sym));if(nsym.length)pool=nsym;
 /* keep build (CHG) and troubleshooting work mixed in the open queue */
 const nb=opn.filter(m=>GEN.FAM[m.gen.fam].build).length,nt=opn.length-nb;
 const want=nb<nt?1:nt<nb?0:Math.random()<.5?1:0;const pk=pool.filter(f=>!!GEN.FAM[f].build===!!want);if(pk.length)pool=pk;
 /* weight: higher levels a bit more, families this player has done less much more, a symptom already in the queue much less */
 const fs=P.fs||{};const w=pool.map(f=>{const F=GEN.FAM[f];const n=(fs[f]&&fs[f].n)||0;return F.lv*F.lv*(1/(1+n))*(F.sym&&symQ.has(F.sym)?.15:1)});
 let x=Math.random()*w.reduce((a,b)=>a+b,0),fam=pool[pool.length-1];for(let k=0;k<pool.length;k++){x-=w[k];if(x<=0){fam=pool[k];break}}
 /* the AI dispatcher's choice is used only when it keeps the queue varied */
 if(force&&famOk(force)&&fams.includes(force)&&!inQ.has(force)&&!recent.slice(-3).includes(force))fam=force;
 const seed=Math.floor(Math.random()*2147483647);const probe=window.GENF[fam](Object.assign(GEN.params(fam,seed,LANG),{id:'probe'}));const nv=probe.vars?probe.vars.length:0;
 const rec={id:'g'+Date.now().toString(36)+Math.floor(Math.random()*1296).toString(36),fam,seed,vi:nv?Math.floor(Math.random()*nv):0,ai:{},ts:Date.now(),sid:SID,note:note&&fam===force?{[LANG]:note}:null};
 GEN.G.list.push(rec);GEN.saveG();MS.push(genMake(rec));reorder();if(ai)aiFill(rec);return MS.length-1}
let AIQ=Promise.resolve();
/* one AI request at a time: gentle on the free Gemini quota */
function aiFill(rec){const m=MS.find(x=>x.id===rec.id);if(m){m.aiBusy=true;deskRefresh()}AIQ=AIQ.then(()=>aiFillNow(rec));return AIQ}
async function aiFillNow(rec){const m=MS.find(x=>x.id===rec.id);if(!m)return;const p=GEN.params(rec.fam,rec.seed,LANG);p.id=rec.id;m.aiBusy=true;deskRefresh();
 try{const a=await GEN.write(rec.fam,p,LANG);if(a){rec.ai[LANG]=a;GEN.saveG();m.t=a.t;m.story=a.story;m.ai=a.by}}
 catch(e){/* the ticket keeps its offline text */}
 finally{m.aiBusy=false;deskRefresh();renderList()}}
function deskRefresh(){const d=document.getElementById('desk');if(d&&!d.hidden)renderDesk()}
/* the queue: AI dispatcher picks the tasks (if a provider is set), otherwise the local picker */
let QBUSY=false;
function profile(){const fs=P.fs||{};const opn=MS.filter(m=>m.gen&&!P.stars[m.id]).map(m=>m.gen.fam);const dom={};
 Object.entries(fs).forEach(([f,v])=>{const d=GEN.FAM[f]&&GEN.FAM[f].dom;if(!d)return;const o=dom[d]=dom[d]||{done:0,stars:0,hints:0};o.done+=v.n;o.stars+=v.st;o.hints+=v.h});
 Object.values(dom).forEach(o=>{o.avgStars=+(o.stars/Math.max(1,o.done)).toFixed(1);delete o.stars});
 return {tier:'L'+TIERS.filter(t=>tierOpen(t.l)).length,xp:P.xp,level:lvOf(P.xp),byDomain:dom,byTask:Object.fromEntries(Object.entries(fs).map(([f,v])=>[f,{done:v.n,avgStars:+(v.st/Math.max(1,v.n)).toFixed(1),hints:v.h}])),recent:GEN.G.list.slice(-6).map(r=>r.fam),inQueue:opn}}
async function ensureQueue(ai){if(QBUSY)return;const q=qSize();const need=q-MS.filter(m=>m.gen&&!P.stars[m.id]).length;if(need<=0)return;QBUSY=true;let picks=[];
 try{if(ai){const allowed=Object.keys(GEN.FAM).filter(f=>famOk(f)&&!GEN.FAM[f].off&&tierOpen(famTier(f)));if(DT==null)deskWait(true);
   const r=await Promise.race([GEN.direct(profile(),allowed,need,LANG),new Promise(z=>setTimeout(()=>z(null),20000))]);if(r)picks=r.picks}}
 catch(e){/* local picker below */}
 finally{deskWait(false)}
 for(let k=0;k<need;k++){const pk=picks[k];if(genNew(ai,pk&&pk.fam,pk&&pk.note)<0)break}
 QBUSY=false;deskRefresh();renderList()}
function deskWait(on){const d=document.getElementById('dkList');if(!d)return;let e=document.getElementById('dkWait');if(on&&!e){e=document.createElement('div');e.id='dkWait';e.className='dk-tip';e.textContent=TL('Növbə rəhbəri yeni tiketləri paylayır…');d.prepend(e)}else if(!on&&e)e.remove()}
function genBoot(){GEN.loadG();const L=GEN.G.list;L.forEach(r=>{const s0=P.stars[r.id];if(s0&&r.fam){P.fb=P.fb||{};P.fb[r.fam]=Math.max(P.fb[r.fam]||0,s0)}});const solved=L.filter(r=>P.stars[r.id]);const keep=new Set(solved.slice(-20).map(r=>r.id));GEN.G.list.splice(0,L.length,...L.filter(r=>P.stars[r.id]?keep.has(r.id):r.sid===SID&&famOk(r.fam)));GEN.saveG();
 GEN.G.list.forEach(r=>{try{MS.push(genMake(r))}catch(e){}});reorder();GEN.boot().then(()=>{GEN.track('hello',{xp:P.xp,level:lvOf(P.xp),lang:LANG});ensureQueue(GEN.provGuess()!=='off')})}
const mgN=i=>(i%250)+1;

function unlocked(i){return tierOpen(tierOf(MS[i]).l)||(P.stars[MS[i].id]||0)>0}
const ORDER=[];function reorder(){ORDER.length=0;MS.forEach((m,i)=>ORDER.push(i));ORDER.sort((a,b)=>(MS[a].gen?0:1)-(MS[b].gen?0:1)||tierOf(MS[a]).l-tierOf(MS[b]).l||a-b)}reorder();
function renderList(){$('#mlist').innerHTML=ORDER.map(i=>{const m=MS[i];const s=P.stars[m.id]||0,lk=!unlocked(i);
 return '<li class="'+(i===MI?'cur ':'')+(lk?'lock ':'')+(m.k==='soc'?'soc':'')+'"><button data-i="'+i+'"'+(lk?' aria-disabled="true"':'')+'><span class="n">'+(i+1)+'</span><span class="t">'+esc(m.t)+'<small>L'+tierOf(m).l+' · '+esc(m.tk.id)+' · '+esc(m.tag)+'</small></span><span class="st">'+(s?'★'.repeat(s):lk?'':'')+'</span></button></li>'}).join('')}
$('#mlist').addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;const i=+b.dataset.i;if(!unlocked(i)){toast(tierOf(MS[i]).n+TL(' bağlıdır: ')+tierWhy(tierOf(MS[i])),'bad');return}loadMission(i,true)});
const mergeSetup=(a,b)=>{const o={};for(const k in a||{})o[k]=a[k].slice();for(const k in b||{})o[k]=(o[k]||[]).concat(b[k]);return o};
function loadMission(i,vi){
 stopSoc();MI=i;P.last=i;const def0=MS[i];let v=null;
 if(def0.vars){const n=def0.vars.length;P.vlast=P.vlast||{};if(def0.gen&&typeof vi!=='number')vi=def0.gvi;if(typeof vi!=='number'||vi<0||vi>=n){vi=Math.floor(Math.random()*n);if(n>1&&vi===P.vlast[def0.id])vi=(vi+1)%n}P.vlast[def0.id]=vi;v=def0.vars[vi]}
 saveP();const def=v?Object.assign({},def0,{setup:mergeSetup(def0.setup,v.setup),hints:v.hints||def0.hints}):def0;
 M={def,v,vi,tier:tierOf(def0),t0:Date.now(),done:def.objs?def.objs.map(()=>false):[],ever:[],hints:0,finished:false,audit:[]};M.mode=P.mode==='oncall'&&def.k==='net'?'oncall':'practice';M.nw=def0.nw||null;nwMid++;if(M.nw)nwLoad().then(()=>NWR.timer()).catch(()=>{});else if(NWR)NWR.timer();M.cf=0;M.cmds=0;M.clog=[];M.cr=null;{const b=$('#bCr');if(b)b.hidden=!def.cr}M.outs=new Map();M.ins=new Set();AUTH=null;
 build(def);let k=0;
 def.devs.forEach(([id,,,,o])=>{const d=W.devs[id];o=o||{};d.sess=!gated(d);d.fresh=!!o.fresh;d.mg=gated(d)&&o.mg!==null?ip2n('10.99.'+mgN(i)+'.'+(10+k++)):null;if(d.type==='server'&&d.os!=='win')d.lxu='sysadmin'});
 if(v&&v.post)v.post(H);if(def.post)def.post(H);W.ver++;
 Object.values(W.devs).forEach(d=>{if(['router','fw','switch'].includes(d.type))d.startup=d.fresh?'':cfgBody(d)});M.base=x1Snap();M.st0=Object.fromEntries(Object.entries(W.devs).map(([id,d])=>[id,d.startup==null?null:String(d.startup)]));
 cur='JUMP';JMP.log=[];
 print(JMP,'noc-jump01 · Ubuntu 24.04 LTS · NetOps jump host\n'+TL('Tiket: ')+def.tk.id+' — '+def.t+TL('\nCihazlara giriş yalnız bu hostdan (OOB idarəetmə şəbəkəsi 10.99.')+mgN(i)+'.0/24):','sys');
 print(JMP,HELPJ+TL('\nPC-lər: xəritədə klikləyin (istifadəçinin icazəsi ilə uzaq dəstək sessiyası).'),'sys');
 for(const d of Object.values(W.devs)){d.log=[];if(!gated(d))print(d,d.type==='pc'?TL('Uzaq dəstək sessiyası (BeyondTrust) — istifadəçi icazə verdi. VPCS: "help" yazın'):d.type==='attacker'?'Kali GNU/Linux Rolling — '+d.name+' (pentest VM)':TL('ISP şəbəkəsi'),'sys')}
 $('#mTitle').innerHTML='<small><span class="tierb t'+M.tier.l+'">L'+M.tier.l+'</span> '+esc(def.tk.id)+' · '+esc(def.tk.pri)+' · '+esc(def.tag)+' <span id="sla"></span></small>'+esc(def.t);updSla();
 $('#devSel').innerHTML=opt('JUMP','noc-jump01 (jump host)')+Object.values(W.devs).map(d=>opt(d.id,d.name+' ('+typOf(d.type,d.app||d.os)+')')).join('');
 $('#tabS').hidden=def.k!=='soc';$('#tabC').hidden=!def.py;document.body.classList.toggle('pymode',!!def.py);if(def.py){M.py={res:null};if(def.py.lab)M.py.base=pySnap()}$('#tabG').hidden=!!def.py&&!def.devs.length;
 setView(def.py?'code':def.k==='soc'?'soc':'cli');
 renderList();renderMap();renderTerm();renderObjs();
 if(def.k==='soc'){initSoc(def);SOC.paused=false}
 showWork();
}
function renderObjs(){
 const def=M.def;let items;
 if(def.k==='soc'){const s=SOC;items=[[TL('Bütün həyəcanları emal et (')+(s?s.handled:0)+'/'+def.soc.length+')',s&&s.handled>=def.soc.length],[TL('Xidmət sağlamlığını 0%-dan yuxarı saxla'),s&&s.hp>0],[TL('Dəqiqlik ən azı 70%'),s&&s.handled&&s.correct/s.handled>=.7]]}
 else items=def.objs.map((o,i)=>[o[0],M.done[i]]);
 const oc=M.mode==='oncall'&&def.k==='net',cl=def.k==='net'&&!M.finished&&(oc||evNeed());
 const n=items.filter(x=>x[1]).length;
 $('#objs').innerHTML=TL('<h3><span>Tapşırıqlar · ')+(oc?'?':n)+'/'+items.length+'</span><button id="objT" aria-label="'+TL('Siyahını gizlət/göstər')+'">'+TL('gizlət')+'</button></h3>'+
  (oc?'<p class="oc" style="margin:4px 0;font-size:12px;color:var(--mut)">'+TL('Növbətçi rejimi: yoxlamalar yalnız tiketi bağlayanda qiymətləndirilir.')+'</p>':'')+'<ul>'+
  items.map(([t,ok])=>'<li class="'+(ok&&!oc?'ok':'')+'">'+esc(t)+'</li>').join('')+'</ul>'+
  (cl?'<button id="objClose" class="'+(M.allOk&&!oc?'pri':'sec')+'" style="margin-top:6px">'+TL('Tiketi bağla')+'</button>':'')}
$('#objs').addEventListener('click',e=>{if(e.target.id==='objClose'){closeTicket();return}if(e.target.id==='objT'){$('#objs').classList.toggle('min');e.target.textContent=$('#objs').classList.contains('min')?TL('göstər'):TL('gizlət')}});
function slaLeft(){if(!M||!M.tier.sla||M.def.k!=='net')return null;return M.tier.sla*60-Math.floor(((M.tEnd||Date.now())-M.t0)/1000)}
function updSla(){const e=document.getElementById('sla');if(!e)return;const r=slaLeft();if(r==null){e.textContent='';return}const a=Math.abs(r),t=Math.floor(a/60)+':'+String(a%60).padStart(2,'0');
 e.className=r<0?'sla bad':r<120?'sla warn':'sla';e.textContent=r<0?TL('SLA pozuldu +')+t:'SLA '+t;if(r<0&&!M.slaBreach&&!M.finished){M.slaBreach=true;toast(TL('SLA pozuldu: tiket gecikir (−1 ulduz)'),'bad');sfx('bad')}}
setInterval(updSla,1000);
function starsNow(){return Math.max(1,3-M.hints-(M.slaBreach?1:0)-(M.cf||0))}
function finish(){const m0=M;M.tEnd=Date.now();updSla();setTimeout(()=>{if(M!==m0||!MS[MI])return;if(M.def.rca&&M.v)rcaModal();else win(starsNow())},900)}
function rcaModal(){const v=M.v,multi=Array.isArray(v.rca)&&v.rca.length>1;
 modal(TL('<div class="hero"><small>Tiketi bağlamazdan əvvəl</small><h2>Kök səbəb analizi (RCA)</h2></div><div class="bd"><p>')+(multi?TL('Problemin kök səbəblərini seçin (bir neçə ola bilər):'):TL('Problemin kök səbəbi nə idi?'))+'</p><div class="rca">'+
  M.def.rca.slice().sort(()=>Math.random()-.5).map(([k,l])=>'<label><input type="'+(multi?'checkbox':'radio')+'" name="rca" value="'+esc(k)+'"> '+esc(l)+'</label>').join('')+
  TL('</div><p style="color:var(--mut);font-size:13px">Düzgün RCA ulduzu qoruyur, səhv RCA 1 ulduz aparır.</p><div class="row"><button class="pri" data-m="rca">Kök səbəbi təsdiqlə və tiketi bağla</button></div></div>'),false)}
/* X4: change request (CAB-lite). def.cr = {win:[[key,label]], rb:[[key,label]], out:[[key,label]]}. The player declares the
   affected devices, risk, window and rollback plan; CAB approval opens the window. M.clog keeps every command with a sequence
   number (recorded before it runs): k = show (exec-mode show / do show), cfg (a config-mode line or a GUI change) or cmd. */
let crSeq=0;
const SHOWKW=['access-lists','arp','cdp','clock','history','interfaces','ip','logging','mac','mac-address-table','port-security','running-config','spanning-tree','ssh','standby','startup-config','users','version','vlan'];
function crLog(d,line){if(!M||!M.clog)return;const L=String(line||'').trim();if(!L)return;let k='cmd';
 if(isIOS(d)){const m=d.cli.mode;if(isCfg(m))k=/^do\s+sh/i.test(L)?'show':/^(end|exit)$/i.test(L)||/\?\s*$/.test(L)?'cmd':'cfg';else if(/^sh(o(w)?)?(\s|$)/i.test(L))k='show'}
 M.clog.push({t:++crSeq,dev:d.id,k,line:L});if(M.clog.length>3000)M.clog.shift()}
function crModal(){const c=M.def.cr;if(!c)return;const cr=M.cr||{},lk=crLocked(),dis=lk?' disabled':'';const ios=Object.values(W.devs).filter(d=>['router','switch','fw'].includes(d.type));
 const rad=(nm,opts,cur)=>opts.map(([k,l])=>'<label><input type="radio" name="'+nm+'" value="'+esc(k)+'"'+(cur===k?' checked':'')+(nm==='crout'?'':dis)+'> '+esc(l)+'</label>').join('');
 modal(TL('<div class="hero"><small>Dəyişiklik sorğusu (CR)</small><h2>CAB təsdiqi</h2></div><div class="bd">')+
  (cr.at?'<div class="how">'+(lk?TL('Təsdiqlənib, dəyişiklik gedir: CR kilidlidir. İşdən sonra aşağıda nəticəni yazın.'):TL('Təsdiqlənib: dəyişiklik pəncərəsi açıqdır. Dəyişiklikdən əvvəl CR-i yeniləmək olar; təsdiq vaxtı dəyişmir.'))+'</div>':'<p>'+TL('Konfiqurasiyaya başlamazdan əvvəl doldurun. Təsdiqdən əvvəlki dəyişiklik pozuntu sayılır.')+'</p>')+
  '<p><b>'+TL('Təsir edilən cihazlar')+'</b></p><div class="rca">'+ios.map(d=>'<label><input type="checkbox" name="crdev" value="'+esc(d.id)+'"'+((cr.devs||[]).includes(d.id)?' checked':'')+dis+'> '+esc(d.name)+'</label>').join('')+'</div>'+
  '<p><b>'+TL('Risk')+'</b></p><div class="rca">'+rad('crrisk',[['low',TL('Aşağı')],['medium',TL('Orta')],['high',TL('Yüksək')]],cr.risk)+'</div>'+
  '<p><b>'+TL('Pəncərə')+'</b></p><div class="rca">'+rad('crwin',c.win,cr.win)+'</div>'+
  '<p><b>'+TL('Geri qaytarma planı')+'</b></p><div class="rca">'+rad('crrb',c.rb,cr.rb)+'</div>'+
  (lk?'':'<div class="row"><button class="'+(cr.at?'sec':'pri')+'" data-m="crsub">'+(cr.at?TL('CR-i yenilə'):TL('CAB-a göndər'))+'</button></div>')+
  (cr.at?'<hr><p><b>'+TL('Nəticə (işdən sonra)')+'</b></p><div class="rca">'+rad('crout',c.out,cr.out)+'</div><div class="row"><button class="pri" data-m="crout">'+TL('Nəticəni yaz')+'</button></div>':'')+'</div>',false)}
const crLocked=()=>!!(M.cr&&M.cr.at&&(M.clog||[]).some(e=>e.k==='cfg'&&e.t>M.cr.at));
function crSubmit(){if(crLocked()){toast(TL('Dəyişiklik gedir: təsdiqlənmiş CR kilidlidir'),'bad');return}const v=n=>{const x=document.querySelector('#mcard input[name='+n+']:checked');return x?x.value:''};const devs=[...document.querySelectorAll('#mcard input[name=crdev]:checked')].map(x=>x.value);
 if(!devs.length||!v('crrisk')||!v('crwin')||!v('crrb')){toast(TL('CR-in bütün sahələrini doldurun'),'bad');return}
 M.cr={at:M.cr&&M.cr.at?M.cr.at:++crSeq,devs,risk:v('crrisk'),win:v('crwin'),rb:v('crrb'),out:M.cr?M.cr.out:''};audit(TL('CR CAB tərəfindən təsdiqləndi'));toast(TL('CAB təsdiqlədi: dəyişiklik pəncərəsi açıldı'));$('#modal').hidden=true;sfx('ok');check()}
function crOut(){const x=document.querySelector('#mcard input[name=crout]:checked');if(!x||!M.cr){toast(TL('Nəticəni seçin'),'bad');return}M.cr.out=x.value;audit(TL('CR nəticəsi: ')+x.value);$('#modal').hidden=true;check()}
function rcaDone(ch){const v=M.v;const want=[].concat(v.rca).sort().join(',');const ok=ch.slice().sort().join(',')===want;let st=starsNow();if(!ok)st=Math.max(1,st-1);
 const lab=k=>(M.def.rca.find(x=>x[0]===k)||[k,k])[1];
 const ex='<div class="how '+(ok?'rok':'rbad')+'"><b>RCA: '+(ok?TL('düzgün ✔'):TL('səhv ✘'))+'</b> '+(ok?'':TL('Düzgün cavab: '))+[].concat(v.rca).map(lab).map(esc).join(' + ')+'</div>';
 M.rcaOk=ok;audit(TL('RCA qeyd edildi: ')+ch.map(lab).join(', '));win(st,ex)}
function check(){
 if(!M||M.def.k!=='net'||M.finished)return;let all=true;const oc=M.mode==='oncall';
 M.def.objs.forEach((o,i)=>{let ok=false;try{ok=!!o[1]()}catch(e){ok=false}if(ok&&!M.ever[i]){M.ever[i]=true;if(!oc){toast(TL('Tapşırıq: ')+o[0]);sfx('ok')}}M.done[i]=ok;if(!ok)all=false});
 if(all&&!M.allOk)M.tFix=Date.now();M.allOk=all;
 renderObjs();if(!all||oc)return;
 if(evNeed()){if(!M.evTold){M.evTold=true;toast(TL('Bütün yoxlamalar keçdi: düzəlişi terminalda yoxlayın və tiketi sübutla bağlayın'));sfx('ok')}return}
 M.finished=true;finish()}
function win(stars,extra){
 const def=M.def,prev=P.stars[def.id]||0;
 const tr=tierOf(MS[MI]);const ocx=M.mode==='oncall'?1.5:1;const gain=Math.round(((prev?0:40)+Math.max(0,stars-prev)*15)*tr.mult*ocx);const held0=tierHeld();P.xp+=gain;P.stars[def.id]=Math.max(prev,stars);if(MS[MI].gen){const f=MS[MI].gen.fam;P.fb=P.fb||{};P.fb[f]=Math.max(P.fb[f]||0,stars)}holdUp();const opened=TIERS.filter(t=>t.l>held0&&t.l<=tierHeld());saveP();renderHud();renderList();sfx('win');
 const up=tierHeld()>held0;if(up)setTimeout(()=>{sfx('lvl');lvlUp(gain)},400);
 const nx=MI+1<MS.length;
 modal('<div class="hero"><small>'+esc(def.tk.id)+' · '+(def.k==='soc'?TL('Növbə tamamlandı'):/^CHG/.test(def.tk.id)?TL('Dəyişiklik uğurla icra edildi (Closed)'):TL('Tiket həll edildi (Resolved)'))+'</small><h2>'+esc(def.t)+'</h2></div><div class="bd"><div class="stars">'+[1,2,3].map(i=>i<=stars?'★':'<span class="off">★</span>').join('')+'</div><p class="big">+'+gain+' XP'+(up?TL(' · Yeni rütbə: ')+esc(after[1]):'')+(tr.mult>1?' <small>(×'+tr.mult+' '+esc(tr.n)+')</small>':'')+'</p>'+(opened.length?'<div class="how rok"><b>'+TL('Yeni növbə açıldı: ')+opened.map(t=>esc(t.n)).join(', ')+'</b></div>':'')+(M.slaBreach?TL('<p style="color:var(--bad,#e5484d);font-size:14px">SLA pozuldu: −1 ulduz</p>'):'')+(extra||'')+
  debriefHtml()+TL('<div class="how"><b>Nə öyrəndiniz:</b> ')+esc(def.learn||'')+'</div>'+(M.hints?TL('<p style="color:var(--mut);font-size:14px">İpucu istifadə edildi: ')+M.hints+TL(' (hər ipucu 1 ulduz)</p>'):'')+
  TL('<div class="row"><button class="sec" data-m="stay">Şəbəkədə qal</button><button class="sec" data-m="retry">Yenidən oyna</button><button class="pri" data-m="resolve">')+(def.k==='soc'?TL('Növbəni təhvil ver → NetDesk'):TL('Tiketi həll et → NetDesk'))+'</button></div></div>',false);
 P.notes=P.notes||{};P.notes[def.id]={a:M.audit.slice(-14),h:M.hints,st:stars};if(MS[MI].gen&&!prev){P.fs=P.fs||{};const f=MS[MI].gen.fam,o=P.fs[f]=P.fs[f]||{n:0,st:0,h:0};o.n++;o.st+=stars;o.h+=M.hints||0}saveP();if(!prev)GEN.track('solve',{mid:MS[MI].gen?null:def.id,fam:MS[MI].gen?MS[MI].gen.fam:null,stars,hints:M.hints||0,secs:Math.round((Date.now()-M.t0)/1000),xp:P.xp,level:lvOf(P.xp),lang:LANG});void nx}
function showBrief(){openTicket(MI)}
function modal(html,isBrief){const m=$('#modal');$('#mcard').innerHTML=html;m.hidden=false;m.dataset.b=isBrief?'1':'';const b=$('#mcard .pri');b&&b.focus()}
$('#modal').addEventListener('click',e=>{const b=e.target.closest('[data-m]');if(!b)return;const a=b.dataset.m;
 if(a==='crsub'){crSubmit();return}if(a==='crout'){crOut();return}
 if(a==='evid'){evSubmit();return}if(a==='evlast'){evLast();return}if(a==='evback'){$('#modal').hidden=true;cmd.focus();return}
 if(a==='rca'){const ch=[...document.querySelectorAll('#mcard input[name=rca]:checked')].map(x=>x.value);if(!ch.length){toast(TL('Kök səbəbi seçin'),'bad');return}$('#modal').hidden=true;rcaDone(ch);return}
 $('#modal').hidden=true;sfx('click');
 if(a==='go'){if(SOC)SOC.paused=false;if(view!=='soc')cmd.focus()}
 else if(a==='resolve'){ensureQueue(GEN.provGuess()!=="off");openTicket(MI)}else if(a==='retry')loadMission(MI);else if(a==='stay'){if(SOC)SOC.paused=false}});
document.addEventListener('keydown',e=>{if(e.key==='Escape'&&!$('#modal').hidden&&$('#modal').dataset.b){$('#modal').hidden=true;if(SOC)SOC.paused=false}});
$('#bBrief').onclick=showBrief;
$('#bHint').onclick=()=>{const h=M.def.hints||[];const d=CD();if(!h.length)return;const mx=Math.min(h.length,M.tier.hints);if((M.hintIdx||0)>=mx){toast(mx?M.tier.n+TL(': ipucu limiti bitdi (')+mx+')':M.tier.n+TL(': bu səviyyədə ipucu yoxdur — özün araşdır'),'bad');sfx('bad');return}const i=Math.min(M.hintIdx||0,h.length-1);if((M.hintIdx||0)<h.length){M.hints=Math.min(2,M.hints+(M.hintIdx>=h.length?0:1));M.hintIdx=(M.hintIdx||0)+1}
 print(d,TL('» İpucu ')+(i+1)+'/'+h.length+': '+h[i],'sim');renderTerm();toast(TL('İpucu ')+(i+1)+': '+h[i],'gold')};
let rs=0;$('#bReset').onclick=()=>{const b=$('#bReset');if(rs){clearTimeout(rs);rs=0;b.textContent=TL('Sıfırla');loadMission(MI);toast(TL('Missiya sıfırlandı'));return}b.textContent=TL('Təsdiqlə?');rs=setTimeout(()=>{rs=0;b.textContent=TL('Sıfırla')},3000)};
$('#devSel').onchange=e=>select(e.target.value);
$('#bDesk').onclick=()=>openDesk();{const b=$('#bCr');if(b)b.onclick=()=>crModal()}$('#bPam').onclick=()=>pamModal();
function setView(v){view=v;$('#tabC').classList.toggle('on',v==='code');$('#code').hidden=v!=='code';if(v==='code')window.PYUI.render();$('#tabT').classList.toggle('on',v==='cli');$('#tabG').classList.toggle('on',v==='gui');$('#tabS').classList.toggle('on',v==='soc');$('#term').hidden=v!=='cli';$('#gui').hidden=v!=='gui';$('#soc').hidden=v!=='soc';if(v==='gui')renderGui();if(v==='cli')renderTerm()}
$('#tabT').onclick=()=>{setView('cli');cmd.focus()};$('#tabC').onclick=()=>setView('code');$('#tabG').onclick=()=>setView('gui');$('#tabS').onclick=()=>setView('soc');
$('#gui').addEventListener('click',guiEvt);$('#gui').addEventListener('change',guiEvt);
$('#gui').addEventListener('keydown',e=>{if(e.key==='Enter'&&e.target.tagName==='INPUT'){const b=e.target.closest('tr')&&e.target.closest('tr').querySelector('button.gb');if(e.target.dataset.a)e.target.blur();else if(b)b.click()}});

/* ---------- SOC / SIEM ---------- */
const ACT={block:TL('Mənbə IP-ni firewall-da blokla'),isolate:TL('Hostu şəbəkədən təcrid et (EDR)'),disable:TL('Hesabı dondur və şifrəni sıfırla'),ratelimit:TL('DoS qorumasını aktivləşdir (SYN cookies, rate-limit)'),fp:TL('Yalançı həyəcan — qeyd et və bağla')};
const extIp=()=>pick(['45.155.205.','185.220.101.','91.240.118.','103.145.13.','194.26.29.','5.188.206.','141.98.11.'])+rnd(2,254);
const USERS=['aysel.m','kamran.h','nigar.a','elvin.r','tural.q','lale.s'];
const INT={PCA:'10.0.0.21',PCB:'10.0.0.22'};
let clock=0;const ts=()=>{const s=clock;return '2026-12-15 '+String(Math.floor(s/3600)%24).padStart(2,'0')+':'+String(Math.floor(s/60)%60).padStart(2,'0')+':'+String(s%60).padStart(2,'0')};
const TPL={
 spray:{t:TL('Password spray'),sev:'Yüksək',ans:'block',src:'ext',tgt:'WEB',ev:x=>[...USERS.slice(0,5).map(u=>'AUTH  O365 login FAILED user='+u+' src='+x.ip+' reason=bad_password'),'THREAT identity src='+x.ip+' name="Password Spray (1 password, 48 accounts)" severity=high'],
  why:TL('Bir xarici IP eyni şifrəni çox sayda fərqli hesabda sınayır — password spray. Hər hesabda 1-2 cəhd olduğu üçün hesab kilidlənmir. Mənbə IP bloklanmalıdır.')},
 travel:{t:TL('Mümkünsüz səyahət (impossible travel)'),sev:'Yüksək',ans:'disable',src:'ext',tgt:'WEB',ev:x=>['AUTH  VPN login SUCCESS user='+x.u+' src=94.20.'+rnd(1,250)+'.'+rnd(2,250)+' geo=AZ (Bakı) time=09:02','AUTH  O365 login SUCCESS user='+x.u+' src='+x.ip+' geo=BR (São Paulo) time=09:19 device=new','THREAT identity user='+x.u+' name="Impossible travel: 11 400 km in 17 min" severity=high'],
  why:TL('Eyni hesab 17 dəqiqə fərqlə Bakıdan və Braziliyadan, yeni cihazla daxil olub — fiziki olaraq mümkün deyil. Şifrə oğurlanıb: hesabı dondurun, sessiyaları sıfırlayın.')},
 malware:{t:TL('Zərərli fayl yükləndi və işə düşdü'),sev:'Kritik',ans:'isolate',src:'int',host:'PCB',ev:x=>['URL   src='+INT.PCB+' GET http://'+x.ip+'/invoice_'+rnd(1000,9999)+'.zip','FILE  host='+INT.PCB+' extracted invoice.pdf.exe sha256=9f2c…e81a','PROC  host='+INT.PCB+' invoice.pdf.exe → powershell.exe -enc JABjAD0A…','THREAT host='+INT.PCB+' name="Trojan.AgentTesla" action=alert severity=critical'],
  why:TL('İstifadəçi "faktura" adlı arxivdən .pdf.exe faylını açıb, o da gizli PowerShell əmri işə salıb — troyan. Host təcrid olunmalıdır ki, məlumat oğurlamasın və yayılmasın.')},
 dnstun:{t:TL('DNS tunel şübhəsi'),sev:'Yüksək',ans:'isolate',src:'int',host:'PCA',ev:x=>[...range(1,4).map(()=>'DNS   query src='+INT.PCA+' qname='+Math.random().toString(36).slice(2,14)+Math.random().toString(36).slice(2,14)+'.t.datasync-cdn.net type=TXT len=212'),'ANOMALY dns src='+INT.PCA+' queries=4 800/h unique_subdomains=4 790 (baseline 40/h)'],
  why:TL('Bir host saatda minlərlə uzun, təsadüfi alt-domenə TXT sorğusu göndərir — məlumat DNS vasitəsilə çıxarılır (DNS tunneling). Hostu təcrid edin.')},
 privesc:{t:TL('Şübhəli admin hüququ'),sev:'Kritik',ans:'disable',src:'ext',tgt:'WEB',ev:x=>['AUTH  user='+x.u+' src='+x.ip+' login SUCCESS geo=RU','AD    user='+x.u+' added user='+x.u+' to group "Domain Admins"','AD    user='+x.u+TL(' yeni hesab yaratdı: svc-backup2 (heç bir tiket yoxdur)')],
  why:TL('Adi istifadəçi hesabı xarici IP-dən girib özünü "Domain Admins" qrupuna əlavə edir və yeni hesab yaradır — hesab ələ keçirilib. Dərhal dondurun və yaradılan hesabı yoxlayın.')},
 miner:{t:TL('Kriptomayner aktivliyi'),sev:'Orta',ans:'isolate',src:'int',host:'PCB',ev:x=>['PROC  host='+INT.PCB+' xmrig.exe cpu=98% parent=svchost.exe','TRAFFIC allow src='+INT.PCB+' dst=pool.supportxmr.com:3333 app=stratum','THREAT host='+INT.PCB+' name="CoinMiner.XMRig" severity=medium'],
  why:TL('Host prosessorun 98%-ni kriptovalyuta hasilatına sərf edir və mining pool-a qoşulur. Bu, sistemə zərərli proqram düşdüyünü göstərir — hostu təcrid edib təmizləyin.')},
 fp_pentest:{t:TL('Xarici skan (pentest)'),sev:'Orta',ans:'fp',src:'int2',ev:x=>['THREAT scan src=198.51.100.77 name="Web Vulnerability Scan" count=2 300/10m severity=medium',TL('CHANGE ticket CHG-5120 approved: "İllik pentest, SecureLab MMC, mənbə 198.51.100.77, bu gün 10:00-18:00"')],
  why:TL('Skan təsdiqlənmiş pentest şirkətinin, razılaşdırılmış IP və vaxt pəncərəsindən gəlir. Planlı fəaliyyətdir — yalançı həyəcan. Bloklamaq pentesti pozardı.')},
 fp_vpn:{t:TL('Xaricdən giriş'),sev:'Aşağı',ans:'fp',src:'int2',ev:x=>['AUTH  VPN login SUCCESS user='+x.u+' src=31.'+rnd(1,250)+'.'+rnd(1,250)+'.'+rnd(2,250)+' geo=TR (İstanbul) mfa=passed device=known',TL('HR    ')+x.u+TL(': ezamiyyət, İstanbul, 14–18 dekabr (təsdiqlənib)')],
  why:TL('Giriş tanınmış cihazdan, MFA ilə olub və işçinin təsdiqlənmiş ezamiyyəti var. Yalançı həyəcandır.')},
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

/* test bridge: only on a local dev server, never in production */
if(/^(localhost|127\.0\.0\.1)$/.test(location.hostname))window.__nx={rk:o=>{if(o){Object.assign(P,o);TSPLIT=null}return {h:tierHeld(),b:brk(),keys:TIERS.map(t=>tierKeys(t.l).length),sol:TIERS.map(t=>tierSolved(t.l)),need:TIERS.map(t=>tierNeed(t.l)),req:TIERS.map(t=>tierReq(t.l)),tk:TIERS.map(t=>tierKeys(t.l)),hold:holdOf(),rk:P.rk,ring:xpFrac(P.xp),why:TIERS.map(t=>tierWhy(t))}},legacyRk:()=>{let k=1;while(k<TIERS.length&&legacyOpen(k+1))k++;return k},nw:()=>nwLoad(),nwr:()=>NWR,mode:m=>{P.mode=m},evid:t=>evCheck(t),close:()=>closeTicket(),mst:()=>({mode:M.mode,cf:M.cf,allOk:M.allOk,fin:M.finished,cmds:M.cmds,tFix:M.tFix}),dbr:()=>debriefHtml(),x1c:only=>x1Changed(only),base:()=>(M&&M.base)||{},dev:id=>W.devs[id],pr:(a,ip,p,port)=>{const r=probe(W.devs[a],ip2n(ip),p,port);return {ok:r.ok,why:r.why||''}},deploy:id=>{const d=W.devs[id];d.ad=JSON.parse(JSON.stringify(d.ac));d.adirty=false;check()},requeue:()=>{for(let i=MS.length-1;i>=0;i--)if(MS[i].gen&&!P.stars[MS[i].id])MS.splice(i,1);GEN.G.list=GEN.G.list.filter(r=>P.stars[r.id]);reorder();return ensureQueue(true)},tpl:k=>TPL[k]&&TPL[k].ev({ip:"1.2.3.4",u:"test.u"}).length,gen:(fam,seed,vi)=>{const rec={id:"gt"+seed+"_"+vi,fam,seed,vi,ai:{}};MS.push(genMake(rec));reorder();return MS.length-1},ms:()=>MS.length,m:i=>MS[i],genNew:a=>genNew(a),solve:id=>{const m=MS.find(x=>x.id===id);P.stars[id]=3;if(m&&m.gen){const f=m.gen.fam;P.fs=P.fs||{};P.fs[f]=P.fs[f]||{n:0,st:0,h:0};P.fs[f].n++}},open:()=>MS.filter(m=>m.gen&&!P.stars[m.id]).map(m=>m.gen.fam),allowed:()=>Object.keys(GEN.FAM).filter(f=>famOk(f)&&tierOpen(famTier(f))),crset:o=>{M.cr=Object.assign({at:++crSeq,out:''},o);check()},crout:v=>{if(M.cr)M.cr.out=v;check()},run:(id,cmds)=>{const x=W.devs[id];if(gated(x)){x.sess=true;x.root=true;x.sudoOk=true;x.enOk=true}select(id);cmds.forEach(c=>run(c))},load:(i,v)=>loadMission(i,v),rca:k=>rcaDone([].concat(k)),v:()=>M.v&&M.v.k,jrun:cmds=>{cur='JUMP';cmds.forEach(c=>run(c))},cred:()=>creds(),cur:()=>cur,desk:()=>openDesk(),st:()=>({done:M.done,fin:M.finished,v:M.v&&M.v.k}),log:id=>W.devs[id].log.map(l=>l[1]).join('\n')};

/* ---------- NetDesk (ITSM portal) ---------- */
let DF='mine',DT=null;
const grpOf=m=>m.tk.grp||(m.k==='soc'?'Security Operations (SOC)':/Security/.test(m.tk.cat0||m.tk.cat)?'Security Engineering':/Development/.test(m.tk.cat0||m.tk.cat)?'Automation / DevOps':/Windows/.test(m.tk.cat0||m.tk.cat)?'Windows / Server Ops':/Server/.test(m.tk.cat0||m.tk.cat)?'Linux / Server Ops':'Network Operations (NOC)');
const pcl=m=>'p'+((m.tk.pri.match(/P(\d)/)||[0,3])[1]);
function stOf(i){const m=MS[i];if(P.stars[m.id])return['done',m.k==='soc'?TL('Təhvil verilib'):/^CHG/.test(m.tk.id)?'Closed':'Resolved'];if(M&&MI===i&&W&&!M.finished)return['wip',TL('İcrada')];if(unlocked(i))return['new',TL('Yeni')];return['wait',TL('Gözləmədə')]}
function showWork(){$('#desk').hidden=true;$('main.game').hidden=false;renderMap();if(NWR)NWR.timer()}
function openDesk(){DT=null;$('main.game').hidden=true;$('#desk').hidden=false;if(SOC)SOC.paused=true;renderDesk()}
function openTicket(i){DT=i;$('main.game').hidden=true;$('#desk').hidden=false;if(SOC)SOC.paused=true;renderDesk();$('#desk').scrollTop=0}
function renderDesk(){
 const all=MS.map((m,i)=>({m,i,st:stOf(i)}));
 const kp=[[TL('Açıq tiketlər'),all.filter(x=>x.st[0]!=='done').length],[TL('Növbəmdə (yeni)'),all.filter(x=>x.st[0]==='wip'||x.m.gen&&x.st[0]==='new').length],[TL('P1 / P2 açıq'),all.filter(x=>x.st[0]!=='done'&&/P[12]/.test(x.m.tk.pri)).length],[TL('Həll edilib'),all.filter(x=>x.st[0]==='done').length]];
 $('#dkKpi').innerHTML=kp.map(([a,b])=>'<div><b>'+b+'</b><span>'+a+'</span></div>').join('');
 document.querySelectorAll('#desk nav button').forEach(b=>b.classList.toggle('on',b.dataset.f===DF&&DT==null));
 if(DT!=null){$('#dkList').hidden=true;$('#dkForm').hidden=false;$('#dkForm').innerHTML=ticketHtml(DT);return}
 $('#dkList').hidden=false;$('#dkForm').hidden=true;
 const rows=ORDER.map(i=>all[i]).filter(x=>DF==='all'||(DF==='done'?x.st[0]==='done':DF==='train'?!x.m.gen:x.st[0]==='wip'||x.m.gen&&x.st[0]==='new'));
 const tbar='<div class="dk-tiers">'+TIERS.map(t=>{const o=tierOpen(t.l);const dn=tierSolved(t.l)+'/'+tierKeys(t.l).length;return '<div class="'+(o?'on':'lk')+'"><b>'+esc(t.n)+'</b><span>'+(o?dn+TL(' fərqli tapşırıq ≥2★')+(t.sla?' · SLA '+t.sla+TL(' dəq'):'')+' · '+(t.hints?TL('ipucu ≤')+t.hints:TL('ipucusuz'))+' · XP ×'+t.mult:'🔒 '+tierWhy(t))+'</span></div>'}).join('')+'</div>';
 let lastT=0;
 const ago=i=>[12,34,58,75,96,130,160,190,240,280,320,365,410,470,520,600,700,820,900][i%19];
 $('#dkList').innerHTML=tbar+(DF==='mine'&&!Object.keys(P.stars).length&&myTrack()==='developer'?TL('<div class="dk-tip"><b>Xoş gəldin, developer!</b> Bu sənin NetDesk növbəndir. Tiketi aç → <b>Özümə təyin et</b> → <b>Python</b> tabında funksiyanı yaz → <b>Testləri işə sal</b>. Bütün testlər keçəndə tiket həll olunur. Kod brauzerdə real Python 3 ilə işləyir.</div>'):'')+(DF==='mine'&&!Object.keys(P.stars).length&&myTrack()!=='developer'?TL('<div class="dk-tip"><b>Xoş gəldin, mühəndis!</b> Bu sənin NetDesk növbəndir. Tiketi aç → <b>Özümə təyin et</b> → jump host terminalından cihaza <code>ssh</code> ilə qoşul (parol tiketin PAM bölməsindədir) → işi gör. Qəbul meyarları yerinə yetiriləndə tiketi həll edirsən.</div>'):'')+
  (rows.length?TL('<div class="dk-tw"><table class="dk"><thead><tr><th>Nömrə</th><th>Qısa təsvir</th><th class="hs">Prioritet</th><th class="hm">Növ</th><th>Vəziyyət</th><th class="hm">Təyinat qrupu</th><th class="hm">Sorğu edən</th><th class="hm">Yenilənib</th></tr></thead><tbody>')+
  rows.map(({m,i,st})=>{const tl=(m.gen?'g':'s')+tierOf(m).l;const hd=tl!==lastT?'<tr class="tier"><td colspan="8">'+(m.gen?TL('Canlı növbə'):TL('Təlim kursu'))+' · '+esc(tierOf(m).n)+(tierOpen(tierOf(m).l)?'':' · 🔒 '+tierWhy(tierOf(m)))+'</td></tr>':'';lastT=tl;return hd+'<tr class="r'+(st[0]==='wait'?' lk':'')+'" data-t="'+i+'" tabindex="0"><td><span class="num">'+esc(m.tk.id)+'</span></td><td><b>'+esc(m.t)+'</b><small>'+difHtml(m)+' · '+esc(m.tag)+'</small></td><td class="hs"><span class="pc '+pcl(m)+'">'+esc(m.tk.pri)+'</span></td><td class="hm">'+esc(m.tk.type)+'</td><td><span class="stc s-'+st[0]+'">'+st[1]+'</span>'+(P.stars[m.id]?' <span class="dst">'+'★'.repeat(P.stars[m.id])+'</span>':'')+'</td><td class="hm">'+esc(grpOf(m))+'</td><td class="hm">'+esc(m.tk.req)+'</td><td class="hm">'+ago(i)+TL(' dəq əvvəl</td></tr>')}).join('')+'</tbody></table></div>':TL('<div class="dk-empty">Bu siyahıda tiket yoxdur.</div>'))}
function ticketHtml(i){
 const m=MS[i],T=m.tk,st=stOf(i),chg=/^CHG/.test(T.id),soc=m.k==='soc',c=(()=>{const n=(T.id.match(/\d+/)||['0'])[0].slice(-4);return{net:{u:'netadmin',p:'Nt#'+n+'!Az'},lx:{u:'sysadmin',p:'Lx#'+n+'!Az'},win:{u:'winadmin',p:'Wn#'+n+'!Az'}}})();
 const cis=m.devs.filter(d=>d[1]!=='cloud');let k=0;const ci=cis.map(([id,t,,,o])=>{o=o||{};const g=['router','fw','switch','server'].includes(t);const ip=g&&o.mg!==null?'10.99.'+mgN(i)+'.'+(10+k++):null;return [TL(o.name||id),typOf(t,o.app||o.os),ip,t==='pc'?TL('Uzaq dəstək'):t==='attacker'?'Pentest VM':ip?'SSH':TL('Konsol')+(o.fresh?' (factory default)':'')]});
 const wn=(P.notes&&P.notes[m.id])||null,live=M&&MI===i&&!st[0].startsWith('done')?M.audit:[];
 const crit=soc?[TL('Hər alert üçün sübutlara bax və düzgün cavab addımını seç'),TL('Xidmət sağlamlığını qoru'),TL('Dəqiqlik ≥ 70%')]:m.objs.map(o=>o[0]);
 const doneC=(M&&MI===i&&M.mode!=='oncall')?M.done:[]; /* on-call: the live checks stay hidden here too */
 const act=[[TL('Sorğu edən'),T.req+TL(' tiketi yaratdı')],[TL('Sistem'),TL('Təyinat qrupu: ')+grpOf(m)]].concat(live.map(x=>[TL('Siz · ')+x[0],x[1]])).concat(st[0]==='done'&&wn?wn.a.map(x=>[TL('Siz · ')+x[0],x[1]]):[]);
 let btn='';
 const ocb=m.k==='net'?'<button class="dbtn sec" data-d="start" data-mo="oncall" data-i="'+i+'" title="'+TL('Yoxlamalar yalnız bağlayanda; ×1.5 XP')+'">'+TL('Növbətçi rejimində başla (×1.5 XP)')+'</button>':'';
 if(st[0]==='new')btn='<button class="dbtn" data-d="start" data-mo="practice" data-i="'+i+TL('">Özümə təyin et və işə başla</button>')+ocb;
 else if(st[0]==='wip')btn=TL('<button class="dbtn" data-d="work">İş sahəsinə qayıt</button>');
 else if(st[0]==='done')btn='<button class="dbtn sec" data-d="start" data-mo="practice" data-i="'+i+TL('">Yenidən aç (təkrar oyna)</button>')+ocb;
 else btn='<span class="dk-lock">'+esc(tierOf(m).n)+TL(' bağlıdır: ')+esc(tierWhy(tierOf(m)))+'</span>';
 const fld=(l,v)=>'<div><label>'+l+'</label><div>'+esc(v)+'</div></div>';
 return TL('<div class="dk-form"><div class="dk-fh"><button class="dbtn sec" data-d="back">← Siyahı</button><span class="num">')+esc(T.id)+'</span><h2>'+esc(m.t)+'</h2><span class="pc '+pcl(m)+'">'+esc(T.pri)+'</span><span class="stc s-'+st[0]+'">'+st[1]+'</span>'+btn+'</div>'+
 '<div class="dk-fb"><div>'+
  '<div class="fld">'+fld(TL('Növ'),T.type)+fld(TL('Sorğu edən'),T.req)+fld(TL('Kateqoriya'),T.cat)+fld(chg?TL('Dəyişiklik pəncərəsi'):soc?TL('Növbə'):TL('SLA (həll müddəti)'),T.sla)+fld(TL('Çətinlik'),'●'.repeat(difOf(m))+'○'.repeat(5-difOf(m))+' '+TL(DIFN[difOf(m)]))+fld(TL('Səviyyə'),tierOf(m).n+(tierOf(m).sla&&!soc?' · SLA '+tierOf(m).sla+TL(' dəq'):''))+fld(TL('Təyinat qrupu'),grpOf(m))+fld(TL('Təyin edilib'),st[0]==='new'||st[0]==='wait'?'—':TL('netadmin (siz)'))+'</div>'+
  (m.gen&&m.gen.note&&m.gen.note[LANG]?'<div class="dk-sec"><h4>'+TL('Növbə rəhbərinin qeydi')+'</h4><div class="note">'+esc(m.gen.note[LANG])+'</div></div>':'')+TL('<div class="dk-sec"><h4>Təsvir</h4><div class="desc">')+esc(m.story)+'</div></div>'+
  (m.note?'<div class="dk-sec"><h4>'+(chg?TL('Texniki plan / LLD'):TL('Texniki qeyd / standart'))+'</h4><div class="note">'+esc(m.note)+'</div></div>':'')+
  '<div class="dk-sec"><h4>'+(chg?TL('Uğur meyarları (post-check)'):TL('Qəbul meyarları'))+'</h4><ul class="crit">'+crit.map((x,j)=>'<li class="'+(st[0]==='done'||doneC[j]?'ok':'')+'">'+esc(x)+'</li>').join('')+'</ul></div>'+
  (st[0]==='done'&&!soc?TL('<div class="dk-sec"><h4>Həll qeydi</h4><div class="note"><b>Həll kodu:</b> ')+(chg?TL('Successful — dəyişiklik planlaşdırıldığı kimi icra edildi'):'Solved (Permanently)')+'<br>'+esc(m.learn||'')+'</div></div>':'')+
 '</div><aside>'+
  (soc?'':TL('<div class="dk-sec"><h4>Konfiqurasiya elementləri (CMDB)</h4><table class="ci"><tr><th>CI</th><th>Növ</th><th>İdarəetmə</th></tr>')+ci.map(x=>'<tr><td><b>'+esc(x[0])+'</b></td><td>'+esc(x[1])+'</td><td>'+(x[2]?'<code>'+x[2]+'</code>':esc(x[3]))+'</td></tr>').join('')+'</table></div>')+
  (soc?'':TL('<div class="dk-sec"><h4>Giriş məlumatları · PAM</h4><div class="pam">')+
   (ci.some(x=>['router','firewall','switch'].includes(x[1]))?TL('<div class="acc"><span>Şəbəkə cihazları</span><code>')+c.net.u+'</code><code class="pw" data-p="'+esc(c.net.p)+TL('">••••••••</code><button class="dbtn sec sm" data-d="pw">Göstər</button></div>')+'<div class="acc"><span>enable secret</span><code>—</code><code class="pw" data-p="'+esc(c.net.p)+TL('">••••••••</code><button class="dbtn sec sm" data-d="pw">Göstər</button></div>'):'')+
   (ci.some(x=>x[1]==='Linux server')?TL('<div class="acc"><span>Linux (sudo)</span><code>')+c.lx.u+'</code><code class="pw" data-p="'+esc(c.lx.p)+TL('">••••••••</code><button class="dbtn sec sm" data-d="pw">Göstər</button></div>'):'')+
   (ci.some(x=>x[1]==='Windows Server')?TL('<div class="acc"><span>Windows (lokal admin)</span><code>')+c.win.u+'</code><code class="pw" data-p="'+esc(c.win.p)+TL('">••••••••</code><button class="dbtn sec sm" data-d="pw">Göstər</button></div>'):'')+
   TL('<small>Bütün cihazlara giriş jump host-dan: <code>noc-jump01</code></small></div></div>'))+
  TL('<div class="dk-sec"><h4>Fəaliyyət jurnalı</h4><ul class="act">')+act.slice(-12).map(x=>'<li><b>'+esc(x[0])+'</b>'+esc(x[1])+'</li>').join('')+'</ul></div>'+
 '</aside></div></div>'}
$('#desk').addEventListener('click',e=>{const nb=e.target.closest('nav button');if(nb){DF=nb.dataset.f;DT=null;sfx('click');renderDesk();return}
 const tr=e.target.closest('tr.r');if(tr){DT=+tr.dataset.t;sfx('click');renderDesk();$('#desk').scrollTop=0;return}
 const b=e.target.closest('[data-d]');if(!b)return;const a=b.dataset.d;sfx('click');
 if(a==='back'){DT=null;renderDesk()}
 else if(a==='work'){showWork();if(SOC)SOC.paused=false;if(view!=='soc')cmd.focus()}
 else if(a==='gen'){const ni=genNew(true);if(ni<0){toast(TL('Bu peşə üçün tapşırıqlar hazırlanır'));return}DT=ni;renderDesk();renderList();$('#desk').scrollTop=0;toast(MS[ni].tk.id+TL(' · yeni tiket yaradıldı'))}
 else if(a==='start'){P.mode=b.dataset.mo==='oncall'?'oncall':'practice';loadMission(+b.dataset.i);audit(TL('Tiket özünə təyin edildi, iş başladı'));toast(MS[MI].tk.id+TL(' · İcrada'))}
 else if(a==='pw'){const c=b.parentNode.querySelector('.pw');const sh=c.textContent.startsWith('•');c.textContent=sh?c.dataset.p:'••••••••';b.textContent=sh?TL('Gizlət'):TL('Göstər');if(sh)audit(TL('PAM: parol götürüldü (check-out)'))}});
$('#desk').addEventListener('keydown',e=>{if(e.key==='Enter'){const tr=e.target.closest('tr.r');if(tr)tr.click()}});

/* ---------- boot ---------- */
function applyLang(){document.documentElement.lang=LANG;document.querySelectorAll('[data-i]').forEach(e=>{e.textContent=TL(e.textContent.trim())});
 document.querySelectorAll('[aria-label],[placeholder]').forEach(e=>{['aria-label','placeholder'].forEach(k=>{const v=e.getAttribute(k);if(v&&k!=='aria-label'||v&&e.id!=='lang')e.setAttribute(k,TL(v))})});
 const ls=$('#lang');ls.value=LANG;ls.onchange=()=>{try{localStorage.setItem('netops-lang',ls.value)}catch(e){}location.reload()}}
function start(data){
 applyLang();
 loadP();if(data&&data.P)Object.assign(P,data.P);{const u=ACC();setCareer(u&&u.prof)}for(let i=MS.length-1;i>=0;i--)if(!inTrack(MS[i]))MS.splice(i,1);reorder();genBoot();rankMigrate();renderHud();
 window.claude&&window.claude.hot&&window.claude.hot.snapshot&&window.claude.hot.snapshot(()=>({P}));
 openDesk();preview()}
/* admin panel → "Oyunda aç": open one task family right away (admins only) */
function preview(){const m=/^#preview=([a-z0-9]{2,4})$/.exec(location.hash||'');if(!m)return;history.replaceState(null,'',location.pathname+location.search);
 const u=ACC();if(!u||u.role!=='admin'){toast(TL('Önbaxış yalnız admin üçündür'));return}if(!window.GENF[m[1]]||!GEN.FAM[m[1]]){toast(TL('Belə tapşırıq yoxdur: ')+m[1]);return}
 const ni=genNew(true,m[1]);if(ni<0)return;DT=ni;renderDesk();renderList();toast(TL('Admin önbaxış: ')+MS[ni].tk.id+' · '+m[1])}
function acctHud(){const A=window.NACC;if(A&&A.user&&A.hud)A.hud()}
if(window.claude&&window.claude.hot&&window.claude.hot.ready)window.claude.hot.ready(start);
else if(window.NACC&&window.NACC.need())window.NACC.gate(A=>{A.state(()=>({P,G:{list:GEN.G.list}}));start({});acctHud()});
else start(window.claude&&window.claude.hot&&window.claude.hot.data||{});
}
