/* NetOps — Windows Server simulation: PowerShell (and classic cmd tools) plus a Server Manager style GUI.
   Loaded before app.js; uses the simulator core from app.js (W, probe, setIp, ip2n, n2ip, ...) at run time.
   Host model on the device: svc{name:{port,on,start,desc,disp}}, users{}, groups{}, wfw[] (firewall rules),
   events[] (Security log), tasks{} (Task Scheduler), dns[]. */
'use strict';
(function(){
const X=()=>window.NX;
const probe=(...a)=>X().probe(...a),setIp=(...a)=>X().setIp(...a),ip2n=(...a)=>X().ip2n(...a),n2ip=(...a)=>X().n2ip(...a),lmask=(...a)=>X().lmask(...a),mlen=(...a)=>X().mlen(...a),
 same=(...a)=>X().same(...a),esc=(...a)=>X().esc(...a),print=(...a)=>X().print(...a),toast=(...a)=>X().toast(...a),changed=(...a)=>X().changed(...a),audit=(...a)=>X().audit(...a),animProbe=(...a)=>X().animProbe(...a);
const lc=s=>String(s==null?'':s).toLowerCase();
const wild=(pat,s)=>{const re=new RegExp('^'+String(pat).replace(/[.+^${}()|[\]\\]/g,'\\$&').replace(/\*/g,'.*').replace(/\?/g,'.')+'$','i');return re.test(String(s))};
const SVCNAME={W3SVC:'World Wide Web Publishing Service',TermService:'Remote Desktop Services',WinRM:'Windows Remote Management (WS-Management)',Spooler:'Print Spooler',
 MSSQLSERVER:'SQL Server (MSSQLSERVER)',sshd:'OpenSSH SSH Server',RemoteRegistry:'Remote Registry',DNS:'DNS Server',DHCPServer:'DHCP Server',LanmanServer:'Server',
 TlntSvr:'Telnet',FTPSVC:'Microsoft FTP Service',SNMP:'SNMP Service',wuauserv:'Windows Update',WinDefend:'Microsoft Defender Antivirus Service'};
const disp=(n,s)=>s.disp||SVCNAME[n]||n;
const clone=o=>JSON.parse(JSON.stringify(o||{}));
/* ---------- model ---------- */
function winInit(d,o){
 d.os='win';d.users=clone(o.users);d.groups=clone(o.groups);d.tasks=clone(o.tasks);d.events=(o.events||[]).slice();d.wfw=clone(o.wfw||[]);d.dns=(o.dns||[]).slice();
 Object.entries(d.svc).forEach(([n,s])=>{if(!s.start)s.start=s.on?'Automatic':'Manual'});
 if(!d.groups.Administrators)d.groups.Administrators=['Administrator'];if(!d.groups.Users)d.groups.Users=[];
 if(!d.users.Administrator)d.users.Administrator={en:true,desc:'Built-in account for administering the computer/domain'};
 if(!d.users.Guest)d.users.Guest={en:false,desc:'Built-in account for guest access to the computer/domain'}}
window.winInit=winInit;
/* inbound filter: an enabled Block rule that matches wins; otherwise the traffic is allowed (built-in allow rules cover the installed roles) */
function fwMatch(r,pk){if(!r.en||r.dir!=='Inbound')return false;if(r.p&&r.p!=='Any'&&lc(r.p)!==pk.p)return false;
 if(r.port!=null&&pk.dp!==r.port)return false;if(r.ra&&!same(pk.src,r.ra.a,r.ra.m))return false;return true}
window.winFwOk=(d,pk)=>!d.wfw.some(r=>r.act==='Block'&&fwMatch(r,pk));
function parseRA(v){v=String(v||'').trim();if(!v||lc(v)==='any')return null;const [a,l]=v.split('/');const n=ip2n(a);if(n==null)return undefined;const len=l==null?32:+l;if(!(len>=0&&len<=32))return undefined;return {a:n&lmask(len),m:lmask(len)}}
const raTxt=r=>r?n2ip(r.a)+(r.m===0xFFFFFFFF?'':'/'+mlen(r.m)):'Any';
/* a reboot: services start only when their startup type is Automatic */
function reboot(d){Object.values(d.svc).forEach(s=>{s.on=s.start==='Automatic'});Object.values(d.tasks).forEach(t=>{if(t.st!=='Disabled')t.st='Ready'});X().W.ver++}
/* ---------- objects + formatting ---------- */
const O={
 svc:(n,s)=>({_t:'svc',Status:s.on?'Running':'Stopped',Name:n,DisplayName:disp(n,s),StartType:s.start}),
 user:(n,u)=>({_t:'user',Name:n,Enabled:u.en?'True':'False',Description:u.desc||'',LastLogon:u.last||''}),
 grp:n=>({_t:'grp',Name:n,Description:''}),
 mem:(g,u)=>({_t:'mem',ObjectClass:'User',Name:'NETOPS\\'+u,PrincipalSource:'Local'}),
 fw:r=>({_t:'fw',Name:r.id,DisplayName:r.name,Enabled:r.en?'True':'False',Direction:r.dir,Action:r.act,Protocol:r.p||'Any',LocalPort:r.port==null?'Any':String(r.port),RemoteAddress:raTxt(r.ra)}),
 ev:e=>({_t:'ev',TimeCreated:e.t,Id:e.id,LevelDisplayName:e.lvl||'Information',Message:e.msg,TargetUserName:e.user||'',IpAddress:e.ip||'-'}),
 task:(n,t)=>({_t:'task',TaskPath:t.path||'\\',TaskName:n,State:t.st||'Ready',Author:t.author||'',Execute:t.exec||'',Arguments:t.args||''}),
 ip:d=>({_t:'ip',IPAddress:d.ifs.eth0.ip!=null?n2ip(d.ifs.eth0.ip):'169.254.13.7',InterfaceAlias:'Ethernet',AddressFamily:'IPv4',PrefixLength:d.ifs.eth0.ip!=null?mlen(d.ifs.eth0.mask):16,PrefixOrigin:d.ifs.eth0.ip!=null?'Manual':'WellKnown'}),
 tcp:(n,s)=>({_t:'tcp',LocalAddress:'0.0.0.0',LocalPort:s.port,RemoteAddress:'0.0.0.0',RemotePort:0,State:'Listen',OwningProcess:1000+s.port%900,Service:n})};
const COLS={svc:['Status','Name','DisplayName'],user:['Name','Enabled','Description'],grp:['Name','Description'],mem:['ObjectClass','Name','PrincipalSource'],
 fw:['DisplayName','Enabled','Direction','Action','Protocol','LocalPort','RemoteAddress'],ev:['TimeCreated','Id','LevelDisplayName','Message'],task:['TaskPath','TaskName','State'],
 ip:['IPAddress','InterfaceAlias','PrefixLength','PrefixOrigin'],tcp:['LocalAddress','LocalPort','State','OwningProcess'],grpc:['Count','Name'],meas:['Count'],str:null};
const keysOf=o=>Object.keys(o).filter(k=>k!=='_t');
function fmtTable(rows,cols){if(!rows.length)return '';cols=cols||COLS[rows[0]._t]||keysOf(rows[0]);
 const w=cols.map(c=>Math.min(c==='Message'?60:48,Math.max(c.length,...rows.map(r=>String(r[c]==null?'':r[c]).split('\n')[0].length))));
 const cut=(s,n)=>{s=String(s==null?'':s).split('\n')[0];return s.length>n?s.slice(0,n-3)+'...':s};
 return '\n'+cols.map((c,i)=>c.padEnd(w[i])).join(' ')+'\n'+cols.map((c,i)=>'-'.repeat(c.length).padEnd(w[i])).join(' ')+'\n'+rows.map(r=>cols.map((c,i)=>cut(r[c],w[i]).padEnd(w[i])).join(' ').trimEnd()).join('\n')+'\n'}
function fmtList(rows,cols){return rows.map(r=>{const k=cols||keysOf(r);const w=Math.max(...k.map(x=>x.length));return k.map(x=>x.padEnd(w)+' : '+String(r[x]==null?'':r[x])).join('\n')}).join('\n\n')}
function show(v){if(v==null)return '';if(typeof v==='string')return v;if(!Array.isArray(v))v=[v];if(!v.length)return '';
 if(v.every(x=>typeof x!=='object'))return v.join('\n');if(v[0]._fmt==='list')return fmtList(v,v[0]._cols);return fmtTable(v,v[0]._cols)}
/* ---------- parsing ---------- */
function splitPipes(s){const o=[];let cur='',q=null,b=0;for(const ch of s){if(q){cur+=ch;if(ch===q)q=null;continue}if(ch==='"'||ch==="'"){q=ch;cur+=ch;continue}if(ch==='{'||ch==='(')b++;if(ch==='}'||ch===')')b--;if(ch==='|'&&b===0){o.push(cur.trim());cur='';continue}cur+=ch}o.push(cur.trim());return o.filter(Boolean)}
function toks(s){const o=[];let cur='',q=null,b=0;for(const ch of s){if(q){if(ch===q){q=null;continue}cur+=ch;continue}if((ch==='"'||ch==="'")&&b===0){q=ch;continue}if(ch==='{'||ch==='(')b++;if(ch==='}'||ch===')')b--;
  if(/\s/.test(ch)&&b===0){if(cur)o.push(cur);cur='';continue}cur+=ch}if(cur)o.push(cur);return o}
/* -Name value / -Switch / -Param:value ; positionals in order */
function args(t){const a={_:[]};for(let i=0;i<t.length;i++){const x=t[i];const m=x.match(/^-([A-Za-z][\w]*)(?::(.*))?$/);
  if(m&&!/^-\d/.test(x)){const k=lc(m[1]);if(m[2]!=null){a[k]=m[2];continue}const nx=t[i+1];if(nx!=null&&!/^-[A-Za-z]/.test(nx)){a[k]=nx;i++}else a[k]=true}else a._.push(x)}return a}
const list=v=>v==null||v===true?[]:String(v).split(',').map(x=>x.trim().replace(/^["']|["']$/g,'')).filter(Boolean);
const pick=(a,...ks)=>{for(const k of ks)if(a[k]!=null&&a[k]!==true)return a[k];return null};
function prefix(a,full){const k=Object.keys(a).filter(x=>x!=='_');return k}
/* -FilterHashtable @{LogName='Security';Id=4625} */
function hashT(s){const o={};const m=String(s||'').match(/@\{(.*)\}/);if(!m)return o;m[1].split(/[;\n]/).forEach(p=>{const kv=p.split('=');if(kv.length>=2)o[lc(kv[0].trim())]=kv.slice(1).join('=').trim().replace(/^["']|["']$/g,'')});return o}
/* script block {$_.Prop -op value -and ...} */
function cond(expr){const parts=expr.replace(/^\{|\}$/g,'').trim().split(/\s+-and\s+/i);
 const tests=parts.map(p=>{const m=p.trim().match(/^\$_\.(\w+)\s+-(eq|ne|like|notlike|match|notmatch|gt|lt|ge|le)\s+(.+)$/i)||p.trim().match(/^(\w+)\s+-(eq|ne|like|notlike|match|notmatch|gt|lt|ge|le)\s+(.+)$/i);
  if(!m)return null;let v=m[3].trim().replace(/^["']|["']$/g,'');if(/^\$true$/i.test(v))v='True';if(/^\$false$/i.test(v))v='False';const k=m[1],op=lc(m[2]);
  return r=>{const x=r[Object.keys(r).find(z=>lc(z)===lc(k))];const s=String(x==null?'':x);
   switch(op){case 'eq':return lc(s)===lc(v);case 'ne':return lc(s)!==lc(v);case 'like':return wild(v,s);case 'notlike':return !wild(v,s);
    case 'match':try{return new RegExp(v,'i').test(s)}catch(e){return false}case 'notmatch':try{return !new RegExp(v,'i').test(s)}catch(e){return true}
    case 'gt':return +s>+v;case 'lt':return +s<+v;case 'ge':return +s>=+v;case 'le':return +s<=+v}return false}});
 if(tests.some(t=>!t))return null;return r=>tests.every(t=>t(r))}
const ERR=(cmd,msg,cat)=>{const e=new Error(cmd+' : '+msg+'\n    + CategoryInfo          : '+(cat||'ObjectNotFound')+'\n    + FullyQualifiedErrorId : '+cmd.replace(/-/g,'')+'Error');e.ps=true;throw e};
const ALIAS={gsv:'get-service',sasv:'start-service',spsv:'stop-service',gci:'get-childitem',ls:'get-childitem',dir:'get-childitem',gc:'get-content',cat:'get-content',type:'get-content',
 '?':'where-object',where:'where-object',select:'select-object',sort:'sort-object',ft:'format-table',fl:'format-list',measure:'measure-object',group:'group-object',
 sls:'select-string',tnc:'test-netconnection',cls:'clear-host',clear:'clear-host',echo:'write-output',write:'write-output',gcm:'get-command',man:'get-help',help:'get-help',
 'restart-computer':'restart-computer',shutdown:'shutdown',gip:'get-netipconfiguration',iwr:'invoke-webrequest',curl:'invoke-webrequest',wget:'invoke-webrequest',ps:'get-process',gps:'get-process',pwd:'get-location',cd:'set-location'};
/* ---------- cmdlets ---------- */
const svcs=(d,names)=>{const all=Object.keys(d.svc);if(!names.length)return all;const o=[];names.forEach(n=>{const f=all.filter(k=>wild(n,k)||wild(n,disp(k,d.svc[k])));if(!f.length)ERR('Get-Service',"Cannot find any service with service name '"+n+"'.");f.forEach(k=>{if(!o.includes(k))o.push(k)})});return o};
const svcArg=(d,a,inp)=>{let n=list(pick(a,'name','displayname')||a._[0]);if(!n.length&&inp)n=inp.filter(x=>x._t==='svc').map(x=>x.Name);return svcs(d,n)};
const userOf=(d,n,cmd)=>{const k=Object.keys(d.users).find(x=>lc(x)===lc(n));if(!k)ERR(cmd,'User '+n+' was not found.','ObjectNotFound: ('+n+':String) [], UserNotFoundException');return k};
const grpOf=(d,n,cmd)=>{const k=Object.keys(d.groups).find(x=>lc(x)===lc(n));if(!k)ERR(cmd,'Group '+n+' was not found.');return k};
const ruleOf=(d,a,cmd)=>{const n=pick(a,'displayname','name')||a._[0];const r=d.wfw.filter(x=>wild(n,x.name)||x.id===n);if(!r.length)ERR(cmd,'No MSFT_NetFirewallRule objects found with property \'DisplayName\' equal to \''+n+'\'.');return r};
const log=(d,t)=>{if(typeof audit==='function')audit(d.name+': '+t)};
function tnc(d,a){const host=pick(a,'computername')||a._[0]||'internetbeacon.msedge.net';const port=a.port!=null?+a.port:null;const ipn=ip2n(host);
 const t=ipn!=null?ipn:(Object.values(X().W.devs).find(x=>lc(x.name)===lc(host))||{ifs:{eth0:{}}}).ifs.eth0.ip;
 if(t==null)return 'WARNING: Name resolution of '+host+' failed\n\nComputerName   : '+host+'\nRemoteAddress  :\nPingSucceeded  : False';
 const r=probe(d,t,port!=null?'tcp':'icmp',port);if(typeof animProbe==='function')animProbe(r,d.id);
 return '\nComputerName     : '+host+'\nRemoteAddress    : '+n2ip(t)+(port!=null?'\nRemotePort       : '+port:'')+'\nInterfaceAlias   : Ethernet\nSourceAddress    : '+(d.ifs.eth0.ip!=null?n2ip(d.ifs.eth0.ip):'169.254.13.7')+
  (port!=null?'\nTcpTestSucceeded : '+(r.ok?'True':'False'):'\nPingSucceeded    : '+(r.ok?'True':'False'))+(r.ok?'':'\n» '+r.why)}
function ipconfig(d,all){const f=d.ifs.eth0;return '\nWindows IP Configuration\n'+(all?'\n   Host Name . . . . . . . . . . . . : '+d.name+'\n   Primary Dns Suffix  . . . . . . . : corp.az\n':'')+'\n\nEthernet adapter Ethernet:\n\n   Connection-specific DNS Suffix  . : corp.az\n'+
 (all?'   Description . . . . . . . . . . . : vmxnet3 Ethernet Adapter\n   Physical Address. . . . . . . . . : 00-50-56-'+d.id.length.toString(16).padStart(2,'0')+'-1A-2B\n   DHCP Enabled. . . . . . . . . . . : No\n':'')+
 '   IPv4 Address. . . . . . . . . . . : '+(f.ip!=null?n2ip(f.ip):'169.254.13.7(Preferred)')+'\n   Subnet Mask . . . . . . . . . . . : '+(f.ip!=null?n2ip(f.mask):'255.255.0.0')+'\n   Default Gateway . . . . . . . . . : '+(d.gw!=null?n2ip(d.gw):'')+
 (all?'\n   DNS Servers . . . . . . . . . . . : '+(d.dns.length?d.dns.join('\n                                       '):''):'')}
function netCmd(d,t){const s=t.slice(1).map(x=>x.replace(/^["']|["']$/g,''));const sub=lc(s[0]);
 if(sub==='user'){if(!s[1])return '\nUser accounts for \\\\'+d.name+'\n\n-------------------------------------------------------------------------------\n'+Object.keys(d.users).join('    ')+'\nThe command completed successfully.';
  const u=userOf(d,s[1],'net user');const act=s.find(x=>/^\/active:/i.test(x));if(act){d.users[u].en=/yes$/i.test(act);log(d,'net user '+u+' '+act);X().W.ver++;return 'The command completed successfully.'}
  if(s.some(x=>/^\/delete$/i.test(x))){delete d.users[u];Object.values(d.groups).forEach(g=>{const i=g.findIndex(x=>lc(x)===lc(u));if(i>=0)g.splice(i,1)});X().W.ver++;return 'The command completed successfully.'}
  const x=d.users[u];return 'User name                    '+u+'\nComment                      '+(x.desc||'')+'\nAccount active               '+(x.en?'Yes':'No')+'\nLast logon                   '+(x.last||'Never')+'\n\nLocal Group Memberships      '+Object.keys(d.groups).filter(g=>d.groups[g].some(m=>lc(m)===lc(u))).map(g=>'*'+g).join(' ')+'\nThe command completed successfully.'}
 if(sub==='localgroup'){if(!s[1])return '\nAliases for \\\\'+d.name+'\n\n-------------------------------------------------------------------------------\n'+Object.keys(d.groups).map(g=>'*'+g).join('\n')+'\nThe command completed successfully.';
  const g=grpOf(d,s[1],'net localgroup');if(s[2]&&s.some(x=>/^\/(delete|add)$/i.test(x))){const u=userOf(d,s[2],'net localgroup');const del=s.some(x=>/^\/delete$/i.test(x));const i=d.groups[g].findIndex(x=>lc(x)===lc(u));
   if(del){if(i<0)return 'System error 1377 has occurred.\n\nThe specified account name is not a member of the group.';d.groups[g].splice(i,1)}else{if(i>=0)return 'System error 1378 has occurred.\n\nThe specified account name is already a member of the group.';d.groups[g].push(u)}log(d,'net localgroup '+g+' '+u+(del?' /delete':' /add'));X().W.ver++;return 'The command completed successfully.'}
  return 'Alias name     '+g+'\nComment\n\nMembers\n\n-------------------------------------------------------------------------------\n'+d.groups[g].join('\n')+'\nThe command completed successfully.'}
 if(sub==='start'||sub==='stop'){const n=s.slice(1).join(' ');const k=Object.keys(d.svc).find(x=>lc(x)===lc(n)||lc(disp(x,d.svc[x]))===lc(n));if(!k)return 'The service name is invalid.\n\nMore help is available by typing NET HELPMSG 2185.';
  const v=d.svc[k];if(sub==='start'){if(v.start==='Disabled')return 'System error 1058 has occurred.\n\nThe service cannot be started, either because it is disabled or because it has no enabled devices associated with it.';if(v.on)return 'The requested service has already been started.';v.on=true}else{if(!v.on)return 'The '+disp(k,v)+' service is not started.';v.on=false}
  log(d,'net '+sub+' '+k);X().W.ver++;return 'The '+disp(k,v)+' service '+(sub==='start'?'was started successfully.':'was stopped successfully.')}
 return 'The syntax of this command is:\n\nNET [ USER | LOCALGROUP | START | STOP ]'}
const HELPW=[['Get-Service / Start-Service / Stop-Service','Xidmətlər'],['Set-Service -Name X -StartupType Automatic|Manual|Disabled','Başlanğıc növü'],['Get-LocalUser / Disable-LocalUser -Name X','İstifadəçilər'],
 ['Get-LocalGroupMember -Group Administrators','Qrup üzvləri'],['Remove-LocalGroupMember -Group G -Member U','Qrupdan çıxar'],['Get-NetIPAddress / ipconfig /all','Şəbəkə'],
 ['New-NetIPAddress -InterfaceAlias Ethernet -IPAddress IP -PrefixLength 24 -DefaultGateway GW','Statik IP'],['Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses IP','DNS'],
 ['Get-NetFirewallRule | Where-Object {$_.Enabled -eq "True"}','Firewall qaydaları'],['New-NetFirewallRule -DisplayName N -Direction Inbound -Action Block -RemoteAddress IP','Bloklama qaydası'],
 ['Get-WinEvent -FilterHashtable @{LogName="Security";Id=4625}','Uğursuz girişlər'],['Get-ScheduledTask / Unregister-ScheduledTask -TaskName X','Planlanmış tapşırıqlar'],
 ['Get-NetTCPConnection -State Listen','Dinlənilən portlar'],['Test-NetConnection HOST -Port 80','Əlaqə yoxlaması'],['Restart-Computer','Yenidən başlat (yoxlama üçün)'],['... | Select-Object / Sort-Object / Group-Object / Measure-Object','Pipeline']];
function cmdlet(d,seg,inp){
 const t=toks(seg);if(!t.length)return inp;let c=lc(t[0]);c=ALIAS[c]||c;const a=args(t.slice(1));
 switch(c){
  case 'get-help':case 'get-command':return HELPW.map(([x,y])=>'  '+x.padEnd(70)+(typeof TL==='function'?TL(y):y)).join('\n');
  case 'clear-host':return '\x00clear';
  case 'hostname':return d.name;
  case 'whoami':return 'netops\\winadmin';
  case 'get-location':return '\nPath\n----\nC:\\Users\\winadmin\n';
  case 'set-location':return '';
  case 'write-output':return a._.join(' ');
  case 'ipconfig':return ipconfig(d,a._.some(x=>lc(x)==='/all'));
  case 'net':return netCmd(d,t);
  case 'ping':{const h=a._[0];if(!h)return 'Usage: ping target_name';const n=ip2n(h);if(n==null)return 'Ping request could not find host '+h+'. Please check the name and try again.';const r=probe(d,n,'icmp');if(typeof animProbe==='function')animProbe(r,d.id);
   return '\nPinging '+h+' with 32 bytes of data:\n'+(r.ok?[1,2,3,4].map(()=>'Reply from '+h+': bytes=32 time=1ms TTL=126').join('\n')+'\n\nPing statistics for '+h+':\n    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),':'Request timed out.\nRequest timed out.\nRequest timed out.\nRequest timed out.\n\nPing statistics for '+h+':\n    Packets: Sent = 4, Received = 0, Lost = 4 (100% loss),\n» '+r.why)}
  case 'test-netconnection':return tnc(d,a);
  case 'invoke-webrequest':{const h=(a._[0]||pick(a,'uri')||'').replace(/^https?:\/\//,'').split('/')[0];const [x,pt]=h.split(':');const n=ip2n(x);if(n==null)return "Invoke-WebRequest : The remote name could not be resolved: '"+h+"'";const r=probe(d,n,'tcp',pt?+pt:80);return r.ok?'\nStatusCode        : 200\nStatusDescription : OK\nContent           : <!DOCTYPE html>...':'Invoke-WebRequest : Unable to connect to the remote server\n» '+r.why}
  case 'get-service':{let r=svcs(d,list(pick(a,'name','displayname')||a._[0])).map(k=>O.svc(k,d.svc[k]));return r}
  case 'start-service':case 'stop-service':case 'restart-service':{const ks=svcArg(d,a,inp);const out=[];ks.forEach(k=>{const s=d.svc[k];
    if(c!=='stop-service'&&s.start==='Disabled')ERR(c.replace(/(^|-)(\w)/g,(m,p,x)=>p+x.toUpperCase()),"Service '"+disp(k,s)+" ("+k+")' cannot be started due to the following error: Cannot start service "+k+" on computer '.'. The service is disabled.",'OpenError');
    s.on=c!=='stop-service';log(d,c+' '+k)});X().W.ver++;return a.passthru?ks.map(k=>O.svc(k,d.svc[k])):''}
  case 'set-service':{const ks=svcArg(d,a,inp);const st=pick(a,'startuptype'),stat=pick(a,'status');ks.forEach(k=>{const s=d.svc[k];
    if(st){const v={automatic:'Automatic',manual:'Manual',disabled:'Disabled',automaticdelayedstart:'Automatic'}[lc(st)];if(!v)ERR('Set-Service',"Cannot bind parameter 'StartupType'. Cannot convert value \""+st+'" to type "Microsoft.PowerShell.Commands.ServiceStartupType".','InvalidArgument');s.start=v}
    if(stat){if(lc(stat)==='running'){if(s.start==='Disabled')ERR('Set-Service','Service '+k+' cannot be started. The service is disabled.','OpenError');s.on=true}else if(lc(stat)==='stopped')s.on=false}
    log(d,'Set-Service '+k+(st?' -StartupType '+s.start:'')+(stat?' -Status '+stat:''))});X().W.ver++;return ''}
  case 'get-localuser':{const n=pick(a,'name')||a._[0];const ks=n?Object.keys(d.users).filter(k=>wild(n,k)):Object.keys(d.users);if(n&&!ks.length)userOf(d,n,'Get-LocalUser');return ks.map(k=>O.user(k,d.users[k]))}
  case 'enable-localuser':case 'disable-localuser':{let ns=list(pick(a,'name')||a._[0]);if(!ns.length&&inp)ns=inp.filter(x=>x._t==='user').map(x=>x.Name);if(!ns.length)return "cmdlet "+t[0]+" at command pipeline position 1\nSupply values for the following parameters:\nName[0]: (use -Name)";
   ns.forEach(n=>{const k=userOf(d,n,t[0]);d.users[k].en=c==='enable-localuser';log(d,t[0]+' '+k)});X().W.ver++;return ''}
  case 'new-localuser':{const n=pick(a,'name')||a._[0];if(!n)return 'New-LocalUser : Name is required (-Name)';if(Object.keys(d.users).some(k=>lc(k)===lc(n)))ERR('New-LocalUser','User '+n+' already exists.','ResourceExists');
   if(!a.nopassword&&!a.password)return 'cmdlet New-LocalUser at command pipeline position 1\n» Parol üçün: -Password (Read-Host -AsSecureString) və ya -NoPassword';
   d.users[n]={en:true,desc:pick(a,'description')||''};log(d,'New-LocalUser '+n);X().W.ver++;return [O.user(n,d.users[n])]}
  case 'remove-localuser':{const k=userOf(d,pick(a,'name')||a._[0],'Remove-LocalUser');delete d.users[k];Object.values(d.groups).forEach(g=>{const i=g.findIndex(x=>lc(x)===lc(k));if(i>=0)g.splice(i,1)});log(d,'Remove-LocalUser '+k);X().W.ver++;return ''}
  case 'set-localuser':{const k=userOf(d,pick(a,'name')||a._[0],'Set-LocalUser');if(pick(a,'description')!=null)d.users[k].desc=pick(a,'description');if(a.password)d.users[k].pwSet=true;X().W.ver++;return ''}
  case 'get-localgroup':return Object.keys(d.groups).filter(g=>!a._[0]&&!a.name||wild(pick(a,'name')||a._[0],g)).map(O.grp);
  case 'get-localgroupmember':{const g=grpOf(d,pick(a,'group','name')||a._[0],'Get-LocalGroupMember');return d.groups[g].map(u=>O.mem(g,u))}
  case 'add-localgroupmember':case 'remove-localgroupmember':{const g=grpOf(d,pick(a,'group','name')||a._[0],t[0]);const ms=list(pick(a,'member')||a._[1]);if(!ms.length)return t[0]+' : -Member is required';
   ms.forEach(m0=>{const m=m0.replace(/^.*\\/,'');const k=userOf(d,m,t[0]);const i=d.groups[g].findIndex(x=>lc(x)===lc(k));
    if(c==='add-localgroupmember'){if(i>=0)ERR(t[0],'NETOPS\\'+k+' is already a member of group '+g+'.','ResourceExists');d.groups[g].push(k)}else{if(i<0)ERR(t[0],'Member NETOPS\\'+k+' was not found in group '+g+'.');d.groups[g].splice(i,1)}log(d,t[0]+' '+g+' '+k)});X().W.ver++;return ''}
  case 'get-netipaddress':return [O.ip(d)];
  case 'get-netipconfiguration':return '\nInterfaceAlias       : Ethernet\nInterfaceDescription : vmxnet3 Ethernet Adapter\nIPv4Address          : '+O.ip(d).IPAddress+'\nIPv4DefaultGateway   : '+(d.gw!=null?n2ip(d.gw):'')+'\nDNSServer            : '+d.dns.join(', ');
  case 'new-netipaddress':{const ip=pick(a,'ipaddress'),len=+pick(a,'prefixlength'),gw=pick(a,'defaultgateway');if(ip2n(ip)==null||!(len>=1&&len<=32))return 'New-NetIPAddress : Invalid parameter IPAddress / PrefixLength\n» Məs: New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 10.0.0.10 -PrefixLength 24 -DefaultGateway 10.0.0.1';
   if(d.ifs.eth0.ip!=null&&d.ifs.eth0.ip!==ip2n(ip))ERR('New-NetIPAddress','The object already exists. (Remove-NetIPAddress first)','ResourceExists');
   if(gw!=null&&ip2n(gw)==null)return 'New-NetIPAddress : Invalid DefaultGateway';setIp(d,ip2n(ip),lmask(len),gw!=null?ip2n(gw):d.gw);log(d,'New-NetIPAddress '+ip+'/'+len);X().W.ver++;return [O.ip(d)]}
  case 'remove-netipaddress':d.ifs.eth0.ip=null;d.ifs.eth0.mask=null;d.gw=null;X().W.ver++;return '';
  case 'set-netipinterface':return '';
  case 'set-dnsclientserveraddress':{const s=list(pick(a,'serveraddresses'));if(!s.length||s.some(x=>ip2n(x)==null))return 'Set-DnsClientServerAddress : -ServerAddresses IP[,IP]';d.dns=s;log(d,'DNS '+s.join(','));X().W.ver++;return ''}
  case 'get-dnsclientserveraddress':return '\nInterfaceAlias               Interface Address ServerAddresses\n                             Index     Family\n--------------               --------- ------- ---------------\nEthernet                             6 IPv4    {'+d.dns.join(', ')+'}';
  case 'get-netroute':return '\nifIndex DestinationPrefix NextHop        RouteMetric\n------- ----------------- -------        -----------\n6       0.0.0.0/0         '+(d.gw!=null?n2ip(d.gw):'0.0.0.0').padEnd(14)+' 0';
  case 'get-nettcpconnection':case 'netstat':return Object.entries(d.svc).filter(([n,s])=>s.on&&s.port).map(([n,s])=>O.tcp(n,s));
  case 'get-netfirewallrule':{let r=d.wfw;const n=pick(a,'displayname','name')||a._[0];if(n)r=ruleOf(d,a,'Get-NetFirewallRule');return r.map(O.fw)}
  case 'get-netfirewallprofile':return 'Name : Domain\nEnabled : True\n\nName : Private\nEnabled : True\n\nName : Public\nEnabled : True';
  case 'new-netfirewallrule':{const n=pick(a,'displayname','name');if(!n)return 'New-NetFirewallRule : -DisplayName is required';const dir=lc(pick(a,'direction')||'inbound')==='outbound'?'Outbound':'Inbound';
   const act={block:'Block',allow:'Allow'}[lc(pick(a,'action')||'allow')];if(!act)return 'New-NetFirewallRule : -Action Allow|Block';
   const p=pick(a,'protocol');const pr=p?{tcp:'TCP',udp:'UDP',any:'Any',icmpv4:'ICMPv4'}[lc(p)]:'Any';if(!pr)return 'New-NetFirewallRule : -Protocol TCP|UDP|Any';
   const lp=pick(a,'localport');if(lp!=null&&pr==='Any')ERR('New-NetFirewallRule','The port is only valid for TCP or UDP. Use -Protocol TCP.','InvalidArgument');
   const port=lp==null?null:+lp;if(lp!=null&&!(port>=1&&port<=65535))return 'New-NetFirewallRule : invalid -LocalPort';
   const ra=parseRA(pick(a,'remoteaddress'));if(ra===undefined)return 'New-NetFirewallRule : invalid -RemoteAddress (1.2.3.4 or 10.0.0.0/24)';
   const r={id:'{'+Math.random().toString(16).slice(2,10)+'-nx}',name:n,dir,act,en:lc(pick(a,'enabled')||'true')!=='false',p:pr,port,ra};d.wfw.push(r);log(d,'New-NetFirewallRule '+n+' '+act+' '+raTxt(ra));X().W.ver++;return [O.fw(r)]}
  case 'remove-netfirewallrule':{const r=ruleOf(d,a,'Remove-NetFirewallRule');d.wfw=d.wfw.filter(x=>!r.includes(x));log(d,'Remove-NetFirewallRule '+r.map(x=>x.name).join(','));X().W.ver++;return ''}
  case 'enable-netfirewallrule':case 'disable-netfirewallrule':{const r=ruleOf(d,a,t[0]);r.forEach(x=>x.en=c==='enable-netfirewallrule');X().W.ver++;return ''}
  case 'get-winevent':case 'get-eventlog':{const h=hashT(seg);const ln=lc(h.logname||pick(a,'logname')||a._[0]||'');if(!ln)return t[0]+' : -LogName Security';if(ln!=='security'&&ln!=='system')return t[0]+' : There is not an event log on the localhost computer that matches "'+ln+'".';
   let ev=d.events.filter(e=>(e.log||'security')===ln);const id=h.id||pick(a,'instanceid','id');if(id)ev=ev.filter(e=>String(e.id)===String(id));const mx=+(pick(a,'maxevents','newest')||0);ev=ev.slice().reverse();if(mx)ev=ev.slice(0,mx);
   if(!ev.length)ERR(t[0],'No events were found that match the specified selection criteria.');return ev.map(O.ev)}
  case 'get-scheduledtask':{const n=pick(a,'taskname')||a._[0];const ks=Object.keys(d.tasks).filter(k=>!n||wild(n,k));if(n&&!ks.length)ERR('Get-ScheduledTask','No MSFT_ScheduledTask objects found with property \'TaskName\' equal to \''+n+'\'.');return ks.map(k=>O.task(k,d.tasks[k]))}
  case 'get-scheduledtaskinfo':case 'export-scheduledtask':{const n=pick(a,'taskname')||a._[0];const k=Object.keys(d.tasks).find(x=>lc(x)===lc(n));if(!k)ERR(t[0],'Task '+n+' not found.');const x=d.tasks[k];return '\nTaskName  : '+k+'\nTaskPath  : '+(x.path||'\\')+'\nAuthor    : '+(x.author||'')+'\nTrigger   : '+(x.trig||'At log on')+'\nRunAs     : '+(x.run||'SYSTEM')+'\nExecute   : '+(x.exec||'')+'\nArguments : '+(x.args||'')}
  case 'unregister-scheduledtask':case 'disable-scheduledtask':case 'enable-scheduledtask':{const n=pick(a,'taskname')||a._[0];const k=Object.keys(d.tasks).find(x=>lc(x)===lc(n));if(!k)ERR(t[0],'No MSFT_ScheduledTask objects found with property \'TaskName\' equal to \''+n+'\'.');
   if(c==='unregister-scheduledtask'){if(a.confirm!=='$false'&&a.confirm!=='false'&&!a.force)return '\nConfirm\nAre you sure you want to perform this action?\n» Təsdiqsiz icra üçün: Unregister-ScheduledTask -TaskName '+k+' -Confirm:$false';delete d.tasks[k]}else d.tasks[k].st=c==='disable-scheduledtask'?'Disabled':'Ready';log(d,t[0]+' '+k);X().W.ver++;return ''}
  case 'get-content':{const p=pick(a,'path')||a._[0];const f=Object.keys(d.files).find(x=>lc(x)===lc(p)||lc(x.split('\\').pop())===lc(p));if(!f)ERR('Get-Content',"Cannot find path '"+p+"' because it does not exist.");let L=d.files[f].split('\n');const tl=pick(a,'tail','last'),hd=pick(a,'totalcount','head','first');if(tl)L=L.slice(-tl);if(hd)L=L.slice(0,hd);return L.join('\n')}
  case 'get-childitem':return '\n    Directory: C:\\Users\\winadmin\n\nMode                 LastWriteTime         Length Name\n----                 -------------         ------ ----\n'+Object.keys(d.files).map(f=>'-a----        12/15/2026   9:02 AM'+String(d.files[f].length).padStart(15)+' '+f.split('\\').pop()).join('\n');
  case 'get-process':return Object.entries(d.svc).filter(([,s])=>s.on).map(([n,s])=>({_t:'proc',Id:1000+(s.port||7)%900,ProcessName:s.proc||n.toLowerCase(),CPU:'0.42'}));
  case 'restart-computer':case 'shutdown':reboot(d);log(d,'Restart-Computer');return '» '+d.name+(typeof TL==='function'?TL(' yenidən başladıldı. Yalnız "Automatic" başlanğıc növlü xidmətlər işə düşdü.'):' restarted.');
  case 'get-computerinfo':return '\nWindowsProductName : Windows Server 2022 Standard\nWindowsVersion     : 2009\nCsName             : '+d.name+'\nCsDomain           : corp.az';
  /* pipeline */
  case 'where-object':{if(!inp)return '';const f=cond(t.slice(1).join(' '));if(!f)return 'Where-Object : Format: Where-Object {$_.Status -eq "Running"}';return inp.filter(x=>typeof x==='object'?f(x):true)}
  case 'select-object':{if(!inp)return '';let r=inp.slice();const fi=pick(a,'first'),la=pick(a,'last'),ex=pick(a,'expandproperty');if(fi)r=r.slice(0,+fi);if(la)r=r.slice(-la);
   if(ex)return r.map(x=>x[Object.keys(x).find(k=>lc(k)===lc(ex))]);const ps=list(pick(a,'property')||a._.join(','));if(!ps.length)return r;
   return r.map(x=>{const o={_t:x._t+'*'};ps.forEach(p=>{const k=Object.keys(x).find(z=>lc(z)===lc(p));o[k||p]=k?x[k]:''});o._cols=Object.keys(o).filter(k=>k[0]!=='_');return o})}
  case 'sort-object':{if(!inp)return '';const p=pick(a,'property')||a._[0];const desc=!!a.descending;const r=inp.slice();if(p)r.sort((x,y)=>{const k=Object.keys(x).find(z=>lc(z)===lc(p));const u=x[k],v=y[k];return (isFinite(u)&&isFinite(v)?u-v:String(u).localeCompare(String(v)))});if(desc)r.reverse();return r}
  case 'group-object':{if(!inp)return '';const p=pick(a,'property')||a._[0];const m=new Map();inp.forEach(x=>{const k=Object.keys(x).find(z=>lc(z)===lc(p));const v=String(x[k]);m.set(v,(m.get(v)||0)+1)});
   const r=[...m].map(([Name,Count])=>({_t:'grpc',Count,Name}));if(a.noelement)r.forEach(x=>x._cols=['Count','Name']);return r}
  case 'measure-object':return [{_t:'meas',Count:inp?inp.length:0}];
  case 'format-table':{if(!inp||!inp.length)return inp;const ps=list(a._.join(',')||pick(a,'property'));if(ps.length)return inp.map(x=>Object.assign({},x,{_cols:ps.map(p=>Object.keys(x).find(k=>lc(k)===lc(p))||p)}));return inp}
  case 'format-list':{if(!inp||!inp.length)return inp;const ps=list(a._.join(',')||pick(a,'property'));return inp.map(x=>Object.assign({},x,{_fmt:'list',_cols:ps.length&&ps[0]!=='*'?ps.map(p=>Object.keys(x).find(k=>lc(k)===lc(p))||p):keysOf(x).filter(k=>k[0]!=='_')}))}
  case 'select-string':{const pat=pick(a,'pattern')||a._[0];if(!pat)return 'Select-String : -Pattern';let L;if(inp)L=(Array.isArray(inp)?inp.map(x=>typeof x==='object'?Object.values(x).filter(v=>typeof v!=='object').join(' '):x):String(inp).split('\n'));
   else{const p=pick(a,'path')||a._[1];const f=Object.keys(d.files).find(x=>lc(x)===lc(p)||lc(x.split('\\').pop())===lc(p));if(!f)return "Select-String : Cannot find path '"+p+"'";L=d.files[f].split('\n')}
   let re;try{re=new RegExp(pat,'i')}catch(e){re={test:s=>lc(s).includes(lc(pat))}}return L.filter(l=>re.test(l)).join('\n')}
 }
 return t[0]+" : The term '"+t[0]+"' is not recognized as the name of a cmdlet, function, script file, or operable program.\nCheck the spelling of the name, or if a path was included, verify that the path is correct and try again.\n» \"Get-Help\""+(typeof TL==='function'?TL(' — əmrlərin siyahısı'):' — əmrlərin siyahısı')}
function psExec(d,line){
 const L=line.trim();if(!L)return '';if(/^(exit|logout)$/i.test(L))return '';
 try{let v=null;const segs=splitPipes(L);for(let i=0;i<segs.length;i++){v=cmdlet(d,segs[i],i?(typeof v==='string'?String(v).split('\n'):v):null);if(v==='\x00clear')return v}return show(v)}
 catch(e){if(e.ps)return e.message;throw e}}
window.psExec=psExec;
/* ---------- GUI: Server Manager style ---------- */
const TABS=[['svc','Services'],['users','Local Users and Groups'],['fw','Windows Defender Firewall'],['net','Network Adapter (IPv4)'],['ev','Event Viewer'],['task','Task Scheduler']];
const yes=b=>b?'<span class="pill permit">Yes</span>':'<span class="pill deny">No</span>';
function winGui(d){
 const tb=d._wt||'svc';const f=d.ifs.eth0;
 let h='<div class="gh win"><b>Server Manager</b><span>'+esc(d.name)+' · Windows Server 2022 · '+(f.ip!=null?n2ip(f.ip):'APIPA 169.254.x.x')+'</span><button class="gb" data-a="wreboot">Restart</button></div><div class="wtabs">'+
  TABS.map(([k,n])=>'<button class="'+(k===tb?'on':'')+'" data-a="wtab" data-t="'+k+'">'+n+'</button>').join('')+'</div>';
 if(tb==='svc')h+='<table class="gt"><tr><th>Name</th><th>Description</th><th>Status</th><th>Startup Type</th><th></th></tr>'+Object.entries(d.svc).map(([n,s])=>'<tr><td><b>'+esc(disp(n,s))+'</b><br><small>'+esc(n)+(s.port?' · TCP '+s.port:'')+'</small></td><td><small>'+esc(s.desc||'')+'</small></td><td>'+(s.on?'<span class="pill permit">Running</span>':'<span class="pill deny">Stopped</span>')+'</td><td><select data-a="wstart" data-s="'+esc(n)+'">'+['Automatic','Manual','Disabled'].map(x=>'<option'+(x===s.start?' selected':'')+'>'+x+'</option>').join('')+'</select></td><td><button class="gb" data-a="wsvc" data-s="'+esc(n)+'">'+(s.on?'Stop':'Start')+'</button></td></tr>').join('')+'</table><p class="gp">services.msc · Startup Type "Automatic" = reboot-dan sonra da işləyir.</p>';
 if(tb==='users'){h+='<h4>Users</h4><table class="gt"><tr><th>Name</th><th>Description</th><th>Enabled</th><th>Member of</th><th></th></tr>'+Object.entries(d.users).map(([n,u])=>'<tr><td><b>'+esc(n)+'</b></td><td><small>'+esc(u.desc||'')+'</small></td><td>'+yes(u.en)+'</td><td><small>'+esc(Object.keys(d.groups).filter(g=>d.groups[g].some(m=>lc(m)===lc(n))).join(', '))+'</small></td><td><button class="gb" data-a="wuen" data-u="'+esc(n)+'">'+(u.en?'Disable':'Enable')+'</button> <button class="gx" data-a="wudel" data-u="'+esc(n)+'">Delete</button></td></tr>').join('')+
   '<tr><td><input id="wun" placeholder="svc_backup" size="12"></td><td><input id="wud" placeholder="Description" size="18"></td><td colspan="3"><button class="gb" data-a="wunew">New User…</button></td></tr></table>';
  h+='<h4>Groups</h4><table class="gt"><tr><th>Group</th><th>Members</th><th></th></tr>'+Object.entries(d.groups).map(([g,m])=>'<tr><td><b>'+esc(g)+'</b></td><td>'+m.map(u=>'<span class="chip">'+esc(u)+' <button class="gx" data-a="wgdel" data-g="'+esc(g)+'" data-u="'+esc(u)+'" aria-label="Remove '+esc(u)+'">×</button></span>').join(' ')+'</td><td><select id="wga_'+esc(g)+'">'+Object.keys(d.users).filter(u=>!m.some(x=>lc(x)===lc(u))).map(u=>'<option>'+esc(u)+'</option>').join('')+'</select> <button class="gb" data-a="wgadd" data-g="'+esc(g)+'">Add</button></td></tr>').join('')+'</table>'}
 if(tb==='fw')h+='<p class="gp">Inbound Rules · Block qaydası Allow qaydasından üstündür.</p><table class="gt"><tr><th>Name</th><th>Enabled</th><th>Action</th><th>Protocol</th><th>Local Port</th><th>Remote Address</th><th></th></tr>'+d.wfw.map((r,i)=>'<tr><td><b>'+esc(r.name)+'</b></td><td>'+yes(r.en)+'</td><td><span class="pill '+(r.act==='Allow'?'permit':'deny')+'">'+r.act+'</span></td><td>'+(r.p||'Any')+'</td><td>'+(r.port==null?'Any':r.port)+'</td><td>'+raTxt(r.ra)+'</td><td><button class="gb" data-a="wfen" data-r="'+i+'">'+(r.en?'Disable':'Enable')+'</button> <button class="gx" data-a="wfdel" data-r="'+i+'">Delete</button></td></tr>').join('')+
  '<tr class="nr"><td><input id="wfn" placeholder="Block attacker" size="14"></td><td>Yes</td><td><select id="wfa"><option>Block</option><option>Allow</option></select></td><td><select id="wfp"><option>Any</option><option>TCP</option><option>UDP</option></select></td><td><input id="wfport" placeholder="Any" size="5"></td><td><input id="wfra" placeholder="45.33.12.66" size="13"></td><td><button class="gb" data-a="wfnew">New Rule…</button></td></tr></table>';
 if(tb==='net')h+='<div class="wbox"><b>Internet Protocol Version 4 (TCP/IPv4) Properties</b><label>IP address<input id="wip" value="'+(f.ip!=null?n2ip(f.ip):'')+'" placeholder="10.0.0.10"></label><label>Subnet prefix length<input id="wlen" value="'+(f.ip!=null?mlen(f.mask):'')+'" placeholder="24" inputmode="numeric"></label><label>Default gateway<input id="wgw" value="'+(d.gw!=null?n2ip(d.gw):'')+'" placeholder="10.0.0.1"></label><label>Preferred DNS server<input id="wdns" value="'+esc(d.dns.join(', '))+'" placeholder="10.0.0.53"></label><button class="gb" data-a="wnet">OK</button></div>';
 if(tb==='ev'){const id=d._wev||'';const ev=d.events.filter(e=>!id||String(e.id)===id).slice().reverse();
  h+='<p class="gp">Windows Logs › Security · Filter Current Log: Event ID <input id="wevid" value="'+esc(id)+'" placeholder="4625" size="6" inputmode="numeric"> <button class="gb" data-a="wevf">Filter</button> · '+ev.length+' events</p><table class="gt"><tr><th>Date and Time</th><th>Event ID</th><th>Level</th><th>Account</th><th>Source Network Address</th></tr>'+
  ev.slice(0,80).map(e=>'<tr><td><small>'+esc(e.t)+'</small></td><td>'+e.id+'</td><td>'+esc(e.lvl||'Information')+'</td><td>'+esc(e.user||'')+'</td><td>'+esc(e.ip||'-')+'</td></tr>').join('')+'</table>'}
 if(tb==='task')h+='<table class="gt"><tr><th>Name</th><th>Status</th><th>Trigger</th><th>Action</th><th>Author</th><th></th></tr>'+Object.entries(d.tasks).map(([n,x])=>'<tr><td><b>'+esc(n)+'</b><br><small>'+esc(x.path||'\\')+'</small></td><td>'+esc(x.st||'Ready')+'</td><td><small>'+esc(x.trig||'')+'</small></td><td><small>'+esc((x.exec||'')+' '+(x.args||''))+'</small></td><td><small>'+esc(x.author||'')+'</small></td><td><button class="gb" data-a="wtdis" data-k="'+esc(n)+'">'+(x.st==='Disabled'?'Enable':'Disable')+'</button> <button class="gx" data-a="wtdel" data-k="'+esc(n)+'">Delete</button></td></tr>').join('')+'</table>';
 return h}
window.winGui=winGui;
function winEvt(d,el,e){const a=el.dataset.a;const v=id=>(document.getElementById(id)||{}).value||'';
 if(e.type==='change'&&a!=='wstart')return;if(e.type==='click'&&el.tagName!=='BUTTON')return;
 const run=cmdTxt=>{print(d,'» GUI: '+cmdTxt,'sim');const r=psExec(d,cmdTxt);if(r&&/ : |not |invalid|Invalid|already/.test(r.split('\n')[0])){toast(r.split('\n')[0].slice(0,140),'bad');return false}return true};
 switch(a){
  case 'wtab':d._wt=el.dataset.t;break;
  case 'wreboot':run('Restart-Computer');toast(d.name+': restarted');break;
  case 'wsvc':{const s=d.svc[el.dataset.s];run((s.on?'Stop-Service':'Start-Service')+' -Name '+el.dataset.s);break}
  case 'wstart':run('Set-Service -Name '+el.dataset.s+' -StartupType '+el.value);break;
  case 'wuen':run((d.users[el.dataset.u].en?'Disable':'Enable')+'-LocalUser -Name "'+el.dataset.u+'"');break;
  case 'wudel':if(!confirm('Delete user '+el.dataset.u+'?'))return;run('Remove-LocalUser -Name "'+el.dataset.u+'"');break;
  case 'wunew':{const n=v('wun').trim();if(!/^[\w.-]{1,20}$/.test(n))return toast('User name: letters, digits, . _ -','bad');run('New-LocalUser -Name "'+n+'" -NoPassword -Description "'+v('wud').replace(/"/g,'')+'"');break}
  case 'wgdel':run('Remove-LocalGroupMember -Group "'+el.dataset.g+'" -Member "'+el.dataset.u+'"');break;
  case 'wgadd':{const u=v('wga_'+el.dataset.g);if(!u)return;run('Add-LocalGroupMember -Group "'+el.dataset.g+'" -Member "'+u+'"');break}
  case 'wfen':{const r=d.wfw[+el.dataset.r];r.en=!r.en;print(d,'» GUI: '+(r.en?'Enable':'Disable')+'-NetFirewallRule -DisplayName "'+r.name+'"','sim');X().W.ver++;break}
  case 'wfdel':{const r=d.wfw[+el.dataset.r];d.wfw.splice(+el.dataset.r,1);print(d,'» GUI: Remove-NetFirewallRule -DisplayName "'+r.name+'"','sim');X().W.ver++;break}
  case 'wfnew':{const n=v('wfn').trim()||'New rule';const p=v('wfp'),port=v('wfport').trim(),ra=v('wfra').trim();
   run('New-NetFirewallRule -DisplayName "'+n.replace(/"/g,'')+'" -Direction Inbound -Action '+v('wfa')+(p!=='Any'?' -Protocol '+p:'')+(port&&lc(port)!=='any'?' -LocalPort '+port:'')+(ra?' -RemoteAddress '+ra:''));break}
  case 'wnet':{const ip=v('wip').trim(),len=v('wlen').trim(),gw=v('wgw').trim(),dns=v('wdns').trim();
   if(ip2n(ip)==null||!(+len>=1&&+len<=32))return toast('IP address / prefix length','bad');if(gw&&ip2n(gw)==null)return toast('Default gateway','bad');
   setIp(d,ip2n(ip),lmask(+len),gw?ip2n(gw):null);print(d,'» GUI: IPv4 '+ip+'/'+len+(gw?' gw '+gw:''),'sim');if(dns)run('Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses '+dns.replace(/\s+/g,''));X().W.ver++;toast(d.name+': IPv4 saved');break}
  case 'wevf':d._wev=v('wevid').trim();break;
  case 'wtdis':{const k=el.dataset.k;run((d.tasks[k].st==='Disabled'?'Enable':'Disable')+'-ScheduledTask -TaskName "'+k+'"');break}
  case 'wtdel':{if(!confirm('Delete task '+el.dataset.k+'?'))return;run('Unregister-ScheduledTask -TaskName "'+el.dataset.k+'" -Confirm:$false');break}
  default:return}
 d.saved=false;changed()}
window.winEvt=winEvt;
/* ---------- Linux account management (shared by Linux tasks) ---------- */
window.lxUsers=function(d,raw){const t=raw.split(/\s+/);const c=t[0];if(!d.users)return null;
 const ensure=u=>{if(!d.users[u])return false;return true};const grp=g=>{if(!d.groups[g])d.groups[g]=[];return d.groups[g]};
 const memberOf=u=>Object.keys(d.groups).filter(g=>d.groups[g].includes(u));
 switch(c){
  case 'id':{const u=t[1]||d.lxu||'root';if(!ensure(u)&&u!=='root')return 'id: \''+u+'\': no such user';const uid=u==='root'?0:1000+Object.keys(d.users).indexOf(u);return 'uid='+uid+'('+u+') gid='+uid+'('+u+') groups='+uid+'('+u+')'+memberOf(u).map((g,i)=>','+(27+i)+'('+g+')').join('')}
  case 'groups':{const u=t[1]||d.lxu;return u+' : '+u+' '+memberOf(u).join(' ')}
  case 'getent':{if(t[1]==='group'){const gs=t[2]?[t[2]]:Object.keys(d.groups);return gs.filter(g=>d.groups[g]).map((g,i)=>g+':x:'+(27+i)+':'+d.groups[g].join(',')).join('\n')}if(t[1]==='passwd')return Object.keys(d.users).map((u,i)=>u+':x:'+(1000+i)+':'+(1000+i)+':'+(d.users[u].desc||'')+':/home/'+u+':'+(d.users[u].shell||'/bin/bash')).join('\n');return ''}
  case 'useradd':case 'adduser':{const u=t[t.length-1];if(!/^[a-z_][a-z0-9_-]{0,31}$/.test(u))return c+': invalid user name \''+u+'\'';if(d.users[u])return c+': user \''+u+'\' already exists';
   const gi=t.indexOf('-G');if(gi>0){const bad=(t[gi+1]||'').split(',').find(g=>!d.groups[g]);if(bad!==undefined)return c+": group '"+bad+"' does not exist"}d.users[u]={en:true,desc:'',shell:'/bin/bash'};if(gi>0)t[gi+1].split(',').forEach(g=>grp(g).push(u));X().W.ver++;return ''}
  case 'userdel':case 'deluser':{const u=t[t.length-1];if(!ensure(u))return c+': user \''+u+'\' does not exist';delete d.users[u];Object.values(d.groups).forEach(g=>{const i=g.indexOf(u);if(i>=0)g.splice(i,1)});X().W.ver++;return ''}
  case 'usermod':{const u=t[t.length-1];if(!ensure(u))return 'usermod: user \''+u+'\' does not exist';
   if(t.includes('-L')||t.includes('--lock'))d.users[u].en=false;if(t.includes('-U')||t.includes('--unlock'))d.users[u].en=true;
   const si=t.indexOf('-s');if(si>0){d.users[u].shell=t[si+1];if(/nologin|false/.test(t[si+1]))d.users[u].nologin=true}
   const gi=t.findIndex(x=>x==='-aG'||x==='-a'&&false||x==='-G');if(gi>0){const gs=t[gi+1].split(',');if(t[gi]==='-G')Object.values(d.groups).forEach(g=>{const i=g.indexOf(u);if(i>=0)g.splice(i,1)});gs.forEach(g=>{if(!grp(g).includes(u))grp(g).push(u)})}
   let ei=t.indexOf('-e');if(ei<0)ei=t.indexOf('--expiredate');if(ei>0)d.users[u].exp=t[ei+1];X().W.ver++;return ''}
  case 'passwd':{const u=t[t.length-1];if(t.includes('-l')){if(!ensure(u))return 'passwd: user \''+u+'\' does not exist';d.users[u].en=false;X().W.ver++;return 'passwd: password changed.'}if(t.includes('-S')){if(!ensure(u))return 'passwd: user \''+u+'\' does not exist';return u+' '+(d.users[u].en?'P':'L')+' 12/01/2026 0 99999 7 -1'}return 'passwd: interactive change is not available in the simulator; use passwd -l USER to lock'}
  case 'gpasswd':{const di=t.indexOf('-d');if(di>0){const u=t[di+1],g=t[di+2];if(!d.groups[g])return 'gpasswd: group \''+g+'\' does not exist';const i=d.groups[g].indexOf(u);if(i<0)return 'gpasswd: user \''+u+'\' is not a member of \''+g+'\'';d.groups[g].splice(i,1);X().W.ver++;return 'Removing user '+u+' from group '+g}
   const ai=t.indexOf('-a');if(ai>0){const u=t[ai+1],g=t[ai+2];if(!ensure(u))return 'gpasswd: user \''+u+'\' does not exist';if(!grp(g).includes(u))grp(g).push(u);X().W.ver++;return 'Adding user '+u+' to group '+g}return 'Usage: gpasswd [-a USER] [-d USER] GROUP'}
  case 'chage':{const u=t[t.length-1];if(!ensure(u))return 'chage: user \''+u+'\' does not exist';const ei=t.indexOf('-E');if(ei>0){d.users[u].exp=t[ei+1];if(t[ei+1]==='0')d.users[u].en=false;X().W.ver++;return ''}return 'Last password change\t\t\t\t\t: Dec 01, 2026\nAccount expires\t\t\t\t\t\t: '+(d.users[u].exp||'never')}
  case 'pkill':case 'killall':case 'loginctl':{const ui=t.indexOf('-u');const u=c==='loginctl'?t[t.length-1]:ui>0?t[ui+1]:null;if(u&&d.users[u]){d.users[u].sess=0;X().W.ver++}return ''}
  case 'last':case 'lastlog':return Object.entries(d.users).filter(([,x])=>x.last).map(([u,x])=>u.padEnd(10)+' pts/0        '+(x.from||'10.0.0.5').padEnd(16)+x.last).join('\n')+'\n\nwtmp begins Mon Dec  1 08:00:01 2026';
 }
 return null};
})();
