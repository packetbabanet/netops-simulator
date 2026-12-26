/* NetOps — third task pack: everyday network-engineer work that is not "a PC gets no IP":
   switch management (SSH, SVI, local users), new department ports with interface range, host-side static
   misconfiguration, branch internet (default route / NAT), an unmanageable switch, and a WAN backup with a
   floating static route. Every ticket is built from random parameters (seed); the variants change the root
   cause behind the same symptom, so the engineer has to investigate instead of repeating a recipe.
   Loaded after missions2.js and before gen.js: it extends FAM2 / PARAM2 / MISSIONS2. */
'use strict';
(function(){
Object.assign(window.FAM2,{
 nb1:{dif:2,dom:'net',lv:1,tr:'netops',build:1,sym:'mgmt',brief:'Change request from {who} ({dept}): a new access switch was racked in the {site} office by the field technician; users already work on it, but it has factory settings and cannot be managed by the NOC. It must be brought to the company management standard (remote access only over SSH from the NMS).'},
 nb2:{dif:2,dom:'net',lv:1,tr:'netops',build:1,sym:'access',brief:'Change request from {who}: a new {dept} team moves into the {site} office next week and gets a row of desks with eight wall jacks on the access switch. The router side is already prepared by the network team; the switch ports must be prepared, and the remaining free ports secured according to the standard.'},
 nt1:{dif:1,dom:'net',lv:1,tr:'netops',sym:'host',brief:'{who} ({dept}) cannot open the file server or any internal system from their computer since they moved desks; the colleague sitting next to them works normally. A technician "fixed" the network settings on that PC by hand last week.'},
 nt2:{dif:3,dom:'net',lv:2,tr:'netops',sym:'inet',brief:'The {site} branch has no internet since the morning: websites and cloud services do not open, while the local printer and file share work. Last night change {chg} touched the branch edge router. Reported by {who} ({dept}).'},
 nt3:{dif:3,dom:'net',lv:2,tr:'netops',sym:'mgmt',brief:'Monitoring alarm: the NMS reports access switch {sw} in the {site} office as unmanageable and the nightly configuration backup over SSH failed. Users connected to the switch report no problems. Raised by {who} (NOC).'},
 nb3:{dif:4,dom:'net',lv:3,tr:'netops',build:1,sym:'wan',brief:'Change request from {who} (CTO): last month the {site} branch was offline for six hours when the primary WAN circuit failed. A backup circuit has now been delivered and is up, but traffic does not use it. Failover must be automatic and the primary must stay preferred.'}
});
window.TOPIC2={nb1:'new access switch: hostname, mgmt SVI, default-gateway, SSH v2, local user',nb2:'new department ports: interface range, VLAN, portfast, parking unused ports, trunk allowed add',
 nt1:'user PC with wrong static IP settings (gateway, old subnet or mask)',nt2:'branch internet down: default route, next hop, ip nat inside or NAT ACL',
 nt3:'switch unmanageable over SSH: SVI, default-gateway, trunk, RSA keys or vty transport',nb3:'WAN backup circuit with floating static routes and a failover test'};

const prevP=window.PARAM2;
window.PARAM2=(fam,p,X)=>{prevP(fam,p,X);const {I,pk,net}=X;
 if(fam==='nb1'||fam==='nt3'){p.m=net();p.nms=net();p.ad=pk(['netadmin','noc','nwadmin']);p.sw=p.sc+'-ASW'+I(1,9);p.u1='PC-'+p.dc+'-'+I(10,49);p.u2='PC-'+p.dc+'-'+I(50,89)}
 else if(fam==='nb2'){p.nb=net();p.vn=String(p.deptU||'TEAM').replace(/[^A-Z0-9]/g,'').slice(0,12)||'TEAM';p.v=pk([30,40,50,60]);p.dsk=I(3,6)}
 else if(fam==='nt1'){p.old=net();p.fsn=net();p.fs=pk(['FS01','FS02','NAS01']);p.h=I(40,60);p.c1='PC-'+p.dc+'-'+I(10,39)}
 else if(fam==='nt2'){p.pub=pk(['85.132','94.20','185.81','213.154'])+'.'+I(1,250);p.opub=pk(['31.44','62.212','91.208'])+'.'+I(1,250);p.oldn=net();p.lsrv=pk(['PRN01','NAS01','FS01'])}
 else if(fam==='nb3'){p.w1='10.255.'+I(1,120);p.w2='10.254.'+I(121,250);p.hq=net();p.srv=pk(['ERP01','CRM01','DOCS01']);p.ad=pk([200,250,254])}
};

const prevM=window.MISSIONS2;
window.MISSIONS2=function(H){const out=prevM(H);
const {R,ip,sv,vl,acc,desc,allow,lease,host,shut}=H;const NR=(...a)=>!R(...a);const D=id=>H.dev(id);
const L=(p,az,en,ru)=>[az,en,ru||en][p.li]||az;
const tk=(id,type,pri,req,sla,cat)=>({id,type,pri,req,sla,cat});
const n2=s=>String(s).split('.').reduce((a,b)=>a*256+(+b),0);
const pf=(id,n)=>{const d=D(id);return !!(d.ifs[n].stp&&d.ifs[n].stp.portfast)||!!d.xg['spanning-tree portfast default']};
const rng=(a,b)=>Array.from({length:b-a+1},(_,k)=>'Fa0/'+(a+k));
const sshOnly=(src,ipa)=>R(src,ipa,'tcp',22)&&NR(src,ipa,'tcp',23);
/* floating static: a route to net/24 via nh with AD above 1, and no route via nh that would beat the primary */
const flt=(id,net,nh)=>{const rs=D(id).routes.filter(r=>r.net===n2(net+'.0')&&r.nh===n2(nh));return rs.length>0&&rs.every(r=>(r.ad||1)>1)};
/* common lab for switch management: router-on-a-stick with users (VLAN 10) and management (VLAN 99), NMS behind the router */
const mgmtLab=p=>({devs:[['R1','router',500,90,{name:p.r1}],['SW','switch',500,270,{name:'Switch'}],['NMS','server',860,110,{name:'NMS01',svc:{}}],
  ['U1','pc',300,470,{name:p.u1}],['U2','pc',700,470,{name:p.u2}]],
 links:[['R1','Gi0/0','SW','Gi0/1'],['R1','Gi0/1','NMS','eth0'],['U1','eth0','SW','Fa0/1'],['U2','eth0','SW','Fa0/2']],
 R1:['int g0/0','no shut','int g0/0.10','encapsulation dot1Q 10',`ip address ${p.n}.1 255.255.255.0`,'int g0/0.99','encapsulation dot1Q 99',`ip address ${p.m}.1 255.255.255.0`,'int g0/1',`ip address ${p.nms}.1 255.255.255.0`,'no shut','exit',
  `ip dhcp excluded-address ${p.n}.1 ${p.n}.20`,'ip dhcp pool USERS',`network ${p.n}.0 255.255.255.0`,`default-router ${p.n}.1`,'dns-server 10.0.0.53','exit'],
 SW:['vlan 10','name USERS','vlan 99','name MGMT','exit','int g0/1','switchport mode trunk','switchport trunk allowed vlan 10,99','int fa0/1','switchport access vlan 10','int fa0/2','switchport access vlan 10','exit'],
 NMS:[`ip addr add ${p.nms}.10/24 dev eth0`,`ip route add default via ${p.nms}.1`]});

/* ---------- nb1: new access switch to the management standard ---------- */
out.nb1=p=>{const g=mgmtLab(p),S=p.m+'.11';return {id:p.id,lv:1,t:L(p,'Yeni access switch-i idarəetmə standartına gətir','Bring the new access switch to the management standard','Привести новый access-коммутатор к стандарту управления'),
 tag:'Switch · SVI · SSH v2 · hardening',k:'net',focus:'SW',
 tk:tk(p.chg,L(p,'Dəyişiklik (Standart)','Change (Standard)','Изменение (стандартное)'),'P3 · Planlı',p.who+' · '+p.dept,L(p,'Bu gün','Today','Сегодня'),'Network › LAN › Switching'),who:p.who+' · '+p.dept,
 story:L(p,`${p.site} ofisinə yeni switch qoyulub, istifadəçilər artıq işləyir, amma cihaz zavod ayarlarındadır: NOC onu görmür və konfiqurasiya backup-ı alına bilmir. Field texnik yalnız VLAN-ları və portları hazırlayıb.`,
  `A new switch was installed in the ${p.site} office. Users already work on it, but it still has factory settings: the NOC cannot see it and no config backup can be taken. The field technician only prepared the VLANs and ports.`,
  `В офисе ${p.site} установлен новый коммутатор, пользователи уже работают, но устройство с заводскими настройками: NOC его не видит, бэкап конфигурации не снимается.`),
 note:L(p,`İdarəetmə standartı: hostname ${p.sw}; idarəetmə VLAN 99, ünvan ${S}/24, gateway ${p.m}.1; domain corp.local; RSA 2048, SSH version 2; yerli istifadəçi "${p.ad}" (secret, privilege 15); enable secret; parollar şifrələnmiş; uzaqdan giriş yalnız SSH (telnet qadağandır); MOTD banner xəbərdarlığı; yadda saxla. NMS: ${p.nms}.10.`,
  `Management standard: hostname ${p.sw}; management VLAN 99, address ${S}/24, gateway ${p.m}.1; domain corp.local; RSA 2048, SSH version 2; local user "${p.ad}" (secret, privilege 15); enable secret; passwords encrypted; remote access SSH only (no telnet); MOTD warning banner; save. NMS: ${p.nms}.10.`,
  `Стандарт: hostname ${p.sw}; VLAN управления 99, адрес ${S}/24, шлюз ${p.m}.1; domain corp.local; RSA 2048, SSH v2; локальный пользователь "${p.ad}" (secret, privilege 15); enable secret; шифрование паролей; удалённо только SSH; баннер MOTD; сохранить. NMS: ${p.nms}.10.`),
 devs:g.devs,links:g.links,setup:{R1:g.R1,SW:g.SW,NMS:g.NMS,U1:['ip dhcp'],U2:['ip dhcp']},
 objs:[[L(p,`Hostname: ${p.sw}`,`Hostname: ${p.sw}`),()=>host('SW',p.sw.toUpperCase())],
  [L(p,`NMS switch-in idarəetmə ünvanına (${S}) çatır`,`The NMS reaches the switch management address (${S})`,`NMS видит адрес управления (${S})`),()=>R('NMS',S)],
  [L(p,'NMS-dən SSH açılır, telnet bağlıdır','SSH from the NMS works, telnet is closed','SSH с NMS работает, telnet закрыт'),()=>sshOnly('NMS',S)],
  [L(p,'SSH version 2, yerli admin (secret) və enable secret','SSH version 2, local admin (secret) and enable secret','SSH v2, локальный админ (secret) и enable secret'),()=>{const d=D('SW');return /version 2/.test(d.xg['ip ssh version']||'')&&/secret/.test(d.xg['username '+p.ad]||'')&&!!d.enSec}],
  [L(p,'Parollar şifrələnir, MOTD banner var','Passwords encrypted, MOTD banner set','Пароли шифруются, баннер MOTD задан'),()=>!!D('SW').xg['service password-encryption']&&!!D('SW').banner],
  [L(p,'İstifadəçilər işləməyə davam edir','Users keep working','Пользователи продолжают работать'),()=>lease('U1',p.n+'.0',24)&&R('U1',p.n+'.1')],
  [L(p,'Konfiqurasiya saxlanılıb','Configuration saved','Конфигурация сохранена'),()=>sv('SW')&&R('NMS',S,'tcp',22)]],
 hints:[`conf t → hostname ${p.sw} → interface vlan 99 → ip address ${S} 255.255.255.0 → no shutdown → exit → ip default-gateway ${p.m}.1`,
  `ip domain-name corp.local → crypto key generate rsa modulus 2048 → ip ssh version 2 → username ${p.ad} privilege 15 secret <parol> → enable secret <parol> → service password-encryption`,
  'line vty 0 4 → login local → transport input ssh → exit → banner motd #Authorized access only# → end → write memory. Yoxla: NMS-dən "ssh '+p.ad+'@'+S+'"'],
 learn:L(p,'Switch L2 cihazdır, amma idarə olunmaq üçün L3 ünvanı lazımdır: SVI (interface vlan) və ip default-gateway. SSH üçün hostname + domain-name + RSA açarı mütləqdir; gateway olmadan switch yalnız öz şəbəkəsindən cavab verir — başqa subnetdəki NMS-ə cavab qayıtmır.','A switch is L2 but needs an L3 address to be managed: an SVI and ip default-gateway. SSH needs hostname, domain-name and an RSA key; without the gateway the switch only answers its own subnet, so replies to an NMS in another subnet never return.')}};

/* ---------- nt3: switch unmanageable, users fine ---------- */
out.nt3=p=>{const g=mgmtLab(p),S=p.m+'.11';
 const base=g.SW.concat([`hostname ${p.sw}`,'interface vlan 99',`ip address ${S} 255.255.255.0`,'no shutdown','exit',`ip default-gateway ${p.m}.1`,'ip domain-name corp.local','crypto key generate rsa modulus 2048','ip ssh version 2',
  `username ${p.ad} privilege 15 secret Ch4ngeMe!`,'enable secret Ch4ngeMe!','service password-encryption','line vty 0 4','login local','transport input ssh','exit']);
 return {id:p.id,lv:2,t:L(p,'NMS switch-i görmür, istifadəçilər isə işləyir','The NMS cannot manage the switch, users are fine','NMS не управляет коммутатором, пользователи работают'),
 tag:'Switch management · SVI · SSH · troubleshooting',k:'net',focus:'SW',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P3 · Orta','Monitoring · NOC',L(p,'8 saat','8 hours','8 часов'),'Network › LAN › Management'),who:'NOC · '+p.who,
 story:L(p,`NMS ${p.sw} switch-ini "unmanageable" göstərir, gecəki SSH konfiqurasiya backup-ı alınmayıb. Switch-ə qoşulan istifadəçilərdən heç bir şikayət yoxdur. Dünən axşam switch-də "kiçik təmizlik" işi görülüb.`,
  `The NMS shows ${p.sw} as unmanageable and the nightly SSH config backup failed. Users on the switch report nothing. Some "small clean-up" was done on the switch yesterday evening.`,
  `NMS показывает ${p.sw} как unmanageable, ночной бэкап по SSH не прошёл. Пользователи не жалуются. Вчера вечером на коммутаторе делали «небольшую чистку».`),
 note:L(p,`Standart: idarəetmə VLAN 99, ${S}/24, gateway ${p.m}.1; uzaqdan giriş yalnız SSH v2 (telnet qadağandır). NMS: ${p.nms}.10. Konsol girişi jump host-dan (OOB) var. Düzəlişi saxla.`,
  `Standard: management VLAN 99, ${S}/24, gateway ${p.m}.1; remote access SSH v2 only (telnet forbidden). NMS: ${p.nms}.10. Console access via the jump host (OOB). Save the fix.`,
  `Стандарт: VLAN управления 99, ${S}/24, шлюз ${p.m}.1; удалённо только SSH v2. NMS: ${p.nms}.10. Консоль через jump host (OOB).`),
 devs:g.devs,links:g.links,setup:{R1:g.R1,SW:base,NMS:g.NMS,U1:['ip dhcp'],U2:['ip dhcp']},
 vars:[
  {k:'svi',rca:'svi',setup:{SW:['interface vlan 99','shutdown','exit']},fix:()=>!D('SW').svi[99].shut,hints:[`${p.sw}: show ip interface brief — Vlan99 statusu nədir?`,'Vlan99 "administratively down"-dır: interface vlan 99 → no shutdown']},
  {k:'gw',rca:'gw',setup:{SW:['no ip default-gateway']},fix:()=>!!D('SW').xg['ip default-gateway'],hints:[`NMS-dən ping ${S} — cavab yoxdur, amma ${p.u1} eyni switch-də işləyir. ${p.sw}: show running-config | include default-gateway`,`Switch-in gateway-i yoxdur: cavab başqa subnetə (${p.nms}.0) qayıda bilmir. ip default-gateway ${p.m}.1`]},
  {k:'trunk',rca:'trunk',setup:{SW:['int g0/1','switchport trunk allowed vlan 10','exit']},fix:()=>H.allows('SW','Gi0/1',99)&&H.allows('SW','Gi0/1',10),hints:[`${p.sw}: show interfaces trunk — Gi0/1-də hansı VLAN-lar icazəlidir?`,'Trunk-dan VLAN 99 çıxarılıb: switchport trunk allowed vlan add 99']},
  {k:'rsa',rca:'rsa',setup:{SW:['crypto key zeroize rsa']},fix:()=>!!D('SW').rsa,hints:[`NMS-dən ping ${S} işləyir, ssh isə "Connection refused" verir. ${p.sw}: show ip ssh`,'RSA açarı silinib, SSH server söndü: crypto key generate rsa modulus 2048 (sonra ip ssh version 2)']},
  {k:'telnet',rca:'telnet',setup:{SW:['line vty 0 4','transport input telnet','exit']},fix:()=>sshOnly('NMS',S),hints:[`NMS-dən ssh ${S} rədd edilir, amma telnet açıqdır — bu həm də təhlükəsizlik pozuntusudur. show running-config | section line vty`,'line vty 0 4 → transport input ssh']}],
 rca:[['svi',L(p,'İdarəetmə SVI-si (Vlan99) söndürülüb','Management SVI (Vlan99) shut down')],['gw',L(p,'Switch-də ip default-gateway yoxdur','No ip default-gateway on the switch')],['trunk',L(p,'Uplink trunk-da VLAN 99 icazəli deyil','VLAN 99 removed from the uplink trunk')],
  ['rsa',L(p,'RSA açarı silinib — SSH server işləmir','RSA key removed — SSH server down')],['telnet',L(p,'vty yalnız telnet qəbul edir','vty accepts only telnet')],['nms',L(p,'NMS serverinin ünvanı dəyişib','The NMS server address changed')]],
 objs:[[L(p,'NMS switch-ə SSH ilə daxil ola bilir','The NMS can SSH to the switch','NMS заходит на коммутатор по SSH'),()=>R('NMS',S,'tcp',22)],[L(p,'Telnet bağlıdır (standart)','Telnet is closed (standard)','Telnet закрыт'),()=>NR('NMS',S,'tcp',23)],
  [L(p,'İstifadəçilər işləyir','Users keep working','Пользователи работают'),()=>lease('U1',p.n+'.0',24)&&R('U2',p.n+'.1')],[L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()],[L(p,'Konfiqurasiya saxlanılıb','Configuration saved','Сохранено'),()=>sv('SW')&&R('NMS',S,'tcp',22)]],
 hints:[],
 learn:L(p,'"İstifadəçilər işləyir, idarəetmə yox" — problem data plane-də deyil, management plane-dədir. Ardıcıllıq: ping (L3: SVI, trunk, gateway) → TCP/22 (RSA, ip ssh) → vty (transport input, login local). ping işləyib SSH rədd edilirsə, problem artıq şəbəkədə deyil, cihazın öz xidmətindədir.','"Users work, management does not" points to the management plane. Order: ping (SVI, trunk, gateway) → TCP/22 (RSA, ip ssh) → vty (transport input, login). If ping works and SSH is refused, the network is fine and the service on the device is not.')}};

/* ---------- nb2: ports for a new department ---------- */
out.nb2=p=>{const V=p.v,VN=p.vn,newP=rng(9,16),freeP=rng(17,24);
 return {id:p.id,lv:1,t:L(p,`Yeni ${p.dept} komandası üçün portları hazırla`,`Prepare the ports for the new ${p.dept} team`,`Подготовить порты для новой команды ${p.dept}`),
 tag:'VLAN · interface range · portfast · port hygiene',k:'net',focus:'SW',
 tk:tk(p.chg,L(p,'Dəyişiklik (Normal)','Change (Normal)','Изменение'),'P3 · Planlı',p.who+' · '+p.dept,L(p,'2 gün','2 days','2 дня'),'Network › LAN › Access'),who:p.who+' · '+p.dept,
 story:L(p,`Gələn həftə ${p.site} ofisinə yeni ${p.dept} komandası köçür: ${p.dsk} nəfər, bir sıra masa, divardakı 8 yuva switch-in Fa0/9–Fa0/16 portlarına gedir. Router tərəfi (VLAN ${V}, DHCP) şəbəkə komandası tərəfindən hazırlanıb. İndi switch-i hazırlamaq lazımdır.`,
  `Next week a new ${p.dept} team moves into the ${p.site} office: one row of desks, 8 wall jacks wired to switch ports Fa0/9–Fa0/16. The router side (VLAN ${V}, DHCP) is ready. Now the switch must be prepared.`,
  `На следующей неделе в офис ${p.site} переезжает команда ${p.dept}: 8 розеток на портах Fa0/9–Fa0/16. Сторона маршрутизатора (VLAN ${V}, DHCP) готова.`),
 note:L(p,`Standart: VLAN ${V} adı ${VN}; istifadəçi portları access, description "${VN}-DESK", portfast; istifadə olunmayan portlar (Fa0/17–Fa0/24) shutdown və VLAN 999 (PARKING); uplink trunk Gi0/1-də yalnız lazım olan VLAN-lar. Mövcud istifadəçilər (VLAN 10) təsirlənməməlidir. Saxla.`,
  `Standard: VLAN ${V} named ${VN}; user ports access, description "${VN}-DESK", portfast; unused ports (Fa0/17–Fa0/24) shutdown and VLAN 999 (PARKING); uplink trunk Gi0/1 carries only the needed VLANs. Existing users (VLAN 10) must not be affected. Save.`,
  `Стандарт: VLAN ${V} с именем ${VN}; порты access, description "${VN}-DESK", portfast; свободные Fa0/17–24 shutdown и VLAN 999 (PARKING); trunk Gi0/1 только нужные VLAN. Пользователи VLAN 10 не должны пострадать.`),
 devs:[['R1','router',500,80,{name:p.r1}],['SW','switch',500,250,{name:p.sw}],['O1','pc',140,450,{name:'PC-'+p.dc+'-07'}],['N1','pc',400,500,{name:'NEW-'+VN+'-01'}],['N2','pc',620,500,{name:'NEW-'+VN+'-05'}],['N3','pc',860,450,{name:'NEW-'+VN+'-08'}]],
 links:[['R1','Gi0/0','SW','Gi0/1'],['O1','eth0','SW','Fa0/1'],['N1','eth0','SW','Fa0/9'],['N2','eth0','SW','Fa0/13'],['N3','eth0','SW','Fa0/16']],
 setup:{R1:['int g0/0','no shut','int g0/0.10','encapsulation dot1Q 10',`ip address ${p.n}.1 255.255.255.0`,`int g0/0.${V}`,`encapsulation dot1Q ${V}`,`ip address ${p.nb}.1 255.255.255.0`,'exit',
   `ip dhcp excluded-address ${p.n}.1 ${p.n}.20`,`ip dhcp excluded-address ${p.nb}.1 ${p.nb}.20`,'ip dhcp pool STAFF',`network ${p.n}.0 255.255.255.0`,`default-router ${p.n}.1`,'exit',`ip dhcp pool ${VN}`,`network ${p.nb}.0 255.255.255.0`,`default-router ${p.nb}.1`,'exit'],
  SW:['vlan 10','name STAFF','vlan 999','name PARKING','exit','int g0/1','switchport mode trunk','switchport trunk allowed vlan 10',...rng(1,8).flatMap(n=>['int '+n,'switchport access vlan 10','spanning-tree portfast']),'exit'],
  O1:['ip dhcp'],N1:['ip dhcp'],N2:['ip dhcp'],N3:['ip dhcp']},
 objs:[[L(p,`VLAN ${V} (${VN}) yaradılıb`,`VLAN ${V} (${VN}) created`,`VLAN ${V} (${VN}) создан`),()=>vl('SW',V,VN)],
  [L(p,`Fa0/9–16: access VLAN ${V}, description, portfast`,`Fa0/9–16: access VLAN ${V}, description, portfast`),()=>newP.every(n=>acc('SW',n,V)&&desc('SW',n,VN)&&pf('SW',n))],
  [L(p,'Fa0/17–24: shutdown + VLAN 999','Fa0/17–24: shutdown + VLAN 999'),()=>freeP.every(n=>shut('SW',n)&&acc('SW',n,999))],
  [L(p,`Trunk Gi0/1 yalnız VLAN 10 və ${V}`,`Trunk Gi0/1 carries only VLAN 10 and ${V}`,`Trunk Gi0/1 только VLAN 10 и ${V}`),()=>allow('SW','Gi0/1',[10,V])],
  [L(p,'Yeni masalardakı PC-lər IP alır','PCs on the new desks get an address','ПК на новых местах получают адрес'),()=>['N1','N2','N3'].every(x=>lease(x,p.nb+'.0',24))&&R('N2',p.nb+'.1')],
  [L(p,'Köhnə istifadəçi işləyir','The existing user still works','Старый пользователь работает'),()=>lease('O1',p.n+'.0',24)&&R('O1',p.n+'.1')],
  [L(p,'Konfiqurasiya saxlanılıb','Configuration saved','Сохранено'),()=>sv('SW')&&vl('SW',V,VN)]],
 hints:[`conf t → vlan ${V} → name ${VN} → exit`,`interface range fa0/9 - 16 → switchport mode access → switchport access vlan ${V} → description ${VN}-DESK → spanning-tree portfast → no shutdown`,
  `interface range fa0/17 - 24 → switchport access vlan 999 → shutdown; interface g0/1 → switchport trunk allowed vlan add ${V} (yalnız "allowed vlan ${V}" yazsan VLAN 10 kəsilər!) → end → write memory. Sonra yeni PC-lərdə "ip dhcp" ilə ünvanı yenilə.`],
 learn:L(p,'"switchport trunk allowed vlan X" siyahını ƏVƏZ edir, "allowed vlan add X" isə ƏLAVƏ edir — canlı şəbəkədə ən çox kəsintiyə səbəb olan səhvlərdən biridir. interface range eyni konfiqurasiyanı onlarla porta bir dəfədə tətbiq edir; istifadə olunmayan portları söndürüb parking VLAN-a atmaq icazəsiz cihazların qoşulmasının qarşısını alır.','"allowed vlan X" REPLACES the list, "allowed vlan add X" ADDS to it — a classic outage cause. interface range applies one config to many ports; parking unused ports stops rogue devices.')}};

/* ---------- nt1: user PC with wrong manual settings ---------- */
out.nt1=p=>({id:p.id,lv:1,t:L(p,'Masa dəyişəndən sonra istifadəçinin kompüterində şəbəkə yoxdur','No network on a user PC after a desk move','Нет сети на ПК пользователя после переезда'),
 tag:'Host IP settings · gateway · mask · DHCP',k:'net',focus:'U',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P3 · Orta',p.who+' · '+p.dept,L(p,'4 saat','4 hours','4 часа'),'Service Desk › Network'),who:p.who+' · '+p.dept,
 story:L(p,`${p.who} masasını dəyişəndən sonra ${p.fs} file serveri və daxili sistemlər açılmır. Yanındakı həmkarı ${p.c1} normal işləyir. Keçən həftə DHCP problemi olanda texnik bu kompüterdə şəbəkə ayarlarını "əl ilə düzəldib".`,
  `Since ${p.who} moved desks, the ${p.fs} file server and internal systems do not open. The colleague next to them (${p.c1}) works fine. Last week, during a DHCP problem, a technician "fixed" the network settings on this PC by hand.`,
  `После переезда у ${p.who} не открываются файловый сервер ${p.fs} и внутренние системы. Сосед ${p.c1} работает. На прошлой неделе техник «поправил» сеть на этом ПК вручную.`),
 note:L(p,`Ofis LAN ${p.n}.0/24, gateway ${p.n}.1 (${p.r1}), DHCP routerdə. ${p.fs}: ${p.fsn}.10 (SMB). Standart: istifadəçi kompüterləri ünvanı yalnız DHCP-dən alır. Uzaq dəstək sessiyası istifadəçinin icazəsi ilə açıqdır.`,
  `Office LAN ${p.n}.0/24, gateway ${p.n}.1 (${p.r1}), DHCP on the router. ${p.fs}: ${p.fsn}.10 (SMB). Standard: user PCs get their address from DHCP only. Remote support session is open with the user's consent.`,
  `LAN ${p.n}.0/24, шлюз ${p.n}.1, DHCP на маршрутизаторе. ${p.fs}: ${p.fsn}.10 (SMB). Стандарт: ПК пользователей только по DHCP.`),
 devs:[['R1','router',500,90,{name:p.r1}],['SW','switch',500,260,{name:p.sw}],['FS','server',860,110,{name:p.fs,svc:{smbd:{port:445,on:true,desc:'Samba (SMB)'}}}],['U','pc',330,470,{name:'PC-'+p.dc+'-'+p.h}],['C1','pc',680,470,{name:p.c1}]],
 links:[['R1','Gi0/0','SW','Gi0/1'],['R1','Gi0/1','FS','eth0'],['U','eth0','SW','Fa0/7'],['C1','eth0','SW','Fa0/8']],
 setup:{R1:['int g0/0',`ip address ${p.n}.1 255.255.255.0`,'no shut','int g0/1',`ip address ${p.fsn}.1 255.255.255.0`,'no shut','exit',`ip dhcp excluded-address ${p.n}.1 ${p.n}.20`,'ip dhcp pool LAN',`network ${p.n}.0 255.255.255.0`,`default-router ${p.n}.1`,'dns-server 10.0.0.53','exit'],
  FS:[`ip addr add ${p.fsn}.10/24 dev eth0`,`ip route add default via ${p.fsn}.1`],C1:['ip dhcp']},
 vars:[
  {k:'gw',rca:'gw',setup:{U:[`ip ${p.n}.${p.h} 255.255.255.0 ${p.n}.254`]},hints:[`${p.c1} və istifadəçinin PC-sində "show ip" — fərq haradadır?`,`Gateway ${p.n}.254 yazılıb, router isə ${p.n}.1-dir. Standart DHCP-dir: "ip dhcp"`]},
  {k:'net',rca:'net',setup:{U:[`ip ${p.old}.${p.h} 255.255.255.0 ${p.old}.1`]},hints:['"show ip" — ünvan ofis şəbəkəsinə aiddirmi?',`PC köhnə ofisin ünvanını (${p.old}.0/24) saxlayıb. "ip dhcp" ilə yeni ünvan al.`]},
  {k:'mask',rca:'mask',post:H=>{const d=H.dev('U');d.ifs.eth0.ip=n2(p.n+'.'+p.h);d.ifs.eth0.mask=n2('255.255.255.240');d.gw=n2(p.n+'.1');d.dhcp=false},hints:['"show ip" — maska /24 olmalıdır.',`Maska /28 yazılıb: ${p.n}.${p.h}/28 şəbəkəsində gateway ${p.n}.1 yoxdur. "ip dhcp"`]}],
 rca:[['gw',L(p,'Default gateway səhv yazılıb','Wrong default gateway')],['net',L(p,'IP köhnə ofis şəbəkəsindən qalıb','IP left over from the old office subnet')],['mask',L(p,'Subnet mask səhvdir — gateway şəbəkədən kənarda qalır','Wrong subnet mask — the gateway falls outside the subnet')],
  ['dhcp',L(p,'Routerdə DHCP server işləmir','The DHCP server on the router is down')],['port',L(p,'Switch portu söndürülüb','The switch port is shut down')],['fs',L(p,'File server işləmir','The file server is down')]],
 objs:[[L(p,'İstifadəçinin PC-si ünvanı DHCP-dən alır (standart)','The user PC gets its address from DHCP (standard)','ПК получает адрес по DHCP'),()=>!!D('U').dhcp&&lease('U',p.n+'.0',24)],
  [L(p,`${p.fs} açılır (SMB)`,`${p.fs} opens (SMB)`,`${p.fs} открывается (SMB)`),()=>R('U',p.fsn+'.10','tcp',445)],
  [L(p,'Həmkar işləməyə davam edir','The colleague keeps working','Коллега работает'),()=>R('C1',p.fsn+'.10','tcp',445)]],
 hints:[],
 learn:L(p,'Problem tək bir kompüterdədirsə və qonşu işləyirsə, əvvəlcə hostun öz ayarlarına bax: IP, maska, gateway, DNS. Əl ilə yazılmış (static) ünvanlar köçmə və şəbəkə dəyişikliyindən sonra ən çox unudulan səbəbdir. Maska səhv olanda gateway "öz şəbəkəsində" görünmür və heç bir paket çıxmır.','If only one PC fails and its neighbour works, check the host first: IP, mask, gateway, DNS. Manual addresses are the most forgotten cause after a move.')});

/* ---------- nt2: branch internet down after an edge change ---------- */
out.nt2=p=>({id:p.id,lv:2,t:L(p,'Filialda internet yoxdur, lokal şəbəkə işləyir','Branch has no internet, the local network works','В филиале нет интернета, локальная сеть работает'),
 tag:'Default route · NAT/PAT · troubleshooting',k:'net',focus:'EDGE',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P2 · Yüksək',p.who+' · '+p.dept,L(p,'2 saat','2 hours','2 часа'),'Network › Internet edge'),who:p.who+' · '+p.dept,
 story:L(p,`${p.site} filialında səhərdən internet yoxdur: saytlar və bulud xidmətləri açılmır. Lokal printer və ${p.lsrv} işləyir. Dünən gecə ${p.chg} çərçivəsində edge routerdə iş görülüb, sənədləşmə natamamdır.`,
  `The ${p.site} branch has no internet since the morning: websites and cloud services do not open. The local printer and ${p.lsrv} work. Last night ${p.chg} touched the edge router; the documentation is incomplete.`,
  `В филиале ${p.site} с утра нет интернета; локальный принтер и ${p.lsrv} работают. Ночью по ${p.chg} меняли edge-маршрутизатор.`),
 note:L(p,`Filial LAN ${p.n}.0/24 (gateway ${p.n}.1, DHCP routerdə). ISP təhvil məktubu: bizim tərəf ${p.pub}.2/30, ISP gateway ${p.pub}.1. İnternetə PAT (overload) Gi0/1 ünvanı ilə. Köhnə provayderin (${p.opub}.0/30) xətti ləğv olunub. Düzəlişi saxla.`,
  `Branch LAN ${p.n}.0/24 (gateway ${p.n}.1, DHCP on the router). ISP handover: our side ${p.pub}.2/30, ISP gateway ${p.pub}.1. Internet via PAT (overload) on Gi0/1. The old provider line (${p.opub}.0/30) was cancelled. Save the fix.`,
  `LAN ${p.n}.0/24. ISP: наш адрес ${p.pub}.2/30, шлюз ${p.pub}.1. PAT на Gi0/1. Старый провайдер (${p.opub}.0/30) отключён.`),
 devs:[['NET','cloud',500,70,{name:'Internet',extra:['8.8.8.8','1.1.1.1']}],['EDGE','router',500,230,{name:p.sc+'-EDGE1'}],['SW','switch',500,370,{name:p.sw}],['P1','pc',250,500,{name:'PC-'+p.dc+'-11'}],['P2','pc',500,520,{name:'PC-'+p.dc+'-12'}],['LS','server',760,500,{name:p.lsrv,svc:{smbd:{port:445,on:true,desc:'Samba (SMB)'}}}]],
 links:[['NET','eth0','EDGE','Gi0/1'],['EDGE','Gi0/0','SW','Gi0/1'],['P1','eth0','SW','Fa0/1'],['P2','eth0','SW','Fa0/2'],['LS','eth0','SW','Fa0/3']],
 setup:{NET:['int eth0',`ip address ${p.pub}.1 255.255.255.252`],
  EDGE:['int g0/0',`ip address ${p.n}.1 255.255.255.0`,'ip nat inside','no shut','int g0/1',`ip address ${p.pub}.2 255.255.255.252`,'ip nat outside','no shut','exit',`ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`,
   `access-list 1 permit ${p.n}.0 0.0.0.255`,'ip nat inside source list 1 interface g0/1 overload',`ip dhcp excluded-address ${p.n}.1 ${p.n}.20`,'ip dhcp pool LAN',`network ${p.n}.0 255.255.255.0`,`default-router ${p.n}.1`,'dns-server 8.8.8.8','exit'],
  LS:[`ip addr add ${p.n}.5/24 dev eth0`,`ip route add default via ${p.n}.1`],P1:['ip dhcp'],P2:['ip dhcp']},
 vars:[
  {k:'route',rca:'route',setup:{EDGE:[`no ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`]},fix:()=>D('EDGE').routes.some(r=>r.net===0&&r.m===0&&r.nh===n2(p.pub+'.1')),hints:['P1: trace 8.8.8.8 — paket harada dayanır?',`EDGE: show ip route — "Gateway of last resort is not set". ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`]},
  {k:'nh',rca:'nh',setup:{EDGE:[`no ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`,`ip route 0.0.0.0 0.0.0.0 ${p.opub}.1`]},fix:()=>D('EDGE').routes.some(r=>r.net===0&&r.m===0&&r.nh===n2(p.pub+'.1')),hints:['EDGE: show running-config | include ip route — next-hop hansı provayderindir?',`Default route ləğv olunmuş köhnə ISP-yə (${p.opub}.1) yönəlib, ona görə cədvələ düşmür. no ip route 0.0.0.0 0.0.0.0 ${p.opub}.1 → ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`]},
  {k:'natin',rca:'natin',setup:{EDGE:['int g0/0','no ip nat inside','exit']},fix:()=>D('EDGE').ifs['Gi0/0'].nat==='in',hints:['EDGE-dən "ping 8.8.8.8" işləyir, PC-dən yox. show ip nat translations — boşdur.','show ip interface Gi0/0 / show run int g0/0: "ip nat inside" yoxdur. interface g0/0 → ip nat inside']},
  {k:'acl',rca:'acl',setup:{EDGE:['no access-list 1',`access-list 1 permit ${p.oldn}.0 0.0.0.255`]},fix:()=>R('P1','8.8.8.8'),hints:['show ip nat translations boşdur; show access-lists 1 — hansı şəbəkə icazəlidir?',`NAT ACL köhnə LAN-ı (${p.oldn}.0/24) göstərir. no access-list 1 → access-list 1 permit ${p.n}.0 0.0.0.255`]}],
 rca:[['route',L(p,'Default route silinib','Default route removed')],['nh',L(p,'Default route köhnə ISP-yə yönəlib','Default route points to the old ISP')],['natin',L(p,'LAN interfeysində ip nat inside yoxdur','ip nat inside missing on the LAN interface')],
  ['acl',L(p,'NAT ACL köhnə LAN şəbəkəsini göstərir','NAT ACL matches the old LAN subnet')],['isp',L(p,'ISP xətti düşüb','The ISP line is down')],['dns',L(p,'DNS server işləmir','The DNS server is down')]],
 objs:[[L(p,'P1 → 8.8.8.8 ping','P1 → ping 8.8.8.8'),()=>R('P1','8.8.8.8')],[L(p,'P2 → curl 1.1.1.1','P2 → curl 1.1.1.1'),()=>R('P2','1.1.1.1','tcp',80)],[L(p,`Lokal ${p.lsrv} işləyir`,`Local ${p.lsrv} still works`),()=>R('P1',p.n+'.5','tcp',445)],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()],[L(p,'Konfiqurasiya saxlanılıb','Configuration saved','Сохранено'),()=>sv('EDGE')&&R('P1','8.8.8.8')]],
 hints:[],
 learn:L(p,'"LAN işləyir, internet yox" — problemi edge-də hissələrə böl: marşrut (show ip route, gateway of last resort), sonra NAT (show ip nat translations: tərcümə yaranmırsa — inside/outside və ACL). Routerin özündən ping işləyib PC-dən işləmirsə, demək olar ki həmişə NAT-dır.','"LAN works, internet does not": split the edge into routing (gateway of last resort) and NAT (no translations → inside/outside or ACL). If the router itself can ping but PCs cannot, it is almost always NAT.')});

/* ---------- nb3: WAN backup with floating static routes ---------- */
out.nb3=p=>{const SRV=p.hq+'.10';return {id:p.id,lv:3,t:L(p,'Ehtiyat WAN xətti: avtomatik failover qur','Backup WAN circuit: build automatic failover','Резервный WAN: автоматический failover'),
 tag:'Floating static · administrative distance · failover',k:'net',focus:'BR',
 tk:tk(p.chg,L(p,'Dəyişiklik (Normal)','Change (Normal)','Изменение'),'P2 · Planlı',p.who+' · CTO',L(p,'Pəncərə: 22:00–23:00','Window: 22:00–23:00','Окно: 22:00–23:00'),'Network › WAN › Routing'),who:p.who+' · CTO',
 story:L(p,`Keçən ay əsas WAN xətti kəsiləndə ${p.site} filialı 6 saat ${p.srv} sisteminə çata bilmədi. İndi ehtiyat xətt çəkilib və up-dır, amma trafik ondan istifadə etmir. Xətt kəsiləndə keçid avtomatik olmalı, əsas xətt bərpa olunanda trafik geri qayıtmalıdır.`,
  `Last month the ${p.site} branch could not reach ${p.srv} for six hours when the primary WAN circuit failed. A backup circuit is now delivered and up, but traffic does not use it. Failover must be automatic, and traffic must return to the primary when it comes back.`,
  `В прошлом месяце филиал ${p.site} 6 часов не видел ${p.srv} при обрыве основного WAN. Резервный канал подключён, но не используется. Переключение должно быть автоматическим.`),
 note:L(p,`Əsas xətt: ${p.w1}.0/30 (HQ .1, filial .2, Gi0/1). Ehtiyat xətt: ${p.w2}.0/30 (HQ .1, filial .2, Gi0/2). HQ LAN ${p.hq}.0/24 (${p.srv} ${SRV}, HTTPS), filial LAN ${p.n}.0/24. Marşrutlar statikdir. Standart: ehtiyat marşrutların administrative distance-ı ${p.ad}. Hər iki tərəf (gediş və qayıdış). Saxla.`,
  `Primary: ${p.w1}.0/30 (HQ .1, branch .2, Gi0/1). Backup: ${p.w2}.0/30 (HQ .1, branch .2, Gi0/2). HQ LAN ${p.hq}.0/24 (${p.srv} ${SRV}, HTTPS), branch LAN ${p.n}.0/24. Static routing. Standard: backup routes use administrative distance ${p.ad}. Both directions. Save.`,
  `Основной: ${p.w1}.0/30 (Gi0/1), резервный: ${p.w2}.0/30 (Gi0/2). HQ LAN ${p.hq}.0/24 (${p.srv} ${SRV}), филиал ${p.n}.0/24. Стандарт: AD резервных маршрутов ${p.ad}. Оба направления.`),
 devs:[['HQ','router',300,180,{name:'BAKU-R1'}],['BR','router',700,180,{name:p.sc+'-R1'}],['SRV','server',180,440,{name:p.srv,svc:{nginx:{port:443,on:true,desc:'nginx — '+p.srv}}}],['U1','pc',820,440,{name:'PC-'+p.dc+'-21'}]],
 links:[['HQ','Gi0/0','SRV','eth0'],['HQ','Gi0/1','BR','Gi0/1'],['HQ','Gi0/2','BR','Gi0/2'],['BR','Gi0/0','U1','eth0']],
 setup:{HQ:['int g0/0',`ip address ${p.hq}.1 255.255.255.0`,'no shut','int g0/1','description WAN-PRIMARY',`ip address ${p.w1}.1 255.255.255.252`,'no shut','int g0/2','description WAN-BACKUP',`ip address ${p.w2}.1 255.255.255.252`,'no shut','exit',`ip route ${p.n}.0 255.255.255.0 ${p.w1}.2`],
  BR:['int g0/0',`ip address ${p.n}.1 255.255.255.0`,'no shut','int g0/1','description WAN-PRIMARY',`ip address ${p.w1}.2 255.255.255.252`,'no shut','int g0/2','description WAN-BACKUP',`ip address ${p.w2}.2 255.255.255.252`,'no shut','exit',`ip route ${p.hq}.0 255.255.255.0 ${p.w1}.1`],
  SRV:[`ip addr add ${SRV}/24 dev eth0`,`ip route add default via ${p.hq}.1`],U1:[`ip ${p.n}.21 255.255.255.0 ${p.n}.1`]},
 objs:[[L(p,`Filial ${p.srv}-ə əsas xətlə çatır`,`The branch reaches ${p.srv} over the primary`,`Филиал видит ${p.srv} по основному каналу`),()=>R('U1',SRV,'tcp',443)&&D('BR').routes.some(r=>r.net===n2(p.hq+'.0')&&r.nh===n2(p.w1+'.1')&&(r.ad||1)===1)],
  [L(p,`Filial: ehtiyat marşrut ${p.w2}.1 üzərindən, AD ${p.ad}`,`Branch: backup route via ${p.w2}.1, AD ${p.ad}`),()=>flt('BR',p.hq,p.w2+'.1')&&D('BR').routes.some(r=>r.nh===n2(p.w2+'.1')&&r.ad===p.ad)],
  [L(p,`HQ: qayıdış üçün ehtiyat marşrut ${p.w2}.2 üzərindən, AD ${p.ad}`,`HQ: return backup route via ${p.w2}.2, AD ${p.ad}`),()=>flt('HQ',p.n,p.w2+'.2')&&D('HQ').routes.some(r=>r.nh===n2(p.w2+'.2')&&r.ad===p.ad)],
  [L(p,'Failover testi: əsas xətt düşəndə sistem işləyir','Failover test: the system works with the primary down','Тест failover: при падении основного канала всё работает'),()=>H.down('BR','Gi0/1',()=>R('U1',SRV,'tcp',443))],
  [L(p,'Əsas xətt bərpa olunanda trafik geri qayıdır','Traffic returns to the primary when it is back','Трафик возвращается на основной канал'),()=>R('U1',SRV,'tcp',443)&&flt('BR',p.hq,p.w2+'.1')],
  [L(p,'Hər iki router saxlanılıb','Both routers saved','Оба сохранены'),()=>sv('HQ')&&sv('BR')&&flt('BR',p.hq,p.w2+'.1')]],
 hints:[`${p.sc}-R1: ip route ${p.hq}.0 255.255.255.0 ${p.w2}.1 ${p.ad} — sondakı rəqəm administrative distance-dır; əsas marşrut (AD 1) up olduqca cədvələ düşmür.`,
  `BAKU-R1: ip route ${p.n}.0 255.255.255.0 ${p.w2}.2 ${p.ad} — qayıdış yolu unudulsa failover yalnız bir istiqamətdə işləyər.`,`Test: interface g0/1 → shutdown → show ip route (S ... [${p.ad}/0] görünməlidir) → U1-dən curl https://${SRV} → no shutdown → end → write memory (hər iki routerdə).`],
 learn:L(p,'Floating static — AD-si əsas marşrutdan böyük olan statik marşrutdur: əsas yol cədvəldə olduqca gizli qalır, interfeys düşəndə cədvələ "üzüb çıxır". Diqqət: o yalnız interfeys DOWN olanda işləyir; provayder arxada qırılıb interfeys UP qalırsa, IP SLA + track lazımdır. Failover həmişə iki istiqamətdə qurulur və test edilir.','A floating static has a higher AD than the primary and appears only when the primary disappears. It reacts only to interface down; for failures behind an up interface use IP SLA + track. Always build and test both directions.')}};

return out};
})();
