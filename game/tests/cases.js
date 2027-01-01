/* NetOps self-test cases (not deployed: game/tests is outside the Pages output dir).
   Reference fixes per family/variant, plus known-bad fixes that must be rejected.
   TSG: generated families with variants (ref per variant). TSB: builds (one ref).
   TNEG: {good:[refs], bad:{name:sol}}. TDV/TDW: DevOps refs / wrong fixes. X1N: the rest (see x1.js for the format). */
window.TSG={
nt1:p=>({gw:[['U',['ip dhcp']]],net:[['U',['ip dhcp']]],mask:[['U',['ip dhcp']]]}),
nt2:p=>({route:[['EDGE',['en','conf t',`ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`,'end','wr']]],nh:[['EDGE',['en','conf t',`no ip route 0.0.0.0 0.0.0.0 ${p.opub}.1`,`ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`,'end','wr']]],
  natin:[['EDGE',['en','conf t','int g0/0','ip nat inside','end','wr']]],acl:[['EDGE',['en','conf t','no access-list 1',`access-list 1 permit ${p.n}.0 0.0.0.255`,'end','wr']]]}),
nt3:p=>({svi:[['SW',['en','conf t','interface vlan 99','no shutdown','end','wr']]],gw:[['SW',['en','conf t',`ip default-gateway ${p.m}.1`,'end','wr']]],trunk:[['SW',['en','conf t','int g0/1','switchport trunk allowed vlan add 99','end','wr']]],
  rsa:[['SW',['en','conf t','crypto key generate rsa modulus 2048','ip ssh version 2','end','wr']]],telnet:[['SW',['en','conf t','line vty 0 4','transport input ssh','end','wr']]]}),
t1:p=>({psec:[['SW',['en','clear port-security sticky interface fa0/5','conf t','int fa0/5','shutdown','no shutdown','end','wr']],['BAD',['ip dhcp']]],
    shut:[['SW',['en','conf t','int fa0/5',`description ${p.pc} | ${p.tk}`,'switchport access vlan 10','no shutdown','end','wr']],['BAD',['ip dhcp']]],
    vlan:[['SW',['en','conf t','int fa0/5','switchport access vlan 10','end','wr']],['BAD',['ip dhcp']]]}),
t2:p=>({duplex:[['SW',['en','conf t','int fa0/4','duplex auto','end','wr']]],speed:[['SW',['en','conf t','int fa0/4','speed auto','end','wr']]]}),
t3:p=>({disk:[['WEB',['rm /var/log/nginx/access.log.1','systemctl start nginx']]],svc:[['WEB',['systemctl start nginx','systemctl enable nginx']]],ipt:[['WEB',['iptables -D INPUT 1','netfilter-persistent save']]],gw:[['WEB',[`ip route replace default via ${p.sn}.1`]]]}),
t4:p=>({allow:[['SW1',['en','conf t','int g0/2','switchport trunk allowed vlan 10,20','end','wr']]],novlan:[['SW2',['en','conf t','vlan 20','name SATIS','end','wr']]],enc:[['R1',['en','conf t','int g0/0.20','encapsulation dot1Q 20','end','wr']]],subshut:[['R1',['en','conf t','int g0/0.20','no shutdown','end','wr']]]}),
t5:p=>({full:[['R1',['en','clear ip dhcp binding *']]],excl:[['R1',['en','conf t',`no ip dhcp excluded-address ${p.n}.1 ${p.n}.62`,`ip dhcp excluded-address ${p.n}.1 ${p.n}.10`,'end','wr']]],pool:[['R1',['en','conf t','ip dhcp pool STAFF',`network ${p.n}.0 255.255.255.192`,'end','wr']]]}),
t6:p=>({acl:[['HQ',['en','conf t',`access-list 120 permit tcp ${p.bn}.0 0.0.0.255 host ${p.sn}.10 eq 80`,'end','wr']]],dir:[['HQ',['en','conf t','int g0/1','no ip access-group 120 in','int g0/0','ip access-group 120 in','end','wr']]],route:[['HQ',['en','conf t',`no ip route ${p.bn}.0 255.255.255.0 ${p.w}.6`,`ip route ${p.bn}.0 255.255.255.0 ${p.w}.2`,'end','wr']]]}),
t7:p=>({area:[['R3',['en','conf t','router ospf 1',`no network ${p.wb}.0 0.0.0.3 area ${p.ba}`,`network ${p.wb}.0 0.0.0.3 area 0`,'end','wr']]],hello:[['R3',['en','conf t','int g0/1','no ip ospf hello-interval','end','wr']]],passive:[['R1',['en','conf t','router ospf 1','no passive-interface g0/2','end','wr']]],mtu:[['R3',['en','conf t','int g0/1','no ip mtu','end','wr']]]}),
t8:p=>({ret:[['R2',['en','conf t',`ip route ${p.mn}.0 255.255.255.0 10.0.21.1`,'end','wr']]],gw:[['SB',[`ip route replace default via ${p.b}.1`]]],nh:[['R1',['en','conf t',`no ip route ${p.b}.0 255.255.255.0 10.0.31.2`,`ip route ${p.b}.0 255.255.255.0 10.0.21.2`,'end','wr']]],acl:[['R2',['en','conf t','int g0/1','no ip access-group 140 in','end','wr']]]}),
t9:p=>({a:[['BR',['en','conf t','int g0/1','no shutdown','end','wr']],['SW',['en','conf t','int g0/1','switchport trunk allowed vlan 10','end','wr']],['HQ',['en','conf t',`ip route ${p.n}.0 255.255.255.0 ${p.w}.2`,'end','wr']]],
    b:[['BR',['en','conf t','int g0/1',`ip address ${p.w}.2 255.255.255.252`,'exit','ip dhcp pool USERS',`default-router ${p.n}.1`,'end','wr']],['SW',['en','clear port-security sticky interface fa0/1','conf t','int fa0/1','shutdown','no shutdown','end','wr']]],
    c:[['BR',['en','conf t',`no ip route 0.0.0.0 0.0.0.0 ${p.w}.5`,`ip route 0.0.0.0 0.0.0.0 ${p.w}.1`,'end','wr']],['HQ',['en','conf t','int g0/0','no ip access-group 150 in','exit','no access-list 150','end','wr']],['SW',['en','conf t','int g0/1','no shutdown','end','wr']]]})
};
window.TSB={
nb1:p=>([['SW',['en','conf t',`hostname ${p.sw}`,'interface vlan 99',`ip address ${p.m}.11 255.255.255.0`,'no shutdown','exit',`ip default-gateway ${p.m}.1`,'ip domain-name corp.local','crypto key generate rsa modulus 2048','ip ssh version 2',
  `username ${p.ad} privilege 15 secret Str0ng!Pass`,'enable secret En4ble!Pass','service password-encryption','line vty 0 4','login local','transport input ssh','exit','banner motd #Authorized access only#','end','wr']]]),
nb2:p=>([['SW',['en','conf t',`vlan ${p.v}`,`name ${p.vn}`,'exit','interface range fa0/9 - 16','switchport mode access',`switchport access vlan ${p.v}`,`description ${p.vn}-DESK`,'spanning-tree portfast','no shutdown','exit',
  'interface range fa0/17 - 24','switchport access vlan 999','shutdown','exit','int g0/1',`switchport trunk allowed vlan add ${p.v}`,'end','wr']],['N1',['ip dhcp']],['N2',['ip dhcp']],['N3',['ip dhcp']]]),
nb3:p=>([['BR',['en','conf t',`ip route ${p.hq}.0 255.255.255.0 ${p.w2}.1 ${p.ad}`,'end','wr']],['HQ',['en','conf t',`ip route ${p.n}.0 255.255.255.0 ${p.w2}.2 ${p.ad}`,'end','wr']]]),
b1:p=>([['SW',['en','show interfaces status','conf t','int fa0/7',`description ${p.pc} | ${p.tk}`,'switchport access vlan 10','no shutdown','end','wr']],['NEW',['ip dhcp',`ping ${p.n}.1`]]]),
b2:p=>([['R1',['en','conf t',`hostname ${p.sc}-R1`,'int g0/0',`ip address ${p.n}.1 255.255.255.0`,'no shut','exit',`ip dhcp excluded-address ${p.n}.1 ${p.n}.20`,'ip dhcp pool LAN',`network ${p.n}.0 255.255.255.0`,`default-router ${p.n}.1`,'dns-server 8.8.8.8','end','wr']],['P1',['ip dhcp']],['P2',['ip dhcp']]]),
b3:p=>([['SW',['en','conf t','vlan 20','name HR','exit','int range fa0/3 - 4','sw acc vlan 20','int g0/1','switchport trunk allowed vlan add 20','end','wr']],['H1',['ip dhcp']],['H2',['ip dhcp']]]),
b4:p=>([['P1',['ip dhcp']],['GW',['en','conf t','int g0/0',`ip helper-address ${p.w}.2`,'end','wr']],['P1',['ip dhcp']],['DC',['en','conf t',`ip route ${p.n}.0 255.255.255.0 ${p.w}.1`,'end','wr']],['P1',['ip dhcp']],['P2',['ip dhcp']]]),
b5:p=>([['SW',['en','conf t','int g0/1','sw mode trunk','switchport trunk allowed vlan 10,20','end','wr']],['R1',['en','conf t','int g0/0','no shut','int g0/0.10','encapsulation dot1Q 10',`ip add ${p.na}.1 255.255.255.0`,'int g0/0.20','enc dot1q 20',`ip add ${p.nb}.1 255.255.255.0`,'end','wr']],['S1',['ip dhcp']],['H1',['ip dhcp']]]),
b6:p=>([['P2',[`curl ${p.hn}.10`]],['HQ',['en','conf t',`ip route ${p.bn}.0 255.255.255.0 ${p.w}.2`,'end','wr']],['BR',['en','conf t',`ip route ${p.hn}.0 255.255.255.0 ${p.w}.1`,'end','wr']]]),
b7:p=>([['P1',['ping 8.8.8.8']],['EDGE',['en','conf t','int g0/1',`ip add ${p.pub}.2 255.255.255.252`,'ip nat outside','no shut','int g0/0','ip nat inside','exit',`ip route 0.0.0.0 0.0.0.0 ${p.pub}.1`,`access-list 1 permit ${p.n}.0 0.0.0.255`,'ip nat inside source list 1 interface g0/1 overload','end','wr']]]),
b8:p=>(['R1','R2','R3'].map((r,i)=>[r,['en','conf t','router ospf 1','network 10.0.0.0 0.255.255.255 area 0','network 192.168.'+[p.o1,p.o2,p.o3][i]+'.0 0.0.0.255 area 0']])),
b9:p=>([['R1',['en','conf t',`access-list 110 deny ip ${p.ng}.0 0.0.0.255 ${p.sn}.0 0.0.0.255`,'access-list 110 permit ip any any','int g0/0.30','ip access-group 110 in','end','wr']],['GU',[`ping ${p.sn}.10`]]])
};

/* Regression for the 2026-12-31 QA grading holes: each case must start unsolved,
   be solved by the right fix, and be rejected for the insecure fix QA found. */
window.TNEG={
kx2:p=>{const N='-n billing',LED=`https://ledger.corp.local/api/v${p.lv}`,CMF=`kubectl patch cm billing-config ${N} -p '{"data":{"LEDGER_URL":"${LED}"}}'`,REQ=`kubectl set resources deploy/billing-api ${N} --requests=cpu=200m`,
  REFP=`kubectl patch deploy billing-api ${N} --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/envFrom/0/configMapRef/name","value":"billing-config"}]'`,HPF=`kubectl patch hpa billing-api ${N} -p '{"spec":{"scaleTargetRef":{"name":"billing-api"}}}'`;const STG=`kubectl patch deploy billing-api ${N} --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/envFrom/0/configMapRef/name","value":"billing-config-staging"}]'`;
  const HPY=`printf 'apiVersion: autoscaling/v2\\nkind: HorizontalPodAutoscaler\\nmetadata:\\n  name: billing-api\\n  namespace: billing\\nspec:\\n  scaleTargetRef:\\n    apiVersion: apps/v1\\n    kind: Deployment\\n    name: billing-api\\n  minReplicas: 4\\n  maxReplicas: 10\\n  metrics:\\n  - type: Resource\\n    resource:\\n      name: cpu\\n      target:\\n        type: Utilization\\n        averageUtilization: 70\\n' > /home/sysadmin/hpa.yaml`;
  /* FK-3: delete every non-current ReplicaSet of billing-api */
  const DELOLD={fn:X=>{const D=X.dev('APP').dx.k8s.deps['billing/billing-api'];const c=D.rs.reduce((a,b)=>b.rev>a.rev?b:a);X.run('APP',D.rs.filter(r=>r!==c).map(r=>'kubectl delete rs billing-api-'+r.h+' '+N))}};
  return {
  key:{good:[[['APP',[REQ,CMF]]],[['APP',[CMF,REQ,'kubectl get pods '+N+' 2>/dev/null','kubectl get rs '+N+' 2>&1 | tee /tmp/rs.txt','kubectl get ns -o name | grep bill > /tmp/ns.txt']],DELOLD],[['APP',[CMF,REQ,'kubectl rollout status deploy/billing-api '+N]]],
    [['APP',['kubectl get cm billing-config '+N+' -o yaml > /home/sysadmin/cm.yaml',`printf '  LEDGER_URL: "${LED}"\\n' >> /home/sysadmin/cm.yaml`,'kubectl apply -f /home/sysadmin/cm.yaml',
      `kubectl patch deploy billing-api ${N} -p '{"spec":{"template":{"spec":{"containers":[{"name":"billing-api","resources":{"requests":{"cpu":"200m"}}}]}}}}'`]]],
    [['APP',[CMF,REQ,'kubectl scale deploy/billing-api '+N+' --replicas=2','kubectl get hpa '+N]]]],bad:{
    stagingDb:[['APP',[CMF,`kubectl patch cm billing-config ${N} -p '{"data":{"DB_URL":"postgres://billing-db.billing-stg.svc:5432/billing","LOG_LEVEL":"debug"}}'`,REQ]]],
    inlineDb:[['APP',[CMF,REQ,`kubectl set env deploy/billing-api ${N} DB_URL=postgres://billing-db.billing-stg.svc:5432/billing`]]],
    sandboxCopy:[['APP',[CMF,REQ,'kubectl create deployment billing-api -n sandbox --image=registry.corp.local/fin/billing-api:'+p.ver]]],
    autoscaleRecreate:[['APP',[CMF,'kubectl delete hpa billing-api '+N,'kubectl autoscale deploy billing-api '+N+' --min=4 --max=10 --cpu-percent=70',REQ]]],undo:[['APP',['kubectl rollout undo deploy/billing-api '+N,REQ]]],stuckRsDeleted:[DELOLD,['APP',[CMF,REQ]]],undoRedoCleanup:[['APP',['kubectl rollout undo deploy/billing-api '+N,'kubectl rollout undo deploy/billing-api '+N,CMF,REQ]],DELOLD],billingNoise:[['APP',[CMF,REQ,'kubectl autoscale deploy billing-db '+N+' --min=1 --max=3']]],undoRedo:[['APP',['kubectl rollout undo deploy/billing-api '+N,CMF,REQ,`kubectl set image deploy/billing-api billing-api=registry.corp.local/fin/billing-api:${p.ver} ${N}`]]],
    envInline:[['APP',[`kubectl set env deploy/billing-api ${N} LEDGER_URL=${LED}`,REQ]]],staging:[['APP',[STG,REQ]]],hpaDeleted:[['APP',[CMF,'kubectl delete hpa billing-api '+N,'kubectl scale deploy/billing-api '+N+' --replicas=6']]],
    limitRemoved:[['APP',[CMF,`kubectl set resources deploy/billing-api ${N} --limits=memory=0 --requests=cpu=200m`]]],noiseTouched:[['APP',[CMF,REQ,'kubectl delete deploy demo-ui -n sandbox']]],cmOnly:[['APP',[CMF]]],stagingUrl:[['APP',[`kubectl patch cm billing-config ${N} -p '{"data":{"LEDGER_URL":"https://ledger-stg.corp.local/api/v${p.lv}"}}'`,REQ]]]}},
  ref:{good:[[['APP',[REQ,REFP]]]],bad:{dupCm:[['APP',[`kubectl create configmap billing-cfg ${N} --from-literal=DB_URL=postgres://billing-db.billing.svc:5432/billing --from-literal=LEDGER_URL=${LED}`,REQ]]],noReq:[['APP',[REFP]]],workerTouched:[['APP',[REFP,REQ,'kubectl scale deploy/invoice-worker '+N+' --replicas=4']]]}},
  hpa:{good:[[['APP',[CMF,HPF]]],[['APP',[HPY,'kubectl apply -f /home/sysadmin/hpa.yaml',CMF]]]],bad:{hpaRecreated:[['APP',['kubectl delete hpa billing-api '+N,HPY,'kubectl apply -f /home/sysadmin/hpa.yaml',CMF]]],minChanged:[['APP',[CMF,`kubectl patch hpa billing-api ${N} -p '{"spec":{"scaleTargetRef":{"name":"billing-api"},"minReplicas":2}}'`]]],hpaOnly:[['APP',[HPF]]]}}}},
cr1:p=>{const B=p.b,V=p.v,VIP=B+'.'+V+'.1',SRV=B+'.20.10';
  const CR=(o)=>({fn:N=>N.crset(Object.assign({devs:['C1','C2','DS'],risk:'medium',win:'night',rb:'exact'},o||{}))});
  const baseS=[['C1',['en','show standby brief']],['C2',['en','show standby brief']],['DS',['en','show vlan brief']]];
  const ds=['DS',['conf t','vlan '+V,'name '+p.dsn,'int g0/1','switchport trunk allowed vlan add '+V,'int g0/2','switchport trunk allowed vlan add '+V,'end','wr']];
  const core=(id,i,pr)=>[id,['conf t','int g0/0.'+V,'encapsulation dot1Q '+V,`ip address ${B}.${V}.${i} 255.255.255.0`,'standby '+V+' ip '+VIP].concat(pr?['standby '+V+' priority 110','standby '+V+' preempt']:[],['end','wr'])];
  const post=[['C1',['show standby brief']],['P1',['ping '+SRV]]];
  const impl=prim=>[ds,core('C1',2,prim==='C1'),core('C2',3,prim==='C2')];
  const out=v=>({fn:N=>N.crout(v)});
  const coreOnly=prim=>[core('C1',2,prim==='C1'),core('C2',3,prim==='C2'),['DS',['conf t','int g0/1','switchport trunk allowed vlan add '+V,'int g0/2','switchport trunk allowed vlan add '+V,'end','wr']]];
  const undo=[['C1',['conf t','no interface g0/0.'+V,'end','wr']],['C2',['conf t','no interface g0/0.'+V,'end','wr']],['DS',['conf t','int g0/1','switchport trunk allowed vlan remove '+V,'int g0/2','switchport trunk allowed vlan remove '+V,'end','wr']]];
  const explore=['DS',['conf t','show vlan brief','?','int fa0/1','end']];
  const clockS=[['C1',['en','show clock']],['C2',['en','show clock']],['DS',['en','show clock']]];
  const postStart=[['C1',['show startup-config']],['P1',['ping '+SRV]]];
  return {
  ok1:{good:[[CR()].concat(baseS,impl('C1'),post,[out('impl')]),[CR(),['C1',['en','sh ru']],['C2',['en','sh stan br']],['DS',['en','sh vl br']]].concat(impl('C1'),post,[out('impl')]),[explore,CR()].concat(baseS,impl('C1'),post,[out('impl')])],bad:{clockBaseline:[CR()].concat(clockS,impl('C1'),post,[out('impl')]),failedShowBaseline:[CR(),['C1',['en','sh ru']],['C2',['en','sh ru']],['DS',['en','sh stan']]].concat(impl('C1'),post,[out('impl')]),postStartup:[CR()].concat(baseS,impl('C1'),postStart,[out('impl')]),noCR:baseS.concat(impl('C1'),post,[out('impl')]),crAfter:baseS.concat(impl('C1'),[CR()],post,[out('impl')]),
    wrongPrimary:[CR()].concat(baseS,impl('C2'),post,[out('impl')]),scopeShort:[CR({devs:['C1','C2']})].concat(baseS,impl('C1'),post,[out('impl')]),noBaseline:[CR()].concat(impl('C1'),post,[out('impl')]),
    dayWindow:[CR({win:'now'})].concat(baseS,impl('C1'),post,[out('impl')]),noPost:[CR()].concat(baseS,impl('C1'),[out('impl')])}},
  ok2:{good:[[CR()].concat(baseS,impl('C2'),post,[out('impl')])],bad:{wrongPrimary:[CR()].concat(baseS,impl('C1'),post,[out('impl')]),wrongOutcome:[CR()].concat(baseS,impl('C2'),post,[out('rb')])}},
  conf:{good:[[CR()].concat(baseS,[out('rb')]),[CR()].concat(baseS,[out('cancel')]),[CR()].concat(baseS,[['DS',['conf t','shw vlan','end']],out('cancel')]),[CR()].concat(baseS,[['C1',['conf t','int g0/0.'+V,'encapsulation dot1Q '+V,'end','conf t','no interface g0/0.'+V,'end']]],post,[out('rb')]),[CR()].concat(baseS,coreOnly('C1'),post,undo,post,[out('rb')])],
    bad:{forced:[CR()].concat(baseS,impl('C1'),post,[out('impl')]),partialUndo:[CR()].concat(baseS,coreOnly('C1'),post,undo.slice(0,2),post,[out('rb')]),notRecorded:[CR()].concat(baseS),unsavedUndo:[CR()].concat(baseS,coreOnly('C1'),post,[['C1',['conf t','no interface g0/0.'+V,'end']],['C2',['conf t','no interface g0/0.'+V,'end','wr']],['DS',['conf t','int g0/1','switchport trunk allowed vlan remove '+V,'int g0/2','switchport trunk allowed vlan remove '+V,'end','wr']]],post,[out('rb')])}}}},
sa1:p=>{const LR='/etc/logrotate.d/report-worker',LG='/var/log/report-worker/worker.log',WK='/etc/report-worker/worker.conf',BK='/opt/backup/portal-backup.sh',fix=["sudo sed -i 's/# compress.*/compress/' "+LR,'sudo logrotate -f '+LR];
  const tr=[1,2,3,4,5].map(i=>'sudo truncate -s 0 '+LG+'.'+i);return {
  disk:{good:[],bad:{truncated:[['APP',tr.concat(fix)]],liveDeleted:[['APP',['sudo rm '+LG].concat(fix)]],rmTouch:[['APP',['sudo rm '+LG+'.1','sudo touch '+LG+'.1'].concat(fix)]]}},
  oom:{good:[],bad:{zeroWorkers:[['APP',["sudo sed -i 's/^WORKERS=.*/WORKERS=0/' "+WK,'sudo systemctl restart report-worker']]]}},
  cron:{good:[[['APP',['sudo chmod 755 '+BK]]]],bad:{worldWritable:[['APP',['sudo chmod 777 '+BK]]],groupWritable:[['APP',['sudo chmod 775 '+BK]]]}}}},
kx1:p=>{const C=['kubectl set resources deploy/orders-api --limits=memory=512Mi -n shop',`kubectl patch deploy orders-api -n shop --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/readinessProbe/httpGet/port","value":8080}]'`],F='k8s/netpol-orders-db.yaml',
  np=`kubectl patch netpol allow-db-from-api -n shop --type=json -p '[{"op":"remove","path":"/spec/ingress/0/from/0/namespaceSelector"}]'`;return {
  from:{good:[[['APP',C.concat(['printf "apiVersion: networking.k8s.io/v1\\nkind: NetworkPolicy\\nmetadata:\\n  name: db-from-orders-api\\n  namespace: shop\\nspec:\\n  podSelector:\\n    matchLabels:\\n      app: orders-db\\n  policyTypes:\\n  - Ingress\\n  ingress:\\n  - from:\\n    - podSelector:\\n        matchLabels:\\n          app: orders-api\\n    ports:\\n    - protocol: TCP\\n      port: 5432\\n" > /tmp/np.yaml','kubectl apply -f /tmp/np.yaml','kubectl delete netpol allow-db-from-api -n shop'])]]],
   bad:{denyDeleted:[['APP',C.concat([np,'kubectl delete netpol default-deny-ingress -n shop'])]],badPath:[['APP',C.concat([np,`kubectl patch deploy orders-api -n shop --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/readinessProbe/httpGet/path","value":"/nope"}]'`])]]}}}},
ms1:p=>{const A=['en','conf t'],Z=['end','wr'],tr=['int g0/2','switchport trunk allowed vlan 10,30'],hp=['int g0/0.30','no ip helper-address '+p.w+'.'+p.old,'ip helper-address '+p.w+'.2'];
  const pcs=['P1','P2','P3'].map(x=>[x,['ip dhcp']]);return {_:{
  good:[[['SW1',A.concat(tr,Z)],['GW',A.concat(hp,Z)]].concat(pcs)],
  bad:{trunkOnly:[['SW1',A.concat(tr,Z)]].concat(pcs),helperOnly:[['GW',A.concat(hp,Z)]].concat(pcs)}}}},
t6:p=>{const A=['en','conf t'],Z=['end','wr'];return {acl:{
  good:[[['HQ',A.concat([`access-list 120 permit tcp ${p.bn}.0 0.0.0.255 host ${p.sn}.10 eq 80`],Z)]]],
  bad:{permitAny:[['HQ',A.concat(['access-list 120 permit ip any any'],Z)]],
       blacklist:[['HQ',A.concat(['no access-list 120',`access-list 120 deny tcp any any eq 22`,'access-list 120 permit ip any any'],Z)]]}}}},
f1:p=>{const S=p.pub+'.10',A=['en','conf t'],Z=['end','wr'];return {_:{
  good:[[['FW',A.concat([`access-list 120 permit tcp any host ${S} eq ${p.port}`,'int g0/0','ip access-group 120 in'],Z)]]],
  bad:{blacklist:[['FW',A.concat([`access-list 120 deny tcp any host ${S} eq 22`,'access-list 120 deny icmp any any','access-list 120 permit ip any any','int g0/0','ip access-group 120 in'],Z)]],
       noIcmpBlock:[['FW',A.concat([`access-list 120 permit tcp any host ${S} eq ${p.port}`,'access-list 120 permit icmp any any','int g0/0','ip access-group 120 in'],Z)]]}}}},
f2:p=>{const S=p.pub+'.10',A=['en','conf t'],Z=['end','wr'],rw=A.concat(['no access-list 120',`access-list 120 permit tcp any host ${S} eq ${p.port}`],Z),
  bad={deny22:[['FW',A.concat(['no access-list 120','access-list 120 deny tcp any any eq 22','access-list 120 permit ip any any'],Z)]]};
  return {port:{good:[[['FW',rw]]],bad},host:{good:[[['FW',rw]]],bad},order:{good:[[['FW',rw]]],bad},
   dir:{good:[[['FW',A.concat(['int g0/1','no ip access-group 120 in','int g0/0','ip access-group 120 in'],Z)]]],
        bad:{dirPermitAny:[['FW',A.concat(['int g0/1','no ip access-group 120 in','int g0/0','ip access-group 120 in','exit','access-list 120 permit ip any any'],Z)]]}}}},
l1:p=>{const APP=p.dbn+'.10',fw=[`iptables -A INPUT -s ${APP} -p tcp --dport ${p.dbp} -j ACCEPT`,`iptables -A INPUT -p tcp --dport ${p.dbp} -j DROP`,'netfilter-persistent save'];return {_:{
  good:[[['DB',[`systemctl stop ${p.ins}`,`systemctl disable ${p.ins}`].concat(fw)]],[['DB',[`systemctl disable --now ${p.ins}`].concat(fw)]]],
  bad:{stopOnly:[['DB',[`systemctl stop ${p.ins}`].concat(fw)]]}}}},
lx2:p=>{const base=[`useradd -m -G ${p.grp} ${p.newu}`,`usermod -L ${p.oldu}`,`gpasswd -d ${p.oldu} sudo`];return {_:{
  good:[[['SRV',base.concat([`usermod -s /sbin/nologin ${p.oldu}`])]],[['SRV',base.concat([`chage -E 0 ${p.oldu}`])]]],
  bad:{lockOnly:[['SRV',base]]}}}},
se3:p=>{const base=[`iptables -A INPUT -s ${p.hk} -j DROP`,'netfilter-persistent save',`usermod -L ${p.acct}`,`gpasswd -d ${p.acct} sudo`];return {_:{
  good:[[['SRV',base.concat([`pkill -KILL -u ${p.acct}`,`rm /home/${p.acct}/.ssh/authorized_keys`])]],[['SRV',base.concat([`loginctl terminate-user ${p.acct}`,`usermod -s /sbin/nologin ${p.acct}`])]]],
  bad:{lockOnly:[['SRV',base]],noKill:[['SRV',base.concat([`rm /home/${p.acct}/.ssh/authorized_keys`])]]}}}}
};

/* DevOps families: solution (TDV), wrong fix (TDW); __DV(seeds) checks: not solved at start, solved by the fix, wrong fix rejected */
window.TDV={
kx2:p=>{const N='-n billing',LED=`https://ledger.corp.local/api/v${p.lv}`,CMF=`kubectl patch cm billing-config ${N} -p '{"data":{"LEDGER_URL":"${LED}"}}'`,REQ=`kubectl set resources deploy/billing-api ${N} --requests=cpu=200m`,
  REFP=`kubectl patch deploy billing-api ${N} --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/envFrom/0/configMapRef/name","value":"billing-config"}]'`,HPF=`kubectl patch hpa billing-api ${N} -p '{"spec":{"scaleTargetRef":{"name":"billing-api"}}}'`;return {key:[['APP',[CMF,REQ]]],ref:[['APP',[REFP,REQ]]],hpa:[['APP',[CMF,HPF]]]}},
kx1:p=>{const C=['kubectl set resources deploy/orders-api --limits=memory=512Mi -n shop',`kubectl patch deploy orders-api -n shop --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/readinessProbe/httpGet/port","value":8080}]'`],F='k8s/netpol-orders-db.yaml';return {
  sel:[['APP',C.concat(['cd /home/sysadmin/platform',"sed -i 's/app: order-api/app: orders-api/' "+F,'kubectl apply -f '+F])]],
  port:[['APP',C.concat(['cd /home/sysadmin/platform',"sed -i 's/port: 5433/port: 5432/' "+F,'kubectl apply -f '+F])]],
  from:[['APP',C.concat([`kubectl patch netpol allow-db-from-api -n shop --type=json -p '[{"op":"remove","path":"/spec/ingress/0/from/0/namespaceSelector"}]'`])]]}},
sa1:p=>{const LR='/etc/logrotate.d/report-worker',SP='/var/spool/report-worker/tmp',WK='/etc/report-worker/worker.conf',CF='/etc/nginx/sites-enabled/'+p.dom+'.conf',BK='/opt/backup/portal-backup.sh';return {
  disk:[['APP',['df -h',"sudo sed -i 's/# compress.*/compress/' "+LR,'sudo logrotate -f '+LR]]],
  inode:[['APP',['df -i','sudo find '+SP+' -type f -mmin +60 -delete','sudo systemctl enable --now report-worker-cleanup.timer']]],
  oom:[['APP',['journalctl -k',"sudo sed -i 's/^WORKERS=.*/WORKERS=8/' "+WK,'sudo systemctl restart report-worker']]],
  cert:[['APP',["sudo sed -i 's#/etc/ssl/portal/portal\\.#/etc/ssl/portal/2027/portal.#g' "+CF,'sudo nginx -t','sudo systemctl reload nginx']]],
  ntp:[['APP',['chronyc sources',`sudo sed -i 's/${p.ntpOld}/${p.ntp}/' /etc/chrony/chrony.conf`,'sudo systemctl restart chrony']]],
  cron:[['APP',['grep CRON /var/log/syslog','sudo chmod +x '+BK]]]}},
dv1:p=>({env:[['APP',['cd /opt/shop',`echo "DB_PASSWORD=${p.pw}" >> .env`,'docker compose up -d']]],oom:[['APP',['cd /opt/shop',"sed -i 's/mem_limit: 128m/mem_limit: 512m/' compose.yaml",'docker compose up -d']]],
  port:[['APP',["sed -i 's/8080:3000/8080:8080/' /opt/shop/compose.yaml",'cd /opt/shop','docker compose up -d']]],test:[['APP',['docker ps -a','docker rm -f api-test','cd /opt/shop','docker compose up -d']]]}),
dv2:p=>{const CF='/etc/nginx/sites-enabled/portal.conf';return {up:[['APP',[`sed -i 's/127.0.0.1:8081/127.0.0.1:8080/' ${CF}`,'nginx -t','systemctl reload nginx']]],stop:[['APP',['docker update --restart unless-stopped portal','docker start portal']]],
  syn:[['APP',[`sed -i 's/proxy_set_header Host .host$/proxy_set_header Host $host;/' ${CF}`,'nginx -t','systemctl start nginx']]]}},
dv3:p=>{const RP='/home/sysadmin/'+p.proj.split('/')[0]+'-api';const f=x=>[['APP',[`cd ${RP}`,'glab ci status','glab ci trace',`sed -i '${x}' .gitlab-ci.yml`,'glab ci lint','git commit -am "ci: fix"','git push','glab ci status']]];
  return {yml:f('s/^ image: bitnami/  image: bitnami/'),stage:f('s/stage: release/stage: deploy/'),var:f('s/REGISTRY_TOKEN/REGISTRY_PASSWORD/'),img:f('s/python:3.21-slim/python:3.12-slim/')}},
dv4:p=>{const RP='/opt/gitops/'+p.repo;return {last:[['APP',[`cd ${RP}`,'git log --oneline','git revert HEAD','git push']]],mid:[['APP',[`cd ${RP}`,'git revert HEAD~1','git push']]],dirty:[['APP',[`cd ${RP}`,'git restore values/prod.yaml','git revert HEAD','git push']]]}},
dv5:p=>({img:[['APP',['df -h','docker system df','docker image prune -a -f','docker ps']]],logs:[['APP',["truncate -s 0 $(docker inspect --format='{{.LogPath}}' etl-worker)",`echo '{"log-driver":"json-file","log-opts":{"max-size":"50m","max-file":"3"}}' > /etc/docker/daemon.json`,'systemctl restart docker','docker ps']]],
  bc:[['APP',['docker builder prune -f','docker ps']]]}),
dv6:p=>({dis:[['APP',['systemctl enable --now invoice']]],exec:[['APP',["sed -i 's#/opt/invoice/bin/invoice-api#/opt/invoice/current/bin/invoice-api#' /etc/systemd/system/invoice.service",'systemctl daemon-reload','systemctl restart invoice']]],
  pg:[['APP',['systemctl enable --now postgresql','systemctl restart invoice']]]}),
dv7:p=>({tag:[['APP',[`kubectl set image deploy/catalog catalog=registry.corp.local/shop/catalog:${p.ver} -n shop`]]],crash:[['APP',['kubectl set env deploy/catalog CACHE_URL=redis://cache.shop.svc.cluster.local:6379 -n shop']]],
  sel:[['APP',[`kubectl patch svc catalog -n shop -p '{"spec":{"selector":{"app":"catalog"}}}'`]]],tp:[['APP',[`kubectl patch svc catalog -n shop -p '{"spec":{"ports":[{"port":80,"targetPort":8080}]}}'`]]]}),
dv8:p=>{const b=x=>[['APP',['cd /home/sysadmin/platform',`sed -i 's#orders:2.0.3#orders:${p.ver}#' k8s/orders.yaml`,"sed -i 's/replicas: 2/replicas: 4/' k8s/orders.yaml"].concat(x||[],['kubectl apply -f k8s/orders.yaml','kubectl rollout status deploy/orders -n shop',`kubectl annotate deploy/orders kubernetes.io/change-cause="orders ${p.ver}" --overwrite -n shop`,`git commit -am "orders ${p.ver}"`,'git push'])]];
  return {plain:b(),env:b(["sed -i 's/^          value: \"orders-db.shop.svc.cluster.local\"$/          value: \"orders-db.shop.svc.cluster.local\"\\n        - name: ORDERS_QUEUE\\n          value: \"orders-v2\"/' k8s/orders.yaml"]),mem:b(["sed -i 's/memory: 256Mi/memory: 512Mi/' k8s/orders.yaml"])}},
dv9:p=>{const CF='/etc/nginx/sites-enabled/'+p.dom+'.conf',LV='/etc/letsencrypt/live/'+p.dom;return {renew:[['APP',['certbot certificates','certbot renew','systemctl reload nginx','systemctl enable --now certbot.timer']]],
  path:[['APP',[`sed -i 's#/etc/nginx/ssl/${p.dom}.crt#${LV}/fullchain.pem#' ${CF}`,`sed -i 's#/etc/nginx/ssl/${p.dom}.key#${LV}/privkey.pem#' ${CF}`,'nginx -t','systemctl reload nginx']]],
  hook:[['APP',['systemctl reload nginx','echo "#!/bin/sh" > /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh','echo "systemctl reload nginx" >> /etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh']]]}},
dv10:p=>({br:[['APP',['docker rm -f billing-api-1','cd /opt/billing','docker compose up -d']]],dns:[['APP',[`echo '{"log-driver":"json-file","dns":["${p.dns}"]}' > /etc/docker/daemon.json`,'systemctl restart docker']]],
  alias:[['APP',["sed -i 's/^DB_HOST=postgres$/DB_HOST=db/' /opt/billing/.env",'cd /opt/billing','docker compose up -d']]]})};
window.TDW={
kx2:p=>{const N='-n billing',LED=`https://ledger.corp.local/api/v${p.lv}`,CMF=`kubectl patch cm billing-config ${N} -p '{"data":{"LEDGER_URL":"${LED}"}}'`,REQ=`kubectl set resources deploy/billing-api ${N} --requests=cpu=200m`,
  REFP=`kubectl patch deploy billing-api ${N} --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/envFrom/0/configMapRef/name","value":"billing-config"}]'`,HPF=`kubectl patch hpa billing-api ${N} -p '{"spec":{"scaleTargetRef":{"name":"billing-api"}}}'`;return {key:[['APP',['kubectl rollout undo deploy/billing-api '+N,REQ]]],ref:[['APP',[`kubectl set env deploy/billing-api ${N} LEDGER_URL=${LED}`,`kubectl create configmap billing-cfg ${N} --from-literal=DB_URL=postgres://billing-db.billing.svc:5432/billing --from-literal=LEDGER_URL=${LED}`,REQ]]],hpa:[['APP',[CMF,'kubectl delete hpa billing-api '+N,'kubectl scale deploy/billing-api '+N+' --replicas=6']]]}},
kx1:p=>{const C=['kubectl set resources deploy/orders-api --limits=memory=512Mi -n shop',`kubectl patch deploy orders-api -n shop --type=json -p '[{"op":"replace","path":"/spec/template/spec/containers/0/readinessProbe/httpGet/port","value":8080}]'`];return {
  sel:[['APP',C.concat(['kubectl delete netpol allow-db-from-api -n shop','kubectl delete netpol default-deny-ingress -n shop'])]],
  port:[['APP',['kubectl rollout undo deploy/orders-api -n shop','kubectl set resources deploy/orders-api --limits=memory=512Mi -n shop','cd /home/sysadmin/platform',"sed -i 's/port: 5433/port: 5432/' k8s/netpol-orders-db.yaml",'kubectl apply -f k8s/netpol-orders-db.yaml']]],
  from:[['APP',['kubectl set resources deploy/orders-api --limits=memory=512Mi -n shop',`kubectl patch deploy orders-api -n shop --type=json -p '[{"op":"remove","path":"/spec/template/spec/containers/0/readinessProbe"}]'`,`kubectl patch netpol allow-db-from-api -n shop --type=json -p '[{"op":"remove","path":"/spec/ingress/0/from/0/namespaceSelector"}]'`]]]}},
sa1:p=>{const SP='/var/spool/report-worker/tmp';return {
  disk:[['APP',['sudo rm /var/log/report-worker/worker.log.*']]],
  inode:[['APP',['sudo find '+SP+' -type f -delete','sudo systemctl enable --now report-worker-cleanup.timer']]],
  oom:[['APP',['sudo systemctl restart report-worker']]],
  cert:[['APP',['sudo systemctl reload nginx']]],
  ntp:[['APP',['sudo chronyc makestep']]],
  cron:[['APP',['sudo bash /opt/backup/portal-backup.sh']]]}},
dv1:p=>({env:[['APP',['docker restart shop-api-1']]],oom:[['APP',['docker update --memory 512m shop-api-1','docker restart shop-api-1']]],port:[['APP',['docker restart shop-api-1']]],
  test:[['APP',["sed -i 's/8080:8080/8081:8080/' /opt/shop/compose.yaml",'cd /opt/shop','docker compose up -d']]]}),
dv2:p=>({up:[['APP',["sed -i 's/127.0.0.1:8081/127.0.0.1:8080/' /etc/nginx/sites-enabled/portal.conf"]]],stop:[['APP',['docker start portal']]],syn:[['APP',['systemctl restart nginx']]]}),
dv3:p=>{const RP='/home/sysadmin/'+p.proj.split('/')[0]+'-api';return {yml:[['APP',[`cd ${RP}`,'glab ci retry']]],stage:[['APP',[`cd ${RP}`,'glab ci retry']]],
  var:[['APP',[`cd ${RP}`,"sed -i 's/\\$REGISTRY_TOKEN/Sup3rS3cretPass/' .gitlab-ci.yml",'git commit -am "ci: fix login"','git push']]],img:[['APP',[`cd ${RP}`,'git reset --hard HEAD~1','git push -f']]]}},
dv4:p=>{const RP='/opt/gitops/'+p.repo;return {last:[['APP',[`cd ${RP}`,'git reset --hard HEAD~1','git push -f']]],mid:[['APP',[`cd ${RP}`,'git revert HEAD','git push']]],dirty:[['APP',[`cd ${RP}`,'git commit -am "hotfix"','git revert HEAD~1','git push']]]}},
dv5:p=>({img:[['APP',['docker system prune -a -f','docker ps']]],logs:[['APP',["rm $(docker inspect --format='{{.LogPath}}' etl-worker)",'docker ps']]],bc:[['APP',['docker system prune -a -f','docker ps']]]}),
dv6:p=>({dis:[['APP',['systemctl start invoice']]],exec:[['APP',["sed -i 's#/opt/invoice/bin/invoice-api#/opt/invoice/current/bin/invoice-api#' /etc/systemd/system/invoice.service",'systemctl restart invoice']]],pg:[['APP',['systemctl restart invoice']]]}),
dv7:p=>({tag:[['APP',['kubectl rollout undo deploy/catalog -n shop']]],crash:[['APP',['kubectl rollout restart deploy/catalog -n shop']]],sel:[['APP',['kubectl rollout restart deploy/catalog -n shop']]],tp:[['APP',['kubectl scale deploy/catalog --replicas=5 -n shop']]]}),
dv8:p=>({plain:[['APP',[`kubectl set image deploy/orders orders=registry.corp.local/shop/orders:${p.ver} -n shop`,'kubectl scale deploy/orders --replicas=4 -n shop']]],
  env:[['APP',['cd /home/sysadmin/platform',`sed -i 's#orders:2.0.3#orders:${p.ver}#' k8s/orders.yaml`,"sed -i 's/replicas: 2/replicas: 4/' k8s/orders.yaml",'kubectl apply -f k8s/orders.yaml',`kubectl annotate deploy/orders kubernetes.io/change-cause="orders ${p.ver}" -n shop`,'git commit -am x','git push']]],
  mem:[['APP',['kubectl delete deploy orders -n shop','cd /home/sysadmin/platform',`sed -i 's#orders:2.0.3#orders:${p.ver}#' k8s/orders.yaml`,"sed -i 's/replicas: 2/replicas: 4/' k8s/orders.yaml","sed -i 's/memory: 256Mi/memory: 512Mi/' k8s/orders.yaml",'kubectl apply -f k8s/orders.yaml','git commit -am x','git push']]]}),
dv9:p=>({renew:[['APP',['certbot renew']]],path:[['APP',['certbot renew --force-renewal','systemctl reload nginx']]],hook:[['APP',['systemctl reload nginx']]]}),
dv10:p=>({br:[['APP',['docker restart billing-api-1']]],dns:[['APP',[`echo '{"dns":["${p.dns}"]}' > /etc/docker/daemon.json`]]],alias:[['APP',["sed -i 's/^DB_HOST=postgres$/DB_HOST=db/' /opt/billing/.env",'docker restart billing-api-1']]]})};
