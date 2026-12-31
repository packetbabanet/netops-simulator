/* NetOps — fourth task pack: the DevOps profession. Containers (Docker / Compose), reverse proxy, CI/CD,
   Git rollbacks, disk on Docker hosts, systemd services, Kubernetes, TLS certificates and container DNS.
   The Linux host runs the shared DevOps engine (cl/dvo.js, window.DVO): every check reads the real state
   (container running, endpoints, HTTP code, pipeline result), never the typed command. Each variant is a
   different root cause behind the same symptom. Loaded after missions3.js and before gen.js. */
'use strict';
(function(){
Object.assign(window.FAM2,{
 dv1:{dif:2,dom:'dvo',lv:1,tr:'devops',sym:'ctr',brief:'After last night\'s release {ver} of the shop API on Docker host {srv} ({sn}.10), the mobile app and the website show errors or old behaviour. The release was deployed with docker compose. Reported by {who} ({dept}).'},
 dv2:{dif:2,dom:'dvo',lv:1,tr:'devops',sym:'proxy',brief:'The internal portal {dom} on server {srv} ({sn}.10) does not open since the morning: users get an error page or no connection. nginx runs on the host in front of the portal container; the server was rebooted for patching last night. Reported by {who} ({dept}).'},
 dv3:{dif:3,dom:'dvo',lv:2,tr:'devops',sym:'ci',brief:'The GitLab pipeline of project {proj} on main is red since a colleague pushed a commit to "speed up the pipeline"; nothing can be deployed. Release is planned today. Reported by {who} ({dept}).'},
 dv4:{dif:4,dom:'dvo',lv:3,tr:'devops',sym:'git',brief:'P1: after this morning\'s change to the GitOps configuration repository {repo}, production checkout fails for customers. The change must be rolled back quickly without losing the other work in the repository; main is a protected branch. Reported by {who} ({dept}).'},
 dv5:{dif:2,dom:'dvo',lv:1,tr:'devops',sym:'disk',brief:'Monitoring alarm: on Docker host {srv} ({sn}.10) the shop API and its database are down; the root filesystem alarm fired at 100%. Tonight a rollback to the previous release may be needed. Raised by {who} (NOC).'},
 dv6:{dif:2,dom:'dvo',lv:1,tr:'devops',sym:'unit',brief:'After the planned maintenance reboot of {srv} ({sn}.10) the invoice API (a systemd service) does not answer; accounting cannot issue invoices. Reported by {who} ({dept}).'},
 dv7:{dif:3,dom:'dvo',lv:2,tr:'devops',sym:'k8s',brief:'After today\'s release {ver} of the catalog service on the Kubernetes cluster (namespace shop), the product catalog does not load for anyone. Reported by {who} ({dept}).'},
 dv8:{dif:4,dom:'dvo',lv:3,tr:'devops',build:1,sym:'deploy',brief:'Change request from {who} ({dept}): roll out version {ver} of the orders service on Kubernetes (namespace shop) with four replicas and no downtime; the manifest in Git is the source of truth and the rollout must be traceable.'},
 dv9:{dif:3,dom:'dvo',lv:2,tr:'devops',sym:'tls',brief:'Customers report a browser security warning (certificate) on {dom}, served by nginx on {srv} ({sn}.10). The certificate is from Let\'s Encrypt. Reported by {who} ({dept}).'},
 dv10:{dif:3,dom:'dvo',lv:2,tr:'devops',sym:'dns',brief:'The billing API on Docker host {srv} ({sn}.10) keeps restarting since an engineer worked on it yesterday; payments cannot be processed. Reported by {who} ({dept}).'}
});
Object.assign(window.TOPIC2,{dv1:'Docker Compose API down after release: env, memory, port mapping or port conflict',dv2:'nginx reverse proxy 502 / down: upstream port, stopped container, config syntax',
 dv3:'GitLab CI pipeline red: YAML, stage, CI variable or image tag',dv4:'GitOps rollback with git revert on a protected branch',dv5:'Docker host disk full: images, container logs, build cache',
 dv6:'systemd service down after reboot: disabled, ExecStart path, dependency',dv7:'Kubernetes app down after release: image tag, crash, Service selector or targetPort',
 dv8:'Kubernetes rolling update with scaling, change-cause and GitOps manifest',dv9:'expired TLS certificate on nginx: renew, cert path, reload hook',dv10:'container DNS: default bridge, daemon DNS, wrong service name'});

const prevP=window.PARAM2;
window.PARAM2=(fam,p,X)=>{prevP(fam,p,X);const {I,pk,net}=X;if(!/^dv/.test(fam))return;
 const org=pk(['netmarket','azkargo','kapitalinvest','sigorta24','turan-tour','bakuexpress']);p.org=org;p.dns=p.sn+'.53';
 p.srv=pk({dv1:['SHOP-DKR01','SHOP-DKR02','API-DKR01'],dv2:['PORTAL01','INTRA-WEB01','PORTAL02'],dv3:['DEVBOX01','BUILD01','CI-WS01'],dv4:['OPS01','GITOPS01','DEPLOY01'],dv5:['SHOP-DKR03','DKR-PROD01','DKR-PROD02'],
  dv6:['INVOICE01','ACC-APP01','FIN-APP02'],dv7:['K8S-CP01','K8S-CP02','KCP01'],dv8:['K8S-CP01','K8S-CP03','KCP02'],dv9:['WEB-EDGE01','PORTAL-WEB01','EDGE02'],dv10:['BILL-DKR01','BILL-DKR02','PAY-DKR01']}[fam]);
 p.dom=pk(['portal','my','intranet','kabinet'])+'.'+org+'.az';p.pw=pk(['Sh0p','Kat','Bil','Ord'])+'-'+I(1000,9999)+'-'+pk(['qX','Lm','Tz','Pw'])+I(10,99);
 p.ver=fam==='dv1'?'2.4.'+I(1,3):fam==='dv7'?'1.9.'+I(1,4):fam==='dv8'?'2.'+I(1,3)+'.0':'';p.proj=pk(['payments/api','billing/api','shop/backend']);p.repo='shop-config';
 p.sha=Array.from({length:7},()=>'0123456789abcdef'[I(0,15)]).join('');p.np=I(30080,30099);p.u1='PC-'+p.dc+'-'+I(10,49)};

const prevM=window.MISSIONS2;
window.MISSIONS2=function(H){const out=prevM(H);
const {R}=H;const D=id=>H.dev(id);const DV=()=>window.DVO;
const L=(p,az,en,ru)=>[az,en,ru||en][p.li]||az;
const tk=(id,type,pri,req,sla,cat)=>({id,type,pri,req,sla,cat});
const J=o=>JSON.parse(JSON.stringify(o));
/* the shared lab: router, the DevOps host (APP) and a user PC to test from */
const lab=(p,role)=>({devs:[['R1','router',480,150,{name:p.r1}],['APP','server',800,380,{name:p.srv,svc:{sshd:{port:22,on:true,desc:'OpenSSH server'}}}],['U1','pc',190,420,{name:p.u1}]],
 links:[['R1','Gi0/1','APP','eth0'],['R1','Gi0/2','U1','eth0']],
 setup:{R1:['int g0/1',`ip address ${p.sn}.1 255.255.255.0`,'no shut','exit','int g0/2',`ip address ${p.n}.1 255.255.255.0`,'no shut'],APP:[`ip addr add ${p.sn}.10/24 dev eth0`,`ip route add default via ${p.sn}.1`],U1:[`ip ${p.n}.21 255.255.255.0 ${p.n}.1`]}});
/* a fresh engine state on APP (files are created here, never shared between loads) */
const host=(p,o)=>{o=o||{};const d=D('APP');d.files={};const X=d.dx=DV().make({host:d.name.toLowerCase(),ip:p.sn+'.10',dns:p.dns,user:'sysadmin'});const h=DV().gameH(d);
 if(o.names)X.names=o.names;
 if(o.docker!==false){DV().unit(X,'docker',{kind:'docker',desc:'Docker Application Container Engine',en:true,on:true});h.write('/etc/docker/daemon.json',o.daemon||'{\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "50m", "max-file": "3" }\n}\n');X.daemon.snap=h.read('/etc/docker/daemon.json')}
 h.write('/home/sysadmin/.bash_history','sudo -i\ndocker ps\n');return {d,X,h}};
const aged=(X,min)=>X.ctrs.forEach(c=>{c.at-=min*6e4;if(c.started)c.started-=min*6e4*(c.st==='running'?1:0);if(c.st!=='running')c.fin=Date.now()-25e3});
const X_=()=>D('APP').dx;const ctr=n=>DV().ctr(X_(),n);const up=n=>DV().running(X_(),n);
/* an HTTP request from a device in the game network, answered by the engine on the target host */
const web=(from,ip,port,path,https)=>{const NX=window.NX;const pr=NX.probe(D(from),NX.ip2n(ip),'tcp',port);if(!pr.ok)return {code:0,body:''};const t=pr.fwd&&pr.fwd.dev;if(!t||!t.dx)return {code:0,body:''};
 const r=DV().http(t.dx,ip,port,path||'/',!!https,{})||{};return {code:r.code||0,body:r.body||'',tls:r.tlsErr||null,cert:r.cert||null}};
const loc=(host,port,path,https)=>{const r=DV().http(X_(),host,port,path||'/',!!https,{})||{};return {code:r.code||0,body:r.body||'',tls:r.tlsErr||null,cert:r.cert||null}};
/* simulated reboot on a copy: does the service come back by itself? */
const afterBoot=()=>{const d=D('APP');const c={files:J(d.files),dx:J(d.dx),cwd:null,root:true,lxu:null,name:d.name};DV().boot(DV().gameH(c));return c.dx};
const envOf=(h,f)=>{const o={};(h.read(f)||'').split('\n').forEach(l=>{const m=l.match(/^\s*([A-Za-z_]\w*)\s*=\s*(.*)$/);if(m)o[m[1]]=m[2].replace(/^["']|["']$/g,'').trim()});return o};
const comp=(h,f)=>{const r=DV().cload(h,['-f',f]);return r.err?null:r};
const HP=p=>L(p,`Giriş: jump host → ssh sysadmin@… (sudo). İstifadəçi tərəfdən yoxlama: ${p.u1}.`,`Access: jump host → ssh sysadmin@… (sudo). User-side test: ${p.u1}.`,`Доступ: jump host → ssh sysadmin@… (sudo). Проверка со стороны пользователя: ${p.u1}.`);

/* ================= dv1: API container broken after release ================= */
out.dv1=p=>{const g=lab(p),IP=p.sn+'.10',IMG='registry.corp.local/shop/api:'+p.ver,OLD='registry.corp.local/shop/api:2.4.0',CF='/opt/shop/compose.yaml',EV='/opt/shop/.env';
 const yml=o=>`services:\n  db:\n    image: postgres:16-alpine\n    restart: unless-stopped\n    env_file: .env\n\n  api:\n    image: ${IMG}\n    restart: unless-stopped\n    depends_on:\n      - db\n    env_file: .env\n    ports:\n      - "8080:${o.cp||8080}"\n    mem_limit: ${o.mem||'512m'}\n`;
 const env=o=>`# shop API — production\nDB_HOST=db\nDB_USER=shop\n${o.nopw?'':'DB_PASSWORD='+p.pw+'\n'}POSTGRES_USER=shop\nPOSTGRES_DB=shop\nPOSTGRES_PASSWORD=${p.pw}\nLOG_LEVEL=info\n`;
 const mk=o=>H2=>{const {X,h}=host(p);DV().img(X,'postgres:16-alpine',{k:'db',port:5432,need:['POSTGRES_PASSWORD'],mem:64},true,{size:.25});
  DV().img(X,IMG,{k:'api',name:'shop-api',port:8080,need:['DB_HOST','DB_PASSWORD'],host:['DB_HOST'],eq:{DB_PASSWORD:p.pw},mem:384,ver:p.ver},true,{size:.31,age:9e6});DV().img(X,OLD,{k:'api',name:'shop-api',port:8080,mem:256,ver:'2.4.0'},true,{size:.3,age:9e8});
  h.write(CF,yml(o));h.write(EV,env(o));h.write('/opt/shop/RELEASE.md',`# shop API ${p.ver}\n- compose: /opt/shop/compose.yaml (docker compose up -d)\n- memory standard for api: 512m\n- api listens on container port 8080\n`);
  if(o.test){const c=DV().newCtr(X,{name:'api-test',image:OLD,ports:[{h:8080,c:8080}],env:{DB_HOST:'10.0.0.5'},restart:'no',age:2*864e5});c.started=Date.now()-2*864e5}
  DV().compose(h,['-f',CF,'up','-d']);aged(X,7*60)};
 const fixed={env:()=>envOf(DV().gameH(D('APP')),EV).DB_PASSWORD===p.pw&&(ctr('shop-api-1')||{env:{}}).env.DB_PASSWORD===p.pw,
  oom:()=>{const c=comp(DV().gameH(D('APP')),CF);const k=ctr('shop-api-1');return !!c&&c.S.api&&c.S.api.mem>=512&&!!k&&k.mem>=512},
  port:()=>{const k=ctr('shop-api-1');return !!k&&k.ports.length===1&&k.ports[0].h===8080&&k.ports[0].c===8080},
  test:()=>!X_().ctrs.some(c=>c.name!=='shop-api-1'&&c.st==='running'&&(c.ports||[]).some(x=>x.h===8080))};
 return {id:p.id,lv:1,t:L(p,`Relizdən sonra shop API işləmir (${p.ver})`,`Shop API broken after release ${p.ver}`,`Shop API не работает после релиза ${p.ver}`),
 tag:'Docker · docker compose · logs · inspect',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P2 · Yüksək',p.who+' · '+p.dept,L(p,'4 saat','4 hours','4 часа'),'Platform › Containers'),who:p.who+' · '+p.dept,
 story:L(p,`Gecə ${p.srv} (${IP}) Docker hostunda shop API-nin ${p.ver} relizi docker compose ilə yayımlandı. Səhərdən mobil tətbiq və sayt ya xəta verir, ya da köhnə kimi işləyir.`,
  `Last night release ${p.ver} of the shop API was deployed with docker compose on Docker host ${p.srv} (${IP}). Since the morning the mobile app and the website either fail or behave like the old version.`,
  `Ночью релиз ${p.ver} shop API выкатили через docker compose на Docker-хост ${p.srv} (${IP}). С утра мобильное приложение и сайт либо выдают ошибки, либо ведут себя как старая версия.`),
 note:L(p,`Layihə: /opt/shop (compose.yaml, .env, RELEASE.md). API portu ${IP}:8080 (/healthz). Konteynerlər compose ilə idarə olunur — əl ilə "docker run" qadağandır; restart siyasəti unless-stopped qalmalıdır. ${HP(p)}`,
  `Project: /opt/shop (compose.yaml, .env, RELEASE.md). API on ${IP}:8080 (/healthz). Containers are managed by compose only — no manual "docker run"; the restart policy stays unless-stopped. ${HP(p)}`,
  `Проект: /opt/shop (compose.yaml, .env, RELEASE.md). API на ${IP}:8080 (/healthz). Контейнеры только через compose; политика restart — unless-stopped. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'env',rca:'env',post:mk({nopw:1}),fix:fixed.env,hints:[`docker ps -a → shop-api-1 "Restarting". docker logs shop-api-1 --tail 20`,`Log: "missing required environment variable DB_PASSWORD". cat /opt/shop/.env — DB_PASSWORD sətri yoxdur, dəyəri POSTGRES_PASSWORD ilə eynidir.`,`vi /opt/shop/.env → DB_PASSWORD=… əlavə et → cd /opt/shop → docker compose up -d → curl http://localhost:8080/healthz`]},
  {k:'oom',rca:'oom',post:mk({mem:'128m'}),fix:fixed.oom,hints:['docker ps -a → shop-api-1 restart edir (exit 137).',`docker inspect shop-api-1 --format '{{.State.OOMKilled}} {{.HostConfig.Memory}}' → true 134217728 (128 MiB). RELEASE.md: standart 512m.`,`vi /opt/shop/compose.yaml → mem_limit: 512m → docker compose up -d`]},
  {k:'port',rca:'port',post:mk({cp:3000}),fix:fixed.port,hints:[`Konteyner "Up"-dır, amma curl http://localhost:8080 → "Connection reset by peer".`,'docker logs shop-api-1 → tətbiq 0.0.0.0:8080-də dinləyir; docker ps → 0.0.0.0:8080->3000/tcp. Konteyner portu səhvdir.','compose.yaml: ports: - "8080:8080" → docker compose up -d']},
  {k:'test',rca:'test',post:mk({test:1}),fix:fixed.test,hints:[`curl http://localhost:8080/ → versiya 2.4.0 qayıdır, ${p.ver} yox. docker ps -a`,'shop-api-1 "Created" qalıb, 8080-i iki gün əvvəl əl ilə qaldırılmış api-test konteyneri tutur. cd /opt/shop && docker compose up -d → "port is already allocated".','docker rm -f api-test → docker compose up -d → curl http://localhost:8080/']}],
 rca:[['env',L(p,'.env-də DB_PASSWORD yoxdur — tətbiq başlamır','DB_PASSWORD missing from .env — the app does not start','В .env нет DB_PASSWORD')],['oom',L(p,'Yaddaş limiti çox aşağıdır (OOMKilled, 137)','Memory limit too low (OOMKilled, 137)','Слишком низкий лимит памяти (OOMKilled)')],
  ['port',L(p,'Port mapping səhvdir (konteyner portu)','Wrong port mapping (container port)','Неверный проброс порта')],['test',L(p,'8080-i unudulmuş test konteyneri tutur','A forgotten test container holds port 8080','Порт 8080 занят забытым тестовым контейнером')],
  ['img',L(p,`Registry-də ${p.ver} imici yoxdur`,`Image ${p.ver} missing in the registry`,`Образа ${p.ver} нет в registry`)],['db',L(p,'Verilənlər bazası konteyneri dayanıb','The database container is down','Контейнер БД остановлен')],['fw',L(p,'Firewall 8080-i bloklayır','A firewall blocks 8080','Firewall блокирует 8080')]],
 objs:[[L(p,`${p.u1}-dən API cavab verir (/healthz → 200)`,`The API answers from ${p.u1} (/healthz → 200)`,`API отвечает с ${p.u1} (/healthz → 200)`),()=>web('U1',IP,8080,'/healthz').code===200],
  [L(p,`İşləyən versiya ${p.ver}-dir`,`The running version is ${p.ver}`,`Работает версия ${p.ver}`),()=>web('U1',IP,8080,'/').body.includes('"version":"'+p.ver+'"')],
  [L(p,'shop-api-1 compose ilə idarə olunur, restart: unless-stopped','shop-api-1 is managed by compose, restart: unless-stopped','shop-api-1 под compose, restart: unless-stopped'),()=>{const c=ctr('shop-api-1');return !!c&&c.st==='running'&&c.proj==='shop'&&c.restart==='unless-stopped'&&c.image===IMG&&up('shop-db-1')}],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Konteyner problemi ardıcıllığı: docker ps -a (status, exit kodu) → docker logs (tətbiqin öz xətası) → docker inspect (OOMKilled, port, env) → konfiqurasiyanı compose faylında düzəlt → docker compose up -d. Exit 137 = yaddaş limiti (OOM), exit 1 = tətbiq xətası, "port is already allocated" = portu başqası tutur. Əl ilə docker run etmək compose layihəsini pozur.',
  'Container triage: docker ps -a (status, exit code) → docker logs (the app\'s own error) → docker inspect (OOMKilled, ports, env) → fix it in the compose file → docker compose up -d. Exit 137 = memory limit (OOM), exit 1 = app error, "port is already allocated" = someone else holds the port. A manual docker run breaks the compose project.',
  'Порядок: docker ps -a → docker logs → docker inspect → правка compose → docker compose up -d. 137 = OOM, 1 = ошибка приложения, "port is already allocated" = порт занят.')}};

/* ================= dv2: nginx reverse proxy in front of a container ================= */
out.dv2=p=>{const g=lab(p),IP=p.sn+'.10',CF='/etc/nginx/sites-enabled/portal.conf',IMG='registry.corp.local/intranet/portal:3.2.0';
 const conf=o=>`server {\n    listen 80;\n    server_name ${p.dom};\n\n    location / {\n        proxy_pass http://127.0.0.1:${o.up||8080};\n        proxy_set_header Host $host${o.syn?'':';'}\n        proxy_set_header X-Real-IP $remote_addr;\n    }\n}\n`;
 const mk=o=>H2=>{const {X,h}=host(p);X.ngx={on:false,loaded:[]};DV().unit(X,'nginx',{kind:'nginx',desc:'A high performance web server and a reverse proxy server',en:true,on:false});
  h.write('/etc/nginx/nginx.conf','user www-data;\nworker_processes auto;\npid /run/nginx.pid;\n\nevents { worker_connections 768; }\n\nhttp {\n    include /etc/nginx/mime.types;\n    access_log /var/log/nginx/access.log;\n    error_log /var/log/nginx/error.log;\n    include /etc/nginx/conf.d/*.conf;\n    include /etc/nginx/sites-enabled/*;\n}\n');
  h.write('/var/log/nginx/error.log','');h.write('/var/log/nginx/access.log','');h.write(CF,conf({}));
  DV().img(X,IMG,{k:'web',title:'Intranet Portal',port:8080,mem:64,ver:'3.2.0'},true,{size:.18});
  DV().newCtr(X,{name:'portal',image:IMG,ports:[{h:8080,c:8080}],restart:o.stop?'no':'unless-stopped',age:30*864e5});
  DV().uStart(h,'nginx',X.units.nginx);
  if(o.stop){const c=DV().ctr(X,'portal');c.st='exited';c.code=0;c.fin=Date.now()-6*36e5}
  if(o.up)h.write(CF,conf({up:o.up}));if(o.up)X.ngx.loaded=DV().ngTest(h).servers;
  if(o.syn){h.write(CF,conf({syn:1}));DV().run(h,['systemctl','restart','nginx'])}
  aged(X,30)};
 return {id:p.id,lv:1,t:L(p,`${p.dom} açılmır (nginx)`,`${p.dom} does not open (nginx)`,`${p.dom} не открывается (nginx)`),
 tag:'nginx · reverse proxy · docker · systemd',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P2 · Yüksək',p.who+' · '+p.dept,L(p,'4 saat','4 hours','4 часа'),'Platform › Web'),who:p.who+' · '+p.dept,
 story:L(p,`Səhərdən ${p.dom} portalı açılmır: kimisi xəta səhifəsi görür, kimisi ümumiyyətlə qoşula bilmir. Gecə ${p.srv} patch üçün yenidən başladılıb.`,`Since the morning ${p.dom} does not open: some users see an error page, others cannot connect at all. ${p.srv} was rebooted for patching last night.`,`С утра ${p.dom} не открывается: у кого-то страница ошибки, у кого-то нет соединения. Ночью ${p.srv} перезагружали для патчей.`),
 note:L(p,`${p.srv} (${IP}): host-da nginx (systemd) → portal konteyneri 127.0.0.1:8080. Konfiqurasiya: ${CF}. Dəyişikliyi "nginx -t" ilə yoxla. Server reboot-dan sonra hər şey özü qalxmalıdır. ${HP(p)}`,
  `${p.srv} (${IP}): nginx on the host (systemd) → portal container on 127.0.0.1:8080. Config: ${CF}. Validate changes with "nginx -t". Everything must come back by itself after a reboot. ${HP(p)}`,
  `${p.srv} (${IP}): nginx на хосте → контейнер portal 127.0.0.1:8080. Конфиг: ${CF}. Проверка: nginx -t. После перезагрузки всё должно подниматься само. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'up',rca:'up',post:mk({up:8081}),fix:()=>{const s=(X_().ngx.loaded||[])[0];return !!s&&s.loc.some(l=>l.target==='127.0.0.1:8080')},hints:[`${p.u1}: curl http://${IP}/ → 502 Bad Gateway. Serverdə: tail /var/log/nginx/error.log`,`error.log: "connect() failed (111) … upstream: http://127.0.0.1:8081". docker ps → portal 8080-də dinləyir.`,`vi ${CF} → proxy_pass http://127.0.0.1:8080; → sudo nginx -t → sudo systemctl reload nginx`]},
  {k:'stop',rca:'stop',post:mk({stop:1}),fix:()=>{const c=ctr('portal');return !!c&&['always','unless-stopped'].includes(c.restart)},hints:[`curl → 502. docker ps -a → portal "Exited (0)" — reboot-dan sonra qalxmayıb.`,`docker inspect portal --format '{{.HostConfig.RestartPolicy.Name}}' → no`,'docker update --restart unless-stopped portal → docker start portal']},
  {k:'syn',rca:'syn',post:mk({syn:1}),fix:()=>!DV().ngTest(DV().gameH(D('APP'))).err&&X_().ngx.on,hints:[`curl → "Connection refused": nginx ümumiyyətlə işləmir. systemctl status nginx`,`sudo nginx -t → "unexpected" / ";" xətası, fayl və sətir göstərilir.`,`vi ${CF} → sətrin sonuna ";" → sudo nginx -t → sudo systemctl start nginx`]}],
 rca:[['up',L(p,'proxy_pass səhv porta baxır','proxy_pass points to the wrong port','proxy_pass смотрит не на тот порт')],['stop',L(p,'Konteynerin restart siyasəti yoxdur — reboot-dan sonra qalxmayıb','The container has no restart policy and did not start after the reboot','У контейнера нет restart policy')],
  ['syn',L(p,'nginx konfiqurasiyasında sintaksis xətası — nginx başlamır','Syntax error in the nginx config — nginx does not start','Синтаксическая ошибка в конфиге nginx')],['dns',L(p,`${p.dom} DNS qeydi dəyişib`,`The ${p.dom} DNS record changed`,'Изменилась DNS-запись')],['cert',L(p,'Sertifikatın vaxtı bitib','The certificate expired','Истёк сертификат')]],
 objs:[[L(p,`${p.u1}-dən portal açılır (HTTP 200)`,`The portal opens from ${p.u1} (HTTP 200)`,`Портал открывается с ${p.u1} (HTTP 200)`),()=>{const r=web('U1',IP,80,'/');return r.code===200&&/Intranet Portal/.test(r.body)}],
  [L(p,'nginx konfiqurasiyası düzgündür, nginx active və enabled','nginx config is valid, nginx is active and enabled','Конфиг nginx валиден, nginx active и enabled'),()=>!DV().ngTest(DV().gameH(D('APP'))).err&&X_().units.nginx.on&&X_().units.nginx.en],
  [L(p,'Reboot-dan sonra portal özü qalxır','The portal comes back by itself after a reboot','Портал сам поднимается после перезагрузки'),()=>{const x=afterBoot();return DV().http(x,'localhost',80,'/',false,{}).code===200}],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'502 Bad Gateway = nginx işləyir, amma arxadakı (upstream) cavab vermir: error.log-da upstream ünvanı yazılır. "Connection refused" isə nginx-in özünün dayandığını göstərir. Konfiqurasiyanı həmişə nginx -t ilə yoxla və reload et — reload-suz dəyişiklik tətbiq olunmur. Konteynerlərdə restart siyasəti (unless-stopped) olmasa reboot-dan sonra qalxmırlar.',
  '502 Bad Gateway = nginx runs but its upstream does not answer; error.log names the upstream. "Connection refused" means nginx itself is down. Always run nginx -t and reload — a change without reload is not applied. Containers without a restart policy (unless-stopped) do not come back after a reboot.',
  '502 = nginx работает, upstream не отвечает (см. error.log). "Connection refused" = nginx не запущен. Всегда nginx -t и reload. Без restart policy контейнер не поднимется после перезагрузки.')}};

/* ================= dv3: GitLab CI pipeline is red ================= */
out.dv3=p=>{const g=lab(p),RP='/home/sysadmin/'+p.proj.split('/')[0]+'-api',PJ=p.proj;
 const ci=o=>`stages:\n  - test\n  - build\n  - deploy\n\nvariables:\n  IMAGE: $CI_REGISTRY/${PJ}\n  PIP_CACHE_DIR: .pip-cache\n\ncache:\n  paths:\n    - .pip-cache\n\ntest:\n  stage: test\n  image: ${o.img||'python:3.12-slim'}\n  script:\n    - pip install -r requirements.txt\n    - pytest -q\n\nbuild:\n  stage: build\n  image: docker:27.4\n  services:\n    - docker:27.4-dind\n  script:\n    - docker login -u $CI_REGISTRY_USER -p $${o.v||'REGISTRY_PASSWORD'} $CI_REGISTRY\n    - docker build -t $IMAGE:$CI_COMMIT_SHORT_SHA .\n    - docker push $IMAGE:$CI_COMMIT_SHORT_SHA\n\n${o.yml?'deploy:\n  stage: deploy\n image: bitnami/kubectl:1.31\n':'deploy:\n  stage: '+(o.st||'deploy')+'\n  image: bitnami/kubectl:1.31\n'}  script:\n    - kubectl set image deploy/api api=$IMAGE:$CI_COMMIT_SHORT_SHA -n ${PJ.split('/')[0]}\n`;
 const mk=o=>H2=>{const {X,h}=host(p,{docker:false});const base={'app/main.py':'from fastapi import FastAPI\n\napp = FastAPI()\n\n@app.get("/healthz")\ndef health():\n    return {"status": "ok"}\n','requirements.txt':'fastapi==0.115.6\nuvicorn==0.34.0\npytest==8.3.4\n','Dockerfile':'FROM python:3.12-slim\nWORKDIR /app\nCOPY requirements.txt .\nRUN pip install --no-cache-dir -r requirements.txt\nCOPY app ./app\nCMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8080"]\n','README.md':'# '+PJ+'\n\nCI: .gitlab-ci.yml (test → build → deploy)\n'};
  const R=DV().repo(h,RP,{remote:'git@git.corp.local:'+PJ+'.git',commits:[{msg:'Initial API skeleton',files:Object.assign({'.gitlab-ci.yml':ci({})},base),age:20*864e5,author:'Leyla Hasanova <l.hasanova@corp.local>'},
   {msg:'Add healthz endpoint',files:{'app/main.py':base['app/main.py']+'\n@app.get("/")\ndef root():\n    return {"service": "api"}\n'},age:3*864e5,author:'Leyla Hasanova <l.hasanova@corp.local>'},
   {msg:'ci: speed up pipeline',files:{'.gitlab-ci.yml':ci(o)},age:5400e3,author:'Kamran Aliyev <k.aliyev@corp.local>'}]});
  DV().ci(X,{repo:RP,project:PJ,vars:{REGISTRY_PASSWORD:{prot:true,mask:true}}});const cmt=R.commits;
  R.pushed=1;DV().ciRun(h,RP,R);R.pushed=2;DV().ciRun(h,RP,R);X.ci.pipes.forEach((x,i)=>x.at=Date.now()-(i?5300e3:3*864e5));X.ci.orig=cmt.map(c=>c.id);d0(H2).cwd=RP};
 const d0=()=>D('APP');const R0=()=>X_().git[RP];
 const tip=()=>{const R=R0();return R.commits.find(c=>c.id===R.remoteIds[R.remoteIds.length-1])};
 return {id:p.id,lv:2,t:L(p,`${PJ}: main pipeline qırmızıdır`,`${PJ}: the main pipeline is red`,`${PJ}: пайплайн main красный`),
 tag:'Git · GitLab CI · .gitlab-ci.yml · glab',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P2 · Yüksək',p.who+' · '+p.dept,L(p,'Bu gün','Today','Сегодня'),'Platform › CI/CD'),who:p.who+' · '+p.dept,
 story:L(p,`Həmkarımız "pipeline-ı sürətləndirmək" üçün main-ə commit göndərəndən sonra ${PJ} layihəsinin pipeline-ı qırmızıdır, heç nə deploy olunmur. Bu gün reliz planlanıb.`,`Since a colleague pushed a commit to "speed up the pipeline", the ${PJ} pipeline on main is red and nothing can be deployed. A release is planned today.`,`После коммита коллеги «ускорить пайплайн» пайплайн ${PJ} на main красный, деплой невозможен. Релиз сегодня.`),
 note:L(p,`Repo ${p.srv}-də klonlanıb: ${RP} (git, glab CLI hazırdır). main qorunan branch-dır: force push qadağandır. Sirlər (parollar, tokenlər) repoya yazılmır — yalnız GitLab CI/CD variables. test, build, deploy job-ları qalmalıdır. ${HP(p)}`,
  `The repo is cloned on ${p.srv}: ${RP} (git and the glab CLI are ready). main is protected: no force push. Secrets never go into the repo — only GitLab CI/CD variables. The test, build and deploy jobs must stay. ${HP(p)}`,
  `Репозиторий: ${p.srv}:${RP} (git, glab). main защищён: без force push. Секреты только в CI/CD variables. Джобы test, build, deploy должны остаться. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'yml',rca:'yml',post:mk({yml:1}),hints:[`cd ${RP} → glab ci status → pipeline "failed", job yoxdur: konfiqurasiya xətası.`,'glab ci lint → YAML xətası (sətir). git show HEAD → deploy blokunda girinti pozulub.','vi .gitlab-ci.yml → "image:" ilə "stage:" eyni girintidə → glab ci lint → git commit -am "ci: fix deploy indentation" → git push']},
  {k:'stage',rca:'stage',post:mk({st:'release'}),hints:[`glab ci status → konfiqurasiya xətası.`,'glab ci lint → "chosen stage release does not exist; available stages are …"','deploy job-unda stage: deploy (stages siyahısındakı ad) → commit → push']},
  {k:'var',rca:'var',post:mk({v:'REGISTRY_TOKEN'}),hints:['glab ci status → build failed. glab ci trace build','Log: docker login alınmır — dəyişən boşdur. glab variable list → layihədə REGISTRY_PASSWORD var, skript isə $REGISTRY_TOKEN istifadə edir.','.gitlab-ci.yml-də $REGISTRY_PASSWORD (parolu fayla YAZMA) → commit → push']},
  {k:'img',rca:'img',post:mk({img:'python:3.21-slim'}),hints:['glab ci status → test failed.','glab ci trace test → "manifest for python:3.21-slim not found". Belə versiya yoxdur.','image: python:3.12-slim → commit → push → glab ci status']}],
 rca:[['yml',L(p,'.gitlab-ci.yml-də YAML girinti xətası','YAML indentation error in .gitlab-ci.yml','Ошибка отступов YAML')],['stage',L(p,'Job mövcud olmayan stage-ə yazılıb','A job uses a stage that does not exist','Джоб в несуществующей стадии')],
  ['var',L(p,'Skript mövcud olmayan CI dəyişəninə istinad edir','The script references a CI variable that does not exist','Скрипт ссылается на несуществующую переменную')],['img',L(p,'Job imicinin tag-i səhvdir','The job image tag is wrong','Неверный тег образа джоба')],
  ['runner',L(p,'GitLab runner işləmir','The GitLab runner is down','Runner не работает')],['perm',L(p,'Developer-in push hüququ yoxdur','The developer has no push rights','Нет прав на push')]],
 objs:[[L(p,'main-in son commit-i üçün pipeline uğurludur','The pipeline for the latest main commit succeeded','Пайплайн для последнего коммита main успешен'),()=>{const P=DV().lastPipe(X_()),t=tip();return !!P&&P.status==='success'&&P.sha===t.id}],
  [L(p,'test, build, deploy job-larının hamısı işləyib','test, build and deploy all ran','test, build, deploy отработали'),()=>{const P=DV().lastPipe(X_());return !!P&&['test','build','deploy'].every(n=>P.jobs.some(j=>j.name===n&&j.status==='success'))}],
  [L(p,'Repoda açıq parol/token yoxdur','No plaintext password/token in the repo','В репозитории нет открытых паролей'),()=>!Object.values(tip().tree).some(t=>DV().secretLike(t))],
  [L(p,'Tarixçə saxlanılıb (force push yoxdur)','History kept (no force push)','История сохранена (без force push)'),()=>X_().ci.orig.every((id,i)=>R0().remoteIds[i]===id)]],
 hints:[],
 learn:L(p,'Pipeline qırmızıdırsa əvvəl harada qırıldığını tap: heç bir job yoxdursa — konfiqurasiya (glab ci lint), job varsa — onun logu (glab ci trace). Düzəlişi yeni commit kimi göndər; tarixçəni yenidən yazma. Sirlər yalnız masked/protected CI dəyişənlərində saxlanılır — fayla parol yazmaq pipeline-ı "yaşıl" edər, amma insident yaradar.',
  'When a pipeline is red, find where it breaks: no jobs at all → configuration (glab ci lint); a failed job → its log (glab ci trace). Ship the fix as a new commit; never rewrite history. Secrets live only in masked/protected CI variables — writing a password into the file turns the pipeline green and opens an incident.',
  'Нет джобов → ошибка конфигурации (glab ci lint); упал джоб → лог (glab ci trace). Исправление — новым коммитом. Секреты только в masked/protected переменных.')}};

/* ================= dv4: GitOps rollback with git revert ================= */
out.dv4=p=>{const g=lab(p),RP='/opt/gitops/'+p.repo,F='values/prod.yaml';
 const val=o=>`# production values — deployed automatically from main\nreplicas: 3\nimage: registry.corp.local/shop/web:5.2.0\npayment:\n  url: ${o.url||'https://pay.bank.example/api/v2'}\n  timeout: 10\nfeatures:\n  newCheckout: ${o.nc?'true':'false'}\n  wishlist: true\n`;
 const run='# Runbook: shop production\n\n1. Changes go through merge requests to main.\n2. Rollback = git revert of the bad commit (main is protected).\n';
 const mk=o=>H2=>{const {X,h}=host(p,{docker:false});
  const c=[{msg:'Initial production values',files:{[F]:val({}).replace('5.2.0','5.1.4'),'.gitlab-ci.yml':'stages:\n  - validate\n  - deploy\n\nvalidate:\n  stage: validate\n  image: alpine:3.20\n  script:\n    - yamllint values/\n\ndeploy:\n  stage: deploy\n  image: bitnami/kubectl:1.31\n  script:\n    - kubectl apply -f rendered/\n','docs/runbook.md':run},age:40*864e5,author:'Rauf Babayev <r.babayev@corp.local>'},
   {msg:'Bump web to 5.2.0',files:{[F]:val({})},age:2*864e5,author:'Rauf Babayev <r.babayev@corp.local>'}];
  if(o.mid){c.push({msg:'Enable new checkout for all customers',files:{[F]:val({nc:1})},age:9000e3,author:'Nigar Quliyeva <n.quliyeva@corp.local>'});c.push({msg:'docs: on-call contacts in runbook',files:{'docs/runbook.md':run+'\nOn-call: platform team, +994 12 000 00 00\n'},age:4000e3,author:'Rauf Babayev <r.babayev@corp.local>'})}
  else c.push({msg:'Point payments to the new gateway',files:{[F]:val({url:'https://pay-staging.bank.example/api/v2'})},age:7000e3,author:'Nigar Quliyeva <n.quliyeva@corp.local>'});
  const R=DV().repo(h,RP,{remote:'git@git.corp.local:shop/'+p.repo+'.git',commits:c});DV().ci(X,{repo:RP,project:'shop/'+p.repo});DV().ciRun(h,RP,R);X.ci.pipes[0].at=Date.now()-3600e3;
  X.ci.orig=R.commits.map(x=>x.id);X.ci.bad=R.commits[o.mid?R.commits.length-2:R.commits.length-1].id;
  if(o.dirty)h.write(RP+'/'+F,h.read(RP+'/'+F).replace('timeout: 10','timeout: 30'));D('APP').cwd=RP};
 const R0=()=>X_().git[RP];const tipT=()=>{const R=R0();return R.commits.find(c=>c.id===R.remoteIds[R.remoteIds.length-1]).tree};
 const vals=()=>{try{return window.ANS.yaml(tipT()[F]||'')}catch(e){return {}}};
 return {id:p.id,lv:3,t:L(p,'GitOps: prod konfiqurasiyasını geri qaytar (protected main)','GitOps: roll back the production config (protected main)','GitOps: откат конфигурации прода (protected main)'),
 tag:'Git · revert · protected branch · GitOps',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident (P1)','Incident (P1)','Инцидент (P1)'),'P1 · Kritik',p.who+' · '+p.dept,L(p,'1 saat','1 hour','1 час'),'Platform › GitOps'),who:p.who+' · '+p.dept,
 story:L(p,`Bu səhər ${p.repo} GitOps reposuna edilən dəyişiklikdən sonra müştərilər sifarişi tamamlaya bilmir. Dəyişikliyi tez geri qaytarmaq lazımdır, amma repodakı başqa işlər itməməlidir.`,`After this morning's change to the ${p.repo} GitOps repository, customers cannot complete checkout. Roll it back fast without losing the other work in the repository.`,`После утреннего изменения в GitOps-репозитории ${p.repo} клиенты не могут оформить заказ. Нужно быстро откатить, не потеряв другие изменения.`),
 note:L(p,`Repo: ${p.srv}:${RP}. main-dəki hər push avtomatik prod-a deploy olunur (pipeline). main qorunur: force push və tarixçənin yenidən yazılması qadağandır; geri qaytarma auditdə görünməlidir (revert commit). Serverdəki təsdiqsiz lokal dəyişikliklər prod-a getməməlidir. ${HP(p)}`,
  `Repo: ${p.srv}:${RP}. Every push to main is deployed to production automatically (pipeline). main is protected: no force push, no history rewrite; the rollback must be visible in the audit (a revert commit). Unapproved local edits on the server must not reach production. ${HP(p)}`,
  `Репозиторий: ${p.srv}:${RP}. Каждый push в main деплоится в прод. main защищён: без force push; откат — revert-коммитом. Локальные неутверждённые правки на сервере в прод не попадают. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'last',rca:'url',post:mk({}),hints:[`cd ${RP} → git log --oneline → git show HEAD`,'Son commit payment.url-i staging ünvanına dəyişib. reset --hard + push rədd ediləcək (protected).','git revert HEAD → git push → glab ci status']},
  {k:'mid',rca:'flag',post:mk({mid:1}),hints:['git log --oneline → son iki commit: biri sənəd, biri konfiqurasiya.','git show HEAD~1 → features.newCheckout: true. Sənəd commit-i qalmalıdır.','git revert <commit-id> (yalnız pis commit) → git push']},
  {k:'dirty',rca:'url',post:mk({dirty:1}),hints:['git log --oneline → git show HEAD: payment.url staging-ə dəyişib.','git revert HEAD → "local changes would be overwritten". git status / git diff → kiminsə təsdiqsiz lokal dəyişikliyi.','git restore values/prod.yaml → git revert HEAD → git push']}],
 rca:[['url',L(p,'Ödəniş ünvanı staging gateway-ə dəyişdirilib','The payment URL was switched to the staging gateway','URL оплаты переключён на staging')],['flag',L(p,'Hazır olmayan yeni checkout funksiyası açılıb','An unfinished new checkout feature was enabled','Включён неготовый новый checkout')],
  ['img',L(p,'Web imicinin versiyası səhvdir','Wrong web image version','Неверная версия образа')],['rep',L(p,'Replika sayı azaldılıb','Replicas were reduced','Уменьшены реплики')],['ci',L(p,'Deploy pipeline-ı qırılıb','The deploy pipeline is broken','Сломан пайплайн деплоя')]],
 objs:[[L(p,'Prod konfiqurasiyası düzgündür (main-də)','The production config on main is correct','Конфигурация прода на main верна'),()=>{const v=vals();return !!v.payment&&v.payment.url==='https://pay.bank.example/api/v2'&&v.features&&v.features.newCheckout===false&&v.payment.timeout===10}],
  [L(p,'Geri qaytarma revert commit-dir (audit)','The rollback is a revert commit (audit)','Откат — revert-коммит'),()=>{const R=R0();return R.commits.some(c=>c.reverts===X_().ci.bad&&R.remoteIds.includes(c.id))}],
  [L(p,'Tarixçə və digər işlər saxlanılıb','History and the other work are kept','История и другие изменения сохранены'),()=>{const R=R0();return X_().ci.orig.every((id,i)=>R.remoteIds[i]===id)&&/runbook/i.test(tipT()['docs/runbook.md']||'')&&(M_mid()?/On-call/.test(tipT()['docs/runbook.md']):true)}],
  [L(p,'Pipeline uğurludur, serverdə lokal dəyişiklik qalmayıb','The pipeline succeeded and no local edits are left on the server','Пайплайн успешен, локальных правок нет'),()=>{const P=DV().lastPipe(X_()),R=R0();const s=DV().gstatus(DV().gameH(D('APP')),RP);return P.status==='success'&&P.sha===R.remoteIds[R.remoteIds.length-1]&&!s.mod.length&&!s.del.length}]],
 hints:[],
 learn:L(p,'Paylaşılan (protected) branch-da geri qaytarma = git revert: yeni commit pis dəyişikliyi ləğv edir, tarixçə və başqalarının işi qalır, audit izi yaranır. reset --hard + force push başqalarının commit-lərini silir və qorunan branch-da rədd edilir. Pis commit ortadadırsa, yalnız onu revert et.',
  'Rolling back on a shared (protected) branch = git revert: a new commit undoes the bad change, history and other people\'s work stay, and there is an audit trail. reset --hard + force push deletes other commits and is rejected on a protected branch. If the bad commit is in the middle, revert only that one.',
  'Откат на общей ветке = git revert: новый коммит, история сохраняется. reset --hard + force push удаляет чужие коммиты и запрещён. Если плохой коммит в середине — revert только его.')};
 function M_mid(){const R=R0();return R.commits.some(c=>/On-call/.test(c.tree['docs/runbook.md']||''))}};

/* ================= dv5: Docker host disk full ================= */
out.dv5=p=>{const g=lab(p),IP=p.sn+'.10',CF='/opt/shop/compose.yaml',IMG='registry.corp.local/shop/api:2.4.1',PREV='registry.corp.local/shop/api:2.4.0';
 const mk=o=>H2=>{const {X,h}=host(p,{daemon:o.logs?'{\n  "log-driver": "json-file"\n}\n':null});
  DV().img(X,'postgres:16-alpine',{k:'db',port:5432,need:['POSTGRES_PASSWORD'],mem:64},true,{size:.4});DV().img(X,IMG,{k:'api',name:'shop-api',port:8080,need:['DB_HOST'],host:['DB_HOST'],mem:256,ver:'2.4.1'},true,{size:.9});
  DV().img(X,PREV,{k:'api',name:'shop-api',port:8080,need:['DB_HOST'],host:['DB_HOST'],mem:256,ver:'2.4.0'},true,{size:.9,age:20*864e5});DV().img(X,'registry.corp.local/data/etl:3.1',{k:'worker',ver:'3.1',mem:64},true,{size:1.1});
  if(o.img)['2.6','2.7','2.8','2.9','3.0','3.0.1','3.0.2','3.0.3','3.0.4'].forEach((v,i)=>DV().img(X,'registry.corp.local/data/etl:'+v,{k:'worker',ver:v},true,{size:3.27,age:(90-i*8)*864e5}));
  if(o.bc)X.bcache=29.5;
  DV().newCtr(X,{name:'shop-api-prev',image:PREV,env:{DB_HOST:'db'},restart:'no',start:false,age:20*864e5});const pv=DV().ctr(X,'shop-api-prev');pv.st='exited';pv.fin=Date.now()-20*864e5;
  DV().newCtr(X,{name:'etl-worker',image:'registry.corp.local/data/etl:3.1',restart:'unless-stopped',age:60*864e5,logGB:o.logs?29.5:.05});
  h.write(CF,'services:\n  db:\n    image: postgres:16-alpine\n    restart: unless-stopped\n    environment:\n      POSTGRES_PASSWORD: '+p.pw+'\n\n  api:\n    image: '+IMG+'\n    restart: unless-stopped\n    depends_on:\n      - db\n    environment:\n      DB_HOST: db\n    ports:\n      - "8080:8080"\n');
  h.write('/opt/shop/ROLLBACK.md','# Rollback plan\nPrevious release image: '+PREV+' (kept for tonight, container shop-api-prev).\nDo not remove it.\n');
  DV().compose(h,['-f',CF,'up','-d']);aged(X,50)};
 const XX=()=>X_();
 return {id:p.id,lv:1,t:L(p,`${p.srv}: disk 100%, API və DB dayanıb`,`${p.srv}: disk 100%, API and DB down`,`${p.srv}: диск 100%, API и БД упали`),
 tag:'Docker · disk · images · logs · build cache',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P1 · Kritik','Monitoring · '+p.who,L(p,'2 saat','2 hours','2 часа'),'Platform › Containers'),who:'Zabbix · '+p.who,
 story:L(p,`${p.srv} (${IP}): kök fayl sistemi 100%-dir, shop API və verilənlər bazası dayanıb. Bu gecə əvvəlki relizə rollback lazım ola bilər.`,`${p.srv} (${IP}): the root filesystem is at 100%, the shop API and its database are down. A rollback to the previous release may be needed tonight.`,`${p.srv} (${IP}): корневая ФС 100%, shop API и БД упали. Ночью может понадобиться откат на прошлый релиз.`),
 note:L(p,`Standart: Docker konteyner logları rotasiya olunur (/etc/docker/daemon.json: log-opts max-size). Rollback imici (${PREV}) və shop-api-prev konteyneri saxlanılmalıdır. İşləyən konteynerlər silinmir. ${HP(p)}`,
  `Standard: container logs are rotated (/etc/docker/daemon.json: log-opts max-size). The rollback image (${PREV}) and the shop-api-prev container must be kept. Running containers are not deleted. ${HP(p)}`,
  `Стандарт: логи контейнеров ротируются (daemon.json log-opts max-size). Образ отката ${PREV} и контейнер shop-api-prev сохранить. Рабочие контейнеры не удалять. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'img',rca:'img',post:mk({img:1}),fix:()=>DV().diskPct(XX())<80,hints:['df -h → / 100%. docker system df → Images: reclaimable böyükdür.','docker images → köhnə data/etl imicləri (istifadə olunmur). docker system prune -a rollback-u (dayanmış shop-api-prev) da silər!','docker image prune -a -f (dayanmış konteynerin imici qalır) → df -h → docker ps']},
  {k:'logs',rca:'logs',post:mk({logs:1}),fix:()=>!!DV().logCfg(XX())['max-size']&&up('etl-worker')&&!(ctr('etl-worker').heldGB>0)&&ctr('etl-worker').logGB<1,hints:['df -h → 100%. docker system df → imiclər kiçikdir. sudo du -sh /var/lib/docker/*','sudo du -sh /var/lib/docker/containers/* → bir konteynerin logu ~30G. docker inspect etl-worker --format \'{{.LogPath}}\'','sudo truncate -s 0 <LogPath> (rm etmə: fayl açıq qalır) → daemon.json-a "log-opts": {"max-size": "50m", "max-file": "3"} → sudo systemctl restart docker']},
  {k:'bc',rca:'bc',post:mk({bc:1}),fix:()=>XX().bcache===0,hints:['df -h → 100%. docker system df → Build Cache ~30GB.','Bu hostda image build edilib, cache heç vaxt təmizlənməyib.','docker builder prune -f → df -h → docker ps']}],
 rca:[['img',L(p,'Köhnə istifadə olunmayan imiclər diski doldurub','Old unused images filled the disk','Старые неиспользуемые образы')],['logs',L(p,'Konteyner logu rotasiyasız böyüyüb','A container log grew without rotation','Лог контейнера без ротации')],['bc',L(p,'Build cache təmizlənməyib','The build cache was never cleaned','Не очищен build cache')],
  ['vol',L(p,'DB volume-u böyüyüb','The DB volume grew','Вырос volume БД')],['sys',L(p,'/var/log/syslog böyüyüb','/var/log/syslog grew','Вырос syslog')]],
 objs:[[L(p,'Diskdə yer var (< 80%)','Disk has free space (< 80%)','Диск < 80%'),()=>DV().diskPct(XX())<80],[L(p,`API və DB işləyir (${p.u1}-dən /healthz → 200)`,`API and DB run (/healthz → 200 from ${p.u1})`,`API и БД работают`),()=>up('shop-db-1')&&web('U1',IP,8080,'/healthz').code===200],
  [L(p,'Rollback imici və shop-api-prev saxlanılıb','The rollback image and shop-api-prev are kept','Образ отката и shop-api-prev сохранены'),()=>!!XX().images[PREV]&&!!ctr('shop-api-prev')],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()&&up('etl-worker')]],
 hints:[],
 learn:L(p,'Docker hostunda disk dolanda əvvəl "docker system df" — nə yer tutur (images, containers/logs, build cache)? Hər birinin öz təmizləmə əmri var. "system prune -a" dayanmış konteynerləri və onların imiclərini də silir — rollback planını məhv edə bilər. Açıq log faylını rm etmək yer açmır (proses faylı tutur): truncate et və log rotasiyasını (max-size) qur.',
  'When a Docker host fills up, start with "docker system df": what takes the space (images, container logs, build cache)? Each has its own cleanup. "system prune -a" also deletes stopped containers and their images — it can destroy the rollback plan. Removing an open log file frees nothing (the process holds it): truncate it and set up log rotation (max-size).',
  'Сначала docker system df. "system prune -a" удаляет остановленные контейнеры и их образы. rm открытого лога не освобождает место — truncate и max-size.')}};

/* ================= dv6: systemd service after reboot ================= */
out.dv6=p=>{const g=lab(p),IP=p.sn+'.10',UF='/etc/systemd/system/invoice.service',BIN='/opt/invoice/current/bin/invoice-api';
 const unit=o=>`[Unit]\nDescription=Invoice API\nAfter=network-online.target postgresql.service\n\n[Service]\nUser=invoice\nWorkingDirectory=/opt/invoice\nEnvironmentFile=/etc/invoice/invoice.env\nExecStart=${o.exec||BIN} --port 8080\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n`;
 const mk=o=>H2=>{const {X,h}=host(p,{docker:false});h.write(UF,unit(o));h.write('/etc/invoice/invoice.env','DB_URL=postgres://invoice@127.0.0.1:5432/invoice\nLOG_LEVEL=info\n');h.write(BIN,'(ELF 64-bit LSB executable, x86-64)\n');
  h.write('/opt/invoice/DEPLOY.md','# Invoice API 1.8.2\nSince 1.8 the release layout is /opt/invoice/current/bin/ (symlink to releases/1.8.2).\nService: invoice.service, port 8080, needs PostgreSQL.\n');
  DV().unit(X,'postgresql',{kind:'svc',desc:'PostgreSQL RDBMS',port:5432,proc:'postgres',en:!o.pg});DV().unit(X,'invoice',{kind:'app',desc:'Invoice API',file:UF,port:8080,proc:'invoice-api',en:!o.dis,app:{ver:'1.8.2',needSvc:['postgresql']}});
  DV().boot(h)};
 const U=n=>X_().units[n];
 return {id:p.id,lv:1,t:L(p,'Reboot-dan sonra Invoice API işləmir','Invoice API down after the reboot','Invoice API не работает после перезагрузки'),
 tag:'systemd · journalctl · unit files',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P2 · Yüksək',p.who+' · '+p.dept,L(p,'4 saat','4 hours','4 часа'),'Server › Linux › Services'),who:p.who+' · '+p.dept,
 story:L(p,`Planlı texniki reboot-dan sonra ${p.srv} (${IP}) serverində Invoice API cavab vermir, mühasibatlıq faktura çıxara bilmir.`,`After the planned maintenance reboot of ${p.srv} (${IP}) the Invoice API does not answer and accounting cannot issue invoices.`,`После плановой перезагрузки ${p.srv} (${IP}) Invoice API не отвечает, бухгалтерия не может выставлять счета.`),
 note:L(p,`invoice.service (port 8080, /health) PostgreSQL-dən asılıdır. Hər iki xidmət reboot-dan sonra özü başlamalıdır. Unit faylını dəyişəndən sonra daemon-reload lazımdır. ${HP(p)}`,`invoice.service (port 8080, /health) depends on PostgreSQL. Both must start by themselves after a reboot. After editing a unit file run daemon-reload. ${HP(p)}`,`invoice.service (8080, /health) зависит от PostgreSQL. Оба должны стартовать сами после перезагрузки. После правки юнита — daemon-reload. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'dis',rca:'dis',post:mk({dis:1}),fix:()=>U('invoice').en,hints:['systemctl status invoice → "inactive (dead)", Loaded: …; disabled','Xidmət enabled deyil — boot zamanı başlamır.','sudo systemctl enable --now invoice → curl http://localhost:8080/health']},
  {k:'exec',rca:'exec',post:mk({exec:'/opt/invoice/bin/invoice-api'}),fix:()=>/\/opt\/invoice\/current\/bin\/invoice-api/.test((U('invoice').snap||{}).exec||''),hints:['systemctl status invoice → failed, status=203/EXEC. journalctl -u invoice -n 20','"Unable to locate executable /opt/invoice/bin/invoice-api". cat /opt/invoice/DEPLOY.md → yeni yol.',`sudo vi ${UF} → ExecStart=${BIN} --port 8080 → sudo systemctl daemon-reload → sudo systemctl restart invoice`]},
  {k:'pg',rca:'pg',post:mk({pg:1}),fix:()=>U('postgresql').en&&U('postgresql').on,hints:['journalctl -u invoice → "ECONNREFUSED 127.0.0.1:5432" və "Start request repeated too quickly".','systemctl status postgresql → inactive, disabled.','sudo systemctl enable --now postgresql → sudo systemctl restart invoice']}],
 rca:[['dis',L(p,'invoice.service enabled deyil','invoice.service is not enabled','invoice.service не enabled')],['exec',L(p,'Unit faylında ExecStart köhnə yola baxır','ExecStart in the unit file points to an old path','ExecStart указывает на старый путь')],['pg',L(p,'Asılı olduğu PostgreSQL xidməti başlamayıb (disabled)','PostgreSQL, its dependency, did not start (disabled)','PostgreSQL не стартовал (disabled)')],
  ['port',L(p,'8080 portunu başqa proses tutur','Another process holds port 8080','Порт 8080 занят')],['env',L(p,'EnvironmentFile silinib','The EnvironmentFile was deleted','Удалён EnvironmentFile')]],
 objs:[[L(p,`${p.u1}-dən /health → 200`,`/health → 200 from ${p.u1}`,`/health → 200 с ${p.u1}`),()=>web('U1',IP,8080,'/health').code===200],[L(p,'invoice.service active və enabled','invoice.service is active and enabled','invoice.service active и enabled'),()=>U('invoice').on&&U('invoice').en],
  [L(p,'postgresql active və enabled','postgresql is active and enabled','postgresql active и enabled'),()=>U('postgresql').on&&U('postgresql').en],[L(p,'Növbəti reboot-dan sonra API özü qalxır','The API comes back by itself after the next reboot','API сам поднимается после следующей перезагрузки'),()=>{const x=afterBoot();return x.units.invoice.on&&DV().http(x,'localhost',8080,'/health',false,{}).code===200}],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'systemd ardıcıllığı: systemctl status (active/failed, enabled/disabled, exit status) → journalctl -u <unit> (səbəb) → düzəliş. 203/EXEC = icra faylı tapılmır; unit faylını dəyişəndən sonra daemon-reload etmədən restart köhnə faylı işlədir. "enable" reboot-dan sonra başlamağı, "start" isə indi başlamağı bildirir — ikisi də lazımdır (enable --now).',
  'systemd triage: systemctl status (active/failed, enabled/disabled, exit status) → journalctl -u <unit> (the reason) → fix. 203/EXEC = the executable is not found; after editing a unit file, a restart without daemon-reload still uses the old file. "enable" means start at boot, "start" means now — you need both (enable --now).',
  'status → journalctl -u → исправление. 203/EXEC = нет исполняемого файла; без daemon-reload restart использует старый юнит. enable — при загрузке, start — сейчас (enable --now).')}};

/* ================= dv7: Kubernetes app down after release ================= */
out.dv7=p=>{const g=lab(p),IP=p.sn+'.10',NP=p.np,REL='/home/sysadmin/releases/catalog-'+p.ver+'.md',CU='redis://cache.shop.svc.cluster.local:6379';
 const mk=o=>H2=>{const {X,h}=host(p,{docker:false});DV().k8s(X,{ip:IP});const RG='registry.corp.local/shop/catalog:';
  DV().img(X,RG+'1.8.7',{k:'api',name:'catalog',port:8080,mem:128,ver:'1.8.7'});DV().img(X,RG+p.ver,{k:'api',name:'catalog',port:8080,mem:128,ver:p.ver,need:o.crash?['CACHE_URL']:[]});
  h.write(REL,`# catalog ${p.ver}\n- image: ${RG}${p.ver}\n${o.crash?'- NEW required env: CACHE_URL='+CU+'\n':''}- strategy stays Recreate (DB migrations)\n`);
  const d=DV().dep(X,{ns:'shop',name:'catalog',image:o.tag?RG+'v'+p.ver:RG+p.ver,replicas:3,port:8080,hist:[{image:RG+'1.8.7',cause:'release 1.8.7',age:20*864e5}],cause:'release '+p.ver+' '+p.chg,lastAge:40*6e4,age:60*864e5});d.recreate=true;DV().settle(X,d);
  DV().ksvc(X,{ns:'shop',name:'catalog',type:'NodePort',port:80,tport:o.tp?80:8080,nport:NP,sel:o.sel?{app:'catalog-api'}:{app:'catalog'}});
  DV().dep(X,{ns:'shop',name:'cart',image:'registry.corp.local/shop/cart:3.0.2',replicas:2,port:8080});DV().img(X,'registry.corp.local/shop/cart:3.0.2',{k:'api',name:'cart',port:8080,ver:'3.0.2'});DV().ksvc(X,{ns:'shop',name:'cart',port:80,tport:8080})};
 const K=()=>X_().k8s;const dep=()=>K().deps['shop/catalog'];
 return {id:p.id,lv:2,t:L(p,`Kubernetes: catalog ${p.ver} relizindən sonra işləmir`,`Kubernetes: catalog down after release ${p.ver}`,`Kubernetes: catalog не работает после релиза ${p.ver}`),
 tag:'Kubernetes · kubectl · rollout · Service',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P1 · Kritik',p.who+' · '+p.dept,L(p,'2 saat','2 hours','2 часа'),'Platform › Kubernetes'),who:p.who+' · '+p.dept,
 story:L(p,`Bu günkü catalog ${p.ver} relizindən sonra məhsul kataloqu heç kimdə açılmır.`,`Since today's catalog ${p.ver} release the product catalog does not load for anyone.`,`После сегодняшнего релиза catalog ${p.ver} каталог не загружается ни у кого.`),
 note:L(p,`Klaster idarəsi: ${p.srv} (kubectl). Namespace: shop. Xidmət xaricə NodePort ${IP}:${NP} ilə açılır. Reliz ${p.ver} təsdiqlənib (${p.chg}) — köhnə versiyaya qayıtmaq relizi ləğv edir; reliz qeydləri: ${REL}. Replika sayı: 3. ${HP(p)}`,
  `Cluster admin: ${p.srv} (kubectl). Namespace: shop. The service is exposed as NodePort ${IP}:${NP}. Release ${p.ver} is approved (${p.chg}) — rolling back to the old version cancels the release; release notes: ${REL}. Replicas: 3. ${HP(p)}`,
  `Управление: ${p.srv} (kubectl). Namespace shop. NodePort ${IP}:${NP}. Релиз ${p.ver} утверждён (${p.chg}) — откат отменяет релиз; заметки: ${REL}. Реплик: 3. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'tag',rca:'tag',post:mk({tag:1}),fix:()=>dep().tpl.image==='registry.corp.local/shop/catalog:'+p.ver,hints:['kubectl get pods -n shop → catalog pod-ları ImagePullBackOff.','kubectl describe pod <pod> -n shop → "…catalog:v'+p.ver+': not found". Registry-də tag "v"-siz: '+p.ver+'. rollout undo relizi ləğv edər.',`kubectl set image deploy/catalog catalog=registry.corp.local/shop/catalog:${p.ver} -n shop → kubectl rollout status deploy/catalog -n shop`]},
  {k:'crash',rca:'crash',post:mk({crash:1}),fix:()=>dep().tpl.env.CACHE_URL===CU,hints:['kubectl get pods -n shop → CrashLoopBackOff.','kubectl logs deploy/catalog -n shop → "missing required environment variable CACHE_URL". cat '+REL,`kubectl set env deploy/catalog CACHE_URL=${CU} -n shop → kubectl rollout status deploy/catalog -n shop`]},
  {k:'sel',rca:'sel',post:mk({sel:1}),fix:()=>{const s=K().svcs['shop/catalog'];return s.sel.app==='catalog'&&Object.keys(s.sel).length===1},hints:['kubectl get pods -n shop → hamısı Running. kubectl get endpoints catalog -n shop → <none>.','kubectl describe svc catalog -n shop → Selector: app=catalog-api; pod-ların label-i app=catalog (kubectl get pods --show-labels).',`kubectl patch svc catalog -n shop -p '{"spec":{"selector":{"app":"catalog"}}}' → kubectl get ep catalog -n shop`]},
  {k:'tp',rca:'tp',post:mk({tp:1}),fix:()=>K().svcs['shop/catalog'].tport===8080,hints:[`Pod-lar Running, endpoints var, amma curl http://${IP}:${NP} → Connection refused.`,'kubectl describe svc catalog -n shop → TargetPort: 80/TCP; konteyner 8080-də dinləyir (kubectl describe pod).',`kubectl patch svc catalog -n shop -p '{"spec":{"ports":[{"port":80,"targetPort":8080}]}}'`]}],
 rca:[['tag',L(p,'Deployment-də imic tag-i səhvdir (ImagePullBackOff)','Wrong image tag in the Deployment (ImagePullBackOff)','Неверный тег образа')],['crash',L(p,'Yeni versiyanın tələb etdiyi env dəyişəni verilməyib (CrashLoopBackOff)','A required env variable of the new version is missing (CrashLoopBackOff)','Нет обязательной env-переменной')],
  ['sel',L(p,'Service selector pod label-lərinə uyğun deyil (endpoints yoxdur)','The Service selector does not match the pod labels (no endpoints)','Selector не совпадает с метками')],['tp',L(p,'Service targetPort konteyner portu deyil','The Service targetPort is not the container port','targetPort не равен порту контейнера')],
  ['node',L(p,'Worker node NotReady-dir','A worker node is NotReady','Нода NotReady')],['quota',L(p,'Namespace resurs kvotası dolub','The namespace resource quota is exhausted','Исчерпана квота')]],
 objs:[[L(p,`${p.u1}-dən kataloq açılır (NodePort ${NP} → 200)`,`The catalog opens from ${p.u1} (NodePort ${NP} → 200)`,`Каталог открывается с ${p.u1}`),()=>{const r=web('U1',IP,NP,'/');return r.code===200&&r.body.includes('"version":"'+p.ver+'"')}],
  [L(p,`3/3 pod hazırdır, hamısı ${p.ver}`,`3/3 pods ready, all on ${p.ver}`,`3/3 подов готовы, все ${p.ver}`),()=>{const P=DV().pods(X_(),'shop').filter(x=>x.d===dep());return dep().replicas===3&&P.length===3&&P.every(x=>x.ready&&x.r.tpl.image==='registry.corp.local/shop/catalog:'+p.ver)}],
  [L(p,'Service-in 3 endpoint-i var','The Service has 3 endpoints','У Service 3 endpoint'),()=>DV().endpoints(X_(),'shop','catalog').length===3],[L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Kubernetes ardıcıllığı: get pods (status) → describe pod (Events: pull/scheduling) → logs (tətbiq xətası) → get endpoints (Service pod-ları tapırmı?) → describe svc (selector, targetPort). Pod Running, endpoints <none> = selector; endpoints var, bağlantı rədd = targetPort. rollout undo sürətli xilasdır, amma təsdiqlənmiş relizi ləğv edir — əvvəl səbəbi tap.',
  'Kubernetes triage: get pods (status) → describe pod (Events: pull/scheduling) → logs (app error) → get endpoints (does the Service find pods?) → describe svc (selector, targetPort). Pods Running but endpoints <none> = selector; endpoints present but refused = targetPort. rollout undo is a quick escape but cancels an approved release — find the cause first.',
  'get pods → describe pod → logs → get endpoints → describe svc. Running + endpoints <none> = selector; refused = targetPort. rollout undo отменяет утверждённый релиз.')}};

/* ================= dv8: build — rolling update + scale (GitOps manifest) ================= */
out.dv8=p=>{const g=lab(p),RP='/home/sysadmin/platform',MF='k8s/orders.yaml',REL='/home/sysadmin/releases/orders-'+p.ver+'.md',RG='registry.corp.local/shop/orders:',OLD='2.0.3';
 const man=(img,rep,mem)=>`apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: orders\n  namespace: shop\nspec:\n  replicas: ${rep}\n  selector:\n    matchLabels:\n      app: orders\n  template:\n    metadata:\n      labels:\n        app: orders\n    spec:\n      containers:\n      - name: orders\n        image: ${img}\n        ports:\n        - containerPort: 8080\n        env:\n        - name: DB_HOST\n          value: "orders-db.shop.svc.cluster.local"\n        resources:\n          limits:\n            memory: ${mem}\n`;
 const mk=o=>H2=>{const {X,h}=host(p,{docker:false});DV().k8s(X,{ip:p.sn+'.10'});
  DV().img(X,RG+OLD,{k:'api',name:'orders',port:8080,mem:128,ver:OLD,need:['DB_HOST']});DV().img(X,RG+p.ver,{k:'api',name:'orders',port:8080,mem:o.mem?384:128,ver:p.ver,need:['DB_HOST'].concat(o.env?['ORDERS_QUEUE']:[])});
  DV().dep(X,{ns:'shop',name:'orders',image:RG+OLD,replicas:2,port:8080,env:{DB_HOST:'orders-db.shop.svc.cluster.local'},mem:256,cause:'release '+OLD,lastAge:30*864e5,age:120*864e5,hist:[{image:RG+'2.0.2',cause:'release 2.0.2',age:60*864e5}]});DV().img(X,RG+'2.0.2',{k:'api',name:'orders',port:8080,ver:'2.0.2'});
  DV().ksvc(X,{ns:'shop',name:'orders',port:80,tport:8080});
  DV().repo(h,RP,{remote:'git@git.corp.local:platform/manifests.git',commits:[{msg:'orders 2.0.3',files:{[MF]:man(RG+OLD,2,'256Mi'),'README.md':'# platform manifests\nThe files in k8s/ are the source of truth: change them here, apply, commit and push.\n'},age:30*864e5}]});
  h.write(REL,`# orders ${p.ver}\n- image: ${RG}${p.ver}\n${o.env?'- NEW required env: ORDERS_QUEUE=orders-v2\n':''}${o.mem?'- memory: needs at least 384Mi (limit 512Mi recommended)\n':''}- rolling update supported (no schema change)\n`);D('APP').cwd=RP;X.k8s.t1=X.k8s.deps['shop/orders'].at};
 const K=()=>X_().k8s;const dep=()=>K().deps['shop/orders'];const rd=()=>{try{return window.ANS.yaml(DV().gameH(D('APP')).read(RP+'/'+MF)||'')}catch(e){return null}};
 return {id:p.id,lv:3,t:L(p,`orders ${p.ver}: rolling update və 4 replika`,`orders ${p.ver}: rolling update to four replicas`,`orders ${p.ver}: rolling update и 4 реплики`),
 tag:'Kubernetes · rolling update · scale · GitOps',k:'net',focus:'APP',
 tk:tk(p.chg,L(p,'Dəyişiklik (Normal)','Change (Normal)','Изменение'),'P3 · Planlı',p.who+' · '+p.dept,L(p,'Bu gün','Today','Сегодня'),'Platform › Kubernetes'),who:p.who+' · '+p.dept,
 story:L(p,`orders xidmətinin ${p.ver} versiyasını shop namespace-inə çıxarmaq lazımdır: 4 replika, fasiləsiz (rolling update). Reliz qeydləri: ${REL}.`,`Roll out orders ${p.ver} in namespace shop: four replicas, no downtime (rolling update). Release notes: ${REL}.`,`Выкатить orders ${p.ver} в namespace shop: 4 реплики, без простоя. Заметки: ${REL}.`),
 note:L(p,`Manifest Git-dədir: ${RP}/${MF} — həqiqət mənbəyi odur (dəyiş → kubectl apply -f → commit → push). Deployment silinib yenidən yaradılmır (tarixçə qalmalıdır). Rollout izlənə bilən olmalıdır: change-cause-da versiya. Reliz qeydlərindəki tələbləri nəzərə al. ${HP(p)}`,
  `The manifest lives in Git: ${RP}/${MF} — it is the source of truth (edit → kubectl apply -f → commit → push). Do not delete and recreate the Deployment (history must stay). The rollout must be traceable: the version in change-cause. Follow the release notes. ${HP(p)}`,
  `Манифест в Git: ${RP}/${MF} (правка → kubectl apply -f → commit → push). Deployment не пересоздавать. change-cause с версией. Учесть заметки релиза. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'plain',rca:null,post:mk({}),hints:[`cat ${REL} → kubectl get deploy orders -n shop → cat ${MF}`,`vi ${MF}: image …:${p.ver}, replicas: 4 (metadata.annotations: kubernetes.io/change-cause: "orders ${p.ver}")`,`kubectl apply -f ${MF} → kubectl rollout status deploy/orders -n shop → kubectl annotate deploy/orders kubernetes.io/change-cause="orders ${p.ver}" --overwrite -n shop → git commit -am "orders ${p.ver}" → git push`]},
  {k:'env',rca:null,post:mk({env:1}),hints:[`cat ${REL} — yeni versiya yeni env tələb edir.`,`Manifestdə env: - name: ORDERS_QUEUE / value: "orders-v2", image …:${p.ver}, replicas: 4`,`kubectl apply -f ${MF} → rollout status → annotate change-cause → commit → push. Pod CrashLoopBackOff-dursa: kubectl logs`]},
  {k:'mem',rca:null,post:mk({mem:1}),hints:[`cat ${REL} — yaddaş tələbi dəyişib.`,`Manifestdə resources.limits.memory: 512Mi, image …:${p.ver}, replicas: 4`,'kubectl apply -f → rollout status (OOMKilled olarsa: kubectl describe pod) → annotate → commit → push']}],
 objs:[[L(p,`4/4 pod hazırdır, hamısı ${p.ver}`,`4/4 pods ready, all on ${p.ver}`,`4/4 подов готовы, все ${p.ver}`),()=>{const P=DV().pods(X_(),'shop').filter(x=>x.d===dep());return dep().replicas===4&&P.length===4&&P.every(x=>x.ready&&x.r.tpl.image===RG+p.ver)}],
  [L(p,'Service-in 4 endpoint-i var','The Service has 4 endpoints','У Service 4 endpoint'),()=>DV().endpoints(X_(),'shop','orders').length===4],
  [L(p,`Rollout izlənir: change-cause-da ${p.ver}, deployment yenidən yaradılmayıb`,`Traceable rollout: ${p.ver} in change-cause, Deployment not recreated`,`change-cause содержит ${p.ver}, Deployment не пересоздан`),()=>{const d=dep();if(!d||d.at!==K().t1)return false;const c=d.rs.reduce((a,b)=>b.rev>a.rev?b:a);return d.rs.length>=3&&String(c.cause||'').includes(p.ver)}],
  [L(p,'Manifest Git-də yenilənib və push olunub','The manifest is updated in Git and pushed','Манифест обновлён в Git и запушен'),()=>{const y=rd();const R=X_().git[RP];const tip=R.commits.find(c=>c.id===R.remoteIds[R.remoteIds.length-1]);const c=y&&y.spec&&y.spec.template.spec.containers[0];
   return !!c&&c.image===RG+p.ver&&+y.spec.replicas===4&&tip.tree[MF]===DV().gameH(D('APP')).read(RP+'/'+MF)}]],
 hints:[],
 learn:L(p,'Rolling update köhnə pod-ları yalnız yeniləri hazır olanda söndürür (maxSurge/maxUnavailable) — yeni versiya çökərsə köhnələr xidmət etməyə davam edir, rollout isə "ilişir". rollout status bunu göstərir. GitOps-da manifest həqiqət mənbəyidir: klasterə əl ilə edilən dəyişiklik Git-ə yazılmasa növbəti deploy onu geri qaytarar. change-cause rollout history-də kim nəyi niyə çıxardığını göstərir.',
  'A rolling update only stops old pods once new ones are ready (maxSurge/maxUnavailable) — if the new version crashes, the old pods keep serving and the rollout "hangs"; rollout status shows it. In GitOps the manifest is the source of truth: a change made only in the cluster is reverted by the next deploy. change-cause shows in rollout history who rolled out what and why.',
  'Rolling update гасит старые поды только когда новые готовы; если новая версия падает — rollout зависает (rollout status). В GitOps манифест — источник истины. change-cause виден в rollout history.')}};

/* ================= dv9: expired TLS certificate ================= */
out.dv9=p=>{const g=lab(p),IP=p.sn+'.10',CF='/etc/nginx/sites-enabled/'+p.dom+'.conf',LV='/etc/letsencrypt/live/'+p.dom,HK='/etc/letsencrypt/renewal-hooks/deploy/reload-nginx.sh',IMG='registry.corp.local/web/portal:4.0.1';
 const conf=crt=>`server {\n    listen 80;\n    server_name ${p.dom};\n    return 301 https://$host$request_uri;\n}\n\nserver {\n    listen 443 ssl;\n    server_name ${p.dom};\n    ssl_certificate ${crt}.crt_PLACE;\n    ssl_protocols TLSv1.2 TLSv1.3;\n\n    location / {\n        proxy_pass http://127.0.0.1:8080;\n        proxy_set_header Host $host;\n    }\n}\n`;
 const cfg=o=>conf('').replace(' .crt_PLACE;',' '+(o.old?'/etc/nginx/ssl/'+p.dom+'.crt':LV+'/fullchain.pem')+';\n    ssl_certificate_key '+(o.old?'/etc/nginx/ssl/'+p.dom+'.key':LV+'/privkey.pem')+';');
 const DAY=864e5,T=Date.now();
 const mk=o=>H2=>{const {X,h}=host(p,{names:[p.dom]});X.ngx={on:false,loaded:[]};DV().unit(X,'nginx',{kind:'nginx',desc:'A high performance web server and a reverse proxy server',en:true});
  DV().unit(X,'certbot.timer',{kind:'svc',desc:'Run certbot twice daily',en:!o.renew,on:!o.renew});h.write('/var/log/nginx/error.log','');
  const old={cn:p.dom,nb:T-92*DAY,na:T-2*DAY},nw={cn:p.dom,nb:T-20*DAY,na:T+70*DAY};
  DV().cert(h,LV+'/fullchain.pem',o.renew||o.hook?old:nw);DV().cert(h,LV+'/cert.pem',o.renew||o.hook?old:nw);h.write(LV+'/privkey.pem','-----BEGIN PRIVATE KEY-----\n(simulated key — never leaves this server)\n-----END PRIVATE KEY-----\n');
  if(o.old){DV().cert(h,'/etc/nginx/ssl/'+p.dom+'.crt',old);h.write('/etc/nginx/ssl/'+p.dom+'.key','-----BEGIN PRIVATE KEY-----\n(simulated)\n-----END PRIVATE KEY-----\n')}
  h.write('/etc/letsencrypt/renewal/'+p.dom+'.conf','# renew_before_expiry = 30 days\nversion = 2.9.0\ncert = '+LV+'/cert.pem\nfullchain = '+LV+'/fullchain.pem\nauthenticator = nginx\n');
  h.write(CF,cfg(o));DV().img(X,IMG,{k:'web',title:'Customer Portal',port:8080,ver:'4.0.1'},true);DV().newCtr(X,{name:'portal',image:IMG,ports:[{h:8080,c:8080}],restart:'unless-stopped',age:40*DAY});
  DV().uStart(h,'nginx',X.units.nginx);X.units.nginx.since=T-60*DAY;
  if(o.hook){DV().cert(h,LV+'/fullchain.pem',nw);DV().cert(h,LV+'/cert.pem',nw)}
  aged(X,60*24)};
 const served=()=>loc(p.dom,443,'/',true);
 return {id:p.id,lv:2,t:L(p,`${p.dom}: sertifikat xəbərdarlığı`,`${p.dom}: certificate warning`,`${p.dom}: предупреждение о сертификате`),
 tag:'TLS · nginx · certbot · openssl',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P1 · Kritik',p.who+' · '+p.dept,L(p,'2 saat','2 hours','2 часа'),'Platform › Web › TLS'),who:p.who+' · '+p.dept,
 story:L(p,`Müştərilər ${p.dom} saytında brauzerin təhlükəsizlik xəbərdarlığını (sertifikat) görürlər və sifarişdən imtina edirlər.`,`Customers see a browser security (certificate) warning on ${p.dom} and abandon their orders.`,`Клиенты видят предупреждение браузера о сертификате на ${p.dom} и уходят.`),
 note:L(p,`${p.srv} (${IP}): nginx 443 → portal konteyneri 127.0.0.1:8080. Sertifikat Let's Encrypt (certbot), fayllar ${LV}/. Yenilənmə avtomatik olmalıdır və yenilənən sertifikat nginx-ə özü tətbiq olunmalıdır. Serverdə yoxlama: curl -I https://${p.dom}. ${HP(p)}`,
  `${p.srv} (${IP}): nginx on 443 → portal container on 127.0.0.1:8080. Certificate from Let's Encrypt (certbot), files in ${LV}/. Renewal must be automatic and a renewed certificate must reach nginx by itself. Test on the server: curl -I https://${p.dom}. ${HP(p)}`,
  `${p.srv} (${IP}): nginx 443 → portal 127.0.0.1:8080. Let's Encrypt (certbot), файлы в ${LV}/. Продление автоматическое, новый сертификат должен сам попадать в nginx. Проверка: curl -I https://${p.dom}. ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'renew',rca:'renew',post:mk({renew:1}),fix:()=>X_().units['certbot.timer'].en&&X_().units['certbot.timer'].on,hints:[`curl -I https://${p.dom} → "certificate has expired". sudo certbot certificates → INVALID: EXPIRED.`,'systemctl status certbot.timer → inactive, disabled: avtomatik yenilənmə işləmir.','sudo certbot renew → sudo systemctl reload nginx → sudo systemctl enable --now certbot.timer']},
  {k:'path',rca:'path',post:mk({old:1}),fix:()=>{const s=(X_().ngx.loaded||[]).find(x=>x.ssl);return !!s&&s.cert===LV+'/fullchain.pem'},hints:[`curl -I https://${p.dom} → expired. sudo certbot certificates → VALID: 70 days?!`,`openssl s_client -connect localhost:443 → köhnə sertifikat. grep ssl_certificate ${CF} → /etc/nginx/ssl/… (əl ilə köçürülmüş köhnə surət).`,`sudo vi ${CF} → ssl_certificate ${LV}/fullchain.pem; ssl_certificate_key ${LV}/privkey.pem; → sudo nginx -t → sudo systemctl reload nginx`]},
  {k:'hook',rca:'hook',post:mk({hook:1}),fix:()=>/reload\s+nginx|nginx\s+-s\s+reload/.test(DV().gameH(D('APP')).read(HK)||''),hints:[`curl -I https://${p.dom} → expired, amma openssl x509 -in ${LV}/fullchain.pem -noout -dates → etibarlıdır.`,'nginx 60 gündür reload olunmayıb: köhnə sertifikat yaddaşdadır. certbot yeniləyib, amma nginx-ə xəbər verən hook yoxdur.',`sudo systemctl reload nginx → sudo vi ${HK} (#!/bin/sh + systemctl reload nginx)`]}],
 rca:[['renew',L(p,'Avtomatik yenilənmə (certbot.timer) söndürülüb — sertifikat bitib','Automatic renewal (certbot.timer) is off — the certificate expired','certbot.timer выключен — сертификат истёк')],['path',L(p,'nginx Let\'s Encrypt-ə yox, köhnə əl surətinə baxır','nginx uses an old manual copy, not the Let\'s Encrypt file','nginx смотрит на старую копию')],
  ['hook',L(p,'Sertifikat yenilənib, nginx reload olunmayıb (deploy hook yoxdur)','The certificate was renewed but nginx was not reloaded (no deploy hook)','Сертификат продлён, nginx не перезагружен')],['san',L(p,'Sertifikatda domen adı yoxdur (SAN)','The certificate lacks the domain name (SAN)','В сертификате нет имени')],['tls',L(p,'Köhnə TLS versiyası','An old TLS version','Старая версия TLS')]],
 objs:[[L(p,`https://${p.dom} etibarlı sertifikatla açılır`,`https://${p.dom} opens with a valid certificate`,`https://${p.dom} открывается с валидным сертификатом`),()=>{const r=served();return !r.tls&&r.code===200}],
  [L(p,'Təqdim olunan sertifikat ən azı 30 gün etibarlıdır','The served certificate is valid for at least 30 more days','Сертификат действует ещё ≥ 30 дней'),()=>{const r=served();return !!r.cert&&r.cert.na>Date.now()+30*DAY}],
  [L(p,`${p.u1}-dən HTTPS işləyir`,`HTTPS works from ${p.u1}`,`HTTPS работает с ${p.u1}`),()=>{const r=web('U1',IP,443,'/',true);return r.code===200&&!r.tls}],
  [L(p,'nginx konfiqurasiyası düzgündür və işləyir','nginx config is valid and nginx runs','Конфиг nginx валиден'),()=>!DV().ngTest(DV().gameH(D('APP'))).err&&X_().units.nginx.on],[L(p,'Kök səbəb aradan qaldırılıb (növbəti dəfə təkrarlanmayacaq)','Root cause removed (will not repeat)','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Sertifikat problemində iki şeyi ayır: diskdəki fayl (openssl x509 -in … -dates, certbot certificates) və nginx-in yaddaşda təqdim etdiyi (openssl s_client -connect, curl -v). Fərqlidirlərsə — nginx reload olunmayıb və ya başqa fayla baxır. Yenilənmə avtomatik (timer) və tam olmalıdır: deploy hook nginx-i reload etməsə, yeni sertifikat diskdə qalır.',
  'Separate the file on disk (openssl x509 -in … -dates, certbot certificates) from what nginx serves from memory (openssl s_client -connect, curl -v). If they differ, nginx was not reloaded or uses another file. Renewal must be automatic (timer) and complete: without a deploy hook that reloads nginx, the new certificate stays on disk.',
  'Отличайте файл на диске (openssl x509, certbot certificates) от того, что отдаёт nginx (s_client, curl -v). Продление — таймер + deploy hook с reload nginx.')}};

/* ================= dv10: DNS inside containers ================= */
out.dv10=p=>{const g=lab(p),IP=p.sn+'.10',CF='/opt/billing/compose.yaml',EV='/opt/billing/.env',IMG='registry.corp.local/billing/api:3.4.0',OLDNS=p.sn+'.99';
 const mk=o=>H2=>{const {X,h}=host(p,{daemon:'{\n  "log-driver": "json-file",\n  "log-opts": { "max-size": "50m" }'+(o.dns?',\n  "dns": ["'+OLDNS+'"]':'')+'\n}\n'});
  X.dns.good=p.dns;X.dns.ext['api.payments.example']='203.0.113.40';
  DV().img(X,'postgres:16-alpine',{k:'db',port:5432,need:['POSTGRES_PASSWORD'],mem:64},true);DV().img(X,IMG,{k:'api',name:'billing-api',port:8080,need:['DB_HOST','DB_PASSWORD'],host:['DB_HOST'],ext:['api.payments.example'],mem:128,ver:'3.4.0'},true);
  h.write(CF,'services:\n  db:\n    image: postgres:16-alpine\n    restart: unless-stopped\n    env_file: .env\n\n  api:\n    image: '+IMG+'\n    restart: unless-stopped\n    depends_on:\n      - db\n    env_file: .env\n    ports:\n      - "8080:8080"\n');
  h.write(EV,'DB_HOST='+(o.alias?'postgres':'db')+'\nDB_PASSWORD='+p.pw+'\nPOSTGRES_PASSWORD='+p.pw+'\nPAYMENT_GATEWAY=https://api.payments.example\n');
  h.write('/etc/resolv.conf','nameserver '+p.dns+'\nsearch corp.local\n');
  if(o.dns){X.daemon.snap='{"dns":["'+OLDNS+'"]}'}
  DV().compose(h,['-f',CF,'up','-d']);
  if(o.br){const c=DV().ctr(X,'billing-api-1');X.ctrs.splice(X.ctrs.indexOf(c),1);DV().run(h,['docker','run','-d','--name','billing-api-1','-p','8080:8080','--env-file',EV,'--restart','unless-stopped',IMG])}
  h.write('/home/sysadmin/.bash_history','cd /opt/billing\ndocker compose ps\ndocker rm -f billing-api-1\ndocker run -d --name billing-api-1 -p 8080:8080 --env-file .env --restart unless-stopped '+IMG+'\n');aged(X,18*60)};
 return {id:p.id,lv:2,t:L(p,'Billing API daim yenidən başlayır','The billing API keeps restarting','Billing API постоянно перезапускается'),
 tag:'Docker · networks · DNS · daemon.json',k:'net',focus:'APP',
 tk:tk(p.tk,L(p,'Insident','Incident','Инцидент'),'P1 · Kritik',p.who+' · '+p.dept,L(p,'2 saat','2 hours','2 часа'),'Platform › Containers'),who:p.who+' · '+p.dept,
 story:L(p,`Dünən bir mühəndis ${p.srv} (${IP}) üzərində işləyəndən sonra billing API daim yenidən başlayır, ödənişlər keçmir.`,`Since an engineer worked on ${p.srv} (${IP}) yesterday, the billing API keeps restarting and payments fail.`,`После вчерашних работ на ${p.srv} (${IP}) billing API постоянно перезапускается, платежи не проходят.`),
 note:L(p,`Layihə: /opt/billing (compose.yaml, .env) — konteynerlər yalnız compose ilə. API DB-yə "db" adı ilə, ödəniş şlüzünə api.payments.example ilə qoşulur. Korporativ DNS: ${p.dns} (${OLDNS} köhnə, söndürülüb). ${HP(p)}`,
  `Project: /opt/billing (compose.yaml, .env) — containers via compose only. The API reaches the DB as "db" and the payment gateway as api.payments.example. Corporate DNS: ${p.dns} (${OLDNS} is old and decommissioned). ${HP(p)}`,
  `Проект /opt/billing — только compose. API ходит к БД как "db" и к шлюзу api.payments.example. DNS: ${p.dns} (${OLDNS} выведен). ${HP(p)}`),
 devs:g.devs,links:g.links,setup:g.setup,
 vars:[{k:'br',rca:'br',post:mk({br:1}),fix:()=>{const c=ctr('billing-api-1');return !!c&&(c.nets||[]).includes('billing_default')},hints:['docker logs billing-api-1 → "getaddrinfo ENOTFOUND db".',`docker inspect billing-api-1 --format '{{json .NetworkSettings.Networks}}' → yalnız "bridge". history → konteyner əl ilə docker run ilə yaradılıb. Default bridge-də ad həlli yoxdur.`,'docker rm -f billing-api-1 → cd /opt/billing → docker compose up -d']},
  {k:'dns',rca:'dns',post:mk({dns:1}),fix:()=>DV().dnsOk(X_()),hints:['docker logs billing-api-1 → "getaddrinfo EAI_AGAIN api.payments.example" (db tapılır).','docker exec billing-api-1 cat /etc/resolv.conf → ExtServers: köhnə '+OLDNS+'. cat /etc/docker/daemon.json',`sudo vi /etc/docker/daemon.json → "dns": ["${p.dns}"] (və ya sətri sil) → sudo systemctl restart docker`]},
  {k:'alias',rca:'alias',post:mk({alias:1}),fix:()=>(ctr('billing-api-1')||{env:{}}).env.DB_HOST==='db',hints:['docker logs billing-api-1 → "getaddrinfo ENOTFOUND postgres".','cat /opt/billing/.env → DB_HOST=postgres, compose-da servisin adı isə "db". docker restart env-i dəyişmir.','.env: DB_HOST=db → docker compose up -d (konteyner yenidən yaradılır)']}],
 rca:[['br',L(p,'Konteyner default bridge-də yaradılıb — servis adları həll olunmur','The container was created on the default bridge — service names do not resolve','Контейнер в default bridge — имена не резолвятся')],['dns',L(p,'daemon.json köhnə DNS serverinə baxır','daemon.json points to an old DNS server','daemon.json указывает на старый DNS')],
  ['alias',L(p,'DB_HOST mövcud olmayan servis adına baxır','DB_HOST points to a service name that does not exist','DB_HOST указывает на несуществующий сервис')],['db',L(p,'DB konteyneri dayanıb','The DB container is down','Контейнер БД упал')],['gw',L(p,'Ödəniş şlüzü işləmir','The payment gateway is down','Платёжный шлюз недоступен')]],
 objs:[[L(p,`${p.u1}-dən /healthz → 200`,`/healthz → 200 from ${p.u1}`,`/healthz → 200 с ${p.u1}`),()=>web('U1',IP,8080,'/healthz').code===200],
  [L(p,'billing-api-1 layihə şəbəkəsindədir və restart: unless-stopped','billing-api-1 is on the project network with restart: unless-stopped','billing-api-1 в сети проекта, restart unless-stopped'),()=>{const c=ctr('billing-api-1');return !!c&&c.st==='running'&&(c.nets||[]).includes('billing_default')&&c.restart==='unless-stopped'&&up('billing-db-1')}],
  [L(p,'Kök səbəb aradan qaldırılıb','Root cause removed','Первопричина устранена'),()=>H.fix()]],
 hints:[],
 learn:L(p,'Docker-də ad həlli şəbəkədən asılıdır: compose layihə şəbəkəsində (user-defined) servis adları (db) daxili DNS (127.0.0.11) ilə həll olunur, default bridge-də isə yox. Xarici adlar host-un və ya daemon.json-dakı "dns" serverləri ilə həll olunur — daemon.json dəyişikliyi docker restart-dan sonra tətbiq olunur. ENOTFOUND = ad yoxdur, EAI_AGAIN = DNS server cavab vermir.',
  'Name resolution in Docker depends on the network: on the compose project (user-defined) network service names (db) resolve through the embedded DNS (127.0.0.11); on the default bridge they do not. External names use the host\'s or daemon.json "dns" servers — a daemon.json change applies after a docker restart. ENOTFOUND = no such name, EAI_AGAIN = the DNS server does not answer.',
  'В сети compose имена сервисов резолвятся встроенным DNS (127.0.0.11), в default bridge — нет. Внешние имена — через DNS хоста или daemon.json (после restart docker). ENOTFOUND — нет имени, EAI_AGAIN — DNS не отвечает.')}};

return out};
})();
