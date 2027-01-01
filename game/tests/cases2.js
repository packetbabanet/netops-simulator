/* NetOps self-test cases, part 2: families not covered by cases.js.
   X1N[fam](p, seed) -> { variantKey | '_': { ref: SOL, alt: [SOL], bad: { name: SOL } } }
   SOL = list of steps: [device, [commands]] | { fn: (N, ctx) => void } | { py: 'python source' } */
(function () {
const A = ['en', 'conf t'], Z = ['end', 'wr'];
const dep = id => ({ fn: N => N.deploy(id) });
const PY = {
py1: `import re
def failed_by_ip(lines):
    c = {}
    for l in lines:
        m = re.search(r'Failed password for (?:invalid user )?\\S+ from (\\d+\\.\\d+\\.\\d+\\.\\d+)', l)
        if m:
            c[m.group(1)] = c.get(m.group(1), 0) + 1
    return c
def top_ip(lines):
    c = failed_by_ip(lines)
    return max(c, key=c.get)
`,
py2: `import ipaddress
def usable_hosts(cidr):
    n = ipaddress.ip_network(cidr, strict=False)
    return n.num_addresses if n.prefixlen >= 31 else n.num_addresses - 2
def gateway(cidr):
    return str(next(ipaddress.ip_network(cidr, strict=False).hosts()))
def same_subnet(a, b, cidr):
    n = ipaddress.ip_network(cidr, strict=False)
    return ipaddress.ip_address(a) in n and ipaddress.ip_address(b) in n
`,
py3: `import re
def parse(text):
    o = []
    for l in text.splitlines()[1:]:
        m = re.match(r'(\\S+)\\s+(\\S+)\\s+\\S+\\s+\\S+\\s+(administratively down|up|down)\\s+(up|down)', l)
        if m:
            o.append({'name': m.group(1), 'ip': m.group(2), 'status': m.group(3), 'protocol': m.group(4)})
    return o
def faults(text):
    return [r['name'] for r in parse(text) if r['status'] == 'up' and r['protocol'] == 'down']
`,
py4: `import csv, io
def per_site(t):
    o = {}
    for x in csv.DictReader(io.StringIO(t)):
        o[x['site']] = o.get(x['site'], 0) + 1
    return o
def eol_by(t, y):
    return sorted(x['hostname'] for x in csv.DictReader(io.StringIO(t)) if int(x['eol_year']) <= y)
`,
py5: `import json
from datetime import datetime
SLA = {"critical": 30, "major": 120, "minor": 480}
def breaches(t, now, sla=SLA):
    n = datetime.fromisoformat(now)
    o = []
    for a in json.loads(t)['alerts']:
        if a['state'] != 'open':
            continue
        if (n - datetime.fromisoformat(a['opened'])).total_seconds() / 60 > sla[a['severity']]:
            o.append(a['id'])
    return sorted(o)
`,
py6: `import ipaddress
def shadowed(rules):
    o = []
    for i, (rid, act, src, port) in enumerate(rules):
        n = ipaddress.ip_network(src)
        for (_, _, s2, p2) in rules[:i]:
            if n.subnet_of(ipaddress.ip_network(s2)) and (p2 is None or p2 == port):
                o.append(rid)
                break
    return o
`,
py7: `def blocks(t):
    o = {}
    cur = None
    for l in t.splitlines():
        if l.startswith('interface '):
            cur = l.split(None, 1)[1]
            o[cur] = []
        elif l.startswith(' ') and cur:
            o[cur].append(l)
        else:
            cur = None
    return o
def drift(a, b):
    A, B = blocks(a), blocks(b)
    return sorted(n for n in set(A) | set(B) if A.get(n) != B.get(n))
`};
/* plausible-but-wrong Python: each must fail at least one test */
const PYBAD = {
  py1: PY.py1.replace('(?:invalid user )?', ''),
  py2: PY.py2.replace('if n.prefixlen >= 31 else n.num_addresses - 2', 'if False else n.num_addresses - 2'),
  py3: PY.py3.replace('administratively down|up|down', 'up|down'),
  py4: PY.py4.replace("int(x['eol_year']) <= y", "x['eol_year'] <= str(y)"),
  py5: PY.py5.replace('/ 60 > sla', '/ 60 >= sla'),
  py6: PY.py6.replace('(p2 is None or p2 == port)', '(p2 == port)'),
  py7: PY.py7.replace('set(A) | set(B)', 'set(A) & set(B)')
};
const X = window.X1N = {};
Object.keys(PY).forEach(f => { X[f] = () => ({ _: { ref: [{ py: PY[f] }], bad: { nearMiss: [{ py: PYBAD[f] }] } } }); });

/* DV3 au1: reference automation script and near misses (run through the real Pyodide worker and the IOS simulator) */
const AU = (p, o) => `import re
NTP = "${p.ntp}"
BANNER = "${p.ban}"
async def main(inventory, connect):
    changed, skipped = [], []
    for it in inventory:
        if it["role"] != "access":
            continue
        if ${o.skip || 'it["status"] != "active"'}:
            skipped.append(it["hostname"])
            continue
        dev = connect(it["hostname"])
        run = await dev.send("show running-config")
        servers = re.findall(r"^ntp server (\\S+)", run, re.M)
        m = re.search(r"^banner motd \\^C(.*?)\\^C", run, re.M | re.S)
        cmds = [${o.keepOld ? '' : 'f"no ntp server {s}" for s in servers if s != NTP'}]
        if ${o.always ? 'True' : 'NTP not in servers'}:
            cmds.append(f"ntp server {NTP}")
        if ${o.always ? 'True' : 'not m or m.group(1) != BANNER'}:
            cmds.append(f"banner motd ^{BANNER}^")
        if cmds:
            await dev.send("configure terminal")
            for c in cmds:
                await dev.send(c)
            await dev.send("end")
            ${o.noSave ? 'pass' : 'await dev.send("write memory")'}
            changed.append(it["hostname"])
    return ${o.print ? 'print({"changed": changed, "skipped": skipped})' : '{"changed": changed, "skipped": skipped}'}
`;
X.au1 = p => ({ _: { ref: [{ pylab: AU(p, {}) }], bad: {
  notIdempotent: [{ pylab: AU(p, { always: 1 }) }], maintTouched: [{ pylab: AU(p, { skip: 'it["status"] == "retired"' }) }], oldNtpKept: [{ pylab: AU(p, { keepOld: 1 }) }],
  notSaved: [{ pylab: AU(p, { noSave: 1 }) }], printedNotReturned: [{ pylab: AU(p, { print: 1 }) }], starterOnly: [{ fn: () => {} }] } } });
X.h1 = p => {
  const ps = ['switchport port-security', 'switchport port-security maximum ' + p.pmax, 'switchport port-security mac-address sticky', 'switchport port-security violation ' + p.pviol];
  return { _: { ref: [['SW', A.concat(['interface range fa0/1 - 3'], ps, ['spanning-tree bpduguard enable'], Z)]],
    bad: { noBpduGuard: [['SW', A.concat(['interface range fa0/1 - 3'], ps, Z)]], restrictMode: [['SW', A.concat(['interface range fa0/1 - 3'], ps.slice(0, 3), ['switchport port-security violation ' + (p.pviol === 'shutdown' ? 'protect' : 'shutdown'), 'spanning-tree bpduguard enable'], Z)]] } } };
};
X.f3 = p => {
  const S = p.pub + '.10', HK = p.hk + '.66', V = p.vn + '.20';
  const ok = ['no access-list 120', `access-list 120 deny ip host ${HK} any`, `access-list 120 permit tcp any host ${S} eq ${p.port}`, `access-list 120 permit tcp host ${V} host ${S} eq 22`];
  return { _: { ref: [['FW', A.concat(ok, Z)]],
    bad: { denyAppended: [['FW', A.concat([`access-list 120 deny ip host ${HK} any`], Z)]],
      sshAny: [['FW', A.concat(['no access-list 120', `access-list 120 deny ip host ${HK} any`, `access-list 120 permit tcp any host ${S} eq ${p.port}`, `access-list 120 permit tcp any host ${S} eq 22`], Z)]] } } };
};
X.wn1 = () => ({ _: { ref: [['WEB', ['Set-Service -Name W3SVC -StartupType Automatic', 'Start-Service W3SVC']]],
  bad: { startOnly: [['WEB', ['Set-Service -Name W3SVC -StartupType Manual', 'Start-Service W3SVC']]] } } }); /* running, but not Automatic: fails again after a reboot */
X.wn2 = p => {
  const ip = `New-NetIPAddress -InterfaceAlias Ethernet -IPAddress ${p.sn}.${p.host} -PrefixLength 24 -DefaultGateway ${p.sn}.1`;
  return { _: { ref: [['FS', [ip, `Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses ${p.dns}`]]], bad: { noDns: [['FS', [ip]]] } } };
};
X.wn3 = p => {
  const grp = [`Remove-LocalGroupMember -Group Administrators -Member "${p.leaver}"`, `Remove-LocalGroupMember -Group "Remote Desktop Users" -Member "${p.leaver}"`];
  return { _: { ref: [['APP', [`Disable-LocalUser -Name "${p.leaver}"`, 'Disable-LocalUser -Name Guest'].concat(grp)]],
    bad: { deleted: [['APP', [`Remove-LocalUser -Name "${p.leaver}"`, 'Disable-LocalUser -Name Guest']]], guestLeft: [['APP', [`Disable-LocalUser -Name "${p.leaver}"`].concat(grp)]] } } };
};
X.wn4 = p => {
  const base = ['Set-Service -Name LanmanServer -StartupType Automatic', 'Start-Service LanmanServer', `Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses ${p.dns}`, 'Disable-NetFirewallRule -DisplayName "Block SMB (GPO legacy)"'];
  return { _: { ref: [['FS', base.concat([`New-NetFirewallRule -DisplayName "Block SMB guest" -Direction Inbound -Action Block -Protocol TCP -LocalPort 445 -RemoteAddress ${p.g}.0/24`])]],
    bad: { smbOpenToGuests: [['FS', base]] } } };
};
X.lx3 = () => {
  const rm = 'rm /var/log/remote/archive-2026-11.tar';
  return { _: { ref: [['LOG', [rm, 'systemctl start rsyslog', 'systemctl enable rsyslog']]], bad: { notEnabled: [['LOG', [rm, 'systemctl start rsyslog']]] } } };
};
X.lx4 = () => {
  const a = ['rm /var/log/nginx/access.log.1', 'systemctl start nginx', 'systemctl enable nginx'];
  return { _: { ref: [['WEB', a.concat(['iptables -D INPUT 1', 'netfilter-persistent save'])]],
    bad: { notSaved: [['WEB', a.concat(['iptables -D INPUT 1'])]], flushAll: [['WEB', a.concat(['iptables -P INPUT ACCEPT', 'iptables -F', 'netfilter-persistent save'])]] } } };
};
X.se1 = p => ({ _: { ref: [['RDS', [`New-NetFirewallRule -DisplayName "IR block ${p.hk}" -Direction Inbound -Action Block -RemoteAddress ${p.hk}`, `Disable-LocalUser -Name "${p.victim}"`]]],
  bad: { blockEveryone: [['RDS', ['New-NetFirewallRule -DisplayName "IR block all" -Direction Inbound -Action Block -Protocol TCP -LocalPort 3389', `Disable-LocalUser -Name "${p.victim}"`]]],
    accountOnly: [['RDS', [`Disable-LocalUser -Name "${p.victim}"`]]] } } });
X.se2 = p => {
  const t = [`Unregister-ScheduledTask -TaskName "${p.task}" -Confirm:$false`, `Remove-LocalUser -Name "${p.bd}"`, `Stop-Service ${p.svcn}`];
  return { _: { ref: [['SRV', t.concat([`Set-Service -Name ${p.svcn} -StartupType Disabled`])]],
    bad: { stopOnly: [['SRV', t]], backupDeleted: [['SRV', t.concat([`Set-Service -Name ${p.svcn} -StartupType Disabled`, 'Remove-LocalUser -Name "svc_backup"'])]] } } };
};
X.nk1 = p => ({ _: { ref: [['BR', A.concat([`ip route ${p.sn}.0 255.255.255.0 ${p.w}.2`], Z)]],
  bad: { notSaved: [['BR', A.concat([`ip route ${p.sn}.0 255.255.255.0 ${p.w}.2`, 'end'])]] } } });
X.nk2 = () => ({ _: { ref: [['BR', A.concat(['router ospf 1', 'no passive-interface g0/1'], Z)]],
  bad: { allActive: [['BR', A.concat(['router ospf 1', 'no passive-interface default'], Z)]] } } });
X.w1 = p => ({ _: { ref: [{ fn: N => { const c = N.dev('WAF').ac; c.mode = 'block'; c.rules[p.ak] = true; c.rules.bot = true; } }, dep('WAF')],
  bad: { detectOnly: [{ fn: N => { const c = N.dev('WAF').ac; c.rules[p.ak] = true; } }, dep('WAF')], notDeployed: [{ fn: N => { const c = N.dev('WAF').ac; c.mode = 'block'; c.rules[p.ak] = true; } }] } } });
X.w2 = p => ({ _: { ref: [{ fn: N => { const c = N.dev('WAF').ac; c.exc = (c.exc || []).concat([{ rule: 'xss', path: p.edp }]); c.rate = { on: true, path: '/login', limit: 20 }; } }, dep('WAF')],
  bad: { xssOff: [{ fn: N => { const c = N.dev('WAF').ac; c.rules.xss = false; c.rate = { on: true, path: '/login', limit: 20 }; } }, dep('WAF')],
    excEverywhere: [{ fn: N => { const c = N.dev('WAF').ac; c.exc = [{ rule: 'xss', path: '/' }]; c.rate = { on: true, path: '/login', limit: 20 }; } }, dep('WAF')] } } });
/* NAC: the correct rule base is the n1 "order" variant without its injected first rule */
const nacBase = (N, seed) => { const i = N.gen('n1', seed, 0); N.load(i, 0); return JSON.parse(JSON.stringify(N.dev('NAC').ac.rules.slice(1))); };
const nacFix = (def, mut) => ({ fn: (N, c) => { const b = nacBase(N, c.seed); N.load(c.i, c.vi); const r = { rules: b, def }; if (mut) mut(r); N.dev('NAC').ac = r; N.deploy('NAC'); } });
const nacCase = () => ({ ref: [nacFix('DENY')], bad: { defaultCorp: [nacFix('CORP')], allowAllKept: [nacFix('DENY', r => r.rules.push({ n: 'Allow-All', m: 'any', g: 'any', pr: 'any', ps: 'any', res: 'CORP' }))] } });
/* other valid commands for the QA-fixed tickets (2027-01-01 review) */
X.l1 = p => { const APP = p.dbn + '.10', fw = [`iptables -A INPUT -s ${APP} -p tcp --dport ${p.dbp} -j ACCEPT`, `iptables -A INPUT -p tcp --dport ${p.dbp} -j DROP`, 'netfilter-persistent save'];
  return { _: { alt: [[['DB', [`systemctl mask --now ${p.ins}`].concat(fw)]]], bad: { maskOnly: [['DB', [`systemctl mask ${p.ins}`].concat(fw)]] } } }; };
X.lx2 = p => { const base = [`useradd -m -G ${p.grp} ${p.newu}`, `usermod -L ${p.oldu}`, `gpasswd -d ${p.oldu} sudo`];
  return { _: { alt: [[['SRV', base.concat([`usermod --expiredate 1 ${p.oldu}`])]], [['SRV', base.concat([`chage -E 2026-12-31 ${p.oldu}`])]]],
    bad: { futureExpiry: [['SRV', base.concat([`chage -E 2099-12-31 ${p.oldu}`])]], badGroup: [['SRV', [`useradd -m -G nosuchgrp ${p.newu}`, `usermod -L ${p.oldu}`, `usermod -s /sbin/nologin ${p.oldu}`, `gpasswd -d ${p.oldu} sudo`]]] } } }; };
X.se3 = p => { const base = [`iptables -A INPUT -s ${p.hk} -j DROP`, 'netfilter-persistent save', `usermod -L ${p.acct}`, `gpasswd -d ${p.acct} sudo`];
  const K = `/home/${p.acct}/.ssh/authorized_keys`;
  const sol = x => [['SRV', base.concat([`killall -u ${p.acct}`, x])]];
  return { _: { alt: [sol(`rm ${K}`), sol(`sed -i '/kali/d' ${K}`), sol(`echo x > ${K}`)], bad: { sedOther: sol(`sed -i '/build01/d' ${K}`) } } }; };
X.n1 = () => ({ order: nacCase(), mab: nacCase(), phone: nacCase() });
X.n2 = () => ({ _: nacCase() });
})();
