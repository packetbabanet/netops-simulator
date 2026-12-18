/* NetOps Cert Lab: RHEL 9 simulator, part 2 (disks, partitions, file systems, LVM, swap, mounts, fstab). Sizes are MiB. */
(function () {
'use strict';
const R = window.RHEL, C = R.C, E = R.E, opts = R.opts, pad = R.pad, lpad = R.lpad;

/* ---------- devices ---------- */
// canonical device name: /dev/vg/lv and /dev/mapper/vg-lv are the same LV
R.canon = (n, d) => {
  if (!d) return d;
  if (/^UUID=/.test(d)) { const u = d.slice(5).replace(/"/g, ''); const k = Object.keys(n.blk).find(x => n.blk[x].uuid === u); return k || null; }
  if (/^LABEL=/.test(d)) { const l = d.slice(6).replace(/"/g, ''); return Object.keys(n.blk).find(x => n.blk[x].label === l) || null; }
  let m = d.match(/^\/dev\/mapper\/([\w.+]+?)-([\w.+]+)$/); if (m) return '/dev/mapper/' + m[1].replace(/--/g, '-') + '-' + m[2];
  m = d.match(/^\/dev\/([\w.+]+)\/([\w.+]+)$/); if (m && n.vgs[m[1]]) return '/dev/mapper/' + m[1] + '-' + m[2];
  return d;
};
R.lvKey = (n, d) => { const c = R.canon(n, d); const m = c && c.match(/^\/dev\/mapper\/(.+?)-(.+)$/); return m && n.lvs[m[1] + '/' + m[2]] ? m[1] + '/' + m[2] : null; };
R.devSize = (n, d) => {
  d = R.canon(n, d); if (!d) return null;
  let m = d.match(/^\/dev\/(vd[a-z])$/); if (m) return n.disks[m[1]] ? n.disks[m[1]].size : null;
  m = d.match(/^\/dev\/(vd[a-z])(\d+)$/); if (m) { const dk = n.disks[m[1]]; const p = dk && dk.parts.find(x => x.n === +m[2]); return p ? p.end - p.start : null; }
  const k = R.lvKey(n, d); if (k) return n.lvs[k].le * n.vgs[k.split('/')[0]].pe;
  return null;
};
R.devExists = (n, d) => R.devSize(n, d) != null;
R.partOf = (n, d) => { const m = d.match(/^\/dev\/(vd[a-z])(\d+)$/); return m && n.disks[m[1]] ? n.disks[m[1]].parts.find(x => x.n === +m[2]) : null; };
const inUse = (n, d) => n.mounts.some(m => R.canon(n, m.dev) === d) || n.swaps.includes(d) || (n.pvs[d] && n.pvs[d].vg);

/* ---------- lsblk / blkid ---------- */
C.lsblk = (n, a) => {
  const [o] = opts(a); const fsCol = o.f;
  const mp = d => { const m = n.mounts.find(x => R.canon(n, x.dev) === d); return m ? m.dir : n.swaps.includes(d) ? '[SWAP]' : ''; };
  const sz = s => s >= 1024 ? (s / 1024).toFixed(s % 1024 ? 1 : 0) + 'G' : s + 'M';
  let out = fsCol ? 'NAME          FSTYPE      FSVER    LABEL UUID                                 FSAVAIL FSUSE% MOUNTPOINTS\n' : 'NAME          MAJ:MIN RM  SIZE RO TYPE MOUNTPOINTS\n';
  const row = (pre, name, d, size, type) => { const b = n.blk[d] || {}; return fsCol ? pad(pre + name, 14) + pad(b.fs || '', 12) + pad(b.fs === 'xfs' ? '1.0' : b.fs === 'LVM2_member' ? 'LVM2 001' : b.fs ? '1' : '', 9) + pad(b.label || '', 6) + pad(b.uuid || '', 37) + '\n' : pad(pre + name, 14) + pad('252:0', 8) + ' 0 ' + lpad(sz(size), 5) + '  0 ' + pad(type, 5) + mp(d) + '\n'; };
  const lvsOn = d => Object.keys(n.lvs).filter(k => n.vgs[k.split('/')[0]].pvs.includes(d));
  for (const dk of Object.keys(n.disks).sort()) { const D = n.disks[dk]; out += row('', dk, '/dev/' + dk, D.size, 'disk');
    D.parts.forEach((p, i) => { const pd = '/dev/' + dk + p.n; const last = i === D.parts.length - 1; out += row(last ? '└─' : '├─', dk + p.n, pd, p.end - p.start, 'part');
      lvsOn(pd).forEach((k, j, arr) => { const nm = k.replace('/', '-'); out += row((last ? '  ' : '│ ') + (j === arr.length - 1 ? '└─' : '├─'), nm, '/dev/mapper/' + nm, R.devSize(n, '/dev/mapper/' + nm), 'lvm'); }); }); }
  return out;
};
C.blkid = (n, a) => { const want = a.filter(x => !x.startsWith('-')).map(d => R.canon(n, d)); let out = '';
  for (const [d, b] of Object.entries(n.blk)) { if (want.length && !want.includes(d)) continue; if (!R.devExists(n, d)) continue;
    out += d + ': ' + (b.label ? 'LABEL="' + b.label + '" ' : '') + 'UUID="' + b.uuid + '" ' + (b.fs === 'xfs' ? 'BLOCK_SIZE="512" ' : '') + 'TYPE="' + b.fs + '"' + (R.partOf(n, d) ? ' PARTUUID="' + b.uuid.slice(0, 8) + '-0' + d.slice(-1) + '"' : '') + '\n'; }
  return { out, code: out ? 0 : 2 }; };

/* ---------- partitioning: fdisk (interactive), parted (scripted), gdisk-like via parted ---------- */
const SEC = 2048; // sectors per MiB
const typeName = t => ({ 83: 'Linux', 82: 'Linux swap / Solaris', '8e': 'Linux LVM', 5: 'Extended' }[t] || 'Linux');
const gptName = t => ({ 83: 'Linux filesystem', 82: 'Linux swap', '8e': 'Linux LVM' }[t] || 'Linux filesystem');
const freeStart = D => { let s = 1; for (const p of D.parts.slice().sort((x, y) => x.start - y.start)) if (p.start - s >= 1 || p.start > s) { if (p.start > s) return s; s = p.end; } else s = Math.max(s, p.end); return s; };
const parseSize = (v, unit = 'M') => { const m = String(v).trim().match(/^\+?(\d+(?:\.\d+)?)\s*([KMGT]?)(i?B)?$/i); if (!m) return null; const u = (m[2] || unit).toUpperCase(); return Math.round(+m[1] * { K: 1 / 1024, M: 1, G: 1024, T: 1048576 }[u]); };
R.parseSize = parseSize;
function fdiskPrint(n, dk) { const D = n.disks[dk]; let o = 'Disk /dev/' + dk + ': ' + (D.size / 1024).toFixed(0) + ' GiB, ' + D.size * 1048576 + ' bytes, ' + D.size * SEC + ' sectors\nUnits: sectors of 1 * 512 = 512 bytes\nDisklabel type: ' + (D.label || 'dos') + '\n';
  if (D.parts.length) o += '\nDevice     ' + (D.label === 'gpt' ? 'Start      End  Sectors  Size Type' : 'Boot Start      End  Sectors  Size Id Type') + '\n' + D.parts.map(p => pad('/dev/' + dk + p.n, 11) + (D.label === 'gpt' ? '' : '     ') + lpad(p.start * SEC, 5) + ' ' + lpad(p.end * SEC - 1, 8) + ' ' + lpad((p.end - p.start) * SEC, 8) + ' ' + lpad((p.end - p.start) + 'M', 5) + ' ' + (D.label === 'gpt' ? gptName(p.type) : p.type + ' ' + typeName(p.type))).join('\n') + '\n';
  return o; }
C.fdisk = (n, a, s, io) => {
  const r = R.needRoot(n, 'fdisk: cannot open ' + (a[0] || '') + ': Permission denied'); if (r) return r;
  const [o, f] = opts(a); const dk = (f[0] || '').replace('/dev/', '');
  if (o.l) return Object.keys(n.disks).map(k => fdiskPrint(n, k)).join('\n');
  if (!n.disks[dk]) return E('fdisk: cannot open ' + (f[0] || '') + ': No such file or directory');
  const D = R.clone(n.disks[dk]); let out = '\nWelcome to fdisk (util-linux 2.37.4).\nChanges will remain in memory only, until you decide to write them.\nBe careful before using the write command.\n\n';
  if (!D.label) { D.label = 'dos'; out += 'Device does not contain a recognized partition table.\nCreated a new DOS disklabel with disk identifier 0x' + Math.floor(Math.random() * 1e8).toString(16) + '.\n\n'; }
  const ask = (prompt, cb) => { n.pending = { prompt, cb }; };
  const main = () => ask('Command (m for help): ', x => {
    x = x.trim();
    if (x === 'm') { main(); return 'Help:\n  d   delete a partition\n  l   list known partition types\n  n   add a new partition\n  p   print the partition table\n  t   change a partition type\n  g   create a new empty GPT partition table\n  o   create a new empty DOS partition table\n  w   write table to disk and exit\n  q   quit without saving changes\n'; }
    if (x === 'p') { main(); return fdiskPrint({ disks: { [dk]: D } }, dk); }
    if (x === 'q') return '';
    if (x === 'g' || x === 'o') { D.label = x === 'g' ? 'gpt' : 'dos'; D.parts = []; main(); return 'Created a new ' + (x === 'g' ? 'GPT' : 'DOS') + ' disklabel.\n'; }
    if (x === 'l' || x === 'L') { main(); return ' 83  Linux\n 82  Linux swap / Solaris\n 8e  Linux LVM\n  5  Extended\n(GPT aliases: linux, swap, lvm)\n'; }
    if (x === 'w') { const was = n.disks[dk]; const busy = was.parts.some(p => inUse(n, '/dev/' + dk + p.n));
      n.disks[dk] = D; for (const p of D.parts) { const pd = '/dev/' + dk + p.n; const old = was.parts.find(q => q.n === p.n); if (!old || old.start !== p.start) delete n.blk[pd]; }
      for (const p of was.parts) if (!D.parts.find(q => q.n === p.n)) delete n.blk['/dev/' + dk + p.n];
      return 'The partition table has been altered.\n' + (busy ? 'Calling ioctl() to re-read partition table.\nRe-reading the partition table failed.: Device or resource busy\nThe kernel still uses the old table. The new table will be used at the next reboot or after you run partprobe(8) or partx(8).\n' : 'Calling ioctl() to re-read partition table.\n') + 'Syncing disks.\n'; }
    if (x === 'd') { const nums = D.parts.map(p => p.n); return (ask('Partition number (' + nums.join(',') + ', default ' + nums[nums.length - 1] + '): ', y => { const k = +(y.trim() || nums[nums.length - 1]); D.parts = D.parts.filter(p => p.n !== k); main(); return '\nPartition ' + k + ' has been deleted.\n'; }), ''); }
    if (x === 't') { const nums = D.parts.map(p => p.n); if (!nums.length) { main(); return 'No partition is defined yet!\n'; }
      const pickT = y => { const k = +(String(y).trim() || nums[nums.length - 1]); const p = D.parts.find(q => q.n === k); if (!p) { main(); return 'Value out of range.\n'; }
        ask((D.label === 'gpt' ? 'Partition type or alias (type L to list all): ' : 'Hex code or alias (type L to list all): '), z => { z = z.trim().toLowerCase(); const t = { 82: '82', swap: '82', 19: '82', '8e': '8e', lvm: '8e', 30: '8e', 31: '8e', 83: '83', linux: '83', 20: '83' }[z];
          if (!t) { main(); return 'Type ' + z + ' is unknown.\n'; } p.type = t; main(); return "\nChanged type of partition 'Linux' to '" + (D.label === 'gpt' ? gptName(t) : typeName(t)) + "'.\n"; }); return ''; };
      if (nums.length === 1) { const r0 = pickT(nums[0]); return 'Selected partition ' + nums[0] + '\n' + r0; }
      ask('Partition number (' + nums.join(',') + ', default ' + nums[nums.length - 1] + '): ', pickT); return ''; }
    if (x === 'n') {
      const next = () => { for (let i = 1; i <= (D.label === 'gpt' ? 128 : 4); i++) if (!D.parts.find(p => p.n === i)) return i; return null; };
      const fs0 = freeStart(D); const end0 = D.size;
      if (fs0 >= end0 - 1 || !next()) { main(); return 'No free sectors available.\n'; }
      const askNum = cb => D.label === 'gpt' ? ask('Partition number (' + next() + '-128, default ' + next() + '): ', y => cb(+(y.trim() || next()))) : ask('Partition type\n   p   primary (' + D.parts.length + ' primary, 0 extended, ' + (4 - D.parts.length) + ' free)\n   e   extended (container for logical partitions)\nSelect (default p): ', y => { if (y.trim() && y.trim() !== 'p') { main(); return 'Lab: only primary partitions are used here.\n'; } return (ask('Partition number (' + next() + '-4, default ' + next() + '): ', z => cb(+(z.trim() || next()))), ''); });
      askNum(num => (ask('First sector (' + fs0 * SEC + '-' + (end0 * SEC - 1) + ', default ' + fs0 * SEC + '): ', y => { const st = y.trim() ? Math.ceil(+y.trim() / SEC) : fs0;
        return (ask('Last sector, +/-sectors or +/-size{K,M,G,T,P} (' + st * SEC + '-' + (end0 * SEC - 1) + ', default ' + (end0 * SEC - 1) + '): ', z => { z = z.trim(); let en;
          if (!z) en = end0; else if (z.startsWith('+')) { const sz = parseSize(z.slice(1)); if (sz == null) { main(); return 'Value out of range.\n'; } en = st + sz; } else en = Math.ceil(+z / SEC);
          if (en > end0 || en <= st || D.parts.some(p => st < p.end && en > p.start)) { main(); return 'Value out of range.\n'; }
          D.parts.push({ n: num, start: st, end: en, type: '83' }); D.parts.sort((p, q) => p.n - q.n); main();
          return '\nCreated a new partition ' + num + " of type 'Linux' and of size " + (en - st >= 1024 ? ((en - st) / 1024).toFixed(1).replace(/\.0$/, '') + ' GiB' : (en - st) + ' MiB') + '.\n'; }), ''); }), ''));
      return '';
    }
    main(); return x ? x + ': unknown command\n' : '';
  });
  main(); return out;
};
C.gdisk = (n, a, s, io) => { const dk = (a[0] || '').replace('/dev/', ''); if (n.disks[dk] && !n.disks[dk].label) n.disks[dk].label = 'gpt'; return C.fdisk(n, a, s, io); };
C.parted = (n, a) => {
  const r = R.needRoot(n, 'Error: Error opening ' + (a[0] || '') + ': Permission denied'); if (r) return r;
  const args = a.filter(x => x !== '-s' && x !== '--script'); const dk = (args.shift() || '').replace('/dev/', ''); const D = n.disks[dk];
  if (!D) return E('Error: Could not stat device /dev/' + dk + ' - No such file or directory.');
  const cmd = args.shift();
  const pos = v => { if (/%$/.test(v)) return Math.round(D.size * parseFloat(v) / 100); const m = String(v).match(/^(\d+(?:\.\d+)?)(MiB|MB|GiB|GB|M|G|s)?$/i); if (!m) return null; const u = (m[2] || 'MB').toLowerCase(); return Math.round(+m[1] * (u.startsWith('g') ? 1024 : u === 's' ? 1 / SEC : 1)); };
  if (!cmd || cmd === 'print') return 'Model: Virtio Block Device (virtblk)\nDisk /dev/' + dk + ': ' + (D.size * 1.048576).toFixed(0) + 'MB\nSector size (logical/physical): 512B/512B\nPartition Table: ' + (D.label === 'dos' ? 'msdos' : D.label || 'unknown') + '\n\nNumber  Start   End     Size    Type     File system  Flags\n' + D.parts.map(p => ' ' + p.n + '      ' + pad(Math.round(p.start * 1.048576) + 'MB', 8) + pad(Math.round(p.end * 1.048576) + 'MB', 8) + pad(Math.round((p.end - p.start) * 1.048576) + 'MB', 8) + 'primary  ' + pad((n.blk['/dev/' + dk + p.n] || {}).fs || '', 13) + (p.type === '8e' ? 'lvm' : p.type === '82' ? 'swap' : '')).join('\n') + '\n';
  if (cmd === 'mklabel') { const l = args[0]; if (!/^(gpt|msdos)$/.test(l)) return E('Error: Invalid disk label type'); if (D.parts.some(p => inUse(n, '/dev/' + dk + p.n))) return E('Error: Partition(s) on /dev/' + dk + ' are being used.'); D.label = l === 'gpt' ? 'gpt' : 'dos'; D.parts = []; return ''; }
  if (cmd === 'mkpart') {
    if (!D.label) return E('Error: /dev/' + dk + ': unrecognised disk label');
    let rest = args.slice(); if (D.label === 'dos' && /^(primary|logical|extended)$/.test(rest[0])) rest.shift(); else if (D.label === 'gpt' && rest.length >= 3 && !/^(xfs|ext[234]|linux-swap|fat32)$/.test(rest[0]) && pos(rest[0]) == null) rest.shift();
    let fsT = null; if (rest.length >= 3) fsT = rest.shift(); const st = pos(rest[0]), en = pos(rest[1]);
    if (st == null || en == null || en <= st || en > D.size) return E('Error: The location ' + rest[1] + ' is outside of the device /dev/' + dk + '.');
    const s0 = Math.max(st, 1); if (D.parts.some(p => s0 < p.end && en > p.start)) return E("Error: You requested a partition from " + rest[0] + " to " + rest[1] + ".\nThe closest location we can manage is ... (overlaps an existing partition)");
    let k = 1; while (D.parts.find(p => p.n === k)) k++; D.parts.push({ n: k, start: s0, end: en, type: fsT === 'linux-swap' ? '82' : '83' }); D.parts.sort((p, q) => p.n - q.n); return '';
  }
  if (cmd === 'set') { const p = D.parts.find(q => q.n === +args[0]); if (!p) return E('Error: Partition doesn\'t exist.'); if (args[1] === 'lvm') p.type = args[2] === 'off' ? '83' : '8e'; if (args[1] === 'swap') p.type = args[2] === 'off' ? '83' : '82'; return ''; }
  if (cmd === 'rm') { const k = +args[0]; if (inUse(n, '/dev/' + dk + k)) return E('Error: Partition /dev/' + dk + k + ' is being used.'); D.parts = D.parts.filter(p => p.n !== k); delete n.blk['/dev/' + dk + k]; return ''; }
  return E('Error: Lab parted supports: print, mklabel, mkpart, set N lvm|swap on, rm');
};
C.partprobe = C.udevadm = C.partx = () => '';

/* ---------- file systems ---------- */
const mkfs = fs => (n, a) => {
  const r = R.needRoot(n, 'mkfs.' + fs + ': Permission denied'); if (r) return r;
  const [o, f] = opts(a, 'L,b,n,t'); const d0 = f[0]; const d = R.canon(n, d0);
  if (!d || !R.devExists(n, d)) return E((fs === 'xfs' ? 'Error accessing specified device ' : 'The file ' + d0 + ' does not exist and no size was specified.') + (fs === 'xfs' ? d0 + ': No such file or directory' : ''));
  if (inUse(n, d)) return E((fs === 'xfs' ? 'mkfs.xfs: ' : 'mke2fs: ') + d0 + ' contains a mounted filesystem' + (n.pvs[d] && n.pvs[d].vg ? ' (it is an LVM physical volume)' : ''));
  const old = n.blk[d]; if (old && fs === 'xfs' && !o.f) return E('mkfs.xfs: ' + d0 + ' appears to contain an existing filesystem (' + old.fs + ').\nmkfs.xfs: Use the -f option to force overwrite.');
  const size = R.devSize(n, d); n.blk[d] = { fs, uuid: R.uuid(), size, label: o.L || null };
  if (n.pvs[d]) delete n.pvs[d];
  return fs === 'xfs' ? 'meta-data=' + d0 + '              isize=512    agcount=4, agsize=' + (size * 64) + ' blks\ndata     =                       bsize=4096   blocks=' + size * 256 + ', imaxpct=25\nnaming   =version 2              bsize=4096   ascii-ci=0, ftype=1\nlog      =internal log           bsize=4096   blocks=1368, version=2\n'
    : 'mke2fs 1.46.5 (30-Dec-2021)\nCreating filesystem with ' + size * 256 + ' 4k blocks and ' + size * 64 + ' inodes\nFilesystem UUID: ' + n.blk[d].uuid + '\nAllocating group tables: done\nWriting inode tables: done\n' + (fs !== 'ext2' ? 'Creating journal (8192 blocks): done\n' : '') + 'Writing superblocks and filesystem accounting information: done\n';
};
['xfs', 'ext4', 'ext3', 'ext2', 'vfat'].forEach(fs => { C['mkfs.' + fs] = mkfs(fs); });
C.mkfs = (n, a) => { const [o, f] = opts(a, 't'); const t = o.t || 'ext2'; return C['mkfs.' + t] ? C['mkfs.' + t](n, a.filter((x, i) => x !== '-t' && a[i - 1] !== '-t')) : E('mkfs: failed to execute mkfs.' + t + ': No such file or directory'); };
C.mke2fs = (n, a) => { const [o] = opts(a, 't'); return C['mkfs.' + (o.t || 'ext2')](n, a.filter((x, i) => x !== '-t' && a[i - 1] !== '-t')); };
C.mkswap = (n, a) => { const r = R.needRoot(n, 'mkswap: Permission denied'); if (r) return r; const [o, f] = opts(a, 'L'); const d = R.canon(n, f[0]);
  if (!d || !R.devExists(n, d)) return E('mkswap: cannot open ' + f[0] + ': No such file or directory'); if (inUse(n, d)) return E('mkswap: ' + f[0] + ': error: ' + f[0] + ' is mounted; will not make swapspace');
  n.blk[d] = { fs: 'swap', uuid: R.uuid(), size: R.devSize(n, d), label: o.L || null };
  return 'Setting up swapspace version 1, size = ' + (R.devSize(n, d) - 1) + ' MiB (' + (R.devSize(n, d) - 1) * 1048576 + ' bytes)\nno label, UUID=' + n.blk[d].uuid + '\n'; };
C.swapon = (n, a) => {
  const [o, f] = opts(a); if (o.s || o.show || (!f.length && !o.a)) return n.swaps.length ? 'NAME                   TYPE       SIZE USED PRIO\n' + n.swaps.map(d => pad(d, 22) + ' partition ' + lpad(R.devSize(n, d) + 'M', 5) + '   0B   -2').join('\n') + '\n' : '';
  const r = R.needRoot(n, 'swapon: Permission denied'); if (r) return r;
  if (o.a) { let err = ''; for (const l of R.fstab(n)) if (l.type === 'swap') { const d = R.canon(n, l.spec); if (!d || !n.blk[d] || n.blk[d].fs !== 'swap') err += 'swapon: ' + l.spec + ': swapon failed: Invalid argument\n'; else if (!n.swaps.includes(d)) n.swaps.push(d); } return { out: '', err, code: err ? 1 : 0 }; }
  for (const x of f) { const d = R.canon(n, x); if (!d || !n.blk[d]) return E('swapon: cannot open ' + x + ': No such file or directory'); if (n.blk[d].fs !== 'swap') return E('swapon: ' + x + ': read swap header failed'); if (n.swaps.includes(d)) return E('swapon: ' + x + ': swapon failed: Device or resource busy'); n.swaps.push(d); }
  return '';
};
C.swapoff = (n, a) => { const [o, f] = opts(a); if (o.a) { n.swaps = []; return ''; } for (const x of f) { const d = R.canon(n, x); n.swaps = n.swaps.filter(s => s !== d); } return ''; };
C.free = (n, a) => { const sw = n.swaps.reduce((s, d) => s + R.devSize(n, d), 0); const h = a.some(x => /h/.test(x)); const v = m => h ? (m >= 1024 ? (m / 1024).toFixed(1) + 'Gi' : m + 'Mi') : a.includes('-m') ? m : m * 1024;
  return '               total        used        free      shared  buff/cache   available\nMem:     ' + lpad(v(1774), 11) + lpad(v(512), 12) + lpad(v(820), 12) + lpad(v(9), 12) + lpad(v(442), 12) + lpad(v(1110), 12) + '\nSwap:    ' + lpad(v(sw), 11) + lpad(v(0), 12) + lpad(v(sw), 12) + '\n'; };

/* ---------- fstab and mount ---------- */
R.fstab = n => (R.read(n, '/etc/fstab') || '').split('\n').map((l, i) => ({ l, i: i + 1 })).filter(x => x.l.trim() && !x.l.trim().startsWith('#')).map(x => { const f = x.l.trim().split(/\s+/); return { spec: f[0], dir: f[1], type: f[2], opts: f[3] || 'defaults', line: x.i, raw: x.l, bad: f.length < 4 }; });
const fsOk = (n, d, t) => { const b = n.blk[d]; if (!b) return 'wrong fs type, bad option, bad superblock on ' + d + ', missing codepage or helper program, or other error.'; if (t && t !== 'auto' && t !== b.fs && !(t === 'nfs' || t === 'nfs4')) return 'wrong fs type, bad option, bad superblock on ' + d + ', missing codepage or helper program, or other error.'; return null; };
R.doMount = (n, spec, dir, type, op) => {
  if (type === 'nfs' || type === 'nfs4' || /^[\w.-]+:\//.test(spec)) { const ok = R.nfsOk && R.nfsOk(n, spec); if (!ok) return 'mount.nfs: access denied by server while mounting ' + spec; if (!n.fs[dir]) return 'mount: ' + dir + ': mount point does not exist.'; n.mounts.push({ dev: spec, dir, type: type || 'nfs4', opts: op }); return null; }
  const d = R.canon(n, spec); if (!d || !R.devExists(n, d)) return 'mount: ' + dir + ': special device ' + spec + ' does not exist.';
  if (!n.fs[dir] || n.fs[dir].t !== 'd') return 'mount: ' + dir + ': mount point does not exist.';
  const e = fsOk(n, d, type); if (e) return 'mount: ' + dir + ': ' + e;
  if (n.blk[d].fs === 'swap') return 'mount: ' + dir + ': unknown filesystem type \'swap\'.';
  if (n.mounts.some(m => m.dir === dir)) return 'mount: ' + dir + ': ' + spec + ' already mounted on ' + dir + '.';
  n.mounts.push({ dev: d, dir, type: n.blk[d].fs, opts: op || 'rw,relatime' }); return null;
};
C.mount = (n, a) => {
  const [o, f] = opts(a, 't,o');
  if (!f.length && !o.a) return n.mounts.map(m => m.dev + ' on ' + m.dir + ' type ' + m.type + ' (' + (m.opts || 'rw,relatime') + ',seclabel)').join('\n') + '\n';
  const r = R.needRoot(n, 'mount: only root can do that'); if (r) return r;
  if (o.a) { let err = ''; for (const l of R.fstab(n)) { if (l.type === 'swap' || /noauto/.test(l.opts) || l.dir === '/' || l.dir === '/boot') continue; if (n.mounts.some(m => m.dir === l.dir)) continue; const e = R.doMount(n, l.spec, l.dir, l.type, l.opts); if (e) err += e + '\n'; }
    const hint = n.fstabDirty ? 'mount: (hint) your fstab has been modified, but systemd still uses\n       the old version; use \'systemctl daemon-reload\' to reload.\n' : ''; return { out: hint, err, code: err ? 32 : 0 }; }
  if (o.o && /remount/.test(o.o)) { const m = n.mounts.find(x => x.dir === R.abs(n, f[0])); if (m) m.opts = o.o.replace('remount,', '') || 'rw'; if (R.remountHook) R.remountHook(n, R.abs(n, f[0]), o.o); return ''; }
  if (f.length === 1) { const l = R.fstab(n).find(x => x.dir === R.abs(n, f[0]) || x.spec === f[0] || R.canon(n, x.spec) === R.canon(n, f[0])); if (!l) return E('mount: ' + f[0] + ': can\'t find in /etc/fstab.'); const e = R.doMount(n, l.spec, l.dir, l.type, l.opts); return e ? E(e, 32) : ''; }
  const e = R.doMount(n, f[0], R.abs(n, f[1]), o.t, o.o); return e ? E(e, 32) : '';
};
C.umount = (n, a) => { const r = R.needRoot(n, 'umount: only root can do that'); if (r) return r; const [o, f] = opts(a);
  for (const x of f) { const p = R.abs(n, x), d = R.canon(n, x); const i = n.mounts.findIndex(m => m.dir === p || m.dev === d); if (i < 0) return E('umount: ' + x + ': not mounted.', 32);
    if ((n.cwd + '/').startsWith(n.mounts[i].dir + '/')) return E('umount: ' + n.mounts[i].dir + ': target is busy.', 32); n.mounts.splice(i, 1); } return ''; };
C.findmnt = (n, a) => {
  if (a.includes('--verify')) { let out = '', errs = 0, warn = 0; for (const l of R.fstab(n)) { if (l.bad) { out += l.dir + '\n   [E] line ' + l.line + ': parse error\n'; errs++; continue; }
      if (l.type === 'swap') { const d = R.canon(n, l.spec); out += 'none\n'; if (!d) { out += '   [E] unreachable source: ' + l.spec + '\n'; errs++; } continue; }
      if (l.dir === '/' || l.dir === '/boot') continue;
      out += l.dir + '\n'; if (!n.fs[l.dir]) { out += '   [E] target does not exist\n'; errs++; }
      if (!/^[\w.-]+:\//.test(l.spec)) { const d = R.canon(n, l.spec); if (!d || !R.devExists(n, d)) { out += '   [E] unreachable source: ' + l.spec + ': No such file or directory\n'; errs++; } else { const b = n.blk[d]; if (b && l.type !== 'auto' && b.fs !== l.type) { out += '   [E] ' + l.type + ' does not match with on-disk ' + b.fs + '\n'; errs++; } } } }
    return out + '\n' + errs + ' parse errors, ' + errs + ' errors, ' + warn + ' warnings\n'; }
  const want = a.find(x => !x.startsWith('-')); const ms = n.mounts.filter(m => !want || m.dir === R.abs(n, want));
  return ms.length ? 'TARGET          SOURCE                       FSTYPE OPTIONS\n' + ms.map(m => pad(m.dir, 16) + pad(m.dev, 29) + pad(m.type, 7) + (m.opts || 'rw,relatime')).join('\n') + '\n' : { out: '', code: 1 };
};
C.df = (n, a) => { const h = a.some(x => /h/.test(x)); const T = a.some(x => /T/.test(x)); const sz = m => h ? (m >= 1024 ? (m / 1024).toFixed(1) + 'G' : m + 'M') : m * 1024;
  const rows = n.mounts.filter(m => m.type !== 'tmpfs').map(m => { const s = /:\//.test(m.dev) ? 10240 : (n.blk[R.canon(n, m.dev)] || {}).size || 0; const used = Math.round(s * 0.06); return pad(m.dev, 28) + (T ? pad(m.type, 6) : '') + lpad(sz(s), 7) + lpad(sz(used), 6) + lpad(sz(s - used), 6) + lpad(Math.round(used / Math.max(1, s) * 100) + '%', 5) + ' ' + m.dir; });
  return pad('Filesystem', 28) + (T ? 'Type  ' : '') + (h ? '   Size  Used Avail Use% Mounted on' : '1K-blocks  Used Available Use% Mounted on') + '\n' + rows.join('\n') + '\n'; };
C.resize2fs = (n, a) => { const r = R.needRoot(n, 'resize2fs: Permission denied'); if (r) return r; const d = R.canon(n, a.find(x => !x.startsWith('-'))); const b = d && n.blk[d];
  if (!b) return E('resize2fs: No such file or directory while trying to open ' + a[0]); if (!/^ext/.test(b.fs)) return E('resize2fs: Bad magic number in super-block while trying to open ' + a[0]);
  b.size = R.devSize(n, d); return 'resize2fs 1.46.5 (30-Dec-2021)\nFilesystem at ' + a[0] + ' is mounted on ' + ((n.mounts.find(m => m.dev === d) || {}).dir || '-') + '; on-line resizing required\nThe filesystem on ' + a[0] + ' is now ' + b.size * 256 + ' (4k) blocks long.\n'; };
C.xfs_growfs = (n, a) => { const r = R.needRoot(n, 'xfs_growfs: Permission denied'); if (r) return r; const t = a.find(x => !x.startsWith('-')); const m = n.mounts.find(x => x.dir === R.abs(n, t) || x.dev === R.canon(n, t));
  if (!m) return E('xfs_growfs: ' + t + ' is not a mounted XFS filesystem'); const b = n.blk[m.dev]; if (!b || b.fs !== 'xfs') return E('xfs_growfs: ' + t + ' is not a mounted XFS filesystem');
  const old = b.size; b.size = R.devSize(n, m.dev); return 'meta-data=' + m.dev + ' isize=512 agcount=4\ndata blocks changed from ' + old * 256 + ' to ' + b.size * 256 + '\n'; };

/* ---------- LVM ---------- */
const lvmUse = (n, d) => R.devExists(n, d);
C.pvcreate = (n, a) => { const r = R.needRoot(n, '  WARNING: Running as a non-root user. Functionality may be unavailable.\n  /run/lock/lvm/P_global:aux: open failed: Permission denied'); if (r) return r;
  const [o, f] = opts(a); let out = '', err = '';
  for (const x of f) { const d = R.canon(n, x); if (!d || !lvmUse(n, d)) { err += '  No device found for ' + x + '.\n'; continue; }
    if (n.pvs[d]) { err += "  Can't initialize physical volume \"" + x + "\" of volume group \"" + n.pvs[d].vg + "\" without -ff\n"; continue; }
    if (inUse(n, d)) { err += '  Can\'t open ' + x + ' exclusively.  Mounted filesystem?\n'; continue; }
    if (n.blk[d] && !o.f && !o.y) { err += '  WARNING: ' + n.blk[d].fs + ' signature detected on ' + x + '. Wipe it? [y/n]: [n]\n  Aborted wiping of ' + n.blk[d].fs + '.\n  1 existing signature left on the device.\n'; continue; }
    n.pvs[d] = { vg: null }; n.blk[d] = { fs: 'LVM2_member', uuid: R.uuid().slice(0, 32), size: R.devSize(n, d) }; out += '  Physical volume "' + x + '" successfully created.\n'; }
  return { out, err, code: err ? 5 : 0 }; };
const pvFree = (n, vg) => { const V = n.vgs[vg]; const tot = V.pvs.reduce((s, d) => s + Math.floor((R.devSize(n, d) - 1) / V.pe), 0); const used = Object.keys(n.lvs).filter(k => k.startsWith(vg + '/')).reduce((s, k) => s + n.lvs[k].le, 0); return { tot, used, free: tot - used }; };
R.vgFree = pvFree;
C.vgcreate = (n, a) => { const r = R.needRoot(n, '  /run/lock/lvm/P_global:aux: open failed: Permission denied'); if (r) return r;
  const [o, f] = opts(a, 's'); const vg = f.shift(); if (!vg || !f.length) return E('  No command with matching syntax recognised.  Run \'vgcreate --help\' for more information.', 3);
  if (n.vgs[vg]) return E('  A volume group called ' + vg + ' already exists.', 5);
  let pe = 4; if (o.s) { pe = parseSize(o.s, 'M'); if (!pe || (pe & (pe - 1))) return E('  Invalid physical extent size ' + o.s, 3); }
  const ds = []; for (const x of f) { let d = R.canon(n, x); if (!d || !lvmUse(n, d)) return E('  No device found for ' + x + '.', 5);
    if (n.pvs[d] && n.pvs[d].vg) return E('  Physical volume \'' + x + '\' is already in volume group \'' + n.pvs[d].vg + '\'', 5);
    if (!n.pvs[d]) { if (inUse(n, d) || (n.blk[d] && n.blk[d].fs !== 'LVM2_member')) return E('  Cannot use ' + x + ': device contains a filesystem or is in use', 5); n.pvs[d] = { vg: null }; n.blk[d] = { fs: 'LVM2_member', uuid: R.uuid(), size: R.devSize(n, d) }; }
    ds.push(d); }
  ds.forEach(d => n.pvs[d].vg = vg); n.vgs[vg] = { pe, pvs: ds };
  return (ds.some(d => !f.includes(d)) ? '' : '') + '  Volume group "' + vg + '" successfully created\n'; };
C.vgextend = (n, a) => { const r = R.needRoot(n, 'Permission denied'); if (r) return r; const [vg, ...f] = a.filter(x => !x.startsWith('-')); if (!n.vgs[vg]) return E('  Volume group "' + vg + '" not found', 5);
  for (const x of f) { const d = R.canon(n, x); if (!d || !lvmUse(n, d)) return E('  No device found for ' + x + '.', 5); if (n.pvs[d] && n.pvs[d].vg) return E('  Physical volume \'' + x + '\' is already in volume group \'' + n.pvs[d].vg + '\'', 5);
    if (inUse(n, d) || (n.blk[d] && n.blk[d].fs !== 'LVM2_member')) return E('  Cannot use ' + x + ': device contains a filesystem', 5);
    n.pvs[d] = { vg }; n.blk[d] = { fs: 'LVM2_member', uuid: R.uuid(), size: R.devSize(n, d) }; n.vgs[vg].pvs.push(d); }
  return '  Volume group "' + vg + '" successfully extended\n'; };
const leFor = (n, vg, o, cur) => { const V = n.vgs[vg]; const F = pvFree(n, vg); let le = null, note = '';
  if (o.l != null) { const s = String(o.l); const m = s.match(/^(\+?)(\d+)(%FREE|%VG)?$/i); if (!m) throw { msg: '  Invalid argument for --extents: ' + s };
    le = m[3] ? Math.floor((m[3].toUpperCase() === '%FREE' ? F.free : F.tot) * +m[2] / 100) + (m[1] && cur ? cur : 0) : +m[2] + (m[1] && cur ? cur : 0); if (m[1] && m[3] && cur) le = cur + Math.floor(F.free * +m[2] / 100); }
  else if (o.L != null) { const s = String(o.L); const plus = s.startsWith('+'); const mb = parseSize(s.replace(/^\+/, ''), 'M'); if (mb == null) throw { msg: '  Invalid argument for --size: ' + s }; let e = Math.ceil(mb / V.pe); if (e * V.pe !== mb) note = '  Rounding size to boundary between physical extents: ' + (e * V.pe) + '.00 MiB.\n'; le = plus && cur ? cur + e : e; }
  return { le, note, F }; };
C.lvcreate = (n, a) => { const r = R.needRoot(n, 'Permission denied'); if (r) return r;
  const [o, f] = opts(a.map(x => x === '--name' ? '-n' : x === '--size' ? '-L' : x === '--extents' ? '-l' : x), 'n,L,l'); const vg = f[0]; if (!vg || !n.vgs[vg]) return E('  Volume group "' + (vg || '') + '" not found\n  Cannot process volume group ' + (vg || ''), 5);
  if (!o.n) return E('  Please specify a logical volume name with -n (the lab requires an explicit name).', 3); if (n.lvs[vg + '/' + o.n]) return E('  Logical Volume "' + o.n + '" already exists in volume group "' + vg + '"', 5);
  if (o.L == null && o.l == null) return E('  Please specify either size or extents but not both.', 3);
  const { le, note, F } = leFor(n, vg, o, 0); if (le > F.free) return E(note + '  Volume group "' + vg + '" has insufficient free space (' + F.free + ' extents): ' + le + ' required.', 5);
  n.lvs[vg + '/' + o.n] = { le }; delete n.blk['/dev/mapper/' + vg + '-' + o.n];
  return note + '  Logical volume "' + o.n + '" created.\n'; };
const lvResize = grow => (n, a) => { const r = R.needRoot(n, 'Permission denied'); if (r) return r;
  const [o, f] = opts(a.map(x => x === '--size' ? '-L' : x === '--extents' ? '-l' : x === '--resizefs' ? '-r' : x), 'L,l'); const k = R.lvKey(n, f[0]); if (!k) return E('  Failed to find logical volume "' + (f[0] || '') + '"', 5);
  const vg = k.split('/')[0], L = n.lvs[k]; const { le, note, F } = leFor(n, vg, o, L.le); if (le == null) return E('  Please specify either size or extents.', 3);
  if (grow && le < L.le) return E('  New size given (' + le + ' extents) not larger than existing size (' + L.le + ' extents)', 5);
  if (le - L.le > F.free) return E(note + '  Insufficient free space: ' + (le - L.le) + ' extents needed, but only ' + F.free + ' available', 5);
  const d = '/dev/mapper/' + vg + '-' + k.split('/')[1]; const b = n.blk[d];
  if (le < L.le && b && b.fs === 'xfs') return E('  WARNING: Reducing active and open logical volume\n  xfs file systems cannot be reduced: use a larger size.', 5);
  const old = L.le * n.vgs[vg].pe; L.le = le; let out = note + '  Size of logical volume ' + k + ' changed from ' + old + '.00 MiB to ' + le * n.vgs[vg].pe + '.00 MiB.\n  Logical volume ' + k + ' successfully resized.\n';
  if (o.r && b) { if (b.fs === 'xfs') { b.size = R.devSize(n, d); out += 'meta-data=' + d + ' data blocks changed\n'; } else if (/^ext/.test(b.fs)) { b.size = R.devSize(n, d); out += 'resize2fs 1.46.5 (30-Dec-2021)\nThe filesystem on ' + d + ' is now ' + b.size * 256 + ' (4k) blocks long.\n'; } }
  return out; };
C.lvextend = lvResize(true); C.lvresize = lvResize(false); C.lvreduce = lvResize(false);
C.lvremove = (n, a) => { const k = R.lvKey(n, a.find(x => !x.startsWith('-'))); if (!k) return E('  Failed to find logical volume', 5); const d = '/dev/mapper/' + k.replace('/', '-'); if (inUse(n, d)) return E('  Logical volume ' + k + ' contains a filesystem in use.', 5); delete n.lvs[k]; delete n.blk[d]; return '  Logical volume "' + k.split('/')[1] + '" successfully removed.\n'; };
C.vgremove = (n, a) => { const vg = a.find(x => !x.startsWith('-')); if (!n.vgs[vg]) return E('  Volume group "' + vg + '" not found', 5); if (Object.keys(n.lvs).some(k => k.startsWith(vg + '/'))) return E('  Volume group "' + vg + '" still contains logical volumes', 5); n.vgs[vg].pvs.forEach(d => n.pvs[d].vg = null); delete n.vgs[vg]; return '  Volume group "' + vg + '" successfully removed\n'; };
C.pvremove = (n, a) => { const d = R.canon(n, a.find(x => !x.startsWith('-'))); if (!n.pvs[d]) return E('  No PV found on device ' + a[0] + '.', 5); if (n.pvs[d].vg) return E('  PV ' + a[0] + ' is used by VG ' + n.pvs[d].vg, 5); delete n.pvs[d]; delete n.blk[d]; return '  Labels on physical volume "' + a[0] + '" successfully wiped.\n'; };
C.pvs = n => '  PV         VG       Fmt  Attr PSize    PFree\n' + Object.keys(n.pvs).sort().map(d => { const vg = n.pvs[d].vg; const pe = vg ? n.vgs[vg].pe : 1; const ps = vg ? Math.floor((R.devSize(n, d) - 1) / pe) * pe : R.devSize(n, d); return '  ' + pad(d, 11) + pad(vg || '', 9) + 'lvm2 a--  ' + pad(ps + '.00m', 9) + (vg ? (ps - (d === n.vgs[vg].pvs[0] ? pvFree(n, vg).used * pe : 0)) : ps) + '.00m'; }).join('\n') + '\n';
C.vgs = n => '  VG       #PV #LV #SN Attr   VSize    VFree\n' + Object.keys(n.vgs).sort().map(vg => { const F = pvFree(n, vg), pe = n.vgs[vg].pe; return '  ' + pad(vg, 9) + lpad(n.vgs[vg].pvs.length, 3) + lpad(Object.keys(n.lvs).filter(k => k.startsWith(vg + '/')).length, 4) + '   0 wz--n- ' + pad(F.tot * pe + '.00m', 9) + F.free * pe + '.00m'; }).join('\n') + '\n';
C.lvs = n => '  LV       VG       Attr       LSize\n' + Object.keys(n.lvs).sort().map(k => { const [vg, lv] = k.split('/'); return '  ' + pad(lv, 9) + pad(vg, 9) + '-wi-ao---- ' + n.lvs[k].le * n.vgs[vg].pe + '.00m'; }).join('\n') + '\n';
C.vgdisplay = (n, a) => Object.keys(n.vgs).filter(v => !a.filter(x => !x.startsWith('-')).length || a.includes(v)).map(vg => { const F = pvFree(n, vg), pe = n.vgs[vg].pe; return '  --- Volume group ---\n  VG Name               ' + vg + '\n  Format                lvm2\n  VG Access             read/write\n  Cur LV                ' + Object.keys(n.lvs).filter(k => k.startsWith(vg + '/')).length + '\n  Cur PV                ' + n.vgs[vg].pvs.length + '\n  VG Size               ' + F.tot * pe + '.00 MiB\n  PE Size               ' + pe + '.00 MiB\n  Total PE              ' + F.tot + '\n  Alloc PE / Size       ' + F.used + ' / ' + F.used * pe + '.00 MiB\n  Free  PE / Size       ' + F.free + ' / ' + F.free * pe + '.00 MiB\n'; }).join('\n');
C.lvdisplay = n => Object.keys(n.lvs).map(k => { const [vg, lv] = k.split('/'); return '  --- Logical volume ---\n  LV Path                /dev/' + vg + '/' + lv + '\n  LV Name                ' + lv + '\n  VG Name                ' + vg + '\n  LV Status              available\n  LV Size                ' + n.lvs[k].le * n.vgs[vg].pe + '.00 MiB\n  Current LE             ' + n.lvs[k].le + '\n'; }).join('\n');
C.pvdisplay = n => Object.keys(n.pvs).map(d => '  --- Physical volume ---\n  PV Name               ' + d + '\n  VG Name               ' + (n.pvs[d].vg || '') + '\n  PV Size               ' + R.devSize(n, d) + '.00 MiB\n').join('\n');
C.lvm = (n, a) => C[a[0]] ? C[a[0]](n, a.slice(1)) : E('lvm: unknown command');
C.wipefs = (n, a) => { const [o, f] = opts(a); const d = R.canon(n, f[0]); if (inUse(n, d)) return E('wipefs: error: ' + f[0] + ': probing initialization failed: Device or resource busy'); if (o.a) { delete n.blk[d]; delete n.pvs[d]; } return ''; };
})();
