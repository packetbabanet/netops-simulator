/* NetOps Cert Lab: hands-on certification exam labs (RHCSA now; RHCE, CCNA, CCNP, Palo Alto, FortiGate next).
   Full-screen overlay with exam choice, exam/practice mode, AI-generated exam variants, two node consoles,
   an editor, a timer and grading after a simulated reboot. */
(function () {
'use strict';
const R = window.RHEL; if (!R) return;
const $ = (s, r = document) => r.querySelector(s);
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const L = () => (window.LANG && ['az', 'en', 'ru'].includes(window.LANG)) ? window.LANG : 'az';
const S = {
  az: { reboot: 'Reboot', rebootQ: '%s yenidən başladılsın (Ctrl-Alt-Del)? Yadda saxlanmamış iş itəcək.', title: 'Sertifikat laboratoriyası', sub: 'Real imtahan formatında praktiki lablar: tapşırıqları canlı serverlərdə yerinə yetirirsən, nəticə reboot-dan sonra yoxlanılır.', soon: 'Tezliklə', open: 'Başla', mode: 'Rejim', exam: 'İmtahan', practice: 'Məşq', examD: '%m dəqiqə taymer, ipucu yoxdur, nəticə sonda. Keçid balı %p.', practiceD: 'Taymer yoxdur. Hər tapşırığı ayrıca yoxlaya və həllinə baxa bilərsən.', src: 'Variant', ai: 'AI generasiya etsin', rnd: 'Təsadüfi (oflayn)', create: 'Labı yarat', creating: 'Lab hazırlanır…', aiFail: 'AI hazırda əlçatan deyil, variant yerli generatorla yaradıldı.', back: '← Geri', close: 'Bağla', tasks: 'Tapşırıqlar', env: 'Mühit', check: 'Yoxla', sol: 'Həll', finish: 'İmtahanı bitir', confirmFin: 'İmtahan bitirilsin? Bütün cihazlar yenidən başladılacaq və nəticə hesablanacaq.', panN1: 'FW-ni həm CLI, həm də Web UI tabından idarə edə bilərsən: ikisi eyni candidate konfiqurasiyanı dəyişir. Yoxlamadan əvvəl firewall reboot olunur: commit edilməmiş dəyişikliklər itir (CLI: commit, GUI: Commit düyməsi).', webui: 'FW · Web UI', fgtN1: 'FortiGate-i həm CLI-dən, həm də Web UI tabından idarə edə bilərsən: ikisi də eyni konfiqurasiyanı dəyişir. FortiOS dəyişikliyi next/end ilə dərhal tətbiq edir (commit yoxdur). Yoxlamadan əvvəl FortiGate reboot olunur: bağlanmamış config bloku (end yazılmayıbsa) itir.', fgtN2: 'Diaqnostika: get router info routing-table all, diagnose debug flow filter/trace, diagnose sniffer packet, execute ping, execute log display, diagnose vpn tunnel list. "?" kömək, Tab tamamlayır.', panN2: 'CLIENT, GUEST, WEB, INTERNET və BRANCH Linux hostlarıdır: curl, ping, nslookup, ssh, nc, traceroute, dhclient (GUEST), nmap (INTERNET).', panKeys: 'Tab: tamamla · ?: kömək · ↑↓: tarixçə · Ctrl+Z: exit · Ctrl+L: təmizlə', iosN1: 'Yoxlamadan əvvəl bütün router və switch-lər reload olunur: konfiqurasiyanı yadda saxla (copy running-config startup-config).', iosN2: 'ISP provayderindir, ona giriş yoxdur. PC-lər VPCS-dir: ip, ip dhcp, ping, trace, show ip.', iosKeys: 'Tab: tamamla · ?: kömək · ↑↓: tarixçə · Ctrl+Z: end · Ctrl+L: təmizlə', rebootIosQ: '%s yenidən başladılsın (power cycle)? Saxlanmamış konfiqurasiya itəcək.', score: 'Bal', passed: 'KEÇDİN', failed: 'KEÇMƏDİN', pass: 'keçid balı', res: 'Nəticə', why: 'Səbəb', again: 'Yeni variant', resume: 'Davam et', last: 'Yarımçıq lab var', hist: 'Son nəticələr', none: 'Hələ nəticə yoxdur', save: 'Yadda saxla və çıx (:wq)', quit: 'Çıx (:q!)', ro: 'Fayl yalnız oxumaq üçündür', ok: 'Düzgün', bad: 'Hələ tamam deyil', grub: 'GRUB redaktoru', grubSave: 'Yüklə (Ctrl-x)', left: 'qalıb', timeUp: 'Vaxt bitdi. İmtahan avtomatik bitirildi.', note1: 'Bütün tapşırıqlar reboot-dan sonra yoxlanılır: dəyişiklikləri daimi et.', doN1: 'Qiymətləndirmə node1-i reboot edir, sonra konteynerləri, servisləri, git uzaq reposunu və klasteri yoxlayır: hər şey reboot-dan sonra da işləməlidir.', doN2: 'Konfiqurasiya faylları üçün vim (və ya vi) istifadə et; YAML-da girinti boşluqla olmalıdır.', qN1: 'Yazılı test: mövzular üzrə təsadüfi suallar, cavablar qarışdırılır. Bir neçə düzgün cavablı sual yalnız tam düzgün seçimdə sayılır.', qMore: 'sual', ceN1: 'Qiymətləndirmə idarə olunan node-ları ilkin vəziyyətə qaytarır, sənin skript və playbook-larını tapşırıq ardıcıllığı ilə yenidən işlədir, reboot edir, sonra yoxlayır: yalnız Ansible ilə görülən iş sayılır.', ceN2: 'Bütün fayllar control-da /home/student/ansible qovluğunda olmalıdır; playbook-lar student istifadəçisi ilə işləməlidir.', note2: 'SELinux enforcing rejimində qalmalıdır.', note3: 'Tapşırıqlar real imtahandakı kimi ingiliscədir.', solShown: 'həllə baxıldı', exit: 'Labdan çıx', exitQ: 'Labdan çıxılsın? Vəziyyət yadda saxlanılır, sonra davam edə bilərsən.', del: 'Labı sil', delQ: 'Bu yarımçıq lab silinsin?', keys: 'Tab: tamamla · ↑↓: tarixçə · Ctrl+C: dayandır · Ctrl+L: təmizlə', objectives: 'İmtahan mövzuları', noLogin: 'Cert Lab üçün hesaba daxil ol.' },
  en: { reboot: 'Reboot', rebootQ: 'Reboot %s (Ctrl-Alt-Del)? Unsaved work is lost.', title: 'Certification lab', sub: 'Hands-on labs in the real exam format: you do the tasks on live servers, and grading happens after a reboot.', soon: 'Coming soon', open: 'Start', mode: 'Mode', exam: 'Exam', practice: 'Practice', examD: '%m-minute timer, no hints, results at the end. Pass mark %p.', practiceD: 'No timer. Check each task on its own and look at its solution.', src: 'Variant', ai: 'Generated by AI', rnd: 'Random (offline)', create: 'Create lab', creating: 'Preparing the lab…', aiFail: 'AI is not available right now; the local generator built this variant.', back: '← Back', close: 'Close', tasks: 'Tasks', env: 'Environment', check: 'Check', sol: 'Solution', finish: 'Finish exam', confirmFin: 'Finish the exam? Every device is restarted and graded.', panN1: 'Manage FW from the CLI or from the Web UI tab: both edit the same candidate configuration. The firewall is rebooted before grading: uncommitted changes are lost (CLI: commit, GUI: the Commit button).', webui: 'FW · Web UI', fgtN1: 'Manage the FortiGate from the CLI or from the Web UI tab: both change the same configuration. FortiOS applies changes at next/end (there is no commit). The FortiGate is rebooted before grading: a config block left open (no end) is lost.', fgtN2: 'Troubleshooting: get router info routing-table all, diagnose debug flow filter/trace, diagnose sniffer packet, execute ping, execute log display, diagnose vpn tunnel list. "?" for help, Tab completes.', panN2: 'CLIENT, GUEST, WEB, INTERNET and BRANCH are Linux hosts: curl, ping, nslookup, ssh, nc, traceroute, dhclient (GUEST), nmap (INTERNET).', panKeys: 'Tab: complete · ?: help · ↑↓: history · Ctrl+Z: exit · Ctrl+L: clear', iosN1: 'Every router and switch is reloaded before grading: save your configuration (copy running-config startup-config).', iosN2: 'The ISP router belongs to the provider; you have no access to it. The PCs are VPCS hosts: ip, ip dhcp, ping, trace, show ip.', iosKeys: 'Tab: complete · ?: help · ↑↓: history · Ctrl+Z: end · Ctrl+L: clear', rebootIosQ: 'Power-cycle %s? Unsaved configuration is lost.', score: 'Score', passed: 'PASS', failed: 'FAIL', pass: 'pass mark', res: 'Result', why: 'Reason', again: 'New variant', resume: 'Resume', last: 'Unfinished lab', hist: 'Recent results', none: 'No results yet', save: 'Save and quit (:wq)', quit: 'Quit (:q!)', ro: 'The file is read-only', ok: 'Correct', bad: 'Not done yet', grub: 'GRUB editor', grubSave: 'Boot (Ctrl-x)', left: 'left', timeUp: 'Time is up. The exam was finished automatically.', note1: 'Every task is graded after a reboot: make your changes persistent.', doN1: 'Grading reboots node1, then checks the containers, services, the git remote and the cluster: everything must still work after the reboot.', doN2: 'Use vim (or vi) for config files; indent YAML with spaces.', qN1: 'Written test: random questions across the topics, answers shuffled. A multi-select question counts only when the choice is exactly right.', qMore: 'questions', ceN1: 'Grading resets the managed nodes, re-runs your scripts and playbooks in task order, reboots them, then checks: only work done through Ansible counts.', ceN2: 'Keep every file in /home/student/ansible on control; playbooks must work as user student.', note2: 'SELinux must stay in enforcing mode.', note3: 'Tasks are in English, as in the real exam.', solShown: 'solution viewed', exit: 'Leave lab', exitQ: 'Leave the lab? Its state is saved and you can resume later.', del: 'Delete lab', delQ: 'Delete this unfinished lab?', keys: 'Tab: complete · ↑↓: history · Ctrl+C: interrupt · Ctrl+L: clear', objectives: 'Exam objectives', noLogin: 'Sign in to use Cert Lab.' },
  ru: { reboot: 'Перезагрузка', rebootQ: 'Перезагрузить %s (Ctrl-Alt-Del)? Несохранённое будет потеряно.', title: 'Сертификационная лаборатория', sub: 'Практические лабы в формате реального экзамена: задания выполняются на живых серверах, проверка идёт после перезагрузки.', soon: 'Скоро', open: 'Начать', mode: 'Режим', exam: 'Экзамен', practice: 'Практика', examD: 'Таймер %m минут, без подсказок, результат в конце. Проходной балл %p.', practiceD: 'Без таймера. Можно проверять каждое задание отдельно и смотреть решение.', src: 'Вариант', ai: 'Сгенерировать с AI', rnd: 'Случайный (офлайн)', create: 'Создать лабу', creating: 'Готовим лабу…', aiFail: 'AI сейчас недоступен, вариант создан локальным генератором.', back: '← Назад', close: 'Закрыть', tasks: 'Задания', env: 'Среда', check: 'Проверить', sol: 'Решение', finish: 'Завершить экзамен', confirmFin: 'Завершить экзамен? Все устройства будут перезапущены и проверены.', panN1: 'FW можно настраивать из CLI или из вкладки Web UI: обе меняют одну candidate-конфигурацию. Перед проверкой firewall перезагружается: незакоммиченные изменения теряются (CLI: commit, GUI: кнопка Commit).', webui: 'FW · Web UI', fgtN1: 'FortiGate можно настраивать из CLI или из вкладки Web UI: обе меняют одну конфигурацию. FortiOS применяет изменения по next/end (commit нет). Перед проверкой FortiGate перезагружается: незакрытый блок config (без end) теряется.', fgtN2: 'Диагностика: get router info routing-table all, diagnose debug flow filter/trace, diagnose sniffer packet, execute ping, execute log display, diagnose vpn tunnel list. "?" — помощь, Tab дополняет.', panN2: 'CLIENT, GUEST, WEB, INTERNET и BRANCH — Linux-хосты: curl, ping, nslookup, ssh, nc, traceroute, dhclient (GUEST), nmap (INTERNET).', panKeys: 'Tab: дополнить · ?: справка · ↑↓: история · Ctrl+Z: exit · Ctrl+L: очистить', iosN1: 'Перед проверкой все роутеры и коммутаторы перезагружаются: сохраните конфигурацию (copy running-config startup-config).', iosN2: 'Роутер ISP принадлежит провайдеру, доступа к нему нет. PC — это хосты VPCS: ip, ip dhcp, ping, trace, show ip.', iosKeys: 'Tab: дополнить · ?: справка · ↑↓: история · Ctrl+Z: end · Ctrl+L: очистить', rebootIosQ: 'Перезапустить питание %s? Несохранённая конфигурация будет потеряна.', score: 'Балл', passed: 'СДАН', failed: 'НЕ СДАН', pass: 'проходной', res: 'Результат', why: 'Причина', again: 'Новый вариант', resume: 'Продолжить', last: 'Незавершённая лаба', hist: 'Последние результаты', none: 'Результатов пока нет', save: 'Сохранить и выйти (:wq)', quit: 'Выйти (:q!)', ro: 'Файл только для чтения', ok: 'Верно', bad: 'Ещё не готово', grub: 'Редактор GRUB', grubSave: 'Загрузить (Ctrl-x)', left: 'осталось', timeUp: 'Время вышло. Экзамен завершён автоматически.', note1: 'Все задания проверяются после перезагрузки: изменения должны быть постоянными.', doN1: 'Проверка перезагружает node1 и затем проверяет контейнеры, службы, удалённый git-репозиторий и кластер: всё должно работать после перезагрузки.', doN2: 'Для конфигов используйте vim (или vi); отступы в YAML — пробелами.', qN1: 'Письменный тест: случайные вопросы по темам, ответы перемешаны. Вопрос с несколькими ответами засчитывается только при точном выборе.', qMore: 'вопросов', ceN1: 'Проверка возвращает управляемые узлы в исходное состояние, заново запускает ваши скрипты и плейбуки в порядке заданий, перезагружает их и затем проверяет: засчитывается только работа через Ansible.', ceN2: 'Все файлы должны быть в /home/student/ansible на control; плейбуки должны работать от пользователя student.', note2: 'SELinux должен остаться в режиме enforcing.', note3: 'Задания на английском, как на реальном экзамене.', solShown: 'решение просмотрено', exit: 'Выйти из лабы', exitQ: 'Выйти из лабы? Состояние сохранится, можно продолжить позже.', del: 'Удалить лабу', delQ: 'Удалить эту незавершённую лабу?', keys: 'Tab: дополнить · ↑↓: история · Ctrl+C: прервать · Ctrl+L: очистить', objectives: 'Темы экзамена', noLogin: 'Войдите в аккаунт, чтобы открыть Cert Lab.' }
};
const t = k => (S[L()] || S.az)[k] || S.en[k] || k;

const EXAMS = [
  { id: 'rhcsa', kind: 'rhel', minutes: 150, pass: '210/300', vendor: 'Red Hat', code: 'EX200', name: 'RHCSA', full: 'Red Hat Certified System Administrator (RHEL 9)', live: true, color: '#ee0000',
    obj: ['Networking with nmcli, host name', 'dnf repositories, packages', 'Users, groups, sudo, password policy', 'Permissions, set-GID, ACL', 'SELinux: ports, contexts, booleans', 'firewalld', 'Partitions, swap, LVM, file systems, fstab', 'Logical volume resize', 'autofs + NFS', 'cron, chrony, tuned', 'Root password reset (rd.break)', 'Rootless containers as systemd services', 'find, grep, tar, shell scripts'] },
  { id: 'rhce', kind: 'rhel', minutes: 240, pass: '210/300', live: true, vendor: 'Red Hat', code: 'EX294', name: 'RHCE', full: 'Red Hat Certified Engineer (Ansible automation)', color: '#ee0000', obj: ['Ansible inventory and ansible.cfg', 'Playbooks, roles, Galaxy', 'Vault, templates (Jinja2)', 'RHEL system roles: timesync, selinux', 'LVM, files, users, cron with Ansible modules'] },
  { id: 'devops', kind: 'rhel', minutes: 120, pass: '210/300', live: true, vendor: 'DevOps', code: 'Hands-on lab', name: 'DevOps Engineer', full: 'DevOps Engineer — hands-on lab (Docker, Kubernetes, Git, nginx, systemd)', color: '#2496ed', obj: ['docker run: ports, env, memory, restart policies', 'Docker Compose projects, .env, troubleshooting', 'Image clean-up, daemon.json log rotation', 'Git: commit, push, revert on a protected branch', 'kubectl: namespace, Deployment, Service, rollout', 'Troubleshoot Services without endpoints', 'nginx reverse proxy, systemd service units'] },
  { id: 'devops-test', kind: 'quiz', bank: 'devops', minutes: 60, pass: '70%', live: true, vendor: 'DevOps', code: 'Written test', name: 'DevOps Test', full: 'DevOps Foundations — written test (multiple choice)', color: '#2496ed', obj: ['Linux and systemd', 'Git workflows', 'Docker and Compose', 'Kubernetes', 'CI/CD and release strategies', 'IaC: Terraform, Ansible', 'Monitoring and SRE', 'Networking for DevOps'] },
  { id: 'ccna', kind: 'ios', minutes: 120, pass: '80/100', live: true, vendor: 'Cisco', code: '200-301', name: 'CCNA', full: 'Cisco Certified Network Associate', color: '#1ba0d7', obj: ['VLANs, access ports, 802.1Q trunks', 'EtherChannel (LACP)', 'Rapid PVST+, root bridge, PortFast, BPDU Guard', 'Router on a stick, IPv4/IPv6 addressing', 'Static routes, single-area OSPFv2', 'DHCP server, NAT/PAT, standard ACLs', 'SSH, port security, NTP, syslog, CDP/LLDP'] },
  { id: 'ccnp', kind: 'ios', minutes: 150, pass: '80/100', live: true, vendor: 'Cisco', code: '350-401 / 300-410', name: 'CCNP Enterprise', full: 'Cisco CCNP Enterprise (ENCOR + ENARSI)', color: '#1ba0d7', obj: ['Multi-area OSPF: stub areas, summarization, MD5', 'EIGRP classic/named: stub, summary, authentication', 'eBGP/iBGP, local-preference, AS-path prepend, prefix-lists', 'Mutual redistribution with tags, PBR', 'VRF-lite, GRE tunnels', 'HSRPv2 with tracking, MST', 'IP SLA failover, AAA, SNMPv3'] },
  { id: 'pcnse', kind: 'ios', minutes: 150, pass: '80/100', live: true, vendor: 'Palo Alto Networks', code: 'PCNSE', name: 'Palo Alto PCNSE', full: 'Palo Alto Networks Certified Network Security Engineer (PAN-OS 11)', color: '#fa582d', obj: ['Interfaces, zones, virtual router, path monitoring, PBF', 'Security and NAT policy: source NAT, destination NAT, U-turn, App-ID', 'Content-ID: antivirus, anti-spyware DNS sinkhole, vulnerability, URL filtering', 'SSL forward proxy decryption with exclusions', 'Site-to-site IKEv2 IPsec VPN', 'Subinterfaces, DHCP server, zone protection', 'Log forwarding, admin roles, password policy, CLI troubleshooting'] },
  { id: 'nse4', kind: 'ios', minutes: 150, pass: '80/100', live: true, vendor: 'Fortinet', code: 'NSE4 / FCP FortiGate', name: 'FortiGate NSE4', full: 'Fortinet NSE4 — FortiGate Security & Infrastructure (FortiOS 7.4)', color: '#da291c', obj: ['Interfaces, administrative access, static routing, SD-WAN with performance SLA and rules', 'Firewall policies, source NAT, virtual IPs, DoS policy', 'Security profiles: antivirus, web filter, URL filter, DNS filter, application control, IPS', 'Full SSL inspection with exemptions', 'Route-based IKEv2 IPsec VPN', 'VLAN interfaces, DHCP server, administrators, access profiles, password policy', 'Remote syslog, diagnose debug flow, sniffer, CLI and GUI'] }
];

const IOS = window.IOS, PAN = window.PAN, FGT = window.FGT;
// the console engine of the running lab: PAN-OS for the Palo Alto lab, Cisco IOS for the others
const SIM = () => LAB && LAB.exam === 'pcnse' && PAN ? PAN : LAB && LAB.exam === 'nse4' && FGT ? FGT : IOS;
const NK = id => id === 'pcnse' ? 'pan' : id === 'nse4' ? 'fgt' : 'ios';
const isIos = () => LAB && LAB.kind === 'ios';
/* ---------- storage ---------- */
const KEY = 'netops.certlab.v1', HKEY = 'netops.certlab.hist';
const W2json = W => { const c = R.cloneWorld(W); for (const n of Object.values(c.nodes)) { delete n.world; if (n.spec) delete n.spec.world; delete n.H; } return JSON.stringify(c); };
const revive = s => { const W = JSON.parse(s); for (const n of Object.values(W.nodes)) { n.world = W; n.spec.world = W; n.H = () => n.fs['/etc/hostname'] ? n.fs['/etc/hostname'].c.trim() || 'localhost' : 'localhost'; n.pending = null; } return W; };
let saveT = null;
const save = () => { clearTimeout(saveT); saveT = setTimeout(saveNow, 600); };
const saveNow = () => { if (!LAB) return; if (isIos()) return saveIos(); try { const sess = LAB.sess.map(s => ({ home: s.home, cur: s.cur, out: s.out.slice(-30000), hist: s.hist.slice(-100), ctx: Object.fromEntries(Object.entries(s.ctx).map(([k, v]) => [k, Object.assign({}, v, { pending: null, wait: v.pending && / login: $/.test(v.pending.prompt) ? 'login' : null })])), bootN: s.bootN }));
  localStorage.setItem(KEY, JSON.stringify({ v: 1, exam: LAB.exam, mode: LAB.mode, tasks: LAB.tasks, intro: LAB.intro, pass: LAB.pass, total: LAB.total, minutes: LAB.minutes, endAt: LAB.endAt, started: LAB.started, helped: LAB.helped, checked: LAB.checked, ai: LAB.ai, W: W2json(LAB.W), sess, tab: LAB.tab })); } catch (e) { console.warn('cert lab save failed', e); } };
const saveIos = () => { try { const sess = LAB.sess.map(s => ({ home: s.home, out: s.out.slice(-30000), hist: s.hist.slice(-100), boots: s.boots, stack: (LAB.exam === 'nse4' ? s.S.stack.slice(0, 1) : s.S.stack).map(f => ({ d: f.d.name, mode: f.mode === 'cfg' ? 'top' : f.mode, ctx: f.ctx, b: f.b, remote: f.remote })) }));
  localStorage.setItem(KEY, JSON.stringify({ v: 1, kind: 'ios', exam: LAB.exam, mode: LAB.mode, tasks: LAB.tasks, G: LAB.G, intro: LAB.intro, pass: LAB.pass, total: LAB.total, minutes: LAB.minutes, endAt: LAB.endAt, started: LAB.started, helped: LAB.helped, checked: LAB.checked, ai: LAB.ai, W: SIM().ser(LAB.W), sess, tab: LAB.tab })); } catch (e) { console.warn('cert lab save failed', e); } };
const loadSaved = () => { try { const j = JSON.parse(localStorage.getItem(KEY) || 'null'); return j && j.v === 1 ? j : null; } catch (e) { return null; } };
const hist = () => { try { return JSON.parse(localStorage.getItem(HKEY) || '[]'); } catch (e) { return []; } };
/* ---------- written tests (cl/quiz.js) ---------- */
const QKEY = 'netops.certlab.quiz';
const loadQuiz = () => { try { const j = JSON.parse(localStorage.getItem(QKEY) || 'null'); const B = j && window.CLQ_BANKS && window.CLQ_BANKS[j.bank]; return j && j.v === 1 && B && window.CLQ && window.CLQ.okState(B, j) && EXAMS.some(e => e.id === j.exam && e.bank === j.bank) ? j : null; } catch (e) { return null; } };
function quizNew(e, mode) { const B = window.CLQ_BANKS && window.CLQ_BANKS[e.bank]; if (!window.CLQ || !B) return;
  const st = { v: 1, exam: e.id, bank: e.bank, mode, items: window.CLQ.build(B, B.n), cur: 0, started: Date.now(), endAt: mode === 'exam' ? Date.now() + B.minutes * 60000 : 0 };
  localStorage.setItem(QKEY, JSON.stringify(st)); quizShow(st); }
function quizShow(st) { const e = EXAMS.find(x => x.id === st.exam); const B = window.CLQ_BANKS[st.bank]; clearInterval(timerT);
  window.CLQ.run(root, { bank: B, lang: L(), state: st, title: e.name, modeName: st.mode === 'exam' ? t('exam') : t('practice'), exitName: t('exit'), exitQ: t('exitQ'), backName: t('back'), againName: t('again'), passName: t('pass'), passed: t('passed'), failed: t('failed'), timeUp: t('timeUp'),
    onSave: s => { try { localStorage.setItem(QKEY, JSON.stringify(s)); } catch (x) { /* storage full */ } },
    onDone: (G, s) => { localStorage.removeItem(QKEY); const h = hist(); h.unshift({ at: Date.now(), exam: s.exam, mode: s.mode, score: G.score, total: G.total, pass: G.pass, mins: Math.round((Date.now() - s.started) / 60000) }); localStorage.setItem(HKEY, JSON.stringify(h.slice(0, 30))); },
    onExit: home, onAgain: () => setup(st.exam) }); }

/* ---------- boot counter: tells a console that its node was rebooted from elsewhere ---------- */
const ob = R.bootUp; R.bootUp = n => { n.bootN = (n.bootN || 0) + 1; return ob(n); };

/* ---------- DOM ---------- */
let LAB = null, root = null, timerT = null;
const css = `
#cl{position:fixed;inset:0;z-index:900;background:var(--bg,#0b2630);color:var(--ink,#e8f4f6);display:flex;flex-direction:column;font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
#cl[hidden]{display:none}
#cl .top{display:flex;align-items:center;gap:12px;padding:10px 18px;background:#082029;border-bottom:1px solid var(--ln,#22586a)}
#cl .top b{font-size:17px;letter-spacing:.3px}#cl .top b i{color:var(--acc,#ff6b4a);font-style:normal}
#cl .top .sp{flex:1}#cl button{font:inherit;cursor:pointer;border-radius:8px;border:1px solid var(--ln,#22586a);background:var(--p2,#14404f);color:var(--ink,#e8f4f6);padding:7px 13px}
#cl button:hover{border-color:var(--ice,#7fe3f0)}#cl button.pri{background:var(--acc,#ff6b4a);border-color:var(--acc,#ff6b4a);color:#fff;font-weight:600}
#cl button:disabled{opacity:.5;cursor:default}
#cl .home{overflow:auto;padding:26px max(18px,4vw)}#cl .home h1{margin:0 0 4px;font-size:24px}#cl .home p.sub{color:var(--mut,#93b6be);margin:0 0 20px;max-width:820px}
#cl .grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:14px}
#cl .card{background:var(--p1,#0f3240);border:1px solid var(--ln,#22586a);border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:8px;position:relative}
#cl .card .vd{font-size:12px;color:var(--mut,#93b6be);display:flex;align-items:center;gap:7px}#cl .card .vd i{width:9px;height:9px;border-radius:50%;display:inline-block}
#cl .card h3{margin:0;font-size:19px}#cl .card .code{font:12px ui-monospace,monospace;color:var(--ice,#7fe3f0)}
#cl .card ul{margin:4px 0 6px;padding-left:18px;color:var(--mut,#93b6be);font-size:12.5px}
#cl .card .soon{position:absolute;top:14px;right:14px;font-size:11px;background:#22586a;border-radius:20px;padding:2px 9px;color:var(--gold,#ffd36b)}
#cl .card.off{opacity:.62}#cl .card .act{margin-top:auto;display:flex;gap:8px;flex-wrap:wrap}
#cl .setup{max-width:760px}#cl .opt{display:grid;gap:10px;margin:10px 0 18px}#cl .opt label{display:flex;gap:10px;align-items:flex-start;background:var(--p1,#0f3240);border:1px solid var(--ln,#22586a);border-radius:10px;padding:11px 13px;cursor:pointer}
#cl .opt label:has(input:checked){border-color:var(--acc,#ff6b4a)}#cl .opt small{display:block;color:var(--mut,#93b6be)}
#cl .hist{margin-top:26px}#cl .hist table{border-collapse:collapse;font-size:13px}#cl .hist td{padding:4px 12px 4px 0;border-bottom:1px solid #16404d}
#cl .lab{flex:1;display:grid;grid-template-columns:minmax(340px,38%) 1fr;min-height:0}
#cl .tasks{overflow-y:auto;overflow-x:hidden;border-right:1px solid var(--ln,#22586a);padding:12px 14px;background:#0a2a34}
#cl .tk{background:var(--p1,#0f3240);border:1px solid var(--ln,#22586a);border-radius:10px;padding:10px 12px;margin-bottom:10px}
#cl .tk h4{margin:0 0 6px;font-size:13px;display:flex;gap:8px;align-items:center}#cl .tk h4 .pts{margin-left:auto;color:var(--gold,#ffd36b);font-weight:600}
#cl .tk h4 .nd{font:11px ui-monospace,monospace;background:#22586a;border-radius:5px;padding:1px 6px}
#cl .tk pre{white-space:pre-wrap;overflow-wrap:anywhere;margin:0;font:12.5px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;color:#d9eef2}
#cl .tk .row{display:flex;gap:8px;margin-top:8px;align-items:center;flex-wrap:wrap}#cl .tk .row button{padding:4px 10px;font-size:12.5px}
#cl .tk .st{font-size:12.5px}#cl .tk .st.ok{color:#7be495}#cl .tk .st.bad{color:#ffb38f}
#cl .tk.done{border-color:#2e8b57}#cl .sol{margin-top:8px;background:var(--term,#061a20);border-radius:8px;padding:8px 10px;font:12px/1.5 ui-monospace,monospace;color:#b9f6c5;white-space:pre-wrap}
#cl .envb{background:#0d3442;border:1px dashed var(--ln,#22586a);border-radius:10px;padding:10px 12px;margin-bottom:12px;font-size:12.5px}#cl .envb pre{margin:6px 0 0;white-space:pre-wrap;overflow-wrap:anywhere;font:12px/1.5 ui-monospace,monospace;color:#cfe9ee}
#cl .envb .intro{color:var(--ice,#7fe3f0);margin-bottom:6px}
#cl .lab.wide{grid-template-columns:1fr;grid-template-rows:1fr}#cl .lab.wide .tasks{display:none}#cl .guiw{flex:1;position:relative;min-height:0;overflow:hidden}#cl .guiw[hidden]{display:none}#cl .tabs button.gui{color:#f0a030}#cl .term{display:flex;flex-direction:column;min-height:0;background:var(--term,#061a20)}
#cl .tabs{display:flex;flex-wrap:nowrap;min-width:0;gap:2px;background:#071e25;padding:6px 8px 0;align-items:flex-end}#cl .tabs button{flex:none;white-space:nowrap;border-radius:8px 8px 0 0;border-bottom:none;padding:6px 14px;font:12.5px ui-monospace,monospace;background:#0b2a33}
#cl .tabs button.on{background:var(--term,#061a20);color:var(--ice,#7fe3f0);border-color:var(--ice,#7fe3f0)}#cl .tabs [data-pw]{flex:none;border-radius:8px;margin:0 0 5px 8px;padding:4px 10px;font-size:12px;border-color:#7a2a20}#cl .tabs .kh{margin-left:auto;min-width:0;overflow:hidden;white-space:nowrap;text-overflow:ellipsis;color:#5d8791;font-size:11.5px;padding:0 4px 6px}
#cl .scr{flex:1;overflow:auto;padding:10px 12px;font:13.5px/1.42 ui-monospace,SFMono-Regular,Consolas,'Liberation Mono',monospace;color:#d6f3d0;white-space:pre-wrap;word-break:break-all;cursor:text}
#cl .scr .ln{display:flex}#cl .scr .ln span{white-space:pre}#cl .scr input{flex:1;background:transparent;border:0;outline:0;color:inherit;font:inherit;padding:0;caret-color:#7fe3f0;min-width:20px}
#cl .tm{font:600 15px ui-monospace,monospace;color:var(--gold,#ffd36b);padding:4px 10px;border:1px solid #5b4a1a;border-radius:8px}#cl .tm.low{color:#ff8a7a;border-color:#7a2a20}
#cl .mdl{position:fixed;inset:0;background:rgba(2,12,16,.72);display:flex;align-items:center;justify-content:center;z-index:950;padding:20px}
#cl .box{background:var(--p1,#0f3240);border:1px solid var(--ln,#22586a);border-radius:12px;width:min(920px,100%);max-height:92vh;display:flex;flex-direction:column}
#cl .box header{padding:10px 14px;border-bottom:1px solid var(--ln,#22586a);display:flex;gap:10px;align-items:center;font:13px ui-monospace,monospace}
#cl .box header .sp{flex:1}#cl .box textarea{flex:1;min-height:52vh;background:var(--term,#061a20);color:#e6f7e0;border:0;padding:12px;font:13.5px/1.45 ui-monospace,Consolas,monospace;resize:none;outline:0;tab-size:8}
#cl .box footer{padding:9px 14px;border-top:1px solid var(--ln,#22586a);display:flex;gap:8px;align-items:center}#cl .box footer .msg{color:#ffb38f;font-size:12.5px;flex:1}
#cl .rs{overflow:auto;padding:14px 18px}#cl .big{display:flex;align-items:baseline;gap:14px;margin-bottom:12px}#cl .big b{font-size:34px}#cl .big .pf{font-weight:700;padding:3px 12px;border-radius:20px}
#cl .pf.p{background:#1d5e3a;color:#b6f5cb}#cl .pf.f{background:#6b2620;color:#ffd0c6}
#cl .rs table{border-collapse:collapse;width:100%;font-size:13px}#cl .rs td{border-bottom:1px solid #16404d;padding:7px 6px;vertical-align:top}#cl .rs td.k{width:26px;font-size:16px}
#cl .rs details{margin-top:4px}#cl .rs summary{cursor:pointer;color:var(--ice,#7fe3f0);font-size:12px}
#cl .busy{padding:60px;text-align:center;color:var(--mut,#93b6be)}
@media (max-width:900px){#cl .lab{grid-template-columns:1fr;grid-template-rows:42% 58%}#cl .tasks{border-right:0;border-bottom:1px solid var(--ln,#22586a)}}
`;
function mount() {
  if (root) return root;
  const st = document.createElement('style'); st.textContent = css + (((window.PAN && window.PAN.guiCss) || '') + ((window.FGT && window.FGT.guiCss) || '') + ((window.CLQ && window.CLQ.css) || '')).replace(/(^|\})\s*([^{}]+)\{/g, (m, x, sel) => x + sel.split(',').map(v => '#cl ' + v.trim()).join(',') + '{'); document.head.appendChild(st);
  root = document.createElement('div'); root.id = 'cl'; root.hidden = true; root.setAttribute('role', 'dialog'); root.setAttribute('aria-label', 'Cert Lab'); document.body.appendChild(root);
  return root;
}
const open = () => { if (window.NACC && !window.NACC.user) { alert(t('noLogin')); return; } mount(); root.hidden = false; document.body.style.overflow = 'hidden'; if (LAB) showLab(); else home(); };
const closeAll = () => { if (window.CLQ) window.CLQ.stop(); if (window.NHIT) window.NHIT('/'); if (LAB) saveNow(); root.hidden = true; document.body.style.overflow = ''; clearInterval(timerT); };
window.CertLab = { open, close: closeAll };

/* ---------- home ---------- */
function home() {
  if (window.NHIT) window.NHIT('/certlab');
  clearInterval(timerT); if (window.CLQ) window.CLQ.stop();
  const sv = loadSaved(); const qsv = loadQuiz(); const H = hist().slice(0, 8);
  root.innerHTML = `<div class="top"><b>Cert<i>Lab</i></b><span style="color:var(--mut)">· ${esc(t('title'))}</span><span class="sp"></span><button data-x>${esc(t('close'))}</button></div>
  <div class="home"><h1>${esc(t('title'))}</h1><p class="sub">${esc(t('sub'))}</p>
  ${qsv ? `<div class="card" style="margin-bottom:16px;max-width:560px"><div class="vd">${esc(t('last'))}</div><h3>${esc((EXAMS.find(e => e.id === qsv.exam) || {}).name || qsv.exam)} · ${esc(qsv.mode === 'exam' ? t('exam') : t('practice'))}</h3><div class="code">${qsv.items.length} · ${new Date(qsv.started).toLocaleString()}</div><div class="act"><button class="pri" data-qresume>${esc(t('resume'))}</button><button data-qdel>${esc(t('del'))}</button></div></div>` : ''}
  ${sv ? `<div class="card" style="margin-bottom:16px;max-width:560px"><div class="vd">${esc(t('last'))}</div><h3>${esc((EXAMS.find(e => e.id === sv.exam) || {}).name || sv.exam)} · ${esc(sv.mode === 'exam' ? t('exam') : t('practice'))}</h3><div class="code">${sv.tasks.length} tasks · ${new Date(sv.started).toLocaleString()}</div><div class="act"><button class="pri" data-resume>${esc(t('resume'))}</button><button data-del>${esc(t('del'))}</button></div></div>` : ''}
  <div class="grid">${EXAMS.map(e => `<div class="card${e.live ? '' : ' off'}">${e.live ? '' : `<span class="soon">${esc(t('soon'))}</span>`}<div class="vd"><i style="background:${e.color}"></i>${esc(e.vendor)}</div><h3>${esc(e.name)}</h3><div class="code">${esc(e.code)} · ${esc(e.full)}</div><ul>${e.obj.map(o => `<li>${esc(o)}</li>`).join('')}</ul><div class="act">${e.live ? `<button class="pri" data-go="${e.id}">${esc(t('open'))}</button>` : ''}</div></div>`).join('')}</div>
  <div class="hist"><h3>${esc(t('hist'))}</h3>${H.length ? `<table>${H.map(h => `<tr><td>${new Date(h.at).toLocaleString()}</td><td>${esc(h.exam.toUpperCase())}</td><td>${esc(h.mode === 'exam' ? t('exam') : t('practice'))}</td><td><b>${h.score}</b>/${h.total}</td><td><span class="pf ${h.pass ? 'p' : 'f'}" style="padding:1px 8px;border-radius:12px">${esc(h.pass ? t('passed') : t('failed'))}</span></td></tr>`).join('')}</table>` : `<p style="color:var(--mut)">${esc(t('none'))}</p>`}</div></div>`;
  root.querySelector('[data-x]').onclick = closeAll;
  root.querySelectorAll('[data-go]').forEach(b => b.onclick = () => setup(b.dataset.go));
  const rb = root.querySelector('[data-resume]'); if (rb) rb.onclick = () => resume(sv);
  const qb = root.querySelector('[data-qresume]'); if (qb) qb.onclick = () => quizShow(qsv);
  const qd = root.querySelector('[data-qdel]'); if (qd) qd.onclick = () => { if (confirm(t('delQ'))) { localStorage.removeItem(QKEY); home(); } };
  const db = root.querySelector('[data-del]'); if (db) db.onclick = () => { if (confirm(t('delQ'))) { localStorage.removeItem(KEY); home(); } };
}
function setup(id) { if (window.CLQ) window.CLQ.stop();
  const e = EXAMS.find(x => x.id === id);
  root.innerHTML = `<div class="top"><button data-b>${esc(t('back'))}</button><b>${esc(e.name)}</b><span style="color:var(--mut)">${esc(e.code)}</span><span class="sp"></span><button data-x>${esc(t('close'))}</button></div>
  <div class="home"><div class="setup"><h1>${esc(e.full)}</h1><p class="sub">${e.kind === 'quiz' ? '' : esc(t('note3'))} ${esc(e.kind === 'ios' ? t(NK(e.id) + 'N1') : e.kind === 'quiz' ? t('qN1') + ' ' + (((window.CLQ_BANKS || {})[e.bank] || {}).n || '') + ' ' + t('qMore') + '.' : t(e.id === 'rhce' ? 'ceN1' : e.id === 'devops' ? 'doN1' : 'note1'))}</p>
  <h3>${esc(t('mode'))}</h3><div class="opt"><label><input type="radio" name="m" value="exam" checked><span><b>${esc(t('exam'))}</b><small>${esc(t('examD').replace('%m', e.minutes).replace('%p', e.pass))}</small></span></label><label><input type="radio" name="m" value="practice"><span><b>${esc(t('practice'))}</b><small>${esc(t('practiceD'))}</small></span></label></div>
  <button class="pri" data-c>${esc(t('create'))}</button></div></div>`;
  root.querySelector('[data-b]').onclick = home; root.querySelector('[data-x]').onclick = closeAll;
  root.querySelector('[data-c]').onclick = () => { const m = root.querySelector('input[name=m]:checked').value; if (e.kind === 'quiz') { if (loadQuiz() && !confirm(t('delQ'))) return; return quizNew(e, m); } if (loadSaved() && !confirm(t('delQ'))) return; create(id, m); };
}
async function aiPlan(exam) {
  const r = await fetch('/api/ai', { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-NetOps': '1' }, body: JSON.stringify({ kind: 'cert', exam, lang: L(), seed: Math.random() * 1e9 | 0 }) });
  if (!r.ok) throw new Error('ai ' + r.status); const j = await r.json(); if (!j || !Array.isArray(j.picks)) throw new Error('bad');
  const vals = {}; const ids = []; for (const p of j.picks) { if (typeof p.id !== 'string') continue; ids.push(p.id); vals[p.id] = p.vals || {}; }
  return { ids, vals, intro: typeof j.intro === 'string' ? j.intro.slice(0, 400) : '' };
}
// the AI builds the variant; when it is off, slow or fails, the local generator builds one without asking
async function create(exam, mode) {
  root.innerHTML = `<div class="busy">${esc(t('creating'))}</div>`;
  let plan = null; const aiNote = '';
  try { plan = await Promise.race([aiPlan(exam), new Promise((_, no) => setTimeout(() => no(new Error('timeout')), 20000))]); } catch (e) { plan = null; }
  if ((EXAMS.find(x => x.id === exam) || {}).kind === 'ios') return createIos(exam, mode, plan);
  const B = RX(exam).build(plan || {});
  LAB = { kind: 'rhel', exam, mode, W: B.W, tasks: B.tasks.map(x => ({ id: x.id, node: x.node, pts: x.pts, p: x.p, text: x.text })), intro: B.intro, pass: B.pass, total: B.total, minutes: B.minutes, started: Date.now(), endAt: mode === 'exam' ? Date.now() + B.minutes * 60000 : 0, helped: {}, checked: {}, ai: !!plan, aiNote, tab: 0, sess: [] };
  if (exam === 'rhce') { const x = newSess('control'); x.out = BAN; LAB.sess.push(x); consolePrompt(x, false); Object.assign(x.ctx.control, { user: 'student', cwd: '/home/student' }); x.out += 'control login: student\nPassword: \nLast login: Fri Dec 18 08:58:31 on tty1\n'; }
  else for (const nm of (exam === 'devops' ? ['node1'] : ['node1', 'node2'])) { const x = newSess(nm); x.out = BAN; LAB.sess.push(x); consolePrompt(x, nm === 'node2'); if (nm === 'node1') x.out += 'node1 login: root\nPassword: \nLast login: Fri Dec 18 08:58:31 on tty1\n'; }
  saveNow(); showLab();
}
function resume(sv) {
  if (sv.kind === 'ios') return resumeIos(sv);
  LAB = Object.assign({}, sv, { W: revive(sv.W) });
  LAB.sess = sv.sess.map(s => Object.assign(newSess(s.home), s, { hi: -1 }));
  for (const x of LAB.sess) { const n = node(x.home); const c = x.ctx[x.cur];
    if (n.boot === 'grub') { const o = R.bootWith(n, '', io(x)); x.out += o + '\n'; }
    if (x.cur === x.home && (n.boot === 'emergency' || (c && c.wait === 'login'))) consolePrompt(x, true); }
  showLab();
}
const BAN = 'Red Hat Enterprise Linux 9.4 (Plow)\nKernel 5.14.0-427.13.1.el9_4.x86_64 on an x86_64\n\n';
function newSess(nm) { return { home: nm, cur: nm, out: '', hist: [], hi: -1, ctx: {}, bootN: 0 }; }
// put a console (session at its own node) at the login prompt, or the emergency prompt when the node is in emergency mode
function consolePrompt(x, login) { const hn = node(x.home); const keep = hn.pending; hn.pending = null;
  if (hn.boot === 'emergency') R.emergencyLogin(hn); else if (login) R.loginPrompt(hn);
  x.ctx[x.home] = { user: 'root', cwd: '/root', stack: [], sshUser: null, rtHost: null, pending: hn.pending, bootN: hn.bootN }; hn.pending = keep; x.cur = x.home; x.bootN = hn.bootN || 0; }

/* ---------- per-session state on shared nodes ---------- */
const CTX = ['user', 'cwd', 'stack', 'sshUser', 'rtHost', 'pending'];
const node = nm => LAB.W.nodes[nm];
const load = s => { const n = node(s.cur); const c = s.ctx[s.cur]; if (c) for (const k of CTX) n[k] = c[k] === undefined ? (k === 'stack' ? [] : null) : c[k]; else { n.user = 'root'; n.cwd = '/root'; n.stack = []; n.sshUser = null; n.rtHost = n.rtHost || null; n.pending = null; } return n; };
const store = (s, nm) => { const n = node(nm); s.ctx[nm] = {}; for (const k of CTX) s.ctx[nm][k] = n[k]; n.pending = null; };
function io(s) {
  return {
    console: s.cur === s.home,
    print: x => { s.out += x.replace(/\n?$/, '\n'); render(s); },
    refresh: () => { store(s, s.cur); render(s); save(); },
    clear: () => { s.out = ''; },
    edit: o => editor(s, o),
    ssh: (T, u, host) => { const from = s.cur; if (T.name === from) { T.stack.push({ user: T.user, cwd: T.cwd, remote: host, from }); } else { store(s, from); T.stack = [{ user: 'root', cwd: '/root', remote: host, from }]; T.pending = null; T.rtHost = null; } T.user = u; T.cwd = T.users[u].home; T.sshUser = u; s.cur = T.name; },
    leave: p => { const was = s.cur; if (p.from && p.from !== was) { store(s, was); delete s.ctx[was]; s.cur = p.from; load(s); } },
    isRemote: n => n.name !== s.home,
    leaveAll: n => { delete s.ctx[n.name]; s.cur = s.home; load(s); return s.home; }
  };
}
function runLine(s, line) {
  let n = load(s);
  const prompt = n.pending ? n.pending.prompt : R.prompt(n);
  const shown = n.pending && n.pending.secret ? '' : line;
  s.out += prompt + shown + '\n';
  let out = '';
  try {
    if (n.pending) { const p = n.pending; n.pending = null; out = p.cb(line) || ''; }
    else if (line.trim()) { s.hist.push(line); s.hi = -1; const before = s.cur; const wasTop = !n.stack.length; out = R.run(n, line, io(s));
      if (/^\s*(exit|logout)\s*$/.test(line) && wasTop && s.cur === s.home && before === s.home && n.boot === 'up') { R.loginPrompt(n); out = (out || '') + '\n'; } }
  } catch (e) { out = (e && e.msg) || ('lab error: ' + (e && e.message)); console.error(e); }
  if (out) s.out += out.replace(/\n?$/, '\n');
  store(s, s.cur); s.ctx[s.cur].bootN = node(s.cur).bootN; if (s.cur === s.home) s.bootN = node(s.home).bootN || 0;
  syncOthers(s); render(s); save();
}
// other sessions: a remote shell on a rebooted node is closed; a console of a node rebooted from elsewhere shows the login prompt
function syncOthers(s) {
  for (const x of LAB.sess) { if (x === s) continue;
    if (x.cur !== x.home && x.ctx[x.cur] && node(x.cur).bootN !== x.ctx[x.cur].bootN) { x.out += 'Connection to ' + x.cur + ' closed by remote host.\n'; delete x.ctx[x.cur]; x.cur = x.home; }
    if (x.cur === x.home && (node(x.home).bootN || 0) !== x.bootN) { x.out += '\n' + BAN; consolePrompt(x, true); } }
}

/* ---------- lab screen ---------- */
const ENV = W => LAB && LAB.exam === 'rhce' ? R.rhceEnv(W) : LAB && LAB.exam === 'devops' && R.devopsEnv ? R.devopsEnv(W) : `node1.lab.example.com  172.25.250.10   root password: redhat (console)
node2.lab.example.com  172.25.250.11   root password: unknown
network 172.25.250.0/24 · gateway, DNS 172.25.250.254
classroom.example.com / content.example.com  172.25.254.254
registry: ${W.registry}`;
function showLab() { if (window.CLQ) window.CLQ.stop();
  if (window.NHIT) window.NHIT('/certlab/' + LAB.exam);
  if (isIos()) return showIos();
  const e = EXAMS.find(x => x.id === LAB.exam);
  root.innerHTML = `<div class="top"><b>Cert<i>Lab</i></b><span>${esc(e.name)} · ${esc(e.code)} · ${esc(LAB.mode === 'exam' ? t('exam') : t('practice'))}${LAB.ai ? ' · AI' : ''}</span><span class="sp"></span>${LAB.mode === 'exam' ? '<span class="tm" data-tm></span>' : ''}<button class="pri" data-fin>${esc(LAB.mode === 'exam' ? t('finish') : t('res'))}</button><button data-exit>${esc(t('exit'))}</button></div>
  <div class="lab"><div class="tasks"><div class="envb">${LAB.aiNote ? `<div style="color:var(--gold)">${esc(LAB.aiNote)}</div>` : ''}${LAB.intro ? `<div class="intro">${esc(LAB.intro)}</div>` : ''}<b>${esc(t('env'))}</b><pre>${esc(ENV(LAB.W))}</pre><div style="margin-top:6px;color:var(--mut)">• ${esc(t(LAB.exam === 'rhce' ? 'ceN1' : LAB.exam === 'devops' ? 'doN1' : 'note1'))}<br>• ${esc(t(LAB.exam === 'rhce' ? 'ceN2' : LAB.exam === 'devops' ? 'doN2' : 'note2'))}</div></div>
  <h3 style="margin:4px 0 10px">${esc(t('tasks'))} (${LAB.tasks.length})</h3>${LAB.tasks.map((x, i) => `<div class="tk${LAB.checked[x.id] === true ? ' done' : ''}" data-t="${x.id}"><h4>Task ${i + 1} <span class="nd">${x.node}</span><span class="pts">${x.pts} pts</span></h4><pre>${esc(x.text)}</pre>${LAB.mode === 'practice' ? `<div class="row"><button data-ck="${x.id}">${esc(t('check'))}</button><button data-sl="${x.id}">${esc(t('sol'))}</button><span class="st" data-st="${x.id}"></span></div><div data-so="${x.id}"></div>` : ''}</div>`).join('')}</div>
  <div class="term"><div class="tabs">${LAB.sess.map((s, i) => `<button data-tab="${i}" class="${i === LAB.tab ? 'on' : ''}">${s.home} console</button>`).join('')}<button data-pw title="Ctrl-Alt-Del">⟳ ${esc(t('reboot'))}</button><span class="kh">${esc(t('keys'))}</span></div><div class="scr" data-scr></div><div class="guiw" data-gw hidden></div></div></div>`;
  root.querySelector('[data-exit]').onclick = () => { if (confirm(t('exitQ'))) { saveNow(); LAB = null; home(); } };
  root.querySelector('[data-fin]').onclick = () => { if (LAB.mode === 'practice' || confirm(t('confirmFin'))) finish(); };
  root.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { LAB.tab = +b.dataset.tab; root.querySelectorAll('[data-tab]').forEach(x => x.classList.toggle('on', x === b)); render(LAB.sess[LAB.tab]); });
  root.querySelector('[data-pw]').onclick = () => { const s = LAB.sess[LAB.tab]; if (!confirm(t('rebootQ').replace('%s', s.home))) return; powerCycle(s); };
  root.querySelectorAll('[data-ck]').forEach(b => b.onclick = () => checkOne(b.dataset.ck));
  root.querySelectorAll('[data-sl]').forEach(b => b.onclick = () => { const id = b.dataset.sl; LAB.helped[id] = 1; const tk = LAB.tasks.find(x => x.id === id); root.querySelector(`[data-so="${id}"]`).innerHTML = `<div class="sol">${esc(RX(LAB.exam).T[id].sol(tk.p, LAB.W).join('\n'))}</div>`; save(); });
  for (const [id, v] of Object.entries(LAB.checked)) { const el = root.querySelector(`[data-st="${id}"]`); if (el) { el.className = 'st ' + (v === true ? 'ok' : 'bad'); el.textContent = v === true ? '✔ ' + t('ok') : '✘ ' + v; } }
  const scr = root.querySelector('[data-scr]'); scr.onclick = () => { if (!getSelection().toString()) { const i = scr.querySelector('input'); i && i.focus(); } };
  render(LAB.sess[LAB.tab]);
  clearInterval(timerT); if (LAB.mode === 'exam') { const tick = () => { const ms = LAB.endAt - Date.now(); const el = root.querySelector('[data-tm]'); if (!el) return; if (ms <= 0) { clearInterval(timerT); alert(t('timeUp')); finish(); return; } const m = Math.floor(ms / 60000), sc = Math.floor(ms / 1000) % 60; el.textContent = String(Math.floor(m / 60)).padStart(1, '0') + ':' + String(m % 60).padStart(2, '0') + ':' + String(sc).padStart(2, '0') + ' ' + t('left'); el.classList.toggle('low', ms < 15 * 60000); }; tick(); timerT = setInterval(tick, 1000); }
}
// the console's power button: reboot the node into the GRUB menu, whatever state it is in
function powerCycle(s) {
  if (s.cur !== s.home) { delete s.ctx[s.cur]; s.cur = s.home; }
  delete s.ctx[s.home]; const n = load(s); n.pending = null;
  s.out += '\n' + R.reboot(n, io(s), true).replace(/^[\s\S]*?reboot: Restarting system\n\n/, '') + '\n';
  store(s, s.home); s.ctx[s.home].bootN = n.bootN; s.bootN = n.bootN || 0; syncOthers(s); render(s); save();
}
function render(s) {
  if (!root || !LAB || LAB.sess[LAB.tab] !== s) return; const scr = root.querySelector('[data-scr]'); if (!scr) return;
  const n = load(s); const pend = n.pending; const pr = pend ? pend.prompt : R.prompt(n); n.pending = null; if (s.ctx[s.cur]) s.ctx[s.cur].pending = pend;
  const lines = pr.split('\n'); const last = lines.pop();
  scr.innerHTML = ''; const pre = document.createElement('div'); pre.textContent = s.out + (lines.length ? lines.join('\n') + '\n' : ''); scr.appendChild(pre);
  const ln = document.createElement('div'); ln.className = 'ln'; const sp = document.createElement('span'); sp.textContent = last; const inp = document.createElement('input');
  inp.type = pend && pend.secret ? 'password' : 'text'; inp.autocomplete = 'off'; inp.spellcheck = false; inp.setAttribute('autocapitalize', 'off'); inp.setAttribute('aria-label', 'terminal input');
  ln.append(sp, inp); scr.appendChild(ln); scr.scrollTop = scr.scrollHeight; inp.focus({ preventScroll: true });
  inp.onkeydown = ev => {
    if (ev.key === 'Enter') { ev.preventDefault(); runLine(s, inp.value); return; }
    if (ev.key === 'ArrowUp' || ev.key === 'ArrowDown') { ev.preventDefault(); if (!s.hist.length) return; s.hi = s.hi < 0 ? s.hist.length : s.hi; s.hi = Math.max(0, Math.min(s.hist.length, s.hi + (ev.key === 'ArrowUp' ? -1 : 1))); inp.value = s.hist[s.hi] || ''; return; }
    if (ev.key === 'Tab') { ev.preventDefault(); complete(s, inp); return; }
    if (ev.ctrlKey && (ev.key === 'c' || ev.key === 'C') && !getSelection().toString()) { ev.preventDefault(); const n2 = load(s); s.out += (n2.pending ? n2.pending.prompt : R.prompt(n2)) + inp.value + '^C\n'; if (n2.pending && !/login: $|Password: $/.test(n2.pending.prompt)) n2.pending = null; store(s, s.cur); render(s); return; }
    if (ev.ctrlKey && (ev.key === 'l' || ev.key === 'L')) { ev.preventDefault(); s.out = ''; render(s); return; }
    if (ev.ctrlKey && (ev.key === 'd' || ev.key === 'D') && !inp.value) { ev.preventDefault(); runLine(s, 'exit'); }
  };
}
function complete(s, inp) {
  const n = load(s); const v = inp.value; const m = v.match(/(\S*)$/); const word = m[1]; const first = !/\S\s/.test(v.slice(0, v.length - word.length) + ' ') || v.trim() === word;
  let cands = [];
  if (first && !word.includes('/')) cands = Object.keys(R.C).filter(c => c.startsWith(word));
  else { const d = word.includes('/') ? word.slice(0, word.lastIndexOf('/') + 1) : ''; const base = word.slice(d.length); const dirp = R.abs(n, d || '.'); cands = R.kids(n, dirp).filter(k => k.startsWith(base) && (base.startsWith('.') || !k.startsWith('.'))).map(k => d + k + (n.fs[R.norm(dirp + '/' + k)] && n.fs[R.norm(dirp + '/' + k)].t === 'd' ? '/' : '')); }
  store(s, s.cur);
  if (cands.length === 1) inp.value = v.slice(0, v.length - word.length) + cands[0] + (cands[0].endsWith('/') ? '' : ' ');
  else if (cands.length > 1) { let p = cands[0]; for (const c of cands) while (!c.startsWith(p)) p = p.slice(0, -1); if (p.length > word.length) inp.value = v.slice(0, v.length - word.length) + p; else { const n2 = load(s); s.out += R.prompt(n2) + v + '\n' + cands.map(c => c.split('/').filter(Boolean).pop() + (c.endsWith('/') ? '/' : '')).join('  ') + '\n'; store(s, s.cur); const keep = inp.value; render(s); root.querySelector('[data-scr] input').value = keep; } }
}
function editor(s, o) {
  const d = document.createElement('div'); d.className = 'mdl';
  d.innerHTML = `<div class="box"><header><span>${o.grub ? esc(t('grub')) : 'vim'}</span><b>${esc(o.path)}</b>${o.ro ? `<span style="color:#ffb38f">[readonly]</span>` : ''}<span class="sp"></span></header><textarea spellcheck="false"></textarea><footer><span class="msg"></span><button data-q>${esc(t('quit'))}</button><button class="pri" data-w>${esc(o.grub ? t('grubSave') : t('save'))}</button></footer></div>`;
  root.appendChild(d); const ta = d.querySelector('textarea'); ta.value = o.text || ''; ta.focus(); ta.setSelectionRange(0, 0); ta.scrollTop = 0;
  const done = () => { d.remove(); render(s); };
  const quit = () => { if (o.cancel) { load(s); o.cancel(); store(s, s.cur); } done(); };
  const persist = () => { if (o.ro) { d.querySelector('.msg').textContent = 'E45: ' + t('ro'); return false; } let txt = ta.value; if (!o.grub && txt && !txt.endsWith('\n')) txt += '\n';
    load(s); try { o.save(txt); } catch (e) { store(s, s.cur); d.querySelector('.msg').textContent = (e && e.msg) || String(e); return false; } store(s, s.cur); s.ctx[s.cur].bootN = node(s.cur).bootN; if (s.cur === s.home) s.bootN = node(s.home).bootN || 0; syncOthers(s); if (!o.grub) s.out += '"' + o.path + '" ' + (txt.split('\n').length - 1) + 'L, ' + txt.length + 'B written\n'; save(); return true; };
  const write = () => { if (persist()) done(); };
  // vim keys (Esc = normal mode, :wq / :q!) everywhere but the GRUB editor, where Esc still leaves without saving
  const vim = !o.grub && window.DVO && window.DVO.vimKeys ? window.DVO.vimKeys(ta, { msg: x => { d.querySelector('.msg').textContent = x; }, save: write, quit, write: persist }) : null;
  d.querySelector('[data-q]').onclick = quit; d.querySelector('[data-w]').onclick = write;
  ta.onkeydown = ev => { if (ev.key === 'Tab' && !ta.readOnly) { ev.preventDefault(); const a = ta.selectionStart; ta.setRangeText(/\.(ya?ml|j2|cfg)$|inventory|hosts$/.test(o.path || '') || (LAB && LAB.exam === 'rhce') ? '  ' : '\t', a, ta.selectionEnd, 'end'); } else if ((ev.ctrlKey && (ev.key === 's' || ev.key === 'x')) ) { ev.preventDefault(); write(); } else if (ev.key === 'Escape' && !vim) { ev.preventDefault(); quit(); } };
}
function checkOne(id) {
  const G = grade(); const r = G.res.find(x => x.id === id); LAB.checked[id] = r.ok ? true : r.why;
  const el = root.querySelector(`[data-st="${id}"]`); el.className = 'st ' + (r.ok ? 'ok' : 'bad'); el.textContent = r.ok ? '✔ ' + t('ok') : '✘ ' + r.why;
  root.querySelector(`[data-t="${id}"]`).classList.toggle('done', r.ok); save();
}
function finish() {
  clearInterval(timerT); saveNow();
  const G = grade(); const tk = id => LAB.tasks.findIndex(x => x.id === id) + 1;
  const h = hist(); h.unshift({ at: Date.now(), exam: LAB.exam, mode: LAB.mode, score: G.score, total: LAB.total, pass: G.pass, mins: Math.round((Date.now() - LAB.started) / 60000) }); localStorage.setItem(HKEY, JSON.stringify(h.slice(0, 30)));
  const isExam = LAB.mode === 'exam';
  const d = document.createElement('div'); d.className = 'mdl';
  d.innerHTML = `<div class="box"><header><b>${esc(t('res'))}</b><span class="sp"></span><button data-c>${esc(t('close'))}</button></header><div class="rs"><div class="big"><b>${G.score} / ${LAB.total}</b><span class="pf ${G.pass ? 'p' : 'f'}">${esc(G.pass ? t('passed') : t('failed'))}</span><span style="color:var(--mut)">${esc(t('pass'))}: ${LAB.pass}</span></div>
  <table>${G.res.map(r => `<tr><td class="k">${r.ok ? '✅' : '❌'}</td><td><b>Task ${tk(r.id)}</b> · ${esc(r.topic || RX(LAB.exam).T[r.id].topic)}${LAB.helped[r.id] ? ` <i style="color:var(--gold)">(${esc(t('solShown'))})</i>` : ''}${r.ok ? '' : `<div style="color:#ffb38f;margin-top:3px">${esc(t('why'))}: ${esc(r.why)}</div>`}<details><summary>${esc(t('sol'))}</summary><div class="sol">${esc(r.sol.join('\n'))}</div></details></td><td style="text-align:right;white-space:nowrap">${r.ok ? r.pts : 0}/${r.pts}</td></tr>`).join('')}</table>
  <div style="display:flex;gap:8px;margin-top:14px">${isExam ? `<button class="pri" data-new>${esc(t('again'))}</button>` : ''}<button data-c2>${esc(isExam ? t('back') : t('close'))}</button></div></div></div>`;
  root.appendChild(d);
  if (isExam) { localStorage.removeItem(KEY); const ex = LAB.exam; LAB = null; d.querySelector('[data-c]').onclick = d.querySelector('[data-c2]').onclick = () => { d.remove(); home(); }; d.querySelector('[data-new]').onclick = () => { d.remove(); setup(ex); }; }
  else { d.querySelector('[data-c]').onclick = d.querySelector('[data-c2]').onclick = () => { d.remove(); (isIos() ? renderIos : render)(LAB.sess[LAB.tab]); }; }
}

// each IOS exam brings its own world, task set, grader and topology sheet
const IOSX = () => IOS ? { ccna: { build: IOS.buildCcna, grade: IOS.gradeCcna, env: IOS.ccnaEnv, sol: (id, G) => IOS.CCNA.T[id].sol(G), devs: ['R1', 'R2', 'SW1', 'SW2', 'PC1', 'PC2', 'PC3', 'PC4'] },
  ccnp: { build: IOS.buildCcnp, grade: IOS.gradeCcnp, env: IOS.ccnpEnv, sol: (id, G) => IOS.ccnpSol(id, G), devs: ['R1', 'R2', 'BR', 'DSW1', 'DSW2', 'PC1', 'PC2', 'PC3', 'MGMT'] },
  pcnse: PAN && PAN.buildPcnse ? { build: PAN.buildPcnse, grade: PAN.gradePcnse, env: PAN.pcnseEnv, sol: (id, G) => PAN.pcnseSol(id, G), devs: ['FW', 'CLIENT', 'GUEST', 'WEB', 'INTERNET', 'BRANCH'] } : undefined,
  nse4: FGT && FGT.buildNse4 ? { build: FGT.buildNse4, grade: L => FGT.gradeNse4(L, L.sess.some(s => s.home === 'FW' && s.S.stack.some(f => f.mode === 'cfg' || (f.cx && f.cx.length)))), env: FGT.nse4Env, sol: (id, G) => FGT.nse4Sol(id, G), devs: ['FW', 'CLIENT', 'GUEST', 'WEB', 'INTERNET', 'BRANCH'] } : undefined } : {};
const IX = () => IOSX()[LAB.exam] || IOSX().ccna;
const RX = ex => ex === 'devops' && R.buildDevops ? { build: R.buildDevops, grade: R.gradeDevops, T: R.DEVOPS.T } : ex === 'rhce' && R.buildRhce ? { build: R.buildRhce, grade: R.gradeRhce, T: R.RHCE.T } : { build: R.buildRhcsa, grade: R.gradeRhcsa, T: R.RHCSA.T };
const grade = () => isIos() ? IX().grade(LAB) : RX(LAB.exam).grade(LAB);

/* ---------- Cisco IOS labs ---------- */
const IOS_BAN = d => SIM() === PAN ? PAN.banner(d) : SIM() === FGT && FGT ? FGT.banner(d) : d.kind === 'pc' ? 'Welcome to Virtual PC Simulator, version 0.8.3\nPress \'?\' to get help.\n\n' : '\n' + d.c.host + ' con0 is now available\n\nPress RETURN to get started.\n\n';
if (IOS) { const orl = IOS.reloadDev; IOS.reloadDev = d => { orl(d); d.rt.boots = (d.rt.boots || 0) + 1; }; }
function createIos(exam, mode, plan) {
  const B = (IOSX()[exam] || IOSX().ccna).build(plan || {});
  LAB = { kind: 'ios', exam, mode, W: B.W, G: B.G, tasks: B.tasks, intro: B.intro, pass: B.pass, total: B.total, minutes: B.minutes, started: Date.now(), endAt: mode === 'exam' ? Date.now() + B.minutes * 60000 : 0, helped: {}, checked: {}, ai: !!plan, aiNote: '', tab: 0, sess: [] };
  for (const nm of IX().devs) { const d = LAB.W.devs[nm]; LAB.sess.push({ home: nm, out: IOS_BAN(d), hist: [], hi: -1, boots: d.rt.boots || 0, S: SIM().session(d) }); }
  saveNow(); showIos();
}
function resumeIos(sv) {
  const W = (sv.exam === 'pcnse' && PAN ? PAN : sv.exam === 'nse4' && FGT ? FGT : IOS).revive(sv.W);
  LAB = Object.assign({}, sv, { W, sess: sv.sess.map(s => ({ home: s.home, out: s.out, hist: s.hist || [], hi: -1, boots: s.boots || 0, S: { home: s.home, pending: null, stack: s.stack.map(f => ({ d: W.devs[f.d], mode: f.mode, ctx: f.ctx, b: f.b, remote: f.remote, cx: [] })) } })) });
  showIos();
}
const iosPrompt = s => SIM().prompt(s.S);
function showIos() {
  const e = EXAMS.find(x => x.id === LAB.exam);
  root.innerHTML = `<div class="top"><b>Cert<i>Lab</i></b><span>${esc(e.name)} · ${esc(e.code)} · ${esc(LAB.mode === 'exam' ? t('exam') : t('practice'))}${LAB.ai ? ' · AI' : ''}</span><span class="sp"></span>${LAB.mode === 'exam' ? '<span class="tm" data-tm></span>' : ''}<button class="pri" data-fin>${esc(LAB.mode === 'exam' ? t('finish') : t('res'))}</button><button data-exit>${esc(t('exit'))}</button></div>
  <div class="lab"><div class="tasks"><div class="envb">${LAB.intro ? `<div class="intro">${esc(LAB.intro)}</div>` : ''}<b>${esc(t('env'))}</b><pre>${esc(IX().env(LAB.G))}</pre><div style="margin-top:6px;color:var(--mut)">• ${esc(t(NK(LAB.exam) + 'N1'))}<br>• ${esc(t(NK(LAB.exam) + 'N2'))}</div></div>
  <h3 style="margin:4px 0 10px">${esc(t('tasks'))} (${LAB.tasks.length})</h3>${LAB.tasks.map((x, i) => `<div class="tk${LAB.checked[x.id] === true ? ' done' : ''}" data-t="${x.id}"><h4>Task ${i + 1} <span class="nd">${esc(x.node)}</span><span class="pts">${x.pts} pts</span></h4><pre>${esc(x.text)}</pre>${LAB.mode === 'practice' ? `<div class="row"><button data-ck="${x.id}">${esc(t('check'))}</button><button data-sl="${x.id}">${esc(t('sol'))}</button><span class="st" data-st="${x.id}"></span></div><div data-so="${x.id}"></div>` : ''}</div>`).join('')}</div>
  <div class="term"><div class="tabs" style="overflow-x:auto">${LAB.sess.map((s, i) => `<button data-tab="${i}" class="${i === LAB.tab && !LAB.gui ? 'on' : ''}">${s.home}</button>`).join('')}${hasGui() ? `<button data-gui class="gui${LAB.gui ? ' on' : ''}">${esc(t('webui'))}</button>` : ''}<button data-wide title="tasks panel">⇔</button><button data-pw title="power cycle">⟳ ${esc(t('reboot'))}</button><span class="kh">${esc(t(LAB.exam === 'pcnse' ? 'panKeys' : 'iosKeys'))}</span></div><div class="scr" data-scr></div><div class="guiw" data-gw hidden></div></div></div>`;
  root.querySelector('[data-exit]').onclick = () => { if (confirm(t('exitQ'))) { saveNow(); LAB = null; home(); } };
  root.querySelector('[data-fin]').onclick = () => { if (LAB.mode === 'practice' || confirm(t('confirmFin'))) finish(); };
  const pw = root.querySelector('[data-pw]'); const pwState = () => { pw.disabled = !!LAB.gui || LAB.W.devs[LAB.sess[LAB.tab].home].kind === 'pc'; };
  root.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => { LAB.gui = false; LAB.tab = +b.dataset.tab; root.querySelectorAll('[data-tab],[data-gui]').forEach(x => x.classList.toggle('on', x === b)); pwState(); showGui(); renderIos(LAB.sess[LAB.tab]); });
  root.querySelector('[data-wide]').onclick = () => { root.querySelector('.lab').classList.toggle('wide'); };
  const gb = root.querySelector('[data-gui]'); if (gb) gb.onclick = () => { LAB.gui = true; root.querySelectorAll('[data-tab],[data-gui]').forEach(x => x.classList.toggle('on', x === gb)); pwState(); showGui(); };
  pw.onclick = () => { const s = LAB.sess[LAB.tab]; if (!confirm(t('rebootIosQ').replace('%s', s.home))) return; const d = LAB.W.devs[s.home]; s.S.stack = [s.S.stack[0]]; s.S.pending = null; s.out += SIM().reload({ d, S: s.S }) + '\n'; s.boots = d.rt.boots; syncIos(s); renderIos(s); save(); };
  pwState();
  root.querySelectorAll('[data-ck]').forEach(b => b.onclick = () => checkOne(b.dataset.ck));
  root.querySelectorAll('[data-sl]').forEach(b => b.onclick = () => { const id = b.dataset.sl; LAB.helped[id] = 1; root.querySelector(`[data-so="${id}"]`).innerHTML = `<div class="sol">${esc(SIM().solText(IX().sol(id, LAB.G)).join('\n'))}</div>`; save(); });
  for (const [id, v] of Object.entries(LAB.checked)) { const el = root.querySelector(`[data-st="${id}"]`); if (el) { el.className = 'st ' + (v === true ? 'ok' : 'bad'); el.textContent = v === true ? '✔ ' + t('ok') : '✘ ' + v; } }
  const scr = root.querySelector('[data-scr]'); scr.onclick = () => { if (!getSelection().toString()) { const i = scr.querySelector('input'); i && i.focus(); } };
  showGui(); renderIos(LAB.sess[LAB.tab]);
  clearInterval(timerT); if (LAB.mode === 'exam') { const tick = () => { const ms = LAB.endAt - Date.now(); const el = root.querySelector('[data-tm]'); if (!el) return; if (ms <= 0) { clearInterval(timerT); alert(t('timeUp')); finish(); return; } const m = Math.floor(ms / 60000), sc = Math.floor(ms / 1000) % 60; el.textContent = Math.floor(m / 60) + ':' + String(m % 60).padStart(2, '0') + ':' + String(sc).padStart(2, '0') + ' ' + t('left'); el.classList.toggle('low', ms < 15 * 60000); }; tick(); timerT = setInterval(tick, 1000); }
}
function runIos(s, line) {
  const S = s.S; const pend = S.pending; s.out += iosPrompt(s) + (pend && pend.secret ? '' : line) + '\n';
  if (!pend && line.trim()) { s.hist.push(line); s.hi = -1; }
  let out = ''; try { out = SIM().run(S, line, {}); } catch (e) { out = (e && e.msg) || ('lab error: ' + (e && e.message)); console.error(e); }
  if (out) s.out += out.replace(/\n?$/, '\n');
  s.boots = LAB.W.devs[s.home].rt.boots || 0; syncIos(s); renderIos(s); save();
}
// console messages of other devices, closed SSH sessions, and consoles of devices that were reloaded from elsewhere
function syncIos(s) {
  for (const x of LAB.sess) { const hd = LAB.W.devs[x.home]; if (hd.kind === 'pc') continue;
    for (let i = 1; i < x.S.stack.length; i++) { const f = x.S.stack[i]; if (f.b === undefined) f.b = f.d.rt.boots || 0; else if (f.b !== (f.d.rt.boots || 0)) { x.out += '\n[Connection to ' + f.d.c.host + ' closed by foreign host]\n'; x.S.stack.length = i; x.S.pending = null; break; } }
    if (x !== s && (hd.rt.boots || 0) !== x.boots) { x.boots = hd.rt.boots || 0; x.S.stack = [{ d: hd, mode: 'user', ctx: null }]; x.S.pending = null; x.out += '\n' + IOS_BAN(hd); }
    if (hd.rt.logBuf && hd.rt.logBuf.length) { x.out += hd.rt.logBuf.splice(0).join('\n') + '\n'; } }
}
// PAN-OS web interface of the firewall (shares the candidate configuration with the CLI)
const GUI = () => LAB && LAB.exam === 'pcnse' && PAN && PAN.gui ? PAN : LAB && LAB.exam === 'nse4' && FGT && FGT.gui ? FGT : null;
const hasGui = () => !!GUI();
function showGui() {
  const gw = root.querySelector('[data-gw]'), scr = root.querySelector('[data-scr]'); if (!gw || !scr) return;
  const on = hasGui() && !!LAB.gui; gw.hidden = !on; scr.hidden = on; const kh = root.querySelector('.kh'); if (kh) kh.style.visibility = on ? 'hidden' : '';
  if (!on) { gw.innerHTML = ''; return; }
  const fw = LAB.W.devs.FW; GUI().gui(gw, fw, () => { syncIos(null); save(); });
}
function renderIos(s) {
  if (!root || !LAB || LAB.gui || LAB.sess[LAB.tab] !== s) return; const scr = root.querySelector('[data-scr]'); if (!scr) return;
  const pend = s.S.pending; const pr = iosPrompt(s); const lines = pr.split('\n'); const last = lines.pop();
  scr.innerHTML = ''; const pre = document.createElement('div'); pre.textContent = s.out + (lines.length ? lines.join('\n') + '\n' : ''); scr.appendChild(pre);
  const ln = document.createElement('div'); ln.className = 'ln'; const sp = document.createElement('span'); sp.textContent = last; const inp = document.createElement('input');
  inp.type = pend && pend.secret ? 'password' : 'text'; inp.autocomplete = 'off'; inp.spellcheck = false; inp.setAttribute('autocapitalize', 'off'); inp.setAttribute('aria-label', 'terminal input');
  ln.append(sp, inp); scr.appendChild(ln); scr.scrollTop = scr.scrollHeight; inp.focus({ preventScroll: true });
  const pan = SIM() === PAN, fgt = !!FGT && SIM() === FGT; const f = SIM().top(s.S); const mode = f && (pan ? f.mode : f.mode === 'user' || f.mode === 'priv' ? 'exec' : f.mode); const priv = f && f.mode !== 'user';
  inp.onkeydown = ev => {
    if (ev.key === 'Enter') { ev.preventDefault(); runIos(s, inp.value); return; }
    if (ev.key === '?' && !pend && f && f.d.kind !== 'pc') { ev.preventDefault(); const v = inp.value; s.out += iosPrompt(s) + v + '?\n' + (fgt ? FGT.help(s.S, v) : pan ? PAN.help(mode, v, priv, s.S) : IOS.help(/^\s*do\s/i.test(v) ? 'exec' : mode, v.replace(/^\s*(do|no)\s+/i, '') + '?', priv)) + '\n'; renderIos(s); root.querySelector('[data-scr] input').value = v; return; }
    if (ev.key === 'ArrowUp' || ev.key === 'ArrowDown') { ev.preventDefault(); if (!s.hist.length) return; s.hi = s.hi < 0 ? s.hist.length : s.hi; s.hi = Math.max(0, Math.min(s.hist.length, s.hi + (ev.key === 'ArrowUp' ? -1 : 1))); inp.value = s.hist[s.hi] || ''; return; }
    if (ev.key === 'Tab') { ev.preventDefault(); if (pend || !f || f.d.kind === 'pc') return; const v = inp.value; if (fgt) { const c = FGT.complete(s.S, v); if (c) inp.value = c; return; } if (pan) { const c = PAN.complete(mode, v, priv, s.S); if (c) inp.value = c; return; } const m = v.match(/^(\s*(?:do|no)\s+)?(.*)$/i); const c = IOS.complete(/^\s*do\s/i.test(v) ? 'exec' : mode, m[2], priv); if (c) inp.value = (m[1] || '') + c; return; }
    if (ev.ctrlKey && (ev.key === 'z' || ev.key === 'Z')) { ev.preventDefault(); if (f && !fgt && !['user', 'priv', 'pc'].includes(f.mode)) runIos(s, pan ? 'exit' : 'end'); return; }
    if (ev.ctrlKey && (ev.key === 'c' || ev.key === 'C') && !getSelection().toString()) { ev.preventDefault(); s.out += iosPrompt(s) + inp.value + '^C\n'; if (pend && !pend.secret) s.S.pending = null; renderIos(s); return; }
    if (ev.ctrlKey && (ev.key === 'l' || ev.key === 'L')) { ev.preventDefault(); s.out = ''; renderIos(s); return; }
  };
}

/* ---------- HUD button ---------- */
function hud() { const h = document.querySelector('header.hud'); if (!h || document.getElementById('clBtn')) return; const b = document.createElement('button'); b.className = 'ib'; b.id = 'clBtn'; b.textContent = 'Cert Lab'; b.title = t('title'); b.style.cssText = 'border-color:#ff6b4a;color:#ffd36b;font-weight:600'; b.onclick = open; const lang = document.getElementById('lang'); h.insertBefore(b, lang); }
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', hud); else hud();
})();
