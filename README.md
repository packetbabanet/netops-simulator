# NetOps — Network & Security Engineer Simulator

Brauzerdə işləyən şəbəkə və təhlükəsizlik mühəndisi simulyatoru. Oyun **NetDesk** tiket portalı ilə açılır: növbədən tiketi (INC / CHG / zəiflik / SOC növbəsi) götürürsən, jump host-dan cihazlara `ssh` / `console` ilə qoşulursan (parollar tiketin PAM bölməsində), işi görüb tiketi həll edirsən:

- **Cisco IOS-a bənzər CLI**: VLAN, trunk, router-on-a-stick, statik marşrut, OSPF, DHCP server və relay, NAT/PAT, ACL
- **Web GUI**: router, switch, NGFW (Security Policy) və Linux (Cockpit) panelləri — hər GUI dəyişikliyinin CLI ekvivalenti göstərilir
- **Linux shell**: `ip`, `systemctl`, `ss`, `iptables`, log analizi (`grep | sort | uniq -c`), Kali-də `nmap`
- **SIEM / SOC növbələri**: canlı log axını, alert triage, false positive-lər
- Real giriş axını: jump host, SSH, konsol serveri, `sudo`, veb panel login, audit jurnalı
- 19 tiket (şəbəkə, kiber insident cavabı, hardening, zəiflik remediasiyası), ulduzlar, XP və rütbələr (Təcrübəçi → CISO)

## İşə salmaq

Build lazım deyil — 3 statik fayl: `index.html`, `app.js`, `missions.js`.

```
python -m http.server 8000
```

sonra `http://localhost:8000` aç. GitHub Pages-də `main` branch-in kökündən avtomatik dərc olunur.

## Yeni missiya əlavə etmək

`missions.js`-də massivə obyekt əlavə et: `tk` (tiket məlumatı), `devs`, `links`, `setup` (cihazların ilkin konfiqurasiyası CLI əmrləri ilə), `objs` (qəbul meyarları — funksiyalar), `hints`, `learn`.

## Languages

The game supports Azerbaijani, English and Russian (AZ / EN / RU picker in the header, or `?lang=en|ru|az`). UI and engine strings live in `i18n.js`, ticket texts in `missions-i18n.js`; Azerbaijani is the source text in `app.js` / `missions.js`.
