# NetOps — Network & Security Engineer Simulator

Brauzerdə işləyən şəbəkə və təhlükəsizlik mühəndisi simulyatoru. NetDesk tiket portalı, jump host / SSH / PAM, Cisco-ya bənzər CLI, NGFW, SIEM, WAF, NAC, Linux. AZ / EN / RU.

## Quruluş

Bir Cloudflare Pages layihəsi (`netops`), ünvan `https://netops.packetbaba.com`.

| Yol | Nədir |
|---|---|
| `game/public/` | Public oyun |
| `game/functions/api/` | Oyun API-si: AI proxy (Gemini açarı serverdə), tapşırıq kataloqu, anonim statistika |
| `game/public/ctl-b1849193/` | Admin paneli: `https://netops.packetbaba.com/ctl-b1849193/` |
| `game/functions/ctl-b1849193/` | Admin qoruması (`_middleware.js`: Cloudflare Access tokenini hər sorğuda yoxlayır) və admin API-si |
| `db/` | D1 bazası: `schema.sql`, `seed.sql` (tapşırıq kataloqu) |
| `tools/make-seed.js` | `gen.js`-dən `db/seed.sql` yaradır |

Admin yolu iki qatla qorunur: Cloudflare Access (GitHub girişi + GitHub 2FA, yalnız icazəli email) və kodda imzalı Access tokeninin yoxlanması. Access qaydası silinsə belə panel və API 403 qaytarır.

## Budaqlar

- `main`: public sayt (production).
- `test`: sınaq budağı. Cloudflare hər push-da ayrıca preview ünvanı qurur (`test.netops-rok.pages.dev`). Bu ünvan tam Access ilə bağlıdır və ayrıca `netops-db-test` bazasını istifadə edir.
- İş axını:
  1. `test` budağında dəyişiklik et.
  2. Preview ünvanında yoxla.
  3. GitHub-da `test` → `main` Pull Request aç və Merge et.
  4. Sayt avtomatik yenilənir.

## Bir dəfəlik quraşdırma (Cloudflare)

1. **Domen**: `packetbaba.com` Cloudflare-də olmalıdır.
2. **D1 bazaları**:
   - Storage & Databases → D1 → Create: `netops-db` və `netops-db-test`.
   - Hər bazanın Console bölməsində əvvəl `db/schema.sql`, sonra `db/seed.sql` məzmununu icra et.
   - ID-lərini `game/wrangler.toml`-da `database_id` yerinə yaz.
3. **Zero Trust**:
   - Settings → team name seç. Bu adı `game/wrangler.toml`-da `CF_ACCESS_TEAM` yerinə yaz.
   - Settings → Authentication → Login methods → **GitHub** əlavə et. GitHub hesabında 2FA açıq olmalıdır.
4. **Pages layihəsi**:
   - Workers & Pages → Create → Pages → Connect to Git → `netops-simulator` reposunu seç.
   - Production branch `main`, Root directory `game`, build command boş.
   - Custom domains → `netops.packetbaba.com`.
5. **Access tətbiqləri** (Zero Trust → Access → Applications → Self-hosted):
   - **Admin:**
     - Domain `netops.packetbaba.com`, path `ctl-b1849193`.
     - Policy: Allow, Include: Emails = sənin GitHub email-in, Require: Login Methods = GitHub.
     - Yaradandan sonra **Application Audience (AUD) Tag**-ı kopyala.
   - **Test ünvanları:** domain `*.netops-rok.pages.dev` və `netops-rok.pages.dev`, eyni policy ilə.
6. **Secrets** (Pages → Settings → Variables and Secrets, Production və Preview üçün):
   - `GEMINI_KEY`: Gemini açarı.
   - `IP_SALT`: istənilən uzun təsadüfi mətn.
   - `CF_ACCESS_AUD`: admin və test tətbiqlərinin AUD tag-ları, vergüllə.
   - `ADMIN_EMAILS`: sənin email-in.
7. Settings → Builds → **Preview deployments**: yalnız `test` budağı.

## Lokal işə salmaq

```
npx wrangler d1 execute netops-db --local --persist-to .wrangler/state --file db/schema.sql
npx wrangler d1 execute netops-db --local --persist-to .wrangler/state --file db/seed.sql
cd game && npx wrangler pages dev --port 8788 --persist-to ../.wrangler/state --binding DEV_NO_AUTH=1
```

Oyun: `http://localhost:8788`, admin: `http://localhost:8788/ctl-b1849193/`. `DEV_NO_AUTH=1` yalnız `localhost` / `127.0.0.1`-də işləyir. Lokal AI üçün `game/.dev.vars` faylına `GEMINI_KEY=...` yaz (git-ə düşmür).

## Yeni tapşırıq növü əlavə etmək

`game/public/missions.js`-də `window.GENF`-ə fabrik, `game/public/gen.js`-də `FAM` və `TOPIC`-ə qeyd əlavə et, sonra `node tools/make-seed.js` və `db/seed.sql`-i hər iki bazada icra et.
