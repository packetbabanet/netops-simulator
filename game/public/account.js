/* NetOps accounts in the browser: sign-in, registration, e-mail verification, optional authenticator (TOTP) MFA,
   password reset, profile settings, and saving the game on the server. The server (/api/auth/*) makes every
   security decision; this file only shows the screens. Session cookies are HttpOnly, so this code never sees them. */
(function(){
const L=(function(){let l=window.LANG;if(!l){try{l=new URLSearchParams(location.search).get('lang')||localStorage.getItem('netops-lang')}catch(e){}}return l==='en'||l==='ru'?l:'az'})();
const D={
 brand:['Şəbəkə və təhlükəsizlik mühəndisi simulyatoru','Network & Security Engineer Simulator','Симулятор инженера сетей и безопасности'],
 login:['Daxil ol','Sign in','Войти'],register:['Qeydiyyat','Sign up','Регистрация'],email:['E-poçt','E-mail','E-mail'],password:['Şifrə','Password','Пароль'],
 password2:['Şifrəni təkrarla','Repeat password','Повторите пароль'],first:['Ad','First name','Имя'],last:['Soyad','Last name','Фамилия'],
 prof:['Peşə (oyundakı rolun)','Profession (your role in the game)','Профессия (ваша роль в игре)'],lang:['Dil','Language','Язык'],
 p_netops:['NetOps — şəbəkə mühəndisi','NetOps — network engineer','NetOps — сетевой инженер'],
 p_secops:['SecOps — təhlükəsizlik mühəndisi / SOC','SecOps — security engineer / SOC','SecOps — инженер ИБ / SOC'],
 p_sysadmin:['SysAdmin — sistem administratoru (Windows, Linux)','SysAdmin — system administrator (Windows, Linux)','SysAdmin — системный администратор (Windows, Linux)'],
 p_devops:['DevOps — mühəndis (Linux, Docker, Kubernetes, CI/CD)','DevOps — engineer (Linux, Docker, Kubernetes, CI/CD)','DevOps — инженер (Linux, Docker, Kubernetes, CI/CD)'],
 p_developer:['Developer — sistem proqramçısı (Python)','Developer — systems programmer (Python)','Developer — системный программист (Python)'],
 agree:['Hesabımın və oyun nəticələrimin saxlanmasına razıyam','I agree that my account and game progress are stored','Я согласен на хранение аккаунта и игрового прогресса'],
 wantMfa:['İki addımlı yoxlamanı (MFA) aktivləşdir — tövsiyə olunur. İlk girişdən sonra Authenticator tətbiqi ilə qurulacaq.','Turn on two-step verification (MFA) — recommended. You set it up with an authenticator app after the first sign-in.','Включить двухэтапную проверку (MFA) — рекомендуется. Настройка через приложение-аутентификатор после первого входа.'],
 forgot:['Şifrəni unutmusan?','Forgot your password?','Забыли пароль?'],have:['Hesabın var? Daxil ol','Have an account? Sign in','Есть аккаунт? Войти'],
 noacc:['Hesabın yoxdur? Qeydiyyatdan keç','No account? Sign up','Нет аккаунта? Регистрация'],
 pwrules:['Ən azı 12 simvol, hərf və rəqəm. Sızmış şifrələr qəbul edilmir. E-poçtunun və ya başqa saytın şifrəsini burada istifadə etmə: bu oyun üçün yeni şifrə düşün.','At least 12 characters, letters and digits. Leaked passwords are rejected. Do not reuse your e-mail or another site\'s password here: make a new one for this game.','Минимум 12 символов, буквы и цифры. Утёкшие пароли не принимаются. Не используйте здесь пароль от почты или другого сайта: придумайте новый.'],
 sent:['Məktub göndərildi','E-mail sent','Письмо отправлено'],
 sentTxt:['Hesabı aktivləşdirmək üçün e-poçtuna göndərilən linki aç. Sonra bu səhifədə e-poçt və şifrə ilə daxil ol. Məktub gəlməyibsə, "Spam" qovluğunu yoxla.','Open the link we sent to your e-mail to activate the account, then sign in here with your e-mail and password. If it is not there, check the spam folder.','Откройте ссылку из письма, чтобы активировать аккаунт, затем войдите здесь по e-mail и паролю. Если письма нет, проверьте «Спам».'],
 resend:['Linki yenidən göndər','Resend the link','Отправить ссылку ещё раз'],back:['Girişə qayıt','Back to sign in','Назад ко входу'],
 verified:['Hesab aktivləşdi. İndi e-poçt və şifrə ilə daxil ol.','Account activated. Now sign in with your e-mail and password.','Аккаунт активирован. Теперь войдите по e-mail и паролю.'],
 emailChanged:['E-poçt dəyişdirildi. Yeni ünvanla daxil ol.','E-mail changed. Sign in with the new address.','E-mail изменён. Войдите с новым адресом.'],
 mfaT:['İki addımlı yoxlama','Two-step verification','Двухэтапная проверка'],
 mfaTxt:['Authenticator tətbiqindəki 6 rəqəmli kodu yaz.','Enter the 6-digit code from your authenticator app.','Введите 6-значный код из приложения-аутентификатора.'],
 useBackup:['Telefon yoxdur? Ehtiyat kodu yaz','No phone? Use a backup code','Нет телефона? Введите резервный код'],
 code:['Kod','Code','Код'],codeMfa:['Authenticator kodu (və ya ehtiyat kod)','Authenticator code (or a backup code)','Код аутентификатора (или резервный код)'],confirm:['Təsdiqlə','Confirm','Подтвердить'],
 setupT:['İki addımlı yoxlamanı qur','Set up two-step verification','Настройка двухэтапной проверки'],
 setup1:['1. Telefona Google Authenticator, Microsoft Authenticator və ya oxşar tətbiq yüklə.','1. Install Google Authenticator, Microsoft Authenticator or a similar app on your phone.','1. Установите Google Authenticator, Microsoft Authenticator или похожее приложение.'],
 setup2:['2. Tətbiqdə QR kodu skan et (və ya açarı əl ilə daxil et).','2. Scan the QR code in the app (or type the key by hand).','2. Отсканируйте QR-код в приложении (или введите ключ вручную).'],
 setup3:['3. Tətbiqin göstərdiyi 6 rəqəmli kodu yaz.','3. Type the 6-digit code the app shows.','3. Введите 6-значный код из приложения.'],
 later:['Sonra (profildən aktivləşdirə bilərsən)','Later (you can turn it on in your profile)','Позже (можно включить в профиле)'],
 key:['Açar','Key','Ключ'],
 bkT:['Ehtiyat kodlar','Backup codes','Резервные коды'],
 bkTxt:['Telefonu itirsən, bu kodlarla daxil ola bilərsən. Hər kod bir dəfə işləyir. Onları təhlükəsiz yerdə saxla: bir daha göstərilməyəcək.','If you lose your phone, you can sign in with these codes. Each works once. Keep them somewhere safe: they will not be shown again.','Если потеряете телефон, войдите с этими кодами. Каждый работает один раз. Сохраните их: они больше не будут показаны.'],
 dl:['Fayl kimi yüklə','Download as file','Скачать файлом'],copy:['Kopyala','Copy','Копировать'],
 saved:['Kodları saxladım','I saved the codes','Я сохранил коды'],play:['Oyuna keç','Start playing','Начать игру'],
 forgotT:['Şifrəni bərpa et','Reset password','Восстановление пароля'],
 forgotTxt:['E-poçtunu yaz. Hesab varsa, şifrəni yeniləmək üçün link göndəriləcək.','Enter your e-mail. If an account exists, we will send a reset link.','Введите e-mail. Если аккаунт существует, мы отправим ссылку.'],
 forgotSent:['Hesab varsa, şifrə bərpası linki e-poçtuna göndərildi.','If the account exists, a reset link was sent to your e-mail.','Если аккаунт существует, ссылка отправлена на e-mail.'],
 send:['Göndər','Send','Отправить'],
 resetT:['Yeni şifrə','New password','Новый пароль'],
 resetOk:['Şifrə yeniləndi. Bütün cihazlardan çıxış edildi. Daxil ol.','Password updated. You were signed out everywhere. Sign in.','Пароль обновлён. Все сессии завершены. Войдите.'],
 settings:['Profil ayarları','Profile settings','Настройки профиля'],logout:['Çıxış','Sign out','Выйти'],logoutAll:['Bütün cihazlardan çıxış','Sign out everywhere','Выйти на всех устройствах'],
 personal:['Şəxsi məlumat','Personal details','Личные данные'],save:['Yadda saxla','Save','Сохранить'],
 chEmail:['E-poçtu dəyiş','Change e-mail','Сменить e-mail'],newEmail:['Yeni e-poçt','New e-mail','Новый e-mail'],
 emailSent:['Yeni ünvana təsdiq linki göndərildi. Linki açana qədər köhnə e-poçt qüvvədədir.','A confirmation link was sent to the new address. The old e-mail stays until you open it.','На новый адрес отправлена ссылка. Пока она не открыта, действует старый e-mail.'],
 chpw:['Şifrəni dəyiş','Change password','Сменить пароль'],oldpw:['Hazırkı şifrə','Current password','Текущий пароль'],newpw:['Yeni şifrə','New password','Новый пароль'],
 sec:['Təhlükəsizlik','Security','Безопасность'],
 mfaOn:['İki addımlı yoxlama: aktivdir','Two-step verification: on','Двухэтапная проверка: включена'],
 mfaOff:['İki addımlı yoxlama: aktiv deyil','Two-step verification: off','Двухэтапная проверка: выключена'],
 mfaOffTxt:['Hesabını qorumaq üçün aktivləşdirməyi tövsiyə edirik.','We recommend turning it on to protect your account.','Рекомендуем включить для защиты аккаунта.'],
 enable:['Aktivləşdir','Turn on','Включить'],disable:['Söndür','Turn off','Выключить'],
 newbk:['Yeni ehtiyat kodlar','New backup codes','Новые резервные коды'],bkLeft:['Qalan ehtiyat kod: ','Backup codes left: ','Осталось резервных кодов: '],
 sessions:['Sessiyalar','Sessions','Сессии'],
 close:['Bağla','Close','Закрыть'],done:['Hazırdır','Done','Готово'],savedOk:['Yadda saxlanıldı','Saved','Сохранено'],
 signedOut:['Sessiya bitdi. Yenidən daxil ol.','Your session ended. Sign in again.','Сессия завершена. Войдите снова.'],
 e_cred_bad:['E-poçt və ya şifrə yanlışdır.','Wrong e-mail or password.','Неверный e-mail или пароль.'],
 e_unverified:['Hesab hələ aktivləşdirilməyib. E-poçtuna gələn linki aç.','The account is not activated yet. Open the link from the e-mail.','Аккаунт ещё не активирован. Откройте ссылку из письма.'],
 e_disabled:['Hesab bloklanıb. Administratorla əlaqə saxla.','The account is disabled. Contact the administrator.','Аккаунт заблокирован. Свяжитесь с администратором.'],
 e_blocked:['Bu şəbəkədən və ya ünvandan giriş administrator tərəfindən bloklanıb.','Access from this network or address is blocked by the administrator.','Доступ с этой сети или адреса заблокирован администратором.'],
 e_rate:['Çox cəhd oldu. Təxminən 1 saat gözlə və yenidən yoxla. Bu, ya bu internet bağlantısından gələn cəhdlərin limitidir (ofisdə hamı üçün ortaq ola bilər), ya da çoxlu səhv şifrədən sonra hesabın müvəqqəti kilidi.','Too many attempts. Wait about an hour and try again. Either this internet connection hit its limit (it may be shared by your whole office), or the account is locked for a while after many wrong passwords.','Слишком много попыток. Подождите около часа и попробуйте снова. Либо исчерпан лимит этого подключения (он может быть общим для офиса), либо аккаунт временно заблокирован после неверных паролей.'],
 e_code_bad:['Kod yanlışdır və ya artıq istifadə olunub.','Wrong code, or it was already used.','Неверный или уже использованный код.'],
 e_code_needed:['Bu hesabda iki addımlı yoxlama aktivdir: Authenticator kodunu da yaz.','Two-step verification is on for this account: enter your authenticator code too.','Для аккаунта включена двухэтапная проверка: введите и код.'],
 e_pending_bad:['Yoxlama müddəti bitdi. Yenidən daxil ol.','The verification expired. Sign in again.','Время проверки истекло. Войдите снова.'],
 e_token_bad:['Link etibarsızdır və ya vaxtı bitib.','The link is invalid or expired.','Ссылка недействительна или устарела.'],
 e_email_bad:['E-poçt ünvanı düzgün deyil.','The e-mail address is not valid.','Неверный e-mail.'],
 e_email_taken:['Bu e-poçt artıq başqa hesabda istifadə olunur.','This e-mail is already used by another account.','Этот e-mail уже используется.'],
 e_name_bad:['Ad və soyad yalnız hərflərdən ibarət olmalıdır.','First and last name must contain letters only.','Имя и фамилия должны содержать только буквы.'],
 e_prof_bad:['Peşəni seç.','Choose a profession.','Выберите профессию.'],e_agree:['Razılığı təsdiqlə.','Please accept.','Подтвердите согласие.'],
 e_pw_short:['Şifrə ən azı 12 simvol olmalıdır.','The password must be at least 12 characters.','Пароль должен быть не короче 12 символов.'],
 e_pw_long:['Şifrə çox uzundur.','The password is too long.','Пароль слишком длинный.'],
 e_pw_mix:['Şifrədə həm hərf, həm rəqəm olmalıdır.','The password needs letters and digits.','Пароль должен содержать буквы и цифры.'],
 e_pw_weak:['Şifrə çox sadədir.','The password is too simple.','Пароль слишком простой.'],
 e_pw_personal:['Şifrədə adın, e-poçtun və ya sadə sözlər olmamalıdır.','The password must not contain your name, e-mail or common words.','Пароль не должен содержать имя, e-mail или простые слова.'],
 e_pw_breached:['Bu şifrə internetdə sızmış şifrələr siyahısındadır. Başqasını seç.','This password appears in leaked password lists. Choose another.','Этот пароль есть в списках утечек. Выберите другой.'],
 e_pw_match:['Şifrələr eyni deyil.','The passwords do not match.','Пароли не совпадают.'],
 e_mfa_already:['İki addımlı yoxlama artıq aktivdir.','Two-step verification is already on.','Двухэтапная проверка уже включена.'],
 e_mfa_missing:['İki addımlı yoxlama aktiv deyil.','Two-step verification is off.','Двухэтапная проверка выключена.'],
 e_signed_out:['Sessiya bitdi. Yenidən daxil ol.','Your session ended. Sign in again.','Сессия завершена. Войдите снова.'],
 e_auth_not_configured:['Server hələ qurulmayıb (AUTH_KEY).','The server is not configured yet (AUTH_KEY).','Сервер ещё не настроен (AUTH_KEY).'],
 npwT:['Yeni şifrə təyin et','Set a new password','Задайте новый пароль'],
 npwTxt:['Admin sənə müvəqqəti şifrə verib. Oyuna keçmək üçün öz şifrəni təyin et.','An admin gave you a temporary password. Set your own password to continue.','Администратор выдал вам временный пароль. Задайте свой пароль, чтобы продолжить.'],
 tmppw:['Müvəqqəti (hazırkı) şifrə','Temporary (current) password','Временный (текущий) пароль'],
 mfaReqTxt:['Admin bu hesab üçün iki addımlı yoxlamanı məcburi edib. Davam etmək üçün qur.','An admin made two-step verification mandatory for this account. Set it up to continue.','Администратор сделал двухэтапную проверку обязательной. Настройте её, чтобы продолжить.'],
 e_mfa_required:['Bu hesabda iki addımlı yoxlama məcburidir.','Two-step verification is mandatory for this account.','Для этого аккаунта двухэтапная проверка обязательна.'],
 e_setup_required:['Əvvəlcə hesab ayarlarını tamamla.','Finish the account setup first.','Сначала завершите настройку аккаунта.'],
 e_captcha:['Robot yoxlaması alınmadı. Yenidən yoxla.','The robot check failed. Try again.','Проверка на робота не пройдена. Попробуйте снова.'],
 e_captcha_wait:['Robot yoxlaması hələ bitməyib. Bir saniyə gözlə.','The robot check is not finished yet. Wait a second.','Проверка на робота ещё не завершена. Подождите секунду.'],
 e_net:['Serverə qoşulmaq olmadı. İnterneti yoxla.','Could not reach the server. Check your connection.','Не удалось связаться с сервером.']};
const t=k=>(D[k]||[k,k,k])[{az:0,en:1,ru:2}[L]];
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const hasApi=/^https?:$/.test(location.protocol)&&!(window.claude&&typeof window.claude.use==='function');
const PROFS=['netops','secops','sysadmin','devops','developer'];

async function api(path,body){let r;try{r=await fetch('/api/'+path,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-NetOps':'1'},body:JSON.stringify(Object.assign({lang:L},body||{}))})}
 catch(e){throw Object.assign(new Error('net'),{code:'net'})}
 let j=null;try{j=await r.json()}catch(e){}
 if(!r.ok)throw Object.assign(new Error((j&&j.error)||'http'),{code:(j&&j.error)||'net',status:r.status});return j||{}}

/* ---------- styles ---------- */
const css=document.createElement('style');css.textContent=`
#nacc{position:fixed;inset:0;z-index:300;display:grid;place-items:center;padding:16px;overflow:auto;background:radial-gradient(1200px 600px at 20% 0%,#14404f,#0b2630 60%,#061a20)}
#nacc.over{background:#03141add}
#nacc[hidden]{display:none}
#nacc .box{width:min(440px,100%);background:#0f3240;border:1px solid #22586a;border-radius:18px;box-shadow:0 20px 60px #0009;overflow:hidden;margin:auto}
#nacc .box.wide{width:min(560px,100%)}
#nacc .top{padding:22px 26px 6px;display:flex;gap:12px;align-items:center}
#nacc .top b{font:700 22px "Space Grotesk",sans-serif}#nacc .top small{display:block;color:#93b6be;font-size:12px}
#nacc form,#nacc .pane{padding:8px 26px 24px;display:grid;gap:12px}
#nacc h2{font:700 22px "Space Grotesk",sans-serif;margin:6px 0 0}
#nacc h3{font:600 16px "Space Grotesk",sans-serif;margin:0}
#nacc p{margin:0;color:#93b6be;font-size:14px}
#nacc label{display:grid;gap:5px;font-size:13px;color:#93b6be}
#nacc input,#nacc select{font:inherit;color:#e8f4f6;background:#082029;border:1px solid #22586a;border-radius:10px;padding:10px 12px;min-height:44px;width:100%;box-sizing:border-box}
#nacc input:focus,#nacc select:focus{outline:2px solid #7fe3f0;outline-offset:1px}
#nacc .two{display:grid;grid-template-columns:1fr 1fr;gap:10px}
#nacc .chk{display:flex;gap:10px;align-items:flex-start;color:#e8f4f6}#nacc .chk input{min-height:0;width:auto;margin-top:3px;flex:none}
#nacc .go{background:#ff6b4a;color:#fff;border:0;border-radius:12px;min-height:46px;font-weight:600;font-size:15px;padding:0 18px;cursor:pointer}
#nacc .go.sec{background:#173f4d;border:1px solid #22586a}
#nacc .go.dng{background:#7a2323}
#nacc .go:disabled{opacity:.6}
#nacc .lnk{background:none;border:0;color:#7fe3f0;padding:2px 0;text-align:left;font-size:14px;cursor:pointer}
#nacc .lnk:hover{text-decoration:underline}
#nacc .ts{min-height:65px}
#nacc .fgt{justify-self:end;font-weight:600;margin-top:-4px}
#nacc .row{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap;align-items:center}
#nacc .err{background:#4a1d1d;border:1px solid #e5484d;color:#ffd5d5;border-radius:10px;padding:9px 12px;font-size:14px}
#nacc .ok{background:#123f36;border:1px solid #3ccf9b;color:#d4ffef;border-radius:10px;padding:9px 12px;font-size:14px}
#nacc .qr{display:grid;place-items:center;background:#fff;border-radius:12px;padding:8px;width:216px;margin:4px auto}
#nacc .key{font:600 15px "JetBrains Mono",monospace;letter-spacing:.06em;word-break:break-all;background:#082029;border:1px dashed #22586a;border-radius:10px;padding:8px 10px;text-align:center;color:#ffd36b;user-select:all}
#nacc .codes{display:grid;grid-template-columns:1fr 1fr;gap:6px;font:600 15px "JetBrains Mono",monospace;color:#ffd36b;background:#082029;border-radius:10px;padding:12px;text-align:center}
#nacc .otp{font:600 24px "JetBrains Mono",monospace;letter-spacing:.35em;text-align:center}
#nacc .meter{height:6px;border-radius:3px;background:#22586a;overflow:hidden}#nacc .meter i{display:block;height:100%;width:0;transition:width .2s}
#nacc section{border-top:1px solid #22586a;padding-top:14px;display:grid;gap:10px}
#nacc .badge{display:inline-block;border-radius:999px;padding:2px 10px;font-size:12px;font-weight:600}
#nacc .badge.on{background:#123f36;color:#3ccf9b}#nacc .badge.off{background:#4a3a12;color:#ffd36b}
#nacc .x{margin-left:auto;background:none;border:1px solid #22586a;color:#e8f4f6;border-radius:10px;width:38px;height:38px;cursor:pointer}
#acctW{position:relative;margin-left:auto}
#acct{display:flex;align-items:center;gap:8px;max-width:240px;padding:4px 12px 4px 4px}
#acct .ini{width:30px;height:30px;border-radius:50%;background:#ff6b4a;color:#fff;display:grid;place-items:center;font-weight:700;font-size:13px;flex:none}
#acct .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
#acctM{position:absolute;right:0;top:calc(100% + 6px);min-width:240px;background:#0f3240;border:1px solid #22586a;border-radius:12px;box-shadow:0 12px 40px #0008;z-index:200;padding:6px;display:grid}
#acctM[hidden]{display:none}
#acctM .hd{padding:8px 10px 10px;border-bottom:1px solid #22586a;margin-bottom:4px}
#acctM .hd b{display:block}#acctM .hd small{color:#93b6be;font-size:12px;word-break:break-all}
#acctM button{background:none;border:0;color:#e8f4f6;text-align:left;padding:10px;border-radius:8px;font:inherit;cursor:pointer}
#acctM button:hover,#acctM button:focus{background:#173f4d;outline:none}
#acctM .out{color:#ff9b85}
`;document.head.appendChild(css);

/* ---------- screens ---------- */
let root=null,done=null;
const LOGO='<svg width="34" height="34" viewBox="0 0 30 30" aria-hidden="true"><circle cx="15" cy="15" r="13" fill="#ff6b4a"/><path d="M7 15h16M15 7v16M9.5 9.5l11 11M20.5 9.5l-11 11" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/><circle cx="15" cy="15" r="4" fill="#0b2630"/></svg>';
function shell(inner,opt){opt=opt||{};if(!root){root=document.createElement('div');root.id='nacc';root.setAttribute('role','dialog');root.setAttribute('aria-modal','true');document.body.appendChild(root)}
 root.hidden=false;root.className=opt.over?'over':'';
 root.innerHTML='<div class="box'+(opt.wide?' wide':'')+'"><div class="top">'+LOGO+'<div><b>NetOps</b><small>'+esc(t('brand'))+'</small></div>'+
  (opt.close?'<button class="x" id="accX" aria-label="'+t('close')+'">✕</button>':'<select id="accLang" aria-label="Language" style="margin-left:auto;min-height:34px;min-width:64px;width:auto;padding:4px 8px;flex:none">'+['az','en','ru'].map(x=>'<option value="'+x+'"'+(x===L?' selected':'')+'>'+x.toUpperCase()+'</option>').join('')+'</select>')+
  '</div>'+inner+'</div>';
 const ls=root.querySelector('#accLang');if(ls)ls.onchange=e=>setLang(e.target.value);
 const x=root.querySelector('#accX');if(x)x.onclick=()=>{root.hidden=true;root.innerHTML=''};
 const f=root.querySelector('input:not([type=checkbox]),select:not(#accLang)');f&&f.focus()}
function setLang(l){try{localStorage.setItem('netops-lang',l)}catch(x){}const u=new URL(location.href);u.searchParams.delete('lang');location.replace(u.pathname+u.search)}
const msg=(cls,txt)=>txt?'<div class="'+cls+'" role="'+(cls==='err'?'alert':'status')+'">'+esc(txt)+'</div>':'';
function busy(form,on){form.querySelectorAll('button,input,select').forEach(x=>x.disabled=on)}
function showErr(form,code){const m=t('e_'+(code||'net'));const b=form.querySelector('.err');if(b)b.textContent=m;else form.insertAdjacentHTML('afterbegin',msg('err',m))}
function bind(form,fn){form.addEventListener('submit',async e=>{e.preventDefault();const fd=new FormData(form);form.querySelectorAll('.ok').forEach(x=>x.remove());busy(form,true);try{await fn(fd);busy(form,false)}catch(x){busy(form,false);showErr(form,x.code)}})}
function links(){root.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>show(b.dataset.go))}
const pwLocal=(pw,words)=>{if(pw.length<12)return'pw_short';if(pw.length>128)return'pw_long';if(!/[A-Za-zА-Яа-яƏəÖöÜüĞğİıŞşÇç]/.test(pw)||!/\d/.test(pw))return'pw_mix';if(new Set(pw).size<6)return'pw_weak';
 const low=pw.toLowerCase();for(const w of (words||[]).concat(['netops','packetbaba','password','qwerty','123456']))if(w&&w.length>=4&&low.includes(String(w).toLowerCase()))return'pw_personal';return''};
const NAME_OK=v=>/^[\p{L}][\p{L}\p{M}' .-]{0,49}$/u.test(v);
const pwField=(name,ac,lab)=>'<label>'+lab+'<input name="'+name+'" type="password" autocomplete="'+ac+'" required maxlength="128"></label>';
const meter=f=>{const pw=f.querySelector('[name=password]'),bar=f.querySelector('.meter i');if(!pw||!bar)return;pw.addEventListener('input',()=>{const v=pw.value;let s=0;if(v.length>=12)s++;if(v.length>=16)s++;if(/[a-z]/.test(v)&&/[A-Z]/.test(v))s++;if(/\d/.test(v))s++;if(/[^A-Za-z0-9]/.test(v))s++;bar.style.width=(s*20)+'%';bar.style.background=s<3?'#e5484d':s<4?'#ffd36b':'#3ccf9b'})};
/* bot check (Cloudflare Turnstile): shown only when the server has it on */
let tsKeyP=null,tsLibP=null;
const tsKey=()=>tsKeyP||(tsKeyP=fetch('/api/config',{credentials:'same-origin'}).then(r=>r.json()).then(j=>j.ts||'').catch(()=>{tsKeyP=null;return''}));
const tsLoad=()=>tsLibP||(tsLibP=new Promise((ok,no)=>{const sc=document.createElement('script');sc.src='https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit';sc.async=true;sc.onload=()=>ok(window.turnstile);sc.onerror=()=>{tsLibP=null;no(new Error('ts'))};document.head.appendChild(sc)}));
async function tsMount(form){if(!hasApi)return null;const k=await tsKey();if(!k||!form.isConnected)return null;const box=document.createElement('div');box.className='ts';form.insertBefore(box,form.querySelector('.go'));
 try{const T=await tsLoad();const id=T.render(box,{sitekey:k,theme:'dark',size:'flexible','refresh-expired':'auto'});return{get:()=>T.getResponse(id)||'',reset:()=>{try{T.reset(id)}catch(e){}}}}
 catch(e){return{get:()=>'',reset(){}}}}
async function withTs(tsP,fn){const w=await tsP;const tok=w?w.get():'';if(w&&!tok)throw{code:'captcha_wait'};try{return await fn(tok)}finally{if(w)w.reset()}}
function qrBox(uri){try{return '<div class="qr">'+window.QR.svg(uri,200)+'</div>'}catch(e){return ''}}

function show(view,info){window.NHIT&&window.NHIT('/'+view);
 if(view==='login'){shell('<form novalidate><h2>'+t('login')+'</h2>'+msg('ok',info)+
   '<label>'+t('email')+'<input name="email" type="email" autocomplete="username" required maxlength="254"></label>'+
   pwField('password','current-password',t('password'))+
   '<button type="button" class="lnk fgt" data-go="forgot">'+t('forgot')+'</button>'+
   '<button class="go">'+t('login')+'</button><button type="button" class="lnk" data-go="register">'+t('noacc')+'</button></form>');
  links();const f=root.querySelector('form');const ts=tsMount(f);
  bind(f,async d=>{const email=d.get('email');try{const r=await withTs(ts,tok=>api('auth/login',{email,password:d.get('password'),ts:tok}));lastPw=d.get('password');if(r.step==='mfa')show('mfa');else if(r.offerMfa&&!r.user.mustPw)startSetup({first:true,user:r.user});else enter()}
   catch(x){if(x.code==='unverified'){show('sent',{email,again:true});return}throw x}});return}
 if(view==='register'){shell('<form novalidate><h2>'+t('register')+'</h2>'+
   '<div class="two"><label>'+t('first')+'<input name="first" autocomplete="given-name" required maxlength="50"></label><label>'+t('last')+'<input name="last" autocomplete="family-name" required maxlength="50"></label></div>'+
   '<label>'+t('prof')+'<select name="prof" required><option value="" selected disabled>—</option>'+PROFS.map(p=>'<option value="'+p+'">'+esc(t('p_'+p))+'</option>').join('')+'</select></label>'+
   '<label>'+t('email')+'<input name="email" type="email" autocomplete="email" required maxlength="254"></label>'+
   '<label>'+t('password')+'<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"><span class="meter"><i></i></span></label>'+
   pwField('password2','new-password',t('password2'))+
   '<p>'+t('pwrules')+'</p><label class="chk"><input type="checkbox" name="mfa"> <span>'+t('wantMfa')+'</span></label>'+
   '<label class="chk"><input type="checkbox" name="agree"> <span>'+t('agree')+'</span></label>'+
   '<button class="go">'+t('register')+'</button><button type="button" class="lnk" data-go="login">'+t('have')+'</button></form>');
  links();const f=root.querySelector('form');meter(f);const ts=tsMount(f);
  bind(f,async d=>{const em=String(d.get('email')||'').trim(),fi=String(d.get('first')||'').trim(),la=String(d.get('last')||'').trim();
   if(!NAME_OK(fi)||!NAME_OK(la))throw{code:'name_bad'};if(!d.get('prof'))throw{code:'prof_bad'};if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(em))throw{code:'email_bad'};
   const pe=pwLocal(String(d.get('password')||''),[em.split('@')[0],fi,la]);if(pe)throw{code:pe};
   if(d.get('password')!==d.get('password2'))throw{code:'pw_match'};if(!d.get('agree'))throw{code:'agree'};
   await withTs(ts,tok=>api('auth/register',{first:d.get('first'),last:d.get('last'),prof:d.get('prof')||'',email:d.get('email'),password:d.get('password'),agree:!!d.get('agree'),mfa:!!d.get('mfa'),ts:tok}));show('sent',{email:d.get('email')})});return}
 if(view==='sent'){shell('<div class="pane"><h2>'+t('sent')+'</h2>'+(info&&info.again?msg('err',t('e_unverified')):'')+'<p>'+t('sentTxt')+'</p><p><b style="color:#e8f4f6">'+esc(info&&info.email)+'</b></p><div id="accSt"></div>'+
   '<button class="go sec" id="accRs">'+t('resend')+'</button><button class="go" data-go="login">'+t('login')+'</button></div>');links();
  root.querySelector('#accRs').onclick=async e=>{e.target.disabled=true;try{await api('auth/resend',{email:info&&info.email});root.querySelector('#accSt').innerHTML=msg('ok',t('sent'))}catch(x){root.querySelector('#accSt').innerHTML=msg('err',t('e_'+(x.code||'net')))}setTimeout(()=>e.target.disabled=false,30000)};return}
 if(view==='mfa'){let bk=false;shell('<form novalidate><h2>'+t('mfaT')+'</h2><p>'+t('mfaTxt')+'</p>'+
   '<label>'+t('code')+'<input name="code" class="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>'+
   '<button class="go">'+t('confirm')+'</button><div class="row"><button type="button" class="lnk" id="accBk">'+t('useBackup')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></div></form>');
  links();const f=root.querySelector('form'),inp=f.querySelector('[name=code]');
  root.querySelector('#accBk').onclick=()=>{bk=true;inp.className='';inp.removeAttribute('pattern');inp.setAttribute('inputmode','text');inp.maxLength=11;inp.placeholder='xxxxx-xxxxx';inp.value='';inp.focus()};
  inp.addEventListener('input',()=>{if(!bk&&/^\d{6}$/.test(inp.value))f.requestSubmit()});
  bind(f,async d=>{try{await api('auth/mfa',{code:d.get('code')});enter()}catch(x){if(x.code==='pending_bad'){show('login');showErr(root.querySelector('form'),'pending_bad');return}inp.value='';throw x}});return}
 if(view==='setup'){const first=info.first;shell('<form novalidate><h2>'+t('setupT')+'</h2>'+(info.req?msg('err',t('mfaReqTxt')):'')+'<p>'+t('setup1')+'</p><p>'+t('setup2')+'</p>'+
   qrBox(info.uri)+'<div class="key" title="'+t('key')+'">'+esc(info.secret.replace(/(.{4})/g,'$1 ').trim())+'</div><p>'+t('setup3')+'</p>'+
   '<label>'+t('code')+'<input name="code" class="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>'+
   '<button class="go">'+t('enable')+'</button><button type="button" class="lnk" id="accLater">'+(info.req?t('logout'):first?t('later'):t('close'))+'</button></form>',{over:!first});
  const f=root.querySelector('form'),inp=f.querySelector('[name=code]');inp.focus();
  root.querySelector('#accLater').onclick=async()=>{if(info.req){signOut();return}if(first){try{await api('auth/mfa-skip')}catch(e){}enter()}else settings()};
  bind(f,async d=>{try{const r=await api('auth/mfa-enable',{code:d.get('code')});if(A.user)A.user.mfa=true;show('backup',{backup:r.backup,next:first?'play':'settings'})}catch(x){inp.value='';throw x}});return}
 if(view==='backup'){const codes=info.backup||[];const txt='NetOps backup codes'+(A.user?' ('+A.user.email+')':'')+'\n\n'+codes.join('\n')+'\n';
  shell('<div class="pane"><h2>'+t('bkT')+'</h2><p>'+t('bkTxt')+'</p><div class="codes">'+codes.map(c=>'<span>'+esc(c)+'</span>').join('')+'</div>'+
   '<div class="row"><button type="button" class="lnk" id="accDl">'+t('dl')+'</button><button type="button" class="lnk" id="accCp">'+t('copy')+'</button></div>'+
   '<label class="chk"><input type="checkbox" id="accSv"> <span>'+t('saved')+'</span></label><button class="go" id="accGo" disabled>'+(info.next==='play'?t('play'):t('done'))+'</button></div>',{over:info.next!=='play'});
  root.querySelector('#accDl').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([txt],{type:'text/plain'}));a.download='netops-backup-codes.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)};
  root.querySelector('#accCp').onclick=()=>{navigator.clipboard&&navigator.clipboard.writeText(txt)};
  root.querySelector('#accSv').onchange=e=>{root.querySelector('#accGo').disabled=!e.target.checked};
  root.querySelector('#accGo').onclick=()=>{if(info.next==='play')enter();else settings()};return}
 if(view==='newpw'){const mfa=A.user&&A.user.mfa;shell('<form novalidate><h2>'+t('npwT')+'</h2>'+msg('err',t('npwTxt'))+
   (lastPw?'':pwField('old','current-password',t('tmppw')))+
   '<label>'+t('newpw')+'<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"><span class="meter"><i></i></span></label>'+
   pwField('password2','new-password',t('password2'))+'<p>'+t('pwrules')+'</p>'+
   (mfa?'<label>'+t('codeMfa')+'<input name="code" autocomplete="one-time-code" maxlength="11" required></label>':'')+
   '<button class="go">'+t('confirm')+'</button><button type="button" class="lnk" id="accLater">'+t('logout')+'</button></form>');
  const f=root.querySelector('form');meter(f);root.querySelector('#accLater').onclick=()=>signOut();
  bind(f,async d=>{const pe=pwLocal(String(d.get('password')||''));if(pe)throw{code:pe};if(d.get('password')!==d.get('password2'))throw{code:'pw_match'};
   await api('auth/password',{old:lastPw||d.get('old'),password:d.get('password'),code:d.get('code')||''});lastPw='';enter()});return}
 if(view==='forgot'){shell('<form novalidate><h2>'+t('forgotT')+'</h2><p>'+t('forgotTxt')+'</p><label>'+t('email')+'<input name="email" type="email" autocomplete="email" required maxlength="254"></label>'+
   '<button class="go">'+t('send')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></form>');links();const ff=root.querySelector('form'),ts=tsMount(ff);
  bind(ff,async d=>{await withTs(ts,tok=>api('auth/forgot',{email:d.get('email'),ts:tok}));show('login',t('forgotSent'))});return}
 if(view==='reset'){shell('<form novalidate><h2>'+t('resetT')+'</h2>'+
   '<label>'+t('newpw')+'<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"><span class="meter"><i></i></span></label>'+
   pwField('password2','new-password',t('password2'))+'<p>'+t('pwrules')+'</p>'+
   '<label id="accRc" hidden>'+t('codeMfa')+'<input name="code" autocomplete="one-time-code" maxlength="11"></label>'+
   '<button class="go">'+t('confirm')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></form>');links();
  const f=root.querySelector('form');meter(f);
  bind(f,async d=>{const pe=pwLocal(String(d.get('password')||''));if(pe)throw{code:pe};if(d.get('password')!==d.get('password2'))throw{code:'pw_match'};
   try{await api('auth/reset',{token:info,password:d.get('password'),code:d.get('code')||''});show('login',t('resetOk'))}
   catch(x){if(x.code==='code_needed'){f.querySelector('#accRc').hidden=false;setTimeout(()=>f.querySelector('[name=code]').focus(),0)}throw x}});return}
}

/* ---------- signed in ---------- */
const A={user:null,progress:null,backupLeft:null,need:()=>hasApi,gate,sync,flush,settings};
let getState=null,timer=null,dirty=false,lastPw='';
async function load(){const m=await api('auth/me');A.user=m.user;A.progress=m.progress;A.backupLeft=m.backupLeft;return m}
function enter(){if(root){root.hidden=true;root.innerHTML=''}
 load().then(()=>{const u=A.user||{};if(u.mustPw){if(root)root.hidden=false;show('newpw');return}if(u.mfaReq&&!u.mfa){if(root)root.hidden=false;startSetup({first:true,req:true});return}lastPw='';if(done){const cb=done;done=null;cb(A)}else location.reload()}).catch(()=>show('login',t('signedOut')))}
async function startSetup(o){try{const r=await api('auth/mfa-begin');show('setup',Object.assign({},r,o))}catch(x){if(o.req){show('login');showErr(root.querySelector('form'),x.code)}else if(o.first)enter();else{settings();}}}
/* waits for a signed-in user, then calls cb(A) once */
function gate(cb){done=cb;
 const h=location.hash;let m;const clear=()=>history.replaceState(null,'',location.pathname+location.search);
 if((m=h.match(/^#verify=([\w-]{20,100})$/))){clear();
  api('auth/verify',{token:m[1]}).then(()=>show('login',t('verified'))).catch(x=>{show('login');showErr(root.querySelector('form'),x.code)});return}
 if((m=h.match(/^#email=([\w-]{20,100})$/))){clear();
  api('auth/email-confirm',{token:m[1]}).then(()=>api('auth/logout').catch(()=>{})).then(()=>show('login',t('emailChanged'))).catch(x=>{show('login');showErr(root.querySelector('form'),x.code)});return}
 if((m=h.match(/^#reset=([\w-]{20,100})$/))){clear();show('reset',m[1]);return}
 if(h==='#forgot'||h==='#login'){clear();show(h.slice(1));return}
 load().then(()=>{const c=done;done=null;c(A)}).catch(()=>show('login'))}
/* saving the game: debounced, and once more when the tab is hidden */
function sync(){if(!A.user)return;dirty=true;clearTimeout(timer);timer=setTimeout(flush,2500)}
function flush(){if(!A.user||!dirty||!getState)return;dirty=false;clearTimeout(timer);const body=JSON.stringify(getState());
 fetch('/api/progress',{method:'POST',credentials:'same-origin',keepalive:body.length<60000,headers:{'Content-Type':'application/json','X-NetOps':'1'},body})
  .then(r=>{if(r.status===401||r.status===403){A.user=null;r.json().then(j=>show('login',t('e_'+(j.error||'signed_out')))).catch(()=>show('login',t('signedOut')))}}).catch(()=>{dirty=true})}
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden')flush()});
window.addEventListener('pagehide',flush);
A.state=fn=>{getState=fn};
A.t=t;
async function signOut(all){flush();try{await api(all?'auth/logout-all':'auth/logout')}catch(e){}location.replace(location.pathname)}

/* header: avatar + name, menu with settings and sign out */
A.hud=function(){const u=A.user,host=document.querySelector('#acct');if(!u||!host)return;
 const w=document.createElement('div');w.id='acctW';host.replaceWith(w);
 w.innerHTML='<button class="ib" id="acct" aria-haspopup="menu" aria-expanded="false"><span class="ini"></span><span class="nm"></span><span aria-hidden="true">▾</span></button>'+
  '<div id="acctM" role="menu" hidden><div class="hd"><b></b><small></small></div><button role="menuitem" data-m="set">⚙ '+t('settings')+'</button><button role="menuitem" class="out" data-m="out">⎋ '+t('logout')+'</button></div>';
 const b=w.querySelector('#acct'),m=w.querySelector('#acctM');
 const paint=()=>{b.querySelector('.ini').textContent=((A.user.first[0]||'')+(A.user.last[0]||'')).toUpperCase();b.querySelector('.nm').textContent=A.user.first+' '+A.user.last;
  m.querySelector('.hd b').textContent=A.user.first+' '+A.user.last;m.querySelector('.hd small').textContent=A.user.email+' · '+t('p_'+A.user.prof).split(' — ')[0]};
 paint();A.paint=paint;
 const open=v=>{m.hidden=!v;b.setAttribute('aria-expanded',v?'true':'false');if(v)m.querySelector('button').focus()};
 b.onclick=e=>{e.stopPropagation();open(m.hidden)};
 document.addEventListener('click',e=>{if(!w.contains(e.target))open(false)});
 document.addEventListener('keydown',e=>{if(e.key==='Escape')open(false)});
 m.onclick=e=>{const x=e.target.closest('[data-m]');if(!x)return;open(false);if(x.dataset.m==='set')settings();else signOut(false)}};

/* profile settings */
function settings(){const u=A.user;if(!u)return;
 load().catch(()=>{}).then(()=>{const u=A.user;
 shell('<div class="pane"><h2>'+t('settings')+'</h2><div id="accMs"></div>'+
  '<section><h3>'+t('personal')+'</h3><form id="fP" novalidate style="padding:0">'+
   '<div class="two"><label>'+t('first')+'<input name="first" required maxlength="50" value="'+esc(u.first)+'"></label><label>'+t('last')+'<input name="last" required maxlength="50" value="'+esc(u.last)+'"></label></div>'+
   '<label>'+t('prof')+'<select name="prof">'+PROFS.map(p=>'<option value="'+p+'"'+(p===u.prof?' selected':'')+'>'+esc(t('p_'+p))+'</option>').join('')+'</select></label>'+
   '<label>'+t('lang')+'<select name="lang">'+[['az','Azərbaycan'],['en','English'],['ru','Русский']].map(([v,n])=>'<option value="'+v+'"'+(v===(u.lang||L)?' selected':'')+'>'+n+'</option>').join('')+'</select></label>'+
   '<button class="go">'+t('save')+'</button></form></section>'+
  '<section><h3>'+t('chEmail')+'</h3><p>'+esc(u.email)+'</p><form id="fE" novalidate style="padding:0">'+
   '<label>'+t('newEmail')+'<input name="email" type="email" required maxlength="254"></label>'+pwField('old','current-password',t('oldpw'))+
   (u.mfa?'<label>'+t('codeMfa')+'<input name="code" autocomplete="one-time-code" maxlength="11" required></label>':'')+
   '<button class="go sec">'+t('send')+'</button></form></section>'+
  '<section><h3>'+t('chpw')+'</h3><form id="fW" novalidate style="padding:0">'+pwField('old','current-password',t('oldpw'))+
   '<label>'+t('newpw')+'<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"><span class="meter"><i></i></span></label>'+pwField('password2','new-password',t('password2'))+
   (u.mfa?'<label>'+t('codeMfa')+'<input name="code" autocomplete="one-time-code" maxlength="11" required></label>':'')+
   '<button class="go sec">'+t('chpw')+'</button></form></section>'+
  '<section><h3>'+t('sec')+'</h3>'+(u.mfa?
    '<p><span class="badge on">'+t('mfaOn')+'</span></p>'+(A.backupLeft!=null?'<p>'+t('bkLeft')+A.backupLeft+'</p>':'')+
    '<form id="fB" novalidate style="padding:0"><label>'+t('code')+' (Authenticator)<input name="code" class="otp" inputmode="numeric" maxlength="6" required></label><button class="go sec">'+t('newbk')+'</button></form>'+
    '<form id="fD" novalidate style="padding:0">'+pwField('old','current-password',t('oldpw'))+'<label>'+t('codeMfa')+'<input name="code" autocomplete="one-time-code" maxlength="11" required></label><button class="go dng">'+t('disable')+'</button></form>'
   :'<p><span class="badge off">'+t('mfaOff')+'</span></p><p>'+t('mfaOffTxt')+'</p><button class="go" id="accEn">'+t('enable')+'</button>')+
  '</section>'+
  '<section><h3>'+t('sessions')+'</h3><button class="go sec" id="accAll">'+t('logoutAll')+'</button><button class="go dng" id="accOut">'+t('logout')+'</button></section>'+
  '</div>',{over:true,wide:true,close:true});
 const ms=root.querySelector('#accMs'),ok=m=>{ms.innerHTML=msg('ok',m);ms.scrollIntoView({block:'nearest'})};
 root.addEventListener('click',e=>{if(e.target===root){root.hidden=true;root.innerHTML=''}});
 const sub=(id,fn)=>{const f=root.querySelector(id);if(!f)return;meter(f);f.addEventListener('submit',async e=>{e.preventDefault();const fd=new FormData(f);ms.innerHTML='';busy(f,true);try{await fn(fd,f);busy(f,false)}catch(x){busy(f,false);ms.innerHTML=msg('err',t('e_'+(x.code||'net')));ms.scrollIntoView({block:'nearest'})}})};
 sub('#fP',async d=>{const r=await api('auth/profile',{first:d.get('first'),last:d.get('last'),prof:d.get('prof'),lang:d.get('lang')});A.user=Object.assign(A.user,r.user);A.paint&&A.paint();
  if(d.get('lang')!==L){flush();setLang(d.get('lang'));return}ok(t('savedOk'))});
 sub('#fE',async(d,f)=>{await api('auth/email',{email:d.get('email'),old:d.get('old'),code:d.get('code')||''});f.reset();ok(t('emailSent'))});
 sub('#fW',async(d,f)=>{const pe=pwLocal(String(d.get('password')||''));if(pe)throw{code:pe};if(d.get('password')!==d.get('password2'))throw{code:'pw_match'};await api('auth/password',{old:d.get('old'),password:d.get('password'),code:d.get('code')||''});f.reset();ok(t('savedOk'))});
 sub('#fB',async d=>{const r=await api('auth/backup',{code:d.get('code')});show('backup',{backup:r.backup,next:'settings'})});
 sub('#fD',async d=>{const r=await api('auth/mfa-disable',{old:d.get('old'),code:d.get('code')});A.user.mfa=false;settings()});
 const en=root.querySelector('#accEn');if(en)en.onclick=()=>startSetup({first:false});
 root.querySelector('#accAll').onclick=()=>signOut(true);root.querySelector('#accOut').onclick=()=>signOut(false);
 })}
window.NACC=A;
})();
