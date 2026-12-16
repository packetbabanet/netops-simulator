/* NetOps accounts in the browser: sign-in, registration, e-mail verification, mandatory authenticator (TOTP) MFA,
   password reset, and saving the game on the server. The server (/api/auth/*) makes every security decision;
   this file only shows the screens. Session cookies are HttpOnly, so this code never sees them. */
(function(){
const L=(window.LANG==='en'||window.LANG==='ru')?window.LANG:'az';
const D={
 brand:['Şəbəkə və təhlükəsizlik mühəndisi simulyatoru','Network & Security Engineer Simulator','Симулятор инженера сетей и безопасности'],
 login:['Daxil ol','Sign in','Войти'],register:['Qeydiyyat','Sign up','Регистрация'],email:['E-poçt','E-mail','E-mail'],password:['Şifrə','Password','Пароль'],
 password2:['Şifrəni təkrarla','Repeat password','Повторите пароль'],first:['Ad','First name','Имя'],last:['Soyad','Last name','Фамилия'],
 prof:['Peşə (oyundakı rolun)','Profession (your role in the game)','Профессия (ваша роль в игре)'],
 p_netops:['NetOps — şəbəkə mühəndisi','NetOps — network engineer','NetOps — сетевой инженер'],
 p_secops:['SecOps — təhlükəsizlik mühəndisi / SOC','SecOps — security engineer / SOC','SecOps — инженер ИБ / SOC'],
 p_sysadmin:['SysAdmin — sistem administratoru (Windows, Linux)','SysAdmin — system administrator (Windows, Linux)','SysAdmin — системный администратор (Windows, Linux)'],
 p_developer:['Developer — sistem proqramçısı (Python)','Developer — systems programmer (Python)','Developer — системный программист (Python)'],
 agree:['Hesabımın və oyun nəticələrimin saxlanmasına razıyam','I agree that my account and game progress are stored','Я согласен на хранение аккаунта и игрового прогресса'],
 forgot:['Şifrəni unutdum','Forgot password','Забыли пароль'],have:['Hesabın var? Daxil ol','Have an account? Sign in','Есть аккаунт? Войти'],
 noacc:['Hesabın yoxdur? Qeydiyyatdan keç','No account? Sign up','Нет аккаунта? Регистрация'],
 pwrules:['Ən azı 12 simvol, hərf və rəqəm. Sızmış şifrələr qəbul edilmir.','At least 12 characters, letters and digits. Leaked passwords are rejected.','Минимум 12 символов, буквы и цифры. Утёкшие пароли не принимаются.'],
 sent:['Məktub göndərildi','E-mail sent','Письмо отправлено'],
 sentTxt:['Hesabı aktivləşdirmək üçün e-poçtuna göndərilən linki aç. Məktub gəlməyibsə, "Spam" qovluğunu yoxla.','Open the link we sent to your e-mail to activate the account. If it is not there, check the spam folder.','Откройте ссылку из письма, чтобы активировать аккаунт. Если письма нет, проверьте папку «Спам».'],
 resend:['Linki yenidən göndər','Resend the link','Отправить ссылку ещё раз'],back:['Girişə qayıt','Back to sign in','Назад ко входу'],
 verified:['E-poçt təsdiqləndi. İndi daxil ol.','E-mail confirmed. Now sign in.','E-mail подтверждён. Теперь войдите.'],
 mfaT:['İki addımlı yoxlama','Two-step verification','Двухэтапная проверка'],
 mfaTxt:['Authenticator tətbiqindəki 6 rəqəmli kodu yaz.','Enter the 6-digit code from your authenticator app.','Введите 6-значный код из приложения-аутентификатора.'],
 useBackup:['Telefon yoxdur? Ehtiyat kodu yaz','No phone? Use a backup code','Нет телефона? Введите резервный код'],
 code:['Kod','Code','Код'],confirm:['Təsdiqlə','Confirm','Подтвердить'],
 setupT:['MFA-nı qur (məcburi)','Set up MFA (required)','Настройте MFA (обязательно)'],
 setup1:['1. Telefona Google Authenticator, Microsoft Authenticator və ya oxşar tətbiq yüklə.','1. Install Google Authenticator, Microsoft Authenticator or a similar app on your phone.','1. Установите Google Authenticator, Microsoft Authenticator или похожее приложение.'],
 setup2:['2. Tətbiqdə QR kodu skan et (və ya açarı əl ilə daxil et).','2. Scan the QR code in the app (or type the key by hand).','2. Отсканируйте QR-код в приложении (или введите ключ вручную).'],
 setup3:['3. Tətbiqin göstərdiyi 6 rəqəmli kodu yaz.','3. Type the 6-digit code the app shows.','3. Введите 6-значный код из приложения.'],
 key:['Açar','Key','Ключ'],
 bkT:['Ehtiyat kodlar','Backup codes','Резервные коды'],
 bkTxt:['Telefonu itirsən, bu kodlarla daxil ola bilərsən. Hər kod bir dəfə işləyir. Onları təhlükəsiz yerdə saxla: bir daha göstərilməyəcək.','If you lose your phone, you can sign in with these codes. Each works once. Keep them somewhere safe: they will not be shown again.','Если потеряете телефон, войдите с этими кодами. Каждый работает один раз. Сохраните их в надёжном месте: они больше не будут показаны.'],
 dl:['Fayl kimi yüklə','Download as file','Скачать файлом'],copy:['Kopyala','Copy','Копировать'],
 saved:['Kodları saxladım','I saved the codes','Я сохранил коды'],play:['Oyuna keç','Start playing','Начать игру'],
 forgotT:['Şifrəni bərpa et','Reset password','Восстановление пароля'],
 forgotTxt:['E-poçtunu yaz. Hesab varsa, bərpa linki göndəriləcək.','Enter your e-mail. If an account exists, we will send a reset link.','Введите e-mail. Если аккаунт существует, мы отправим ссылку.'],
 send:['Göndər','Send','Отправить'],
 resetT:['Yeni şifrə','New password','Новый пароль'],
 resetTxt:['Yeni şifrəni və Authenticator kodunu (və ya ehtiyat kodu) yaz.','Enter the new password and your authenticator code (or a backup code).','Введите новый пароль и код аутентификатора (или резервный код).'],
 resetOk:['Şifrə yeniləndi. Bütün sessiyalar bağlandı. Daxil ol.','Password updated. All sessions were signed out. Sign in.','Пароль обновлён. Все сессии завершены. Войдите.'],
 acct:['Hesab','Account','Аккаунт'],logout:['Çıxış','Sign out','Выйти'],logoutAll:['Bütün cihazlardan çıxış','Sign out everywhere','Выйти на всех устройствах'],
 chpw:['Şifrəni dəyiş','Change password','Сменить пароль'],oldpw:['Köhnə şifrə','Current password','Текущий пароль'],newpw:['Yeni şifrə','New password','Новый пароль'],
 newbk:['Yeni ehtiyat kodlar','New backup codes','Новые резервные коды'],bkLeft:['Qalan ehtiyat kod: ','Backup codes left: ','Осталось резервных кодов: '],
 close:['Bağla','Close','Закрыть'],done:['Hazırdır','Done','Готово'],
 signedOut:['Sessiya bitdi. Yenidən daxil ol.','Your session ended. Sign in again.','Сессия завершена. Войдите снова.'],
 e_cred_bad:['E-poçt və ya şifrə yanlışdır.','Wrong e-mail or password.','Неверный e-mail или пароль.'],
 e_unverified:['E-poçt hələ təsdiqlənməyib. Məktubdakı linki aç.','E-mail not confirmed yet. Open the link from the e-mail.','E-mail ещё не подтверждён. Откройте ссылку из письма.'],
 e_disabled:['Hesab bloklanıb. Administratorla əlaqə saxla.','The account is disabled. Contact the administrator.','Аккаунт заблокирован. Свяжитесь с администратором.'],
 e_rate:['Çox cəhd oldu. Bir az gözlə və yenidən yoxla.','Too many attempts. Wait a while and try again.','Слишком много попыток. Подождите и попробуйте снова.'],
 e_code_bad:['Kod yanlışdır və ya artıq istifadə olunub.','Wrong code, or it was already used.','Неверный или уже использованный код.'],
 e_pending_bad:['Yoxlama müddəti bitdi. Yenidən daxil ol.','The verification expired. Sign in again.','Время проверки истекло. Войдите снова.'],
 e_token_bad:['Link etibarsızdır və ya vaxtı bitib.','The link is invalid or expired.','Ссылка недействительна или устарела.'],
 e_email_bad:['E-poçt ünvanı düzgün deyil.','The e-mail address is not valid.','Неверный e-mail.'],
 e_name_bad:['Ad və soyad yalnız hərflərdən ibarət olmalıdır.','First and last name must contain letters only.','Имя и фамилия должны содержать только буквы.'],
 e_prof_bad:['Peşəni seç.','Choose a profession.','Выберите профессию.'],e_agree:['Razılığı təsdiqlə.','Please accept.','Подтвердите согласие.'],
 e_pw_short:['Şifrə ən azı 12 simvol olmalıdır.','The password must be at least 12 characters.','Пароль должен быть не короче 12 символов.'],
 e_pw_long:['Şifrə çox uzundur.','The password is too long.','Пароль слишком длинный.'],
 e_pw_mix:['Şifrədə həm hərf, həm rəqəm olmalıdır.','The password needs letters and digits.','Пароль должен содержать буквы и цифры.'],
 e_pw_weak:['Şifrə çox sadədir.','The password is too simple.','Пароль слишком простой.'],
 e_pw_personal:['Şifrədə adın, e-poçtun və ya sadə sözlər olmamalıdır.','The password must not contain your name, e-mail or common words.','Пароль не должен содержать имя, e-mail или простые слова.'],
 e_pw_breached:['Bu şifrə internetdə sızmış şifrələr siyahısındadır. Başqasını seç.','This password appears in leaked password lists. Choose another.','Этот пароль есть в списках утечек. Выберите другой.'],
 e_pw_match:['Şifrələr eyni deyil.','The passwords do not match.','Пароли не совпадают.'],
 e_auth_not_configured:['Server hələ qurulmayıb (AUTH_KEY).','The server is not configured yet (AUTH_KEY).','Сервер ещё не настроен (AUTH_KEY).'],
 e_net:['Serverə qoşulmaq olmadı. İnterneti yoxla.','Could not reach the server. Check your connection.','Не удалось связаться с сервером.']};
const t=k=>(D[k]||[k,k,k])[{az:0,en:1,ru:2}[L]];
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const hasApi=/^https?:$/.test(location.protocol)&&!(window.claude&&typeof window.claude.use==='function');

async function api(path,body){let r;try{r=await fetch('/api/'+path,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-NetOps':'1'},body:JSON.stringify(Object.assign({lang:L},body||{}))})}
 catch(e){throw Object.assign(new Error('net'),{code:'net'})}
 let j=null;try{j=await r.json()}catch(e){}
 if(!r.ok)throw Object.assign(new Error((j&&j.error)||'http'),{code:(j&&j.error)||'net',status:r.status});return j||{}}

/* ---------- styles ---------- */
const css=document.createElement('style');css.textContent=`
#nacc{position:fixed;inset:0;z-index:300;display:grid;place-items:center;padding:16px;overflow:auto;background:radial-gradient(1200px 600px at 20% 0%,#14404f,#0b2630 60%,#061a20)}
#nacc[hidden]{display:none}
#nacc .box{width:min(440px,100%);background:#0f3240;border:1px solid #22586a;border-radius:18px;box-shadow:0 20px 60px #0009;overflow:hidden}
#nacc .top{padding:22px 26px 6px;display:flex;gap:12px;align-items:center}
#nacc .top b{font:700 22px "Space Grotesk",sans-serif}#nacc .top small{display:block;color:#93b6be;font-size:12px}
#nacc form,#nacc .pane{padding:8px 26px 24px;display:grid;gap:12px}
#nacc h2{font:700 22px "Space Grotesk",sans-serif;margin:6px 0 0}
#nacc p{margin:0;color:#93b6be;font-size:14px}
#nacc label{display:grid;gap:5px;font-size:13px;color:#93b6be}
#nacc input,#nacc select{font:inherit;color:#e8f4f6;background:#082029;border:1px solid #22586a;border-radius:10px;padding:10px 12px;min-height:44px}
#nacc input:focus,#nacc select:focus{outline:2px solid #7fe3f0;outline-offset:1px}
#nacc .two{display:grid;grid-template-columns:1fr 1fr;gap:10px}
#nacc .chk{display:flex;gap:8px;align-items:flex-start;color:#e8f4f6}#nacc .chk input{min-height:0;margin-top:3px}
#nacc .go{background:#ff6b4a;color:#fff;border:0;border-radius:12px;min-height:46px;font-weight:600;font-size:15px}
#nacc .go:disabled{opacity:.6}
#nacc .lnk{background:none;border:0;color:#7fe3f0;padding:2px 0;text-align:left;font-size:14px}
#nacc .row{display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
#nacc .err{background:#4a1d1d;border:1px solid #e5484d;color:#ffd5d5;border-radius:10px;padding:9px 12px;font-size:14px}
#nacc .ok{background:#123f36;border:1px solid #3ccf9b;color:#d4ffef;border-radius:10px;padding:9px 12px;font-size:14px}
#nacc .qr{display:grid;place-items:center;background:#fff;border-radius:12px;padding:8px;width:216px;margin:4px auto}
#nacc .key{font:600 15px "JetBrains Mono",monospace;letter-spacing:.06em;word-break:break-all;background:#082029;border:1px dashed #22586a;border-radius:10px;padding:8px 10px;text-align:center;color:#ffd36b}
#nacc .codes{display:grid;grid-template-columns:1fr 1fr;gap:6px;font:600 15px "JetBrains Mono",monospace;color:#ffd36b;background:#082029;border-radius:10px;padding:12px;text-align:center}
#nacc .otp{font:600 24px "JetBrains Mono",monospace;letter-spacing:.35em;text-align:center}
#nacc .meter{height:6px;border-radius:3px;background:#22586a;overflow:hidden}#nacc .meter i{display:block;height:100%;width:0;transition:width .2s}
#acct{max-width:180px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
`;document.head.appendChild(css);

/* ---------- screens ---------- */
let root=null,done=null;
function shell(inner){if(!root){root=document.createElement('div');root.id='nacc';root.setAttribute('role','dialog');root.setAttribute('aria-modal','true');document.body.appendChild(root)}
 root.hidden=false;root.innerHTML='<div class="box"><div class="top"><svg width="34" height="34" viewBox="0 0 30 30" aria-hidden="true"><circle cx="15" cy="15" r="13" fill="#ff6b4a"/><path d="M7 15h16M15 7v16M9.5 9.5l11 11M20.5 9.5l-11 11" stroke="#fff" stroke-width="2.2" stroke-linecap="round"/><circle cx="15" cy="15" r="4" fill="#0b2630"/></svg><div><b>NetOps</b><small>'+esc(t('brand'))+'</small></div>'+
  '<select id="accLang" aria-label="Language" style="margin-left:auto;min-height:34px;min-width:64px;padding:4px 8px;flex:none">'+['az','en','ru'].map(x=>'<option value="'+x+'"'+(x===L?' selected':'')+'>'+x.toUpperCase()+'</option>').join('')+'</select></div>'+inner+'</div>';
 root.querySelector('#accLang').onchange=e=>{try{localStorage.setItem('netops-lang',e.target.value)}catch(x){}location.reload()};
 const f=root.querySelector('input,select:not(#accLang)');f&&f.focus()}
const msg=(cls,txt)=>txt?'<div class="'+cls+'" role="'+(cls==='err'?'alert':'status')+'">'+esc(txt)+'</div>':'';
function busy(form,on){form.querySelectorAll('button,input,select').forEach(x=>x.disabled=on)}
function bind(form,fn){form.addEventListener('submit',async e=>{e.preventDefault();const fd=new FormData(form);busy(form,true);try{await fn(fd)}catch(x){busy(form,false);const b=form.querySelector('.err');const m=t('e_'+(x.code||'net'));if(b)b.textContent=m;else form.insertAdjacentHTML('afterbegin',msg('err',m))}})}
function links(){root.querySelectorAll('[data-go]').forEach(b=>b.onclick=()=>show(b.dataset.go))}

function show(view,info){
 if(view==='login'){shell('<form novalidate><h2>'+t('login')+'</h2>'+msg('ok',info)+
   '<label>'+t('email')+'<input name="email" type="email" autocomplete="username" required maxlength="254"></label>'+
   '<label>'+t('password')+'<input name="password" type="password" autocomplete="current-password" required maxlength="128"></label>'+
   '<button class="go">'+t('login')+'</button><div class="row"><button type="button" class="lnk" data-go="register">'+t('noacc')+'</button><button type="button" class="lnk" data-go="forgot">'+t('forgot')+'</button></div></form>');
  links();const f=root.querySelector('form');
  bind(f,async d=>{const email=d.get('email');try{const r=await api('auth/login',{email,password:d.get('password')});if(r.step==='setup')show('setup',r);else show('mfa')}
   catch(x){if(x.code==='unverified'){show('sent',{email});return}throw x}});return}
 if(view==='register'){shell('<form novalidate><h2>'+t('register')+'</h2>'+
   '<div class="two"><label>'+t('first')+'<input name="first" autocomplete="given-name" required maxlength="50"></label><label>'+t('last')+'<input name="last" autocomplete="family-name" required maxlength="50"></label></div>'+
   '<label>'+t('prof')+'<select name="prof" required><option value="" selected disabled>—</option>'+['netops','secops','sysadmin','developer'].map(p=>'<option value="'+p+'">'+esc(t('p_'+p))+'</option>').join('')+'</select></label>'+
   '<label>'+t('email')+'<input name="email" type="email" autocomplete="email" required maxlength="254"></label>'+
   '<label>'+t('password')+'<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"><span class="meter"><i></i></span></label>'+
   '<label>'+t('password2')+'<input name="password2" type="password" autocomplete="new-password" required maxlength="128"></label>'+
   '<p>'+t('pwrules')+'</p><label class="chk"><input type="checkbox" name="agree"> <span>'+t('agree')+'</span></label>'+
   '<button class="go">'+t('register')+'</button><button type="button" class="lnk" data-go="login">'+t('have')+'</button></form>');
  links();const f=root.querySelector('form'),pw=f.querySelector('[name=password]'),bar=f.querySelector('.meter i');
  pw.addEventListener('input',()=>{const v=pw.value;let s=0;if(v.length>=12)s++;if(v.length>=16)s++;if(/[a-z]/.test(v)&&/[A-Z]/.test(v))s++;if(/\d/.test(v))s++;if(/[^A-Za-z0-9]/.test(v))s++;
   bar.style.width=(s*20)+'%';bar.style.background=s<3?'#e5484d':s<4?'#ffd36b':'#3ccf9b'});
  bind(f,async d=>{if(d.get('password')!==d.get('password2'))throw{code:'pw_match'};
   await api('auth/register',{first:d.get('first'),last:d.get('last'),prof:d.get('prof')||'',email:d.get('email'),password:d.get('password'),agree:!!d.get('agree')});show('sent',{email:d.get('email')})});return}
 if(view==='sent'){shell('<div class="pane"><h2>'+t('sent')+'</h2><p>'+t('sentTxt')+'</p><p><b style="color:#e8f4f6">'+esc(info&&info.email)+'</b></p><div id="accSt"></div>'+
   '<button class="go" id="accRs">'+t('resend')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></div>');links();
  root.querySelector('#accRs').onclick=async e=>{e.target.disabled=true;try{await api('auth/resend',{email:info&&info.email});root.querySelector('#accSt').innerHTML=msg('ok',t('sent'))}catch(x){root.querySelector('#accSt').innerHTML=msg('err',t('e_'+(x.code||'net')))}setTimeout(()=>e.target.disabled=false,30000)};return}
 if(view==='mfa'){let bk=false;shell('<form novalidate><h2>'+t('mfaT')+'</h2><p id="accMt">'+t('mfaTxt')+'</p>'+
   '<label>'+t('code')+'<input name="code" class="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>'+
   '<button class="go">'+t('confirm')+'</button><div class="row"><button type="button" class="lnk" id="accBk">'+t('useBackup')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></div></form>');
  links();const f=root.querySelector('form'),inp=f.querySelector('[name=code]');
  root.querySelector('#accBk').onclick=()=>{bk=true;inp.className='';inp.removeAttribute('pattern');inp.setAttribute('inputmode','text');inp.maxLength=11;inp.placeholder='xxxxx-xxxxx';inp.value='';inp.focus()};
  inp.addEventListener('input',()=>{if(!bk&&/^\d{6}$/.test(inp.value))f.requestSubmit()});
  bind(f,async d=>{try{const r=await api('auth/mfa',{code:d.get('code')});enter(r)}catch(x){if(x.code==='pending_bad'){show('login',null);setTimeout(()=>root.querySelector('form').insertAdjacentHTML('afterbegin',msg('err',t('e_pending_bad'))),0);return}inp.value='';throw x}});return}
 if(view==='setup'){shell('<form novalidate><h2>'+t('setupT')+'</h2><p>'+t('setup1')+'</p><p>'+t('setup2')+'</p>'+
   '<div class="qr">'+window.QR.svg(info.uri,200)+'</div><div class="key" title="'+t('key')+'">'+esc(info.secret.replace(/(.{4})/g,'$1 ').trim())+'</div><p>'+t('setup3')+'</p>'+
   '<label>'+t('code')+'<input name="code" class="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{6}" maxlength="6" required></label>'+
   '<button class="go">'+t('confirm')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></form>');
  links();const f=root.querySelector('form'),inp=f.querySelector('[name=code]');inp.focus();
  bind(f,async d=>{try{const r=await api('auth/mfa-setup',{code:d.get('code')});show('backup',r)}catch(x){inp.value='';if(x.code==='pending_bad'){show('login');return}throw x}});return}
 if(view==='backup'){const codes=info.backup||[];const txt='NetOps backup codes ('+(info.user?info.user.email:'')+')\n\n'+codes.join('\n')+'\n';
  shell('<div class="pane"><h2>'+t('bkT')+'</h2><p>'+t('bkTxt')+'</p><div class="codes">'+codes.map(c=>'<span>'+esc(c)+'</span>').join('')+'</div>'+
   '<div class="row"><button type="button" class="lnk" id="accDl">'+t('dl')+'</button><button type="button" class="lnk" id="accCp">'+t('copy')+'</button></div>'+
   '<label class="chk"><input type="checkbox" id="accSv"> <span>'+t('saved')+'</span></label><button class="go" id="accGo" disabled>'+(info.user?t('play'):t('done'))+'</button></div>');
  root.querySelector('#accDl').onclick=()=>{const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([txt],{type:'text/plain'}));a.download='netops-backup-codes.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000)};
  root.querySelector('#accCp').onclick=()=>{navigator.clipboard&&navigator.clipboard.writeText(txt)};
  root.querySelector('#accSv').onchange=e=>{root.querySelector('#accGo').disabled=!e.target.checked};
  root.querySelector('#accGo').onclick=()=>{if(info.user)enter(info);else root.hidden=true};return}
 if(view==='forgot'){shell('<form novalidate><h2>'+t('forgotT')+'</h2><p>'+t('forgotTxt')+'</p><label>'+t('email')+'<input name="email" type="email" autocomplete="email" required maxlength="254"></label>'+
   '<button class="go">'+t('send')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></form>');links();
  bind(root.querySelector('form'),async d=>{await api('auth/forgot',{email:d.get('email')});show('login',t('sent')+': '+t('forgotTxt'))});return}
 if(view==='reset'){shell('<form novalidate><h2>'+t('resetT')+'</h2><p>'+t('resetTxt')+'</p>'+
   '<label>'+t('newpw')+'<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"></label>'+
   '<label>'+t('password2')+'<input name="password2" type="password" autocomplete="new-password" required maxlength="128"></label><p>'+t('pwrules')+'</p>'+
   '<label>'+t('code')+'<input name="code" autocomplete="one-time-code" required maxlength="11"></label>'+
   '<button class="go">'+t('confirm')+'</button><button type="button" class="lnk" data-go="login">'+t('back')+'</button></form>');links();
  bind(root.querySelector('form'),async d=>{if(d.get('password')!==d.get('password2'))throw{code:'pw_match'};await api('auth/reset',{token:info,password:d.get('password'),code:d.get('code')});show('login',t('resetOk'))});return}
}

/* ---------- signed in ---------- */
const A={user:null,progress:null,backupLeft:null,need:()=>hasApi,gate,sync,flush,menu};
let getState=null,timer=null,dirty=false;
function enter(r){A.user=r.user;root.hidden=true;root.innerHTML='';
 api('auth/me').then(m=>{A.user=m.user;A.progress=m.progress;A.backupLeft=m.backupLeft;finish()}).catch(()=>show('login',t('signedOut')))}
function finish(){if(done){const cb=done;done=null;cb(A)}}
/* waits for a signed-in user, then calls cb(A) once */
function gate(cb){done=cb;
 const h=location.hash;let m;
 if((m=h.match(/^#verify=([\w-]{20,100})$/))){history.replaceState(null,'',location.pathname+location.search);
  api('auth/verify',{token:m[1]}).then(()=>show('login',t('verified'))).catch(x=>{show('login');setTimeout(()=>root.querySelector('form').insertAdjacentHTML('afterbegin',msg('err',t('e_'+(x.code||'net')))),0)});return}
 if((m=h.match(/^#reset=([\w-]{20,100})$/))){history.replaceState(null,'',location.pathname+location.search);show('reset',m[1]);return}
 if(h==='#forgot'||h==='#login'){history.replaceState(null,'',location.pathname+location.search);show(h.slice(1));return}
 api('auth/me').then(m=>{A.user=m.user;A.progress=m.progress;A.backupLeft=m.backupLeft;finish()}).catch(()=>show('login'))}
/* saving the game: debounced, and once more when the tab is hidden */
function sync(){if(!A.user)return;dirty=true;clearTimeout(timer);timer=setTimeout(flush,2500)}
function flush(){if(!A.user||!dirty||!getState)return;dirty=false;clearTimeout(timer);const body=JSON.stringify(getState());
 fetch('/api/progress',{method:'POST',credentials:'same-origin',keepalive:body.length<60000,headers:{'Content-Type':'application/json','X-NetOps':'1'},body})
  .then(r=>{if(r.status===401){A.user=null;show('login',t('signedOut'))}}).catch(()=>{dirty=true})}
document.addEventListener('visibilitychange',()=>{if(document.visibilityState==='hidden')flush()});
window.addEventListener('pagehide',flush);
A.state=fn=>{getState=fn};
A.t=t;

/* account menu in the game header */
function menu(){const u=A.user;if(!u)return;
 const box=document.createElement('div');box.id='nacc';box.innerHTML='<div class="box"><div class="pane"><h2>'+esc(u.first+' '+u.last)+'</h2><p>'+esc(u.email)+'</p><p>'+esc(t('p_'+u.prof))+'</p>'+
  (A.backupLeft!=null?'<p>'+t('bkLeft')+A.backupLeft+'</p>':'')+'<div id="accMs"></div>'+
  '<details><summary class="lnk">'+t('chpw')+'</summary><form id="accPw" novalidate style="padding:10px 0 0">'+
   '<label>'+t('oldpw')+'<input name="old" type="password" autocomplete="current-password" required></label>'+
   '<label>'+t('newpw')+'<input name="password" type="password" autocomplete="new-password" required minlength="12"></label>'+
   '<label>'+t('code')+'<input name="code" autocomplete="one-time-code" required maxlength="11"></label><button class="go">'+t('chpw')+'</button></form></details>'+
  '<details><summary class="lnk">'+t('newbk')+'</summary><form id="accBkF" novalidate style="padding:10px 0 0"><label>'+t('code')+' (Authenticator)<input name="code" class="otp" inputmode="numeric" maxlength="6" required></label><button class="go">'+t('newbk')+'</button></form></details>'+
  '<button class="go" id="accOut">'+t('logout')+'</button><button class="lnk" id="accAll">'+t('logoutAll')+'</button><button class="lnk" id="accX">'+t('close')+'</button></div></div>';
 document.body.appendChild(box);const ms=box.querySelector('#accMs');
 const close=()=>box.remove();box.querySelector('#accX').onclick=close;box.addEventListener('click',e=>{if(e.target===box)close()});
 const out=async all=>{flush();try{await api(all?'auth/logout-all':'auth/logout')}catch(e){}location.reload()};
 box.querySelector('#accOut').onclick=()=>out(false);box.querySelector('#accAll').onclick=()=>out(true);
 const sub=(id,fn)=>box.querySelector(id).addEventListener('submit',async e=>{e.preventDefault();const f=e.target,fd=new FormData(f);busy(f,true);try{await fn(fd);busy(f,false)}catch(x){busy(f,false);ms.innerHTML=msg('err',t('e_'+(x.code||'net')))}});
 sub('#accPw',async d=>{await api('auth/password',{old:d.get('old'),password:d.get('password'),code:d.get('code')});ms.innerHTML=msg('ok',t('done'))});
 sub('#accBkF',async d=>{const r=await api('auth/backup',{code:d.get('code')});A.backupLeft=r.backup.length;close();root=root||null;show('backup',{backup:r.backup})})}
window.NACC=A;
})();
