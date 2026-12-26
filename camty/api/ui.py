"""Camty 面板前端模板（登录页 + 控制台单页）。

与后端路由/逻辑解耦：app.py 仅导入 LOGIN_PAGE / PAGE 作为 _LOGIN_PAGE / _PAGE。
设计方向「石墨与朱砂」：暖石墨深底（默认）与宣纸瓷白浅底双主题，
朱砂信号红只做品牌印记/选中/焦点/关键动作，危险操作单独走语义红；
主按钮使用反转墨色，避免品牌红与危险红混淆。
"""

from __future__ import annotations

LOGIN_PAGE = r"""<!doctype html><html lang="zh" data-theme="dark"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="object-src 'none'; base-uri 'none'; frame-ancestors 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Camty · 登录</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230b0c0e'/%3E%3Cpath d='M10 3H5a2 2 0 0 0-2 2v5M22 3h5a2 2 0 0 1 2 2v5M3 22v5a2 2 0 0 0 2 2h5M29 22v5a2 2 0 0 1-2 2h-5' stroke='%23e5484d' stroke-width='2' fill='none' stroke-linecap='round'/%3E%3Cpath d='M21.2 11.2A7 7 0 1 0 21.2 20.8' stroke='%23eceef3' stroke-width='2.7' fill='none' stroke-linecap='round'/%3E%3C/svg%3E">
<script>try{var t=sessionStorage.getItem('camty_theme');if(t==='light'||t==='dark')document.documentElement.setAttribute('data-theme',t);}catch(e){}</script>
<style>
:root,html[data-theme="dark"]{
  color-scheme:dark;--canvas:#08090c;--surface:#14161c;--surface-2:#1a1d25;--border:#272b36;--border-strong:#3a4050;
  --text:#eef0f5;--text-2:#aab1c0;--muted:#858c9c;--brand:#f04b52;--brand-hover:#ff5d64;--brand-text:#ff8389;
  --brand-soft:rgba(240,75,82,.12);--brand-line:rgba(240,75,82,.38);--code-bg:#0c0e13;--stage-bg:#08090c;--grid-line:rgba(255,255,255,.035);
}
html[data-theme="light"]{
  color-scheme:light;--canvas:#eae7e0;--surface:#fdfcfa;--surface-2:#f2f0eb;--border:#e2dfd6;--border-strong:#c8c3b7;
  --text:#191b20;--text-2:#4d525c;--muted:#6f737d;--brand:#d3322f;--brand-hover:#bc2a27;--brand-text:#c22d2b;
  --brand-soft:rgba(211,50,47,.09);--brand-line:rgba(211,50,47,.36);--code-bg:#f4f2ed;--stage-bg:#f3f1ec;--grid-line:rgba(20,20,30,.05);
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;font-family:'Inter','SF Pro Text','Segoe UI',system-ui,-apple-system,'PingFang SC','Microsoft YaHei',sans-serif;background:var(--canvas);color:var(--text);-webkit-font-smoothing:antialiased}
.mono,code{font-family:'JetBrains Mono','Cascadia Code','SFMono-Regular',Consolas,monospace}
.login-shell{display:grid;grid-template-columns:minmax(0,1.12fr) minmax(0,1fr);min-height:100vh}
.stage{position:relative;display:flex;flex-direction:column;justify-content:space-between;padding:38px 44px 30px;background:var(--stage-bg);border-right:1px solid var(--border);overflow:hidden;min-height:100vh}
.stage::before{content:"";position:absolute;inset:0;background-image:linear-gradient(var(--grid-line) 1px,transparent 1px),linear-gradient(90deg,var(--grid-line) 1px,transparent 1px);background-size:40px 40px;-webkit-mask-image:radial-gradient(circle at 50% 44%,#000 15%,transparent 74%);mask-image:radial-gradient(circle at 50% 44%,#000 15%,transparent 74%);pointer-events:none}
.stage::after{content:"";position:absolute;inset:0;background:radial-gradient(ellipse 65% 50% at 50% 42%,rgba(240,75,82,.14),transparent 70%);pointer-events:none}
.stage-top{position:relative;z-index:2;display:flex;align-items:center;justify-content:space-between;font-size:11px;color:var(--muted);letter-spacing:.1em}
.stage-top .mono{font-size:11px}
.dot-live{display:inline-block;width:6px;height:6px;border-radius:50%;background:#34c77b;box-shadow:0 0 0 3px rgba(52,199,123,.14);margin-right:7px;vertical-align:1px}
.stage-center{position:relative;z-index:2;display:flex;flex-direction:column;align-items:center;text-align:center;padding:32px 0}
.mark-wrap{position:relative;width:190px;height:190px;display:flex;align-items:center;justify-content:center;margin-bottom:20px}
.rings{position:absolute;inset:0;pointer-events:none}
.rings i{position:absolute;top:50%;left:50%;transform:translate(-50%,-50%);border-radius:50%;border:1px solid var(--brand-line)}
.rings i:nth-child(1){width:100%;height:100%;opacity:.32}
.rings i:nth-child(2){width:74%;height:74%;opacity:.5}
.rings i:nth-child(3){width:48%;height:48%;opacity:.75}
.rings b{position:absolute;background:var(--brand);opacity:.6}
.rings b:nth-of-type(1){left:50%;top:-6px;width:2px;height:9px;transform:translateX(-50%)}
.rings b:nth-of-type(2){left:50%;bottom:-6px;width:2px;height:9px;transform:translateX(-50%)}
.rings b:nth-of-type(3){top:50%;left:-6px;height:2px;width:9px;transform:translateY(-50%)}
.rings b:nth-of-type(4){top:50%;right:-6px;height:2px;width:9px;transform:translateY(-50%)}
.mark-hero{width:70px;height:70px;color:var(--text);filter:drop-shadow(0 0 24px rgba(229,72,77,.3));position:relative;z-index:1}
.stage h1{margin:0 0 12px;font-size:48px;font-weight:800;letter-spacing:.24em;text-indent:.24em;line-height:1.1;color:var(--text)}
.stage-sub{margin:0;font-size:14px;letter-spacing:.3em;text-indent:.3em;color:var(--text-2)}
.stage-rule{width:44px;height:2px;background:var(--brand);border-radius:2px;margin:24px 0 20px}
.stage-motto{margin:0;font-size:13px;letter-spacing:.14em;color:var(--text-2);font-weight:500}
.stage-foot{position:relative;z-index:2;display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;padding-top:20px;border-top:1px solid var(--border);font-size:12px;color:var(--muted)}
.stage-tags{display:flex;gap:20px;flex-wrap:wrap}
.stage-tags span{display:inline-flex;align-items:center;gap:7px}
.stage-tags span::before{content:"";width:5px;height:5px;background:var(--brand);border-radius:1px}
.form-side{display:flex;align-items:center;justify-content:center;padding:48px 28px;background:var(--surface)}
.login-card{width:100%;max-width:376px;animation:rise .32s ease both}
@keyframes rise{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.auth-chip{display:inline-flex;align-items:center;gap:7px;padding:4px 11px;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);font-size:11.5px;color:var(--text-2);margin-bottom:22px}
.login-card h2{margin:0 0 10px;font-size:25px;font-weight:700;letter-spacing:-.01em}
.lead{margin:0 0 28px;color:var(--text-2);font-size:13px;line-height:1.7}
.field label{display:block;font-size:12.5px;font-weight:600;color:var(--text);margin-bottom:8px}
.token-wrap{display:flex;align-items:center;background:var(--code-bg);border:1px solid var(--border-strong);border-radius:9px;transition:border-color .14s,box-shadow .14s}
.token-wrap:focus-within{border-color:var(--brand);box-shadow:0 0 0 3px var(--brand-soft)}
.token-wrap .lead-ico{display:inline-flex;padding-left:12px;color:var(--muted)}
.token-wrap input{flex:1;min-width:0;height:44px;background:transparent;border:0;color:var(--text);padding:0 10px;font-size:14px;font-family:'JetBrains Mono','Cascadia Code',Consolas,monospace;outline:none}
.token-wrap input::placeholder{font-family:'Inter','Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;font-size:13px;color:var(--muted)}
.token-eye{background:transparent;border:0;color:var(--muted);width:40px;height:44px;display:inline-flex;align-items:center;justify-content:center;cursor:pointer;border-radius:0 8px 8px 0}
.token-eye:hover{color:var(--text)}
.login-error{min-height:22px;font-size:12.5px;color:var(--brand-text);margin:10px 0 6px;line-height:1.5}
.login-btn{width:100%;height:43px;display:inline-flex;align-items:center;justify-content:center;gap:8px;background:linear-gradient(180deg,#f4575e,#e24148);border:0;color:#fff;font-size:14px;font-weight:600;font-family:inherit;border-radius:9px;cursor:pointer;transition:filter .14s;box-shadow:0 1px 0 rgba(255,255,255,.14) inset,0 6px 18px rgba(240,75,82,.24)}
.login-btn:hover{filter:brightness(1.08)}
.login-btn:disabled{opacity:.6;cursor:not-allowed}
.login-hint{margin:24px 0 0;padding-top:18px;border-top:1px solid var(--border);font-size:12px;color:var(--muted);line-height:1.8}
.login-hint code{background:var(--surface-2);border:1px solid var(--border);border-radius:5px;padding:1px 6px;font-size:11.5px;color:var(--text-2)}
body.leaving .login-shell{opacity:0;transform:scale(.992);transition:opacity .16s ease,transform .16s ease}
@media (max-width:900px){.login-shell{grid-template-columns:1fr}.stage{display:none}.form-side{min-height:100vh}}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style></head><body>
<div class="login-shell">
  <aside class="stage">
    <div class="stage-top"><span><i class="dot-live"></i>CAMTY WORKBENCH</span><span class="mono">LOCAL · 47232</span></div>
    <div class="stage-center">
      <div class="mark-wrap"><div class="rings"><i></i><i></i><i></i><b></b><b></b><b></b><b></b></div>
      <svg class="mark-hero" viewBox="0 0 32 32" fill="none" aria-hidden="true">
        <path d="M10 3H5a2 2 0 0 0-2 2v5M22 3h5a2 2 0 0 1 2 2v5M3 22v5a2 2 0 0 0 2 2h5M29 22v5a2 2 0 0 1-2 2h-5" stroke="#e5484d" stroke-width="1.9" stroke-linecap="round"/>
        <path d="M21.2 11.2A7 7 0 1 0 21.2 20.8" stroke="currentColor" stroke-width="2.5" stroke-linecap="round"/>
        <rect x="22.6" y="14.6" width="2.8" height="2.8" rx="0.5" fill="#e5484d"/>
      </svg></div>
      <h1>CAMTY</h1>
      <p class="stage-sub">红队交战工作台</p>
      <div class="stage-rule"></div>
      <p class="stage-motto">打点有痕 · 越界必拦 · 范围即法律</p>
    </div>
    <div class="stage-foot">
      <div class="stage-tags"><span>证据优先</span><span>断点续跑</span><span>全程留痕</span></div>
      <span class="mono" style="font-size:11px">RED TEAM OPERATIONS</span>
    </div>
  </aside>
  <main class="form-side">
    <div class="login-card">
      <div class="auth-chip"><svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="4.5" y="10.5" width="15" height="10" rx="2"/><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5"/></svg>本地令牌鉴权</div>
      <h2>登录控制台</h2>
      <p class="lead">输入面板访问令牌进入交战控制台。令牌仅保存在当前标签页会话中，关闭标签页即失效。</p>
      <form id="loginForm" autocomplete="off">
        <div class="field">
          <label for="token">访问令牌</label>
          <div class="token-wrap">
            <span class="lead-ico"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M21 2l-2 2m-5.5 5.5L19 4m-3 9a5 5 0 1 1-7-7 5 5 0 0 1 7 7z"/><path d="M8.5 15.5L7 17"/></svg></span>
            <input id="token" type="password" placeholder="粘贴面板 token" autocomplete="current-password" autofocus>
            <button class="token-eye" type="button" id="tokenToggle" aria-label="显示或隐藏令牌" title="显示/隐藏令牌">
              <svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>
            </button>
          </div>
        </div>
        <div class="login-error" id="loginError" role="alert"></div>
        <button class="login-btn" id="loginBtn" type="submit">进入控制台<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12h14M13 6l6 6-6 6"/></svg></button>
      </form>
      <p class="login-hint">令牌在启动 <code>camty panel</code> 时打印在终端；也可通过环境变量 <code>CAMTY_PANEL_TOKEN</code> 指定。</p>
    </div>
  </main>
</div>
<script>
(function(){
  var input = document.getElementById('token');
  var eye = document.getElementById('tokenToggle');
  eye.addEventListener('click', function(){
    input.type = input.type === 'password' ? 'text' : 'password';
    input.focus();
  });
  if (sessionStorage.getItem('camty_token')) { location.replace('/'); return; }
  var form = document.getElementById('loginForm');
  var err = document.getElementById('loginError');
  var btn = document.getElementById('loginBtn');
  var btnHtml = btn.innerHTML;
  form.addEventListener('submit', function(ev){
    ev.preventDefault();
    var t = input.value.trim();
    if (!t) { err.textContent = '请输入访问令牌'; input.focus(); return; }
    btn.disabled = true; btn.textContent = '验证中…'; err.textContent = '';
    fetch('/api/login', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({token: t})})
      .then(function(r){
        if (r.ok) {
          sessionStorage.setItem('camty_token', t);
          document.body.classList.add('leaving');
          setTimeout(function(){ location.replace('/'); }, 180);
          return;
        }
        err.textContent = '令牌不正确，请检查后重试';
        btn.disabled = false; btn.innerHTML = btnHtml;
      })
      .catch(function(){
        err.textContent = '无法连接面板服务，请确认 camty panel 正在运行';
        btn.disabled = false; btn.innerHTML = btnHtml;
      });
  });
})();
</script></body></html>
"""

PAGE = r"""<!doctype html><html lang="zh" data-theme="dark"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="object-src 'none'; base-uri 'none'; frame-ancestors 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Camty 控制台</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='6' fill='%230b0c0e'/%3E%3Cpath d='M10 3H5a2 2 0 0 0-2 2v5M22 3h5a2 2 0 0 1 2 2v5M3 22v5a2 2 0 0 0 2 2h5M29 22v5a2 2 0 0 1-2 2h-5' stroke='%23e5484d' stroke-width='2' fill='none' stroke-linecap='round'/%3E%3Cpath d='M21.2 11.2A7 7 0 1 0 21.2 20.8' stroke='%23eceef3' stroke-width='2.7' fill='none' stroke-linecap='round'/%3E%3C/svg%3E">
<script>try{var ct=sessionStorage.getItem('camty_theme');if(ct==='light'||ct==='dark')document.documentElement.setAttribute('data-theme',ct);}catch(e){}</script>
<style>
:root,html[data-theme="dark"]{
  color-scheme:dark;
  --canvas:#08090c;--frame:#0d0f14;--surface:#14161c;--surface-2:#1a1d25;--surface-3:#242834;--popover:#171a21;
  --border:#272b36;--border-strong:#3a4050;--text:#eef0f5;--text-2:#aab1c0;--muted:#858c9c;
  --brand:#f04b52;--brand-hover:#ff5d64;--brand-text:#ff8389;--brand-soft:rgba(240,75,82,.12);--brand-line:rgba(240,75,82,.38);
  --ink-bg:#eef0f5;--ink-fg:#111318;--ink-hover:#ffffff;
  --ok:#34c77b;--ok-bg:rgba(52,199,123,.13);--ok-text:#55e094;
  --info:#4d9fff;--info-bg:rgba(77,159,255,.13);--info-text:#7cbcff;
  --warn:#e6a23c;--warn-bg:rgba(230,162,60,.14);--warn-text:#f3c067;
  --danger:#f04b52;--danger-bg:rgba(240,75,82,.13);--danger-text:#ff8389;--crit-bg:rgba(217,56,67,.22);--crit-text:#ff8b92;
  --code-bg:#0c0e13;--backdrop:rgba(3,4,7,.66);--shadow-pop:0 24px 64px rgba(0,0,0,.55),0 0 0 1px rgba(255,255,255,.05);
  --hover-soft:rgba(255,255,255,.032);--sk:rgba(255,255,255,.05);
}
html[data-theme="light"]{
  color-scheme:light;
  --canvas:#eae7e0;--frame:#f3f1ec;--surface:#fdfcfa;--surface-2:#f2f0eb;--surface-3:#e7e4dc;--popover:#ffffff;
  --border:#e2dfd6;--border-strong:#c8c3b7;--text:#191b20;--text-2:#4d525c;--muted:#6f737d;
  --brand:#d3322f;--brand-hover:#bc2a27;--brand-text:#c22d2b;--brand-soft:rgba(211,50,47,.09);--brand-line:rgba(211,50,47,.36);
  --ink-bg:#191b20;--ink-fg:#fdfcfa;--ink-hover:#2d3038;
  --ok:#1c8c50;--ok-bg:rgba(28,140,80,.11);--ok-text:#16743f;
  --info:#1f6fd1;--info-bg:rgba(31,111,209,.1);--info-text:#185eb0;
  --warn:#b3740c;--warn-bg:rgba(214,142,12,.14);--warn-text:#955f06;
  --danger:#d3322f;--danger-bg:rgba(211,50,47,.1);--danger-text:#bd2b28;--crit-bg:rgba(190,28,38,.13);--crit-text:#a81b24;
  --code-bg:#f4f2ed;--backdrop:rgba(22,22,28,.34);--shadow-pop:0 24px 64px rgba(24,24,34,.16),0 0 0 1px rgba(24,24,34,.05);
  --hover-soft:rgba(20,20,30,.032);--sk:rgba(20,20,30,.06);
}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;font-family:'Inter','SF Pro Text','Segoe UI',system-ui,-apple-system,'PingFang SC','Hiragino Sans GB','Microsoft YaHei',sans-serif;background:var(--canvas);color:var(--text);font-size:13px;-webkit-font-smoothing:antialiased}
button,input,select,textarea{font-family:inherit}
button:focus-visible,input:focus-visible,select:focus-visible{outline:2px solid var(--brand);outline-offset:1px}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-thumb{background:var(--border-strong);border-radius:8px}
::-webkit-scrollbar-track{background:transparent}
::selection{background:rgba(240,75,82,.35);color:#fff}
html[data-theme="light"] ::selection{background:rgba(211,50,47,.2);color:var(--text)}
.mono,code,pre{font-family:'JetBrains Mono','Cascadia Code','SFMono-Regular',Consolas,monospace}
svg{flex:0 0 auto;vertical-align:middle}
.app{display:flex;height:100vh;overflow:hidden}
.sidebar{width:232px;flex:0 0 232px;display:flex;flex-direction:column;padding:18px 12px 14px;overflow:hidden;transition:width .16s ease,flex-basis .16s ease}
.brand{display:flex;flex-direction:column;align-items:flex-start;gap:10px;padding:2px 8px 18px;margin-bottom:12px;border-bottom:1px solid var(--border)}
.brand-row{display:flex;align-items:center;gap:10px;width:100%}
.brand-mark{width:32px;height:32px;color:var(--text);filter:drop-shadow(0 0 10px rgba(240,75,82,.35))}
.brand-word{display:flex;flex-direction:column;min-width:0}
.brand-word b{font-size:15px;font-weight:800;letter-spacing:.2em;line-height:1.15}
.brand-word span{font-size:10.5px;color:var(--muted);margin-top:3px;letter-spacing:.04em;white-space:nowrap}
.nav-scroll{flex:1;min-height:0;overflow-y:auto;overflow-x:hidden;margin:0 -4px;padding:0 4px}
.nav-group{margin-bottom:16px}
.nav-label{font-size:11px;font-weight:600;color:var(--muted);letter-spacing:.1em;padding:4px 10px 6px}
nav{display:flex;flex-direction:column;gap:2px}
nav button{position:relative;display:flex;align-items:center;gap:10px;width:100%;height:35px;background:transparent;border:0;color:var(--text-2);font-size:12.5px;font-family:inherit;text-align:left;padding:0 10px;border-radius:8px;cursor:pointer;transition:background .12s,color .12s;white-space:nowrap}
nav button svg{color:var(--muted);transition:color .12s}
nav button span{flex:1;min-width:0;overflow:hidden;text-overflow:ellipsis}
nav button:hover{background:var(--surface-2);color:var(--text)}
nav button:hover svg{color:var(--text-2)}
nav button.active{background:linear-gradient(90deg,rgba(240,75,82,.18),rgba(240,75,82,.05));color:var(--brand-text);font-weight:600}
nav button.active svg{color:var(--brand)}
nav button.active::before{content:"";position:absolute;left:-4px;top:9px;bottom:9px;width:3px;border-radius:0 3px 3px 0;background:var(--brand)}
.nav-badge{flex:0 0 auto!important;font-size:10.5px;font-weight:600;padding:0 6px;border-radius:5px;background:var(--brand);color:#fff;line-height:17px;font-variant-numeric:tabular-nums}
.side-foot{margin-top:auto;padding-top:12px;border-top:1px solid var(--border);display:flex;flex-direction:column;gap:10px}
.motto-box{padding:9px 11px;border-radius:9px;background:var(--frame);border:1px solid var(--border);font-size:10.5px;color:var(--muted);line-height:1.65}
.motto-box b{display:block;font-size:11px;color:var(--text-2);font-weight:600;letter-spacing:.06em}
.op-row{display:flex;align-items:center;gap:8px}
.avatar{width:30px;height:30px;border-radius:8px;background:var(--brand-soft);color:var(--brand-text);font-weight:700;font-size:13px;display:inline-flex;align-items:center;justify-content:center;flex:0 0 auto;border:1px solid var(--brand-line)}
.op-meta{flex:1;min-width:0;line-height:1.25}
.op-meta b{display:block;font-size:12px;font-weight:600}
.op-meta span{display:block;font-size:10.5px;color:var(--muted);margin-top:2px;white-space:nowrap}
body.side-mini .sidebar{width:64px;flex-basis:64px;padding:18px 8px 14px}
body.side-mini .brand{padding:2px 0 14px;align-items:center}
body.side-mini .brand-word,body.side-mini .nav-label,body.side-mini .motto-box,body.side-mini .op-meta{display:none}
body.side-mini nav button{justify-content:center;padding:0}
body.side-mini nav button span{display:none}
body.side-mini nav button.active::before{left:-8px}
body.side-mini .nav-badge{position:absolute;top:3px;right:4px;width:6px;height:6px;padding:0;font-size:0;border-radius:50%}
body.side-mini .op-row{justify-content:center;flex-direction:column}
.side-backdrop{display:none}
.viewport{flex:1;min-width:0;display:flex;flex-direction:column;margin:10px 10px 10px 0;background:radial-gradient(1100px 420px at 88% -12%,rgba(240,75,82,.07),transparent 62%),var(--frame);border:1px solid var(--border);border-radius:14px;overflow:hidden}
html[data-theme="light"] .viewport{background:radial-gradient(1100px 420px at 88% -12%,rgba(211,50,47,.055),transparent 62%),var(--frame)}
.topbar{flex:0 0 auto;min-height:56px;display:flex;align-items:center;gap:10px;padding:9px 16px;border-bottom:1px solid var(--border);background:var(--frame);flex-wrap:wrap}
.tb-div{width:1px;height:20px;background:var(--border);margin:0 2px;flex:0 0 auto}
.palette-btn{display:inline-flex;align-items:center;gap:8px;height:34px;padding:0 10px;background:var(--surface);border:1px solid var(--border);border-radius:8px;color:var(--muted);font-size:12px;cursor:pointer;min-width:220px;transition:border-color .12s,color .12s}
.palette-btn:hover{border-color:var(--border-strong);color:var(--text-2)}
.palette-btn .p-text{flex:1;text-align:left;color:var(--text-2)}
kbd{font-family:'JetBrains Mono',Consolas,monospace;font-size:10.5px;color:var(--muted);background:var(--surface-2);border:1px solid var(--border);border-radius:4px;padding:1px 5px;line-height:1.4}
.eng-pick{display:flex;align-items:center;gap:7px}
.eng-pick>span.lbl{font-size:12px;color:var(--muted)}
.sel-wrap{position:relative;display:inline-flex;align-items:center}
.sel-wrap select{appearance:none;-webkit-appearance:none;padding-right:28px}
.sel-chev{position:absolute;right:9px;pointer-events:none;color:var(--muted)}
select.inp{cursor:pointer}
.top-actions{margin-left:auto;display:flex;align-items:center;gap:8px;flex-wrap:wrap}
#steerInput{width:200px}
#steerInput:focus{width:248px}
#enginePill{height:30px;display:inline-flex;align-items:center;gap:7px;padding:0 10px;border-radius:7px;background:var(--surface);border:1px solid var(--border);font-size:12px;color:var(--text-2);white-space:nowrap;font-variant-numeric:tabular-nums}
#enginePill .dot{width:7px;height:7px;border-radius:50%;background:var(--muted)}
#enginePill.running{border-color:rgba(52,199,123,.35);color:var(--ok-text)}
#enginePill.running .dot{background:var(--ok);box-shadow:0 0 0 3px var(--ok-bg);animation:pulse 1.6s ease infinite}
#enginePill.error{border-color:var(--brand-line);color:var(--danger-text)}
#enginePill.error .dot{background:var(--danger)}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.45}}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;height:34px;padding:0 13px;border-radius:8px;font-size:12.5px;font-weight:600;border:1px solid transparent;cursor:pointer;white-space:nowrap;transition:background .12s,border-color .12s,color .12s}
.btn:disabled{opacity:.5;cursor:not-allowed}
.btn-primary{background:var(--ink-bg);color:var(--ink-fg)}
.btn-primary:hover{background:var(--ink-hover)}
.btn-brand{background:linear-gradient(180deg,#f4575e,#e24148);color:#fff;box-shadow:0 1px 0 rgba(255,255,255,.14) inset,0 4px 14px rgba(240,75,82,.22)}
.btn-brand:hover{background:linear-gradient(180deg,#ff646b,#ef4a51)}
.btn-ghost{background:transparent;border-color:var(--border-strong);color:var(--text-2)}
.btn-ghost:hover{background:var(--surface-2);color:var(--text)}
.btn-danger{background:transparent;border-color:var(--brand-line);color:var(--danger-text)}
.btn-danger:hover{background:var(--danger-bg)}
.btn-sm{height:28px;padding:0 9px;font-size:12px;border-radius:6px}
.icon-btn{width:32px;height:32px;padding:0;flex:0 0 auto;border-radius:8px;display:inline-flex;align-items:center;justify-content:center;background:transparent;border:1px solid transparent;color:var(--text-2);cursor:pointer;transition:background .12s,color .12s,border-color .12s}
.icon-btn:hover{background:var(--surface-2);color:var(--text);border-color:var(--border)}
.inp{height:34px;background:var(--surface);border:1px solid var(--border-strong);color:var(--text);border-radius:8px;padding:0 11px;font-size:12.5px;outline:none;min-width:0;transition:border-color .12s,box-shadow .12s}
.inp:focus{border-color:var(--brand);box-shadow:0 0 0 3px var(--brand-soft)}
.inp::placeholder{color:var(--muted)}
.inp-xs{height:28px;font-size:12px;padding:0 8px;border-radius:6px}
.content{flex:1;min-height:0;overflow-y:auto;padding:22px 24px 32px}
.page-wrap{max-width:1520px;margin:0 auto}
.page-head{display:flex;align-items:flex-start;justify-content:space-between;gap:16px;margin-bottom:18px;flex-wrap:wrap}
.page-title{margin:0;font-size:20px;font-weight:680;letter-spacing:-.01em;display:flex;align-items:center;gap:11px;line-height:1.3}
.title-ico{width:34px;height:34px;border-radius:9px;background:var(--brand-soft);border:1px solid var(--brand-line);color:var(--brand);display:inline-flex;align-items:center;justify-content:center}
.page-sub{margin:5px 0 0 45px;color:var(--text-2);font-size:12.5px;line-height:1.55}
.page-actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap}
.panel{background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow:hidden;min-width:0}
.panel-head{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:13px 18px;border-bottom:1px solid var(--border);flex-wrap:wrap}
.panel-title{font-size:13.5px;font-weight:620;display:flex;align-items:center;gap:8px}
.panel-sub{font-size:11.5px;color:var(--muted);font-weight:400}
.count-badge{font-size:11px;font-weight:600;color:var(--text-2);background:var(--surface-2);border:1px solid var(--border);border-radius:6px;padding:1px 7px;font-variant-numeric:tabular-nums}
.panel-body{padding:16px 18px}
.toolbar{display:flex;align-items:center;gap:10px;padding:11px 18px;border-bottom:1px solid var(--border);flex-wrap:wrap}
.toolbar .grow{flex:1}
.search-box{position:relative;display:flex;align-items:center;width:280px;max-width:100%}
.search-box svg{position:absolute;left:10px;color:var(--muted);pointer-events:none}
.search-box .inp{width:100%;padding-left:32px}
.seg{display:inline-flex;background:var(--surface-2);border:1px solid var(--border);border-radius:8px;padding:2px;gap:2px;flex-wrap:wrap}
.seg button{height:26px;padding:0 10px;border:0;background:transparent;color:var(--text-2);font-size:12px;border-radius:6px;cursor:pointer;font-weight:500}
.seg button:hover{color:var(--text)}
.seg button.active{background:var(--ink-bg);color:var(--ink-fg);font-weight:600}
.stat-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin-bottom:14px}
.stat{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:15px 16px;display:flex;flex-direction:column;gap:9px;min-width:0}
.stat-top{display:flex;align-items:center;gap:8px;color:var(--text-2);font-size:12px;font-weight:550}
.stat-ico{width:24px;height:24px;border-radius:6px;background:var(--brand-soft);color:var(--brand-text);display:inline-flex;align-items:center;justify-content:center}
.stat-ico.si-red{background:var(--brand-soft);color:var(--brand-text)}
.stat-ico.si-green{background:var(--ok-bg);color:var(--ok-text)}
.stat-ico.si-blue{background:var(--info-bg);color:var(--info-text)}
.stat-ico.si-amber{background:var(--warn-bg);color:var(--warn-text)}
.stat-ico.si-neutral{background:var(--surface-2);color:var(--text-2)}
.stat-val{font-size:26px;font-weight:700;letter-spacing:-.02em;font-variant-numeric:tabular-nums;line-height:1.15;display:flex;align-items:baseline;gap:6px;flex-wrap:wrap;word-break:normal}
.stat-unit{font-size:13px;color:var(--muted);font-weight:500}
.stat-sub{font-size:11.5px;color:var(--muted);display:flex;align-items:center;gap:10px;flex-wrap:wrap;line-height:1.4}
.grid-main{display:grid;grid-template-columns:minmax(0,1.55fr) minmax(0,1fr);gap:14px;margin-bottom:14px}
.grid2{display:grid;grid-template-columns:minmax(0,1.25fr) minmax(0,1fr);gap:14px;margin-bottom:14px}
.grid2.eq{grid-template-columns:minmax(0,1fr) minmax(0,1fr)}
.grid3{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:12px}
.grid-auto{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:12px}
.mb14{margin-bottom:14px}
.mt14{margin-top:14px}
.tbl-wrap{overflow-x:auto;width:100%}
table.tbl{width:100%;border-collapse:collapse;font-size:12.5px}
.tbl th{text-align:left;font-weight:600;font-size:11.5px;color:var(--muted);background:var(--surface-2);padding:9px 14px;border-bottom:1px solid var(--border);white-space:nowrap;user-select:none}
.tbl td{padding:11px 14px;border-bottom:1px solid var(--border);vertical-align:middle;line-height:1.5;color:var(--text);min-width:0}
.tbl th:first-child,.tbl td:first-child{padding-left:20px}
.tbl th:last-child,.tbl td:last-child{padding-right:20px}
.tbl tbody tr:last-child td{border-bottom:0}
.tbl tbody tr:hover{background:var(--hover-soft)}
.tbl tr.clickable{cursor:pointer}
.tbl .empty-tr:hover{background:transparent}
.mono{font-size:12px}
.nowrap{white-space:nowrap}
.ellip{display:inline-block;min-width:0;max-width:100%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom}
.num{font-variant-numeric:tabular-nums}
.strong{font-weight:600}
.muted{color:var(--muted)}
.t2{color:var(--text-2)}
.dim{color:var(--muted);font-size:11.5px}
.t-ok{color:var(--ok-text)}.t-err{color:var(--danger-text)}.t-warn{color:var(--warn-text)}.t-info{color:var(--info-text)}.t-brand{color:var(--brand-text)}
.tag{display:inline-flex;align-items:center;padding:1px 7px;border-radius:5px;background:var(--surface-2);border:1px solid var(--border);color:var(--text-2);font-family:'JetBrains Mono','Cascadia Code',Consolas,monospace;font-size:11px;line-height:1.65;white-space:nowrap}
.tag-cloud{display:flex;flex-wrap:wrap;gap:4px}
.sev{display:inline-flex;align-items:center;gap:6px;height:23px;padding:0 9px;border-radius:6px;font-size:11.5px;font-weight:600;white-space:nowrap}
.sev i{width:5px;height:5px;border-radius:50%;background:currentColor;display:inline-block}
.sev-critical{background:var(--crit-bg);color:var(--crit-text)}
.sev-high{background:var(--danger-bg);color:var(--danger-text)}
.sev-medium{background:var(--warn-bg);color:var(--warn-text)}
.sev-low{background:var(--info-bg);color:var(--info-text)}
.sev-info{background:var(--surface-2);color:var(--text-2);border:1px solid var(--border)}
.status{display:inline-flex;align-items:center;gap:6px;font-size:12px;color:var(--text-2);white-space:nowrap}
.status .dot{width:6px;height:6px;border-radius:50%;background:var(--muted);flex:0 0 auto}
.st-ok{color:var(--ok-text)}.st-ok .dot{background:var(--ok)}
.st-run{color:var(--info-text)}.st-run .dot{background:var(--info);box-shadow:0 0 0 3px var(--info-bg)}
.st-warn{color:var(--warn-text)}.st-warn .dot{background:var(--warn)}
.st-err{color:var(--danger-text)}.st-err .dot{background:var(--danger)}
.m-get{color:var(--ok-text);font-weight:600}.m-post{color:var(--warn-text);font-weight:600}.m-put{color:var(--info-text);font-weight:600}
.m-del{color:var(--danger-text);font-weight:600}.m-patch{color:#b88bf8;font-weight:600}.m-other{color:var(--text-2);font-weight:600}
.sc-2{color:var(--ok-text)}.sc-3{color:var(--info-text)}.sc-4{color:var(--warn-text)}.sc-5{color:var(--danger-text)}
.code-box{display:block;font-family:'JetBrains Mono','Cascadia Code',Consolas,monospace;font-size:11.5px;line-height:1.6;background:var(--code-bg);border:1px solid var(--border);border-radius:7px;padding:6px 10px;color:var(--text);overflow-wrap:anywhere;white-space:pre-wrap}
.code-pre{margin:0;font-family:'JetBrains Mono','Cascadia Code',Consolas,monospace;font-size:12px;line-height:1.65;background:var(--code-bg);color:var(--text);border:1px solid var(--border);border-radius:9px;padding:12px 14px;overflow:auto;max-height:360px;white-space:pre-wrap;overflow-wrap:anywhere;tab-size:2}
.prose{margin:0;white-space:pre-wrap;line-height:1.75;font-size:13px;color:var(--text);overflow-wrap:anywhere}
.bar{height:6px;border-radius:99px;background:var(--surface-3);overflow:hidden;min-width:60px}
.bar-fill{height:100%;border-radius:99px;background:var(--brand);transition:width .25s ease}
.bf-ok{background:var(--ok)}.bf-info{background:var(--info)}.bf-warn{background:var(--warn)}
.stack-bar{display:flex;height:8px;border-radius:99px;overflow:hidden;background:var(--surface-2);gap:1px}
.stack-bar i{display:block;height:100%}
.empty{padding:34px 16px;text-align:center;color:var(--muted);font-size:12.5px;line-height:1.7}
.empty small{display:block;font-size:11.5px;color:var(--muted);margin-top:4px}
.tbl-foot{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:10px 18px;border-top:1px solid var(--border);font-size:12px;color:var(--muted);flex-wrap:wrap}
.tf-left{font-variant-numeric:tabular-nums}
.tf-right{display:flex;align-items:center;gap:8px}
.pg-info{font-variant-numeric:tabular-nums;min-width:52px;text-align:center}
.kv{margin:0;display:grid;grid-template-columns:120px minmax(0,1fr);gap:12px 16px;font-size:12.5px}
.kv dt{color:var(--muted);font-size:12px}
.kv dd{margin:0;color:var(--text);min-width:0}
.kv-stack{display:flex;flex-direction:column;gap:14px}
.kv-item{display:flex;flex-direction:column;gap:6px}
.kv-label{font-size:12px;color:var(--muted)}
.kv-val{display:flex;align-items:flex-start;gap:8px}
.kv-val .code-box{flex:1;margin:0}
.callout{border:1px solid var(--brand-line);background:var(--danger-bg);color:var(--danger-text);border-radius:9px;padding:11px 14px;font-size:12.5px;line-height:1.6;margin-bottom:14px}
.feed{display:flex;flex-direction:column;max-height:390px;overflow-y:auto;padding:4px 18px 10px}
.feed-row{padding:10px 0;border-bottom:1px dashed var(--border);display:flex;flex-direction:column;gap:5px}
.feed-row:last-child{border-bottom:0}
.feed-head{display:flex;align-items:center;gap:8px;font-size:11.5px;color:var(--muted);flex-wrap:wrap}
.feed-body{font-size:12.5px;color:var(--text);line-height:1.55;overflow-wrap:anywhere}
.mini-list{display:flex;flex-direction:column;padding:4px 0}
.mini-row{display:flex;align-items:center;gap:10px;padding:10px 18px;border-bottom:1px solid var(--border);cursor:pointer;transition:background .12s}
.mini-row:last-child{border-bottom:0}
.mini-row:hover{background:var(--hover-soft)}
.mini-main{flex:1;min-width:0}
.mini-title{font-size:12.5px;font-weight:550;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.mini-sub{font-size:11.5px;color:var(--muted);margin-top:3px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-family:'JetBrains Mono',Consolas,monospace}
.legend{display:flex;align-items:center;gap:12px;flex-wrap:wrap;font-size:11.5px;color:var(--muted)}
.legend span{display:inline-flex;align-items:center;gap:5px}
.legend i{width:8px;height:8px;border-radius:50%;display:inline-block}
.canvas-wrap{padding:14px 16px}
canvas.graph-canvas{display:block;width:100%;height:auto;background:var(--code-bg);border:1px solid var(--border);border-radius:10px}
.skill-item{background:var(--surface);border:1px solid var(--border);border-radius:11px;padding:14px 15px;display:flex;flex-direction:column;gap:8px;transition:border-color .12s}
.skill-item:hover{border-color:var(--brand-line)}
.skill-top{display:flex;align-items:center;gap:8px}
.skill-ico{width:26px;height:26px;border-radius:7px;background:var(--brand-soft);color:var(--brand-text);display:inline-flex;align-items:center;justify-content:center}
.skill-name{font-weight:620;font-size:13px;overflow-wrap:anywhere}
.skill-desc{font-size:12px;color:var(--text-2);line-height:1.65;overflow-wrap:anywhere}
.skill-dir{font-size:11px;color:var(--muted);margin-top:auto;padding-top:4px}
.prov-card{background:var(--surface);border:1px solid var(--border);border-radius:12px;padding:16px;display:flex;flex-direction:column;gap:10px;min-width:0}
.prov-head{display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap}
.prov-name{font-size:14px;font-weight:680}
.role-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:6px 12px;padding-top:8px;border-top:1px dashed var(--border)}
.role-cell{display:flex;flex-direction:column;gap:2px;min-width:0}
.role-cell span{font-size:10.5px;color:var(--muted);font-family:'JetBrains Mono',Consolas,monospace}
.role-cell b{font-size:11.5px;font-weight:500;color:var(--text);font-family:'JetBrains Mono',Consolas,monospace;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.form-grid{display:grid;grid-template-columns:1.1fr 1.3fr 1.4fr auto;gap:12px;align-items:end;padding:16px 18px}
.form-field{display:flex;flex-direction:column;gap:6px;min-width:0}
.form-field label{font-size:12px;font-weight:600;color:var(--text-2)}
.form-field .inp{width:100%;font-family:'JetBrains Mono',Consolas,monospace;font-size:12px}
.form-field .inp::placeholder{font-family:'Inter','Segoe UI','PingFang SC',sans-serif}
.inp-area{width:100%;min-height:220px;background:var(--surface);border:1px solid var(--border-strong);color:var(--text);border-radius:8px;padding:10px 11px;font-size:12px;line-height:1.6;font-family:'JetBrains Mono','Cascadia Code',Consolas,monospace;outline:none;resize:vertical}
.inp-area:focus{border-color:var(--brand);box-shadow:0 0 0 3px var(--brand-soft)}
.wl-row{display:flex;align-items:flex-start;gap:10px;padding:9px 0;border-bottom:1px dashed var(--border)}
.wl-row:last-child{border-bottom:0}
.wl-label{width:56px;flex:0 0 56px;color:var(--muted);font-size:12px;padding-top:3px}
.wl-chips{display:flex;flex-wrap:wrap;gap:6px;flex:1}
.wl-chip{display:inline-flex;align-items:center;gap:5px}
.wl-x{border:0;background:transparent;color:var(--muted);cursor:pointer;font-size:14px;line-height:1;padding:0 2px}
.wl-x:hover{color:var(--danger-text)}
.form-actions{display:flex;gap:8px}
.hint-text{font-size:12px;color:var(--muted);line-height:1.65;padding:10px 18px 0}
.chat-shell{display:grid;grid-template-columns:290px minmax(0,1fr);background:var(--surface);border:1px solid var(--border);border-radius:12px;overflow:hidden;height:calc(100vh - 168px);min-height:500px}
.chat-side{border-right:1px solid var(--border);display:flex;flex-direction:column;min-height:0;background:var(--frame)}
.chat-side-head{padding:12px 14px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12.5px;font-weight:620}
.qa-list{flex:1;overflow-y:auto;padding:8px}
.qa-item{padding:10px 11px;border-radius:8px;cursor:pointer;margin-bottom:4px;border:1px solid transparent}
.qa-item:hover{background:var(--surface-2)}
.qa-item.active{background:var(--brand-soft);border-color:var(--brand-line)}
.qa-q{font-size:12.5px;font-weight:550;color:var(--text);display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden;line-height:1.45}
.qa-meta{font-size:11px;color:var(--muted);margin-top:5px;font-family:'JetBrains Mono',Consolas,monospace}
.chat-main{display:flex;flex-direction:column;min-height:0;min-width:0}
.chat-thread{flex:1;overflow-y:auto;padding:22px 24px;display:flex;flex-direction:column;gap:14px}
.q-block{align-self:flex-end;max-width:78%;background:var(--brand-soft);border:1px solid var(--brand-line);color:var(--text);border-radius:12px 12px 3px 12px;padding:10px 14px;font-size:13px;line-height:1.65;white-space:pre-wrap;overflow-wrap:anywhere}
.a-block{align-self:flex-start;max-width:92%;width:fit-content;background:var(--surface-2);border:1px solid var(--border);border-radius:12px 12px 12px 3px;padding:12px 15px;font-size:13px;line-height:1.75;white-space:pre-wrap;overflow-wrap:anywhere;color:var(--text)}
.a-meta{font-size:11px;color:var(--muted);margin-bottom:6px;font-family:'JetBrains Mono',Consolas,monospace}
.chat-empty{margin:auto;text-align:center;max-width:360px;padding:20px;color:var(--muted)}
.chat-empty-ico{width:52px;height:52px;border-radius:16px;background:var(--brand-soft);border:1px solid var(--brand-line);color:var(--brand);display:inline-flex;align-items:center;justify-content:center;margin-bottom:14px}
.chat-empty b{display:block;color:var(--text);font-size:14px;margin-bottom:6px}
.chat-empty p{margin:0;font-size:12.5px;line-height:1.7}
.composer{border-top:1px solid var(--border);padding:14px 18px;background:var(--surface)}
.composer-row{display:flex;gap:10px;align-items:center}
.composer-row .inp{flex:1;height:38px}
.composer-hint{font-size:11px;color:var(--muted);margin-top:7px}
.backdrop{position:fixed;inset:0;background:var(--backdrop);z-index:60;animation:fadeIn .14s ease}
@keyframes fadeIn{from{opacity:0}to{opacity:1}}
.drawer{position:fixed;top:10px;right:10px;bottom:10px;width:min(700px,calc(100vw - 20px));background:var(--popover);border:1px solid var(--border-strong);border-radius:14px;box-shadow:var(--shadow-pop);z-index:61;display:flex;flex-direction:column;overflow:hidden;animation:slideIn .16s ease}
@keyframes slideIn{from{opacity:.4;transform:translateX(16px)}to{opacity:1;transform:none}}
.drawer-head{display:flex;align-items:flex-start;justify-content:space-between;gap:14px;padding:18px 22px;border-bottom:1px solid var(--border)}
.drawer-titles{min-width:0}
.drawer-title{font-size:16px;font-weight:680;overflow-wrap:anywhere}
.drawer-sub{font-size:12px;color:var(--muted);margin-top:5px;font-family:'JetBrains Mono',Consolas,monospace;overflow-wrap:anywhere}
.drawer-body{flex:1;overflow-y:auto;padding:20px 22px 28px}
.sec-h{font-size:12px;font-weight:650;color:var(--text-2);letter-spacing:.04em;margin:20px 0 8px;display:flex;align-items:center;justify-content:space-between;gap:8px}
.sec-h:first-child{margin-top:0}
.drawer-foot{display:flex;gap:10px;align-items:center;padding-top:20px;margin-top:20px;border-top:1px solid var(--border);flex-wrap:wrap}
.palette{position:fixed;top:13vh;left:50%;transform:translateX(-50%);width:min(580px,calc(100vw - 32px));background:var(--popover);border:1px solid var(--border-strong);border-radius:14px;box-shadow:var(--shadow-pop);z-index:61;overflow:hidden;animation:popIn .14s ease}
@keyframes popIn{from{opacity:0;transform:translate(-50%,-6px)}to{opacity:1;transform:translate(-50%,0)}}
.palette-input{display:flex;align-items:center;gap:10px;padding:14px 16px;border-bottom:1px solid var(--border)}
.palette-input svg{color:var(--muted)}
.palette-input input{flex:1;background:transparent;border:0;outline:none;color:var(--text);font-size:14px;min-width:0}
.palette-list{max-height:360px;overflow-y:auto;padding:8px}
.p-group{font-size:11px;font-weight:600;color:var(--muted);padding:8px 10px 4px}
.p-item{display:flex;align-items:center;gap:10px;width:100%;padding:9px 10px;border-radius:8px;border:0;background:transparent;color:var(--text);font-size:13px;text-align:left;cursor:pointer}
.p-item svg{color:var(--muted)}
.p-item.sel{background:var(--brand-soft);color:var(--brand-text)}
.p-item.sel svg{color:var(--brand)}
.p-hint{margin-left:auto;font-size:11.5px;color:var(--muted);max-width:45%;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.p-empty{padding:28px;text-align:center;color:var(--muted);font-size:12.5px}
.cf-modal{position:fixed;top:50%;left:50%;transform:translate(-50%,-50%);width:min(420px,calc(100vw - 32px));background:var(--popover);border:1px solid var(--border-strong);border-radius:14px;box-shadow:var(--shadow-pop);z-index:61;padding:22px;animation:popIn .14s ease}
.cf-title{font-size:15px;font-weight:680;margin-bottom:10px}
.cf-text{font-size:13px;color:var(--text-2);line-height:1.7;margin-bottom:22px}
.cf-actions{display:flex;justify-content:flex-end;gap:8px}
#toast{position:fixed;bottom:22px;right:22px;z-index:80;background:var(--popover);border:1px solid var(--border-strong);border-left:3px solid var(--ok);color:var(--text);padding:11px 16px;border-radius:10px;font-size:12.5px;display:none;box-shadow:var(--shadow-pop);max-width:min(440px,calc(100vw - 44px));line-height:1.55;overflow-wrap:anywhere}
#toast.err{border-left-color:var(--danger)}
#toast.info{border-left-color:var(--info)}
.sk{background:var(--sk);border-radius:8px;animation:skp 1.3s ease-in-out infinite}
@keyframes skp{0%,100%{opacity:.6}50%{opacity:1}}
.sk-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(185px,1fr));gap:12px;margin-bottom:14px}
@media (max-width:1280px){.grid-main{grid-template-columns:1fr}.grid2,.grid2.eq{grid-template-columns:1fr}.grid3{grid-template-columns:repeat(2,minmax(0,1fr))}.form-grid{grid-template-columns:1fr 1fr}}
@media (max-width:960px){
  .sidebar{position:fixed;left:0;top:0;bottom:0;z-index:55;background:var(--canvas);border-right:1px solid var(--border-strong);transform:translateX(-105%);transition:transform .18s ease;width:236px;flex-basis:236px}
  body.side-open .sidebar{transform:none}
  body.side-open .side-backdrop{display:block;position:fixed;inset:0;background:var(--backdrop);z-index:54}
  body.side-mini .sidebar{width:236px}
  body.side-mini .brand-word,body.side-mini .nav-label,body.side-mini .motto-box,body.side-mini .op-meta{display:block}
  body.side-mini nav button{justify-content:flex-start;padding:0 10px}
  body.side-mini nav button span{display:block}
  .viewport{margin:8px;width:calc(100% - 16px)}
  .content{padding:18px 16px 26px}
  #steerInput,#steerInput:focus{width:150px}
  .chat-shell{grid-template-columns:1fr;height:auto;min-height:0}
  .chat-side{max-height:220px;border-right:0;border-bottom:1px solid var(--border)}
  .chat-thread{min-height:320px}
  .form-grid{grid-template-columns:1fr}
  .grid3{grid-template-columns:1fr}
}
@media (max-width:600px){
  .grid3{grid-template-columns:1fr}.page-sub{margin-left:0}
  .topbar{gap:8px;padding:8px 10px}.palette-btn{min-width:0;flex:1}.palette-btn kbd{display:none}
  .eng-pick{width:100%}.eng-pick .sel-wrap{flex:1}.eng-pick select{width:100%;max-width:none}
  .top-actions{width:100%;margin-left:0;flex-wrap:nowrap}.top-actions .sel-wrap{max-width:100%}
  #steerInput,#steerInput:focus{flex:1;min-width:64px;width:auto}
  .top-actions .btn-brand{padding:0 10px}
  .q-block{max-width:92%}.a-block{max-width:100%}
}
@media (max-width:380px){
  #enginePill #enginePillText{display:none}
  #enginePill{padding:0 8px}
  .top-actions .btn-brand{padding:0 8px}
}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style></head><body>
<div class="app">
  <div class="side-backdrop" id="sideBackdrop"></div>
  <aside class="sidebar" id="sidebar">
    <div class="brand">
      <div class="brand-row">
        <svg class="brand-mark" viewBox="0 0 32 32" fill="none" aria-hidden="true">
          <path d="M10 3H5a2 2 0 0 0-2 2v5M22 3h5a2 2 0 0 1 2 2v5M3 22v5a2 2 0 0 0 2 2h5M29 22v5a2 2 0 0 1-2 2h-5" stroke="#e5484d" stroke-width="2" stroke-linecap="round"/>
          <path d="M21.2 11.2A7 7 0 1 0 21.2 20.8" stroke="currentColor" stroke-width="2.7" stroke-linecap="round"/>
          <rect x="22.6" y="14.6" width="2.8" height="2.8" rx="0.5" fill="#e5484d"/>
        </svg>
        <div class="brand-word"><b>CAMTY</b><span>红队交战工作台</span></div>
      </div>
    </div>
    <div class="nav-scroll">
      <div class="nav-group">
        <div class="nav-label">功能</div>
        <nav id="nav">
          <button data-tab="dash" class="active" title="仪表盘"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg><span>仪表盘</span></button>
          <button data-tab="chat" title="对话"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M20 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h13a2 2 0 0 1 2 2z"/><path d="M8 8h8M8 11.5h5"/></svg><span>对话</span></button>
          <button data-tab="tasks" title="任务"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M10 6h10M10 12h10M10 18h10"/><path d="M3.5 6l1.5 1.5L8 4.5M3.5 12l1.5 1.5L8 10.5M3.5 18l1.5 1.5L8 16.5"/></svg><span>任务</span><em class="nav-badge" id="navTaskBadge" style="display:none"></em></button>
          <button data-tab="findings" title="发现"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 21V4"/><path d="M5 4h13l-2.5 4.5L18 13H5"/></svg><span>发现</span><em class="nav-badge" id="navFindBadge" style="display:none"></em></button>
          <button data-tab="traffic" title="流量"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 8h16l-3.5-3.5M20 16H4l3.5 3.5"/></svg><span>流量</span></button>
          <button data-tab="commands" title="工具执行"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M7 9l3 3-3 3M13 15h4"/></svg><span>工具执行</span></button>
          <button data-tab="assets" title="资产"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 4.5v9L12 21l-8-4.5v-9z"/><path d="M12 12l8-4.5M12 12v9M12 12L4 7.5"/></svg><span>资产</span></button>
          <button data-tab="graph" title="探索图"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="5.5" cy="6" r="2.5"/><circle cx="18.5" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M7.8 7.5l3 8M16.2 7.5l-3 8M8 6h8"/></svg><span>探索图</span></button>
          <button data-tab="blackboard" title="黑板"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="3.5" y="4" width="17" height="13" rx="2"/><path d="M8 21l2.5-4M16 21l-2.5-4M7.5 8.5h9M7.5 12h5"/></svg><span>黑板</span></button>
          <button data-tab="workchat" title="自由对话"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 11.5a8.5 8.5 0 0 1-12.3 7.6L3 21l1.9-5.7A8.5 8.5 0 1 1 21 11.5z"/><path d="M8 10h8M8 13.5h5"/></svg><span>自由对话</span></button>
          <button data-tab="workspace" title="工作空间"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/></svg><span>工作空间</span></button>
          <button data-tab="sync" title="资产同步"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M21 12a9 9 0 0 1-9 9H4l2-3.5A9 9 0 1 1 21 12z"/><path d="M8 12l3 3 5-6"/></svg><span>资产同步</span></button>
          <button data-tab="llmrec" title="LLM 录制"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="2.5"/><path d="M12 3v3M12 18v3M3 12h3M18 12h3"/></svg><span>LLM 录制</span></button>
        </nav>
      </div>
      <div class="nav-group">
        <div class="nav-label">系统</div>
        <nav id="nav-sys">
          <button data-tab="llm" title="LLM"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2.5"/><rect x="9.5" y="9.5" width="5" height="5" rx="1"/><path d="M9 3v3M15 3v3M9 18v3M15 18v3M3 9h3M3 15h3M18 9h3M18 15h3"/></svg><span>LLM</span></button>
          <button data-tab="agents" title="Agent"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="4" y="7" width="16" height="12" rx="2"/><path d="M12 3v4M9 12h.01M15 12h.01M9 16h6"/></svg><span>Agent</span></button>
          <button data-tab="mcp" title="MCP"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M9 3v6a3 3 0 0 1-3 3H3M15 21v-6a3 3 0 0 1 3-3h3"/><circle cx="12" cy="12" r="2.5"/></svg><span>MCP</span></button>
          <button data-tab="skills" title="Skill"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l9 5-9 5-9-5z"/><path d="M3 12.5l9 5 9-5M3 16.5l9 5 9-5"/></svg><span>Skill</span></button>
          <button data-tab="tools" title="工具"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14.7 6.3a4.2 4.2 0 0 0-5.4 5.4L4 17l3 3 5.3-5.3a4.2 4.2 0 0 0 5.4-5.4l-2.5 2.5-2.2-.5-.5-2.2z"/></svg><span>工具</span></button>
          <button data-tab="notify" title="通知推送"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M18 9a6 6 0 0 0-12 0c0 6-2.5 7.5-2.5 7.5h17S18 15 18 9z"/><path d="M10 20a2.2 2.2 0 0 0 4 0"/></svg><span>通知推送</span></button>
          <button data-tab="rules" title="拦截规则"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 3l8 3v5.5c0 5-3.4 8.4-8 9.5-4.6-1.1-8-4.5-8-9.5V6z"/><path d="M9 12l2 2 4-4"/></svg><span>拦截规则</span></button>
          <button data-tab="approvals" title="审批记录"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="5" y="4.5" width="14" height="17" rx="2"/><path d="M9 4.5V3h6v1.5M9 13l2 2 4-4"/></svg><span>审批记录</span></button>
          <button data-tab="logs" title="日志"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4M9 12h6M9 16h4"/></svg><span>日志</span></button>
          <button data-tab="config" title="系统配置"><svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M4 7h8M16 7h4M4 17h4M12 17h8"/><circle cx="14" cy="7" r="2"/><circle cx="10" cy="17" r="2"/></svg><span>系统配置</span></button>
        </nav>
      </div>
    </div>
    <div class="side-foot">
      <div class="motto-box"><b>范围即法律</b><span>打点有痕 · 越界必拦</span></div>
      <div class="op-row">
        <span class="avatar">C</span>
        <div class="op-meta"><b>operator</b><span id="sideVer">Camty Console</span></div>
        <button class="icon-btn" id="logoutBtn" title="退出登录" aria-label="退出登录"><svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M14 8V5a1.5 1.5 0 0 0-1.5-1.5h-7A1.5 1.5 0 0 0 4 5v14a1.5 1.5 0 0 0 1.5 1.5h7A1.5 1.5 0 0 0 14 18v-3"/><path d="M10 12h11M18 9l3 3-3 3"/></svg></button>
      </div>
    </div>
  </aside>
  <div class="viewport">
    <header class="topbar">
      <button class="icon-btn" id="collapseBtn" title="折叠/展开侧栏" aria-label="折叠或展开侧栏"><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" aria-hidden="true"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M9 4v16"/></svg></button>
      <span class="tb-div"></span>
      <button class="palette-btn" id="paletteBtn" title="命令面板 (Ctrl+K)"><svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg><span class="p-text">搜索页面、交战…</span><kbd id="paletteKbd">Ctrl K</kbd></button>
      <div class="eng-pick"><span class="lbl">交战</span><span class="sel-wrap"><select id="engSel" class="inp" style="max-width:270px"></select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></span></div>
      <div class="top-actions">
        <span class="engine-pill" id="enginePill"><span class="dot"></span><span id="enginePillText">引擎 idle</span></span>
        <input id="steerInput" class="inp" placeholder="转向指令（Enter 注入）…" title="跑动中转向指令（人在环路），Enter 注入">
        <button class="btn btn-brand" id="engineBtn"><svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><path d="M7 4.5l12 7.5-12 7.5z"/></svg><span>启动引擎</span></button>
        <button class="icon-btn" id="engineStopBtn" title="停止引擎" aria-label="停止引擎" style="display:none"><svg width="15" height="15" viewBox="0 0 24 24" fill="currentColor" aria-hidden="true"><rect x="6" y="6" width="12" height="12" rx="2"/></svg></button>
        <button class="icon-btn" id="themeBtn" title="切换深浅色主题" aria-label="切换深浅色主题"></button>
      </div>
    </header>
    <main id="main" class="content"></main>
  </div>
</div>
<div id="toast" role="status" aria-live="polite"></div>
<div id="overlayRoot"></div>
<script>
let eng = '';
let engList = [];
let evtSource = null;
let fdgTimer = null;
let retestTimer = null;
let toastTimer = null;
let renderSeq = 0;
let lastRenderedTab = '';
let liveMap = {};
let lastFindings = [];
let lastTraffic = [];
let lastActivity = [];
let lastQA = [];
let qaSel = -1;
let graphView = 'nodes';
let graphCache = {nodes: [], edges: []};
let lastFindingsCount = 0;
let lastActiveTasks = 0;
let sseEng = '';
let lastLlmProviders = [];
let lastLlmKinds = [];
let lastSkills = [];
const tstate = {};
const tcfg = {};

const $ = s => document.querySelector(s);
function esc(v){
  return String(v == null ? '' : v).replace(/[&<>"']/g,
    c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

const SVG = {
  refresh: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M20 11a8 8 0 1 0-2.3 5.7M20 5v6h-6"/></svg>',
  report: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M14 3h5l3 3v14a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1z" transform="translate(-1)"/><path d="M9 12h6M9 16h4"/></svg>',
  search: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>',
  close: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  copy: '<svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><rect x="9" y="9" width="12" height="12" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
  arrow: '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
  send: '<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M21 3L10 14M21 3l-7 18-4-7-7-4z"/></svg>',
  chevR: '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M9 6l6 6-6 6"/></svg>',
  play: '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path d="M7 4.5l12 7.5-12 7.5z"/></svg>',
  sun: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>',
  moon: '<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z"/></svg>'
};
const TAB_META = {
  dash: ['仪表盘', '交战全局态势、实时活动与关键指标总览'],
  chat: ['对话', '侧问快照问答：只读提问，不干扰运行中的引擎'],
  tasks: ['任务', 'Planner 拆解的执行步骤、状态与依赖关系'],
  findings: ['发现', '证据台账、血缘派生关系与漏洞复测'],
  traffic: ['流量', '代理录制的 HTTP 请求与响应回放（点击行查看报文）'],
  commands: ['工具执行', 'Worker 工具调用时间线（点击行查看完整参数与返回）'],
  assets: ['资产', '资产关系拓扑与测试覆盖进度'],
  graph: ['探索图', '探索意图、节点与血缘边的关系网络'],
  blackboard: ['黑板', '跨唤醒、跨 Worker 的持久观察，Planner/Worker 下一轮继承'],
  workchat: ['自由对话', '多会话对话助手：基于当前交战态势快照讨论思路与排查问题'],
  workspace: ['工作空间', '浏览、编辑、上传、下载与删除工作区文件'],
  sync: ['资产同步', '从 ScopeSentry 测绘平台同步资产入资产图'],
  llmrec: ['LLM 录制', '模型调用录制：请求 / 响应 / 耗时 / Token 用量，可回放查看'],
  llm: ['LLM', '模型 Provider、角色路由与 Token 用量统计'],
  agents: ['Agent', '内置与自定义 Agent：提示词覆盖、版本、触发器与资源可见性'],
  mcp: ['MCP', 'MCP 服务器管理：HTTP / stdio 传输、工具发现与刷新'],
  skills: ['Skill', '内置与扩展技能库（SKILL.md 能力索引）'],
  tools: ['工具', '适配器与底层可执行程序的就绪状态'],
  notify: ['通知推送', 'Webhook 推送渠道（平台渠道 + 交战 YAML）与投递记录'],
  rules: ['拦截规则', '工具执行前的安全护栏：内置/扩展拦截规则、资产拦截与参数级预授权'],
  approvals: ['审批记录', '被护栏规则或拦截策略拒绝的工具调用（审计 ok=false）'],
  logs: ['日志', '防篡改审计链最近记录（含哈希校验值）'],
  config: ['系统配置', '面板运行参数、目录路径与快捷键（只读视图）']
};

function engURL(p){ return '/api/engagements/' + encodeURIComponent(eng) + p; }
function logout(){
  sessionStorage.removeItem('camty_token');
  location.replace('/login');
}
async function api(path, opts){
  opts = opts || {};
  opts.headers = Object.assign({}, opts.headers || {});
  const token = sessionStorage.getItem('camty_token') || '';
  if (token) opts.headers['Authorization'] = 'Bearer ' + token;
  const r = await fetch(path, opts);
  if (r.status === 401){ logout(); throw new Error('unauthorized'); }
  let data = null;
  try { data = await r.json(); } catch(e) { data = null; }
  if (!r.ok){
    throw new Error((data && data.detail) ? String(data.detail) : ('HTTP ' + r.status));
  }
  return data;
}
function postJSON(path, body){
  return api(path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body)});
}
function enterKey(ev){
  return ev.key === 'Enter' && !ev.isComposing && ev.keyCode !== 229;
}
function toast(msg, kind){
  const box = $('#toast'); if (!box) return;
  box.textContent = msg; box.className = kind || ''; box.style.display = 'block';
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { box.style.display = 'none'; }, 3200);
}
function copyText(t){
  if (!t) return;
  const done = () => toast('已复制：' + (t.length > 48 ? t.slice(0, 48) + '…' : t), 'ok');
  if (navigator.clipboard && navigator.clipboard.writeText){
    navigator.clipboard.writeText(t).then(done).catch(() => fallbackCopy(t, done));
  } else fallbackCopy(t, done);
}
function fallbackCopy(t, done){
  const ta = document.createElement('textarea');
  ta.value = t; ta.style.position = 'fixed'; ta.style.opacity = '0';
  document.body.appendChild(ta); ta.select();
  try { document.execCommand('copy'); done(); } catch(e) { toast('复制失败，请手动选择复制', 'err'); }
  document.body.removeChild(ta);
}
function fmtNum(n){ return Number(n || 0).toLocaleString('en-US'); }
function fmtTok(n){
  const v = Number(n || 0);
  if (v >= 1000000) return (v / 1000000).toFixed(2).replace(/\.?0+$/, '') + 'M';
  if (v >= 1000) return (v / 1000).toFixed(1).replace(/\.0$/, '') + 'k';
  return String(v);
}
function pretty(s){
  const raw = String(s == null ? '' : s);
  try { return JSON.stringify(JSON.parse(raw), null, 2); } catch(e) { return raw || '（空）'; }
}
const SEV_MAP = {critical:'sev-critical', high:'sev-high', medium:'sev-medium', low:'sev-low', info:'sev-info'};
function sev(s){
  const key = String(s || 'info').toLowerCase();
  const cls = Object.hasOwn(SEV_MAP, key) ? SEV_MAP[key] : 'sev-info';
  return '<span class="sev ' + cls + '"><i></i>' + esc(s || 'info') + '</span>';
}
function statusPill(text, kind){
  const k = kind || 'idle';
  return '<span class="status st-' + esc(k) + '"><span class="dot"></span>' + esc(text) + '</span>';
}
function stKind(s){
  const v = String(s || '').toLowerCase();
  if (v === 'done' || v === 'completed' || v === 'success' || v === 'ok' || v === 'fixed' || v === 'succeeded') return 'ok';
  if (v === 'running' || v === 'in_progress' || v === 'active' || v === 'doing' || v === 'started') return 'run';
  if (v === 'error' || v === 'failed' || v === 'fail' || v === 'blocked') return 'err';
  if (v === 'pending' || v === 'paused' || v === 'stopped' || v === 'queued' || v === 'todo') return 'warn';
  return 'idle';
}
function methodTag(m){
  const v = String(m || '').toUpperCase();
  const map = {GET:'m-get', POST:'m-post', PUT:'m-put', DELETE:'m-del', PATCH:'m-patch'};
  const cls = Object.hasOwn(map, v) ? map[v] : 'm-other';
  return '<span class="mono ' + cls + '">' + esc(v || '-') + '</span>';
}
function statusCodeHtml(c){
  const n = Number(c);
  const cls = n >= 500 ? 'sc-5' : n >= 400 ? 'sc-4' : n >= 300 ? 'sc-3' : n >= 200 ? 'sc-2' : '';
  return '<span class="mono num ' + cls + '">' + esc(c == null ? '-' : c) + '</span>';
}
function copyIconBtn(val){
  return '<button class="icon-btn" style="width:26px;height:26px" data-copy="' + esc(val) + '" title="复制完整值" aria-label="复制">' + SVG.copy + '</button>';
}
function emptyRow(cols, msg, sub){
  return '<tr class="empty-tr"><td colspan="' + esc(cols) + '"><div class="empty">' + esc(msg) +
    (sub ? '<small>' + esc(sub) + '</small>' : '') + '</div></td></tr>';
}
function pageHead(tab, extraActions, titleOverride, subOverride){
  const meta = TAB_META[tab] || [tab, ''];
  return '<div class="page-head"><div><h1 class="page-title"><span class="title-ico">' + titleIcon(tab) + '</span>' +
    esc(titleOverride || meta[0]) + '</h1><p class="page-sub">' + esc(subOverride || meta[1]) + '</p></div>' +
    '<div class="page-actions">' + (extraActions || '') + '</div></div>';
}
function titleIcon(tab){
  const btn = document.querySelector('nav button[data-tab="' + tab + '"] svg');
  return btn ? btn.outerHTML.replace('width="16" height="16"', 'width="18" height="18"') : '';
}
function searchBox(key, ph){
  return '<div class="search-box">' + SVG.search + '<input class="inp" type="search" data-tk="' + esc(key) + '" data-tp="q" placeholder="' + esc(ph || '搜索…') + '" aria-label="搜索"></div>';
}
function selectFilter(key, prop, optsHtml){
  return '<span class="sel-wrap"><select class="inp" data-tk="' + esc(key) + '" data-tp="' + esc(prop) + '">' + optsHtml + '</select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg></span>';
}

/* 通用客户端筛选分页表：仅重绘表格容器，工具条输入框不失焦 */
function tGet(k, size){
  if (!tstate[k]) tstate[k] = {q:'', f:'', sev:'', kind:'', page:1, size: size || 20};
  return tstate[k];
}
function setupT(k, cfg){
  tGet(k, cfg.size || 20);
  if (cfg.keepSize && tstate[k].size !== cfg.size) tstate[k].size = cfg.size;
  tcfg[k] = cfg;
  drawT(k);
  syncToolbar(k);
}
function syncToolbar(k){
  const st = tstate[k]; if (!st) return;
  document.querySelectorAll('[data-tk="' + k + '"]').forEach(el => {
    const p = el.dataset.tp || 'q';
    if (el.type === 'search' || el.tagName === 'INPUT') el.value = st[p] == null ? '' : st[p];
    else if (el.tagName === 'SELECT') el.value = st[p] == null ? '' : String(st[p]);
  });
}
function drawT(k){
  const box = document.getElementById('tbox-' + k); if (!box) return;
  const c = tcfg[k]; if (!c) return;
  const st = tstate[k];
  const all = c.items || [];
  const list = all.filter(it => c.filter ? c.filter(it, st) : true);
  const size = Number(st.size) || 20;
  const pages = Math.max(1, Math.ceil(list.length / size));
  if (st.page > pages) st.page = pages;
  if (st.page < 1) st.page = 1;
  const start = (st.page - 1) * size;
  const slice = list.slice(start, start + size);
  const rows = slice.map(c.row).join('');
  const body = rows || emptyRow(c.cols || 6, c.empty || '（暂无数据）', c.emptySub || '');
  const from = list.length ? start + 1 : 0;
  const to = Math.min(start + size, list.length);
  const colgroup = c.colgroup ? '<colgroup>' + c.colgroup + '</colgroup>' : '';
  let html = '<div class="tbl-wrap"><table class="tbl">' + colgroup + '<thead>' + c.head + '</thead><tbody>' + body + '</tbody></table></div>';
  html += '<div class="tbl-foot"><div class="tf-left">' + esc(from === 0 ? ('0 / 共 ' + list.length + ' 条') : (from + '–' + to + ' / 共 ' + list.length + ' 条')) +
    (list.length !== all.length ? esc('（筛选自 ' + all.length + '）') : '') + '</div><div class="tf-right">' +
    '<select class="inp inp-xs" data-tk="' + esc(k) + '" data-tp="size" aria-label="每页条数">';
  (c.sizes || [20, 50, 100]).forEach(n => {
    html += '<option value="' + n + '"' + (n === size ? ' selected' : '') + '>' + n + ' 条/页</option>';
  });
  html += '</select><button class="btn btn-ghost btn-sm" data-pgk="' + esc(k) + '" data-pg="prev"' + (st.page <= 1 ? ' disabled' : '') + '>上一页</button>' +
    '<span class="pg-info">' + esc(st.page + ' / ' + pages) + '</span>' +
    '<button class="btn btn-ghost btn-sm" data-pgk="' + esc(k) + '" data-pg="next"' + (st.page >= pages ? ' disabled' : '') + '>下一页</button></div></div>';
  box.innerHTML = html;
}
function qMatch(q, fields){
  if (!q) return true;
  const needle = String(q).toLowerCase();
  return fields.some(f => String(f == null ? '' : f).toLowerCase().indexOf(needle) !== -1);
}

/* 抽屉 / 弹窗 / 确认框 */
function closeOverlay(){
  document.getElementById('overlayRoot').innerHTML = '';
}
function openDrawer(title, sub, bodyHtml){
  const root = document.getElementById('overlayRoot');
  root.innerHTML = '<div class="backdrop" data-act="close-modal"></div>' +
    '<aside class="drawer" role="dialog" aria-modal="true">' +
    '<div class="drawer-head"><div class="drawer-titles"><div class="drawer-title">' + esc(title) + '</div>' +
    (sub ? '<div class="drawer-sub">' + esc(sub) + '</div>' : '') + '</div>' +
    '<button class="icon-btn" data-act="close-modal" title="关闭 (Esc)" aria-label="关闭">' + SVG.close + '</button></div>' +
    '<div class="drawer-body" id="drawerBody"></div></aside>';
  document.getElementById('drawerBody').innerHTML = bodyHtml;
}
function confirmBox(title, text, okLabel){
  return new Promise(resolve => {
    const root = document.getElementById('overlayRoot');
    root.innerHTML = '<div class="backdrop"></div><div class="cf-modal" role="dialog" aria-modal="true">' +
      '<div class="cf-title">' + esc(title) + '</div><div class="cf-text">' + esc(text) + '</div>' +
      '<div class="cf-actions"><button class="btn btn-ghost" id="cfCancel">取消</button>' +
      '<button class="btn btn-brand" id="cfOk">' + esc(okLabel || '确认') + '</button></div></div>';
    document.getElementById('cfCancel').onclick = () => { closeOverlay(); resolve(false); };
    document.getElementById('cfOk').onclick = () => { closeOverlay(); resolve(true); };
    document.getElementById('cfCancel').focus();
  });
}
"""
PAGE += r"""
const ENG_TABS = {dash:1, chat:1, tasks:1, findings:1, traffic:1, commands:1, assets:1, graph:1, blackboard:1, rules:1, approvals:1, logs:1};

function activeTab(){
  const b = document.querySelector('nav button.active');
  return b ? b.dataset.tab : 'dash';
}
function stopTimers(){
  if (fdgTimer){ cancelAnimationFrame(fdgTimer); fdgTimer = null; }
  if (retestTimer){ clearTimeout(retestTimer); retestTimer = null; }
}
function switchTab(tab){
  if (!TAB_META[tab]) return;
  document.querySelectorAll('nav button').forEach(x => x.classList.toggle('active', x.dataset.tab === tab));
  document.body.classList.remove('side-open');
  render();
}
function setEnginePill(state){
  const pill = $('#enginePill'); if (!pill) return;
  pill.classList.remove('running', 'error');
  if (state === 'running') pill.classList.add('running');
  if (state === 'error') pill.classList.add('error');
  const t = $('#enginePillText'); if (t) t.textContent = '引擎 ' + (state || 'idle');
  const sb = $('#engineStopBtn');
  if (sb) sb.style.display = state === 'running' ? '' : 'none';
}
function renderSkeleton(tab){
  $('#main').innerHTML = '<div class="page-wrap">' + pageHead(tab) +
    '<div class="sk-grid">' + '<div class="sk" style="height:104px"></div>'.repeat(4) + '</div>' +
    '<div class="sk" style="height:340px"></div></div>';
}
function renderNoEng(tab){
  const main = $('#main');
  updateNavBadges(0, 0);
  if (!engList.length){
    main.innerHTML = '<div class="page-wrap">' + pageHead(tab) +
      '<div class="panel"><div class="empty">当前没有可用的交战配置<small>请在 engagements/ 目录下添加交战 YAML 配置后刷新</small></div></div></div>';
    return;
  }
  const buttons = engList.map(e =>
    '<button class="btn btn-ghost" data-act="pick-eng" data-eng="' + esc(e.name) + '">' +
    esc(e.name) + (e.pack_title ? ' · ' + esc(e.pack_title) : '') + '</button>').join('');
  main.innerHTML = '<div class="page-wrap">' + pageHead(tab, '', TAB_META[tab][0], '尚未选择交战 · 从下方或顶栏选择一个交战开始') +
    '<div class="panel"><div class="panel-body" style="text-align:center;padding:44px 22px">' +
    '<div style="font-size:15px;font-weight:650;margin-bottom:8px">请选择一个交战</div>' +
    '<div class="muted" style="font-size:12.5px;margin-bottom:18px;line-height:1.7">首次打开默认不加载任何交战；选择后在本次会话内保持选中，可随时在顶栏切换。</div>' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap;justify-content:center">' + buttons + '</div>' +
    '</div></div></div>';
}
async function render(){
  const tab = activeTab();
  const seq = ++renderSeq;
  stopTimers();
  const main = $('#main');
  const sameTab = lastRenderedTab === tab;
  const prevScroll = main.scrollTop;
  lastRenderedTab = tab;
  document.title = (TAB_META[tab] ? TAB_META[tab][0] : '控制台') + ' · Camty';
  if (!eng && evtSource){ evtSource.close(); evtSource = null; sseEng = ''; }
  if (ENG_TABS[tab] && !eng){
    renderNoEng(tab);
    return;
  }
  renderSkeleton(tab);
  try {
    if (tab === 'dash') await vDash(seq);
    else if (tab === 'chat') await vChat(seq);
    else if (tab === 'tasks') await vTasks(seq);
    else if (tab === 'findings') await vFindings(seq);
    else if (tab === 'traffic') await vTraffic(seq);
    else if (tab === 'commands') await vCommands(seq);
    else if (tab === 'assets') await vAssets(seq);
    else if (tab === 'graph') await vGraph(seq);
    else if (tab === 'blackboard') await vBlackboard(seq);
    else if (tab === 'workchat') await vWorkChat(seq);
    else if (tab === 'workspace') await vWorkspace(seq);
    else if (tab === 'sync') await vSync(seq);
    else if (tab === 'llmrec') await vLlmRec(seq);
    else if (tab === 'llm') await vLlm(seq);
    else if (tab === 'agents') await vAgents(seq);
    else if (tab === 'mcp') await vMcp(seq);
    else if (tab === 'skills') await vSkills(seq);
    else if (tab === 'tools') await vTools(seq);
    else if (tab === 'notify') await vNotify(seq);
    else if (tab === 'rules') await vRules(seq);
    else if (tab === 'approvals') await vApprovals(seq);
    else if (tab === 'logs') await vLogs(seq);
    else if (tab === 'config') await vConfig(seq);
    subscribeEvents(tab);
    if (seq === renderSeq && sameTab) main.scrollTop = prevScroll;
  } catch (e) {
    if (seq !== renderSeq || String(e && e.message) === 'unauthorized') return;
    main.innerHTML = '<div class="page-wrap">' + pageHead(tab) +
      '<div class="panel"><div class="empty">数据加载失败：' + esc(e && e.message ? e.message : e) +
      '<div style="margin-top:12px"><button class="btn btn-ghost btn-sm" data-act="refresh">重新加载</button></div></div></div></div>';
  }
}
async function loadEngs(){
  const list = await api('/api/engagements');
  engList = (list || []).filter(e => e && !e.error);
  let opts = '<option value="">请选择交战…</option>';
  opts += (list || []).map(e => e.error
    ? `<option value="${esc(e.name)}" disabled title="${esc(e.error)}">${esc(e.name)} · 配置错误</option>`
    : `<option value="${esc(e.name)}">${esc(e.name)}</option>`).join('');
  $('#engSel').innerHTML = opts;
  const saved = sessionStorage.getItem('camty_eng') || '';
  const names = engList.map(e => e.name);
  eng = names.indexOf(saved) !== -1 ? saved : '';
  $('#engSel').value = eng;
  if (eng) sessionStorage.setItem('camty_eng', eng);
  else sessionStorage.removeItem('camty_eng');
}

/* 仪表盘 */
function updateNavBadges(fCount, activeTasks){
  if (typeof fCount === 'number') lastFindingsCount = fCount;
  if (typeof activeTasks === 'number') lastActiveTasks = activeTasks;
  const fb = $('#navFindBadge'), tb = $('#navTaskBadge');
  if (fb){ fb.style.display = lastFindingsCount > 0 ? '' : 'none'; fb.textContent = lastFindingsCount > 999 ? '999+' : String(lastFindingsCount); }
  if (tb){ tb.style.display = lastActiveTasks > 0 ? '' : 'none'; tb.textContent = String(lastActiveTasks); }
}
async function vDash(seq){
  const [d, usage] = await Promise.all([api(engURL('/dashboard')), api('/api/usage?limit=10')]);
  if (seq !== renderSeq) return;
  const findings = d.findings || [];
  const todos = d.todolist || [];
  const engState = (d.engine && d.engine.status) || 'idle';
  const retestSt = (d.retest && d.retest.status) || 'idle';
  setEnginePill(engState);
  lastFindings = findings;
  lastActivity = d.activity || [];
  liveMap = {};
  lastActivity.forEach(a => { liveMap[a.id] = a; });

  let nCrit = 0, nHigh = 0, nMed = 0, nLow = 0, nInfo = 0;
  findings.forEach(f => {
    const s = String(f.severity || 'info').toLowerCase();
    if (s === 'critical') nCrit++;
    else if (s === 'high') nHigh++;
    else if (s === 'medium') nMed++;
    else if (s === 'low') nLow++;
    else nInfo++;
  });
  const covObj = d.assets || {};
  const covTotal = Number(covObj.total || 0), covTested = Number(covObj.tested || 0);
  const covPct = covTotal ? Math.round(covTested * 100 / covTotal) : 0;
  const hostsN = Object.keys((d.traffic && d.traffic.hosts) || {}).length;
  const ut = (usage && usage.totals) || {};
  const tokAll = Number(ut.prompt_tokens || 0) + Number(ut.completion_tokens || 0);
  const activeTasks = todos.filter(t => ['running', 'in_progress', 'active', 'doing'].indexOf(String(t.status)) !== -1).length;
  const doneTasks = todos.filter(t => ['done', 'completed', 'success', 'ok'].indexOf(String(t.status)) !== -1).length;
  const blockTasks = todos.filter(t => ['blocked', 'error', 'failed'].indexOf(String(t.status)) !== -1).length;
  const pendTasks = Math.max(0, todos.length - activeTasks - doneTasks - blockTasks);
  updateNavBadges(findings.length, activeTasks);

  const curEng = engList.find(e => e.name === eng) || {};
  const packLabel = curEng.pack_title ? '当前交战包：' + curEng.pack_title : '交战全局态势';
  const head = pageHead('dash',
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>' +
    '<button class="btn btn-primary" data-act="report">' + SVG.report + '导出报告</button>',
    '仪表盘', packLabel + ' · 实时活动流与关键指标');

  let covBars = '';
  Object.entries(covObj.by_kind || {}).forEach(([k, v]) => {
    const t = Number(v.total || 0), done = Number(v.tested || 0);
    const p = t ? Math.round(done * 100 / t) : 0;
    covBars += '<div style="display:flex;align-items:center;gap:12px;padding:7px 0">' +
      '<span class="mono" style="width:96px;flex:0 0 96px;color:var(--text-2)">' + esc(k) + '</span>' +
      '<div class="bar" style="flex:1"><div class="bar-fill bf-ok" style="width:' + esc(p) + '%"></div></div>' +
      '<span class="mono dim num" style="width:64px;text-align:right">' + esc(done + '/' + t) + '</span></div>';
  });
  if (!covBars) covBars = '<div class="empty" style="padding:16px 0">（暂无资产覆盖数据）</div>';

  let findMini = findings.slice(0, 7).map(f =>
    '<div class="mini-row" data-act="finding" data-fid="' + esc(f.id) + '">' +
    '<div style="flex:0 0 auto">' + sev(f.severity) + '</div>' +
    '<div class="mini-main"><div class="mini-title" title="' + esc(f.detail) + '">' + esc(f.detail || f.kind || f.target) + '</div>' +
    '<div class="mini-sub">' + esc(f.target) + '</div></div>' +
    '<span class="muted">' + SVG.chevR + '</span></div>').join('');
  if (!findMini) findMini = '<div class="empty">（暂无发现）<small>引擎验证利用成功后会写入证据台账</small></div>';

  const todoMini = todos.slice(0, 7).map(t =>
    '<tr><td class="mono strong nowrap">' + esc(t.item_id) + '</td>' +
    '<td>' + statusPill(t.status, stKind(t.status)) + '</td>' +
    '<td><span class="ellip" style="max-width:100%" title="' + esc(t.title) + '">' + esc(t.title) + '</span></td></tr>').join('');

  $('#main').innerHTML = head + `<div class="page-wrap">
  <div class="stat-grid">
    <div class="stat"><div class="stat-top"><span class="stat-ico si-red">` + titleIcon('findings') + `</span>发现总数</div>
      <div class="stat-val">${esc(findings.length)}</div>
      <div class="stat-sub" style="gap:8px"><span class="t-err">严重+高危 ${esc(nCrit + nHigh)}</span><span class="t-warn">中危 ${esc(nMed)}</span><span class="t-info">低危 ${esc(nLow)}</span><span>信息 ${esc(nInfo)}</span></div></div>
    <div class="stat"><div class="stat-top"><span class="stat-ico si-green">` + titleIcon('assets') + `</span>资产覆盖</div>
      <div class="stat-val">${esc(covTested)}<span class="stat-unit">/ ${esc(covTotal)}</span></div>
      <div class="stat-sub"><span>覆盖率 ${esc(covPct)}%</span></div></div>
    <div class="stat"><div class="stat-top"><span class="stat-ico si-blue">` + titleIcon('traffic') + `</span>流量交互</div>
      <div class="stat-val">${esc(fmtNum(d.traffic ? d.traffic.requests : 0))}</div>
      <div class="stat-sub"><span>${esc(hostsN)} 个活跃主机</span></div></div>
    <div class="stat"><div class="stat-top"><span class="stat-ico si-amber">` + titleIcon('llm') + `</span>Token 用量</div>
      <div class="stat-val" title="${esc(fmtNum(tokAll))} tokens">${esc(fmtTok(tokAll))}</div>
      <div class="stat-sub"><span>调用 ${esc(fmtNum(ut.calls || 0))} 次 · 失败 ${esc(ut.errors || 0)}</span></div></div>
    <div class="stat"><div class="stat-top"><span class="stat-ico si-neutral">` + titleIcon('dash') + `</span>引擎状态</div>
      <div class="stat-val" style="font-size:23px">${esc(engState)}</div>
      <div class="stat-sub"><span id="dashRetestText">复测 ${esc(retestSt)}</span></div></div>
  </div>
  <div class="grid-main">
    <div class="panel"><div class="panel-head"><div class="panel-title">实时活动流 <span class="count-badge">SSE</span></div>
      <div style="display:flex;align-items:center;gap:10px;font-size:11.5px;color:var(--muted)"><span id="sseState">SSE 连接中…</span>
      <button class="btn btn-ghost btn-sm" data-act="switch-tab" data-tab="commands">全部执行记录 ` + SVG.arrow + `</button></div></div>
      <div id="live-activity" class="feed"></div></div>
    <div class="panel"><div class="panel-head"><div class="panel-title">最新发现 <span class="count-badge">${esc(findings.length)}</span></div>
      <button class="btn btn-ghost btn-sm" data-act="switch-tab" data-tab="findings">查看全部 ` + SVG.arrow + `</button></div>
      <div class="mini-list" id="dashFindBox"></div></div>
  </div>
  <div class="grid2 eq">
    <div class="panel"><div class="panel-head"><div class="panel-title">资产覆盖与血缘</div>
      <span class="dim">已测 ${esc(covTested)} / 共 ${esc(covTotal)}</span></div>
      <div class="panel-body"><div id="covBarsBox"></div>
        <div class="sec-h">血缘链摘要</div><pre class="code-pre" style="max-height:150px">${esc(d.lineage || '（无派生链）')}</pre></div></div>
    <div class="panel"><div class="panel-head"><div class="panel-title">任务进度</div>
      <div class="stat-sub" style="gap:8px;font-size:11px"><span class="t-ok">完成 ${esc(doneTasks)}</span><span class="t-info">进行 ${esc(activeTasks)}</span><span>待办 ${esc(pendTasks)}</span><span class="t-warn">阻塞 ${esc(blockTasks)}</span></div></div>
      <div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:72px">ID</th><th style="width:110px">状态</th><th>步骤</th></tr></thead><tbody id="dashTodoBody"></tbody></table></div>
      <div class="tbl-foot"><span class="tf-left">共 ${esc(todos.length)} 个计划步骤</span><button class="btn btn-ghost btn-sm" data-act="switch-tab" data-tab="tasks">全部任务 ` + SVG.arrow + `</button></div></div>
  </div>
  <div id="dashExtrasBox" class="mt14"></div>
  </div>`;

  document.getElementById('covBarsBox').innerHTML = covBars;
  document.getElementById('dashFindBox').innerHTML = findMini;
  document.getElementById('dashTodoBody').innerHTML =
    todoMini || emptyRow(3, '（暂无任务）', '启动引擎后 Planner 会拆解执行步骤');
  renderLiveFeed();
  vDashExtras(seq);
}

function subscribeEvents(tab){
  if (!eng){
    if (evtSource){ evtSource.close(); evtSource = null; sseEng = ''; }
    return;
  }
  if (evtSource && sseEng === eng && evtSource.readyState !== 2) return;
  if (evtSource){ evtSource.close(); evtSource = null; }
  sseEng = eng;
  const token = sessionStorage.getItem('camty_token') || '';
  const url = engURL('/events') + (token ? '?token=' + encodeURIComponent(token) : '');
  evtSource = new EventSource(url);
  evtSource.onopen = () => {
    const el = document.getElementById('sseState');
    if (el){ el.textContent = '● SSE 实时已连接'; el.style.color = 'var(--ok-text)'; }
  };
  evtSource.onerror = () => {
    const el = document.getElementById('sseState');
    if (el){ el.textContent = 'SSE 重连中…'; el.style.color = 'var(--warn-text)'; }
  };
  evtSource.onmessage = ev => {
    let data;
    try { data = JSON.parse(ev.data); } catch(e) { return; }
    if (data.state){
      setEnginePill(data.state.engine || 'idle');
      const dr = document.getElementById('dashRetestText');
      if (dr) dr.textContent = '复测 ' + (data.state.retest || 'idle');
    }
    (data.activity || []).forEach(a => { liveMap[a.id] = a; });
    const keys = Object.keys(liveMap);
    if (keys.length > 300) keys.slice(0, keys.length - 200).forEach(k => { delete liveMap[k]; });
    renderLiveFeed();
  };
}
function renderLiveFeed(){
  const box = document.getElementById('live-activity');
  if (!box) return;
  const list = Object.values(liveMap).sort((a, b) => Number(b.id) - Number(a.id)).slice(0, 30);
  const html = list.map(a =>
    '<div class="feed-row"><div class="feed-head">' +
    '<span class="tag">' + esc(a.tool) + '</span>' +
    '<span class="mono">' + esc(a.node_id || '') + '</span>' +
    '<span>步骤 ' + esc(a.step == null ? '-' : a.step) + '</span>' +
    '<span style="margin-left:auto" class="mono">' + esc(a.ts || '') + '</span></div>' +
    '<div class="feed-body">' + esc((a.result_digest || '').slice(0, 220)) + '</div></div>').join('');
  box.innerHTML = html || '<div class="empty">（暂无活动记录）<small>引擎执行工具后，活动会通过 SSE 实时推送至此</small></div>';
}
"""

PAGE += r"""
/* 对话（侧问） */
function parseQuestion(a){
  try { return JSON.parse(a.args_digest || '{}').question || ''; }
  catch(e) { return a.args_digest || ''; }
}
async function vChat(seq){
  const d = await api(engURL('/activity?tail=300'));
  if (seq !== renderSeq) return;
  lastQA = (d.entries || []).filter(a => a.tool === 'side-question');
  if (qaSel >= lastQA.length) qaSel = lastQA.length ? 0 : -1;
  $('#main').innerHTML = pageHead('chat', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新记录</button>') +
  `<div class="page-wrap"><div class="chat-shell">
    <div class="chat-side">
      <div class="chat-side-head"><span>问答记录 <span class="count-badge" id="qaCount">${esc(lastQA.length)}</span></span>
        <button class="btn btn-ghost btn-sm" id="newQaBtn">+ 新提问</button></div>
      <div class="qa-list" id="qaList"></div>
    </div>
    <div class="chat-main">
      <div class="chat-thread" id="chatThread"></div>
      <div class="composer">
        <div class="composer-row">
          <input id="askInput" class="inp" placeholder="问点什么… 如「当前最严重的发现是什么」" autocomplete="off">
          <button class="btn btn-brand" id="askBtn">提问 ` + SVG.send + `</button>
        </div>
        <div class="composer-hint">只读快照问答 · Enter 发送 · 不会向目标发包或打断主流程</div>
      </div>
    </div>
  </div></div>`;
  renderQaList();
  renderQaThread();
  const doAsk = async () => {
    const inp = document.getElementById('askInput');
    const btn = document.getElementById('askBtn');
    const q = (inp.value || '').trim();
    if (!q || btn.disabled) return;
    btn.disabled = true;
    inp.value = '';
    qaSel = -1;
    renderQaList();
    renderQaThread();
    const thread = document.getElementById('chatThread');
    const hero = thread.querySelector('.chat-empty');
    if (hero) hero.remove();
    thread.insertAdjacentHTML('beforeend',
      '<div class="q-block">' + esc(q) + '</div><div class="a-block" id="ask-answer">思考中…</div>');
    thread.scrollTop = thread.scrollHeight;
    const ansBox = document.getElementById('ask-answer');
    let ok = false;
    try {
      const r = await postJSON(engURL('/ask'), {question: q});
      if (ansBox){ ansBox.textContent = (r && r.answer) || '（无回答）'; ansBox.removeAttribute('id'); }
      ok = true;
    } catch (e) {
      const msg = String(e && e.message) === 'unauthorized' ? '' : (e && e.message ? e.message : String(e));
      if (ansBox && msg){ ansBox.textContent = '提问失败：' + msg; ansBox.removeAttribute('id'); }
      if (msg) toast('侧问失败：' + msg, 'err');
    } finally {
      btn.disabled = false;
      if (ok) {
        try {
          const d2 = await api(engURL('/activity?tail=300'));
          lastQA = (d2.entries || []).filter(a => a.tool === 'side-question');
          qaSel = lastQA.length ? 0 : -1;
          renderQaList();
          renderQaThread();
          const c = document.getElementById('qaCount');
          if (c) c.textContent = String(lastQA.length);
        } catch(e2) {}
      }
      const inp2 = document.getElementById('askInput');
      if (inp2) inp2.focus();
    }
  };
  document.getElementById('askBtn').onclick = doAsk;
  document.getElementById('askInput').onkeydown = ev => { if (enterKey(ev)) doAsk(); };
  document.getElementById('newQaBtn').onclick = () => {
    qaSel = -1; renderQaList(); renderQaThread();
    document.getElementById('askInput').focus();
  };
}
function renderQaList(){
  const box = document.getElementById('qaList');
  if (!box) return;
  const html = lastQA.map((a, i) =>
    '<div class="qa-item' + (i === qaSel ? ' active' : '') + '" data-qa="' + esc(i) + '">' +
    '<div class="qa-q">' + esc(parseQuestion(a) || '（未命名问题）') + '</div>' +
    '<div class="qa-meta">' + esc(a.ts || '') + ' · #' + esc(a.id) + '</div></div>').join('');
  box.innerHTML = html || '<div class="empty" style="padding:24px 10px">（暂无问答记录）<small>在下方输入问题开始第一次侧问</small></div>';
}
function renderQaThread(){
  const box = document.getElementById('chatThread');
  if (!box) return;
  const item = lastQA[qaSel];
  if (!item){
    box.innerHTML = '<div class="chat-empty"><div class="chat-empty-ico">' +
      '<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M20 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h13a2 2 0 0 1 2 2z"/><path d="M8 8h8M8 11.5h5"/></svg></div>' +
      '<b>开始一次只读侧问</b><p>基于当前交战的证据台账、资产与工具记录快照作答，不影响正在运行的多智能体引擎。</p></div>';
    return;
  }
  box.innerHTML = '<div class="q-block">' + esc(parseQuestion(item)) + '</div>' +
    '<div class="a-block"><div class="a-meta">Camty 侧问 · ' + esc(item.ts || '') + '</div>' +
    esc(item.result_digest || '') + '</div>';
  box.scrollTop = box.scrollHeight;
}

/* 任务 */
async function vTasks(seq){
  const d = await api(engURL('/todolist'));
  if (seq !== renderSeq) return;
  const items = d.items || [];
  const activeNow = items.filter(t => ['running', 'in_progress', 'active', 'doing'].indexOf(String(t.status)) !== -1).length;
  updateNavBadges(null, activeNow);
  const statuses = [];
  items.forEach(t => { const s = String(t.status || ''); if (s && statuses.indexOf(s) === -1) statuses.push(s); });
  statuses.sort();
  const st = tGet('tasks');
  st.f = statuses.indexOf(st.f) !== -1 ? st.f : '';
  let opts = '<option value="">全部状态</option>';
  statuses.forEach(s => { opts += '<option value="' + esc(s) + '">' + esc(s) + '</option>'; });
  const head = pageHead('tasks', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  $('#main').innerHTML = head + `<div class="page-wrap"><div class="panel">
    <div class="panel-head"><div class="panel-title">计划任务 <span class="count-badge">${esc(items.length)}</span></div>
      <span class="dim">状态由 Planner 维护 · 支持按状态筛选</span></div>` +
    '<div class="toolbar">' + searchBox('tasks', '搜索步骤 / ID / 备注…') + selectFilter('tasks', 'f', opts) +
    '</div><div id="tbox-tasks"></div></div>' +
    '<div id="tasksManageBox" class="mt14"></div></div>';
  setupT('tasks', {
    items, cols: 6, empty: '没有匹配的计划任务', emptySub: '可尝试清空搜索词或切换状态筛选',
    head: '<tr><th>ID</th><th>状态</th><th>步骤</th><th>前置依赖</th><th>意图</th><th>备注</th></tr>',
    filter: (t, s) => (!s.f || t.status === s.f) && qMatch(s.q, [t.item_id, t.title, t.note, t.intent_id, t.status]),
    row: t => '<tr><td class="mono strong nowrap">' + esc(t.item_id) + '</td>' +
      '<td>' + statusPill(t.status, stKind(t.status)) + '</td>' +
      '<td><span style="display:block;max-width:460px">' + esc(t.title) + '</span></td>' +
      '<td class="mono dim">' + esc((t.depends_on || []).join(', ') || '—') + '</td>' +
      '<td>' + (t.intent_id ? '<span class="tag">' + esc(t.intent_id) + '</span>' : '<span class="dim">—</span>') + '</td>' +
      '<td><span class="ellip t2" style="max-width:220px" title="' + esc(t.note || t.blocked_reason || '') + '">' +
        esc(t.note || t.blocked_reason || '—') + '</span></td></tr>'
  });
  vTasksExtras(seq);
}

/* 发现与复测 */
function findingRowHtml(f, disabled){
  const disp = f.disposal === 'fixed' ? '<span class="t-ok">已修复</span>' : '<span class="muted">开放</span>';
  return '<tr><td class="mono strong nowrap">' + esc(f.id) + '</td>' +
    '<td>' + sev(f.severity) + '</td>' +
    '<td>' + (f.kind ? '<span class="tag">' + esc(f.kind) + '</span>' : '<span class="dim">—</span>') + '</td>' +
    '<td><span class="ellip mono t2" style="max-width:230px" title="' + esc(f.target) + '">' + esc(f.target) + '</span></td>' +
    '<td><span class="ellip" style="max-width:300px" title="' + esc(f.detail) + '">' + esc(f.detail) + '</span></td>' +
    '<td class="nowrap">' + statusPill(f.verified ? '已验证' : '未验证', f.verified ? 'ok' : 'idle') +
      '<span style="margin-left:8px">' + disp + '</span></td>' +
    '<td class="nowrap"><button class="btn btn-ghost btn-sm" data-act="finding" data-fid="' + esc(f.id) + '">详情</button> ' +
      '<button class="btn btn-ghost btn-sm" data-act="retest" data-fid="' + esc(f.id) + '"' + (disabled ? ' disabled' : '') + '>复测</button></td></tr>';
}
async function vFindings(seq){
  const [d, rt] = await Promise.all([api(engURL('/ledger')), api(engURL('/retests'))]);
  if (seq !== renderSeq) return;
  const findings = d.findings || [];
  lastFindings = findings;
  const session = rt.session || {status: 'idle'};
  const running = session.status === 'running';
  updateNavBadges(findings.length, null);
  let nCrit = 0, nHigh = 0, nMed = 0, nLow = 0, nInfo = 0;
  findings.forEach(f => {
    const s = String(f.severity || 'info').toLowerCase();
    if (s === 'critical') nCrit++;
    else if (s === 'high') nHigh++;
    else if (s === 'medium') nMed++;
    else if (s === 'low') nLow++;
    else nInfo++;
  });
  const kinds = [];
  findings.forEach(f => { const k = String(f.kind || ''); if (k && kinds.indexOf(k) === -1) kinds.push(k); });
  kinds.sort();
  let kindOpts = '<option value="">全部类型</option>';
  kinds.forEach(k => { kindOpts += '<option value="' + esc(k) + '">' + esc(k) + '</option>'; });
  const st = tGet('findings');
  if (kinds.indexOf(st.kind) === -1) st.kind = '';
  const total = findings.length || 1;
  const barSeg = (n, color) => n > 0 ? '<i style="width:' + esc((n * 100 / total).toFixed(2)) + '%;background:' + color + '"></i>' : '';
  const head = pageHead('findings',
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>' +
    '<button class="btn btn-primary" data-act="report">' + SVG.report + '导出报告</button>');

  $('#main').innerHTML = head + `<div class="page-wrap">
  <div class="panel mb14">
    <div class="panel-head"><div class="panel-title">证据台账 <span class="count-badge">${esc(findings.length)}</span></div>
      <span id="retest-status" class="t2" style="font-size:12px"></span></div>
    <div style="padding:12px 18px;border-bottom:1px solid var(--border)">
      <div class="stack-bar">` + barSeg(nCrit, 'var(--crit-text)') + barSeg(nHigh, 'var(--danger)') + barSeg(nMed, 'var(--warn)') + barSeg(nLow, 'var(--info)') + barSeg(nInfo, 'var(--muted)') + `</div>
      <div class="legend" style="margin-top:8px">
        <span><i style="background:var(--crit-text)"></i>严重 ${esc(nCrit)}</span>
        <span><i style="background:var(--danger)"></i>高危 ${esc(nHigh)}</span>
        <span><i style="background:var(--warn)"></i>中危 ${esc(nMed)}</span>
        <span><i style="background:var(--info)"></i>低危 ${esc(nLow)}</span>
        <span><i style="background:var(--muted)"></i>信息 ${esc(nInfo)}</span>
      </div>
    </div>` +
    '<div class="toolbar">' + searchBox('findings', '搜索 ID / 目标 / 详情…') +
      selectFilter('findings', 'sev', '<option value="">全部级别</option><option value="critical">critical</option><option value="high">high</option><option value="medium">medium</option><option value="low">low</option><option value="info">info</option>') +
      selectFilter('findings', 'kind', kindOpts) + '</div>' +
  '<div id="tbox-findings"></div></div>' +
  `<div class="panel">
    <div class="panel-head"><div class="panel-title">复测历史 <span class="count-badge">${esc((rt.records || []).length)}</span></div>
      <span class="dim">复测在独立会话中执行，结果写入台账与审计</span></div>
    <div id="tbox-retests"></div>
  </div></div>`;

  const rs = document.getElementById('retest-status');
  if (rs){
    rs.textContent = session.status === 'running' ? '复测进行中（' + (session.finding_id || '') + '）…' :
      session.status === 'error' ? '复测失败：' + (session.error || '') :
      session.result ? '最近复测 [' + session.result.verdict + '] ' + session.result.finding_id + ': ' + (session.result.summary || '') :
      '当前无运行中的复测任务';
    if (session.status === 'error') rs.style.color = 'var(--danger-text)';
  }
  setupT('findings', {
    items: findings, cols: 7, empty: '没有匹配的发现', emptySub: '可尝试放宽级别/类型筛选条件',
    head: '<tr><th>ID</th><th>级别</th><th>类型</th><th>目标</th><th>详情摘要</th><th>验证 / 处置</th><th>操作</th></tr>',
    filter: (f, s) => (!s.sev || String(f.severity || '').toLowerCase() === s.sev) &&
      (!s.kind || f.kind === s.kind) && qMatch(s.q, [f.id, f.target, f.detail, f.kind, f.evidence]),
    row: f => findingRowHtml(f, running)
  });
  setupT('retests', {
    items: rt.records || [], cols: 5, size: 10, sizes: [10, 20, 50], empty: '（暂无复测记录）',
    head: '<tr><th>#</th><th>时间</th><th>漏洞</th><th>结论</th><th>总结</th></tr>',
    row: r => {
      const vd = r.verdict === 'fixed' ? statusPill('已修复', 'ok') :
        r.verdict === 'reproduced' ? statusPill('仍可复现', 'err') : statusPill(r.verdict || '无法确认', 'warn');
      return '<tr><td class="mono dim">' + esc(r.id) + '</td><td class="mono dim nowrap">' + esc(r.created_ts || '') + '</td>' +
        '<td class="mono strong nowrap">' + esc(r.finding_id) + '</td><td>' + vd + '</td>' +
        '<td><span class="ellip t2" style="max-width:460px" title="' + esc(r.summary || '') + '">' + esc(r.summary || '') + '</span></td></tr>';
    }
  });
  if (running) scheduleRetestPoll(session);
}
function scheduleRetestPoll(prev){
  if (retestTimer) clearTimeout(retestTimer);
  retestTimer = setTimeout(async () => {
    if (activeTab() !== 'findings' || !eng) return;
    try {
      const rt = await api(engURL('/retests'));
      const s = rt.session || {status: 'idle'};
      const rs = document.getElementById('retest-status');
      if (rs){
        rs.textContent = s.status === 'running' ? '复测进行中（' + (s.finding_id || '') + '）…' :
          s.status === 'error' ? '复测失败：' + (s.error || '') :
          s.result ? '最近复测 [' + s.result.verdict + '] ' + s.result.finding_id + ': ' + (s.result.summary || '') : '';
      }
      if (s.status === 'running') scheduleRetestPoll(s);
      else if (prev && prev.status === 'running') { render(); return; }
      if (tcfg.retests){ tcfg.retests.items = rt.records || []; drawT('retests'); }
    } catch(e) { scheduleRetestPoll(prev); }
  }, 4000);
}
async function runRetest(fid){
  if (!fid) return;
  const note = prompt('复测补充说明（可空）：') || '';
  closeOverlay();
  try {
    await postJSON(engURL('/retest'), {finding_id: fid, note});
    toast('复测已启动：' + fid, 'ok');
    render();
  } catch (e) {
    if (String(e && e.message) !== 'unauthorized') toast('复测启动失败：' + (e && e.message ? e.message : e), 'err');
  }
}
function showFinding(fid){
  const f = lastFindings.find(x => String(x.id) === String(fid));
  if (!f){ toast('未找到该发现：' + fid, 'err'); return; }
  const derived = (f.derived_from || []).join(' ← ') || '—';
  const body = '<div class="kv-val" style="margin-bottom:14px;flex-wrap:wrap">' + sev(f.severity) +
    (f.kind ? '<span class="tag">' + esc(f.kind) + '</span>' : '') +
    statusPill(f.verified ? '已验证' : '未验证', f.verified ? 'ok' : 'idle') +
    statusPill(f.disposal === 'fixed' ? '已修复' : '开放', f.disposal === 'fixed' ? 'ok' : 'idle') + '</div>' +
    '<div class="sec-h">目标 <button class="btn btn-ghost btn-sm" data-copy="' + esc(f.target) + '">' + SVG.copy + '复制</button></div>' +
    '<span class="code-box">' + esc(f.target) + '</span>' +
    '<div class="sec-h">详情</div><p class="prose">' + esc(f.detail || '（无详情）') + '</p>' +
    '<div class="sec-h">证据 <button class="btn btn-ghost btn-sm" data-copy="' + esc(f.evidence || '') + '">' + SVG.copy + '复制证据</button></div>' +
    '<pre class="code-pre" style="max-height:420px">' + esc(f.evidence || '（无证据文本）') + '</pre>' +
    '<div class="sec-h">溯源信息</div><dl class="kv">' +
    '<dt>ID</dt><dd class="mono">' + esc(f.id) + '</dd>' +
    '<dt>类型</dt><dd class="mono">' + esc(f.kind || '—') + '</dd>' +
    '<dt>创建时间</dt><dd class="mono">' + esc(f.created_ts || '—') + '</dd>' +
    '<dt>派生自</dt><dd class="mono">' + esc(derived) + '</dd></dl>' +
    '<div class="drawer-foot"><button class="btn btn-brand" data-act="retest" data-fid="' + esc(f.id) + '">启动复测</button>' +
    '<span class="dim">复测结果会写入台账处置状态与复测历史</span></div>' +
    findingEditHtml(f);
  openDrawer('发现详情 · ' + (f.id || ''), f.kind || '', body);
}

/* 流量 */
async function vTraffic(seq){
  let d = await api(engURL('/traffic/entries?offset=0&limit=500'));
  if (seq !== renderSeq) return;
  const totalAll = Number(d.total || (d.entries || []).length);
  if (totalAll > 500){
    d = await api(engURL('/traffic/entries?offset=' + (totalAll - 500) + '&limit=500'));
    if (seq !== renderSeq) return;
  }
  lastTraffic = (d.entries || []).slice().reverse().map((e, i) => { e._idx = i; return e; });
  const sub = '代理录制的 HTTP 报文回放 · 共 ' + totalAll + ' 条' +
    (totalAll > lastTraffic.length ? '（当前显示最近 ' + lastTraffic.length + ' 条）' : '') + ' · 点击行查看完整请求与响应';
  const head = pageHead('traffic',
    '<button class="btn btn-danger" data-act="traffic-clear">清空流量</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>', '流量', sub);
  $('#main').innerHTML = head + `<div class="page-wrap"><div class="panel">
    <div class="panel-head"><div class="panel-title">HTTP 流量 <span class="count-badge">${esc(totalAll)}</span></div>
      <span class="dim">状态码颜色：2xx 绿 · 3xx 蓝 · 4xx 黄 · 5xx 红</span></div>` +
    '<div class="toolbar">' + searchBox('traffic', '搜索主机 / 路径…') +
      selectFilter('traffic', 'f', '<option value="">全部方法</option><option value="GET">GET</option><option value="POST">POST</option><option value="PUT">PUT</option><option value="DELETE">DELETE</option><option value="PATCH">PATCH</option>') +
      '</div><div id="tbox-traffic"></div></div></div>';
  setupT('traffic', {
    items: lastTraffic, cols: 7, empty: '没有匹配的流量记录', emptySub: '开启流量代理（traffic=true）运行引擎后，请求会记录到 traffic.jsonl',
    head: '<tr><th>时间</th><th>主机</th><th>方法</th><th>路径</th><th>状态</th><th>响应字节</th><th>操作</th></tr>',
    filter: (e, s) => (!s.f || e.method === s.f) && qMatch(s.q, [e.host, e.path, e.url, e.method]),
    row: e => '<tr class="clickable" data-act="traffic" data-i="' + esc(e._idx) + '">' +
      '<td class="mono dim nowrap">' + esc(e.ts || '') + '</td>' +
      '<td><span class="ellip mono" style="max-width:210px" title="' + esc(e.host || '') + '">' + esc(e.host || '—') + '</span></td>' +
      '<td class="nowrap">' + methodTag(e.method) + '</td>' +
      '<td><span class="ellip mono" style="max-width:380px" title="' + esc(e.path || '') + '">' + esc(e.path || '/') + '</span></td>' +
      '<td>' + statusCodeHtml(e.status) + '</td>' +
      '<td class="mono num dim">' + esc(e.resp_bytes == null ? '—' : fmtNum(e.resp_bytes)) + '</td>' +
      '<td><button class="btn btn-ghost btn-sm">查看</button></td></tr>'
  });
}
function hdrText(h){
  if (!h) return '';
  if (typeof h === 'string') return h;
  try { return Object.entries(h).map(([k, v]) => k + ': ' + v).join('\n'); }
  catch(e) { return JSON.stringify(h, null, 2); }
}
function showTraffic(i){
  const e = lastTraffic[i];
  if (!e) return;
  const reqTxt = (hdrText(e.req_headers) || '（无请求头记录）') + (e.req_body ? '\n\n' + e.req_body : '');
  const respTxt = (hdrText(e.resp_headers) || '（无响应头记录）') + (e.resp_body ? '\n\n' + e.resp_body : '');
  const fullUrl = e.url || ((e.host || '') + (e.path || ''));
  const body = '<dl class="kv">' +
    '<dt>方法 / 状态</dt><dd>' + methodTag(e.method) + ' ' + statusCodeHtml(e.status) + '</dd>' +
    '<dt>时间</dt><dd class="mono">' + esc(e.ts || '—') + '</dd>' +
    '<dt>响应大小</dt><dd class="mono num">' + esc(e.resp_bytes == null ? '—' : fmtNum(e.resp_bytes)) + ' bytes</dd></dl>' +
    '<div class="sec-h">URL <button class="btn btn-ghost btn-sm" data-copy="' + esc(fullUrl) + '">' + SVG.copy + '复制</button></div>' +
    '<span class="code-box">' + esc(fullUrl) + '</span>' +
    '<div class="sec-h">请求报文</div><pre class="code-pre" style="max-height:300px">' + esc(reqTxt.slice(0, 6000) || '（空）') + '</pre>' +
    '<div class="sec-h">响应报文</div><pre class="code-pre" style="max-height:420px">' + esc(respTxt.slice(0, 9000) || '（空）') + '</pre>';
  openDrawer(String(e.method || '').toUpperCase() + ' ' + (e.path || '/'), (e.host || '') + ' · 状态 ' + (e.status || '-'), body);
}

/* 工具执行 */
async function vCommands(seq){
  const d = await api(engURL('/activity?tail=300'));
  if (seq !== renderSeq) return;
  lastActivity = (d.entries || []).filter(a => a.tool !== 'side-question');
  const tools = [];
  lastActivity.forEach(a => { if (a.tool && tools.indexOf(a.tool) === -1) tools.push(a.tool); });
  tools.sort();
  let topts = '<option value="">全部工具</option>';
  tools.forEach(t => { topts += '<option value="' + esc(t) + '">' + esc(t) + '</option>'; });
  const head = pageHead('commands', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  $('#main').innerHTML = head + `<div class="page-wrap"><div class="panel">
    <div class="panel-head"><div class="panel-title">工具执行记录 <span class="count-badge">${esc(lastActivity.length)}</span></div>
      <span class="dim">最近 ${esc(lastActivity.length)} 条工具调用 · 点击行查看完整参数</span></div>` +
    '<div class="toolbar">' + searchBox('commands', '搜索工具 / 意图 / 结果摘要…') + selectFilter('commands', 'f', topts) + '</div>' +
    '<div id="tbox-commands"></div></div></div>';
  setupT('commands', {
    items: lastActivity, cols: 7, empty: '没有匹配的工具执行记录',
    head: '<tr><th>#</th><th>意图</th><th>步</th><th>工具</th><th>结果摘要</th><th>时间</th><th></th></tr>',
    filter: (a, s) => (!s.f || a.tool === s.f) && qMatch(s.q, [a.tool, a.node_id, a.result_digest, a.args_digest]),
    row: a => '<tr class="clickable" data-act="cmd" data-id="' + esc(a.id) + '">' +
      '<td class="mono dim num">' + esc(a.id) + '</td>' +
      '<td>' + (a.node_id ? '<span class="tag">' + esc(a.node_id) + '</span>' : '<span class="dim">—</span>') + '</td>' +
      '<td class="mono num">' + esc(a.step == null ? '-' : a.step) + '</td>' +
      '<td class="mono strong nowrap">' + esc(a.tool) + '</td>' +
      '<td><span class="ellip t2" style="max-width:460px" title="' + esc(a.result_digest || '') + '">' + esc(a.result_digest || '') + '</span></td>' +
      '<td class="mono dim nowrap">' + esc(a.ts || '') + '</td>' +
      '<td><button class="btn btn-ghost btn-sm">详情</button></td></tr>'
  });
}
function showCmd(id){
  const a = lastActivity.find(x => String(x.id) === String(id));
  if (!a) return;
  const body = '<dl class="kv">' +
    '<dt>工具</dt><dd class="mono strong">' + esc(a.tool) + '</dd>' +
    '<dt>意图 / 步骤</dt><dd class="mono">' + esc((a.node_id || '—') + ' · 步骤 ' + (a.step == null ? '-' : a.step)) + '</dd>' +
    '<dt>时间</dt><dd class="mono">' + esc(a.ts || '—') + '</dd>' +
    (a.evidence ? '<dt>证据文件</dt><dd><div class="kv-val"><span class="code-box" style="flex:1">' + esc(a.evidence) + '</span>' + copyIconBtn(a.evidence) + '</div></dd>' : '') +
    '</dl>' +
    '<div class="sec-h">调用参数（args_digest）</div><pre class="code-pre" style="max-height:280px">' + esc(pretty(a.args_digest)) + '</pre>' +
    '<div class="sec-h">结果摘要 <button class="btn btn-ghost btn-sm" data-copy="' + esc(a.result_digest || '') + '">' + SVG.copy + '复制</button></div>' +
    '<pre class="code-pre" style="max-height:380px">' + esc(a.result_digest || '（空）') + '</pre>';
  openDrawer('工具执行 #' + (a.id || ''), a.tool || '', body);
}
"""

PAGE += r"""
/* 资产 */
async function vAssets(seq){
  const d = await api(engURL('/assets'));
  if (seq !== renderSeq) return;
  const cov = d.coverage || {};
  const flat = [];
  const walk = (n, depth) => {
    flat.push({n, depth});
    (n.children || []).forEach(c => walk(c, depth + 1));
  };
  (d.tree || []).forEach(t => walk(t, 0));
  const head = pageHead('assets', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>',
    '资产', '资产关系拓扑与测试覆盖 · 已测 ' + (cov.tested || 0) + ' / 共 ' + (cov.total || 0));
  $('#main').innerHTML = head + `<div class="page-wrap"><div class="grid2 eq">
    <div class="panel">
      <div class="panel-head"><div class="panel-title">资产拓扑 <span class="count-badge">${esc(cov.total || 0)} 节点</span></div></div>
      <div class="canvas-wrap">
        <div class="legend" style="margin-bottom:10px">
          <span><i style="background:#e5484d"></i>根域</span>
          <span><i style="background:#f0a03c"></i>子域</span>
          <span><i style="background:#e6c23c"></i>主机</span>
          <span><i style="background:#34c77b"></i>服务</span>
          <span><i style="background:#4d9fff"></i>端点</span>
          <span><i style="background:transparent;border:2px solid #34c77b;width:5px;height:5px"></i>已测试（绿环）</span>
        </div>
        <canvas id="fdg" class="graph-canvas" width="760" height="460"></canvas>
        <div id="fdg-detail" class="dim" style="margin-top:10px;min-height:20px;font-size:12px">点击拓扑节点查看资产详情</div>
      </div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">资产表 <span class="count-badge">${esc(flat.length)}</span></div></div>` +
      '<div class="toolbar">' + searchBox('assets', '搜索资产值 / 来源…') +
      selectFilter('assets', 'f', '<option value="">全部状态</option><option value="tested">已测试</option><option value="untested">未测试</option>') + '</div>' +
      '<div id="tbox-assets"></div></div></div></div>';

  setupT('assets', {
    items: flat, cols: 4, size: 20, empty: '没有匹配的资产',
    head: '<tr><th>类型</th><th>值</th><th>状态</th><th>来源</th></tr>',
    filter: (it, s) => (!s.f || (s.f === 'tested' ? !!it.n.tested : !it.n.tested)) &&
      qMatch(s.q, [it.n.kind, it.n.value, it.n.source]),
    row: it => {
      const a = it.n;
      return '<tr><td><span class="tag">' + esc(a.kind) + '</span></td>' +
        '<td class="mono" style="padding-left:' + esc(14 + it.depth * 18) + 'px"><span class="ellip" style="max-width:250px" title="' + esc(a.value) + '">' +
          (it.depth > 0 ? '<span class="muted">└ </span>' : '') + esc(a.value) + '</span></td>' +
        '<td>' + statusPill(a.tested ? '已测' : '未测', a.tested ? 'ok' : 'idle') + '</td>' +
        '<td class="dim ellip" style="max-width:150px" title="' + esc(a.source || '') + '">' + esc(a.source || '—') + '</td></tr>';
    }
  });
  renderFDG(d.tree || []);
}
function renderFDG(tree){
  if (fdgTimer){ cancelAnimationFrame(fdgTimer); fdgTimer = null; }
  const canvas = document.getElementById('fdg');
  if (!canvas) return;
  const W = 760, H = 460;
  const dpr = window.devicePixelRatio || 1;
  canvas.width = W * dpr;
  canvas.height = H * dpr;
  const ctx = canvas.getContext('2d');
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  const nodes = [], links = [];
  const walk = (n, parentIdx, depth) => {
    const idx = nodes.length;
    const ang = nodes.length * 2.399;
    const rad = 50 + depth * 65 + (nodes.length % 5) * 8;
    nodes.push({n, idx, x: W / 2 + Math.cos(ang) * rad, y: H / 2 + Math.sin(ang) * rad, vx: 0, vy: 0});
    if (parentIdx !== null) links.push([parentIdx, idx]);
    (n.children || []).forEach(c => walk(c, idx, depth + 1));
  };
  (tree || []).forEach(t => walk(t, null, 0));
  const colors = {root_domain:'#e5484d', subdomain:'#f0a03c', host:'#e6c23c', service:'#34c77b', endpoint:'#4d9fff'};
  const isLight = document.documentElement.getAttribute('data-theme') === 'light';
  const edgeColor = isLight ? '#d6d2c8' : '#2e3340';
  const step = () => {
    if (!document.getElementById('fdg')) { fdgTimer = null; return; }
    for (let i = 0; i < nodes.length; i++){
      const a = nodes[i];
      for (let j = i + 1; j < nodes.length; j++){
        const b = nodes[j];
        const dx = a.x - b.x, dy = a.y - b.y;
        const d2 = dx * dx + dy * dy + 80, d = Math.sqrt(d2);
        const f = 2600 / d2;
        a.vx += dx / d * f; a.vy += dy / d * f;
        b.vx -= dx / d * f; b.vy -= dy / d * f;
      }
      a.vx += (W / 2 - a.x) * 0.004; a.vy += (H / 2 - a.y) * 0.004;
    }
    links.forEach(([s, t2]) => {
      const a = nodes[s], b = nodes[t2];
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1;
      const f = (d - 78) * 0.022;
      a.vx += dx / d * f; a.vy += dy / d * f;
      b.vx -= dx / d * f; b.vy -= dy / d * f;
    });
    ctx.clearRect(0, 0, W, H);
    ctx.strokeStyle = edgeColor;
    ctx.lineWidth = 1;
    links.forEach(([s, t2]) => {
      ctx.beginPath();
      ctx.moveTo(nodes[s].x, nodes[s].y);
      ctx.lineTo(nodes[t2].x, nodes[t2].y);
      ctx.stroke();
    });
    nodes.forEach(o => {
      o.x = Math.max(18, Math.min(W - 18, o.x + o.vx * 0.8));
      o.y = Math.max(18, Math.min(H - 18, o.y + o.vy * 0.8));
      o.vx *= 0.8; o.vy *= 0.8;
      ctx.beginPath();
      ctx.arc(o.x, o.y, o.n.kind === 'endpoint' ? 4 : 7, 0, Math.PI * 2);
      ctx.fillStyle = Object.hasOwn(colors, o.n.kind) ? colors[o.n.kind] : '#8a93a8';
      ctx.fill();
      if (o.n.tested){
        ctx.beginPath();
        ctx.arc(o.x, o.y, (o.n.kind === 'endpoint' ? 4 : 7) + 3, 0, Math.PI * 2);
        ctx.strokeStyle = '#34c77b';
        ctx.lineWidth = 2;
        ctx.stroke();
        ctx.lineWidth = 1;
      }
    });
    fdgTimer = requestAnimationFrame(step);
  };
  if (nodes.length) step();
  canvas.onclick = ev => {
    const rect = canvas.getBoundingClientRect();
    const mx = (ev.clientX - rect.left) * (W / rect.width);
    const my = (ev.clientY - rect.top) * (H / rect.height);
    const hit = nodes.find(o => (o.x - mx) * (o.x - mx) + (o.y - my) * (o.y - my) < 196);
    const box = document.getElementById('fdg-detail');
    if (!box) return;
    if (!hit){ box.textContent = '点击拓扑节点查看资产详情'; return; }
    const n = hit.n;
    box.innerHTML = '<span class="tag">' + esc(n.kind) + '</span> <b class="mono" style="color:var(--text)">' + esc(n.value) + '</b>' +
      ' ' + statusPill(n.tested ? '已测试' : '未测试', n.tested ? 'ok' : 'idle') +
      (n.source ? ' <span class="muted">· 来源 ' + esc(n.source) + '</span>' : '');
  };
}

/* 探索图 */
async function vGraph(seq){
  const d = await api(engURL('/graph'));
  if (seq !== renderSeq) return;
  graphCache = {nodes: d.nodes || [], edges: d.edges || []};
  const head = pageHead('graph', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>',
    '探索图', '探索意图与血缘关系 · ' + (d.nodes || []).length + ' 节点 / ' + (d.edges || []).length + ' 边');
  $('#main').innerHTML = head + `<div class="page-wrap"><div class="panel">
    <div class="panel-head"><div class="panel-title">探索网络</div>
      <div class="seg" id="graphSeg">
        <button data-act="gview" data-v="nodes" class="${esc(graphView === 'nodes' ? 'active' : '')}">节点 ${esc((d.nodes || []).length)}</button>
        <button data-act="gview" data-v="edges" class="${esc(graphView === 'edges' ? 'active' : '')}">血缘边 ${esc((d.edges || []).length)}</button>
      </div>
    </div>` +
    '<div class="toolbar">' + searchBox('graph', '搜索节点 / 标题 / 端点…') + '</div>' +
    '<div id="tbox-graph"></div></div></div>';
  drawGraphTable();
}
function drawGraphTable(){
  const gd = graphCache;
  document.querySelectorAll('#graphSeg button').forEach(b => b.classList.toggle('active', b.dataset.v === graphView));
  if (graphView === 'edges'){
    setupT('graph', {
      items: gd.edges, cols: 3, size: 20, empty: '没有匹配的血缘边',
      head: '<tr><th>源节点</th><th>关系</th><th>目标节点</th></tr>',
      filter: (e, s) => qMatch(s.q, [e.src, e.relation, e.dst]),
      row: e => '<tr><td class="mono">' + esc(e.src) + '</td>' +
        '<td><span class="tag">' + esc(e.relation) + '</span></td><td class="mono">' + esc(e.dst) + '</td></tr>'
    });
  } else {
    setupT('graph', {
      items: gd.nodes, cols: 5, size: 20, empty: '没有匹配的探索节点',
      head: '<tr><th>节点</th><th>类型</th><th>状态</th><th>标题</th><th>更新时间</th></tr>',
      filter: (n, s) => qMatch(s.q, [n.node_id, n.kind, n.status, n.title]),
      row: n => '<tr><td class="mono strong nowrap">' + esc(n.node_id) + '</td>' +
        '<td><span class="tag">' + esc(n.kind) + '</span></td>' +
        '<td>' + statusPill(n.status, stKind(n.status)) + '</td>' +
        '<td><span style="display:block;max-width:560px">' + esc(n.title) + '</span></td>' +
        '<td class="mono dim nowrap">' + esc(n.updated_ts || '') + '</td></tr>'
    });
  }
}

/* 黑板 */
async function vBlackboard(seq){
  const d = await api(engURL('/blackboard?limit=100'));
  if (seq !== renderSeq) return;
  const notes = d.notes || [];
  const head = pageHead('blackboard', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  $('#main').innerHTML = head + `<div class="page-wrap">
  <div class="panel mb14">
    <div class="panel-head"><div class="panel-title">写入持久观察</div>
      <span class="dim">planner / worker 下一轮唤醒时自动继承</span></div>
    <div class="panel-body">
      <div class="composer-row" style="margin-bottom:0">
        <span class="sel-wrap"><select id="noteKind" class="inp" style="width:130px"><option value="operator">operator</option><option value="note">note</option><option value="hint">hint</option></select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg></span>
        <input id="noteInput" class="inp" placeholder="写入一条观察，如：目标存在速率限制，优先走低速枚举…">
        <button class="btn btn-brand" id="noteBtn">写入黑板</button>
      </div>
      <div class="dim" style="margin-top:8px">operator = 操作员决策/指令 · note = 一般事实观察 · hint = 方向提示</div>
    </div>
  </div>
  <div class="panel">
    <div class="panel-head"><div class="panel-title">观察记录 <span class="count-badge">${esc(notes.length)}</span></div></div>` +
    '<div class="toolbar">' + searchBox('blackboard', '搜索观察内容 / 来源…') +
      selectFilter('blackboard', 'f', '<option value="">全部类型</option><option value="operator">operator</option><option value="note">note</option><option value="hint">hint</option>') + '</div>' +
    '<div id="tbox-blackboard"></div></div></div>';

  setupT('blackboard', {
    items: notes, cols: 5, empty: '（暂无黑板记录）', emptySub: '在上方写入一条观察，引擎后续步骤会自动看到',
    head: '<tr><th>#</th><th>类型</th><th>备注</th><th>来源</th><th>时间</th></tr>',
    filter: (n, s) => (!s.f || n.kind === s.f) && qMatch(s.q, [n.note, n.source, n.kind]),
    row: n => {
      const ktag = n.kind === 'operator' ? '<span class="tag t-brand">' + esc(n.kind) + '</span>' :
        n.kind === 'hint' ? '<span class="tag t-warn">' + esc(n.kind) + '</span>' : '<span class="tag">' + esc(n.kind) + '</span>';
      return '<tr><td class="mono dim num">' + esc(n.id) + '</td><td>' + ktag + '</td>' +
        '<td><span style="display:block;max-width:680px;white-space:pre-wrap;overflow-wrap:anywhere">' + esc(n.note) + '</span></td>' +
        '<td class="mono dim">' + esc(n.source || '') + '</td>' +
        '<td class="mono dim nowrap">' + esc(n.created_ts || '') + '</td></tr>';
    }
  });
  const doWrite = async () => {
    const note = (document.getElementById('noteInput').value || '').trim();
    if (!note){ toast('请输入观察内容', 'info'); document.getElementById('noteInput').focus(); return; }
    const kind = document.getElementById('noteKind').value;
    try {
      const r = await postJSON(engURL('/blackboard'), {kind, note});
      toast('已写入黑板：#' + ((r && r.id) || ''), 'ok');
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('写入失败：' + (e && e.message ? e.message : e), 'err');
    }
  };
  document.getElementById('noteBtn').onclick = doWrite;
  document.getElementById('noteInput').onkeydown = ev => { if (enterKey(ev)) doWrite(); };
}

/* LLM */
async function vLlm(seq){
  const [sys, usage] = await Promise.all([api('/api/system/llm'), api('/api/usage?limit=30')]);
  if (seq !== renderSeq) return;
  lastLlmProviders = sys.providers || [];
  lastLlmKinds = sys.kinds || [];
  const t = usage.totals || {};
  const tokSum = Number(t.prompt_tokens || 0) + Number(t.completion_tokens || 0);
  const succRate = t.calls ? Math.round((t.calls - (t.errors || 0)) * 100 / t.calls) : 100;
  const head = pageHead('llm',
    '<button class="btn btn-brand" data-act="llm-add">+ 添加 Provider</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');

  const provCards = lastLlmProviders.map(p => {
    const roles = Object.entries(p.role_models || {});
    const roleHtml = roles.map(([r, m]) =>
      '<div class="role-cell"><span>' + esc(r) + '</span><b title="' + esc(m) + '">' + esc(m || '—') + '</b></div>').join('');
    return '<div class="prov-card"><div class="prov-head"><span class="prov-name">' + esc(p.name) + '</span>' +
      '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap"><span class="tag">' + esc(p.kind) + '</span>' +
      '<button class="btn btn-ghost btn-sm" data-act="llm-edit" data-name="' + esc(p.name) + '">编辑</button>' +
      '<button class="btn btn-ghost btn-sm" data-act="llm-test" data-name="' + esc(p.name) + '">测试</button>' +
      '<button class="btn btn-danger btn-sm" data-act="llm-del" data-name="' + esc(p.name) + '">删除</button></div></div>' +
      '<div class="mono dim ellip" title="' + esc(p.base_url) + '">' + esc(p.base_url) + '</div>' +
      '<div class="dim mono">Key ' + esc(p.masked_key || '') + '</div>' +
      (roleHtml ? '<div class="role-grid">' + roleHtml + '</div>' : '') + '</div>';
  }).join('');

  const byProv = Object.entries(t.by_provider || {});
  let maxTok = 1;
  byProv.forEach(([, v]) => {
    const tot = Number(v.prompt_tokens || 0) + Number(v.completion_tokens || 0);
    if (tot > maxTok) maxTok = tot;
  });

  $('#main').innerHTML = head + `<div class="page-wrap">
    ` + (sys.error ? '<div class="callout">' + esc(sys.error) + '</div>' : '') + `
    <div class="stat-grid">
      <div class="stat"><div class="stat-top">总调用次数</div><div class="stat-val">${esc(fmtNum(t.calls || 0))}</div>
        <div class="stat-sub"><span>成功率 ${esc(succRate)}%</span><span class="t-err">失败 ${esc(t.errors || 0)}</span></div></div>
      <div class="stat"><div class="stat-top">输入 Tokens</div><div class="stat-val" title="${esc(fmtNum(t.prompt_tokens || 0))}">${esc(fmtTok(t.prompt_tokens || 0))}</div>
        <div class="stat-sub">prompt tokens</div></div>
      <div class="stat"><div class="stat-top">输出 Tokens</div><div class="stat-val" title="${esc(fmtNum(t.completion_tokens || 0))}">${esc(fmtTok(t.completion_tokens || 0))}</div>
        <div class="stat-sub">completion tokens</div></div>
      <div class="stat"><div class="stat-top">合计 Tokens</div><div class="stat-val" title="${esc(fmtNum(tokSum))}">${esc(fmtTok(tokSum))}</div>
        <div class="stat-sub">输入 + 输出</div></div>
    </div>
    <div class="panel mb14">
      <div class="panel-head"><div class="panel-title">Provider 配置 <span class="count-badge">${esc((sys.providers || []).length)}</span></div>
        <span class="dim">支持 openai / responses / anthropic / google · 密钥已脱敏 · 可在此增删改</span></div>
      <div class="panel-body grid-auto" id="provGrid"></div>
    </div>
    <div class="panel mb14">
      <div class="panel-head"><div class="panel-title">按 Provider 用量</div>
        <span class="dim">蓝段 = 输入 tokens · 红段 = 输出 tokens</span></div>
      <div id="tbox-provUsage"></div>
    </div>
    <div class="panel">
      <div class="panel-head"><div class="panel-title">最近调用 <span class="count-badge">${esc((usage.recent || []).length)}</span></div></div>
      <div id="tbox-llmRecent"></div>
    </div>
  </div>`;

  document.getElementById('provGrid').innerHTML = provCards || '<div class="empty">（尚未配置 Provider）<small>点击右上角「添加 Provider」配置模型与密钥</small></div>';
  setupT('provUsage', {
    items: byProv, cols: 5, size: 20, empty: '（暂无 Provider 调用统计）',
    head: '<tr><th>Provider</th><th>调用</th><th>失败</th><th>输入 / 输出 tok</th><th>Token 占比</th></tr>',
    row: ([p, v]) => {
      const pt = Number(v.prompt_tokens || 0), ct = Number(v.completion_tokens || 0);
      const wP = (pt / maxTok * 100).toFixed(1), wC = (ct / maxTok * 100).toFixed(1);
      return '<tr><td class="mono strong">' + esc(p) + '</td><td class="num">' + esc(fmtNum(v.calls)) + '</td>' +
        '<td class="num">' + esc(v.errors || 0) + '</td>' +
        '<td class="mono num dim">' + esc(fmtTok(pt)) + ' / ' + esc(fmtTok(ct)) + '</td>' +
        '<td><div class="stack-bar" style="width:180px;max-width:100%">' +
          (pt > 0 ? '<i style="width:' + esc(wP) + '%;background:var(--info)"></i>' : '') +
          (ct > 0 ? '<i style="width:' + esc(wC) + '%;background:var(--brand)"></i>' : '') + '</div></td></tr>';
    }
  });
  setupT('llmRecent', {
    items: usage.recent || [], cols: 6, size: 10, sizes: [10, 20, 50], empty: '（暂无调用记录）',
    head: '<tr><th>时间</th><th>角色</th><th>Provider / 模型</th><th>Token（入/出）</th><th>状态</th><th>错误信息</th></tr>',
    row: r => '<tr><td class="mono dim nowrap">' + esc(r.ts || '') + '</td>' +
      '<td><span class="tag">' + esc(r.role || '') + '</span></td>' +
      '<td class="mono"><span class="t2">' + esc(r.provider || '') + '</span> / ' + esc(r.model || '') + '</td>' +
      '<td class="mono num nowrap">' + esc(fmtNum(r.prompt_tokens || 0)) + ' / ' + esc(fmtNum(r.completion_tokens || 0)) + '</td>' +
      '<td>' + (r.ok ? statusPill('ok', 'ok') : statusPill('fail', 'err')) + '</td>' +
      '<td><span class="ellip t-err" style="max-width:240px" title="' + esc(r.error || '') + '">' + esc((r.error || '').slice(0, 60) || '—') + '</span></td></tr>'
  });
}

/* Skill */
function descText(raw){
  const t = String(raw || '').trim();
  if (!t || t === '|' || t === '>' || t === '|-' || t === '>-') return '查看技能目录中的 SKILL.md 获取完整能力说明';
  return t;
}
async function vSkills(seq){
  const d = await api('/api/system/skills');
  if (seq !== renderSeq) return;
  const skills = d.skills || [];
  lastSkills = skills;
  const head = pageHead('skills',
    '<button class="btn btn-brand" data-act="skill-add">+ 新增技能</button>' +
    '<button class="btn btn-ghost" data-act="skill-import">导入技能</button>' +
    searchBox('skillsPage', '搜索技能名称或描述…') +
    '<button class="btn btn-ghost" data-act="refresh" title="重新加载">' + SVG.refresh + '</button>', 'Skill',
    '内置与用户技能库 · 共 ' + (d.total || skills.length) + ' 个技能 · 用户技能存放于 ~/.camty/skills');
  $('#main').innerHTML = head + `<div class="page-wrap"><div class="grid-auto" id="skillsGrid"></div></div>`;
  const draw = () => {
    const q = (document.getElementById('skillQ') || {}).value || '';
    const list = skills.filter(s => qMatch(q, [s.name, s.description, s.dir]));
    const html = list.map(s =>
      '<div class="skill-item"><div class="skill-top"><span class="skill-ico">' +
      '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l9 5-9 5-9-5z"/><path d="M3 12.5l9 5 9-5"/></svg></span>' +
      '<span class="skill-name">' + esc(s.name) + '</span>' +
      (s.user ? '<span class="tag t-brand" style="margin-left:auto">自定义</span>' : '') + '</div>' +
      '<div class="skill-desc">' + esc(descText(s.description)) + '</div>' +
      '<div class="skill-dir mono" style="display:flex;align-items:center;justify-content:space-between;gap:8px">' +
      '<span>' + (s.user ? '~/.camty/skills/' : 'skills/') + esc(s.dir) + '/SKILL.md</span>' +
      '<span style="display:flex;gap:4px"><button class="btn btn-ghost btn-sm" data-act="skill-files" data-name="' + esc(s.dir) + '">文件</button>' +
      (s.user ? '<button class="btn btn-ghost btn-sm" data-act="skill-edit" data-dir="' + esc(s.dir) + '">编辑</button>' +
        '<button class="btn btn-danger btn-sm" data-act="skill-del" data-dir="' + esc(s.dir) + '">删除</button>' : '') +
      '</span>' +
      '</div></div>').join('');
    const grid = document.getElementById('skillsGrid');
    if (grid) grid.innerHTML = html || '<div class="empty" style="grid-column:1/-1">没有匹配的技能</div>';
  };
  const inp = document.querySelector('[data-tk="skillsPage"]');
  if (inp){
    inp.id = 'skillQ';
    inp.oninput = draw;
  }
  draw();
}

/* 工具 */
function stateBadge(text, tone){
  const bg = tone === 'ok' ? 'var(--ok-bg)' : tone === 'err' ? 'var(--danger-bg)' : 'var(--surface-2)';
  const fg = tone === 'ok' ? 'var(--ok-text)' : tone === 'err' ? 'var(--danger-text)' : 'var(--text-2)';
  return '<span class="sev" style="background:' + bg + ';color:' + fg + '">' + esc(text) + '</span>';
}
async function vTools(seq){
  const d = await api('/api/system/tools');
  if (seq !== renderSeq) return;
  const tools = d.tools || [];
  const ready = d.ready || 0, total = d.total || tools.length;
  const pct = total ? Math.round(ready * 100 / total) : 0;
  const missing = total - ready;
  const st = tGet('tools');
  st.f = ['', 'ready', 'miss'].indexOf(st.f) !== -1 ? st.f : '';
  const head = pageHead('tools',
    '<button class="btn btn-brand" data-act="tool-add">+ 添加自定义工具</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '重新探测</button>');
  $('#main').innerHTML = head + `<div class="page-wrap">
  <div id="toolsOverridesBox" class="mb14"></div>
  <div class="panel mb14"><div class="panel-body" style="display:flex;align-items:center;gap:22px;flex-wrap:wrap">
    <div><div class="dim" style="margin-bottom:4px">适配器就绪率</div>
      <div style="font-size:22px;font-weight:700;font-variant-numeric:tabular-nums">${esc(ready)}<span class="stat-unit"> / ${esc(total)} 就绪</span></div></div>
    <div style="flex:1;min-width:200px"><div class="bar" style="height:8px"><div class="bar-fill bf-ok" style="width:${esc(pct)}%"></div></div>
      <div class="dim" style="margin-top:6px">就绪率 ${esc(pct)}% · ` + (missing > 0 ? '缺失 ' + esc(missing) + ' 个（可切换「仅缺失」查看）' : '全部工具均已就绪') + `</div></div>
    <div class="seg" id="toolsSeg">
      <button data-act="tool-seg" data-v="">${esc('全部 ' + total)}</button>
      <button data-act="tool-seg" data-v="ready">${esc('仅就绪 ' + ready)}</button>
      <button data-act="tool-seg" data-v="miss">${esc('仅缺失 ' + missing)}</button>
    </div>
  </div></div>
  <div class="panel mb14">
    <div class="panel-head"><div class="panel-title">自定义工具 <span class="count-badge">${esc((d.custom || []).length)}</span></div>
      <span class="dim">用户添加的可执行文件映射（优先级高于工具目录与 PATH，同名可让缺失适配器变为就绪）</span></div>
    <div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:190px">工具名</th><th>可执行文件路径</th><th style="width:120px">状态</th><th style="width:100px">操作</th></tr></thead><tbody id="customToolBody"></tbody></table></div>
  </div>
  <div class="panel">
    <div class="panel-head"><div class="panel-title">适配器清单 <span class="count-badge">${esc(tools.length)}</span></div>
      <span class="dim">路径来自 PATH 与本地工具目录探测</span></div>` +
    '<div class="toolbar">' + searchBox('tools', '搜索适配器 / 工具 / 路径 / 说明…') + '</div>' +
    '<div id="tbox-tools"></div></div></div>';

  setupT('tools', {
    items: tools, cols: 5, size: 20, empty: '没有匹配的适配器',
    head: '<tr><th>适配器</th><th>工具</th><th>状态</th><th>路径</th><th>说明</th></tr>',
    filter: (t, s) => (!s.f || (s.f === 'ready' ? t.ready : !t.ready)) && qMatch(s.q, [t.name, t.tool, t.path, t.description]),
    row: t => '<tr><td class="mono strong nowrap">' + esc(t.name) + '</td>' +
      '<td><span class="tag">' + esc(t.tool) + '</span></td>' +
      '<td>' + (t.ready ? stateBadge('就绪', 'ok') : stateBadge('缺失', 'err')) + '</td>' +
      '<td><div style="display:flex;align-items:center;gap:6px;max-width:330px">' +
        '<span class="ellip mono dim" style="max-width:290px" title="' + esc(t.path || '') + '">' + esc(t.path || '—') + '</span>' +
        (t.path ? copyIconBtn(t.path) : '') + '</div></td>' +
      '<td><span class="ellip t2" style="max-width:340px" title="' + esc(t.description || '') + '">' + esc(t.description || '') + '</span></td></tr>'
  });
  document.querySelectorAll('#toolsSeg button').forEach(b => b.classList.toggle('active', b.dataset.v === st.f));
  const custom = d.custom || [];
  const customRows = custom.map(c =>
    '<tr><td class="mono strong nowrap">' + esc(c.name) + '</td>' +
    '<td><div style="display:flex;align-items:center;gap:6px;max-width:480px"><span class="ellip mono dim" style="max-width:430px" title="' + esc(c.path) + '">' + esc(c.path) + '</span>' + copyIconBtn(c.path) + '</div></td>' +
    '<td>' + (c.exists ? stateBadge('可用', 'ok') : stateBadge('文件缺失', 'err')) + '</td>' +
    '<td><button class="btn btn-danger btn-sm" data-act="tool-del" data-name="' + esc(c.name) + '">删除</button></td></tr>').join('');
  document.getElementById('customToolBody').innerHTML = customRows || emptyRow(4, '尚未添加自定义工具', '点击右上角「添加自定义工具」注册任意可执行文件路径');
  vToolsExtras(seq);
}

/* 通知推送 */
async function vNotify(seq){
  const d = await api('/api/system/notify');
  if (seq !== renderSeq) return;
  const flat = (d.engagements || []).flatMap(e => (e.channels || []).map(c => ({eng: e.name, c})));
  const head = pageHead('notify', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  $('#main').innerHTML = head + `<div class="page-wrap"><div id="notifyPlatformBox"></div><div class="panel">
    <div class="panel-head"><div class="panel-title">交战 YAML 通知渠道 <span class="count-badge">${esc(flat.length)}</span></div>
      <span class="dim">${esc((d.engagements || []).length)} 个交战配置了渠道（只读视图，编辑请改 engagements/&lt;名称&gt;.yaml）</span></div>` +
    '<div class="toolbar">' + searchBox('notify', '搜索交战 / URL / 类型…') + '</div>' +
    '<div id="tbox-notify"></div></div></div>';
  setupT('notify', {
    items: flat, cols: 4, empty: '（无通知配置）', emptySub: '在 engagements/<名称>.yaml 中添加 notify 列表即可配置 Webhook 推送',
    head: '<tr><th>交战</th><th>渠道类型</th><th>Webhook URL</th><th>最低推送级别</th></tr>',
    filter: (it, s) => qMatch(s.q, [it.eng, it.c.type, it.c.url, it.c.min_severity]),
    row: it => '<tr><td class="strong">' + esc(it.eng) + '</td>' +
      '<td><span class="tag">' + esc(it.c.type) + '</span></td>' +
      '<td><div style="display:flex;align-items:center;gap:6px;max-width:440px"><span class="ellip mono dim" style="max-width:400px" title="' + esc(it.c.url) + '">' + esc(it.c.url || '—') + '</span>' +
        (it.c.url ? copyIconBtn(it.c.url) : '') + '</div></td>' +
      '<td>' + sev(it.c.min_severity || 'high') + '</td></tr>'
  });
  vNotifyExtras(seq);
}

/* 拦截规则与预授权 */
async function vRules(seq){
  if (!eng) return;
  const [d, wl] = await Promise.all([api(engURL('/rules')), api(engURL('/whitelist'))]);
  if (seq !== renderSeq) return;
  const rules = d.rules || [];
  const preauth = d.preauth || [];
  const blockedN = (d.blocked || []).length;
  const wlTotal = (wl.domains || []).length + (wl.cidrs || []).length + (wl.ips || []).length;
  const head = pageHead('rules',
    '<button class="btn btn-ghost" data-act="switch-tab" data-tab="approvals">审批记录' +
      (blockedN ? ' <span class="count-badge">' + esc(blockedN) + '</span>' : '') + '</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');

  $('#main').innerHTML = head + `<div class="page-wrap">
  <div id="rulesExtrasBox"></div>
  <div class="panel mb14">
    <div class="panel-head"><div class="panel-title">内置 / 扩展拦截规则 <span class="count-badge">${esc(rules.length)} 条</span></div>
      <span class="dim">工具执行前逐条匹配 · 防止真实破坏与越界</span></div>` +
    '<div class="toolbar">' + searchBox('rules', '搜索 ID / 说明 / 正则 / 适配器…') + '<span class="grow"></span><span class="dim">适配器标签可横向换行，正则完整展示</span></div>' +
  `<div id="tbox-rules"></div></div>
  <div class="panel mb14">
    <div class="panel-head"><div class="panel-title">白名单（范围白名单） <span class="count-badge">${esc(wlTotal)} 条</span></div>
      <span class="dim">deny-by-default：白名单外的目标一律拒绝</span></div>
    <div class="hint-text">范围白名单来自交战 YAML 的 <code>scope</code>（域名 / 网段 / IP）与面板追加；上方拦截规则是内置黑名单，下方预授权是审批放行白名单，范围白名单是工具可触达目标的硬边界。</div>
    <div class="composer-row" style="padding:14px 18px 4px">
      <span class="sel-wrap"><select id="wlKind" class="inp" style="width:150px"><option value="domain">域名 domain</option><option value="cidr">网段 cidr</option><option value="ip">IP 地址</option></select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg></span>
      <input id="wlValue" class="inp" placeholder="如 example.com / 10.0.0.0/24 / 1.2.3.4">
      <button class="btn btn-brand" id="wlAdd">添加白名单</button>
    </div>
    <div class="panel-body" id="wlBox" style="padding-top:6px"></div>
  </div>
  <div class="panel">
    <div class="panel-head"><div class="panel-title">预授权 <span class="count-badge">${esc(preauth.length)} 条</span></div>
      <div style="display:flex;align-items:center;gap:10px"><span class="dim">匹配 adapter + 参数正则的请求跳过拦截，并记入审计</span>
      <button class="btn btn-danger btn-sm" id="preClear">清空</button></div></div>
    <div class="hint-text">添加放行后，planner / worker 发起的匹配调用不再被内置规则拦截。默认 <code>.*</code> 表示放行该适配器的全部参数。</div>
    <div class="form-grid">
      <div class="form-field"><label for="preAdapter">适配器 adapter</label><input id="preAdapter" class="inp" placeholder="如 browser-action" autocomplete="off"></div>
      <div class="form-field"><label for="prePattern">参数正则 pattern</label><input id="prePattern" class="inp" placeholder=".*（默认全部参数）" autocomplete="off"></div>
      <div class="form-field"><label for="preNote">备注 note（可选）</label><input id="preNote" class="inp" placeholder="放行原因，写入审计" autocomplete="off"></div>
      <div class="form-actions"><button class="btn btn-brand" id="preAdd">添加放行</button></div>
    </div>
    <div class="tbl-wrap" style="border-top:1px solid var(--border)"><table class="tbl">
      <thead><tr><th style="width:190px">适配器</th><th>模式</th><th style="width:24%">备注</th><th style="width:175px">时间</th></tr></thead>
      <tbody id="preTbody"></tbody></table></div>
  </div></div>`;

  setupT('rules', {
    items: rules, cols: 4, size: 20, empty: '没有匹配的拦截规则',
    colgroup: '<col style="width:172px"><col style="width:230px"><col style="width:300px"><col style="width:360px">',
    head: '<tr><th>ID</th><th>说明</th><th>适用适配器</th><th>匹配模式</th></tr>',
    filter: (r, s) => qMatch(s.q, [r.id, r.description, r.pattern, (r.applies || []).join(' ')]),
    row: r => {
      const chips = (r.applies || []).map(a => '<span class="tag">' + esc(a) + '</span>').join('');
      return '<tr><td class="mono strong nowrap" style="vertical-align:top;padding-top:13px">' + esc(r.id) + '</td>' +
        '<td class="t2" style="min-width:170px;vertical-align:top;padding-top:13px">' + esc(r.description) + '</td>' +
        '<td style="vertical-align:top;padding-top:11px"><div class="tag-cloud">' + (chips || '<span class="dim">—</span>') + '</div></td>' +
        '<td style="min-width:260px"><span class="code-box">' + esc(r.pattern || '') + '</span></td></tr>';
    }
  });
  const preHtml = preauth.map(r =>
    '<tr><td><span class="tag">' + esc(r.adapter) + '</span></td>' +
    '<td><span class="code-box">' + esc(r.pattern || '') + '</span></td>' +
    '<td class="t2">' + esc(r.note || '—') + '</td>' +
    '<td class="mono dim nowrap">' + esc(r.created_ts || '') + '</td></tr>').join('');
  document.getElementById('preTbody').innerHTML = preHtml || emptyRow(4, '（暂无预授权）', '未添加预授权时，所有工具调用均受内置规则保护');

  const extraWl = wl.extra || {};
  const wlGroup = (label, key, vals, extraVals) => {
    if (!vals || !vals.length) return '';
    const chips = vals.map(v => {
      const isExtra = (extraVals || []).indexOf(v) !== -1;
      return '<span class="wl-chip"><span class="tag">' + esc(v) + '</span>' +
        (isExtra ? '<button class="wl-x" data-act="wl-del" data-kind="' + esc(key) + '" data-value="' + esc(v) + '" title="移除（面板添加）">×</button>'
                 : '<span class="dim" title="来自交战 YAML scope">yaml</span>') + '</span>';
    }).join('');
    return '<div class="wl-row"><span class="wl-label">' + esc(label) + '</span><div class="wl-chips">' + chips + '</div></div>';
  };
  const wlHtml = wlGroup('域名', 'domains', wl.domains, extraWl.domains) +
    wlGroup('网段', 'cidrs', wl.cidrs, extraWl.cidrs) +
    wlGroup('IP', 'ips', wl.ips, extraWl.ips);
  document.getElementById('wlBox').innerHTML = wlHtml || '<div class="empty" style="padding:12px 0">（白名单为空：所有目标都会被拒绝，请先添加范围）</div>';
  const doAddWl = async () => {
    const kind = document.getElementById('wlKind').value;
    const value = (document.getElementById('wlValue').value || '').trim();
    if (!value){ toast('请输入白名单值', 'err'); document.getElementById('wlValue').focus(); return; }
    try {
      const r = await postJSON(engURL('/whitelist'), {kind, value});
      toast(r.status === 'exists' ? '该条目已存在' : ('已加入白名单：' + value), r.status === 'exists' ? 'info' : 'ok');
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err');
    }
  };
  document.getElementById('wlAdd').onclick = doAddWl;
  document.getElementById('wlValue').onkeydown = ev => { if (enterKey(ev)) doAddWl(); };

  const doAddPre = async () => {
    const adapter = (document.getElementById('preAdapter').value || '').trim();
    if (!adapter){ toast('请先填写适配器 adapter', 'err'); document.getElementById('preAdapter').focus(); return; }
    const pattern = (document.getElementById('prePattern').value || '').trim() || '.*';
    const note = (document.getElementById('preNote').value || '').trim();
    try {
      await postJSON(engURL('/preauth'), {adapter, pattern, note});
      toast('已添加预授权：' + adapter, 'ok');
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err');
    }
  };
  document.getElementById('preAdd').onclick = doAddPre;
  ['preAdapter', 'prePattern', 'preNote'].forEach(id => {
    document.getElementById(id).onkeydown = ev => { if (enterKey(ev)) doAddPre(); };
  });
  document.getElementById('preClear').onclick = async () => {
    if (!preauth.length){ toast('当前没有可清空的预授权', 'info'); return; }
    const ok = await confirmBox('清空全部预授权？',
      '将移除当前交战下的 ' + preauth.length + ' 条预授权规则，恢复严格拦截。此操作会记入审计日志。', '确认清空');
    if (!ok) return;
    try {
      await api(engURL('/preauth'), {method: 'DELETE'});
      toast('已清空预授权', 'ok');
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('清空失败：' + (e && e.message ? e.message : e), 'err');
    }
  };
  vRulesExtras(seq);
}

/* 审批记录 */
async function vApprovals(seq){
  if (!eng) return;
  const d = await api(engURL('/rules'));
  if (seq !== renderSeq) return;
  const blocked = d.blocked || [];
  const head = pageHead('approvals',
    '<button class="btn btn-ghost" data-act="switch-tab" data-tab="rules">拦截规则与预授权</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  $('#main').innerHTML = head + `<div class="page-wrap"><div id="pendingBox"></div><div class="panel">
    <div class="panel-head"><div class="panel-title">拦截 / 拒绝记录 <span class="count-badge">${esc(blocked.length)}</span></div>
      <span class="dim">来自审计链 ok=false 的最近 ${esc(blocked.length)} 条记录</span></div>` +
    '<div class="toolbar">' + searchBox('approvals', '搜索适配器 / 说明…') + '</div>' +
    '<div id="tbox-approvals"></div></div></div>';
  setupT('approvals', {
    items: blocked, cols: 3, size: 20, empty: '（暂无拦截记录）', emptySub: '工具调用被护栏规则拦截时会显示在这里',
    head: '<tr><th style="width:185px">时间</th><th style="width:180px">适配器</th><th>拦截说明</th></tr>',
    filter: (b, s) => qMatch(s.q, [b.ts, b.adapter, b.note]),
    row: b => '<tr><td class="mono dim nowrap">' + esc(b.ts) + '</td>' +
      '<td><span class="tag">' + esc(b.adapter) + '</span></td>' +
      '<td class="t2" style="overflow-wrap:anywhere">' + esc(b.note) + '</td></tr>'
  });
  vPendingExtras(seq);
}

/* 审计日志 */
async function vLogs(seq){
  if (!eng) return;
  const d = await api(engURL('/audit?tail=200'));
  if (seq !== renderSeq) return;
  const entries = (d.entries || []).slice().reverse();
  const head = pageHead('logs', '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  $('#main').innerHTML = head + `<div class="page-wrap"><div id="runtimeLogsBox"></div><div class="panel">
    <div class="panel-head"><div class="panel-title">审计日志 <span class="count-badge">最近 ${esc(entries.length)} 条</span></div>
      <span class="dim">防篡改哈希链 · 点击复制按钮复制完整哈希</span></div>` +
    '<div class="toolbar">' + searchBox('logs', '搜索适配器 / 说明 / 哈希…') +
      selectFilter('logs', 'f', '<option value="">全部状态</option><option value="ok">仅成功 ok</option><option value="fail">仅失败 fail</option>') + '</div>' +
    '<div id="tbox-logs"></div></div></div>';
  setupT('logs', {
    items: entries, cols: 5, size: 20, empty: '（暂无匹配日志）',
    head: '<tr><th style="width:185px">时间</th><th style="width:170px">适配器</th><th style="width:90px">状态</th><th>说明</th><th style="width:180px">hash</th></tr>',
    filter: (e, s) => (!s.f || (s.f === 'ok' ? !!e.ok : !e.ok)) && qMatch(s.q, [e.ts, e.adapter, e.note, e.hash]),
    row: e => '<tr><td class="mono dim nowrap">' + esc(e.ts || '') + '</td>' +
      '<td><span class="tag">' + esc(e.adapter || '') + '</span></td>' +
      '<td>' + (e.ok ? statusPill('ok', 'ok') : statusPill('fail', 'err')) + '</td>' +
      '<td class="t2" style="overflow-wrap:anywhere">' + esc(e.note || '') + '</td>' +
      '<td><div style="display:flex;align-items:center;gap:4px"><code class="mono t2">' + esc((e.hash || '').slice(0, 12)) + '</code>' +
        (e.hash ? copyIconBtn(e.hash) : '') + '</div></td></tr>'
  });
  vLogsExtras(seq);
}

/* 系统配置 */
async function vConfig(seq){
  const d = await api('/api/system/config');
  if (seq !== renderSeq) return;
  const src = d.panel_token_source || '';
  const kvStack = (label, val) => '<div class="kv-item"><div class="kv-label">' + esc(label) + '</div>' +
    '<div class="kv-val"><span class="code-box">' + esc(val) + '</span>' + copyIconBtn(val) + '</div></div>';
  const head = pageHead('config', '', '系统配置', '面板运行参数、目录路径与快捷键 · 只读视图（修改请通过环境变量或启动参数）');
  $('#main').innerHTML = head + `<div class="page-wrap">
  <div class="grid2 eq">
    <div class="panel"><div class="panel-head"><div class="panel-title">运行参数</div>
      <span class="tag">v${esc(d.version || '')}</span></div>
      <div class="panel-body"><dl class="kv">
        <dt>版本</dt><dd class="mono">Camty ${esc(d.version)}</dd>
        <dt>面板默认端口</dt><dd class="mono">${esc(d.panel_port_default)}</dd>
        <dt>Token 来源</dt><dd>` +
          (src === 'CAMTY_PANEL_TOKEN' ? '<span class="tag">CAMTY_PANEL_TOKEN</span>' : stateBadge('自动生成随机 token', 'ok')) +
        `<div class="dim" style="margin-top:6px">${esc(src === 'CAMTY_PANEL_TOKEN' ? '当前使用环境变量指定的固定令牌' : '未设置 CAMTY_PANEL_TOKEN，启动时已随机生成并打印到 stderr')}</div></dd>
      </dl>
      <div class="callout" style="margin:18px 0 0;border-color:var(--border-strong);background:var(--surface-2);color:var(--text-2)">
        所有 <code>/api/*</code> 接口均要求 Bearer Token（SSE 支持 <code>?token=</code>）。令牌仅存于当前标签页 sessionStorage，服务重启后如为自动生成模式将失效并退回登录页。
      </div></div></div>
    <div class="panel"><div class="panel-head"><div class="panel-title">目录与路径</div>
      <span class="dim">点击右侧图标复制完整路径</span></div>
      <div class="panel-body"><div class="kv-stack">` +
        kvStack('工作目录 cwd', d.cwd || '') + kvStack('交战配置目录', d.engagements_dir || '') + kvStack('Vault 密钥文件', d.vault || '') +
      `</div></div></div>
  </div>
  <div class="panel"><div class="panel-head"><div class="panel-title">快捷键与交互</div></div>
    <div class="panel-body grid3">
      <div><div class="mono strong" style="margin-bottom:6px">Ctrl / ⌘ + K</div><div class="t2">打开命令面板：快速跳转页面、切换交战、执行快捷操作</div></div>
      <div><div class="mono strong" style="margin-bottom:6px">Esc</div><div class="t2">关闭详情抽屉、确认弹窗或命令面板</div></div>
      <div><div class="mono strong" style="margin-bottom:6px">Enter</div><div class="t2">注入转向指令、发送侧问、提交预授权或黑板写入</div></div>
    </div></div>
  </div></div>`;
}
"""
PAGE += r"""

/* 控制台表单：LLM Provider / 用户技能 / 自定义工具 */
const LLM_KIND_HINTS = {
  openai: 'https://api.openai.com/v1',
  responses: 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com',
  google: 'https://generativelanguage.googleapis.com/v1beta'
};
const LLM_KIND_LABELS = {
  openai: 'openai · Chat Completions',
  responses: 'responses · OpenAI Responses 原生',
  anthropic: 'anthropic · Messages 原生',
  google: 'google · Gemini 原生'
};
function openLlmForm(p){
  const isEdit = !!p;
  const cur = p || {name: '', kind: 'openai', base_url: '', models: {}};
  const models = cur.models || {};
  const kinds = (lastLlmKinds && lastLlmKinds.length) ? lastLlmKinds : ['openai', 'responses', 'anthropic', 'google'];
  const kindOpts = kinds.map(k => '<option value="' + esc(k) + '"' + (k === (cur.kind || 'openai') ? ' selected' : '') + '>' +
    esc(LLM_KIND_LABELS[k] || k) + '</option>').join('');
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="llmName">名称 name</label>' +
    '<input id="llmName" class="inp" value="' + esc(cur.name || '') + '"' + (isEdit ? ' disabled' : '') + ' placeholder="如 openai / claude / gemini" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="llmKind">协议 kind</label>' +
    '<select id="llmKind" class="inp" style="width:100%">' + kindOpts + '</select></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="llmBase">Base URL</label>' +
    '<input id="llmBase" class="inp" value="' + esc(cur.base_url || '') + '" placeholder="' + esc(LLM_KIND_HINTS[cur.kind || 'openai'] || '') + '" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="llmKey">API Key</label>' +
    '<input id="llmKey" class="inp" type="password" autocomplete="new-password" placeholder="' + esc(isEdit ? '已设置（留空保持不变）' : '粘贴 API Key') + '"></div>' +
    '<div class="sec-h">角色模型（留空表示该角色不使用此 Provider）</div>' +
    '<div class="grid2 eq">' +
      '<div class="form-field"><label>recon</label><input id="llmModelRecon" class="inp" value="' + esc(models.recon || '') + '"></div>' +
      '<div class="form-field"><label>decide</label><input id="llmModelDecide" class="inp" value="' + esc(models.decide || '') + '"></div>' +
      '<div class="form-field"><label>report</label><input id="llmModelReport" class="inp" value="' + esc(models.report || '') + '"></div>' +
      '<div class="form-field"><label>default（兜底）</label><input id="llmModelDefault" class="inp" value="' + esc(models.default || '') + '"></div>' +
    '</div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="llmSaveBtn">保存 Provider</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button>' +
    '<span class="dim">保存后立即写入当前 Vault</span></div>';
  openDrawer(isEdit ? ('编辑 Provider · ' + (cur.name || '')) : '新增 Provider', '支持 openai / responses / anthropic / google 四种协议', body);
  const kindSel = document.getElementById('llmKind');
  const baseInp = document.getElementById('llmBase');
  if (kindSel && baseInp){
    kindSel.onchange = () => { baseInp.placeholder = LLM_KIND_HINTS[kindSel.value] || ''; };
  }
  document.getElementById('llmSaveBtn').onclick = async () => {
    const name = (document.getElementById('llmName').value || '').trim();
    const kind = document.getElementById('llmKind').value;
    const baseUrl = (document.getElementById('llmBase').value || '').trim();
    const apiKey = (document.getElementById('llmKey').value || '').trim();
    const mdl = {
      recon: (document.getElementById('llmModelRecon').value || '').trim(),
      decide: (document.getElementById('llmModelDecide').value || '').trim(),
      report: (document.getElementById('llmModelReport').value || '').trim(),
      default: (document.getElementById('llmModelDefault').value || '').trim()
    };
    if (!name){ toast('请填写 Provider 名称', 'err'); return; }
    if (!baseUrl){ toast('请填写 Base URL', 'err'); return; }
    const btn = document.getElementById('llmSaveBtn');
    btn.disabled = true;
    try {
      await postJSON('/api/system/llm', {name, kind, base_url: baseUrl, api_key: apiKey, models: mdl});
      toast('已保存 Provider：' + name, 'ok');
      closeOverlay();
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err');
      btn.disabled = false;
    }
  };
}
function openSkillForm(skill){
  const isEdit = !!skill;
  const cur = skill || {name: '', description: '', body: ''};
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="skName">技能标识（目录名）</label>' +
    '<input id="skName" class="inp" value="' + esc(cur.name || '') + '"' + (isEdit ? ' disabled' : '') + ' placeholder="如 my-web-checklist（字母/数字/._-）" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="skDesc">描述 description</label>' +
    '<input id="skDesc" class="inp" value="' + esc(cur.description || '') + '" placeholder="一句话说明技能能力与使用场景"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="skBody">正文（Markdown）</label>' +
    '<textarea id="skBody" class="inp-area" placeholder="步骤、命令、检查清单…">' + esc(cur.body || '') + '</textarea></div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="skSaveBtn">保存技能</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button>' +
    '<span class="dim">写入 ~/.camty/skills/&lt;名称&gt;/SKILL.md，skill-lookup 立即可检索</span></div>';
  openDrawer(isEdit ? ('编辑技能 · ' + (cur.name || '')) : '新增技能', '用户技能目录：~/.camty/skills', body);
  document.getElementById('skSaveBtn').onclick = async () => {
    const name = (document.getElementById('skName').value || '').trim();
    const description = (document.getElementById('skDesc').value || '').trim();
    const bodyText = (document.getElementById('skBody').value || '').trim();
    if (!name){ toast('请填写技能标识', 'err'); return; }
    if (!description){ toast('请填写描述', 'err'); return; }
    const btn = document.getElementById('skSaveBtn');
    btn.disabled = true;
    try {
      await postJSON('/api/system/skills', {name, description, body: bodyText});
      toast('已保存技能：' + name, 'ok');
      closeOverlay();
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err');
      btn.disabled = false;
    }
  };
}
function openSkillImportForm(){
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="skImportFiles">选择文件（.zip 或 .md，可多选）</label>' +
    '<input id="skImportFiles" class="inp" type="file" accept=".zip,.md,.markdown,.txt" multiple style="width:100%;padding:8px 10px"></div>' +
    '<div class="hint-text" style="margin-bottom:12px">' +
    '<b>ZIP 压缩包</b>：自动定位最浅层的 SKILL.md 作为技能根，解压释放该目录下的全部文件（references/scripts 等子目录一并保留）。<br>' +
    '<b>Markdown 文件</b>：读取 frontmatter 的 name / description 与正文，生成 SKILL.md。<br>' +
    '技能名取自 frontmatter <code>name</code>，缺失时取压缩包内目录名或文件名；同名内置技能不可覆盖。</div>' +
    '<label style="display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:var(--text-2);margin-bottom:10px">' +
    '<input id="skImportOverwrite" type="checkbox"> 覆盖已存在的同名用户技能</label>' +
    '<div id="skImportResult" class="mt14"></div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="skImportGo">开始导入</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">关闭</button>' +
    '<span class="dim">导入到 ~/.camty/skills/&lt;名称&gt;/，skill-lookup 立即可检索</span></div>';
  openDrawer('导入技能', '从 ZIP 压缩包或 Markdown 文件安装用户技能', body);
  document.getElementById('skImportGo').onclick = async () => {
    const inp = document.getElementById('skImportFiles');
    const files = Array.from(inp.files || []);
    if (!files.length){ toast('请选择要导入的 .zip 或 .md 文件', 'err'); return; }
    const overwrite = document.getElementById('skImportOverwrite').checked;
    const fd = new FormData();
    files.forEach(f => fd.append('file', f));
    const token = sessionStorage.getItem('camty_token') || '';
    const btn = document.getElementById('skImportGo');
    btn.disabled = true;
    try {
      const r = await fetch('/api/platform/skills/import?overwrite=' + (overwrite ? 'true' : 'false'), {
        method: 'POST', headers: token ? {'Authorization': 'Bearer ' + token} : {}, body: fd
      });
      let data = null;
      try { data = await r.json(); } catch(e) { data = null; }
      if (!r.ok){
        const msg = (data && data.detail) ? String(data.detail) : ('HTTP ' + r.status);
        toast('导入失败：' + msg, 'err');
        document.getElementById('skImportResult').innerHTML = '<div class="callout">' + esc(msg) + '</div>';
        btn.disabled = false;
        return;
      }
      const imported = data.imported || [];
      const errors = data.errors || [];
      const okRows = imported.map(x =>
        '<div class="mini-row"><span class="tag t-brand">' + esc(x.name) + '</span>' +
        '<span style="margin-left:8px">' + esc(x.description || '') + '</span>' +
        '<span class="dim mono" style="margin-left:auto">' + esc(x.files) + ' 个文件' + (x.overwritten ? ' · 已覆盖' : '') + '</span></div>').join('');
      const errRows = errors.map(x => '<div class="callout" style="margin-top:8px">' + esc(x) + '</div>').join('');
      document.getElementById('skImportResult').innerHTML =
        '<div class="sec-h">导入结果</div><div class="mini-list">' + (okRows || '') + '</div>' + errRows;
      toast(imported.length ? ('已导入 ' + imported.length + ' 个技能') : '导入失败', imported.length ? 'ok' : 'err');
      if (imported.length){ loadEngs().catch(() => {}); }
      btn.disabled = false;
    } catch (e) {
      toast('导入失败：' + (e && e.message ? e.message : e), 'err');
      btn.disabled = false;
    }
  };
}
function openEngineDialog(){
  if (!engList.length){
    openDrawer('启动引擎', '没有可用的交战配置',
      '<div class="empty">请先在 engagements/ 目录下添加交战 YAML 配置</div>');
    return;
  }
  let opts = '<option value="">请选择要启动的交战…</option>';
  engList.forEach(e => {
    const running = e.engine === 'running' ? ' · 运行中' : '';
    opts += '<option value="' + esc(e.name) + '"' + (e.name === eng ? ' selected' : '') + '>' +
      esc(e.name) + (e.pack_title ? ' · ' + esc(e.pack_title) : '') + esc(running) + '</option>';
  });
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="engLaunchSel">交战 engagement</label>' +
    '<select id="engLaunchSel" class="inp" style="width:100%">' + opts + '</select></div>' +
    '<div class="grid2 eq">' +
      '<div class="form-field"><label for="engLaunchWorkers">并行 Worker 数</label>' +
      '<input id="engLaunchWorkers" class="inp" type="number" min="1" max="16" value="4"></div>' +
      '<div class="form-field"><label for="engLaunchBudget">总步数预算</label>' +
      '<input id="engLaunchBudget" class="inp" type="number" min="1" value="80"></div>' +
    '</div>' +
    '<div style="display:flex;gap:18px;flex-wrap:wrap;margin:14px 0 4px">' +
      '<label style="display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:var(--text-2)"><input id="engLaunchAgent" type="checkbox" checked> 多智能体团队（planner + workers）</label>' +
      '<label style="display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:var(--text-2)"><input id="engLaunchTraffic" type="checkbox"> 流量留痕（MITM 代理 :8899）</label>' +
    '</div>' +
    '<div class="hint-text" style="padding:8px 0 0">引擎在后台运行，可在仪表盘查看实时活动流与引擎状态；同一交战重复启动会返回 already-running。</div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="engLaunchGo">启动引擎</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button></div>';
  openDrawer('启动引擎', '选择交战并配置引擎参数', body);
  const sel = document.getElementById('engLaunchSel');
  if (sel && !sel.value && engList.length === 1) sel.value = engList[0].name;
  document.getElementById('engLaunchGo').onclick = async () => {
    const name = (document.getElementById('engLaunchSel').value || '').trim();
    if (!name){ toast('请选择要启动的交战', 'err'); return; }
    const workers = Math.max(1, Math.min(16, parseInt(document.getElementById('engLaunchWorkers').value || '4', 10) || 4));
    const budget = Math.max(1, parseInt(document.getElementById('engLaunchBudget').value || '80', 10) || 80);
    const agent = document.getElementById('engLaunchAgent').checked;
    const traffic = document.getElementById('engLaunchTraffic').checked;
    const btn = document.getElementById('engLaunchGo');
    btn.disabled = true;
    try {
      const r = await postJSON('/api/engagements/' + encodeURIComponent(name) + '/engine',
        {agent, workers, budget, traffic});
      toast('引擎：' + ((r && r.status) || 'ok') + ' · ' + name, (r && r.status) === 'error' ? 'err' : 'ok');
      closeOverlay();
      if (eng !== name){
        eng = name;
        sessionStorage.setItem('camty_eng', eng);
        $('#engSel').value = eng;
        liveMap = {};
        qaSel = 0;
        Object.keys(tstate).forEach(k => { delete tstate[k]; });
      }
      switchTab('dash');
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('启动引擎失败：' + (e && e.message ? e.message : e), 'err');
      btn.disabled = false;
    }
  };
}
function openToolForm(){
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="toolName">工具名（适配器 binary 名或自定义命令名）</label>' +
    '<input id="toolName" class="inp" placeholder="如 nuclei / httpx / 自定义名称" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="toolPath">可执行文件路径</label>' +
    '<input id="toolPath" class="inp" placeholder="如 E:/AI tools/nuclei/nuclei.exe" autocomplete="off"></div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="toolSaveBtn">保存工具</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button>' +
    '<span class="dim">保存到 tools.local.json（已加入 .gitignore）</span></div>';
  openDrawer('添加自定义工具', '把任意可执行文件注册给适配器或 CLI 使用', body);
  document.getElementById('toolSaveBtn').onclick = async () => {
    const name = (document.getElementById('toolName').value || '').trim();
    const path = (document.getElementById('toolPath').value || '').trim();
    if (!name || !path){ toast('请填写工具名与路径', 'err'); return; }
    const btn = document.getElementById('toolSaveBtn');
    btn.disabled = true;
    try {
      await postJSON('/api/system/tools', {name, path});
      toast('已添加自定义工具：' + name, 'ok');
      closeOverlay();
      render();
    } catch (e) {
      if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err');
      btn.disabled = false;
    }
  };
}

/* 报告与命令面板 */
function openReport(){
  if (!eng){ toast('请先选择交战', 'info'); return; }
  const token = sessionStorage.getItem('camty_token') || '';
  window.open(engURL('/report') + '?token=' + encodeURIComponent(token), '_blank', 'noopener');
}
let palAll = [];
let palFiltered = [];
let palIdx = 0;
function buildPalette(){
  palAll = [];
  Object.keys(TAB_META).forEach(k => {
    palAll.push({group: '页面导航', label: TAB_META[k][0], hint: TAB_META[k][1], icon: titleIcon(k), run: () => switchTab(k)});
  });
  engList.forEach(e => {
    palAll.push({group: '切换交战', label: e.name, hint: (e.pack_title || '') + (e.name === eng ? ' · 当前交战' : ''),
      icon: titleIcon('assets'),
      run: () => {
        eng = e.name;
        sessionStorage.setItem('camty_eng', eng);
        $('#engSel').value = eng;
        Object.keys(tstate).forEach(k => { delete tstate[k]; });
        qaSel = 0;
        switchTab('dash');
      }});
  });
  const cross = titleIcon('rules');
  palAll.push({group: '快捷操作', label: '启动引擎…', hint: '选择交战并配置参数后启动', icon: titleIcon('commands'), run: openEngineDialog});
  palAll.push({group: '快捷操作', label: '导出当前交战报告', hint: '在新标签页打开 HTML 报告', icon: SVG.report, run: openReport});
  palAll.push({group: '快捷操作', label: '注入转向指令（人在环路）', hint: '聚焦顶栏转向输入框', icon: cross, run: () => $('#steerInput').focus()});
  palAll.push({group: '快捷操作', label: '切换深色 / 浅色主题', hint: '切换界面外观', icon: SVG.moon, run: () => $('#themeBtn').click()});
  palAll.push({group: '快捷操作', label: '退出登录', hint: '清除当前标签页令牌并返回登录页', icon: SVG.close, run: logout});
}
function openPalette(){
  buildPalette();
  const root = document.getElementById('overlayRoot');
  root.innerHTML = '<div class="backdrop" data-act="close-modal"></div>' +
    '<div class="palette" role="dialog" aria-modal="true" aria-label="命令面板">' +
    '<div class="palette-input">' + SVG.search + '<input id="palInput" placeholder="搜索页面、交战或快捷操作…" autocomplete="off">' +
    '<kbd>Esc</kbd></div><div class="palette-list" id="palList"></div></div>';
  const inp = document.getElementById('palInput');
  palIdx = 0;
  renderPalList('');
  inp.oninput = () => { palIdx = 0; renderPalList(inp.value); };
  inp.onkeydown = ev => {
    if (ev.key === 'ArrowDown'){ ev.preventDefault(); palIdx = Math.min(palFiltered.length - 1, palIdx + 1); renderPalList(inp.value, true); }
    else if (ev.key === 'ArrowUp'){ ev.preventDefault(); palIdx = Math.max(0, palIdx - 1); renderPalList(inp.value, true); }
    else if (ev.key === 'Enter'){
      ev.preventDefault();
      const item = palFiltered[palIdx];
      if (item){ closeOverlay(); item.run(); }
    }
  };
  document.getElementById('palList').onclick = ev => {
    const b = ev.target.closest('[data-pi]');
    if (!b) return;
    const item = palFiltered[Number(b.dataset.pi)];
    if (item){ closeOverlay(); item.run(); }
  };
  inp.focus();
}
function renderPalList(q, keepScroll){
  const listEl = document.getElementById('palList');
  if (!listEl) return;
  const needle = String(q || '').trim().toLowerCase();
  palFiltered = palAll.filter(it => !needle ||
    (it.label + ' ' + it.hint + ' ' + it.group).toLowerCase().indexOf(needle) !== -1).slice(0, 60);
  if (palIdx >= palFiltered.length) palIdx = Math.max(0, palFiltered.length - 1);
  let html = '', lastGroup = '';
  palFiltered.forEach((it, i) => {
    if (it.group !== lastGroup){ html += '<div class="p-group">' + esc(it.group) + '</div>'; lastGroup = it.group; }
    html += '<button class="p-item' + (i === palIdx ? ' sel' : '') + '" data-pi="' + esc(i) + '">' + it.icon +
      '<span>' + esc(it.label) + '</span><span class="p-hint">' + esc(it.hint) + '</span></button>';
  });
  listEl.innerHTML = html || '<div class="p-empty">没有匹配的结果</div>';
  if (!keepScroll) listEl.scrollTop = 0;
  const sel = listEl.querySelector('.p-item.sel');
  if (sel && sel.scrollIntoView) sel.scrollIntoView({block: 'nearest'});
}
function togglePalette(){
  if (document.getElementById('palInput')) closeOverlay();
  else openPalette();
}

/* 全局事件委托（只绑定一次，不受局部重绘影响） */
document.addEventListener('click', ev => {
  const t = ev.target;
  if (!t || !t.closest) return;
  const cp = t.closest('[data-copy]');
  if (cp){ ev.stopPropagation(); copyText(cp.dataset.copy || ''); return; }

  const pg = t.closest('[data-pgk]');
  if (pg){
    const k = pg.dataset.pgk, st = tstate[k];
    if (st){ st.page += (pg.dataset.pg === 'prev' ? -1 : 1); drawT(k); }
    return;
  }
  const qa = t.closest('[data-qa]');
  if (qa){ qaSel = Number(qa.dataset.qa); renderQaList(); renderQaThread(); return; }

  const b = t.closest('[data-act]');
  if (!b) return;
  const act = b.dataset.act;
  if (act === 'close-modal') closeOverlay();
  else if (act === 'switch-tab') switchTab(b.dataset.tab);
  else if (act === 'refresh') render();
  else if (act === 'report') openReport();
  else if (act === 'retest') runRetest(b.dataset.fid);
  else if (act === 'finding') showFinding(b.dataset.fid);
  else if (act === 'traffic') showTraffic(Number(b.dataset.i));
  else if (act === 'cmd') showCmd(Number(b.dataset.id));
  else if (act === 'gview'){ graphView = b.dataset.v || 'nodes'; drawGraphTable(); }
  else if (act === 'tool-seg'){
    const st = tGet('tools'); st.f = b.dataset.v || ''; st.page = 1;
    document.querySelectorAll('#toolsSeg button').forEach(x => x.classList.toggle('active', x.dataset.v === st.f));
    drawT('tools');
  }
  else if (act === 'pick-eng'){
    const name = b.dataset.eng || '';
    if (name){
      eng = name;
      sessionStorage.setItem('camty_eng', eng);
      $('#engSel').value = eng;
      liveMap = {};
      qaSel = 0;
      Object.keys(tstate).forEach(k => { delete tstate[k]; });
      render();
    }
  }
  else if (act === 'llm-add') openLlmForm(null);
  else if (act === 'llm-edit'){
    const p = lastLlmProviders.find(x => x.name === (b.dataset.name || ''));
    if (p) openLlmForm(p); else toast('未找到 Provider', 'err');
  }
  else if (act === 'llm-del'){
    const name = b.dataset.name || '';
    (async () => {
      const ok = await confirmBox('删除 Provider？', '将从 Vault 中移除 ' + name + ' 及其角色模型配置，不可恢复。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/system/llm/' + encodeURIComponent(name), {method: 'DELETE'});
        toast('已删除 Provider：' + name, 'ok');
        render();
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err');
      }
    })();
  }
  else if (act === 'llm-test'){
    const name = b.dataset.name || '';
    (async () => {
      toast('正在测试 ' + name + '…', 'info');
      try {
        const r = await postJSON('/api/system/llm/test', {name});
        toast('测试通过 [' + (r.model || '') + ']：' + ((r.reply || '').slice(0, 80) || 'OK'), 'ok');
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('测试失败：' + (e && e.message ? e.message : e), 'err');
      }
    })();
  }
  else if (act === 'skill-add') openSkillForm(null);
  else if (act === 'skill-edit'){
    const dir = b.dataset.dir || '';
    (async () => {
      try {
        const detail = await api('/api/system/skills/' + encodeURIComponent(dir));
        openSkillForm({name: detail.dir || dir, description: detail.description || '', body: detail.body || ''});
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('读取失败：' + (e && e.message ? e.message : e), 'err');
      }
    })();
  }
  else if (act === 'skill-del'){
    const dir = b.dataset.dir || '';
    (async () => {
      const ok = await confirmBox('删除用户技能？', '将删除 ~/.camty/skills/' + dir + ' 及其 SKILL.md，不可恢复。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/system/skills/' + encodeURIComponent(dir), {method: 'DELETE'});
        toast('已删除技能：' + dir, 'ok');
        render();
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err');
      }
    })();
  }
  else if (act === 'tool-add') openToolForm();
  else if (act === 'tool-del'){
    const name = b.dataset.name || '';
    (async () => {
      const ok = await confirmBox('删除自定义工具？', '将移除工具映射 ' + name + '（不删除磁盘上的可执行文件）。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/system/tools/' + encodeURIComponent(name), {method: 'DELETE'});
        toast('已删除自定义工具：' + name, 'ok');
        render();
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err');
      }
    })();
  }
  else if (act === 'wl-del'){
    const kind = b.dataset.kind || '';
    const value = b.dataset.value || '';
    (async () => {
      try {
        await api(engURL('/whitelist') + '?kind=' + encodeURIComponent(kind) + '&value=' + encodeURIComponent(value), {method: 'DELETE'});
        toast('已移除白名单：' + value, 'ok');
        render();
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('移除失败：' + (e && e.message ? e.message : e), 'err');
      }
    })();
  }
});
document.addEventListener('input', ev => {
  const el = ev.target;
  if (!el || !el.dataset || !el.dataset.tk || el.tagName === 'SELECT') return;
  const k = el.dataset.tk;
  if (!tstate[k]) return;
  tstate[k][el.dataset.tp || 'q'] = el.value;
  tstate[k].page = 1;
  drawT(k);
});
document.addEventListener('change', ev => {
  const el = ev.target;
  if (!el || !el.dataset || !el.dataset.tk) return;
  const k = el.dataset.tk;
  if (!tstate[k]) return;
  const p = el.dataset.tp || 'q';
  tstate[k][p] = p === 'size' ? (Number(el.value) || 20) : el.value;
  tstate[k].page = 1;
  drawT(k);
});
document.addEventListener('keydown', ev => {
  if ((ev.ctrlKey || ev.metaKey) && (ev.key || '').toLowerCase() === 'k'){
    ev.preventDefault(); togglePalette(); return;
  }
  if (ev.key === 'Escape'){
    if (document.getElementById('overlayRoot').children.length) closeOverlay();
    else document.body.classList.remove('side-open');
  }
});

/* 顶栏与侧栏控件 */
$('#engSel').onchange = () => {
  eng = $('#engSel').value || '';
  if (eng) sessionStorage.setItem('camty_eng', eng);
  else sessionStorage.removeItem('camty_eng');
  liveMap = {};
  qaSel = 0;
  Object.keys(tstate).forEach(k => { delete tstate[k]; });
  closeOverlay();
  if (!eng) updateNavBadges(0, 0);
  render();
};
$('#logoutBtn').onclick = logout;
document.querySelectorAll('nav button').forEach(b => { b.onclick = () => switchTab(b.dataset.tab); });
$('#collapseBtn').onclick = () => {
  if (window.innerWidth <= 960) document.body.classList.toggle('side-open');
  else {
    document.body.classList.toggle('side-mini');
    sessionStorage.setItem('camty_side', document.body.classList.contains('side-mini') ? 'mini' : 'full');
  }
};
$('#sideBackdrop').onclick = () => document.body.classList.remove('side-open');
$('#paletteBtn').onclick = openPalette;
$('#paletteKbd').textContent = /Mac|iPhone|iPad/.test(navigator.platform || '') ? '⌘ K' : 'Ctrl K';
if (sessionStorage.getItem('camty_side') === 'mini' && window.innerWidth > 960) document.body.classList.add('side-mini');

function renderThemeIcon(){
  const cur = document.documentElement.getAttribute('data-theme') === 'light' ? 'light' : 'dark';
  $('#themeBtn').innerHTML = cur === 'dark' ? SVG.sun : SVG.moon;
}
renderThemeIcon();
$('#themeBtn').onclick = () => {
  const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  sessionStorage.setItem('camty_theme', next);
  renderThemeIcon();
  if (activeTab() === 'assets') render();
};

$('#steerInput').onkeydown = async ev => {
  if (!enterKey(ev) || !eng) return;
  const msg = ev.target.value.trim();
  if (!msg) return;
  try {
    await postJSON(engURL('/steer'), {message: msg});
    ev.target.value = '';
    toast('已注入转向：' + msg.slice(0, 40), 'ok');
  } catch (e) {
    if (String(e && e.message) !== 'unauthorized') toast('注入转向失败：' + (e && e.message ? e.message : e), 'err');
  }
};
$('#engineBtn').onclick = openEngineDialog;
const _engStopBtn = $('#engineStopBtn');
if (_engStopBtn) _engStopBtn.onclick = async () => {
  if (!eng){ toast('请先选择交战', 'info'); return; }
  const ok = await confirmBox('停止引擎？', '将向 ' + eng + ' 的引擎写入停止标记，引擎在当前批次结束后收束。', '确认停止');
  if (!ok) return;
  try {
    await postJSON(engURL('/control'), {action: 'stop'});
    toast('已发送停止指令', 'ok');
  } catch (e) {
    if (String(e && e.message) !== 'unauthorized') toast('停止失败：' + (e && e.message ? e.message : e), 'err');
  }
};

if (!sessionStorage.getItem('camty_token')) {
  location.replace('/login');
} else {
  api('/api/system/config').then(c => {
    const sv = document.getElementById('sideVer');
    if (sv && c && c.version) sv.textContent = 'Camty v' + c.version;
  }).catch(() => {});
  loadEngs().then(render).catch(e => {
    if (String(e && e.message) === 'unauthorized') return;
    $('#main').innerHTML = '<div class="page-wrap"><div class="panel"><div class="empty">无法加载交战列表：' +
      esc(e && e.message ? e.message : e) + '<div style="margin-top:12px"><button class="btn btn-primary btn-sm" data-act="refresh">重试</button></div></div></div></div>';
  });
}

/* ===================== 平台能力视图（Agent / MCP / LLM 录制 / 工作空间 / 资产同步 / 自由对话 / 任务管理 / 资产拦截 / 审批队列） ===================== */

let lastAgents = [];
let lastAgentDetail = null;
let lastMcpServers = [];
let lastLlmRec = null;
let wsState = { path: '', entries: [], engagement: '' };
let chatConvs = [];
let chatCur = -1;
let chatMessages = [];
let syncProjects = [];
let syncTasks = [];
let syncSel = {};
let syncDimension = 'project';
let lastPlatformChannels = [];
let lastDeliveries = [];
let lastPending = [];
let lastAssetRules = [];
let lastTaskRules = [];
let lastTaskMeta = {};
let lastCategories = [];
let lastTemplates = [];
let lastArchives = [];
let lastToolOverrides = {};
let lastRuntimeLogs = [];
let lastSkillFiles = null;

function relTime(ts){
  if (!ts) return '—';
  return String(ts).slice(5, 16);
}
function agentRoleLabel(role){
  const map = {engine: '引擎', cli: 'CLI', panel: '控制台', custom: '自定义'};
  return map[role] || role || '—';
}

/* ---- Agent ---- */
async function vAgents(seq){
  const d = await api('/api/platform/agents');
  if (seq !== renderSeq) return;
  lastAgents = d.agents || [];
  const head = pageHead('agents',
    '<button class="btn btn-brand" data-act="agent-add">+ 新建 Agent</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  const cards = lastAgents.map(a =>
    '<div class="prov-card" style="cursor:pointer" data-act="agent-open" data-key="' + esc(a.key) + '">' +
    '<div class="prov-head"><span class="prov-name">' + esc(a.name) + '</span>' +
    '<div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
    '<span class="tag">' + esc(a.key) + '</span>' +
    (a.builtin ? '<span class="tag t-brand">内置</span>' : '<span class="tag">自定义</span>') +
    (a.enabled ? '' : '<span class="tag">已停用</span>') +
    (a.prompt_override ? '<span class="tag">提示词已覆盖</span>' : '') +
    '</div></div>' +
    '<div class="dim" style="font-size:12.5px;line-height:1.6">' + esc(a.description || '（无描述）') + '</div>' +
    '<div class="dim mono" style="font-size:11.5px">' + esc(agentRoleLabel(a.role)) + ' · 触发器 ' + esc(a.trigger_count || 0) + '</div>' +
    '</div>').join('');
  $('#main').innerHTML = head + '<div class="page-wrap"><div class="panel mb14">' +
    '<div class="panel-head"><div class="panel-title">Agent 目录 <span class="count-badge">' + esc(lastAgents.length) + '</span></div>' +
    '<span class="dim">内置 Agent 可覆盖提示词与启停；自定义 Agent 可新建与删除</span></div>' +
    '<div class="panel-body grid-auto" id="agentGrid"></div></div></div>';
  document.getElementById('agentGrid').innerHTML = cards || '<div class="empty">（暂无 Agent）</div>';
}

function openAgentDrawer(detail){
  lastAgentDetail = detail;
  const versions = detail.versions || [];
  const triggers = detail.triggers || [];
  const vHtml = versions.length ? versions.slice(0, 10).map(v =>
    '<div class="mini-row"><span class="tag">v' + esc(v.version) + '</span>' +
    '<span class="mono dim" style="margin-left:8px">' + esc(v.created_ts || '') + '</span>' +
    '<button class="btn btn-ghost btn-sm" style="margin-left:auto" data-act="agent-ver-load" data-ver="' + esc(v.version) + '">载入</button></div>').join('')
    : '<div class="empty" style="padding:12px 0">（暂无历史版本）</div>';
  const tHtml = triggers.length ? triggers.map(t =>
    '<div class="mini-row"><span class="tag">' + esc(t.action) + '</span>' +
    '<span style="margin-left:8px">' + esc(t.name || '未命名') + '</span>' +
    '<span class="dim" style="margin-left:8px">' + esc(t.engagement || '全部交战') + ' · 每 ' + esc(t.interval_seconds || 0) + 's</span>' +
    '<button class="btn btn-danger btn-sm" style="margin-left:auto" data-act="trigger-del" data-tid="' + esc(t.id) + '">删除</button></div>').join('')
    : '<div class="empty" style="padding:12px 0">（暂无触发器）</div>';
  const body = '<div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:14px">' +
    '<span class="tag">' + esc(detail.key) + '</span>' +
    (detail.builtin ? '<span class="tag t-brand">内置</span>' : '<span class="tag">自定义</span>') +
    '<span class="tag">' + esc(agentRoleLabel(detail.role)) + '</span>' +
    (detail.prompt_override ? '<span class="tag">提示词已覆盖</span>' : '<span class="tag">使用默认提示词</span>') + '</div>' +
    '<div class="sec-h">提示词 <span class="dim" style="font-weight:400">（保存后立即对后续规划/执行生效）</span></div>' +
    '<textarea id="agentPrompt" class="inp-area" style="min-height:300px;font-family:monospace;font-size:12px">' + esc(detail.prompt || '') + '</textarea>' +
    '<div style="display:flex;gap:8px;margin:10px 0 16px;flex-wrap:wrap">' +
    '<button class="btn btn-brand" data-act="agent-prompt-save" data-key="' + esc(detail.key) + '">保存提示词</button>' +
    '<button class="btn btn-ghost" data-act="agent-prompt-reset" data-key="' + esc(detail.key) + '">恢复默认</button>' +
    (detail.builtin ? '' : '<button class="btn btn-danger" data-act="agent-del" data-key="' + esc(detail.key) + '">删除 Agent</button>') +
    '</div>' +
    '<div class="sec-h">提示词版本</div><div class="mini-list">' + vHtml + '</div>' +
    '<div class="sec-h">触发器 <span class="dim" style="font-weight:400">（配置保存；运行需外部调度触发）</span></div>' +
    '<div class="mini-list">' + tHtml + '</div>' +
    '<div class="composer-row" style="padding:12px 0 0;gap:8px;flex-wrap:wrap">' +
    '<input id="trgName" class="inp" placeholder="触发器名称" style="flex:1;min-width:120px">' +
    '<select id="trgAction" class="inp" style="width:120px"><option value="chat">chat</option><option value="ask">ask</option><option value="engine">engine</option></select>' +
    '<input id="trgEng" class="inp" placeholder="交战（可空）" style="width:130px">' +
    '<input id="trgInterval" class="inp" type="number" min="0" placeholder="间隔秒" style="width:100px">' +
    '<button class="btn btn-ghost" data-act="trigger-add" data-key="' + esc(detail.key) + '">添加触发器</button></div>';
  openDrawer('Agent · ' + (detail.name || detail.key), detail.key, body);
}

/* ---- MCP ---- */
async function vMcp(seq){
  const d = await api('/api/platform/mcp');
  if (seq !== renderSeq) return;
  lastMcpServers = d.servers || [];
  const head = pageHead('mcp',
    '<button class="btn btn-brand" data-act="mcp-add">+ 添加 MCP 服务器</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  const rows = lastMcpServers.map(s =>
    '<tr><td class="mono strong nowrap">' + esc(s.name) + '</td>' +
    '<td><span class="tag">' + esc(s.transport) + '</span></td>' +
    '<td><div style="display:flex;align-items:center;gap:6px;max-width:360px">' +
    '<span class="ellip mono dim" style="max-width:320px" title="' + esc(s.url || s.command || '') + '">' + esc(s.url || (s.command + ' ' + (s.args || ''))) + '</span>' +
    ((s.url || s.command) ? copyIconBtn(s.url || s.command) : '') + '</div></td>' +
    '<td>' + (s.enabled ? stateBadge('启用', 'ok') : stateBadge('停用', '')) + '</td>' +
    '<td class="num">' + esc((s.tools || []).length) + '</td>' +
    '<td class="nowrap"><button class="btn btn-ghost btn-sm" data-act="mcp-refresh" data-id="' + esc(s.id) + '">刷新工具</button> ' +
    '<button class="btn btn-ghost btn-sm" data-act="mcp-edit" data-id="' + esc(s.id) + '">编辑</button> ' +
    '<button class="btn btn-danger btn-sm" data-act="mcp-del" data-id="' + esc(s.id) + '">删除</button></td></tr>').join('');
  $('#main').innerHTML = head + '<div class="page-wrap"><div class="panel">' +
    '<div class="panel-head"><div class="panel-title">MCP 服务器 <span class="count-badge">' + esc(lastMcpServers.length) + '</span></div>' +
    '<span class="dim">平台库中启用的服务器会在引擎启动时自动接入工具（mcp:&lt;名称&gt;:&lt;工具&gt;）</span></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:170px">名称</th><th style="width:90px">传输</th><th>地址 / 命令</th><th style="width:90px">状态</th><th style="width:70px">工具</th><th style="width:270px">操作</th></tr></thead>' +
    '<tbody>' + (rows || emptyRow(6, '（暂无 MCP 服务器）', '点击右上角「添加 MCP 服务器」接入外部 MCP 工具')) + '</tbody></table></div>' +
    '<div class="hint-text">工具清单在「刷新工具」或引擎启动时通过 initialize + tools/list 发现；stdio 传输会拉起子进程。</div></div></div>';
}

/* ---- LLM 录制 ---- */
async function vLlmRec(seq){
  const [rec, stats, list] = await Promise.all([
    api('/api/platform/llm/recording'),
    api('/api/platform/llm/records/stats'),
    api('/api/platform/llm/records?page=1&size=100')
  ]);
  if (seq !== renderSeq) return;
  lastLlmRec = list;
  const enabled = !!rec.enabled;
  const models = stats.by_model || [];
  const head = pageHead('llmrec',
    '<button class="btn ' + (enabled ? 'btn-danger' : 'btn-brand') + '" data-act="llmrec-toggle" data-v="' + (enabled ? '0' : '1') + '">' +
      (enabled ? '停止录制' : '开启录制') + '</button>' +
    '<button class="btn btn-ghost" data-act="llmrec-clear">清空记录</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  const statCards = '<div class="stat-grid">' +
    '<div class="stat"><div class="stat-top">录制状态</div><div class="stat-val" style="font-size:22px">' + (enabled ? '开启' : '关闭') + '</div><div class="stat-sub">' + (enabled ? '每次模型调用都会落库' : '开启后记录请求/响应/耗时') + '</div></div>' +
    '<div class="stat"><div class="stat-top">记录总数</div><div class="stat-val">' + esc(fmtNum(stats.total || 0)) + '</div><div class="stat-sub">' + esc(models.length) + ' 个模型</div></div>' +
    models.slice(0, 2).map(m => '<div class="stat"><div class="stat-top">' + esc(m.model || '?') + '</div><div class="stat-val">' + esc(fmtNum(m.calls)) + '</div><div class="stat-sub">' + esc(m.provider || '') + ' · 失败 ' + esc(m.errors) + '</div></div>').join('') +
    '</div>';
  const modelRows = models.map(m =>
    '<tr><td class="mono strong">' + esc(m.provider) + '</td><td class="mono">' + esc(m.model) + '</td>' +
    '<td class="num">' + esc(fmtNum(m.calls)) + '</td><td class="num">' + esc(fmtNum(m.errors)) + '</td>' +
    '<td class="mono num">' + esc(fmtTok(m.prompt_tokens)) + ' / ' + esc(fmtTok(m.completion_tokens)) + '</td></tr>').join('');
  $('#main').innerHTML = head + '<div class="page-wrap">' + statCards +
    '<div class="panel mb14"><div class="panel-head"><div class="panel-title">按模型用量</div></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>Provider</th><th>模型</th><th>调用</th><th>失败</th><th>Token（入/出）</th></tr></thead>' +
    '<tbody>' + (modelRows || emptyRow(5, '（暂无录制记录）', '开启录制后发起一次 LLM 调用即可看到数据')) + '</tbody></table></div></div>' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">录制记录 <span class="count-badge">' + esc(list.total || 0) + '</span></div>' +
    '<span class="dim">点击行查看完整请求与响应</span></div>' +
    '<div class="toolbar">' + searchBox('llmrec', '搜索请求 / 响应 / 模型 / 错误…') +
    selectFilter('llmrec', 'f', '<option value="">全部角色</option><option value="decide">decide</option><option value="recon">recon</option><option value="report">report</option>') + '</div>' +
    '<div id="tbox-llmrec"></div></div></div>';
  setupT('llmrec', {
    items: list.items || [], cols: 8, size: 20, empty: '没有匹配的录制记录',
    head: '<tr><th>#</th><th>时间</th><th>角色</th><th>Provider / 模型</th><th>耗时</th><th>Token</th><th>状态</th><th>响应摘要</th></tr>',
    filter: (r, s) => (!s.f || r.role === s.f) && qMatch(s.q, [r.provider, r.model, r.error, r.request_preview, r.response_preview, r.role]),
    row: r => '<tr class="clickable" data-act="llmrec-open" data-id="' + esc(r.id) + '">' +
      '<td class="mono dim">' + esc(r.id) + '</td>' +
      '<td class="mono dim nowrap">' + esc(relTime(r.ts)) + '</td>' +
      '<td><span class="tag">' + esc(r.role || '') + '</span></td>' +
      '<td class="mono"><span class="t2">' + esc(r.provider) + '</span> / ' + esc(r.model) + '</td>' +
      '<td class="mono num">' + esc(r.latency_ms) + 'ms</td>' +
      '<td class="mono num dim">' + esc(fmtTok((r.prompt_tokens || 0) + (r.completion_tokens || 0))) + '</td>' +
      '<td>' + (r.ok ? statusPill('ok', 'ok') : statusPill('fail', 'err')) + '</td>' +
      '<td><span class="ellip t2" style="max-width:260px" title="' + esc(r.response_preview || r.error || '') + '">' + esc((r.response_preview || r.error || '').slice(0, 80)) + '</span></td></tr>'
  });
}

/* ---- 工作空间 ---- */
async function vWorkspace(seq){
  const q = wsState.engagement ? '&engagement=' + encodeURIComponent(wsState.engagement) : '';
  const d = await api('/api/platform/workspace/list?path=' + encodeURIComponent(wsState.path) + q);
  if (seq !== renderSeq) return;
  wsState.entries = d.entries || [];
  wsState.root = d.root || '';
  wsState.path = d.path || '';
  const engOpts = '<option value="">当前目录（仓库根）</option>' +
    engList.map(e => '<option value="' + esc(e.name) + '"' + (e.name === wsState.engagement ? ' selected' : '') + '>' + esc(e.name) + ' 目录</option>').join('');
  const head = pageHead('workspace',
    '<button class="btn btn-ghost" data-act="ws-up">↑ 上级目录</button>' +
    '<button class="btn btn-ghost" data-act="ws-mkdir">+ 新建目录</button>' +
    '<button class="btn btn-brand" data-act="ws-upload">上传文件</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  const rows = wsState.entries.map(e =>
    '<tr><td>' + (e.is_dir
      ? '<button class="btn btn-ghost btn-sm" data-act="ws-open" data-path="' + esc(e.path) + '">📁 ' + esc(e.name) + '</button>'
      : '<span class="mono">' + esc(e.name) + '</span>') + '</td>' +
    '<td class="mono dim">' + esc(e.path) + '</td>' +
    '<td class="mono num dim">' + esc(e.is_dir ? '—' : fmtNum(e.size) + ' B') + '</td>' +
    '<td class="mono dim nowrap">' + esc(e.mtime ? new Date(e.mtime * 1000).toLocaleString('zh-CN') : '—') + '</td>' +
    '<td class="nowrap">' + (e.is_dir ? '' : '<button class="btn btn-ghost btn-sm" data-act="ws-read" data-path="' + esc(e.path) + '">编辑</button> ') +
      (e.is_dir ? '' : '<a class="btn btn-ghost btn-sm" href="/api/platform/workspace/download?path=' + encodeURIComponent(e.path) + '&token=' + encodeURIComponent(sessionStorage.getItem('camty_token') || '') + '&engagement=' + encodeURIComponent(wsState.engagement || '') + '" target="_blank" rel="noopener">下载</a> ') +
      '<button class="btn btn-danger btn-sm" data-act="ws-del" data-path="' + esc(e.path) + '" data-isdir="' + (e.is_dir ? '1' : '0') + '">删除</button></td></tr>').join('');
  $('#main').innerHTML = head + '<div class="page-wrap"><div class="panel">' +
    '<div class="panel-head"><div class="panel-title">工作空间 <span class="count-badge">' + esc(wsState.entries.length) + '</span></div>' +
    '<div style="display:flex;align-items:center;gap:8px"><span class="dim">范围</span>' +
    '<span class="sel-wrap"><select id="wsEngSel" class="inp" style="width:190px">' + engOpts + '</select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg></span></div></div>' +
    '<div class="hint-text">根目录：<code>' + esc(wsState.root) + '</code> · 当前路径：<code>' + esc(wsState.path || '/') + '</code></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>名称</th><th>相对路径</th><th style="width:100px">大小</th><th style="width:170px">修改时间</th><th style="width:220px">操作</th></tr></thead>' +
    '<tbody>' + (rows || emptyRow(5, '（目录为空）', '可点击「上传文件」或「新建目录」')) + '</tbody></table></div></div></div>';
  const sel = document.getElementById('wsEngSel');
  if (sel) sel.onchange = () => { wsState.engagement = sel.value; wsState.path = ''; render(); };
}

/* ---- 资产同步（ScopeSentry） ---- */
async function vSync(seq){
  const st = await api('/api/platform/sync/scopesentry/status');
  if (seq !== renderSeq) return;
  const configured = !!st.configured;
  const engOpts = '<option value="">选择目标交战…</option>' + engList.map(e => '<option value="' + esc(e.name) + '">' + esc(e.name) + '</option>').join('');
  const types = st.asset_types || [];
  const typeBoxes = types.map(t => '<label style="display:inline-flex;align-items:center;gap:6px;margin-right:14px;font-size:12.5px"><input type="checkbox" class="sync-type" value="' + esc(t) + '"' + (['subdomain', 'ip', 'port', 'url'].indexOf(t) !== -1 ? ' checked' : '') + '> ' + esc(t) + '</label>').join('');
  $('#main').innerHTML = pageHead('sync',
    '<button class="btn btn-ghost" data-act="sync-reload">' + SVG.refresh + '重新检测</button>') + '<div class="page-wrap">' +
    '<div class="panel mb14"><div class="panel-head"><div class="panel-title">ScopeSentry 数据源</div>' +
    '<span class="dim">' + (configured ? (st.reachable ? '已配置 · 可达' : '已配置 · 未检测到连通') : '未配置') + '</span></div>' +
    '<div class="form-grid">' +
    '<div class="form-field"><label for="ssUrl">实例地址</label><input id="ssUrl" class="inp" value="' + esc(st.url || '') + '" placeholder="http://ss.example.com" autocomplete="off"></div>' +
    '<div class="form-field"><label for="ssKey">API Key / Token</label><input id="ssKey" class="inp" type="password" placeholder="' + (configured ? '已设置（留空保持不变）' : 'ScopeSentry API token') + '" autocomplete="new-password"></div>' +
    '<div class="form-field"><label for="ssMax">每类上限</label><input id="ssMax" class="inp" type="number" min="1" value="' + esc(st.max_per_type || 500) + '"></div>' +
    '<div class="form-actions"><button class="btn btn-brand" data-act="sync-save">保存数据源</button></div></div>' +
    '<div class="hint-text">数据源配置保存在平台库；同步通过 ScopeSentry REST API 拉取资产并 upsert 进目标交战资产图。</div></div>' +
    '<div class="panel mb14"><div class="panel-head"><div class="panel-title">同步任务</div>' +
    '<div class="seg" id="syncSeg"><button data-act="sync-seg" data-v="project" class="active">按项目</button><button data-act="sync-seg" data-v="task">按任务</button></div></div>' +
    '<div class="panel-body"><div class="composer-row" style="padding:0 0 12px;gap:10px;flex-wrap:wrap">' +
    '<span class="sel-wrap"><select id="syncEng" class="inp" style="width:200px">' + engOpts + '</select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg></span>' +
    '<button class="btn btn-ghost" data-act="sync-fetch">加载' + (syncDimension === 'project' ? '项目' : '任务') + '列表</button>' +
    '<span class="dim" style="margin-left:auto">资产类型：</span>' + typeBoxes +
    '<button class="btn btn-brand" data-act="sync-run">开始同步</button></div>' +
    '<div id="syncListBox"></div><div id="syncResult" class="mt14"></div></div></div></div>';
  drawSyncList();
}

function drawSyncList(){
  const box = document.getElementById('syncListBox');
  if (!box) return;
  const items = syncDimension === 'project' ? syncProjects : syncTasks;
  if (!items.length){
    box.innerHTML = '<div class="empty">（尚未加载列表）<small>配置数据源后点击「加载' + (syncDimension === 'project' ? '项目' : '任务') + '列表」</small></div>';
    return;
  }
  const html = items.map(it => {
    const key = syncDimension + ':' + it.id;
    return '<label class="mini-row" style="cursor:pointer"><input type="checkbox" class="sync-item" value="' + esc(it.id) + '"' + (syncSel[key] ? ' checked' : '') + '>' +
      '<span class="mono strong" style="margin-left:8px">' + esc(it.id) + '</span>' +
      '<span style="margin-left:10px">' + esc(it.name || '') + '</span>' +
      '<span class="dim ellip" style="margin-left:10px;max-width:360px">' + esc(it.target || '') + '</span></label>';
  }).join('');
  box.innerHTML = '<div class="mini-list">' + html + '</div>';
}

/* ---- 自由对话 ---- */
async function vWorkChat(seq){
  const d = await api('/api/platform/chat/conversations');
  if (seq !== renderSeq) return;
  chatConvs = d.conversations || [];
  if (chatCur < 0 || !chatConvs.some(c => c.id === chatCur)){
    chatCur = chatConvs.length ? chatConvs[0].id : -1;
  }
  const head = pageHead('workchat',
    '<button class="btn btn-brand" data-act="conv-new">+ 新对话</button>' +
    '<button class="btn btn-ghost" data-act="refresh">' + SVG.refresh + '刷新</button>');
  const engOpts = '<option value="">不带交战上下文</option>' + engList.map(e => '<option value="' + esc(e.name) + '"' + (e.name === eng ? ' selected' : '') + '>' + esc(e.name) + '</option>').join('');
  $('#main').innerHTML = head + '<div class="page-wrap"><div class="chat-shell" style="min-height:560px">' +
    '<div class="chat-side"><div class="chat-side-head"><span>会话 <span class="count-badge">' + esc(chatConvs.length) + '</span></span></div>' +
    '<div class="qa-list" id="convList"></div></div>' +
    '<div class="chat-main"><div class="chat-thread" id="convThread"></div>' +
    '<div class="composer"><div class="composer-row">' +
    '<input id="convInput" class="inp" placeholder="输入消息…（Enter 发送）" autocomplete="off">' +
    '<button class="btn btn-brand" id="convSend">发送 ' + SVG.send + '</button></div>' +
    '<div class="composer-hint">多轮对话 · 可携带当前交战态势快照作为上下文 · 需要 LLM Provider 已配置</div></div></div></div></div>';
  const listBox = document.getElementById('convList');
  const drawConvs = () => {
    listBox.innerHTML = chatConvs.map(c =>
      '<div class="qa-item' + (c.id === chatCur ? ' active' : '') + '" data-act="conv-open" data-id="' + esc(c.id) + '">' +
      '<div class="qa-q">' + esc(c.title || '新对话') + '</div>' +
      '<div class="qa-meta">' + esc(c.engagement || '无交战上下文') + ' · ' + esc(c.message_count || 0) + ' 条</div></div>').join('') ||
      '<div class="empty" style="padding:24px 10px">（暂无会话）<small>点击右上角「新对话」开始</small></div>';
  };
  drawConvs();
  const drawThread = () => {
    const box = document.getElementById('convThread');
    if (!chatCur){ box.innerHTML = '<div class="chat-empty"><b>开始一段新对话</b><p>可讨论当前交战态势、测试思路或任何问题。</p></div>'; return; }
    box.innerHTML = chatMessages.length ? chatMessages.map(m =>
      '<div class="' + (m.role === 'user' ? 'q-block' : 'a-block') + '">' + esc(m.content || '') +
      '<div class="a-meta" style="margin-top:6px">' + esc(m.role === 'user' ? 'operator' : 'Camty') + ' · ' + esc(m.ts || '') + '</div></div>').join('')
      : '<div class="chat-empty"><b>新对话</b><p>输入第一条消息开始。</p></div>';
    box.scrollTop = box.scrollHeight;
  };
  const loadCur = async () => {
    if (chatCur <= 0){ chatMessages = []; drawThread(); return; }
    try {
      const r = await api('/api/platform/chat/conversations/' + chatCur);
      chatMessages = r.messages || [];
      drawThread();
    } catch (e) { chatMessages = []; drawThread(); }
  };
  loadCur();
  const send = async () => {
    const inp = document.getElementById('convInput');
    const btn = document.getElementById('convSend');
    const text = (inp.value || '').trim();
    if (!text || btn.disabled) return;
    if (chatCur <= 0){
      const r = await postJSON('/api/platform/chat/conversations', {title: text.slice(0, 40), engagement: eng || ''});
      chatCur = r.conversation.id;
      chatConvs.unshift(r.conversation);
      drawConvs();
    }
    btn.disabled = true; inp.value = '';
    chatMessages.push({role: 'user', content: text, ts: '发送中…'});
    drawThread();
    try {
      const r = await postJSON('/api/platform/chat/conversations/' + chatCur + '/messages', {content: text, use_context: true});
      chatMessages = r.messages || [];
      drawThread();
      const fresh = await api('/api/platform/chat/conversations');
      chatConvs = fresh.conversations || [];
      drawConvs();
    } catch (e) {
      const msg = String(e && e.message) === 'unauthorized' ? '' : (e && e.message ? e.message : String(e));
      chatMessages.push({role: 'assistant', content: '发送失败：' + msg, ts: ''});
      drawThread();
      if (msg) toast('对话失败：' + msg, 'err');
    } finally {
      btn.disabled = false;
      const i2 = document.getElementById('convInput'); if (i2) i2.focus();
    }
  };
  document.getElementById('convSend').onclick = send;
  document.getElementById('convInput').onkeydown = ev => { if (enterKey(ev)) send(); };
}

/* ---- 任务管理（分类 / 模板 / 归档） ---- */
async function vTasksExtras(seq){
  /* 由 vTasks 追加调用：在任务页底部渲染任务管理面板 */
  const box = document.getElementById('tasksManageBox');
  if (!box) return;
  const [meta, cats, tpls, arch] = await Promise.all([
    api('/api/platform/tasks/meta'),
    api('/api/platform/categories'),
    api('/api/platform/templates'),
    api('/api/platform/task-archives')
  ]);
  if (seq !== renderSeq) return;
  lastTaskMeta = meta.meta || {};
  lastCategories = cats.categories || [];
  lastTemplates = tpls.templates || [];
  lastArchives = arch.items || [];
  const catOpts = '<option value="">未分类</option>' + lastCategories.map(c => '<option value="' + esc(c.id) + '">' + esc(c.name) + '</option>').join('');
  const catChips = lastCategories.map(c =>
    '<span class="wl-chip"><span class="tag">' + esc(c.name) + '</span>' +
    '<button class="wl-x" data-act="cat-del" data-id="' + esc(c.id) + '" title="删除分类">×</button></span>').join('') || '<span class="dim">（暂无分类）</span>';
  const tplRows = lastTemplates.map(t =>
    '<tr><td class="strong">' + esc(t.name) + '</td><td><span class="tag">' + esc(t.pack || '') + '</span></td>' +
    '<td class="t2">' + esc((t.goal || '').slice(0, 80)) + '</td>' +
    '<td class="nowrap"><button class="btn btn-ghost btn-sm" data-act="tpl-apply" data-id="' + esc(t.id) + '">用模板新建交战</button> ' +
    '<button class="btn btn-danger btn-sm" data-act="tpl-del" data-id="' + esc(t.id) + '">删除</button></td></tr>').join('');
  const archRows = lastArchives.map(a =>
    '<tr><td class="strong">' + esc(a.name) + '</td><td class="mono dim">' + esc(a.archived_ts || '') + '</td>' +
    '<td class="dim">' + esc((a.meta && a.meta.findings) != null ? ('发现 ' + a.meta.findings + ' 项') : '—') + '</td>' +
    '<td class="nowrap"><button class="btn btn-ghost btn-sm" data-act="arch-restore" data-id="' + esc(a.id) + '">恢复</button> ' +
    '<button class="btn btn-danger btn-sm" data-act="arch-del" data-id="' + esc(a.id) + '">删除</button></td></tr>').join('');
  box.innerHTML = '<div class="grid2 eq">' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">任务分类 <span class="count-badge">' + esc(lastCategories.length) + '</span></div></div>' +
    '<div class="panel-body"><div class="wl-chips" style="margin-bottom:10px">' + catChips + '</div>' +
    '<div class="composer-row" style="padding:0;gap:8px"><input id="catName" class="inp" placeholder="新分类名称"><button class="btn btn-brand" data-act="cat-add">添加分类</button></div>' +
    '<div class="hint-text">可在任务页对当前交战设置分类与置顶（写入平台库，不改 YAML）。</div></div></div>' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">当前交战</div></div>' +
    '<div class="panel-body"><div class="composer-row" style="padding:0;gap:8px;flex-wrap:wrap">' +
    '<span class="sel-wrap"><select id="taskCatSel" class="inp" style="width:160px">' + catOpts + '</select><svg class="sel-chev" width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M6 9l6 6 6-6"/></svg></span>' +
    '<button class="btn btn-ghost" data-act="task-meta-save">保存分类</button>' +
    '<button class="btn btn-ghost" data-act="task-archive">归档此交战</button></div>' +
    '<div class="hint-text">归档会把交战 YAML 与数据目录打包为 zip 存到平台归档目录，并从 engagements/ 移除；可在下方恢复。</div></div></div></div>' +
    '<div class="panel mb14"><div class="panel-head"><div class="panel-title">任务模板 <span class="count-badge">' + esc(lastTemplates.length) + '</span></div>' +
    '<button class="btn btn-ghost btn-sm" data-act="tpl-add">+ 新建模板</button></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>名称</th><th>场景包</th><th>目标</th><th style="width:260px">操作</th></tr></thead>' +
    '<tbody>' + (tplRows || emptyRow(4, '（暂无模板）', '新建模板可保存 pack / scope / goal / constraints')) + '</tbody></table></div></div>' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">归档列表 <span class="count-badge">' + esc(lastArchives.length) + '</span></div></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>交战</th><th>归档时间</th><th>摘要</th><th style="width:180px">操作</th></tr></thead>' +
    '<tbody>' + (archRows || emptyRow(4, '（暂无归档）', '在任务页归档当前交战后会显示在这里')) + '</tbody></table></div></div>';
  const sel = document.getElementById('taskCatSel');
  if (sel){
    const cur = lastTaskMeta[eng] || {};
    sel.value = cur.category_id ? String(cur.category_id) : '';
  }
}

/* ---- 通知推送（平台渠道 + 投递记录） ---- */
async function vNotifyExtras(seq){
  const box = document.getElementById('notifyPlatformBox');
  if (!box) return;
  const [ch, del] = await Promise.all([
    api('/api/platform/notify/channels'),
    api('/api/platform/notify/deliveries?limit=100')
  ]);
  if (seq !== renderSeq) return;
  lastPlatformChannels = ch.channels || [];
  lastDeliveries = del.deliveries || [];
  const chRows = lastPlatformChannels.map(c =>
    '<tr><td class="strong">' + esc(c.name || '未命名') + '</td>' +
    '<td><span class="tag">' + esc(c.type) + '</span></td>' +
    '<td><div style="display:flex;align-items:center;gap:6px;max-width:320px"><span class="ellip mono dim" style="max-width:280px" title="' + esc(c.url) + '">' + esc(c.url) + '</span>' + copyIconBtn(c.url) + '</div></td>' +
    '<td>' + sev(c.min_severity || 'high') + '</td>' +
    '<td class="dim">' + esc(c.engagement || '全部交战') + '</td>' +
    '<td>' + (c.enabled ? stateBadge('启用', 'ok') : stateBadge('停用', '')) + '</td>' +
    '<td class="nowrap"><button class="btn btn-ghost btn-sm" data-act="nch-test" data-id="' + esc(c.id) + '">测试</button> ' +
    '<button class="btn btn-danger btn-sm" data-act="nch-del" data-id="' + esc(c.id) + '">删除</button></td></tr>').join('');
  const delRows = lastDeliveries.map(d =>
    '<tr><td class="mono dim nowrap">' + esc(d.ts) + '</td>' +
    '<td class="strong">' + esc(d.channel_name || '') + '</td>' +
    '<td><span class="tag">' + esc(d.type || '') + '</span></td>' +
    '<td>' + (d.ok ? statusPill('成功', 'ok') : statusPill('失败', 'err')) + '</td>' +
    '<td class="dim">' + esc(d.status || '') + '</td>' +
    '<td class="t2"><span class="ellip" style="max-width:220px" title="' + esc(d.error || d.payload || '') + '">' + esc((d.error || d.payload || '').slice(0, 60)) + '</span></td>' +
    '<td><button class="btn btn-ghost btn-sm" data-act="ndel-retry" data-id="' + esc(d.id) + '">重试</button></td></tr>').join('');
  const engOpts = '<option value="">全部交战</option>' + engList.map(e => '<option value="' + esc(e.name) + '">' + esc(e.name) + '</option>').join('');
  box.innerHTML = '<div class="panel mb14"><div class="panel-head"><div class="panel-title">平台通知渠道 <span class="count-badge">' + esc(lastPlatformChannels.length) + '</span></div>' +
    '<button class="btn btn-brand btn-sm" data-act="nch-add">+ 添加渠道</button></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>名称</th><th>类型</th><th>URL</th><th>最低级别</th><th>交战</th><th>状态</th><th style="width:150px">操作</th></tr></thead>' +
    '<tbody>' + (chRows || emptyRow(7, '（暂无平台渠道）', '点击「添加渠道」配置 webhook / 飞书 / 钉钉 / 企微 / Telegram')) + '</tbody></table></div>' +
    '<div class="hint-text">平台渠道与交战 YAML 的 notify 段都会生效；平台渠道支持按交战过滤与投递记录。</div></div>' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">投递记录 <span class="count-badge">' + esc(lastDeliveries.length) + '</span></div></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th>时间</th><th>渠道</th><th>类型</th><th>结果</th><th>状态</th><th>内容/错误</th><th></th></tr></thead>' +
    '<tbody>' + (delRows || emptyRow(7, '（暂无投递记录）')) + '</tbody></table></div></div>';
}

/* ---- 资产拦截规则（全局） ---- */
async function vRulesExtras(seq){
  const box = document.getElementById('rulesExtrasBox');
  if (!box) return;
  const [ar, tr] = await Promise.all([
    api('/api/platform/asset-rules'),
    api(engURL('/intercept-rules'))
  ]);
  if (seq !== renderSeq) return;
  lastAssetRules = ar.rules || [];
  lastTaskRules = tr.rules || [];
  const labels = ar.labels || {};
  const kindOpts = (ar.kinds || []).map(k => '<option value="' + esc(k) + '">' + esc(labels[k] || k) + '</option>').join('');
  const actionOpts = '<option value="block">block（拦截）</option><option value="allow">allow（放行）</option>';
  const ruleRow = (r, scope) =>
    '<tr><td><span class="tag">' + esc(labels[r.kind] || r.kind) + '</span></td>' +
    '<td><span class="code-box">' + esc(r.pattern) + '</span></td>' +
    '<td class="t2">' + esc(r.note || '—') + '</td>' +
    (scope === 'task' ? '<td>' + (r.action === 'allow' ? stateBadge('放行', 'ok') : stateBadge('拦截', 'err')) + '</td>' : '') +
    '<td>' + (r.enabled ? stateBadge('启用', 'ok') : stateBadge('停用', '')) + '</td>' +
    '<td class="nowrap"><button class="btn btn-ghost btn-sm" data-act="' + scope + '-rule-toggle" data-id="' + esc(r.id) + '" data-v="' + (r.enabled ? '0' : '1') + '">' + (r.enabled ? '停用' : '启用') + '</button> ' +
    '<button class="btn btn-danger btn-sm" data-act="' + scope + '-rule-del" data-id="' + esc(r.id) + '">删除</button></td></tr>';
  const globalRows = lastAssetRules.map(r => ruleRow(r, 'asset')).join('');
  const taskRows = lastTaskRules.map(r => ruleRow(r, 'task')).join('');
  box.innerHTML = '<div class="panel mb14"><div class="panel-head"><div class="panel-title">资产拦截规则（全局） <span class="count-badge">' + esc(lastAssetRules.length) + '</span></div>' +
    '<span class="dim">按目标资产匹配（域名 / IP / URL / CIDR），命中即拒绝，优先于范围校验</span></div>' +
    '<div class="form-grid">' +
    '<div class="form-field"><label for="arKind">匹配类型</label><select id="arKind" class="inp">' + kindOpts + '</select></div>' +
    '<div class="form-field"><label for="arPattern">模式 pattern</label><input id="arPattern" class="inp" placeholder="如 .gov.cn / 10.0.0.0/8 / /admin" autocomplete="off"></div>' +
    '<div class="form-field"><label for="arNote">备注 note</label><input id="arNote" class="inp" placeholder="拦截原因（写入审计）" autocomplete="off"></div>' +
    '<div class="form-actions"><button class="btn btn-brand" data-act="asset-rule-add">添加全局规则</button></div></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:150px">类型</th><th>模式</th><th style="width:22%">备注</th><th style="width:90px">状态</th><th style="width:170px">操作</th></tr></thead>' +
    '<tbody>' + (globalRows || emptyRow(5, '（暂无全局资产拦截规则）')) + '</tbody></table></div></div>' +
    '<div class="panel mb14"><div class="panel-head"><div class="panel-title">任务级拦截规则 <span class="count-badge">' + esc(lastTaskRules.length) + '</span></div>' +
    '<span class="dim">仅对当前交战生效；allow 规则优先于全局与 block 规则</span></div>' +
    '<div class="form-grid">' +
    '<div class="form-field"><label for="trKind">匹配类型</label><select id="trKind" class="inp">' + kindOpts + '</select></div>' +
    '<div class="form-field"><label for="trPattern">模式 pattern</label><input id="trPattern" class="inp" placeholder="如 api.example.com / 10.0.0.0/8" autocomplete="off"></div>' +
    '<div class="form-field"><label for="trAction">动作</label><select id="trAction" class="inp">' + actionOpts + '</select></div>' +
    '<div class="form-actions"><button class="btn btn-brand" data-act="task-rule-add">添加任务规则</button></div></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:150px">类型</th><th>模式</th><th style="width:18%">备注</th><th style="width:90px">动作</th><th style="width:90px">状态</th><th style="width:170px">操作</th></tr></thead>' +
    '<tbody>' + (taskRows || emptyRow(6, '（暂无任务级拦截规则）')) + '</tbody></table></div></div>';
}

/* ---- 审批队列（panel 模式） ---- */
async function vPendingExtras(seq){
  const box = document.getElementById('pendingBox');
  if (!box) return;
  const d = await api('/api/platform/pending' + (eng ? '?engagement=' + encodeURIComponent(eng) : ''));
  if (seq !== renderSeq) return;
  lastPending = d.pending || [];
  if (!lastPending.length){ box.innerHTML = ''; return; }
  box.innerHTML = '<div class="panel mb14"><div class="panel-head"><div class="panel-title">待审批请求 <span class="count-badge">' + esc(lastPending.length) + '</span></div>' +
    '<span class="dim">approval.mode=panel 时，引擎工具调用会阻塞等待这里放行或拒绝</span></div>' +
    lastPending.map(p =>
      '<div class="mini-row"><span class="tag">' + esc(p.adapter) + '</span>' +
      '<span class="mono dim" style="margin-left:8px">' + esc(p.created_ts || '') + '</span>' +
      '<span class="ellip t2" style="margin-left:10px;max-width:320px" title="' + esc(JSON.stringify(p.args || {})) + '">' + esc(JSON.stringify(p.args || {}).slice(0, 120)) + '</span>' +
      '<button class="btn btn-brand btn-sm" style="margin-left:auto" data-act="pending-ok" data-id="' + esc(p.id) + '">批准</button>' +
      '<button class="btn btn-danger btn-sm" style="margin-left:6px" data-act="pending-no" data-id="' + esc(p.id) + '">拒绝</button></div>').join('') + '</div>';
}

/* ---- 发现编辑（抽屉内） ---- */
function findingEditHtml(f){
  const sevOpts = ['critical', 'high', 'medium', 'low', 'info'].map(s =>
    '<option value="' + s + '"' + (String(f.severity || '').toLowerCase() === s ? ' selected' : '') + '>' + s + '</option>').join('');
  const dispOpts = '<option value="open"' + (f.disposal !== 'fixed' ? ' selected' : '') + '>open（开放）</option>' +
    '<option value="fixed"' + (f.disposal === 'fixed' ? ' selected' : '') + '>fixed（已修复）</option>';
  return '<div class="sec-h">编辑发现</div>' +
    '<div class="grid3" style="margin-bottom:10px">' +
    '<div class="form-field"><label>级别 severity</label><select id="fEditSev" class="inp">' + sevOpts + '</select></div>' +
    '<div class="form-field"><label>处置 disposal</label><select id="fEditDisp" class="inp">' + dispOpts + '</select></div>' +
    '<div class="form-field"><label>已验证 verified</label><select id="fEditVer" class="inp"><option value="1"' + (f.verified ? ' selected' : '') + '>是</option><option value="0"' + (!f.verified ? ' selected' : '') + '>否</option></select></div></div>' +
    '<div class="form-field" style="margin-bottom:10px"><label>详情 detail</label><textarea id="fEditDetail" class="inp-area" style="min-height:70px">' + esc(f.detail || '') + '</textarea></div>' +
    '<div style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn btn-brand btn-sm" data-act="finding-save" data-fid="' + esc(f.id) + '">保存修改</button>' +
    '<button class="btn btn-danger btn-sm" data-act="finding-del" data-fid="' + esc(f.id) + '">删除发现</button></div>';
}

/* ---- 目标与约束（仪表盘内） ---- */
async function vDashExtras(seq){
  const box = document.getElementById('dashExtrasBox');
  if (!box) return;
  const [g, c] = await Promise.all([api(engURL('/goals')), api(engURL('/constraints'))]);
  if (seq !== renderSeq) return;
  const goals = g.goals || [];
  const cons = c.constraints || [];
  const goalHtml = goals.map(x =>
    '<div class="mini-row"><span class="tag">' + esc(x.id) + '</span><span style="margin-left:8px">' + esc(x.text) + '</span>' +
    '<button class="btn btn-danger btn-sm" style="margin-left:auto" data-act="goal-del" data-id="' + esc(x.id) + '">删除</button></div>').join('');
  const consHtml = cons.map(x =>
    '<div class="mini-row"><span class="tag">' + esc(x.type) + '</span><span style="margin-left:8px">' + esc(x.rule) + '</span>' +
    '<button class="btn btn-danger btn-sm" style="margin-left:auto" data-act="constraint-del" data-id="' + esc(x.id) + '">删除</button></div>').join('');
  box.innerHTML = '<div class="grid2 eq">' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">操作目标 <span class="count-badge">' + esc(goals.length) + '</span></div>' +
    '<span class="dim">面板追加的目标写入黑板供 planner/worker 继承</span></div>' +
    '<div class="panel-body"><div class="mini-list" style="margin-bottom:10px">' + (goalHtml || '<div class="empty" style="padding:10px 0">（暂无追加目标）</div>') + '</div>' +
    '<div class="composer-row" style="padding:0;gap:8px"><input id="goalText" class="inp" placeholder="新增目标，如：拿到管理员会话"><button class="btn btn-brand" data-act="goal-add">添加目标</button></div></div></div>' +
    '<div class="panel"><div class="panel-head"><div class="panel-title">操作约束 <span class="count-badge">' + esc(cons.length) + '</span></div>' +
    '<span class="dim">追加约束注入 planner/worker/retester 提示词</span></div>' +
    '<div class="panel-body"><div class="mini-list" style="margin-bottom:10px">' + (consHtml || '<div class="empty" style="padding:10px 0">（暂无追加约束）</div>') + '</div>' +
    '<div class="composer-row" style="padding:0;gap:8px"><select id="consType" class="inp" style="width:90px"><option value="deny">deny</option><option value="allow">allow</option></select>' +
    '<input id="consRule" class="inp" placeholder="约束内容，如：不扫描 80/8080 以外端口"><button class="btn btn-brand" data-act="constraint-add">添加约束</button></div></div></div></div>';
}

/* ---- 工具说明覆盖 ---- */
async function vToolsExtras(seq){
  const box = document.getElementById('toolsOverridesBox');
  if (!box) return;
  const d = await api('/api/platform/tools/overrides');
  if (seq !== renderSeq) return;
  lastToolOverrides = d.overrides || {};
  const rows = Object.entries(lastToolOverrides).map(([k, v]) =>
    '<tr><td class="mono strong">' + esc(k) + '</td><td class="t2">' + esc(v) + '</td>' +
    '<td><button class="btn btn-danger btn-sm" data-act="tool-override-del" data-name="' + esc(k) + '">移除</button></td></tr>').join('');
  box.innerHTML = '<div class="panel mb14"><div class="panel-head"><div class="panel-title">工具说明覆盖 <span class="count-badge">' + esc(Object.keys(lastToolOverrides).length) + '</span></div>' +
    '<span class="dim">覆盖适配器对 LLM 暴露的 description（保存到平台库，重启后仍生效）</span></div>' +
    '<div class="composer-row" style="padding:12px 18px;gap:8px;flex-wrap:wrap">' +
    '<input id="toName" class="inp" placeholder="适配器名，如 nuclei" style="width:180px">' +
    '<input id="toDesc" class="inp" placeholder="新的工具说明" style="flex:1;min-width:200px">' +
    '<button class="btn btn-brand" data-act="tool-override-save">保存覆盖</button></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:180px">适配器</th><th>覆盖后的说明</th><th style="width:90px">操作</th></tr></thead>' +
    '<tbody>' + (rows || emptyRow(3, '（暂无说明覆盖）')) + '</tbody></table></div></div>';
}

/* ---- 运行时日志（日志页顶部） ---- */
async function vLogsExtras(seq){
  const box = document.getElementById('runtimeLogsBox');
  if (!box) return;
  const d = await api('/api/platform/logs?tail=200');
  if (seq !== renderSeq) return;
  lastRuntimeLogs = d.entries || [];
  const rows = lastRuntimeLogs.slice().reverse().map(e =>
    '<tr><td class="mono dim nowrap">' + esc(e.ts) + '</td>' +
    '<td><span class="tag">' + esc(e.level) + '</span></td>' +
    '<td class="mono dim">' + esc(e.logger) + '</td>' +
    '<td class="t2" style="overflow-wrap:anywhere">' + esc(e.message) + '</td></tr>').join('');
  box.innerHTML = '<div class="panel mb14"><div class="panel-head"><div class="panel-title">运行时日志 <span class="count-badge">' + esc(lastRuntimeLogs.length) + '</span></div>' +
    '<span class="dim">服务端 logging 最近记录（内存环形缓冲）</span></div>' +
    '<div class="tbl-wrap"><table class="tbl"><thead><tr><th style="width:170px">时间</th><th style="width:80px">级别</th><th style="width:150px">logger</th><th>消息</th></tr></thead>' +
    '<tbody>' + (rows || emptyRow(4, '（暂无运行时日志）')) + '</tbody></table></div></div>';
}

/* ---- Skill 文件管理（用户技能抽屉） ---- */
function openSkillFiles(name){
  api('/api/platform/skills/' + encodeURIComponent(name) + '/files').then(d => {
    lastSkillFiles = d;
    const files = d.files || [];
    const rows = files.map(f =>
      '<div class="mini-row"><span class="mono" style="flex:1">' + esc(f.path) + '</span>' +
      '<span class="dim mono">' + esc(fmtNum(f.size)) + ' B</span>' +
      '<button class="btn btn-ghost btn-sm" data-act="skfile-open" data-name="' + esc(name) + '" data-path="' + esc(f.path) + '">查看/编辑</button>' +
      (f.path === 'SKILL.md' ? '' : '<button class="btn btn-danger btn-sm" data-act="skfile-del" data-name="' + esc(name) + '" data-path="' + esc(f.path) + '">删除</button>') +
      '</div>').join('');
    const body = '<div class="dim" style="margin-bottom:10px">技能目录：' + esc(name) + ' · ' + (d.user ? '用户技能（可编辑文件）' : '内置技能（只读）') + '</div>' +
      '<div class="mini-list">' + (rows || '<div class="empty">（空目录）</div>') + '</div>' +
      (d.user ? '<div class="sec-h">新建 / 编辑文件</div>' +
        '<div class="composer-row" style="padding:0 0 8px;gap:8px"><input id="skFileName" class="inp" placeholder="相对路径，如 scripts/check.py"><button class="btn btn-ghost" data-act="skfile-new" data-name="' + esc(name) + '">新建文件</button></div>' : '') +
      '<pre id="skFileBody" class="code-pre" style="display:none;max-height:360px"></pre>' +
      '<div id="skFileEditBox" style="display:none"><textarea id="skFileContent" class="inp-area" style="min-height:260px;font-family:monospace;font-size:12px"></textarea>' +
      '<div style="margin-top:8px;display:flex;gap:8px"><button class="btn btn-brand" id="skFileSave">保存文件</button></div></div>';
    openDrawer('技能文件 · ' + name, d.user ? '用户技能' : '内置技能（只读）', body);
    window._skFileSaveName = name;
    document.getElementById('skFileSave').onclick = async () => {
      const path = window._skFilePath;
      if (!path){ toast('请先打开一个文件', 'info'); return; }
      try {
        await api('/api/platform/skills/' + encodeURIComponent(name) + '/files/' + path.split('/').map(encodeURIComponent).join('/'), {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: document.getElementById('skFileContent').value})});
        toast('已保存：' + path, 'ok');
        openSkillFiles(name);
      } catch (e) {
        if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err');
      }
    };
  }).catch(e => {
    if (String(e && e.message) !== 'unauthorized') toast('读取失败：' + (e && e.message ? e.message : e), 'err');
  });
}

/* ---- 新视图动作委托 ---- */
document.addEventListener('click', ev => {
  const t = ev.target;
  if (!t || !t.closest) return;
  const b = t.closest('[data-act]');
  if (!b) return;
  const act = b.dataset.act;
  const id = b.dataset.id;

  if (act === 'agent-add'){ openAgentCreateForm(); }
  else if (act === 'skill-import'){ openSkillImportForm(); }
  else if (act === 'skill-files'){ openSkillFiles(b.dataset.name || ''); }
  else if (act === 'agent-open'){
    const key = b.dataset.key || '';
    api('/api/platform/agents/' + encodeURIComponent(key)).then(d => openAgentDrawer(d)).catch(e => { if (String(e && e.message) !== 'unauthorized') toast('读取失败：' + (e && e.message ? e.message : e), 'err'); });
  }
  else if (act === 'agent-prompt-save'){
    const key = b.dataset.key || '';
    const prompt = document.getElementById('agentPrompt').value || '';
    (async () => {
      try {
        await api('/api/platform/agents/' + encodeURIComponent(key) + '/prompt', {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({prompt})});
        toast('提示词已保存：' + key, 'ok');
        const d = await api('/api/platform/agents/' + encodeURIComponent(key));
        openAgentDrawer(d);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'agent-prompt-reset'){
    const key = b.dataset.key || '';
    (async () => {
      const ok = await confirmBox('恢复默认提示词？', '将清除 ' + key + ' 的提示词覆盖，恢复内置默认。', '确认恢复');
      if (!ok) return;
      try {
        await postJSON('/api/platform/agents/' + encodeURIComponent(key) + '/prompt/reset', {});
        toast('已恢复默认提示词：' + key, 'ok');
        const d = await api('/api/platform/agents/' + encodeURIComponent(key));
        openAgentDrawer(d);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('恢复失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'agent-del'){
    const key = b.dataset.key || '';
    (async () => {
      const ok = await confirmBox('删除自定义 Agent？', '将删除 ' + key + ' 及其提示词版本与触发器，不可恢复。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/platform/agents/' + encodeURIComponent(key), {method: 'DELETE'});
        toast('已删除 Agent：' + key, 'ok');
        closeOverlay(); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'agent-ver-load'){
    const ver = Number(b.dataset.ver);
    const v = ((lastAgentDetail && lastAgentDetail.versions) || []).find(x => x.version === ver);
    if (v){ document.getElementById('agentPrompt').value = v.prompt || ''; toast('已载入版本 v' + ver + '（尚未保存）', 'info'); }
  }
  else if (act === 'trigger-add'){
    const key = b.dataset.key || '';
    const data = {name: (document.getElementById('trgName').value || '').trim(), action: document.getElementById('trgAction').value, engagement: (document.getElementById('trgEng').value || '').trim(), prompt: '', interval_seconds: parseInt(document.getElementById('trgInterval').value || '0', 10) || 0, daily_time: '', enabled: true};
    (async () => {
      try {
        await postJSON('/api/platform/agents/' + encodeURIComponent(key) + '/triggers', data);
        toast('已添加触发器', 'ok');
        const d = await api('/api/platform/agents/' + encodeURIComponent(key));
        openAgentDrawer(d);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'trigger-del'){
    (async () => {
      try {
        await api('/api/platform/triggers/' + encodeURIComponent(id), {method: 'DELETE'});
        toast('已删除触发器', 'ok');
        if (lastAgentDetail){ const d = await api('/api/platform/agents/' + encodeURIComponent(lastAgentDetail.key)); openAgentDrawer(d); }
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'mcp-add'){ openMcpForm(null); }
  else if (act === 'mcp-edit'){
    const s = lastMcpServers.find(x => String(x.id) === String(id));
    if (s) openMcpForm(s); else toast('未找到 MCP 服务器', 'err');
  }
  else if (act === 'mcp-del'){
    (async () => {
      const ok = await confirmBox('删除 MCP 服务器？', '将从平台库移除该 MCP 服务器配置（不影响外部服务）。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/platform/mcp/' + encodeURIComponent(id), {method: 'DELETE'});
        toast('已删除 MCP 服务器', 'ok'); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'mcp-refresh'){
    (async () => {
      toast('正在连接 MCP 服务器并刷新工具…', 'info');
      try {
        const r = await postJSON('/api/platform/mcp/' + encodeURIComponent(id) + '/refresh', {});
        if (r.ok) toast('刷新成功：发现 ' + (r.tools || []).length + ' 个工具', 'ok');
        else toast('连接失败：' + (r.error || ''), 'err');
        render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('刷新失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'llmrec-toggle'){
    const v = b.dataset.v === '1';
    (async () => {
      try {
        await postJSON('/api/platform/llm/recording', {enabled: v});
        toast(v ? '已开启 LLM 录制' : '已关闭 LLM 录制', 'ok');
        render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('操作失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'llmrec-clear'){
    (async () => {
      const ok = await confirmBox('清空全部录制记录？', '将删除平台库中的全部 LLM 调用录制记录，不可恢复。', '确认清空');
      if (!ok) return;
      try {
        await api('/api/platform/llm/records', {method: 'DELETE', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({})});
        toast('已清空录制记录', 'ok'); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('清空失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'llmrec-open'){
    (async () => {
      try {
        const r = await api('/api/platform/llm/records/' + encodeURIComponent(id));
        const body = '<dl class="kv">' +
          '<dt>时间</dt><dd class="mono">' + esc(r.ts) + '</dd>' +
          '<dt>角色 / 模型</dt><dd class="mono">' + esc(r.role) + ' · ' + esc(r.provider) + ' / ' + esc(r.model) + '</dd>' +
          '<dt>耗时</dt><dd class="mono">' + esc(r.latency_ms) + ' ms</dd>' +
          '<dt>Token</dt><dd class="mono">' + esc(fmtNum(r.prompt_tokens)) + ' / ' + esc(fmtNum(r.completion_tokens)) + '</dd>' +
          '<dt>状态</dt><dd>' + (r.ok ? statusPill('ok', 'ok') : statusPill('fail', 'err')) + (r.error ? ' <span class="t-err">' + esc(r.error) + '</span>' : '') + '</dd></dl>' +
          '<div class="sec-h">请求 messages</div><pre class="code-pre" style="max-height:300px">' + esc(pretty(r.request)) + '</pre>' +
          '<div class="sec-h">响应</div><pre class="code-pre" style="max-height:320px">' + esc(pretty(r.response)) + '</pre>';
        openDrawer('LLM 调用录制 #' + r.id, r.model || '', body);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('读取失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'ws-open'){ wsState.path = b.dataset.path || ''; render(); }
  else if (act === 'ws-up'){
    const parts = (wsState.path || '').split('/').filter(Boolean);
    parts.pop();
    wsState.path = parts.join('/');
    render();
  }
  else if (act === 'ws-mkdir'){
    (async () => {
      const name = prompt('新目录名称（相对当前路径）：');
      if (!name) return;
      const path = wsState.path ? wsState.path + '/' + name : name;
      try {
        await postJSON('/api/platform/workspace/mkdir', {path, engagement: wsState.engagement || ''});
        toast('已创建目录：' + path, 'ok'); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('创建失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'ws-upload'){
    const inp = document.createElement('input');
    inp.type = 'file'; inp.multiple = true;
    inp.onchange = async () => {
      const files = Array.from(inp.files || []);
      if (!files.length) return;
      const fd = new FormData();
      files.forEach(f => fd.append('file', f));
      const token = sessionStorage.getItem('camty_token') || '';
      try {
        const url = '/api/platform/workspace/upload?path=' + encodeURIComponent(wsState.path || '') + '&engagement=' + encodeURIComponent(wsState.engagement || '');
        const r = await fetch(url, {method: 'POST', headers: token ? {'Authorization': 'Bearer ' + token} : {}, body: fd});
        if (!r.ok) throw new Error('HTTP ' + r.status);
        const data = await r.json();
        toast('已上传 ' + (data.uploaded || files.length) + ' 个文件', 'ok');
        render();
      } catch (e) { toast('上传失败：' + (e && e.message ? e.message : e), 'err'); }
    };
    inp.click();
  }
  else if (act === 'ws-read'){
    const path = b.dataset.path || '';
    (async () => {
      try {
        const r = await api('/api/platform/workspace/read?path=' + encodeURIComponent(path) + '&engagement=' + encodeURIComponent(wsState.engagement || ''));
        const body = '<div class="dim" style="margin-bottom:8px">大小 ' + esc(fmtNum(r.size)) + ' B · 相对路径 <code>' + esc(r.path) + '</code></div>' +
          '<textarea id="wsEditContent" class="inp-area" style="min-height:360px;font-family:monospace;font-size:12px">' + esc(r.content || '') + '</textarea>' +
          '<div class="drawer-foot"><button class="btn btn-brand" id="wsEditSave">保存文件</button>' +
          '<button class="btn btn-ghost" data-act="close-modal">取消</button></div>';
        openDrawer('编辑文件 · ' + (r.name || path), r.path, body);
        document.getElementById('wsEditSave').onclick = async () => {
          try {
            await postJSON('/api/platform/workspace/write', {path, content: document.getElementById('wsEditContent').value, engagement: wsState.engagement || ''});
            toast('已保存：' + path, 'ok'); closeOverlay(); render();
          } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
        };
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('读取失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'ws-del'){
    const path = b.dataset.path || '';
    const isDir = b.dataset.isdir === '1';
    (async () => {
      const ok = await confirmBox(isDir ? '删除目录？' : '删除文件？', '将删除 ' + path + (isDir ? ' 及其中全部内容' : '') + '，不可恢复。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/platform/workspace/delete?path=' + encodeURIComponent(path) + '&engagement=' + encodeURIComponent(wsState.engagement || ''), {method: 'DELETE'});
        toast('已删除：' + path, 'ok'); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'sync-reload'){ render(); }
  else if (act === 'sync-save'){
    (async () => {
      const url = (document.getElementById('ssUrl').value || '').trim();
      const api_key = (document.getElementById('ssKey').value || '').trim();
      const max_per_type = parseInt(document.getElementById('ssMax').value || '500', 10) || 500;
      if (!url){ toast('请填写实例地址', 'err'); return; }
      try {
        await postJSON('/api/platform/sync/scopesentry/datasource', {url, api_key, enabled: true, page_size: 100, max_per_type});
        toast('数据源已保存', 'ok'); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'sync-seg'){
    syncDimension = b.dataset.v || 'project';
    document.querySelectorAll('#syncSeg button').forEach(x => x.classList.toggle('active', x.dataset.v === syncDimension));
    drawSyncList();
  }
  else if (act === 'sync-fetch'){
    (async () => {
      try {
        const r = await api('/api/platform/sync/scopesentry/' + (syncDimension === 'project' ? 'projects' : 'tasks'));
        if (r.error){ toast('加载失败：' + r.error, 'err'); return; }
        if (syncDimension === 'project') syncProjects = r.items || []; else syncTasks = r.items || [];
        drawSyncList();
        toast('已加载 ' + (r.items || []).length + ' 项', 'ok');
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('加载失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'sync-run'){
    (async () => {
      const engName = document.getElementById('syncEng').value || '';
      if (!engName){ toast('请选择目标交战', 'err'); return; }
      const targets = Array.from(document.querySelectorAll('.sync-item:checked')).map(x => x.value);
      if (!targets.length){ toast('请先加载并勾选要同步的项目或任务', 'err'); return; }
      const assetTypes = Array.from(document.querySelectorAll('.sync-type:checked')).map(x => x.value);
      const btn = b; btn.disabled = true;
      toast('正在同步资产…', 'info');
      try {
        const r = await postJSON('/api/platform/sync/scopesentry/sync', {engagement: engName, dimension: syncDimension, targets, asset_types: assetTypes});
        const synced = r.synced || {};
        const summary = Object.entries(synced).map(([k, v]) => k + '×' + v).join('，') || '0';
        document.getElementById('syncResult').innerHTML = '<div class="callout">同步完成：' + esc(summary) +
          ((r.errors || []).length ? ' · 错误 ' + esc(r.errors.length) + ' 项：' + esc(r.errors.slice(0, 3).join('; ')) : '') + '</div>';
        toast('同步完成：' + summary, 'ok');
        loadEngs().catch(() => {});
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('同步失败：' + (e && e.message ? e.message : e), 'err'); }
      btn.disabled = false;
    })();
  }
  else if (act === 'conv-new'){
    (async () => {
      try {
        const r = await postJSON('/api/platform/chat/conversations', {title: '新对话', engagement: eng || ''});
        chatCur = r.conversation.id;
        render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('创建失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'conv-open'){
    chatCur = Number(id) || -1;
    render();
  }
  else if (act === 'cat-add'){
    (async () => {
      const name = (document.getElementById('catName').value || '').trim();
      if (!name){ toast('请填写分类名称', 'err'); return; }
      try { await postJSON('/api/platform/categories', {name}); toast('已添加分类：' + name, 'ok'); vTasksExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'cat-del'){
    (async () => {
      const ok = await confirmBox('删除分类？', '将删除该分类，关联交战变为未分类。', '确认删除');
      if (!ok) return;
      try { await api('/api/platform/categories/' + encodeURIComponent(id), {method: 'DELETE'}); toast('已删除分类', 'ok'); vTasksExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'task-meta-save'){
    (async () => {
      const v = document.getElementById('taskCatSel').value;
      try {
        await api('/api/platform/tasks/' + encodeURIComponent(eng) + '/meta', {method: 'PATCH', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({category_id: v ? Number(v) : null})});
        toast('已保存分类', 'ok');
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'task-archive'){
    (async () => {
      if (!eng){ toast('请先选择交战', 'info'); return; }
      const ok = await confirmBox('归档此交战？', '将把 ' + eng + ' 的 YAML 与数据目录打包为 zip 并从 engagements/ 移除，可在归档列表恢复。', '确认归档');
      if (!ok) return;
      try {
        await postJSON('/api/platform/tasks/' + encodeURIComponent(eng) + '/archive', {});
        toast('已归档：' + eng, 'ok');
        await loadEngs(); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('归档失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'tpl-add'){ openTemplateForm(null); }
  else if (act === 'tpl-apply'){
    const tpl = lastTemplates.find(t => String(t.id) === String(id));
    if (!tpl){ toast('模板不存在', 'err'); return; }
    (async () => {
      const name = prompt('新交战名称（字母/数字/._-）：', '');
      if (!name) return;
      try {
        const r = await postJSON('/api/platform/tasks/create', {name, template_id: tpl.id});
        toast('已创建交战：' + r.name, 'ok');
        await loadEngs(); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('创建失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'tpl-del'){
    (async () => {
      const ok = await confirmBox('删除模板？', '将删除该任务模板，不可恢复。', '确认删除');
      if (!ok) return;
      try { await api('/api/platform/templates/' + encodeURIComponent(id), {method: 'DELETE'}); toast('已删除模板', 'ok'); vTasksExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'arch-restore'){
    (async () => {
      try { await postJSON('/api/platform/task-archives/' + encodeURIComponent(id) + '/restore', {}); toast('已恢复交战', 'ok'); await loadEngs(); vTasksExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('恢复失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'arch-del'){
    (async () => {
      const ok = await confirmBox('删除归档？', '将删除归档 zip 文件与记录，不可恢复。', '确认删除');
      if (!ok) return;
      try { await api('/api/platform/task-archives/' + encodeURIComponent(id), {method: 'DELETE'}); toast('已删除归档', 'ok'); vTasksExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'nch-add'){ openNotifyChannelForm(); }
  else if (act === 'nch-test'){
    (async () => {
      toast('正在发送测试消息…', 'info');
      try { const r = await postJSON('/api/platform/notify/channels/' + encodeURIComponent(id) + '/test', {}); toast(r.ok ? '测试成功' : ('测试失败：' + (r.message || '')), r.ok ? 'ok' : 'err'); vNotifyExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('测试失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'nch-del'){
    (async () => {
      const ok = await confirmBox('删除通知渠道？', '将删除该平台通知渠道。', '确认删除');
      if (!ok) return;
      try { await api('/api/platform/notify/channels/' + encodeURIComponent(id), {method: 'DELETE'}); toast('已删除渠道', 'ok'); vNotifyExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'ndel-retry'){
    (async () => {
      try { const r = await postJSON('/api/platform/notify/deliveries/' + encodeURIComponent(id) + '/retry', {}); toast(r.ok ? '重试成功' : ('重试失败：' + (r.message || '')), r.ok ? 'ok' : 'err'); vNotifyExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('重试失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'asset-rule-add'){
    (async () => {
      const kind = document.getElementById('arKind').value;
      const pattern = (document.getElementById('arPattern').value || '').trim();
      const note = (document.getElementById('arNote').value || '').trim();
      if (!pattern){ toast('请填写模式 pattern', 'err'); return; }
      try { await postJSON('/api/platform/asset-rules', {kind, pattern, note, enabled: true}); toast('已添加全局资产拦截规则', 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'asset-rule-toggle'){
    (async () => {
      try { await postJSON('/api/platform/asset-rules/' + encodeURIComponent(id) + '/toggle', {enabled: b.dataset.v === '1'}); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('操作失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'asset-rule-del'){
    (async () => {
      try { await api('/api/platform/asset-rules/' + encodeURIComponent(id), {method: 'DELETE'}); toast('已删除全局规则', 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'task-rule-add'){
    (async () => {
      const kind = document.getElementById('trKind').value;
      const pattern = (document.getElementById('trPattern').value || '').trim();
      const action = document.getElementById('trAction').value;
      if (!pattern){ toast('请填写模式 pattern', 'err'); return; }
      try { await postJSON(engURL('/intercept-rules'), {kind, pattern, note: '', action, enabled: true}); toast('已添加任务级规则', 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'task-rule-toggle'){
    (async () => {
      try { await postJSON(engURL('/intercept-rules/' + encodeURIComponent(id) + '/toggle'), {enabled: b.dataset.v === '1'}); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('操作失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'task-rule-del'){
    (async () => {
      try { await api(engURL('/intercept-rules/' + encodeURIComponent(id)), {method: 'DELETE'}); toast('已删除任务级规则', 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'pending-ok' || act === 'pending-no'){
    (async () => {
      try { await postJSON('/api/platform/pending/' + encodeURIComponent(id), {approve: act === 'pending-ok', reason: ''}); toast(act === 'pending-ok' ? '已批准' : '已拒绝', 'ok'); vPendingExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('操作失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'finding-save'){
    const fid = b.dataset.fid || '';
    (async () => {
      try {
        await api(engURL('/findings/' + encodeURIComponent(fid)), {method: 'PATCH', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({
          severity: document.getElementById('fEditSev').value,
          disposal: document.getElementById('fEditDisp').value,
          verified: document.getElementById('fEditVer').value === '1',
          detail: document.getElementById('fEditDetail').value
        })});
        toast('已保存发现修改：' + fid, 'ok');
        closeOverlay(); render();
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'finding-del'){
    const fid = b.dataset.fid || '';
    (async () => {
      const ok = await confirmBox('删除发现？', '将从台账删除 ' + fid + '，不可恢复。', '确认删除');
      if (!ok) return;
      try { await api(engURL('/findings/' + encodeURIComponent(fid)), {method: 'DELETE'}); toast('已删除发现：' + fid, 'ok'); closeOverlay(); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'goal-add'){
    (async () => {
      const text = (document.getElementById('goalText').value || '').trim();
      if (!text){ toast('请输入目标内容', 'err'); return; }
      try { await postJSON(engURL('/goals'), {text, done_when: ''}); toast('已添加目标', 'ok'); vDashExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'goal-del'){
    (async () => {
      try { await api(engURL('/goals/' + encodeURIComponent(id)), {method: 'DELETE'}); toast('已删除目标', 'ok'); vDashExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'constraint-add'){
    (async () => {
      const rule = (document.getElementById('consRule').value || '').trim();
      const type = document.getElementById('consType').value;
      if (!rule){ toast('请输入约束内容', 'err'); return; }
      try { await postJSON(engURL('/constraints'), {type, rule}); toast('已添加约束', 'ok'); vDashExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('添加失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'constraint-del'){
    (async () => {
      try { await api(engURL('/constraints/' + encodeURIComponent(id)), {method: 'DELETE'}); toast('已删除约束', 'ok'); vDashExtras(renderSeq); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'engine-stop' || act === 'engine-pause'){
    (async () => {
      const action = act === 'engine-stop' ? 'stop' : 'pause';
      try { await postJSON(engURL('/control'), {action}); toast('已发送 ' + action + ' 指令', 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('操作失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'engine-resume'){
    (async () => {
      try { const r = await postJSON(engURL('/control'), {action: 'resume'}); toast('引擎：' + ((r && r.status) || 'ok'), 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('恢复失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'traffic-clear'){
    (async () => {
      const ok = await confirmBox('清空流量记录？', '将删除当前交战 traffic.jsonl 中的全部录制记录（文件被删除）。', '确认清空');
      if (!ok) return;
      try { const r = await api(engURL('/traffic'), {method: 'DELETE'}); toast('已删除 ' + (r.deleted || 0) + ' 条流量记录', 'ok'); render(); }
      catch (e) { if (String(e && e.message) !== 'unauthorized') toast('清空失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'tool-override-save'){
    (async () => {
      const name = (document.getElementById('toName').value || '').trim();
      const desc = (document.getElementById('toDesc').value || '').trim();
      if (!name){ toast('请填写适配器名', 'err'); return; }
      try {
        await api('/api/platform/tools/overrides/' + encodeURIComponent(name), {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({description: desc})});
        toast('已保存说明覆盖：' + name, 'ok'); vToolsExtras(renderSeq);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'tool-override-del'){
    (async () => {
      try {
        await api('/api/platform/tools/overrides/' + encodeURIComponent(b.dataset.name || ''), {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({description: ''})});
        toast('已移除说明覆盖', 'ok'); vToolsExtras(renderSeq);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('移除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'skfile-open'){
    const name = b.dataset.name || '';
    const path = b.dataset.path || '';
    (async () => {
      try {
        const r = await api('/api/platform/skills/' + encodeURIComponent(name) + '/files/' + path.split('/').map(encodeURIComponent).join('/'));
        window._skFilePath = path;
        const pre = document.getElementById('skFileBody');
        const editBox = document.getElementById('skFileEditBox');
        const ta = document.getElementById('skFileContent');
        if (pre && editBox && ta){
          pre.style.display = 'none';
          editBox.style.display = 'block';
          ta.value = r.content || '';
          window._skFileReadonly = !r.user;
          document.getElementById('skFileSave').style.display = r.user ? '' : 'none';
        }
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('读取失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'skfile-new'){
    const name = b.dataset.name || '';
    const path = (document.getElementById('skFileName').value || '').trim();
    if (!path){ toast('请填写文件相对路径', 'err'); return; }
    (async () => {
      try {
        await api('/api/platform/skills/' + encodeURIComponent(name) + '/files/' + path.split('/').map(encodeURIComponent).join('/'), {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({content: ''})});
        toast('已创建文件：' + path, 'ok');
        openSkillFiles(name);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('创建失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
  else if (act === 'skfile-del'){
    const name = b.dataset.name || '';
    const path = b.dataset.path || '';
    (async () => {
      const ok = await confirmBox('删除技能文件？', '将删除 ' + path + '，不可恢复。', '确认删除');
      if (!ok) return;
      try {
        await api('/api/platform/skills/' + encodeURIComponent(name) + '/files/' + path.split('/').map(encodeURIComponent).join('/'), {method: 'DELETE'});
        toast('已删除：' + path, 'ok');
        openSkillFiles(name);
      } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('删除失败：' + (e && e.message ? e.message : e), 'err'); }
    })();
  }
});

function openAgentCreateForm(){
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="agKey">标识 key（字母/数字/._-）</label>' +
    '<input id="agKey" class="inp" placeholder="如 custom-reviewer" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="agName">名称</label>' +
    '<input id="agName" class="inp" placeholder="显示名称"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="agDesc">描述</label>' +
    '<input id="agDesc" class="inp" placeholder="一句话说明用途"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="agPrompt">提示词（可选）</label>' +
    '<textarea id="agPrompt" class="inp-area" style="min-height:160px;font-family:monospace;font-size:12px"></textarea></div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="agCreateBtn">创建 Agent</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button></div>';
  openDrawer('新建 Agent', '自定义 Agent 保存到平台库', body);
  document.getElementById('agCreateBtn').onclick = async () => {
    const key = (document.getElementById('agKey').value || '').trim();
    const name = (document.getElementById('agName').value || '').trim();
    const description = (document.getElementById('agDesc').value || '').trim();
    const prompt = (document.getElementById('agPrompt').value || '').trim();
    if (!key){ toast('请填写标识 key', 'err'); return; }
    try {
      await postJSON('/api/platform/agents', {key, name, description, prompt, enabled: true});
      toast('已创建 Agent：' + key, 'ok'); closeOverlay(); render();
    } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('创建失败：' + (e && e.message ? e.message : e), 'err'); }
  };
}

function openMcpForm(server){
  const isEdit = !!server;
  const cur = server || {name: '', transport: 'http', url: '', command: '', args: '', enabled: true};
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="mcpName">名称 name</label>' +
    '<input id="mcpName" class="inp" value="' + esc(cur.name || '') + '"' + (isEdit ? ' disabled' : '') + ' placeholder="如 burp / scopesentry" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="mcpTransport">传输 transport</label>' +
    '<select id="mcpTransport" class="inp" style="width:100%"><option value="http"' + (cur.transport === 'http' ? ' selected' : '') + '>http（Streamable HTTP）</option><option value="sse"' + (cur.transport === 'sse' ? ' selected' : '') + '>sse</option><option value="stdio"' + (cur.transport === 'stdio' ? ' selected' : '') + '>stdio（子进程）</option></select></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="mcpUrl">URL（http / sse）</label>' +
    '<input id="mcpUrl" class="inp" value="' + esc(cur.url || '') + '" placeholder="http://127.0.0.1:9876/mcp" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="mcpToken">Bearer Token（可选）</label>' +
    '<input id="mcpToken" class="inp" type="password" autocomplete="new-password" placeholder="' + esc(isEdit ? '已设置（留空保持不变）' : '可选') + '"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="mcpCmd">命令 command（stdio）</label>' +
    '<input id="mcpCmd" class="inp" value="' + esc(cur.command || '') + '" placeholder="如 npx" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="mcpArgs">参数 args（stdio，空格分隔）</label>' +
    '<input id="mcpArgs" class="inp" value="' + esc(cur.args || '') + '" placeholder="如 -y @modelcontextprotocol/server-filesystem /tmp" autocomplete="off"></div>' +
    '<label style="display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:var(--text-2)"><input id="mcpEnabled" type="checkbox"' + (cur.enabled ? ' checked' : '') + '> 启用（引擎启动时自动接入工具）</label>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="mcpSaveBtn">' + (isEdit ? '保存修改' : '添加服务器') + '</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button></div>';
  openDrawer(isEdit ? ('编辑 MCP · ' + (cur.name || '')) : '添加 MCP 服务器', '支持 HTTP / SSE / stdio 传输', body);
  document.getElementById('mcpSaveBtn').onclick = async () => {
    const data = {
      name: (document.getElementById('mcpName').value || '').trim(),
      transport: document.getElementById('mcpTransport').value,
      url: (document.getElementById('mcpUrl').value || '').trim(),
      token: (document.getElementById('mcpToken').value || '').trim(),
      command: (document.getElementById('mcpCmd').value || '').trim(),
      args: (document.getElementById('mcpArgs').value || '').trim(),
      env: {}, enabled: document.getElementById('mcpEnabled').checked
    };
    if (!data.name){ toast('请填写名称', 'err'); return; }
    try {
      if (isEdit) await api('/api/platform/mcp/' + encodeURIComponent(cur.id), {method: 'PUT', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)});
      else await postJSON('/api/platform/mcp', data);
      toast('已保存 MCP 服务器：' + data.name, 'ok'); closeOverlay(); render();
    } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
  };
}

function openNotifyChannelForm(){
  const engOpts = '<option value="">全部交战</option>' + engList.map(e => '<option value="' + esc(e.name) + '">' + esc(e.name) + '</option>').join('');
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="nchName">名称</label>' +
    '<input id="nchName" class="inp" placeholder="如 飞书告警群" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="nchType">类型</label>' +
    '<select id="nchType" class="inp" style="width:100%"><option value="webhook">webhook</option><option value="feishu">飞书 feishu</option><option value="dingtalk">钉钉 dingtalk</option><option value="wecom">企微 wecom</option><option value="telegram">Telegram</option></select></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="nchUrl">Webhook URL</label>' +
    '<input id="nchUrl" class="inp" placeholder="https://..." autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="nchChat">Telegram chat_id（仅 telegram）</label>' +
    '<input id="nchChat" class="inp" placeholder="可选" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="nchSev">最低推送级别</label>' +
    '<select id="nchSev" class="inp" style="width:100%"><option value="critical">critical</option><option value="high" selected>high</option><option value="medium">medium</option><option value="low">low</option><option value="info">info</option></select></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="nchEng">限定交战</label>' +
    '<select id="nchEng" class="inp" style="width:100%">' + engOpts + '</select></div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="nchSaveBtn">保存渠道</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button></div>';
  openDrawer('添加通知渠道', '平台渠道：支持多实例与投递记录', body);
  document.getElementById('nchSaveBtn').onclick = async () => {
    const data = {
      name: (document.getElementById('nchName').value || '').trim() || '未命名渠道',
      type: document.getElementById('nchType').value,
      url: (document.getElementById('nchUrl').value || '').trim(),
      chat_id: (document.getElementById('nchChat').value || '').trim(),
      min_severity: document.getElementById('nchSev').value,
      events: ['finding', 'engine_done'],
      engagement: document.getElementById('nchEng').value,
      enabled: true
    };
    if (!data.url){ toast('请填写 Webhook URL', 'err'); return; }
    try {
      await postJSON('/api/platform/notify/channels', data);
      toast('已添加通知渠道', 'ok'); closeOverlay(); vNotifyExtras(renderSeq);
    } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
  };
}

function openTemplateForm(tpl){
  const isEdit = !!tpl;
  const cur = tpl || {name: '', description: '', goal: '', pack: 'ext-web', scope: {}, constraints: []};
  const body = '<div class="form-field" style="margin-bottom:12px"><label for="tplName">模板名称</label>' +
    '<input id="tplName" class="inp" value="' + esc(cur.name || '') + '" autocomplete="off"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="tplDesc">描述</label>' +
    '<input id="tplDesc" class="inp" value="' + esc(cur.description || '') + '"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="tplPack">场景包 pack</label>' +
    '<input id="tplPack" class="inp" value="' + esc(cur.pack || 'ext-web') + '" placeholder="ext-web / int-ad"></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="tplGoal">目标 goal</label>' +
    '<textarea id="tplGoal" class="inp-area" style="min-height:70px">' + esc(cur.goal || '') + '</textarea></div>' +
    '<div class="form-field" style="margin-bottom:12px"><label for="tplScope">scope（JSON，如 {"domains":["example.com"]}）</label>' +
    '<textarea id="tplScope" class="inp-area" style="min-height:70px;font-family:monospace;font-size:12px">' + esc(JSON.stringify(cur.scope || {}, null, 2)) + '</textarea></div>' +
    '<div class="drawer-foot"><button class="btn btn-brand" id="tplSaveBtn">保存模板</button>' +
    '<button class="btn btn-ghost" data-act="close-modal">取消</button></div>';
  openDrawer(isEdit ? ('编辑模板 · ' + (cur.name || '')) : '新建任务模板', '模板可快速创建交战 YAML', body);
  document.getElementById('tplSaveBtn').onclick = async () => {
    let scope = {};
    try { scope = JSON.parse(document.getElementById('tplScope').value || '{}'); } catch (e) { toast('scope JSON 解析失败', 'err'); return; }
    const data = {name: (document.getElementById('tplName').value || '').trim(), description: (document.getElementById('tplDesc').value || '').trim(), pack: (document.getElementById('tplPack').value || 'ext-web').trim(), goal: (document.getElementById('tplGoal').value || '').trim(), scope, constraints: cur.constraints || [], category_id: cur.category_id || null};
    if (!data.name){ toast('请填写模板名称', 'err'); return; }
    try {
      if (isEdit) await api('/api/platform/templates/' + encodeURIComponent(cur.id), {method: 'PATCH', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(data)});
      else await postJSON('/api/platform/templates', data);
      toast('已保存模板', 'ok'); closeOverlay(); vTasksExtras(renderSeq);
    } catch (e) { if (String(e && e.message) !== 'unauthorized') toast('保存失败：' + (e && e.message ? e.message : e), 'err'); }
  };
}

</script></body></html>
"""
