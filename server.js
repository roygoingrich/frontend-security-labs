// =====================================================================
// 前端安全练习服务器（只用于本地学习）
//
// 启动：  node server.js
// 会同时开两个“网站”：
//   正规网站（受害者）：  http://localhost:8000      -> 提供 site/ 目录
//   攻击者网站：          http://127.0.0.1:9000      -> 提供 evil/ 目录
//
// 为什么一个用 localhost、一个用 127.0.0.1？
//   - 端口不同 => 不同“源”（Origin），同源策略会把它们当成两个网站。
//   - 主机名不同 => 不同“站点”（Site），SameSite Cookie 也会把它们当成跨站。
//   这样就能在一台电脑上真实地模拟“用户访问了一个恶意网站”。
//
// 不需要安装任何依赖，只用 Node.js 自带模块。
// 这个文件本身也是学习材料：每个接口旁边都写了它在演示什么。
// =====================================================================

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const SITE_PORT = 8000;
const EVIL_PORT = 9000;
const SITE = 'http://localhost:' + SITE_PORT;
const EVIL = 'http://127.0.0.1:' + EVIL_PORT;

// ---------------------------------------------------------------------
// 小工具函数
// ---------------------------------------------------------------------

// HTML 转义：把 & < > " ' 换成实体，这是防 XSS 最基本的一招（第 3 章）
function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function parseCookies(req) {
  const out = {};
  (req.headers.cookie || '').split(';').forEach(part => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

// 读取请求体，支持 表单(urlencoded) 和 JSON 两种格式
function readBody(req) {
  return new Promise(resolve => {
    let data = '';
    req.on('data', c => { data += c; if (data.length > 1e5) req.destroy(); });
    req.on('end', () => {
      const type = req.headers['content-type'] || '';
      try {
        if (type.includes('application/json')) return resolve(JSON.parse(data || '{}'));
        return resolve(Object.fromEntries(new URLSearchParams(data)));
      } catch (e) { resolve({}); }
    });
  });
}

function send(res, status, body, headers = {}) {
  res.writeHead(status, headers);
  res.end(body);
}
function sendJson(res, obj, headers = {}) {
  send(res, 200, JSON.stringify(obj, null, 2), { 'Content-Type': 'application/json; charset=utf-8', ...headers });
}
function redirect(res, to, headers = {}) {
  send(res, 302, '', { Location: to, ...headers });
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json; charset=utf-8',
  '.md': 'text/plain; charset=utf-8',
};

// ---------------------------------------------------------------------
// 给某些页面加“安全响应头”。看看哪些页面有、哪些没有，对比效果。
// ---------------------------------------------------------------------
const EXTRA_HEADERS = {
  // 第 5 章：给留言板加 CSP。注意 script-src 只允许本站的外部脚本，
  // 所以页面里的内联脚本、onerror= 这类内联事件都会被浏览器拒绝执行。
  '/05-csp/board-csp.html': {
    'Content-Security-Policy':
      "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
      "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
  },
  // 第 6 章：防点击劫持。两种头一起用：老浏览器认 X-Frame-Options，新浏览器认 frame-ancestors
  '/06-iframe/settings-safe.html': {
    'X-Frame-Options': 'DENY',
    'Content-Security-Policy': "frame-ancestors 'none'",
  },
};

// ---------------------------------------------------------------------
// 内存里的“数据库”（重启服务器就清空）
// ---------------------------------------------------------------------
let messages = [
  { name: '小明', text: '大家好，这是第一条留言！' },
  { name: '小红', text: '天气不错 :)' },
];
let bank = { balance: 10000, log: [] };       // 第 4 章的银行账户
const sessions = {};                           // sid -> { user, csrf, safe }
let loot = [];                                 // 攻击者“收集”到的数据

function resetBank() { bank = { balance: 10000, log: [] }; }

// ---------------------------------------------------------------------
// 正规网站（localhost:8000）的接口
// ---------------------------------------------------------------------
async function siteRoutes(req, res, url) {
  const p = url.pathname;

  // ===== 第 1 章：回显请求，看看浏览器到底发了什么 =====
  if (p === '/api/echo') {
    const body = req.method === 'POST' ? await readBody(req) : null;
    return sendJson(res, {
      说明: '这是服务器收到的请求内容',
      method: req.method,
      path: p,
      query: Object.fromEntries(url.searchParams),
      headers: req.headers,
      body,
    });
  }

  // ===== 第 2 章：同源策略 =====
  // 一个“秘密”接口，没有任何 CORS 头 => 别的源用 fetch 读不到响应
  if (p === '/api/secret') {
    console.log('[8000] /api/secret 被请求了，Origin =', req.headers.origin || '(无)');
    return sendJson(res, { secret: '只有本站能读到的秘密：42' });
  }
  // 同一个秘密，但服务器主动用 CORS 允许 127.0.0.1:9000 读取
  if (p === '/api/secret-cors') {
    return sendJson(res, { secret: '服务器主动允许你读：42' }, {
      'Access-Control-Allow-Origin': EVIL,
    });
  }
  // 设置两个 Cookie：一个普通的，一个 HttpOnly 的
  if (p === '/api/set-cookies') {
    return sendJson(res, { ok: true, 说明: '已设置 visible_cookie 和 httponly_cookie' }, {
      'Set-Cookie': [
        'visible_cookie=hello-js; Path=/',
        'httponly_cookie=js-cannot-see-me; Path=/; HttpOnly',
      ],
    });
  }
  // 看看服务器收到了哪些 Cookie
  if (p === '/api/whoami') {
    return sendJson(res, { 服务器收到的Cookie: parseCookies(req) });
  }

  // ===== 第 3 章：XSS =====
  // 反射型 XSS（有漏洞）：把 q 参数原样拼进 HTML
  if (p === '/xss/search') {
    const q = url.searchParams.get('q') || '';
    return send(res, 200, searchPage(q, false), { 'Content-Type': MIME['.html'] });
  }
  // 反射型 XSS（修复）：输出前先转义
  if (p === '/xss/search-safe') {
    const q = url.searchParams.get('q') || '';
    return send(res, 200, searchPage(escapeHtml(q), true), { 'Content-Type': MIME['.html'] });
  }
  // 留言板接口（存储型 XSS 用）
  if (p === '/api/messages' && req.method === 'GET') return sendJson(res, messages);
  if (p === '/api/messages' && req.method === 'POST') {
    const b = await readBody(req);
    // 注意：服务器这里没做任何过滤，原样存储（真实项目里通常也会这样，
    // 正确做法是在“输出”的时候根据上下文转义，而不是在输入时乱删字符）
    messages.push({ name: String(b.name || '匿名').slice(0, 50), text: String(b.text || '').slice(0, 500) });
    return sendJson(res, { ok: true });
  }
  if (p === '/api/messages/reset' && req.method === 'POST') {
    messages = messages.slice(0, 2);
    return sendJson(res, { ok: true });
  }

  // ===== 第 4 章：CSRF 银行 =====
  if (p === '/bank/me') {
    // ?mode=safe 时看安全版的 Cookie，否则看有漏洞版的 Cookie
    const c = parseCookies(req);
    const s = url.searchParams.get('mode') === 'safe' ? sessions[c.bank_sid_safe] : sessions[c.bank_sid];
    return sendJson(res, {
      loggedIn: !!s,
      user: s ? s.user : null,
      csrf: s && s.safe ? s.csrf : undefined,
      balance: bank.balance,
      log: bank.log,
    });
  }
  // 有漏洞版登录：Cookie 设置成 SameSite=None，跨站请求也会带上
  // （现代浏览器默认是 Lax，这里故意关掉保护来演示攻击原理；SameSite=None 必须配 Secure）
  if (p === '/bank/login' && req.method === 'POST') {
    const sid = crypto.randomBytes(16).toString('hex');
    sessions[sid] = { user: 'alice', safe: false };
    return redirect(res, '/04-csrf/bank.html', {
      'Set-Cookie': `bank_sid=${sid}; Path=/; HttpOnly; Secure; SameSite=None`,
    });
  }
  // 有漏洞版转账：只看 Cookie，不检查请求是从哪里来的
  if (p === '/bank/transfer' && req.method === 'POST') {
    const s = sessions[parseCookies(req).bank_sid];
    const b = await readBody(req);
    console.log('[8000] /bank/transfer 收到转账请求，Origin =', req.headers.origin, '登录状态 =', !!s);
    if (!s) return send(res, 401, '<p>未登录</p>', { 'Content-Type': MIME['.html'] });
    doTransfer(b, req.headers.origin, '有漏洞版');
    return redirect(res, '/04-csrf/bank.html');
  }
  // 安全版登录：SameSite=Lax + 生成 CSRF Token
  if (p === '/bank/login-safe' && req.method === 'POST') {
    const sid = crypto.randomBytes(16).toString('hex');
    sessions[sid] = { user: 'alice', safe: true, csrf: crypto.randomBytes(16).toString('hex') };
    return redirect(res, '/04-csrf/bank-safe.html', {
      'Set-Cookie': `bank_sid_safe=${sid}; Path=/; HttpOnly; SameSite=Lax`,
    });
  }
  // 安全版转账：三道防线
  if (p === '/bank/transfer-safe' && req.method === 'POST') {
    const s = sessions[parseCookies(req).bank_sid_safe];
    const b = await readBody(req);
    const origin = req.headers.origin;
    console.log('[8000] /bank/transfer-safe 收到转账请求，Origin =', origin, '登录状态 =', !!s);
    // 防线 1：SameSite=Lax 让跨站 POST 根本不带 Cookie，于是这里就是“未登录”
    if (!s) return rejectPage(res, '没有收到登录 Cookie（SameSite=Lax 让跨站 POST 请求不带 Cookie）');
    // 防线 2：检查 Origin 头，必须是本站
    if (origin && origin !== SITE) return rejectPage(res, 'Origin 头是 ' + origin + '，不是本站');
    // 防线 3：检查 CSRF Token，攻击者猜不到它
    if (!b.csrf || b.csrf !== s.csrf) return rejectPage(res, 'CSRF Token 不对或缺失');
    doTransfer(b, origin, '安全版');
    return redirect(res, '/04-csrf/bank-safe.html');
  }
  if (p === '/bank/reset' && req.method === 'POST') {
    resetBank();
    return redirect(res, req.headers.referer || '/04-csrf/bank.html');
  }

  // ===== 第 5 章：CSP =====
  // nonce 示例：每次请求生成一个随机 nonce，只有带对了 nonce 的 <script> 才能执行
  if (p === '/05-csp/nonce.html') {
    const nonce = crypto.randomBytes(16).toString('base64');
    const html = fs.readFileSync(path.join(__dirname, 'site/05-csp/nonce.html'), 'utf8')
      .replace(/\{\{NONCE\}\}/g, nonce);
    return send(res, 200, html, {
      'Content-Type': MIME['.html'],
      'Content-Security-Policy': `script-src 'nonce-${nonce}'; object-src 'none'; base-uri 'none'`,
    });
  }
  // CSP 实验场：把 ?policy= 里的内容直接作为 CSP 头发出去，方便你试各种写法
  if (p === '/05-csp/lab') {
    const policy = (url.searchParams.get('policy') || '').replace(/[\r\n]/g, ' ');
    const html = fs.readFileSync(path.join(__dirname, 'site/05-csp/lab-page.html'), 'utf8');
    const headers = { 'Content-Type': MIME['.html'] };
    if (policy.trim()) headers['Content-Security-Policy'] = policy;
    return send(res, 200, html, headers);
  }

  return false; // 不是接口，交给静态文件处理
}

function doTransfer(b, origin, mode) {
  const amount = Math.max(0, Math.min(Number(b.amount) || 0, bank.balance));
  bank.balance -= amount;
  bank.log.unshift({
    time: new Date().toLocaleTimeString('zh-CN'),
    to: String(b.to || '').slice(0, 30),
    amount,
    origin: origin || '(无 Origin 头)',
    mode,
  });
}

function rejectPage(res, reason) {
  console.log('[8000] 拒绝转账：', reason);
  return send(res, 403,
    `<!doctype html><meta charset="utf-8"><link rel="stylesheet" href="/common.css">
     <body class="site"><main><h1>转账被拒绝</h1><p class="bad">原因：${escapeHtml(reason)}</p>
     <p><a href="/04-csrf/bank-safe.html">回到安全版银行</a></p></main></body>`,
    { 'Content-Type': MIME['.html'] });
}

// 反射型 XSS 的搜索页面。注意 q 是直接拼进字符串的
function searchPage(q, safe) {
  return `<!doctype html><html lang="zh"><head><meta charset="utf-8">
<title>搜索 - ${safe ? '修复版' : '有漏洞版'}</title><link rel="stylesheet" href="/common.css"></head>
<body class="site"><main>
<p><a href="/03-xss/">返回第 3 章</a></p>
<h1>商品搜索（${safe ? '修复版：输出前转义' : '有漏洞版：原样输出'}）</h1>
<form action="${safe ? '/xss/search-safe' : '/xss/search'}">
  <input name="q" placeholder="搜索商品" size="40"> <button>搜索</button>
</form>
<p>你搜索的是：<b>${q}</b></p>
<p class="muted">没有找到相关商品。</p>
<p class="muted">按 F12 打开开发者工具，在 Elements 面板里看看你输入的内容变成了什么。</p>
</main></body></html>`;
}

// ---------------------------------------------------------------------
// 攻击者网站（127.0.0.1:9000）的接口
// ---------------------------------------------------------------------
async function evilRoutes(req, res, url) {
  const p = url.pathname;
  // “收集器”：XSS 偷到的数据会被发到这里
  if (p === '/collect') {
    const item = { time: new Date().toLocaleTimeString('zh-CN'), data: url.searchParams.get('d') || '', from: req.headers.referer || '' };
    loot.unshift(item);
    console.log('[9000] 攻击者收到数据：', item.data);
    // 返回一张 1x1 的透明 gif，这样 <img src> 方式发送也不会报错
    return send(res, 200, Buffer.from('R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7', 'base64'),
      { 'Content-Type': 'image/gif', 'Access-Control-Allow-Origin': '*' });
  }
  if (p === '/api/loot') return sendJson(res, loot);
  if (p === '/api/loot/clear' && req.method === 'POST') { loot = []; return sendJson(res, { ok: true }); }
  return false;
}

// ---------------------------------------------------------------------
// 静态文件：先在 site/ 或 evil/ 里找，找不到再到 shared/ 里找
// ---------------------------------------------------------------------
function serveStatic(req, res, url, rootName) {
  let p = decodeURIComponent(url.pathname);
  if (p.endsWith('/')) p += 'index.html';
  for (const dir of [rootName, 'shared']) {
    const root = path.join(__dirname, dir);
    const file = path.normalize(path.join(root, p));
    // 防止 ../../ 这样的路径穿越，读到目录外的文件
    if (!file.startsWith(root + path.sep)) return send(res, 403, 'Forbidden');
    if (fs.existsSync(file) && fs.statSync(file).isFile()) {
      const headers = {
        'Content-Type': MIME[path.extname(file)] || 'application/octet-stream',
        'Cache-Control': 'no-store',
        ...(rootName === 'site' ? EXTRA_HEADERS[p] || {} : {}),
      };
      return send(res, 200, fs.readFileSync(file), headers);
    }
  }
  send(res, 404, '<meta charset="utf-8">404 找不到这个页面', { 'Content-Type': MIME['.html'] });
}

function makeServer(rootName, routes) {
  return http.createServer(async (req, res) => {
    try {
      const url = new URL(req.url, 'http://x');
      const handled = await routes(req, res, url);
      if (handled === false) serveStatic(req, res, url, rootName);
    } catch (e) {
      console.error(e);
      if (!res.headersSent) send(res, 500, 'Server error');
    }
  });
}

makeServer('site', siteRoutes).listen(SITE_PORT, () =>
  console.log(`正规网站已启动：  ${SITE}/`));
makeServer('evil', evilRoutes).listen(EVIL_PORT, () =>
  console.log(`攻击者网站已启动：${EVIL}/\n按 Ctrl+C 停止。`));
