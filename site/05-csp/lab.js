// CSP 实验场的测试脚本
function mark(id, ok, text) {
  const el = document.getElementById(id);
  el.textContent = text || (ok ? '执行了' : '被拦截');
  el.className = ok ? 'ok' : 'bad';
}

// 记录所有 CSP 违规事件（越早注册越好，所以这个脚本放在 <head> 里）
const violations = [];
document.addEventListener('securitypolicyviolation', (e) => {
  violations.push(e.effectiveDirective + '  拦截了  ' + (e.blockedURI || '(内联代码)'));
  const pre = document.getElementById('violations');
  if (pre) pre.textContent = violations.join('\n');
});

document.addEventListener('DOMContentLoaded', () => {
  document.getElementById('policy').textContent =
    new URLSearchParams(location.search).get('policy') || '（无 CSP）';
  mark('t2', true);
  if (violations.length) document.getElementById('violations').textContent = violations.join('\n');

  // eval 测试
  try { eval('1 + 1'); mark('t4', true); }
  catch (e) { mark('t4', false, '被拦截：' + e.name); }

  // 图片测试
  const img = document.getElementById('img');
  const check = () => mark('t6', img.naturalWidth > 0, img.naturalWidth > 0 ? '加载了' : '被拦截');
  if (img.complete) check(); else { img.addEventListener('load', check); img.addEventListener('error', check); }

  // connect-src 测试
  fetch('http://127.0.0.1:9000/collect?d=' + encodeURIComponent('来自 CSP 实验场的 fetch'))
    .then(() => mark('t7', true, '发出去了'))
    .catch(() => mark('t7', false, '被拦截'));
});
