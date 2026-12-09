// 来自 127.0.0.1:9000 的“第三方脚本”。如果 CSP 允许它执行，它能做页面上任何事。
(function () {
  const el = document.getElementById('t5');
  if (el) { el.textContent = '执行了（第三方脚本拥有页面的全部权限）'; el.className = 'ok'; }
})();
