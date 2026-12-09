// 和 board-vuln.html 里的代码完全一样（故意保留 innerHTML 漏洞），只是挪到了外部文件。
// 看看 CSP 能不能救场。
document.cookie = 'demo_token=abc123-this-is-your-session; Path=/';

async function load() {
  const messages = await (await fetch('/api/messages')).json();
  let html = '';
  for (const m of messages) {
    html += '<div class="msg"><b>' + m.name + '</b>' + m.text + '</div>';   // 漏洞仍在
  }
  document.getElementById('list').innerHTML = html;
}

document.getElementById('form').addEventListener('submit', async (e) => {
  e.preventDefault();
  await fetch('/api/messages', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: document.getElementById('name').value,
      text: document.getElementById('text').value,
    }),
  });
  document.getElementById('text').value = '';
  load();
});
document.getElementById('reset').addEventListener('click', async () => {
  await fetch('/api/messages/reset', { method: 'POST' });
  load();
});
load();
