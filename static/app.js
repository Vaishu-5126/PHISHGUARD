// All text is inserted with textContent, so pasted emails can never run as HTML.
const $ = (id) => document.getElementById(id);
let token = sessionStorage.getItem('token');

async function api(path, body) {
  const headers = { 'Content-Type': 'application/json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const res = await fetch(path, {
    method: body ? 'POST' : 'GET',
    headers,
    body: body && JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/api/login') setToken(null);
  if (!res.ok) throw new Error(typeof data.detail === 'string' ? data.detail : 'Please check what you typed');
  return data;
}

function setToken(value) {
  token = value;
  if (value) sessionStorage.setItem('token', value);
  else sessionStorage.removeItem('token');
  $('auth').hidden = !!value;
  $('app').hidden = !value;
  $('logout').hidden = !value;
  $('result').hidden = true;
  if (value) loadHistory();
}

function fill(list, items) {
  list.replaceChildren(...items.map((text) => {
    const li = document.createElement('li');
    li.textContent = text;
    return li;
  }));
}

async function loadHistory() {
  try {
    const { counts, scans } = await api('/api/history');
    $('counts').textContent = Object.entries(counts).map(([k, v]) => `${k}: ${v}`).join(' | ') || 'No scans yet';
    fill($('history'), scans.map((s) => `${s.score}/100 (${s.verdict}) ${s.preview}`));
  } catch (err) {
    $('message').textContent = err.message;
  }
}

$('auth').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('message').textContent = '';
  const action = e.submitter?.value || 'login';
  try {
    const { token: value } = await api(`/api/${action}`, { email: $('email').value, password: $('password').value });
    $('auth').reset();
    setToken(value);
  } catch (err) {
    $('message').textContent = err.message;
  }
});

$('scan').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('message').textContent = 'Scanning...';
  try {
    const r = await api('/api/scan', { text: $('text').value });
    $('message').textContent = '';
    $('result').hidden = false;
    $('verdict').textContent = `${r.verdict.toUpperCase()} (${r.score}/100)`;
    $('verdict').className = r.verdict.split(' ')[0];
    $('explanation').textContent = r.explanation;
    fill($('reasons'), r.links.map((l) => `${l.url}: ${l.reasons.join('; ') || 'no warning signs'}`));
    loadHistory();
  } catch (err) {
    $('message').textContent = err.message;
  }
});

$('logout').addEventListener('click', () => setToken(null));
setToken(token);
