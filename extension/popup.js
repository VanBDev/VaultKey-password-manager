let config = {};
let currentUrl = '';

document.addEventListener('DOMContentLoaded', async () => {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  currentUrl = tab.url;
  
  const stored = await chrome.storage.local.get(['token', 'masterPassword', 'username']);
  config = stored;
  
  if (!config.token || !config.masterPassword) {
    showLogin();
  } else {
    showMain();
    loadPasswords();
  }
  
  try {
    document.getElementById('saveWebsite').value = new URL(currentUrl).hostname;
  } catch (e) {}
  
  setupEvents();
});

function setupEvents() {
  document.getElementById('loginBtn').addEventListener('click', login);
  document.getElementById('logoutBtn').addEventListener('click', logout);
  document.getElementById('autofillBtn').addEventListener('click', autofill);
  document.getElementById('saveBtn').addEventListener('click', savePassword);
  
  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach(b => b.classList.remove('active'));
      document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
      btn.classList.add('active');
      document.getElementById(btn.dataset.tab + 'Tab').classList.add('active');
    });
  });
}

function showLogin() {
  document.getElementById('loginPanel').classList.add('active');
  document.getElementById('mainPanel').classList.remove('active');
}

function showMain() {
  document.getElementById('loginPanel').classList.remove('active');
  document.getElementById('mainPanel').classList.add('active');
  document.getElementById('currentUser').textContent = config.username || 'User';
}

function showStatus(msg, type) {
  const el = document.getElementById('status');
  el.textContent = msg;
  el.className = 'status ' + type;
  setTimeout(() => { el.className = 'status'; el.textContent = ''; }, 3000);
}

async function login() {
  const username = document.getElementById('username').value.trim();
  const masterPassword = document.getElementById('masterPassword').value;
  
  if (!username || !masterPassword) {
    showStatus('Заполните все поля', 'error');
    return;
  }
  
  try {
    const res = await fetch(`${CONFIG.SERVER_URL}/api/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password: masterPassword })
    });
    
    const data = await res.json();
    
    if (res.ok) {
      config = { token: data.token, masterPassword, username };
      await chrome.storage.local.set(config);
      showMain();
      loadPasswords();
      showStatus('Добро пожаловать!', 'success');
    } else {
      showStatus(data.error || 'Неверный логин или пароль', 'error');
    }
  } catch (e) {
    showStatus('Не удалось подключиться к серверу', 'error');
  }
}

async function logout() {
  await chrome.storage.local.remove(['token', 'masterPassword', 'username']);
  config = {};
  showLogin();
}

async function loadPasswords() {
  try {
    const domain = new URL(currentUrl).hostname;
    const res = await fetch(`${CONFIG.SERVER_URL}/api/passwords?q=${encodeURIComponent(domain)}`, {
      headers: {
        'Authorization': `Bearer ${config.token}`,
        'X-Master-Password': config.masterPassword
      }
    });
    
    if (!res.ok) throw new Error();
    const passwords = await res.json();
    const list = document.getElementById('passwordsList');
    
    if (!passwords.length) {
      list.innerHTML = '<div class="empty"><div class="empty-icon">🔍</div>Пароли для этого сайта не найдены</div>';
      return;
    }
    
    list.innerHTML = passwords.map(p => `
      <div class="password-item" data-id="${p.id}">
        <div class="password-website">${escapeHtml(p.website)}</div>
        <div class="password-login">${escapeHtml(p.login)}</div>
      </div>
    `).join('');
    
    list.querySelectorAll('.password-item').forEach(item => {
      item.addEventListener('click', () => fillFromId(item.dataset.id));
    });
  } catch (e) {
    document.getElementById('passwordsList').innerHTML = '<div class="empty">Не удалось загрузить пароли</div>';
  }
}

async function fillFromId(id) {
  try {
    const res = await fetch(`${CONFIG.SERVER_URL}/api/passwords/${id}`, {
      headers: {
        'Authorization': `Bearer ${config.token}`,
        'X-Master-Password': config.masterPassword
      }
    });
    const data = await res.json();
    if (data.login && data.password) {
      fillCredentials(data.login, data.password);
      showStatus('Форма заполнена', 'success');
    }
  } catch (e) {
    showStatus('Не удалось получить данные', 'error');
  }
}

async function autofill() {
  try {
    const res = await fetch(`${CONFIG.SERVER_URL}/api/autofill?url=${encodeURIComponent(currentUrl)}`, {
      headers: {
        'Authorization': `Bearer ${config.token}`,
        'X-Master-Password': config.masterPassword
      }
    });
    const data = await res.json();
    if (data.found) {
      fillCredentials(data.login, data.password);
      showStatus('Форма заполнена', 'success');
    } else {
      showStatus('Пароль для этого сайта не найден', 'error');
    }
  } catch (e) {
    showStatus('Ошибка', 'error');
  }
}

async function fillCredentials(login, password) {
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  chrome.scripting.executeScript({
    target: { tabId: tab.id },
    func: (user, pass) => {
      const userFields = document.querySelectorAll('input[type="text"], input[type="email"], input[name*="user"], input[name*="login"], input[name*="email"], input[autocomplete="username"]');
      const passFields = document.querySelectorAll('input[type="password"]');
      for (const f of userFields) { if (f.offsetParent) { f.value = user; f.dispatchEvent(new Event('input', {bubbles:true})); break; } }
      for (const f of passFields) { if (f.offsetParent) { f.value = pass; f.dispatchEvent(new Event('input', {bubbles:true})); break; } }
    },
    args: [login, password]
  });
}

async function savePassword() {
  const website = document.getElementById('saveWebsite').value.trim();
  const login = document.getElementById('saveLogin').value.trim();
  const password = document.getElementById('savePassword').value;
  
  if (!website || !login || !password) {
    showStatus('Заполните все поля', 'error');
    return;
  }
  
  try {
    const res = await fetch(`${CONFIG.SERVER_URL}/api/passwords`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${config.token}`,
        'X-Master-Password': config.masterPassword
      },
      body: JSON.stringify({ website, login, password })
    });
    
    if (res.ok) {
      showStatus('Пароль сохранён', 'success');
      document.getElementById('saveLogin').value = '';
      document.getElementById('savePassword').value = '';
      loadPasswords();
    } else {
      showStatus('Не удалось сохранить пароль', 'error');
    }
  } catch (e) {
    showStatus('Ошибка подключения к серверу', 'error');
  }
}

function escapeHtml(t) {
  if (!t) return '';
  const d = document.createElement('div');
  d.textContent = t;
  return d.innerHTML;
}
