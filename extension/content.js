// Content script с всплывающим окном сохранения

// Проверка, не находимся ли мы на странице самого приложения
function isOwnApp() {
  const hostname = window.location.hostname;
  const port = window.location.port;
  // Исключаем localhost:5000 (наше приложение)
  return (hostname === 'localhost' || hostname === '127.0.0.1') && port === '5000';
}

// Если это наше приложение - не запускаем расширение
if (isOwnApp()) {
  console.log('VaultKey: Расширение отключено на странице приложения');
} else {
  initExtension();
}

function initExtension() {

const SAVE_DIALOG_STYLES = `
  .pm-save-dialog {
    position: fixed;
    top: 20px;
    right: 20px;
    width: 320px;
    background: #18181b;
    border: 1px solid #27272a;
    border-radius: 16px;
    box-shadow: 0 20px 40px rgba(0,0,0,0.5);
    z-index: 2147483647;
    font-family: 'Segoe UI', system-ui, sans-serif;
    color: #e4e4e7;
    animation: pm-slide-in 0.3s ease;
  }
  @keyframes pm-slide-in {
    from { transform: translateX(100%); opacity: 0; }
    to { transform: translateX(0); opacity: 1; }
  }
  .pm-dialog-header {
    padding: 16px 20px;
    background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%);
    border-radius: 16px 16px 0 0;
    display: flex;
    align-items: center;
    gap: 10px;
  }
  .pm-dialog-header h3 {
    margin: 0;
    font-size: 15px;
    font-weight: 600;
  }
  .pm-dialog-body {
    padding: 20px;
  }
  .pm-field {
    margin-bottom: 14px;
  }
  .pm-field label {
    display: block;
    font-size: 12px;
    color: #a1a1aa;
    margin-bottom: 6px;
  }
  .pm-field input {
    width: 100%;
    padding: 10px 12px;
    background: #0a0a0f;
    border: 1px solid #27272a;
    border-radius: 8px;
    color: #e4e4e7;
    font-size: 13px;
  }
  .pm-field input:focus {
    outline: none;
    border-color: #6366f1;
  }
  .pm-buttons {
    display: flex;
    gap: 10px;
    margin-top: 16px;
  }
  .pm-btn {
    flex: 1;
    padding: 10px;
    border: none;
    border-radius: 8px;
    font-size: 13px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.2s;
  }
  .pm-btn-save {
    background: linear-gradient(135deg, #10b981 0%, #059669 100%);
    color: white;
  }
  .pm-btn-save:hover {
    transform: translateY(-1px);
    box-shadow: 0 4px 12px rgba(16, 185, 129, 0.4);
  }
  .pm-btn-cancel {
    background: #27272a;
    color: #a1a1aa;
  }
  .pm-btn-cancel:hover {
    background: #3f3f46;
  }
  .pm-close {
    position: absolute;
    top: 16px;
    right: 16px;
    background: none;
    border: none;
    color: white;
    font-size: 18px;
    cursor: pointer;
    opacity: 0.7;
  }
  .pm-close:hover { opacity: 1; }
`;

let styleInjected = false;
let dialogShown = false;

function injectStyles() {
  if (styleInjected) return;
  const style = document.createElement('style');
  style.textContent = SAVE_DIALOG_STYLES;
  document.head.appendChild(style);
  styleInjected = true;
}

function showSaveDialog(data) {
  if (dialogShown) return;
  dialogShown = true;
  injectStyles();
  
  const dialog = document.createElement('div');
  dialog.className = 'pm-save-dialog';
  dialog.innerHTML = `
    <button class="pm-close" id="pm-close">×</button>
    <div class="pm-dialog-header">
      <span>🔐</span>
      <h3>Сохранить в VaultKey?</h3>
    </div>
    <div class="pm-dialog-body">
      <div class="pm-field">
        <label>Сайт</label>
        <input type="text" id="pm-website" value="${escapeAttr(data.website)}">
      </div>
      <div class="pm-field">
        <label>Логин</label>
        <input type="text" id="pm-login" value="${escapeAttr(data.username)}">
      </div>
      <div class="pm-field">
        <label>Пароль</label>
        <input type="password" id="pm-password" value="${escapeAttr(data.password)}">
      </div>
      <div class="pm-buttons">
        <button class="pm-btn pm-btn-cancel" id="pm-cancel">Отмена</button>
        <button class="pm-btn pm-btn-save" id="pm-save">💾 Сохранить</button>
      </div>
    </div>
  `;
  
  document.body.appendChild(dialog);
  
  dialog.querySelector('#pm-close').onclick = () => closeDialog(dialog);
  dialog.querySelector('#pm-cancel').onclick = () => closeDialog(dialog);
  dialog.querySelector('#pm-save').onclick = () => {
    const saveData = {
      website: dialog.querySelector('#pm-website').value,
      login: dialog.querySelector('#pm-login').value,
      password: dialog.querySelector('#pm-password').value
    };
    
    chrome.runtime.sendMessage({ type: 'SAVE_CREDENTIALS', data: saveData }, (response) => {
      if (response && response.success) {
        dialog.querySelector('.pm-dialog-header h3').textContent = '✓ Пароль сохранён';
        setTimeout(() => closeDialog(dialog), 1000);
      } else {
        dialog.querySelector('.pm-dialog-header h3').textContent = '✗ Не удалось сохранить';
      }
    });
  };
  
  // Автозакрытие через 30 сек
  setTimeout(() => closeDialog(dialog), 30000);
}

function closeDialog(dialog) {
  if (dialog && dialog.parentNode) {
    dialog.style.animation = 'pm-slide-in 0.2s ease reverse';
    setTimeout(() => {
      dialog.remove();
      dialogShown = false;
    }, 200);
  }
}

function escapeAttr(str) {
  if (!str) return '';
  return str.replace(/"/g, '&quot;').replace(/'/g, '&#39;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

// Отслеживание отправки форм
document.addEventListener('submit', (e) => {
  const form = e.target;
  if (!(form instanceof HTMLFormElement)) return;
  
  const passwordField = form.querySelector('input[type="password"]');
  if (!passwordField || !passwordField.value) return;
  
  const usernameField = form.querySelector('input[type="text"], input[type="email"], input[name*="user"], input[name*="login"], input[name*="email"]');
  if (!usernameField || !usernameField.value) return;
  
  // Проверяем авторизацию
  chrome.storage.local.get(['token'], (stored) => {
    if (stored.token) {
      showSaveDialog({
        website: window.location.hostname,
        username: usernameField.value,
        password: passwordField.value
      });
    }
  });
}, true);

// Кнопка автозаполнения на полях паролей
function addAutofillButtons() {
  document.querySelectorAll('input[type="password"]').forEach(field => {
    if (field.dataset.pmProcessed) return;
    field.dataset.pmProcessed = 'true';
    
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.innerHTML = '🔐';
    btn.title = 'Заполнить из VaultKey';
    btn.style.cssText = `
      position: absolute;
      right: 8px;
      top: 50%;
      transform: translateY(-50%);
      background: linear-gradient(135deg, #6366f1 0%, #8b5cf6 100%);
      border: none;
      border-radius: 6px;
      cursor: pointer;
      font-size: 12px;
      padding: 4px 8px;
      z-index: 10000;
      opacity: 0.9;
      transition: all 0.2s;
    `;
    btn.onmouseover = () => { btn.style.opacity = '1'; btn.style.transform = 'translateY(-50%) scale(1.1)'; };
    btn.onmouseout = () => { btn.style.opacity = '0.9'; btn.style.transform = 'translateY(-50%)'; };
    
    btn.onclick = (e) => {
      e.preventDefault();
      e.stopPropagation();
      
      chrome.runtime.sendMessage({ type: 'AUTOFILL_REQUEST', url: window.location.href }, (response) => {
        if (response && response.found) {
          fillCredentials(field, response.login, response.password);
          btn.innerHTML = '✓';
          setTimeout(() => { btn.innerHTML = '🔐'; }, 1500);
        } else {
          btn.innerHTML = '✗';
          setTimeout(() => { btn.innerHTML = '🔐'; }, 1500);
        }
      });
    };
    
    const wrapper = document.createElement('div');
    wrapper.style.cssText = 'position: relative; display: inline-block; width: 100%;';
    field.parentNode.insertBefore(wrapper, field);
    wrapper.appendChild(field);
    wrapper.appendChild(btn);
  });
}

function fillCredentials(passwordField, login, password) {
  const form = passwordField.closest('form') || document;
  const userFields = form.querySelectorAll('input[type="text"], input[type="email"], input[name*="user"], input[name*="login"], input[name*="email"]');
  
  for (const f of userFields) {
    if (f.offsetParent) {
      f.value = login;
      f.dispatchEvent(new Event('input', { bubbles: true }));
      break;
    }
  }
  
  passwordField.value = password;
  passwordField.dispatchEvent(new Event('input', { bubbles: true }));
}

// Инициализация
addAutofillButtons();
new MutationObserver(() => addAutofillButtons()).observe(document.body, { childList: true, subtree: true });

} // Конец функции initExtension()
