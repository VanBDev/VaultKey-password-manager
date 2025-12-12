// Background service worker
importScripts('config.js');

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (message.type === 'SAVE_CREDENTIALS') {
    saveCredentials(message.data).then(sendResponse);
    return true;
  }
  
  if (message.type === 'AUTOFILL_REQUEST') {
    handleAutofill(message.url).then(sendResponse);
    return true;
  }
  
  return true;
});

async function saveCredentials(data) {
  try {
    const stored = await chrome.storage.local.get(['token', 'masterPassword']);
    if (!stored.token || !stored.masterPassword) {
      return { success: false, error: 'Not logged in' };
    }
    
    const res = await fetch(`${CONFIG.SERVER_URL}/api/passwords`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'Authorization': `Bearer ${stored.token}`,
        'X-Master-Password': stored.masterPassword
      },
      body: JSON.stringify(data)
    });
    
    return { success: res.ok };
  } catch (e) {
    return { success: false, error: e.message };
  }
}

async function handleAutofill(url) {
  try {
    const stored = await chrome.storage.local.get(['token', 'masterPassword']);
    if (!stored.token || !stored.masterPassword) {
      return { found: false };
    }
    
    const res = await fetch(`${CONFIG.SERVER_URL}/api/autofill?url=${encodeURIComponent(url)}`, {
      headers: {
        'Authorization': `Bearer ${stored.token}`,
        'X-Master-Password': stored.masterPassword
      }
    });
    
    if (!res.ok) return { found: false };
    return await res.json();
  } catch (e) {
    return { found: false };
  }
}
