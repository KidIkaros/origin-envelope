const HOST_NAME = 'io.origin.shield.pass';

function sendNative(msg) {
  return new Promise((resolve) => {
    try {
      chrome.runtime.sendNativeMessage(HOST_NAME, msg, (resp) => {
        if (chrome.runtime.lastError) {
          resolve({
            ok: false,
            locked: true,
            error: chrome.runtime.lastError.message || 'Native host unavailable'
          });
          return;
        }
        resolve(resp || { ok: false, error: 'Empty response from native host' });
      });
    } catch (err) {
      resolve({ ok: false, locked: true, error: String(err) });
    }
  });
}

chrome.runtime.onMessage.addListener((req, _sender, sendResponse) => {
  if (req && req.type === 'origin_native') {
    sendNative(req.payload).then(sendResponse);
    return true;
  }
  return false;
});
