// Toastify is vendored; the app supplies plain text and one polite live region.
import Toastify from './vendor/toastify/toastify.js';

export function createNotices({
  document, toastify = Toastify, schedule = setTimeout, cancel = clearTimeout,
}) {
  const host = document.getElementById('toast');
  const status = document.getElementById('toastStatus');
  let current, timer;

  function clear() {
    cancel(timer);
    current = undefined;
    host.replaceChildren();
    host.hidden = true;
    status.textContent = '';
  }

  function show(message) {
    clear();
    const content = document.createElement('span');
    const safeText = String(message ?? '—');
    content.textContent = safeText;
    host.hidden = false;
    const notice = toastify({
      node: content, selector: 'toast', gravity: 'top', position: 'right',
      duration: 0, close: false, escapeMarkup: true, stopOnFocus: false, ariaLive: 'off',
      callback() { if (current === notice) clear(); },
    });
    current = notice;
    notice.showToast();
    status.textContent = safeText;
    timer = schedule(() => { if (current === notice) notice.hideToast(); }, 5000);
  }

  return { show, clear };
}
