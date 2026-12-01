// Shared browser / desktop presentation. Never bridge backend credentials.
const root = document.documentElement;
export const prefs = {
  get(key, fallback = '') { try { return localStorage.getItem('hufu.' + key) ?? fallback; } catch { return fallback; } },
  set(key, value) { try { localStorage.setItem('hufu.' + key, value); } catch { /* private browsing */ } },
};
const systemDark = matchMedia('(prefers-color-scheme: dark)');
export function setTheme(choice) {
  choice = ['system', 'light', 'dark'].includes(choice) ? choice : 'system';
  prefs.set('theme', choice);
  const resolved = choice === 'system' ? (systemDark.matches ? 'dark' : 'light') : choice;
  root.dataset.theme = resolved;
  root.dataset.themeChoice = choice;
  root.style.setProperty('--resolved-color-scheme', resolved);
  root.style.colorScheme = resolved;
  document.querySelectorAll('[data-theme-choice]').forEach(b => {
    b.classList.toggle('on', b.dataset.themeChoice === choice);
    b.setAttribute('aria-pressed', String(b.dataset.themeChoice === choice));
  });
  document.querySelector('meta[name="theme-color"]')?.setAttribute('content', resolved === 'dark' ? '#1a1a1e' : '#f4f4f6');
}
export function setAccessibility(key, enabled) {
  prefs.set(key, String(enabled));
  if (key === 'contrast') root.dataset.contrast = enabled ? 'high' : 'normal';
  if (key === 'motion') root.dataset.motion = enabled ? 'reduced' : 'system';
}
export function syncHost() {
  const desktop = window.bootPrefs?.web === false && !!window.hufuDesktop;
  root.classList.toggle('win', desktop);
  document.body.classList.toggle('window', desktop);
  document.body.classList.toggle('web', !desktop);
  document.body.dataset.host = desktop ? 'desktop' : 'web';
  document.querySelectorAll('.tray-setting,[data-desktop-only]').forEach(el => el.hidden = !desktop);
}
setTheme(prefs.get('theme', 'system'));
setAccessibility('contrast', prefs.get('contrast') === 'true');
setAccessibility('motion', prefs.get('motion') === 'true');
systemDark.addEventListener('change', () => setTheme(prefs.get('theme', 'system')));
export function initLayout() {
  syncHost();
  document.body.classList.toggle('side-collapsed', prefs.get('sidebar') === 'collapsed');
  const toggle = document.getElementById('sideToggle');
  const updateSidebar = () => toggle?.setAttribute('aria-expanded', String(!document.body.classList.contains('side-collapsed')));
  updateSidebar();
  toggle?.addEventListener('click', () => {
    if (matchMedia('(max-width: 760px)').matches) return;
    document.body.classList.toggle('side-collapsed');
    prefs.set('sidebar', document.body.classList.contains('side-collapsed') ? 'collapsed' : 'expanded');
    updateSidebar();
  });
  window.addEventListener('hufu:desktop-ready', syncHost);
  document.addEventListener('click', event => {
    const action = event.target.closest('[data-window-action]')?.dataset.windowAction;
    // Native bootstrap already owns these events when present; do not double-dispatch.
    if (!action || window.__hufuDesktopReady) return;
    const bridge = window.hufuDesktop;
    const method = { minimise: 'minimise', maximise: 'toggleMaximise', close: 'close' }[action];
    if (method && typeof bridge?.[method] === 'function') bridge[method]();
  });
}
