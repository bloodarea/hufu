function tabsIn(tablist) {
  return [...tablist.querySelectorAll('[role="tab"]')]
    .filter(tab => tab.closest('[role="tablist"]') === tablist);
}

export function syncTabStops(tablist) {
  const tabs = tabsIn(tablist);
  const selected = tabs.find(tab => tab.getAttribute('aria-selected') === 'true' && !tab.disabled)
    ?? tabs.find(tab => !tab.disabled);
  for (const tab of tabs) tab.tabIndex = tab === selected ? 0 : -1;
}

export function bindTabKeys(tablist) {
  syncTabStops(tablist);
  tablist.addEventListener('keydown', event => {
    if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    if (!['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
    const tabs = tabsIn(tablist).filter(tab => !tab.disabled);
    const index = tabs.indexOf(event.target.closest('[role="tab"]'));
    if (index < 0) return;
    const rtl = tablist.ownerDocument.defaultView.getComputedStyle(tablist).direction === 'rtl';
    const step = (event.key === 'ArrowRight' ? 1 : -1) * (rtl ? -1 : 1);
    const next = event.key === 'Home' ? tabs[0]
      : event.key === 'End' ? tabs.at(-1)
      : tabs[(index + step + tabs.length) % tabs.length];
    event.preventDefault();
    if (next !== tabs[index]) {
      next.focus();
      next.click();
    }
  });
}
