// Native customizable selects choose their own popup position. Read the
// resolved position after the browser opens the picker and keep that edge
// fixed during both expansion and collapse. Never intercept native events.
if (CSS.supports('appearance', 'base-select') &&
    CSS.supports('selector(::picker(select))')) {
  let frame = 0;

  function syncDirection() {
    const select = document.querySelector('select:open');
    if (!select || select.multiple || select.size > 1) return;

    const picker = getComputedStyle(select, '::picker(select)');
    // Native picker position-area describes the actual side being used.
    // Chromium returns e.g. "self-start span-self-end" for an upward menu.
    const area = (picker.positionArea || "").trim().split(/\s+/)[0];
    let upward;
    if (['self-start', 'block-start', 'top', 'y-start'].includes(area)) {
      upward = true;
    } else if (['self-end', 'block-end', 'bottom', 'y-end'].includes(area)) {
      upward = false;
    } else {
      // Compatibility fallback for engines not exposing the resolved area.
      const anchor = select.getBoundingClientRect();
      const option = select.options[0]?.getBoundingClientRect();
      if (!option?.height) return;
      upward = option.top < anchor.top;
    }
    const direction = upward ? 'up' : 'down';
    if (select.dataset.pickerDirection !== direction) {
      select.dataset.pickerDirection = direction;
    }
  }

  function scheduleSync() {
    // Mouse clicks can already have opened the native picker. A frame pass
    // additionally covers keyboard opening and native layout changes.
    syncDirection();
    if (!frame) {
      frame = requestAnimationFrame(() => {
        frame = 0;
        syncDirection();
      });
    }
  }

  for (const event of ['pointerdown', 'click', 'keydown', 'focusin', 'transitionrun', 'beforetoggle']) {
    document.addEventListener(event, scheduleSync, true);
  }
  window.addEventListener('resize', scheduleSync);
  document.addEventListener('scroll', scheduleSync, { capture: true, passive: true });
}
