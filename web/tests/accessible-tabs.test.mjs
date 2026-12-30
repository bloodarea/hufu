import test from 'node:test';
import assert from 'node:assert/strict';
import {bindTabKeys, syncTabStops} from '../assets/accessible-tabs.js';

function fixture() {
  let keydown;
  const group = {
    querySelectorAll: () => tabs,
    ownerDocument: {defaultView: {getComputedStyle: () => ({direction: "ltr"})}},
    addEventListener: (type, handler) => {
      assert.equal(type, 'keydown');
      keydown = handler;
    },
  };
  let focused;
  const tabs = Array.from({length: 3}, (_, index) => ({
    selected: index === 0,
    closest(selector) { return selector === '[role="tab"]' ? this : group; },
    getAttribute(name) { return name === 'aria-selected' ? String(this.selected) : null; },
    focus() { focused = this; },
    click() {
      for (const tab of tabs) tab.selected = tab === this;
      syncTabStops(group);
    },
  }));
  return {group, tabs, focused: () => focused, key(target, key, modifiers = {}) {
    let prevented = false;
    keydown({target, key, ...modifiers, preventDefault: () => { prevented = true; }});
    return prevented;
  }};
}

test('only the selected tab is in the tab order', () => {
  const {group, tabs} = fixture();
  bindTabKeys(group);
  assert.deepEqual(tabs.map(t => t.tabIndex), [0, -1, -1]);
  tabs[2].click();
  assert.deepEqual(tabs.map(t => t.tabIndex), [-1, -1, 0]);
});

test('arrows wrap and skip disabled tabs; Home and End focus and select', () => {
  const {group, tabs, key, focused} = fixture();
  tabs[1].disabled = true;
  bindTabKeys(group);
  for (const [from, input, to] of [[0, 'ArrowRight', 2], [2, 'ArrowRight', 0],
    [0, 'ArrowLeft', 2], [2, 'Home', 0], [0, 'End', 2]]) {
    assert.equal(key(tabs[from], input), true);
    assert.equal(focused(), tabs[to]);
    assert.equal(tabs[to].selected, true);
    assert.equal(tabs[to].tabIndex, 0);
  }
  assert.equal(key(tabs[2], 'Tab'), false);
  assert.equal(key(tabs[2], 'ArrowRight', {altKey: true}), false);
});
