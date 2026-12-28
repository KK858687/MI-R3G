// SPDX-License-Identifier: GPL-2.0-only
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('Sidebar destinations have unique decorative inline icons and visible labels', () => {
  const html = readFileSync(new URL('../package/r3g-ui/files/www/index.html', import.meta.url), 'utf8');
  const sidebar = html.match(/<aside\b[^>]*id="sidebar"[^>]*>([\s\S]*?)<\/aside>/)?.[1];
  assert.ok(sidebar);
  assert.doesNotMatch(sidebar, /nav-index/);
  const icons = new Set();
  for (const [, body] of sidebar.matchAll(/<button\b[^>]*\bdata-view="[^"]+"[^>]*>([\s\S]*?)<\/button>/g)) {
    const [icon, attrs, drawing, label] = body.match(/^\s*<svg\b([^>]*)>([\s\S]*?)<\/svg>\s*<span>([^<]+)<\/span>/) || [];
    assert.ok(icon && label.trim(), body);
    assert.match(attrs, /class="nav-icon"/);
    assert.match(attrs, /aria-hidden="true"/);
    assert.match(attrs, /focusable="false"/);
    assert.match(drawing, /<(?:path|rect|circle)\b/);
    assert.ok(!icons.has(drawing), `Repeated icon: ${label}`);
    icons.add(drawing);
  }
  assert.ok(icons.size > 0);
});
