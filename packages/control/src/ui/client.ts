/**
 * Small vanilla JS shipped with every dashboard page. It is inlined at
 * the END of <body> (see layout()), so `document.body` exists and every
 * element it touches is already parsed. Only the pre-paint snippet below
 * lives in <head>, and it touches <html> only.
 */

/** Runs in <head> before first paint: apply the saved theme and sidebar state, no flash. */
export const PREPAINT_JS = `(function(){try{var d=document.documentElement,s=localStorage;var t=s.getItem('runway-theme');if(t==='light'||t==='dark')d.setAttribute('data-theme',t);if(s.getItem('runway-side')==='collapsed')d.setAttribute('data-side','collapsed');}catch(e){}})();`;

export const CLIENT_JS = `
// Which status chip is active on the home page ("all", "attention", or a state).
// It lives here, not in the DOM: the chips are re-rendered by every 5s poll.
var appChip = 'all';
function filterApps() {
  var q = ((document.getElementById('app-search') || {}).value || '').toLowerCase();
  // A chip can vanish after a poll (the last failed app got fixed): fall back to All.
  var chips = document.querySelectorAll('[data-chip]');
  var known = false;
  chips.forEach(function(b) { if (b.getAttribute('data-chip') === appChip) known = true; });
  if (!known) appChip = 'all';
  chips.forEach(function(b) {
    b.setAttribute('aria-pressed', b.getAttribute('data-chip') === appChip ? 'true' : 'false');
  });
  var rows = document.querySelectorAll('[data-app-row]');
  var shown = 0;
  rows.forEach(function(r) {
    var okChip = appChip === 'all' ? r.getAttribute('data-status') !== 'deleted'
      : (appChip === 'attention' ? r.getAttribute('data-attn') === '1' : r.getAttribute('data-status') === appChip);
    var okText = !q || (r.getAttribute('data-name') || '').toLowerCase().indexOf(q) !== -1
      || (r.getAttribute('data-domain') || '').toLowerCase().indexOf(q) !== -1;
    var match = okChip && okText;
    r.style.display = match ? '' : 'none';
    if (match) shown++;
  });
  var empty = document.getElementById('no-match');
  if (empty) empty.style.display = shown === 0 && (q || appChip !== 'all') ? '' : 'none';
}
// htmx events bubble, so one listener on document survives every swap.
// The 5s poll replaces every row, which would close an open row menu under the
// user's cursor. Skip a poll while a menu or the delete dialog is open; the
// next one after it closes catches up.
// htmx hardening start
// htmx is only used for two polls (the app list and a rebuild's progress), both GET. The CSP stops a script
// that got into a page, but an element with hx-post and hx-trigger="load" needs no script: htmx makes the
// request by itself, with the page's own cookies. So every htmx request that is not one of those two GETs is
// cancelled here, whoever wrote the attribute (see also htmx-config in the page head).
document.addEventListener('htmx:beforeRequest', function(e) {
  var cfg = e && e.detail && e.detail.requestConfig;
  var verb = cfg && cfg.verb ? String(cfg.verb).toLowerCase() : '';
  var path = cfg && cfg.path ? String(cfg.path) : '';
  var allowed = verb === 'get' && /^\\/(partials\\/[a-z-]+|apps\\/[A-Za-z0-9_-]+\\/rebuild-status)(\\?.*)?$/.test(path);
  if (!allowed) e.preventDefault();
});
// htmx hardening end
document.addEventListener('htmx:beforeRequest', function(e) {
  var elt = e && e.detail && e.detail.elt;
  if (!elt || elt.id !== 'apps-live') return;
  if (document.querySelector('.overflow-menu[open], dialog[open]')) e.preventDefault();
});
// After the live-apps poll reinserts fresh rows, re-apply the search box
// and the active chip so the user's filter keeps hiding what it hid.
document.addEventListener('htmx:afterSwap', function(e) {
  var target = e && e.detail && e.detail.target;
  if (target && target.id === 'apps-live') filterApps();
});
document.addEventListener('click', function(e) {
  var b = e && e.target && e.target.closest ? e.target.closest('[data-chip]') : null;
  if (!b) return;
  appChip = b.getAttribute('data-chip') || 'all';
  filterApps();
});
// Typing in the custom colour field selects the "Custom" choice next to it.
document.addEventListener('input', function(e) {
  var t = e && e.target;
  if (t && t.hasAttribute && t.hasAttribute('data-pick-custom')) {
    var r = document.getElementById('inst-custom');
    if (r) r.checked = true;
  }
});
document.addEventListener('click', function(e) {
  document.querySelectorAll('.overflow-menu[open]').forEach(function(m) {
    if (!m.contains(e.target)) m.removeAttribute('open');
  });
});
// App page tabs are radio inputs; a link like /apps/x#scan or #security
// must open the tab that holds that element. The tab also goes into the
// URL, so a copied link reopens the same tab.
var APP_TAB_IDS = ['deploys', 'security', 'config', 'access'];
function tabForHash(hash) {
  var id = (hash || '').replace(/^#/, '');
  if (!id) return null;
  if (APP_TAB_IDS.indexOf(id) !== -1) return id;
  var el = document.getElementById(id);
  var panel = el && el.closest ? el.closest('.tab-panel') : null;
  if (!panel) return null;
  for (var i = 0; i < APP_TAB_IDS.length; i++) {
    if (panel.classList.contains('panel-' + APP_TAB_IDS[i])) return APP_TAB_IDS[i];
  }
  return null;
}
function applyTabHash() {
  var tab = tabForHash(location.hash);
  var radio = tab ? document.getElementById('tab-' + tab) : null;
  if (radio) radio.checked = true;
}
document.addEventListener('change', function(e) {
  var t = e && e.target;
  if (t && t.name === 'app-tab' && t.id && history.replaceState) {
    history.replaceState(null, '', location.pathname + location.search + '#' + t.id.replace('tab-', ''));
  }
});
addEventListener('hashchange', applyTabHash);
applyTabHash();
// A maintenance switch posts its own form the moment it is flipped.
document.addEventListener('change', function(e) {
  var t = e && e.target;
  if (t && t.hasAttribute && t.hasAttribute('data-autosubmit') && t.form) {
    t.disabled = true;
    t.form.requestSubmit ? t.form.requestSubmit() : t.form.submit();
  }
});
function featureToggle(checkbox) {
  var body = checkbox.closest('.card').querySelector('.feature-body');
  if (body) { body.classList.toggle('disabled', !checkbox.checked); }
}
// Delete / "Delete now": the confirmation dialog. The submit button stays
// disabled until the typed text equals the app's name; the server checks again.
document.addEventListener('click', function(e) {
  var b = e && e.target && e.target.closest ? e.target.closest('[data-del-open]') : null;
  var dlg = document.getElementById('del-dlg');
  if (!b || !dlg || !dlg.showModal) return;
  e.preventDefault();
  var purge = b.getAttribute('data-del-mode') === 'purge';
  var expected = b.getAttribute('data-del-name') || '';
  dlg.querySelector('#del-form').setAttribute('action', b.getAttribute('data-del-action') || '');
  dlg.querySelector('#del-title').textContent = purge ? 'Delete now' : 'Delete app';
  dlg.querySelector('#del-body').textContent = purge ? dlg.getAttribute('data-purge-body') : dlg.getAttribute('data-trash-body');
  dlg.querySelector('#del-expect').textContent = expected;
  dlg.querySelector('#del-go').textContent = purge ? 'Delete now' : 'Move to trash';
  var input = dlg.querySelector('#del-input');
  input.value = '';
  dlg.querySelector('#del-go').disabled = true;
  dlg.setAttribute('data-expected', expected);
  dlg.showModal();
  input.focus();
});
document.addEventListener('input', function(e) {
  var t = e && e.target;
  if (!t || t.id !== 'del-input') return;
  var dlg = document.getElementById('del-dlg');
  dlg.querySelector('#del-go').disabled = t.value.trim() !== dlg.getAttribute('data-expected');
});
document.addEventListener('click', function(e) {
  if (e && e.target && e.target.id === 'del-cancel') document.getElementById('del-dlg').close();
});
function confirmDelete(form) {
  var expected = form.getAttribute('data-app-name');
  var input = prompt('Type "' + expected + '" to confirm deletion:');
  if (input !== expected) return false;
  return true;
}
function toggleSecret(btn) {
  var code = btn.previousElementSibling;
  var hidden = '\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022\\u2022';
  if (code.textContent !== hidden) {
    code.textContent = hidden;
    btn.textContent = 'Show';
    return;
  }
  // The value is not in the page: it is fetched when somebody asks, and not kept in the DOM after Hide.
  btn.disabled = true;
  fetch(btn.getAttribute('data-url'), { credentials: 'same-origin', headers: { 'Accept': 'application/json', 'X-Requested-With': 'runway' } })
    .then(function(r) { if (!r.ok) throw new Error('no'); return r.json(); })
    .then(function(j) { code.textContent = j.value; btn.textContent = 'Hide'; })
    .catch(function() { btn.textContent = 'Unavailable'; setTimeout(function() { btn.textContent = 'Show'; }, 1500); })
    .then(function() { btn.disabled = false; });
}
// Handlers are attributes, not inline JavaScript (the CSP allows no inline handlers):
//   data-confirm="text"         on a form (submit) or button (click): ask first
//   data-copy="text"            click copies the text
//   data-autosubmit             change submits the form
//   data-dirty (on a form)      its [data-save] button is enabled once a field of the form changes
//   data-feature-toggle         change greys the card's feature body
//   data-filter-apps            input filters the app list
//   data-toggle-secret + data-url  click fetches the value on demand and shows or hides it
//   data-toggle-target="id"     a <details> that shows the element with that id while it is open
document.addEventListener('submit', function(e) {
  var f = e && e.target;
  var m = f && f.getAttribute ? f.getAttribute('data-confirm') : null;
  if (m && !window.confirm(m)) e.preventDefault();
});
document.addEventListener('click', function(e) {
  var t = e && e.target && e.target.closest ? e.target : null;
  if (!t) return;
  var c = t.closest('[data-confirm]');
  if (c && c.tagName !== 'FORM' && !window.confirm(c.getAttribute('data-confirm'))) { e.preventDefault(); return; }
  var cp = t.closest('[data-copy]');
  if (cp) { copyText(cp); return; }
  var s = t.closest('[data-toggle-secret]');
  if (s) toggleSecret(s);
});
document.addEventListener('change', function(e) {
  var t = e && e.target;
  if (!t || !t.hasAttribute) return;
  if (t.hasAttribute('data-autosubmit') && t.form) t.form.submit();
  if (t.hasAttribute('data-feature-toggle')) featureToggle(t);
  if (t.form && t.form.hasAttribute('data-dirty')) {
    var sb = t.form.querySelector('[data-save]');
    if (sb) sb.disabled = false;
  }
});
document.addEventListener('input', function(e) {
  var t = e && e.target;
  if (t && t.hasAttribute && t.hasAttribute('data-filter-apps')) filterApps();
});
// The toggle event does not bubble: listen in the capture phase.
document.addEventListener('toggle', function(e) {
  var d = e && e.target;
  var id = d && d.getAttribute ? d.getAttribute('data-toggle-target') : null;
  var panel = id ? document.getElementById(id) : null;
  if (panel) panel.style.display = d.open ? 'block' : 'none';
}, true);
function copyText(btn) {
  var text = btn.getAttribute('data-copy');
  navigator.clipboard.writeText(text).then(function() {
    var orig = btn.textContent;
    btn.textContent = 'Copied!';
    setTimeout(function() { btn.textContent = orig; }, 1500);
  });
}
(function() {
  var root = document.documentElement;
  function store(k, v) { try { localStorage.setItem(k, v); } catch (e) {} }
  function isDark() {
    var t = root.getAttribute('data-theme');
    if (t) return t === 'dark';
    return !!(window.matchMedia && matchMedia('(prefers-color-scheme: dark)').matches);
  }
  function syncTheme() {
    document.querySelectorAll('[data-act=theme]').forEach(function(b) { b.setAttribute('aria-pressed', isDark() ? 'true' : 'false'); });
  }
  document.querySelectorAll('[data-act=theme]').forEach(function(b) {
    b.addEventListener('click', function() {
      var t = isDark() ? 'light' : 'dark';
      root.setAttribute('data-theme', t);
      store('runway-theme', t);
      syncTheme();
    });
  });
  syncTheme();

  document.querySelectorAll('[data-act=collapse]').forEach(function(b) {
    function sync() { b.setAttribute('aria-expanded', root.getAttribute('data-side') === 'collapsed' ? 'false' : 'true'); }
    b.addEventListener('click', function() {
      var next = root.getAttribute('data-side') === 'collapsed' ? 'open' : 'collapsed';
      if (next === 'open') root.removeAttribute('data-side'); else root.setAttribute('data-side', next);
      store('runway-side', next);
      sync();
    });
    sync();
  });

  var mb = document.getElementById('menubtn');
  if (mb) {
    function setMenu(open) {
      if (open) root.setAttribute('data-menu', 'open'); else root.removeAttribute('data-menu');
      mb.setAttribute('aria-expanded', open ? 'true' : 'false');
    }
    mb.addEventListener('click', function() { setMenu(root.getAttribute('data-menu') !== 'open'); });
    document.addEventListener('keydown', function(e) { if (e.key === 'Escape') setMenu(false); });
  }

  // Mark the current page in the sidebar: the longest href that prefixes the path.
  var path = location.pathname, best = null, len = 0;
  document.querySelectorAll('.side-nav a.nav-link').forEach(function(a) {
    var h = a.getAttribute('href');
    var hit = h === '/' ? (path === '/' || path.indexOf('/apps') === 0) : (path === h || path.indexOf(h + '/') === 0);
    if (hit && h.length >= len) { best = a; len = h.length; }
  });
  if (best) best.setAttribute('aria-current', 'page');
})();
`;
