/* Academy colour theme. Load it in <head>, before the stylesheet, as a plain (not defer/async)
   same-origin script so the saved theme is applied before the first paint and no inline script is
   needed (the academies' CSP is script-src 'self').
   Until the learner picks a theme the page follows the OS setting; a click on any
   [data-theme-toggle] button switches light/dark and remembers the choice in this browser. */
(function () {
  var KEY = 'academy-theme';
  var root = document.documentElement;
  var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

  function saved() {
    try {
      var t = window.localStorage.getItem(KEY);
      return t === 'light' || t === 'dark' ? t : null;
    } catch (e) {
      return null;
    }
  }

  function current() {
    return root.getAttribute('data-theme') || (media && media.matches ? 'dark' : 'light');
  }

  function sync() {
    var dark = current() === 'dark';
    var buttons = document.querySelectorAll('[data-theme-toggle]');
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].setAttribute('aria-pressed', dark ? 'true' : 'false');
    }
  }

  var choice = saved();
  if (choice) root.setAttribute('data-theme', choice);

  document.addEventListener('click', function (event) {
    var button = event.target.closest && event.target.closest('[data-theme-toggle]');
    if (!button) return;
    var next = current() === 'dark' ? 'light' : 'dark';
    root.setAttribute('data-theme', next);
    try { window.localStorage.setItem(KEY, next); } catch (e) { /* private mode: not remembered */ }
    sync();
  });

  if (media) {
    if (media.addEventListener) media.addEventListener('change', sync);
    else if (media.addListener) media.addListener(sync);
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', sync);
  else sync();
})();
