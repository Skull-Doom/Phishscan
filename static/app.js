// Tabs: a [data-tabs] bar controls the [data-panel] sections inside its [data-scope].
function select(bar, name) {
  const scope = bar.closest('[data-scope]');
  bar.querySelectorAll('[data-tab]').forEach(t => t.setAttribute('aria-selected', t.dataset.tab === name));
  scope.querySelectorAll('[data-panel]').forEach(p => {
    if (p.closest('[data-scope]') === scope) p.classList.toggle('on', p.dataset.panel === name);
  });
}

document.addEventListener('click', e => {
  const tab = e.target.closest('[data-tab]');
  if (!tab) return;
  const bar = tab.closest('[data-tabs]');
  if (bar) { e.preventDefault(); select(bar, tab.dataset.tab); }
});

// Results page: filter the email list by risk level.
document.querySelectorAll('[data-filter]').forEach(button => button.addEventListener('click', () => {
  const want = button.dataset.filter;
  button.parentElement.querySelectorAll('[data-filter]').forEach(b => b.setAttribute('aria-selected', b === button));
  let shown = 0;
  document.querySelectorAll('.mail').forEach(m => {
    m.hidden = want !== 'all' && m.dataset.level !== want;
    if (!m.hidden) shown++;
  });
  document.getElementById('none').hidden = shown > 0;
}));

// Show that a scan is running and block double submits.
document.querySelectorAll('form').forEach(form => form.addEventListener('submit', () => {
  const b = form.querySelector('.btn');
  b.dataset.label = b.textContent;
  b.textContent = 'Working…';
  b.disabled = true;
}));
window.addEventListener('pageshow', () => document.querySelectorAll('.btn:disabled').forEach(b => {
  b.disabled = false;
  b.textContent = b.dataset.label;
}));

// Wide screens: show the selected email's report in the right-hand pane.
const pane = document.getElementById('pane');
if (pane) {
  const wide = window.matchMedia('(min-width: 1100px)');
  const mails = [...document.querySelectorAll('.mail')];
  let current = null, inner = null;

  function restore() {
    if (current) { current.append(inner); current.classList.remove('sel'); current.open = false; }
    current = null;
  }
  function show(mail) {
    restore();
    if (!mail) return;
    current = mail;
    inner = mail.querySelector('.inner');
    mail.classList.add('sel');
    mail.open = false;
    pane.append(inner);
    pane.scrollTop = 0;
  }
  const firstVisible = () => mails.find(m => !m.hidden);
  mails.forEach(mail => mail.querySelector('summary').addEventListener('click', e => {
    if (wide.matches) { e.preventDefault(); show(mail); }
  }));
  document.querySelectorAll('[data-filter]').forEach(b => b.addEventListener('click', () => {
    if (wide.matches && (!current || current.hidden)) show(firstVisible());
  }));
  function layout() { if (wide.matches) show(current || firstVisible()); else restore(); }
  wide.addEventListener('change', layout);
  layout();
}
