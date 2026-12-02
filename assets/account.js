const eye = '<svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/><path class="eye-slash" d="m3 3 18 18"/></svg>';

for (const input of document.querySelectorAll('.account-panel input[type=password], [data-account-password]')) {
  const label = input.closest('label');
  if (!label || label.parentElement.classList.contains('account-password')) continue;
  const hints = input.closest('[data-show-password]')?.dataset;
  if (!hints) continue;
  const wrapper = document.createElement('div');
  wrapper.className = 'account-password';
  label.before(wrapper);
  wrapper.append(label);
  const toggle = document.createElement('button');
  toggle.type = 'button';
  toggle.className = 'account-eye';
  toggle.innerHTML = eye;
  toggle.setAttribute('aria-label', hints.showPassword);
  toggle.setAttribute('aria-pressed', 'false');
  toggle.title = hints.showPassword;
  toggle.addEventListener('click', () => {
    const reveal = input.type === 'password';
    input.type = reveal ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(reveal));
    toggle.title = reveal ? hints.hidePassword : hints.showPassword;
  });
  wrapper.append(toggle);
}

function bindMenu(menu) {
  const trigger = menu.querySelector('summary');
  const panel = menu.querySelector('.user-menu-panel');
  function positionPanel() {
    if (!menu.open) return;
    const anchor = trigger.getBoundingClientRect();
    const width = panel.offsetWidth;
    const left = Math.max(8, Math.min(anchor.right - width, document.documentElement.clientWidth - width - 8));
    panel.style.left = (left - menu.getBoundingClientRect().left) + 'px';
    panel.style.right = 'auto';
  }
  menu.addEventListener('toggle', positionPanel);
  window.addEventListener('resize', positionPanel);
  let hoverOpened = false;
  menu.addEventListener('pointerenter', event => {
    if (event.pointerType === 'mouse' && !menu.open) {
      hoverOpened = true;
      menu.open = true;
    }
  });
  menu.addEventListener('pointerleave', () => {
    if (hoverOpened && !menu.contains(document.activeElement)) menu.open = false;
    hoverOpened = false;
  });
  trigger.addEventListener('click', event => {
    if (hoverOpened) event.preventDefault();
    hoverOpened = false;
  });
  document.addEventListener('pointerdown', event => {
    if (!menu.contains(event.target)) menu.open = false;
  });
  menu.addEventListener('focusout', event => {
    if (!menu.contains(event.relatedTarget)) menu.open = false;
  });
  menu.addEventListener('keydown', event => {
    if (event.key === 'Escape') { menu.open = false; trigger.focus(); }
  });
}

document.querySelectorAll('.user-menu').forEach(bindMenu);
// Native package pages share the host header but have their own rendering context.
for (const slot of document.querySelectorAll('[data-user-menu-src]')) {
  const url = new URL(slot.dataset.userMenuSrc, location.origin);
  if (url.origin !== location.origin) continue;
  url.searchParams.set('return_to', location.pathname + location.search);
  fetch(url).then(async response => {
    if (!response.ok) return;
    const doc = new DOMParser().parseFromString(await response.text(), 'text/html');
    const menu = doc.querySelector('.user-menu');
    if (menu) { slot.replaceWith(menu); bindMenu(menu); }
  }).catch(() => {}); // The account or sign-in link remains usable offline.
}
