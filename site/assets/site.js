document.documentElement.classList.add('js');

const root = document.documentElement;
const themeToggle = document.querySelector('.theme-toggle');

function applyTheme(theme) {
  root.dataset.theme = theme;
  const dark = theme === 'dark';
  themeToggle.setAttribute('aria-pressed', String(dark));
  themeToggle.setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} theme`);
  themeToggle.querySelector('.theme-label').textContent = dark ? 'Light' : 'Dark';
}

if (themeToggle) {
  applyTheme(root.dataset.theme === 'dark' ? 'dark' : 'light');
  themeToggle.addEventListener('click', () => {
    const theme = root.dataset.theme === 'dark' ? 'light' : 'dark';
    applyTheme(theme);
    try { localStorage.setItem('pwn-theme', theme); } catch { /* file:// storage can be unavailable */ }
  });
}

const toggle = document.querySelector('.nav-toggle');
const sidebar = document.querySelector('.sidebar');

if (toggle && sidebar) {
  toggle.addEventListener('click', () => {
    const open = sidebar.classList.toggle('open');
    toggle.setAttribute('aria-expanded', String(open));
    toggle.textContent = open ? 'Close' : 'Browse';
  });

  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && sidebar.classList.contains('open')) {
      sidebar.classList.remove('open');
      toggle.setAttribute('aria-expanded', 'false');
      toggle.textContent = 'Browse';
      toggle.focus();
    }
  });
}

const filter = document.querySelector('#nav-filter');
if (filter) {
  filter.addEventListener('input', () => {
    const query = filter.value.trim().toLowerCase();
    document.querySelectorAll('.nav-link').forEach((link) => {
      link.hidden = query !== '' && !link.textContent.toLowerCase().includes(query);
    });
  });
}

function fallbackCopy(text) {
  const area = document.createElement('textarea');
  area.value = text;
  area.style.position = 'fixed';
  area.style.opacity = '0';
  document.body.appendChild(area);
  area.select();
  const copied = document.execCommand('copy');
  area.remove();
  if (!copied) throw new Error('Copy command was rejected');
}

document.querySelectorAll('pre').forEach((pre) => {
  const block = pre.closest('.highlight') || pre;
  const wrapper = document.createElement('div');
  wrapper.className = 'code-wrap';
  block.parentNode.insertBefore(wrapper, block);
  wrapper.appendChild(block);

  const button = document.createElement('button');
  button.className = 'copy-button';
  button.type = 'button';
  button.textContent = 'Copy';
  button.setAttribute('aria-label', 'Copy code block');
  wrapper.appendChild(button);

  button.addEventListener('click', async () => {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(pre.textContent);
      } else {
        fallbackCopy(pre.textContent);
      }
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Select & copy';
      const selection = window.getSelection();
      const range = document.createRange();
      range.selectNodeContents(pre);
      selection.removeAllRanges();
      selection.addRange(range);
    }
    window.setTimeout(() => { button.textContent = 'Copy'; }, 1600);
  });
});
