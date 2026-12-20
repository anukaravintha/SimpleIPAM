const KEY = 'simpleipam_theme_mode';
    function applyT(t) {
      document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
      document.getElementById('login-theme-lbl').textContent = t === 'light' ? '☀️ Light' : '🌙 Dark';
    }
    function toggleLoginTheme() {
      const next = (localStorage.getItem(KEY) === 'light') ? 'dark' : 'light';
      localStorage.setItem(KEY, next);
      applyT(next);
    }
    applyT(localStorage.getItem(KEY) || 'dark');
