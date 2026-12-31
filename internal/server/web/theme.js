(() => {
  try {
    const t = localStorage.getItem('hctl_theme') || (matchMedia('(prefers-color-scheme:dark)').matches ? 'dark' : 'light');
    document.documentElement.dataset.theme = t;
    document.querySelector('meta[name=theme-color]')?.setAttribute('content', t === 'dark' ? '#131210' : '#F6F3EE');
  } catch {}
})();
