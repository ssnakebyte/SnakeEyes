/* SnakeEyes - shared UI helpers (copy, reveal, export mask) */
document.addEventListener('click', async (ev) => {
  const copy = ev.target.closest('.copy-btn');
  if (copy) {
    ev.stopPropagation();
    try { await navigator.clipboard.writeText(copy.dataset.full); copy.innerHTML = '<i class="bi bi-check2 text-success"></i>'; }
    catch (e) { copy.innerHTML = '<i class="bi bi-x text-danger"></i>'; }
    setTimeout(() => { copy.innerHTML = '<i class="bi bi-clipboard"></i>'; }, 1200);
    return;
  }
  const rev = ev.target.closest('.reveal-btn');
  if (rev) {
    ev.stopPropagation();
    const code = rev.closest('td').querySelector('.val-text');
    const showing = code.dataset.showing === '1';
    code.textContent = showing ? code.dataset.masked : code.dataset.full;
    code.dataset.showing = showing ? '0' : '1';
    rev.innerHTML = showing ? '<i class="bi bi-eye"></i>' : '<i class="bi bi-eye-slash"></i>';
    return;
  }
  const exp = ev.target.closest('.export-link');
  if (exp) {
    const mask = document.getElementById('x-mask');
    const base = exp.getAttribute('href').split('?')[0];
    exp.setAttribute('href', base + '?mask=' + (mask && !mask.checked ? '0' : '1'));
  }
});

/* History page: the header checkbox ticks or clears every enabled row, and follows the rows' state */
document.addEventListener('change', (ev) => {
  const all = document.getElementById('h-select-all');
  if (!all) return;
  const rows = [...document.querySelectorAll('input[name="scan_ids"]:not(:disabled)')];
  if (ev.target === all) {
    rows.forEach((box) => { box.checked = all.checked; });
  } else if (ev.target.name === 'scan_ids') {
    const ticked = rows.filter((box) => box.checked).length;
    all.checked = rows.length > 0 && ticked === rows.length;
    all.indeterminate = ticked > 0 && ticked < rows.length;
  }
});
