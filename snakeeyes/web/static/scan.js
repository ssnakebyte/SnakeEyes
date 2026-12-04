/* SnakeEyes - scan page: live progress, artifact filters, interactive graph */
(function () {
  const S = window.SE;
  if (!S) return;
  const $ = (s) => document.querySelector(s);
  const $$ = (s) => Array.from(document.querySelectorAll(s));
  const esc = (t) => String(t == null ? '' : t).replace(/[&<>"']/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
  const hlSnip = (snip, a, b) => (b > a && b <= snip.length)
    ? esc(snip.slice(0, a)) + '<mark>' + esc(snip.slice(a, b)) + '</mark>' + esc(snip.slice(b)) : esc(snip);
  const shortKey = (k) => { const i = k.indexOf(':'); const t = k.slice(0, i); let v = k.slice(i + 1); if (v.length > 48) v = v.slice(0, 47) + '…'; return t + ' · ' + v; };

  /* ---------------------------------------------------------------- running scan */
  if (S.running) {
    let last = 0;
    const logEl = $('#log');
    const poll = async () => {
      try {
        const r = await fetch(`/api/scan/${S.scanId}/status?after=${last}`);
        const j = await r.json();
        $('#stage').textContent = j.stage || 'working';
        $('#pct').textContent = j.progress + '%';
        $('#bar').style.width = j.progress + '%';
        $('#msg').textContent = j.message || '';
        (j.logs || []).forEach((l) => {
          last = Math.max(last, l.id);
          const div = document.createElement('div');
          div.className = 'lvl-' + l.level;
          div.textContent = `${l.ts.slice(11, 19)} ${l.message}`;
          logEl.appendChild(div);
          logEl.scrollTop = logEl.scrollHeight;
        });
        if (['completed', 'failed', 'cancelled'].includes(j.status)) { location.reload(); return; }
      } catch (e) { /* server busy - retry */ }
      setTimeout(poll, 1500);
    };
    poll();
    return;
  }

  /* ---------------------------------------------------------------- artifacts table */
  const rows = $$('#art-table .art-row');
  const applyFilters = () => {
    const text = ($('#f-text').value || '').toLowerCase();
    const type = $('#f-type').value;
    const lvl = parseInt($('#f-level').value || '0', 10);
    const pot = $('#f-potential').checked;
    const enr = $('#f-enriched').checked;
    let shown = 0;
    rows.forEach((r) => {
      const ok = (!text || r.dataset.text.includes(text)) && (!type || r.dataset.type === type) &&
        parseInt(r.dataset.rank, 10) >= lvl && (!pot || r.dataset.potential === '1') && (!enr || r.dataset.enriched === '1');
      r.classList.toggle('d-none', !ok);
      const d = r.nextElementSibling;
      if (!ok) d.classList.add('d-none');
      if (ok) shown++;
    });
    $('#f-count').textContent = `${shown} of ${rows.length} shown`;
  };
  ['#f-text', '#f-type', '#f-level', '#f-potential', '#f-enriched'].forEach((s) => {
    const el = $(s); if (el) el.addEventListener('input', applyFilters);
  });
  rows.forEach((r) => r.addEventListener('click', (ev) => {
    if (ev.target.closest('a,button,summary')) return;
    r.nextElementSibling.classList.toggle('d-none');
  }));
  applyFilters();

  /* ---------------------------------------------------------------- graph */
  let net = null, nodesDS = null, edgesDS = null, loaded = false;
  const hiddenTypes = new Set(), hiddenRels = new Set();

  async function loadGraph() {
    const min = $('#g-min').value, mask = $('#g-mask').checked ? '1' : '0';
    const box = $('#graph');
    box.innerHTML = '<div class="text-secondary p-4">Building graph…</div>';
    const r = await fetch(`/api/scan/${S.scanId}/graph?min=${encodeURIComponent(min)}&mask=${mask}`);
    const data = await r.json();
    if (!data.nodes.length) { box.innerHTML = '<div class="text-secondary p-4">No nodes at this priority level.</div>'; return; }
    box.innerHTML = '';
    nodesDS = new vis.DataSet(data.nodes);
    edgesDS = new vis.DataSet(data.edges);
    net = new vis.Network(box, {nodes: nodesDS, edges: edgesDS}, {
      nodes: {font: {color: '#e6ede8', size: 12, strokeWidth: 3, strokeColor: '#0b0f0d'}},
      edges: {font: {color: '#8a9a91', size: 9, strokeWidth: 0, align: 'middle'}, smooth: {type: 'dynamic'}, width: 1.2},
      physics: {solver: 'forceAtlas2Based', forceAtlas2Based: {gravitationalConstant: -60, springLength: 110, avoidOverlap: 0.6},
                stabilization: {iterations: 250}},
      interaction: {hover: true, tooltipDelay: 150, multiselect: true},
    });
    net.once('stabilizationIterationsDone', () => { net.setOptions({physics: false}); $('#g-physics').checked = false; });
    net.on('click', (p) => { if (p.nodes.length) showDetail(nodesDS.get(p.nodes[0]).key); });
    $('#g-stats').textContent = `${data.nodes.length} nodes · ${data.edges.length} edges`;
    $('#g-legend').innerHTML = data.legend.map((l) =>
      `<span class="badge se-card legend-chip" role="button" data-type="${esc(l.type)}"><span class="legend-dot" style="background:${l.color}"></span>${esc(l.type)}</span>`).join('');
    $('#g-filters').innerHTML = '<span class="text-secondary me-2">edge types:</span>' + data.relations.map((rel) =>
      `<label class="me-3"><input type="checkbox" class="rel-toggle" data-rel="${esc(rel)}" checked> ${esc(rel)}</label>`).join('');
    hiddenTypes.clear(); hiddenRels.clear();
  }

  document.addEventListener('click', (ev) => {
    const chip = ev.target.closest('.legend-chip');
    if (chip && nodesDS) {
      const t = chip.dataset.type;
      const hide = !hiddenTypes.has(t);
      hide ? hiddenTypes.add(t) : hiddenTypes.delete(t);
      chip.style.opacity = hide ? 0.35 : 1;
      nodesDS.update(nodesDS.get({filter: (n) => n.group === t}).map((n) => ({id: n.id, hidden: hide})));
    }
  });
  document.addEventListener('change', (ev) => {
    const tog = ev.target.closest('.rel-toggle');
    if (tog && edgesDS) {
      const rel = tog.dataset.rel, hide = !tog.checked;
      edgesDS.update(edgesDS.get({filter: (e) => e.relation === rel}).map((e) => ({id: e.id, hidden: hide})));
    }
  });

  async function showDetail(key) {
    const box = $('#g-detail');
    box.innerHTML = '<div class="text-secondary">Loading…</div>';
    const mask = $('#g-mask').checked ? '1' : '0';
    const r = await fetch(`/api/scan/${S.scanId}/node?key=${encodeURIComponent(key)}&mask=${mask}`);
    const d = await r.json();
    let h = `<div class="text-secondary text-uppercase small">${esc(d.ntype)}</div><div class="mb-2"><code class="text-break">${esc(d.value)}</code></div>`;
    (d.artifacts || []).forEach((a) => {
      h += `<div class="se-card p-2 mb-2"><span class="badge prio-${esc(a.priority)}">${esc(a.priority)}</span> <span class="text-secondary">score <span class="se-data">${a.score}</span></span>
        ${a.potential ? '<span class="badge text-bg-warning ms-1">potential</span>' : ''}<div class="text-secondary mt-1"><span class="se-data">${esc(a.artifact_id)}</span> · ${esc(a.type)} · ${esc(a.origin)}</div>
        <div class="mt-2 text-uppercase text-secondary" style="font-size:.7rem">why this score</div><ul class="ps-3 mb-1">${a.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
        <div class="text-uppercase text-secondary" style="font-size:.7rem">provenance (${a.sightings.length})</div>
        ${a.sightings.slice(0, 5).map((s) => `<div class="mb-1"><code>${esc(s.component)}</code> via ${esc(s.method)}<br><span class="text-secondary text-break se-data">${esc(s.source_url)}</span>
          ${s.locator ? `<div class="text-secondary se-data">${esc(s.locator)}</div>` : ''}
          <pre class="se-snip mt-1">${hlSnip(s.snippet, s.hl_start, s.hl_end)}</pre></div>`).join('')}
        ${a.facts.length ? `<div class="text-uppercase text-secondary" style="font-size:.7rem">enrichment</div><ul class="ps-3 mb-1">${a.facts.slice(0, 8).map((f) => `<li>[${esc(f.source)}] ${esc(f.title)}</li>`).join('')}</ul>` : ''}
        ${a.pivots.length ? `<div class="text-uppercase text-secondary" style="font-size:.7rem">manual pivots</div>${a.pivots.slice(0, 8).map((p) => `<a class="badge se-card text-decoration-none me-1 mb-1" target="_blank" rel="noopener noreferrer" href="${esc(p.url)}">${esc(p.label)}</a>`).join('')}` : ''}
        </div>`;
    });
    const edgeList = (list, dir) => list.length ? `<div class="text-uppercase text-secondary mt-2" style="font-size:.7rem">${dir}</div>` +
      list.map((e) => `<div class="edge-item"><b>${esc(e.relation)}</b> ${dir === 'outgoing' ? '→' : '←'} ${esc(shortKey(e.other))}
        <div class="text-secondary">${esc(e.reason)} · evidence <span class="se-data">${esc(e.evidence_id)}</span></div></div>`).join('') : '';
    h += edgeList(d.edges_out, 'outgoing') + edgeList(d.edges_in, 'incoming');
    box.innerHTML = h;
  }

  $('#graph-tab').addEventListener('shown.bs.tab', () => { if (!loaded) { loaded = true; loadGraph(); } });
  $('#g-min').addEventListener('change', loadGraph);
  $('#g-mask').addEventListener('change', loadGraph);
  $('#g-physics').addEventListener('change', (e) => net && net.setOptions({physics: e.target.checked}));
  $('#g-fit').addEventListener('click', () => net && net.fit({animation: true}));
  $('#g-search').addEventListener('input', (e) => {
    if (!nodesDS) return;
    const v = e.target.value.toLowerCase();
    const ids = v ? nodesDS.get({filter: (n) => (n.label + ' ' + n.title).toLowerCase().includes(v)}).map((n) => n.id) : [];
    net.selectNodes(ids);
    if (ids.length) net.focus(ids[0], {scale: 1.1, animation: true});
  });
})();
