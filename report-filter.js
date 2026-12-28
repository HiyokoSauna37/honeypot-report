(() => {
  'use strict';

  const integer = new Intl.NumberFormat('ja-JP');
  const normalize = (value) => String(value || '').normalize('NFKC').toLocaleLowerCase('ja-JP');
  const defaults = Object.freeze({ query: '', kind: 'all', cve: 'all', cve_id: 'all', method: 'all',
    status: 'all', status_group: 'all', period: 'all', min_count: '0', exclude_routine: false,
    sort: 'count', page_size: '25', page: 1 });
  const parameters = Object.freeze({ query: 'hp_q', kind: 'hp_kind', cve: 'hp_cve', cve_id: 'hp_cve_id',
    method: 'hp_method', status: 'hp_status', status_group: 'hp_group', period: 'hp_period',
    min_count: 'hp_min', sort: 'hp_sort', page_size: 'hp_size', page: 'hp_page', exclude_routine: 'hp_exclude' });
  const labels = { query: '検索', kind: '分類', cve: '関連CVE', cve_id: 'CVE ID', method: 'メソッド',
    status: '応答', status_group: '応答区分', period: '最終観測', min_count: '最小件数',
    exclude_routine: '通常の通信を除外', sort: '並び順', page_size: '1ページ' };

  function tokens(query) {
    return Array.from(normalize(query).matchAll(/"([^"]*)"|(\S+)/g), (match) => match[1] || match[2] || '').filter(Boolean);
  }
  function statusGroup(status) { return /^[1-5]\d\d$/.test(status) ? `${status[0]}xx` : 'other'; }
  function methodValue(marker) {
    if (marker.dataset.method !== undefined) return marker.dataset.method || '空';
    const recorded = marker.querySelector('code');
    if (recorded) return recorded.textContent.trim();
    const text = marker.textContent.trim();
    return text === '空（記録値なし）' ? '空' : text;
  }
  function matchesRow(row, state, generated, terms = tokens(state.query)) {
    if (!terms.every((term) => row.search.includes(term))) return false;
    if (state.kind !== 'all' && row.kind !== state.kind) return false;
    if (state.cve !== 'all' && row.cve !== state.cve) return false;
    if (state.cve_id !== 'all' && !row.cves.has(state.cve_id)) return false;
    if (state.method !== 'all' && row.method !== state.method) return false;
    if (state.status !== 'all' && row.status !== state.status) return false;
    if (state.exclude_routine && row.kind === 'routine') return false;
    if (row.count < Number(state.min_count)) return false;
    const group = statusGroup(row.status);
    if (state.status_group === 'errors' && group !== '4xx' && group !== '5xx') return false;
    if (state.status_group !== 'all' && state.status_group !== 'errors' && group !== state.status_group) return false;
    if (state.period !== 'all') {
      const days = { '24h': 1, '7d': 7, '30d': 30 }[state.period];
      if (!days || !Number.isFinite(generated) || !Number.isFinite(row.last)
          || row.last > generated || row.last < generated - days * 86400000) return false;
    }
    return true;
  }
  function compare(sort) {
    return (a, b) => {
      let difference = 0;
      if (sort === 'latest') difference = b.last - a.last;
      else if (sort === 'path') difference = a.path.localeCompare(b.path, 'ja');
      else if (sort === 'cve') difference = Number(b.cve === 'yes') - Number(a.cve === 'yes') || b.count - a.count;
      else difference = b.count - a.count;
      return difference || a.index - b.index;
    };
  }
  function stateURL(key, state) {
    const url = new URL(window.location.href);
    url.searchParams.delete('hp_table');
    Object.values(parameters).forEach((name) => url.searchParams.delete(name));
    const active = Object.keys(parameters).filter((name) => state[name] !== defaults[name]);
    if (active.length) {
      url.searchParams.set('hp_table', key);
      active.forEach((name) => url.searchParams.set(parameters[name], state[name] === true ? '1' : String(state[name])));
    }
    return url;
  }
  function writeURL(key, state) {
    const url = stateURL(key, state);
    if (url.href === window.location.href) return;
    try { window.history.replaceState(window.history.state, '', url.href); } catch (_) { /* Local-file preview may prohibit history changes. */ }
  }

  function enhanceTableLabels(scope = document) {
    scope.querySelectorAll('table').forEach((table) => {
      // Descendant :has() card styles also affect outer tables, so leave an
      // entire nested-table tree in its native scrollable layout.
      if (table.querySelector('table') || table.parentElement?.closest('table')) return;
      const head = table.tHead;
      if (!head || head.rows.length !== 1) return;
      const headings = Array.from(head.rows[0].cells);
      if (!headings.length || headings.some((cell) => cell.tagName !== 'TH' || cell.colSpan !== 1 || cell.rowSpan !== 1)) return;
      const names = headings.map((cell) => cell.textContent.replace(/\s+/g, ' ').trim());
      if (names.some((name) => !name)) return;
      const rows = Array.from(table.tBodies).flatMap((body) => Array.from(body.rows));
      // Row spans shift later column positions even when their cell counts fit.
      if (rows.some((row) => Array.from(row.cells).some((cell) => cell.rowSpan !== 1))) return;
      rows.forEach((row) => {
        const cells = Array.from(row.cells);
        if (cells.length !== names.length || !row.textContent.trim()
            || cells.some((cell) => cell.colSpan !== 1 || cell.closest('table') !== table)) return;
        cells.forEach((cell, index) => {
          if (cell.tagName === 'TD' && !cell.hasAttribute('data-label')) cell.dataset.label = names[index];
        });
      });
    });
  }

  function enhanceEvidence(scope = document) {
    scope.querySelectorAll('[data-filter-table]').forEach((root) => {
      root.querySelectorAll('[data-filter]').forEach((marker) => {
        if (marker.closest('[data-filter-table]') !== root) return;
        const cell = marker.closest('tr')?.cells[2];
        const body = cell?.querySelector('.cve-cell');
        if (!body || body.closest('td, th') !== cell || body.closest('details.request-evidence')) return;
        const reasonCount = body.querySelectorAll('.reason-link').length;
        if (!reasonCount) return;
        const cves = (marker.dataset.cves || '').split(/\s+/).filter(Boolean);
        const details = document.createElement('details');
        const summary = document.createElement('summary');
        const count = document.createElement('span');
        details.className = 'request-evidence';
        summary.textContent = cves.length ? `${cves[0]}${cves.length > 1 ? ` ほか${integer.format(cves.length - 1)}件` : ''}` : '判定根拠';
        count.className = 'detail-count';
        count.textContent = `${integer.format(reasonCount)}分類・詳細`;
        summary.appendChild(count);
        body.classList.add('evidence-body');
        body.parentNode.insertBefore(details, body);
        details.appendChild(summary);
        details.appendChild(body);
      });
    });
  }

  function setup(root, index) {
    const form = root.querySelector('[data-filter-form]');
    const body = root.querySelector('tbody');
    const result = root.querySelector('[data-filter-result]');
    const empty = root.querySelector('[data-filter-empty]');
    const pageState = root.querySelector('[data-page-state]');
    const previous = root.querySelector('[data-page-prev]');
    const next = root.querySelector('[data-page-next]');
    if (!form || !body || !result || !empty || !pageState || !previous || !next) return null;
    const key = root.dataset.browserKey || form.id || `request-filter-${index + 1}`;
    const generated = Date.parse(root.dataset.generatedUtc || '');
    const control = (name) => form.elements.namedItem(name);
    const queryInput = control('query');
    const chips = root.querySelector('[data-filter-chips]');
    const share = root.querySelector('[data-filter-share]');
    const shareStatus = root.querySelector('[data-filter-share-status]');
    const presets = Array.from(root.querySelectorAll('[data-filter-preset]'));
    const rows = Array.from(body.querySelectorAll('[data-filter]')).map((marker, originalIndex) => {
      const element = marker.closest('tr');
      const kind = { d: 'detected', r: 'routine', u: 'unidentified', i: 'iot' }[marker.dataset.filter[0]] || 'unidentified';
      const cve = marker.dataset.filter[1] === '1' ? 'yes' : 'no';
      const method = methodValue(marker);
      const status = marker.dataset.status || element.querySelector('.status-code')?.textContent.trim() || '';
      const count = Number(String(marker.dataset.count || element.querySelector('.count-cell')?.textContent || '0').replaceAll(',', '').trim());
      const date = Date.parse(marker.dataset.lastSeen || element.querySelector('time')?.dateTime || '');
      const path = marker.dataset.path || element.querySelector('.request-path')?.textContent.trim() || '';
      const reasons = Array.from(element.querySelectorAll('a.reason-link[href^="#rule-"]'))
        .map((link) => document.getElementById(link.hash.slice(1))).filter(Boolean).map((detail) => detail.textContent).join(' ');
      element.dataset.kind = kind;
      element.dataset.cve = cve;
      return { element, kind, cve, method, status, count: Number.isFinite(count) && count >= 0 ? count : 0,
        last: Number.isFinite(date) ? date : -Infinity, path, index: originalIndex,
        cves: new Set((marker.dataset.cves || '').split(/\s+/).filter(Boolean)), search: normalize(`${element.textContent} ${reasons}`) };
    });
    let state = { ...defaults };
    let timer = null;
    let shareAttempt = 0;
    result.setAttribute('aria-live', 'polite');
    result.setAttribute('aria-atomic', 'true');
    if (shareStatus) shareStatus.setAttribute('aria-live', 'polite');
    if (queryInput && queryInput.maxLength < 0) queryInput.maxLength = 500;
    if (!Number.isFinite(generated) && control('period')) {
      control('period').disabled = true;
      control('period').title = 'レポートの生成時刻を確認できないため、最終観測期間の絞り込みは利用できません。';
    }

    function validate(input) {
      const value = { ...defaults };
      for (const name of Object.keys(defaults)) {
        const candidate = input[name];
        if (name === 'query') value.query = String(candidate || '').slice(0, queryInput?.maxLength > 0 ? queryInput.maxLength : 500);
        else if (name === 'exclude_routine') value[name] = candidate === true || candidate === '1' || candidate === 'on';
        else if (name === 'page') { if (/^[1-9]\d{0,6}$/.test(String(candidate))) value.page = Number(candidate); }
        else if (name === 'min_count') { if (/^\d{1,12}$/.test(String(candidate))) value.min_count = String(Number(candidate)); }
        else {
          const field = control(name);
          if (field && !field.disabled && field.options && Array.from(field.options).some((option) => !option.disabled && option.value === candidate)) value[name] = candidate;
        }
      }
      return value;
    }
    function readForm() {
      const values = {};
      Object.keys(defaults).forEach((name) => {
        const field = control(name);
        if (field) values[name] = name === 'exclude_routine' ? field.checked : field.value;
      });
      return validate(values);
    }
    function writeForm() {
      Object.keys(defaults).forEach((name) => {
        const field = control(name);
        if (!field) return;
        if (name === 'exclude_routine') field.checked = state[name];
        else field.value = String(state[name]);
      });
    }
    function presetState(name, current) {
      const value = name === 'all' ? { ...defaults } : { ...defaults, query: current.query, sort: current.sort, page_size: current.page_size };
      if (name === 'detected' || name === 'unidentified') value.kind = name;
      else if (name === 'cve') value.cve = 'yes';
      else if (name === 'errors') value.status_group = 'errors';
      return value;
    }
    function renderChips() {
      if (!chips) return;
      const fragment = document.createDocumentFragment();
      const fields = Object.keys(labels).filter((name) => state[name] !== defaults[name]);
      fields.forEach((name) => {
        const button = document.createElement('button');
        const field = control(name);
        const selected = field?.options ? field.selectedOptions[0]?.textContent.trim() : String(state[name]);
        const text = name === 'exclude_routine' ? labels[name] : `${labels[name]}: ${selected || state[name]}`;
        button.type = 'button';
        button.className = 'filter-chip';
        button.dataset.filterChip = name;
        button.textContent = `${text} ×`;
        button.setAttribute('aria-label', `${text} の条件を解除`);
        fragment.appendChild(button);
      });
      if (!fields.length) {
        const note = document.createElement('span');
        note.className = 'filter-chip-empty';
        note.textContent = '条件なし・公開行すべて';
        fragment.appendChild(note);
      }
      chips.replaceChildren(fragment);
    }
    function apply(updateURL = true) {
      const terms = tokens(state.query);
      const matches = rows.filter((row) => matchesRow(row, state, generated, terms)).sort(compare(state.sort));
      const pageSize = state.page_size === 'all' ? Math.max(matches.length, 1) : Number(state.page_size);
      const pages = Math.max(1, Math.ceil(matches.length / pageSize));
      state.page = Math.max(1, Math.min(state.page, pages));
      const start = (state.page - 1) * pageSize;
      const visible = matches.slice(start, start + pageSize);
      const fragment = document.createDocumentFragment();
      rows.forEach((row) => { row.element.hidden = true; });
      matches.forEach((row) => fragment.appendChild(row.element));
      body.appendChild(fragment);
      visible.forEach((row) => { row.element.hidden = false; });
      const count = matches.reduce((sum, row) => sum + row.count, 0);
      const shown = matches.length ? `${integer.format(start + 1)}–${integer.format(start + visible.length)}行を表示` : '表示0行';
      result.textContent = `公開${integer.format(rows.length)}行中 ${integer.format(matches.length)}行が一致 · ${integer.format(count)}件（集計期間全体） · ${shown}`;
      pageState.textContent = matches.length ? `${state.page} / ${pages}` : '0 / 0';
      previous.disabled = state.page === 1 || !matches.length;
      next.disabled = state.page >= pages || !matches.length;
      empty.hidden = matches.length !== 0;
      presets.forEach((button) => {
        const selected = presetState(button.dataset.filterPreset, state);
        button.setAttribute('aria-pressed', String(Object.keys(defaults).filter((name) => name !== 'page').every((name) => selected[name] === state[name])));
      });
      renderChips();
      if (updateURL) writeURL(key, state);
    }
    function commitForm() {
      window.clearTimeout(timer);
      state = readForm();
      apply();
    }
    root.addEventListener('input', (event) => {
      if (event.target.form !== form || !['query', 'min_count'].includes(event.target.name)) return;
      window.clearTimeout(timer);
      timer = window.setTimeout(commitForm, 180);
    });
    root.addEventListener('change', (event) => {
      if (event.target.form === form && !['query', 'min_count'].includes(event.target.name)) commitForm();
    });
    form.addEventListener('submit', (event) => { event.preventDefault(); commitForm(); });
    form.addEventListener('reset', (event) => {
      event.preventDefault(); window.clearTimeout(timer); state = { ...defaults }; writeForm(); apply();
    });
    previous.addEventListener('click', () => { if (state.page > 1) { state.page -= 1; apply(); } });
    next.addEventListener('click', () => { state.page += 1; apply(); });
    presets.forEach((button) => button.addEventListener('click', () => {
      window.clearTimeout(timer); state = validate(presetState(button.dataset.filterPreset, readForm())); writeForm(); apply();
    }));
    if (chips) chips.addEventListener('click', (event) => {
      const button = event.target.closest('[data-filter-chip]');
      if (!button || !chips.contains(button)) return;
      const name = button.dataset.filterChip;
      if (!Object.hasOwn(defaults, name)) return;
      const position = Array.from(chips.querySelectorAll('button')).indexOf(button);
      window.clearTimeout(timer); state = readForm(); state[name] = defaults[name]; state.page = 1; writeForm(); apply();
      const buttons = chips.querySelectorAll('button');
      (buttons[Math.min(position, buttons.length - 1)] || queryInput)?.focus({ preventScroll: true });
    });
    if (share) share.addEventListener('click', async () => {
      window.clearTimeout(timer);
      const latest = readForm();
      const unchanged = Object.keys(defaults).filter((name) => name !== 'page').every((name) => latest[name] === state[name]);
      state = { ...latest, page: unchanged ? state.page : 1 }; apply();
      const url = stateURL(key, state).href;
      const attempt = ++shareAttempt;
      try {
        if (!navigator.clipboard || !window.isSecureContext) throw new Error('Clipboard unavailable');
        await navigator.clipboard.writeText(url);
        if (shareStatus && attempt === shareAttempt) shareStatus.textContent = 'この絞り込みのURLをコピーしました。';
      } catch (_) {
        if (shareStatus && attempt === shareAttempt) shareStatus.textContent = 'コピーできませんでした。アドレスバーのURLを選択してコピーしてください。';
      }
    });
    function restore(params) {
      window.clearTimeout(timer);
      const input = {};
      if (params.get('hp_table') === key) Object.entries(parameters).forEach(([name, param]) => { input[name] = params.get(param); });
      state = validate(input); writeForm(); apply(false);
    }
    root.dataset.enhanced = 'true';
    form.hidden = false;
    root.querySelectorAll('[data-filter-controls]').forEach((element) => { element.hidden = false; });
    root.querySelectorAll('[data-filter-nojs]').forEach((element) => { element.hidden = true; });
    restore(new URL(window.location.href).searchParams);
    return { root, key, queryInput, restore };
  }

  enhanceTableLabels();
  enhanceEvidence();
  const browsers = Array.from(document.querySelectorAll('[data-filter-table]')).map(setup).filter(Boolean);
  const main = browsers.find((browser) => browser.root.closest('#requests')) || browsers[0];
  const mobile = window.matchMedia('(max-width: 1000px)');
  const menus = Array.from(document.querySelectorAll('details.nav-disclosure'));
  function updateMenu() { menus.forEach((menu) => { menu.open = !mobile.matches; }); }
  function closeMobileMenu() { if (mobile.matches) menus.forEach((menu) => { menu.open = false; }); }
  updateMenu();
  if (mobile.addEventListener) mobile.addEventListener('change', updateMenu);
  else mobile.addListener(updateMenu);
  function hashTarget(hash) {
    if (!hash || hash === '#') return null;
    try { return document.getElementById(decodeURIComponent(hash.slice(1))); } catch (_) { return document.getElementById(hash.slice(1)); }
  }
  function revealHash(hash, scroll = true) {
    const target = hashTarget(hash);
    if (!target) return;
    for (let ancestor = target; ancestor; ancestor = ancestor.parentElement) if (ancestor.tagName === 'DETAILS') ancestor.open = true;
    if (scroll) window.requestAnimationFrame(() => target.scrollIntoView({ block: 'start' }));
  }
  function focusSearch() {
    if (!main?.queryInput) return;
    for (let ancestor = main.root; ancestor; ancestor = ancestor.parentElement) if (ancestor.tagName === 'DETAILS') ancestor.open = true;
    main.root.scrollIntoView({ block: 'start' });
    main.queryInput.focus({ preventScroll: true });
  }
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
    const link = event.target.closest('a[href]');
    if (!link) return;
    const url = new URL(link.href, window.location.href);
    if (url.origin !== window.location.origin || url.pathname !== window.location.pathname || !url.hash) return;
    revealHash(url.hash, false); closeMobileMenu();
    if (link.matches('[data-focus-explorer]')) window.requestAnimationFrame(focusSearch);
    else window.requestAnimationFrame(() => revealHash(url.hash));
  });
  document.addEventListener('keydown', (event) => {
    if (event.key !== '/' || event.defaultPrevented || event.isComposing || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
    if (event.target.closest('input, textarea, select, [contenteditable]:not([contenteditable="false"]), [role="textbox"]')) return;
    if (!main?.queryInput) return;
    event.preventDefault(); focusSearch();
  });
  window.addEventListener('hashchange', () => { revealHash(window.location.hash); closeMobileMenu(); });
  window.addEventListener('popstate', () => {
    const params = new URL(window.location.href).searchParams;
    browsers.forEach((browser) => browser.restore(params)); revealHash(window.location.hash);
  });
  revealHash(window.location.hash);

  const navLinks = Array.from(document.querySelectorAll('nav.section-nav a[href^="#"]'));
  const sections = navLinks.map((link) => ({ link, target: hashTarget(link.hash) })).filter((entry) => entry.target);
  const currentLabels = document.querySelectorAll('[data-current-section]');
  function markSection(id) {
    const active = sections.find((entry) => entry.target.id === id);
    if (!active) return;
    sections.forEach(({ link, target }) => {
      if (target.id === id) link.setAttribute('aria-current', 'location');
      else link.removeAttribute('aria-current');
    });
    currentLabels.forEach((label) => { label.textContent = active.link.textContent.trim(); });
  }
  if (sections.length) {
    markSection(sections[0].target.id);
    if ('IntersectionObserver' in window) {
      const intersecting = new Set();
      const observer = new IntersectionObserver((entries) => {
        entries.forEach((entry) => { if (entry.isIntersecting) intersecting.add(entry.target); else intersecting.delete(entry.target); });
        const candidates = sections.filter((entry) => intersecting.has(entry.target));
        const current = candidates.sort((a, b) => Math.abs(a.target.getBoundingClientRect().top - 90) - Math.abs(b.target.getBoundingClientRect().top - 90))[0];
        if (current) markSection(current.target.id);
      }, { rootMargin: '-80px 0px -45% 0px', threshold: 0 });
      sections.forEach(({ target }) => observer.observe(target));
    }
  }
  let printState = null;
  window.addEventListener('beforeprint', () => {
    if (printState) return;
    const hidden = Array.from(document.querySelectorAll('[data-filter-table] tbody tr[hidden]'));
    const closed = Array.from(document.querySelectorAll('details:not([open])'));
    printState = { hidden, closed };
    hidden.forEach((row) => { row.hidden = false; });
    closed.forEach((detail) => { detail.open = true; });
  });
  window.addEventListener('afterprint', () => {
    if (!printState) return;
    printState.hidden.forEach((row) => { row.hidden = true; });
    printState.closed.forEach((detail) => { detail.open = false; });
    printState = null;
  });
})();
