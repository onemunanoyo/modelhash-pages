
  document.addEventListener('click', async (event) => {
    const button = event.target.closest('button[data-copy]');
    if (!button || !navigator.clipboard) return;
    try {
      await navigator.clipboard.writeText(button.dataset.copy);
      const label = button.getAttribute('aria-label');
      button.textContent = button.dataset.copied;
      setTimeout(() => { button.textContent = label; }, 1200);
    } catch {
      const selection = window.getSelection();
      if (!selection) return;
      const range = document.createRange();
      range.selectNodeContents(button.previousElementSibling);
      selection.removeAllRanges();
      selection.addRange(range);
    }
  });


(() => {
  const form = document.getElementById('archive-search');
  if (!form) return;
  const input = document.getElementById('q');
  const results = document.getElementById('search-results');
  const heading = document.getElementById('results-title');
  const summary = document.getElementById('search-status');
  const strings = form.dataset;
  const controls = new RegExp("\\p{Bidi_Control}", 'gu');
  let active;

  const read = async (path, signal) => {
    const response = await fetch(path, { signal, redirect: 'error' });
    if (response.status === 404) return [];
    if (!response.ok) throw new Error('Search index could not be loaded');
    return response.json();
  };

  const link = (repo, commit) => {
    if (typeof repo !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(repo)) {
      throw new Error('Invalid repository identifier in the index');
    }
    if (commit !== undefined && (typeof commit !== 'string' || !/^[a-f0-9]{40}$/.test(commit))) {
      throw new Error('Invalid commit identifier in the index');
    }
    return './models/' + repo + '/' + (commit === undefined ? '' : commit + '/') + 'index.html';
  };

  function show(rows, loading, message, showFile) {
    if (rows.length) {
      const items = rows.map((row) => {
        const item = document.createElement('li');
        const anchor = document.createElement('a');
        anchor.href = link(row.repo, showFile ? row.commit : undefined);
        anchor.className = 'row-link';
        const content = document.createElement('span');
        const label = document.createElement('span');
        label.className = 'row-label';
        label.textContent = row.repo;
        content.append(label);
        if (showFile) {
          const file = document.createElement('code');
          file.className = 'secondary';
          file.textContent = row.path.replace(controls, (character) =>
            '[U+' + character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + ']');
          const commit = document.createElement('code');
          commit.className = 'secondary';
          commit.textContent = row.commit;
          content.append(file, commit);
        }
        const arrow = document.createElement('span');
        arrow.setAttribute('aria-hidden', 'true');
        arrow.textContent = '→';
        anchor.append(content, arrow);
        item.append(anchor);
        return item;
      });
      results.replaceChildren(...items);
    } else {
      results.replaceChildren();
    }
    results.hidden = rows.length === 0;
    results.setAttribute('aria-busy', String(loading));
    summary.textContent = message;
  }

  async function run(query) {
    active?.abort();
    const controller = new AbortController();
    active = controller;
    const { signal } = controller;
    const value = query.trim().slice(0, 193);
    const hash = /^[a-f0-9]{64}$/i.test(value) ? value.toLowerCase() : null;
    heading.textContent = value ? strings.resultsLabel : strings.indexLabel;
    show([], true, strings.searching, false);
    try {
      const rows = hash
        ? (await read(strings.dataRoot + 'hashes/' + hash.slice(0, 2) + '.json', signal)).filter(row => row.digest === hash)
        : (await read(strings.dataRoot + 'repositories.json', signal)).filter(row => row.repo.toLowerCase().startsWith(value.toLowerCase()));
      if (!signal.aborted) show(rows, false, rows.length ? '' : strings.empty, Boolean(hash));
    } catch {
      if (!signal.aborted) show([], false, strings.failed, false);
    }
  }

  const query = new URL(location.href).searchParams.get('q');
  if (query) {
    input.value = query.slice(0, 193);
    void run(input.value);
  }
  form.addEventListener('submit', (event) => {
    event.preventDefault();
    const url = new URL(location.href);
    const value = input.value.trim();
    if (value) url.searchParams.set('q', value);
    else url.searchParams.delete('q');
    history.replaceState(null, '', url);
    void run(value);
  });
})();