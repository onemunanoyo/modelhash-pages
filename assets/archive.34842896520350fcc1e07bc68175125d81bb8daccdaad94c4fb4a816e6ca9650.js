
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


async function archiveResponseBytes(response, limit, allowGzip = false) {
  if (Number(response.headers.get('Content-Length')) > limit) throw new Error('Archive response size');
  async function boundedRead(stream) {
    const reader = stream.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > limit) throw new Error('Archive response size');
        chunks.push(value);
      }
    } catch (error) {
      await reader.cancel().catch(() => {});
      throw error;
    } finally {
      reader.releaseLock();
    }
    const bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return bytes;
  }
  const bytes = await boundedRead(response.body);
  if (!allowGzip || bytes[0] !== 0x1f || bytes[1] !== 0x8b) return bytes;
  return boundedRead(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')));
}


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
    const bytes = await archiveResponseBytes(response, 26214400, true);
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
  };

  const link = (repo, commit) => {
    if (typeof repo !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$/.test(repo)) {
      throw new Error('Invalid repository identifier in the index');
    }
    if (commit !== undefined && (typeof commit !== 'string' || !/^[a-f0-9]{40}$/.test(commit))) {
      throw new Error('Invalid commit identifier in the index');
    }
    if (strings.recordPage) {
      return strings.recordPage + '?' + new URLSearchParams({ repo, ...(commit ? { rev: commit } : {}) });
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

const archivePacks = (() => {
  const page = document.body.dataset;
  const repoPattern = new RegExp("^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\\/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$");
  const recordPath = new RegExp("^(?:data\\/manifests\\/[a-f0-9]{64}\\.json|data\\/checksums\\/[a-f0-9]{64}\\/SHA256SUMS|data\\/gguf\\/[a-f0-9]{64}\\/(?:index\\.json|[a-f0-9]{64}\\/(?:manifest\\.json|SHA256SUMS))|data\\/v1\\/observations\\/\\d{4}-\\d{2}-\\d{2}\\/[a-f0-9-]{36}\\.json)$");
  const recordManifest = new RegExp("^data\\/(?:manifests\\/([a-f0-9]{64})\\.json|gguf\\/[a-f0-9]{64}\\/([a-f0-9]{64})\\/manifest\\.json)$");
  const digestPattern = new RegExp("^[a-f0-9]{64}$");
  const limit = 26214400;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const digest = async (bytes) => Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
    (byte) => byte.toString(16).padStart(2, '0')).join('');
  let current;

  async function fetchBytes(path, maxBytes = limit, allowGzip = false) {
    const url = new URL(page.recordRoot + path, location.href);
    if (url.origin !== location.origin || url.search || url.hash) throw new Error('Record origin');
    const response = await fetch(url, { redirect: 'error', signal: AbortSignal.timeout(15000) });
    if (!response.ok) throw new Error('Record response');
    return archiveResponseBytes(response, maxBytes, allowGzip);
  }

  async function open(repo) {
    if (!page.recordRoot || !repoPattern.test(repo)) throw new Error('Repository identifier');
    if (current?.repo === repo) return current.value;
    const value = (async () => {
      const bucket = (await digest(encoder.encode(repo)))[0];
      const index = JSON.parse(decoder.decode(await fetchBytes('data/packs/index.json', 4096)));
      const expected = index.packs?.[bucket];
      if (index.schema_version !== 1 || !digestPattern.test(expected ?? '')) return null;
      const bytes = await fetchBytes('data/packs/' + bucket + '.json', limit, true);
      if (await digest(bytes) !== expected) throw new Error('Record pack digest');
      const pack = JSON.parse(decoder.decode(bytes));
      if (!Object.hasOwn(pack.repos, repo)) return null;
      return { files: pack.files, ...pack.repos[repo], direct: new Set(pack.repos[repo].direct) };
    })();
    current = { repo, value };
    try {
      return await value;
    } catch (error) {
      if (current?.value === value) current = undefined;
      throw error;
    }
  }

  const has = (record, path) => Object.hasOwn(record.files, path) || record.direct.has(path);
  async function read(repo, path) {
    if (!recordPath.test(path)) throw new Error('Record path');
    const record = await open(repo);
    if (!record || !has(record, path)) throw new Error('Missing record');
    const bytes = record.direct.has(path) ? await fetchBytes(path) : encoder.encode(record.files[path]);
    const manifest = recordManifest.exec(path);
    if (manifest && await digest(bytes) !== (manifest[1] ?? manifest[2])) throw new Error('Manifest digest');
    return bytes;
  }

  return { open, read, has, decoder };
})();

(() => {
  const view = document.querySelector('[data-record-view]');
  const page = document.body.dataset;
  if (!page.recordRoot) return;
  const lang = document.documentElement.lang;
  const t = {"en":{"title":"Model Integrity Archive","heading":"Model file checksums","intro":"Look up checksums recorded from public Hugging Face repositories. Compare the SHA-256 of a file you have with the record for a specific commit.","search":"Search","query":"Repository ID or SHA-256","searchExample":"Example","index":"Archived repositories","latest":"Last collection","about":"About this archive","csv":"SHA256SUMS","publisher":"Publisher classification","upstream":"View on Hugging Face","attempt":"Latest attempt","success":"Latest successful collection","revisions":"Commits","revision":"Commit","manifests":"Manifests","history":"Observation history","file":"File","size":"Size (bytes)","coverage":"SHA-256 coverage","manifest":"Manifest","archive":"Download JSON","source":"Digest source","unknown":"Unavailable","noMatch":"No matching records","empty":"No observations yet","more":"Next page","evidence":"Upstream evidence","unavailable":"Restricted evidence","view":"View observation","verification":"Verify a local file","verifyIntro":"Place the file and SHA256SUMS in the same directory. Check that the paths refer to files you intended to verify.","safeExcluded":"Files excluded from SHA256SUMS because their paths are unsafe","copy":"Copy","copied":"Copied","inventory":"File inventory","actual":"Results for","accepted":"Reference manifest","conflicting":"Conflicting observations","invalidatedManifest":"Invalidated manifest","conflictManifest":"Conflicting manifest","back":"Archive","bad":"Enter a repository ID, a repository prefix, or a full SHA-256.","limits":"Trust and limits","method":"How observations work","backup":"Independent copies","trust":"A matching SHA-256 confirms byte-for-byte identity with the file represented by a trusted record. A mismatch means the bytes differ. Model safety and publisher identity require separate evidence.","how":"The collector resolves a branch or tag to a full commit ID and records metadata for that commit. File digests come from the upstream LFS API. Observation times are the collector’s clock. Public API responses may be downloaded when approved for redistribution.","mirrors":"Export the public archive, audit content addresses, and rebuild the search index using the project CLI. This lets third parties retain a copy independently of this site. The archive operator and the upstream API are both within the trust boundary.","correction":"The archive retains earlier manifests when upstream access changes. Conflicts preserve both records for inspection. If an observation needs a correction or takedown, report the event ID to the archive operator.","results":{"published":"Upstream metadata archived","unchanged":"Metadata unchanged","conflict":"Conflicting observation","correction":"Correction","invalidated":"Invalidation","incomplete":"Incomplete inventory","quarantined":"Metadata quarantined","not_found_observed":"Upstream not found (observed)","access_restricted":"Access restricted / unknown","temporary_failure":"Temporary upstream failure","complete":"Complete","partial":"Partial","none":"None","upstream_lfs_metadata":"Upstream LFS metadata","curated":"Curated","unknown":"Unknown","derivative":"Derivative"}},"ja":{"title":"モデル検証アーカイブ","heading":"モデルファイルの SHA-256","intro":"Hugging Face の公開リポジトリから記録したチェックサムを検索できます。手元のファイルの SHA-256 を、特定のコミットの記録と照合してください。","search":"検索","query":"リポジトリ ID または SHA-256","searchExample":"入力例","index":"収録リポジトリ","latest":"最終収集","about":"このアーカイブについて","csv":"SHA256SUMS","publisher":"公開者の分類","upstream":"Hugging Face で見る","attempt":"最新の収集試行","success":"最新の収集成功","revisions":"コミット履歴","revision":"コミット","manifests":"マニフェスト","history":"観測履歴","file":"ファイル","size":"サイズ（バイト）","coverage":"SHA-256 の取得範囲","manifest":"マニフェスト","archive":"JSON を取得","source":"ハッシュの出典","unknown":"不明","noMatch":"該当する記録がありません","empty":"観測記録はまだありません","more":"次のページ","evidence":"上流 API の原本","unavailable":"原本は非公開","view":"観測を見る","verification":"手元のファイルを照合","verifyIntro":"ファイルと SHA256SUMS を同じディレクトリに置き、記載されたパスが確認対象を指すことを確かめてください。","safeExcluded":"パスの安全性を理由に SHA256SUMS から除外したファイル数","copy":"コピー","copied":"コピー済み","inventory":"ファイル一覧","actual":"検索結果","accepted":"照合用マニフェスト","conflicting":"観測記録に競合があります","invalidatedManifest":"無効化されたマニフェスト","conflictManifest":"競合マニフェスト","back":"アーカイブ","bad":"リポジトリ ID、先頭部分、または完全な SHA-256 を入力してください。","limits":"信頼の範囲","method":"観測の仕組み","backup":"独立したコピー","trust":"信頼できる記録と SHA-256 が一致すれば、記録対象とバイト単位で同一と確認できます。不一致は内容の違いを示します。モデルの安全性や公開者の本人性には別の証拠が必要です。","how":"ブランチやタグを完全なコミット ID に解決し、そのコミットのメタデータを記録します。ファイルのハッシュは上流の LFS API の値です。観測日時には収集側の時計を使い、再配布を確認した原本を公開します。","mirrors":"プロジェクトの CLI で公開データの書き出し、ハッシュによる監査、検索インデックスの復元ができます。第三者はサイトから独立してコピーを保存できます。運営者と上流 API の両方が信頼の範囲に含まれます。","correction":"上流のアクセス状態が変わっても以前の記録を保存し、競合時は両方の記録を提示します。訂正や取り下げの連絡には観測 ID を添えてください。","results":{"published":"上流のメタデータを保存済み","unchanged":"メタデータの変更なし","conflict":"記録が競合","correction":"訂正","invalidated":"記録を無効化","incomplete":"ファイル一覧が不完全","quarantined":"メタデータを保留","not_found_observed":"上流で 404 を観測","access_restricted":"アクセス制限または不明","temporary_failure":"上流で一時的なエラー","complete":"全件","partial":"一部","none":"未取得","upstream_lfs_metadata":"上流の LFS メタデータ","curated":"収集対象として選定","unknown":"不明","derivative":"派生"}}}[lang];
  const ja = lang === 'ja';
  const controls = new RegExp("\\p{Bidi_Control}", 'gu');
  const showPath = (path) => path.replace(controls, (character) =>
    '[U+' + character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + ']');
  const params = new URL(location.href).searchParams;
  const repo = view ? params.get('repo') ?? '' : page.recordRepo;
  const rev = params.get('rev');
  const revisionPattern = new RegExp("^[a-f0-9]{40}$");
  const repoPattern = new RegExp("^[A-Za-z0-9][A-Za-z0-9._-]{0,95}\\/[A-Za-z0-9][A-Za-z0-9._-]{0,95}$");
  const recordUrl = (revision) => view.dataset.page + '?' + new URLSearchParams({ repo, ...(revision ? { rev: revision } : {}) });
  const add = (parent, tag, value, className) => {
    const item = document.createElement(tag);
    if (value !== undefined) item.textContent = value;
    if (className) item.className = className;
    parent.append(item);
    return item;
  };
  const link = (parent, url, value, className) => {
    const item = add(parent, 'a', value, className);
    item.href = url;
    return item;
  };
  const section = (parent, label) => {
    const item = add(parent, 'section');
    add(item, 'h2', label);
    return item;
  };
  const copy = (parent, value) => {
    const group = add(parent, 'span', undefined, 'copygroup');
    add(group, 'code', value);
    const button = add(group, 'button', t.copy, 'copy');
    button.type = 'button';
    Object.assign(button.dataset, { copy: value, copied: t.copied });
  };
  const time = (value) => value ? value.replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : t.unknown;
  const sumsLabel = ja ? 'SHA256SUMS を保存' : 'Download SHA256SUMS';
  const downloadError = ja ? 'ファイルを取得できませんでした。もう一度お試しください。'
    : 'Could not download the file. Try again.';

  document.addEventListener('click', async (event) => {
    const anchor = event.target.closest('a[data-record-path]');
    if (!anchor) return;
    event.preventDefault();
    const feedback = document.querySelector('[data-record-download-status]');
    feedback.textContent = '';
    try {
      const path = anchor.dataset.recordPath;
      const bytes = await archivePacks.read(repo, path);
      const url = URL.createObjectURL(new Blob([bytes], { type: path.endsWith('.json') ? 'application/json' : 'application/octet-stream' }));
      const file = document.createElement('a');
      file.href = url;
      file.download = path.split('/').at(-1);
      document.body.append(file);
      file.click();
      file.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
    } catch {
      feedback.textContent = downloadError;
    }
  });

  if (!view) return;
  function download(record, parent, path, label, className = 'action') {
    const direct = record.direct.has(path);
    const anchor = link(parent, direct ? page.recordRoot + path : location.href, label, className);
    if (direct) anchor.download = '';
    else anchor.dataset.recordPath = path;
    return anchor;
  }
  function showHistory(record, rows) {
    const list = add(section(view, t.history), 'ul', undefined, 'rows linked-rows');
    for (const [path, result, observedAt] of rows.toReversed()) {
      const item = download(record, add(list, 'li'), path, t.results[result] ?? result, 'row-link');
      add(item, 'span', time(observedAt), 'secondary');
    }
  }
  function inventory(record, parent, path, summary) {
    const details = add(parent, 'details', undefined, 'file-details');
    details.dataset.fileInventory = '';
    details.dataset.recordCoverage = '';
    add(details, 'summary', summary, 'disclosure');
    download(record, add(details, 'p'), path, t.archive);
    add(details, 'div').setAttribute('role', 'status');
  }
  function showRepo(record) {
    add(view, 'h1', repo);
    link(view, "https://huggingface.co" + '/' + repo, t.upstream + ' ↗', 'action');
    const facts = add(view, 'dl', undefined, 'facts');
    for (const [label, row] of [
      [t.attempt, record.history.findLast((row) => !row[5])],
      [t.success, record.history.findLast(([, result]) => result === 'published' || result === 'unchanged')],
    ]) {
      const fact = add(facts, 'div');
      add(fact, 'dt', label);
      add(fact, 'dd', time(row?.[2]));
    }
    const commits = section(view, t.revisions);
    const revisions = [...new Set(record.history.map((row) => row[3]).filter(Boolean))].reverse();
    if (revisions.length) {
      const list = add(commits, 'ul', undefined, 'rows linked-rows');
      for (const revision of revisions) link(add(list, 'li'), recordUrl(revision), revision, 'row-link');
    } else add(commits, 'p', t.empty);
    showHistory(record, record.history);
  }
  async function showRevision(record) {
    const digests = record.revisions[rev];
    const rows = record.history.filter((row) => row[3] === rev);
    const accepted = new Set(rows.filter((row) => row[1] === 'published').map((row) => row[4]));
    const invalidated = new Set(rows.filter((row) => row[1] === 'invalidated').map((row) => row[5]));
    const reference = digests.find((digest) => accepted.has(digest));
    add(view, 'h1', t.revision);
    copy(view, rev);
    if (digests.length > 1) add(view, 'p', t.conflicting, 'notice');
    const base = 'data/gguf/' + reference + '/';
    const indexPath = base + 'index.json';
    const sums = 'data/checksums/' + reference + '/SHA256SUMS';
    const active = reference && !invalidated.has(reference);
    const hasVariants = active && archivePacks.has(record, indexPath);
    if (hasVariants) {
      const index = JSON.parse(archivePacks.decoder.decode(await archivePacks.read(repo, indexPath)));
      const variants = section(view, ja ? 'GGUF の量子化別 SHA-256' : 'SHA-256 by GGUF quantization');
      const list = add(variants, 'ul', undefined, 'rows gguf-variants');
      for (const entry of index.variants) {
        const item = add(list, 'li');
        const head = add(item, 'div', undefined, 'variant-head');
        const name = add(head, 'div');
        add(add(name, 'h3'), 'code', (entry.quantization ? entry.quantization + ' · ' : '') + showPath(entry.stem));
        const counts = (ja ? 'ファイル ' : 'Files ') + entry.file_count + ' / ' + entry.expected_files;
        add(name, 'p', counts + (entry.inventory_status === 'incomplete' ? ' · ' + t.results.incomplete : ''));
        const links = add(head, 'div', undefined, 'downloads');
        const variant = base + entry.manifest_sha256 + '/';
        if (entry.checksums_available) download(record, links, variant + 'SHA256SUMS', sumsLabel, 'action primary');
        else add(links, 'span', 'SHA256SUMS · ' + t.unknown);
        download(record, links, variant + 'manifest.json', t.archive);
        inventory(record, item, variant + 'manifest.json', ja ? 'ファイル別 SHA-256' : 'File hashes');
      }
      download(record, add(variants, 'p'), indexPath, ja ? '量子化一覧 (JSON) を保存' : 'Download variant index (JSON)');
    }
    const manifests = section(view, t.manifests);
    const list = add(manifests, 'ul', undefined, 'rows');
    const manifestPath = (digest) => 'data/manifests/' + digest + '.json';
    for (const digest of digests) {
      const item = add(list, 'li');
      const status = invalidated.has(digest) ? t.invalidatedManifest : accepted.has(digest) ? t.accepted : t.conflictManifest;
      const label = add(item, 'div', status);
      add(label, 'br');
      add(label, 'code', digest);
      download(record, item, manifestPath(digest), t.archive);
    }
    if (active && archivePacks.has(record, sums)) {
      download(record, add(manifests, 'p', undefined, 'downloads'), sums, sumsLabel, hasVariants ? 'action' : 'action primary');
    }
    if (reference) inventory(record, manifests, manifestPath(reference), t.inventory);
    if (active && archivePacks.has(record, sums)) {
      const instructions = section(view, t.verification);
      add(instructions, 'p', hasVariants ? (ja
        ? '対象の量子化の SHA256SUMS を取得し、記載どおりのパスにファイルを置いて照合してください。'
        : 'Download SHA256SUMS for your quantization and verify the files at the listed paths.') : t.verifyIntro);
      const commands = add(instructions, 'div', undefined, 'commands');
      copy(add(commands, 'p', 'Linux '), 'sha256sum -c SHA256SUMS');
      copy(add(commands, 'p', 'macOS '), 'shasum -a 256 -c SHA256SUMS');
    }
    showHistory(record, rows);
  }
  void (async () => {
    const status = view.querySelector('[role="status"]');
    try {
      const valid = repoPattern.test(repo) && (rev === null || revisionPattern.test(rev));
      const record = valid ? await archivePacks.open(repo) : null;
      if (!record || (rev !== null && !Object.hasOwn(record.revisions, rev))) {
        status.textContent = t.noMatch;
        return;
      }
      const alternate = document.querySelector('[data-record-language]');
      alternate.href += '?' + new URLSearchParams({ repo, ...(rev ? { rev } : {}) });
      document.title = (rev ? repo + ' · ' + rev : repo) + ' · ' + t.title;
      const crumb = add(view, 'p', undefined, 'crumb');
      link(crumb, rev ? recordUrl(null) : view.dataset.home, '← ' + (rev ? repo : t.back));
      if (rev) await showRevision(record);
      else showRepo(record);
      status.remove();
    } catch {
      status.textContent = ja ? '記録を読み込めませんでした。' : 'Could not load the record.';
    }
  })();
})();


(() => {
  const strings = {"en":{"headers":["File","Size (bytes)","SHA-256","Digest source"],"coverage":"SHA-256 coverage","excluded":"Files excluded from SHA256SUMS because their paths are unsafe","results":{"published":"Upstream metadata archived","unchanged":"Metadata unchanged","conflict":"Conflicting observation","correction":"Correction","invalidated":"Invalidation","incomplete":"Incomplete inventory","quarantined":"Metadata quarantined","not_found_observed":"Upstream not found (observed)","access_restricted":"Access restricted / unknown","temporary_failure":"Temporary upstream failure","complete":"Complete","partial":"Partial","none":"None","upstream_lfs_metadata":"Upstream LFS metadata","curated":"Curated","unknown":"Unknown","derivative":"Derivative"},"unknown":"Unavailable","copy":"Copy","copied":"Copied","source":"Upstream LFS metadata","loading":"Loading file inventory","failed":"Could not verify the file inventory. Close and reopen to retry."},"ja":{"headers":["ファイル","サイズ（バイト）","SHA-256","ハッシュの出典"],"coverage":"SHA-256 の取得範囲","excluded":"パスの安全性を理由に SHA256SUMS から除外したファイル数","results":{"published":"上流のメタデータを保存済み","unchanged":"メタデータの変更なし","conflict":"記録が競合","correction":"訂正","invalidated":"記録を無効化","incomplete":"ファイル一覧が不完全","quarantined":"メタデータを保留","not_found_observed":"上流で 404 を観測","access_restricted":"アクセス制限または不明","temporary_failure":"上流で一時的なエラー","complete":"全件","partial":"一部","none":"未取得","upstream_lfs_metadata":"上流の LFS メタデータ","curated":"収集対象として選定","unknown":"不明","derivative":"派生"},"unknown":"不明","copy":"コピー","copied":"コピー済み","source":"上流の LFS メタデータ","loading":"ファイル一覧を読み込み中","failed":"ファイル一覧を確認できませんでした。閉じて開くと再試行できます。"}}[document.documentElement.lang];
  if (!strings) return;
  const controls = new RegExp("\\p{Bidi_Control}", 'gu');
  const unsafeCharacter = new RegExp("[\\u0000-\\u001f\\u007f\\\\:]", 'u');
  const manifestPath = new RegExp("\\/data\\/(?:manifests\\/([a-f0-9]{64})\\.json|gguf\\/[a-f0-9]{64}\\/([a-f0-9]{64})\\/manifest\\.json)$");
  const loaded = new WeakSet();
  const selector = 'details[data-file-inventory]';

  const add = (parent, tag, text) => {
    const element = document.createElement(tag);
    if (text !== undefined) element.textContent = text;
    parent.append(element);
    return element;
  };

  function render(inventory, files) {
    const wrapper = document.createElement('div');
    wrapper.className = 'table-wrap';
    const table = add(wrapper, 'table');
    const headings = add(add(table, 'thead'), 'tr');
    for (const label of strings.headers) add(headings, 'th', label).scope = 'col';
    const entries = add(table, 'tbody');
    for (const file of files) {
      const row = add(entries, 'tr');
      const path = file.path.replace(controls, (character) =>
        '[U+' + character.codePointAt(0).toString(16).toUpperCase().padStart(4, '0') + ']');
      add(add(row, 'td'), 'code', path);
      add(row, 'td', String(file.size_bytes));
      const digest = file.digests[0]?.digest;
      const checksum = add(row, 'td', digest ? undefined : strings.unknown);
      if (digest) {
        const group = add(checksum, 'span');
        group.className = 'copygroup';
        add(group, 'code', digest);
        const button = add(group, 'button', strings.copy);
        button.className = 'copy';
        button.type = 'button';
        button.setAttribute('aria-label', strings.copy);
        button.dataset.copy = digest;
        button.dataset.copied = strings.copied;
      }
      add(row, 'td', digest ? strings.source : '—');
    }
    inventory.append(wrapper);
  }

  async function load(inventory) {
    if (!inventory.open || loaded.has(inventory) || inventory.hasAttribute('aria-busy')) return;
    const status = inventory.querySelector('[role="status"]');
    const anchor = inventory.querySelector('a[download], a[data-record-path]');
    const entry = anchor.dataset?.recordPath;
    const source = new URL(anchor.href);
    const match = manifestPath.exec(entry ? '/' + entry : source.pathname);
    inventory.setAttribute('aria-busy', 'true');
    status.textContent = strings.loading;
    try {
      if (!match || source.origin !== location.origin) throw new Error('Manifest URL');
      let bytes;
      if (entry && typeof archivePacks !== 'undefined') {
        const repo = document.body.dataset.recordRepo ?? new URL(location.href).searchParams.get('repo');
        bytes = await archivePacks.read(repo, entry);
      } else {
        if (source.search || source.hash) throw new Error('Manifest URL');
        const response = await fetch(source, { redirect: 'error', signal: AbortSignal.timeout(10000) });
        if (!response.ok || Number(response.headers.get('Content-Length')) > 900000) throw new Error('Manifest response');
        bytes = await response.arrayBuffer();
      }
      if (bytes.byteLength > 900000) throw new Error('Manifest size');
      const digest = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', bytes)),
        (byte) => byte.toString(16).padStart(2, '0')).join('');
      if (digest !== (match[1] ?? match[2])) throw new Error('Manifest digest');
      const { files, coverage_status } = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      if (!Array.isArray(files) || files.length > 2000) throw new Error('Manifest inventory');
      if (inventory.hasAttribute('data-record-coverage')) {
        const known = files.filter((file) => file.digests.length);
        const unsafe = known.filter(({ path }) => unsafeCharacter.test(path) ||
          path.split('/').some((part) => part === '' || part === '..' || part === '.')).length;
        add(inventory, 'p', strings.coverage + ' ' + strings.results[coverage_status] + ' · ' + known.length + ' / ' + files.length);
        if (unsafe) add(inventory, 'p', strings.excluded + ' ' + unsafe);
      }
      render(inventory, files);
      loaded.add(inventory);
      status.textContent = '';
    } catch {
      status.textContent = strings.failed;
    } finally {
      inventory.removeAttribute('aria-busy');
    }
  }

  document.addEventListener('toggle', (event) => {
    if (event.target.matches(selector)) void load(event.target);
  }, true);
  for (const inventory of document.querySelectorAll(selector + '[open]')) void load(inventory);
})();
