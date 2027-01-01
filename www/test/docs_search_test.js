'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const { pathToFileURL } = require('node:url');
const zlib = require('node:zlib');

const root = path.resolve(__dirname, '..');
const read = rel => fs.readFileSync(path.join(root, rel));

const entries = JSON.parse(read('public/js/search-index.json')).entries;
const sections = JSON.parse(zlib.gunzipSync(read('public/js/search-sections.json.gz')));

let rank, engine, search;

test.before(async () => {
  const zeusUrl = pathToFileURL(path.join(root, 'public/js/zeus/search.js')).href;
  const docsUrl = pathToFileURL(path.join(root, 'public/js/docs-search.js')).href;
  ({ rank } = await import(zeusUrl));
  engine = await import(docsUrl);
  search = engine.createSearch(entries, sections, rank);
});

function viewHtmlFor(routePath) {
  const map = {
    '/docs/getting-started': 'getting_started.html.erb',
    '/docs/apps': 'apps.html.erb',
    '/docs/configuration': 'configuration.html.erb',
    '/docs/dev-https': 'dev_https.html.slv',
    '/docs/admin-api': 'admin_api.html.erb',
    '/docs/scripting': 'scripting.html.erb',
    '/docs/security': 'security.html.erb',
    '/docs/deployment': 'deployment.html.erb',
    '/docs/benchmark': 'benchmark.html.slv',
    '/changelog': 'changelog.html.slv',
  };
  const file = map[routePath];
  assert.ok(file, `Unknown route path: ${routePath}`);
  return read(path.join('app/views/docs', file)).toString();
}

test('Zeus Wasm rank handles exact, prefix, and single-edit typo queries', () => {
  const score = query => rank('static\nmarkdown\nbenchmark', [0, 2, 4, 6], [0, 1, 1, 1, 2, 1], [1, 1, 1], query);
  const [exact] = score('static');
  const [prefix] = score('stat');
  const [typo] = score('statci');
  const [miss] = score('sttttic');
  assert.ok(exact > prefix && prefix > typo && typo > 0);
  assert.equal(miss, 0);
  assert.equal(rank('', [0], [], [], 'static').length, 0);
});

test('curated index entries point to real routes and anchors', () => {
  assert.ok(entries.length >= 40);
  const seen = new Set();
  for (const item of entries) {
    assert.ok(!seen.has(item.path), `duplicate entry path: ${item.path}`);
    seen.add(item.path);
    const [routePath, anchor] = item.path.split('#');
    const html = viewHtmlFor(routePath);
    if (anchor) {
      assert.match(html, new RegExp(`id="${anchor.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}"`),
        `missing #${anchor} in ${routePath}`);
    }
  }
});

test('docs and changelog rank titles, typos, and full-text sections with Wasm and fallback', () => {
  for (const [query, expectedPath] of [
    ['statci', '/docs/apps#static-sites'],
    ['[static]', '/docs/apps#static-sites'],
    ['[compression]', '/docs/configuration#compression'],
    ['on_response', '/docs/scripting#on-response'],
    ['bnechmark', '/docs/benchmark'],
    ['maintenace', '/docs/configuration#maintenance'],
    ['forward_auth', '/docs/configuration#forward-auth'],
  ]) {
    const hits = search(query);
    assert.ok(hits.length > 0, `no hits for ${query}`);
    assert.equal(hits[0].path, expectedPath, `query=${query} got ${hits[0].path}`);
  }
  assert.equal(search('  ').length, 0);
  const hits = search('static');
  assert.equal(hits.length, new Set(hits.map(item => item.path)).size);
  assert.ok(hits.length <= 12);

  // Full-text deep hit works with Wasm AND with JS fallback (rank = null).
  for (const find of [search, engine.createSearch(entries, sections, null)]) {
    const match = find('soli-md-0..3').find(hit => hit.path === '/docs/apps#static-sites' || hit.path === '/docs/benchmark#static-memory');
    assert.ok(match, 'expected soli-md-0..3 hit');
    const cl = find('RUSTSEC-2026-0649').find(hit => hit.path === '/changelog');
    assert.ok(cl, 'expected changelog full-text hit');
  }
});

test('connect loads the gzipped corpus and tolerates a missing Wasm module', async t => {
  t.mock.method(globalThis, 'fetch', async url => new Response(read('public/js/' + url)));
  for (const name of ['search.js', 'absent.js']) {
    const ready = Promise.withResolvers();
    const receive = engine.connect(message => {
      if (message.error) ready.reject(new Error('load failed'));
      if (message.results?.some(hit => hit.path === '/changelog')) ready.resolve(message.results);
    });
    receive({
      urls: {
        index: 'search-index.json',
        sections: 'search-sections.json.gz',
        zeus: pathToFileURL(path.join(root, 'public/js/zeus', name)).href,
      },
    });
    receive({ query: 'RUSTSEC-2026-0649' });
    const results = await ready.promise;
    assert.ok(results.some(hit => hit.path === '/changelog'));
  }
});
