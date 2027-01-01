# Documentation search

From `proxy/www`, rebuild the static corpus with Python 3 and the ranking
engine with Zeus 1.3+ and clang. The site serves the generated files directly.

```sh
python3 search/sections.py
zeus build search/search.zs --wasm -o public/js/zeus/search.js
node test/docs_search_test.js
```

`search.zs` is copied from `lang/www/search/search.zs` (the portable Zeus
ranker). `public/js/docs-search.js` adapts it for Soli Proxy's `/docs/*` and
`/changelog` pages, with a JavaScript exact/prefix fallback if WebAssembly is
blocked or fails to load.

Ship `public/js/zeus/search.js` and `public/js/zeus/search.wasm` together. The
loader preserves the JS query string (`?v=...` from `public_path`) when
fetching `search.wasm`.

`node test/docs_search_test.js` runs with Node's built-in test runner (no npm
dependencies required) and verifies:

- the Zeus Wasm `rank` function (prefix, single-edit typos, BM25-like scoring)
- curated `search-index.json` entries (all URLs and `#anchor` fragments exist
  in the view templates)
- full-text section search from `search-sections.json.gz`, both with and
  without WebAssembly
- `connect()` loading the gzipped corpus and tolerating a missing Wasm module
