/**
 * T-045 regression: `/products.json` pagination must not stop on a short page.
 *
 * Shopify applies `limit=250` before it filters out unpublished and hidden products, so a page
 * can hold fewer than 250 products while later pages still hold more. In T-040's 225-store run,
 * stopping on `products.length < 250` under-sampled 7/192 live stores and reported them complete
 * (teveo.com: 249 on page 1 of ~3,300). The walk now ends only on an empty page, a page of
 * products already seen, `maxCatalogProducts`, or the request ceiling.
 */
import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import { analyzeStore, fetchCatalogSample, MAX_CATALOG_REQUESTS } from '../src/analyzer.js';

const jsonRes = (url, value, statusCode = 200) => ({
    url,
    finalUrl: url,
    statusCode,
    headers: { 'content-type': 'application/json' },
    body: typeof value === 'string' ? value : JSON.stringify(value),
});
const htmlRes = (url, body, statusCode = 200, headers = {}) => ({
    url,
    finalUrl: url,
    statusCode,
    headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
    body,
    bodyBytes: Buffer.byteLength(body),
});
const shopifyHome = `<!doctype html><html><head><title>Store</title>
<script>var Shopify = Shopify || {};Shopify.shop = "store.myshopify.com";Shopify.currency = {"active":"USD","rate":"1.0"};</script>
<script id="web-pixels-manager-setup">({shopId: 1,webPixelsConfigList: [],isMerchantRequest: false});</script>
<link href="//cdn.shopify.com/s/files/1/base.css" rel="stylesheet"></head><body></body></html>`;

let nextId = 1;
const products = (n) =>
    Array.from({ length: n }, () => {
        const id = nextId++;
        return { id, handle: `p-${id}`, vendor: 'V', product_type: 'T', variants: [{ price: String(id % 97 + 1), available: true }] };
    });

/** A `/products.json` mock serving fixed pages by number (missing pages are empty). */
function pagedServer(pages, { meta = null } = {}) {
    const calls = [];
    const fetchFn = async (url) => {
        const u = new URL(url);
        if (u.pathname === '/') return htmlRes(url, shopifyHome, 200, { 'x-shopid': '1' });
        if (u.pathname === '/meta.json') return meta ? jsonRes(url, meta) : htmlRes(url, 'nope', 404);
        if (u.pathname !== '/products.json') return htmlRes(url, 'nope', 404);
        const limit = Number(u.searchParams.get('limit'));
        const page = Number(u.searchParams.get('page') || 1);
        calls.push(`${limit}:${page}`);
        const body = typeof pages === 'function' ? pages(page, limit) : pages[page - 1] ?? [];
        return jsonRes(url, { products: body });
    };
    return { fetchFn, calls };
}

describe('T-045 /products.json pagination past short pages', () => {
    it('249 + 248 + 0: reads past both short pages, keeps all 497, reports not truncated', async () => {
        const { fetchFn, calls } = pagedServer([products(249), products(248), []]);
        const sample = await fetchCatalogSample({ origin: 'https://s.example', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.status, 'ok');
        assert.equal(sample.productCount, 497);
        assert.equal(sample.pagesFetched, 3);
        assert.equal(sample.reachedEnd, true);
        assert.equal(sample.reachedCap, false);
        assert.deepEqual(calls, ['250:1', '250:2', '250:3']);

        // End to end, with no /meta.json to fall back on
        const store = pagedServer([products(249), products(248), []]);
        const row = await analyzeStore('short-pages.example', { fetchFn: store.fetchFn, verifyEmailMx: false, extractContacts: false });
        assert.equal(row.status, 'ok');
        assert.equal(row.productSampleCount, 497);
        assert.equal(row.catalogTruncated, false);
        assert.equal(row.catalog.catalogTruncated, false);
        assert.equal(row.catalog.pagesFetched, 3);
    });

    it('teveo.com shape: page 1 holds 249 of ~3,300; short pages hit maxCatalogProducts -> catalogTruncated', async () => {
        // Every page is short (Shopify hid 1-3 products per page) and the store goes on for 14 pages
        const pages = Array.from({ length: 14 }, (_, i) => products(247 + (i % 3)));
        const sample = await fetchCatalogSample({ origin: 'https://teveo.example', fetchFn: pagedServer(pages).fetchFn, timeoutMs: 1000 });
        assert.equal(sample.productCount, 1000);
        assert.equal(sample.pagesFetched, 5, '4 short pages hold 744; page 5 tops the sample up to 1,000');
        assert.equal(sample.reachedEnd, false);
        assert.equal(sample.reachedCap, true);

        const store = pagedServer(pages, { meta: { currency: 'EUR', published_products_count: 3300, myshopify_domain: 't.myshopify.com' } });
        const row = await analyzeStore('teveo.example', { fetchFn: store.fetchFn, verifyEmailMx: false, extractContacts: false });
        assert.equal(row.productSampleCount, 1000);
        assert.equal(row.catalogTruncated, true);
        assert.deepEqual(store.calls, ['250:1', '250:2', '250:3', '250:4', '250:5']);

        // A smaller cap, same store
        const capped = await fetchCatalogSample({ origin: 'https://teveo.example', fetchFn: pagedServer(pages).fetchFn, timeoutMs: 1000, maxProducts: 300 });
        assert.equal(capped.productCount, 300);
        assert.equal(capped.pagesFetched, 2);
        assert.equal(capped.reachedCap, true);
    });

    it('a store that repeats its last page past the end stops cleanly and counts no product twice', async () => {
        const p1 = products(250);
        const p2 = products(120);
        const { fetchFn, calls } = pagedServer((page) => (page === 1 ? p1 : p2));
        const sample = await fetchCatalogSample({ origin: 'https://r.example', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.productCount, 370);
        assert.equal(sample.reachedEnd, true);
        assert.deepEqual(calls, ['250:1', '250:2', '250:3']);
    });

    it('a store that wraps back to page 1 stops on the first fully repeated page', async () => {
        const p1 = products(249);
        const p2 = products(10);
        const { fetchFn, calls } = pagedServer((page) => (page % 2 === 1 ? p1 : p2));
        const sample = await fetchCatalogSample({ origin: 'https://w.example', fetchFn, timeoutMs: 1000, maxProducts: 5000 });
        assert.equal(sample.productCount, 259);
        assert.equal(sample.reachedEnd, true);
        assert.equal(calls.length, 3);
    });

    it('a partly repeated page keeps only its new products and the walk goes on', async () => {
        const p1 = products(249);
        const p2 = [...p1.slice(200), ...products(100)];
        const { fetchFn } = pagedServer([p1, p2, []]);
        const sample = await fetchCatalogSample({ origin: 'https://o.example', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.productCount, 349);
        assert.equal(sample.reachedEnd, true);
    });

    it('products without ids or handles are still recognised when a page repeats', async () => {
        const anon = [{ vendor: 'A', variants: [{ price: '5.00' }] }, { vendor: 'B', variants: [{ price: '7.00' }] }];
        const { fetchFn, calls } = pagedServer(() => anon);
        const sample = await fetchCatalogSample({ origin: 'https://a.example', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.productCount, 2);
        assert.equal(sample.reachedEnd, true);
        assert.equal(calls.length, 2);
    });

    it('a store that never ends and never repeats stops at the request ceiling, reported truncated', async () => {
        const { fetchFn, calls } = pagedServer(() => products(10));
        const sample = await fetchCatalogSample({ origin: 'https://n.example', fetchFn, timeoutMs: 1000, maxProducts: 5000 });
        assert.equal(calls.length, MAX_CATALOG_REQUESTS);
        assert.equal(sample.productCount, 10 * MAX_CATALOG_REQUESTS);
        assert.equal(sample.reachedEnd, false);
        assert.equal(sample.reachedCap, false);

        const store = pagedServer(() => products(10));
        const row = await analyzeStore('endless.example', { fetchFn: store.fetchFn, verifyEmailMx: false, extractContacts: false, maxCatalogProducts: 5000 });
        assert.equal(row.catalogTruncated, true);
    });

    it('page numbers follow the server offset across the 250 -> 50 fallback, not the products kept', async () => {
        // Page 1 at 250 is too large; at 50 per page every page is short (Shopify hid some)
        const calls = [];
        const all = products(400);
        const fetchFn = async (url, opts) => {
            const u = new URL(url);
            const limit = Number(u.searchParams.get('limit'));
            const page = Number(u.searchParams.get('page') || 1);
            calls.push(`${limit}:${page}`);
            if (limit === 250) {
                const err = new Error('too large');
                err.code = 'BODY_TOO_LARGE';
                throw err;
            }
            assert.ok(opts.maxBodyBytes > 0);
            // Every 5th product is hidden after the limit is applied
            return jsonRes(url, { products: all.slice((page - 1) * limit, page * limit).filter((p) => p.id % 5 !== 0) });
        };
        const sample = await fetchCatalogSample({ origin: 'https://f.example', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.productCount, 320);
        assert.equal(sample.reachedEnd, true);
        assert.deepEqual(calls, ['250:1', '50:1', '50:2', '50:3', '50:4', '50:5', '50:6', '50:7', '50:8', '50:9']);
    });
});
