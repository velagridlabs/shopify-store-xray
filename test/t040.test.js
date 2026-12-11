import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import zlib from 'node:zlib';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
    CATALOG_PAGE_SIZE,
    DEFAULT_MAX_CATALOG_PRODUCTS,
    MAX_CATALOG_PAGE_BYTES,
    MAX_DOM_HTML_CHARS,
    MAX_HOMEPAGE_BYTES,
    analyzeStore,
    boundDomInput,
    detectStorefrontGate,
    extractHomepageFields,
    fetchCatalogSample,
    stripHeavyMarkup,
} from '../src/analyzer.js';
import { detectTechnologies, extractShopifyMetadata } from '../src/signatures.js';
import { extractInlinePixelIds, extractWebPixels, parseWebPixelsConfigList } from '../src/web_pixels.js';
import { MAX_BODY_BYTES, SSRFError, executePinnedRequest } from '../src/ssrf.js';
import { CHARGE_EVENT_NAME, STATE_KEY, executeRun, runBilledPipeline, storeKey } from '../src/main.js';
import { chargeIdempotencyKey } from '../src/run_state.js';
import { buildBigHomepage } from '../scripts/stress_memory.mjs';

/**
 * T-040: data quality fixes from the 2026-12-09 field benchmark (fix #8). Fixtures in
 * test/fixtures/t040 are cut from homepages and catalogs saved during that benchmark:
 * - webpixels_*.txt: the verbatim `webPixelsConfigList` of four live Shopify stores;
 * - products_*.json: their `/products.json` snapshots (descriptions removed, prices kept);
 * - password_* / closed_*: a password page, the tail of an "Opening soon" password page and
 *   Shopify's 402 "Store unavailable" page, all three billed in the benchmark or nearly so.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const FIX = (name) => fs.readFileSync(path.join(ROOT, 'test/fixtures/t040', name), 'utf8');
const quiet = { info() {}, warning() {}, error() {}, debug() {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hang = () => new Promise(() => {});

/** A Shopify homepage that loads its pixels only through the web-pixels manager. */
const shopifyPage = (pixelList, { currency = '"active":"USD","rate":"1.0"', footer = '' } = {}) => `<!doctype html>
<html lang="en"><head><title>Store</title>
<script>var Shopify = Shopify || {};Shopify.shop = "store.myshopify.com";Shopify.currency = {${currency}};Shopify.theme = {"name":"Dawn","id":1};</script>
<script id="web-pixels-manager-setup">(function e(e,d,r,n,o){})({shopId: 1,storefrontBaseUrl: "https://store.example",${pixelList.trim()},isMerchantRequest: false});</script>
<link href="//cdn.shopify.com/s/files/1/base.css" rel="stylesheet"></head>
<body><main><a href="/products/a">A</a></main>${footer}</body></html>`;

const htmlRes = (url, body, statusCode = 200, headers = {}) => ({
    url,
    finalUrl: url,
    statusCode,
    headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
    body,
    bodyBytes: Buffer.byteLength(body),
});
const jsonRes = (url, value, statusCode = 200) => ({
    url,
    finalUrl: url,
    statusCode,
    headers: { 'content-type': 'application/json' },
    body: typeof value === 'string' ? value : JSON.stringify(value),
});

describe('T-040 webPixelsConfigList pixels (benchmark: Meta 4/73, TikTok 2/27, GA4 4/60, Google Ads 4/49)', () => {
    it('reads Meta, TikTok, GA4 and Google Ads from a real list (dreamdrive.co.za), with their IDs', () => {
        const tech = detectTechnologies(shopifyPage(FIX('webpixels_dreamdrive.co.za.txt')), { 'x-shopid': '1' });
        assert.equal(tech.platform, 'Shopify');
        for (const name of ['Meta Pixel', 'TikTok Pixel', 'Google Analytics 4', 'Google Ads']) {
            assert.ok(tech.pixels.includes(name), `${name} detected`);
            assert.ok(tech.apps.includes(name), `${name} counted in apps`);
            assert.ok(tech.appsByCategory.pixels_attribution.includes(name));
        }
        assert.deepEqual(tech.pixelIds['Meta Pixel'], ['776352474580264']);
        assert.deepEqual(tech.pixelIds['TikTok Pixel'], ['D6AOG4RC77U7RJ269HKG']);
        assert.deepEqual(tech.pixelIds['Google Analytics 4'], ['G-SZSRSN3XJ2']);
        assert.deepEqual(tech.pixelIds['Google Ads'], ['AW-16459899456']);
        assert.equal(tech.webPixelsConfigFound, true);
        assert.equal(tech.appCount, tech.apps.length);
        assert.equal(new Set(tech.apps).size, tech.apps.length, 'no duplicate app names');
    });

    it('reads mokobara.com (Meta + GA4 + Ads, no TikTok) and loadeddice.uk (adds Microsoft UET)', () => {
        const moko = extractWebPixels(shopifyPage(FIX('webpixels_mokobara.com.txt')));
        assert.deepEqual(moko.pixelIds, {
            'Meta Pixel': ['1284843575057243'],
            'Google Analytics 4': ['G-V228WWBZ6B'],
            'Google Ads': ['AW-682701744'],
        });
        const dice = extractWebPixels(shopifyPage(FIX('webpixels_loadeddice.uk.txt')));
        assert.deepEqual(dice.pixelIds['Microsoft UET'], ['343284931']);
        assert.deepEqual(dice.pixelIds['Meta Pixel'], ['749990724131913']);
        assert.deepEqual(dice.pixelIds['Google Analytics 4'], ['G-9V3B1BBBJW']);
        assert.deepEqual(dice.pixelIds['Google Ads'], ['AW-11170247438']);
    });

    it('stays precise: a GT- combined Google tag is not reported as GA4 or Google Ads (dandysworld.gg)', () => {
        const res = extractWebPixels(shopifyPage(FIX('webpixels_dandysworld.gg.txt')));
        assert.equal(res.entryCount, 9);
        assert.deepEqual(res.pixelIds, { 'TikTok Pixel': ['D7SC713C77U44117RK3G'] });
    });

    it('accepts the quoted-key and assignment forms and ignores malformed or absent lists', () => {
        const list = '[{"id":"1","type":"APP","apiClientId":2329312,"configuration":"{\\"pixel_id\\":\\"123456789012\\",\\"pixel_type\\":\\"facebook_pixel\\"}"}]';
        assert.deepEqual(extractWebPixels(`<script>{"webPixelsConfigList":${list}}</script>`).pixelIds, { 'Meta Pixel': ['123456789012'] });
        assert.deepEqual(extractWebPixels(`<script>window.webPixelsConfigList = ${list};</script>`).pixelIds, { 'Meta Pixel': ['123456789012'] });
        assert.deepEqual(extractWebPixels('<script>webPixelsConfigList: [{"id":</script>'), { found: false, entryCount: 0, pixelIds: {} });
        assert.equal(parseWebPixelsConfigList('<p>no list here</p>'), null);
        assert.equal(parseWebPixelsConfigList('webPixelsConfigList is documented here'), null);
        // A configuration that is not JSON never throws
        const bad = '[{"id":"2","apiClientId":4383523,"configuration":"{not json"}]';
        assert.deepEqual(extractWebPixels(`webPixelsConfigList: ${bad}`).pixelIds, { 'TikTok Pixel': [] });
    });

    it('extracts pixel IDs from classic inline snippets too', () => {
        const html = `<script>fbq('init', '1234567890123');ttq.load('CABCDEFGHIJ1234567KL');</script>
            <script async src="https://www.googletagmanager.com/gtag/js?id=G-ABC123XYZ9"></script>
            <script>gtag('config', 'AW-987654321');</script>`;
        assert.deepEqual(extractInlinePixelIds(html), {
            'Meta Pixel': ['1234567890123'],
            'TikTok Pixel': ['CABCDEFGHIJ1234567KL'],
            'Google Analytics 4': ['G-ABC123XYZ9'],
            'Google Ads': ['AW-987654321'],
        });
        // Without a Google loader a bare "G-..." string is not a GA4 pixel
        assert.deepEqual(extractInlinePixelIds('<a data-sku="G-ABC123XYZ9">x</a>'), {});
        const tech = detectTechnologies(html);
        assert.deepEqual(tech.pixelIds['Meta Pixel'], ['1234567890123']);
        assert.ok(tech.pixels.includes('Google Ads'));
    });

    it('reads the list from the raw HTML before stripHeavyMarkup removes its <script>', () => {
        const html = shopifyPage(FIX('webpixels_dreamdrive.co.za.txt'), { footer: '<footer><a href="mailto:hi@store.example">hi</a></footer>' });
        assert.equal(stripHeavyMarkup(html).includes('webPixelsConfigList'), false, 'the DOM input carries no scripts');
        const fields = extractHomepageFields(html, { finalUrl: 'https://store.example/', headers: {} }, 'store.example');
        assert.ok(fields.tech.pixels.includes('Meta Pixel'));
        assert.ok(fields.tech.pixels.includes('TikTok Pixel'));
        assert.deepEqual(fields.emails.map((e) => e.email), ['hi@store.example']);
    });

    it('stays linear on hostile input', () => {
        const within = (label, fn, ms = 1500) => {
            const t0 = performance.now();
            fn();
            const took = performance.now() - t0;
            assert.ok(took < ms, `${label} took ${took.toFixed(0)} ms`);
        };
        within('unclosed nested arrays', () => extractWebPixels(`webPixelsConfigList: ${'['.repeat(2_000_000)}`));
        within('many list keys', () => extractWebPixels('webPixelsConfigList: [x'.repeat(200_000)));
        within('unterminated string', () => extractWebPixels(`webPixelsConfigList: ["${'\\"'.repeat(1_000_000)}`));
        within('fbq init spam', () => extractInlinePixelIds(`${"fbq('init', '".repeat(300_000)}`));
        within('G- spam', () => extractInlinePixelIds(`gtag('config','x') ${'"G-'.repeat(1_000_000)}`));
        within('deep config JSON', () => extractWebPixels(`webPixelsConfigList: [{"configuration":${JSON.stringify(`${'{"a":'.repeat(5000)}1${'}'.repeat(5000)}`)}}]`));
    });
});

describe('T-040 homepage cap >= 6 MiB with bounded memory (benchmark: 9/155 lost to BODY_TOO_LARGE)', () => {
    it('raises the homepage cap to 8 MiB while other fetches keep smaller caps', () => {
        assert.ok(MAX_HOMEPAGE_BYTES >= 6 * 1024 * 1024);
        assert.equal(MAX_HOMEPAGE_BYTES, 8 * 1024 * 1024);
        assert.equal(MAX_BODY_BYTES, 2 * 1024 * 1024, 'default (sitemaps, meta.json) unchanged');
        assert.equal(MAX_CATALOG_PAGE_BYTES, 4 * 1024 * 1024);
    });

    it('passes the 8 MiB cap to the homepage fetch only', async () => {
        const seen = [];
        const page = shopifyPage(FIX('webpixels_mokobara.com.txt'));
        const fetchFn = async (url, opts) => {
            seen.push({ path: new URL(url).pathname, cap: opts.maxBodyBytes });
            return new URL(url).pathname === '/' ? htmlRes(url, page, 200, { 'x-shopid': '1' }) : htmlRes(url, 'nope', 404);
        };
        const row = await analyzeStore('store.example', { fetchFn, verifyEmailMx: false });
        assert.equal(row.status, 'ok');
        assert.equal(seen.find((s) => s.path === '/').cap, MAX_HOMEPAGE_BYTES);
        for (const s of seen.filter((x) => x.path !== '/' && !x.path.endsWith('.xml') && x.path !== '/meta.json')) {
            assert.ok(s.cap <= 4 * 1024 * 1024, `${s.path} cap ${s.cap}`);
        }
    });

    it('analyzes a 5.6 MiB homepage: pixels 2.9 MiB in (past the old cap) and footer contacts at the end', async () => {
        const html = buildBigHomepage(Math.round(5.6 * 1024 * 1024));
        assert.ok(Buffer.byteLength(html) > 5.5 * 1024 * 1024);
        assert.ok(html.indexOf('webPixelsConfigList') > 2 * 1024 * 1024, 'the list sits past the old 2 MiB cap');
        const fetchFn = async (url) => (new URL(url).pathname === '/' ? htmlRes(url, html, 200, { 'x-shopid': '1' }) : htmlRes(url, 'nope', 404));
        const t0 = performance.now();
        const row = await analyzeStore('big-brand.example', { fetchFn, verifyEmailMx: false, checkCatalog: false });
        const took = performance.now() - t0;
        assert.equal(row.status, 'ok');
        assert.equal(row.platform, 'Shopify');
        assert.equal(row.themeName, 'Dawn – 2026');
        for (const name of ['Meta Pixel', 'TikTok Pixel', 'Google Analytics 4', 'Google Ads']) assert.ok(row.pixels.includes(name), name);
        assert.ok(row.emails.includes('service@big-brand.example'), 'footer email found');
        assert.equal(row.socials.instagram, 'https://www.instagram.com/bigbrand');
        assert.ok(took < 10_000, `analysis took ${took.toFixed(0)} ms`);
    });

    it('bounds the DOM input to head + tail of an over-long document', () => {
        const head = '<html><head><title>T</title></head><body>';
        const middle = '<p>filler paragraph</p>'.repeat(300_000);
        const tail = '<footer><a href="mailto:end@shop.example">end</a></footer></body></html>';
        const doc = head + middle + tail;
        assert.ok(doc.length > MAX_DOM_HTML_CHARS);
        const bounded = boundDomInput(doc);
        assert.ok(bounded.length <= MAX_DOM_HTML_CHARS + 2);
        assert.ok(bounded.startsWith(head));
        assert.ok(bounded.endsWith(tail));
        assert.equal(boundDomInput('<p>small</p>'), '<p>small</p>');
        const fields = extractHomepageFields(doc, { finalUrl: 'https://shop.example/', headers: {} }, 'shop.example', false);
        assert.equal(fields.title, 'T');
        assert.deepEqual(fields.emails.map((e) => e.email), ['end@shop.example']);
    });

    describe('real download path (socket + gunzip) with the byte caps', () => {
        let server;
        let port;
        const big = zlib.gzipSync(buildBigHomepage(Math.round(5.6 * 1024 * 1024)));
        before(async () => {
            server = http.createServer((req, res) => {
                res.writeHead(200, { 'content-type': 'text/html', 'content-encoding': 'gzip' });
                res.end(big);
            });
            await new Promise((r) => server.listen(0, '127.0.0.1', r));
            port = server.address().port;
        });
        after(() => server.close());
        const get = (maxBodyBytes) => executePinnedRequest(new URL(`http://127.0.0.1:${port}/`), [{ address: '127.0.0.1', family: 4 }], {
            timeoutMs: 10_000,
            maxBodyBytes,
            headers: { 'Accept-Encoding': 'gzip' },
        });

        it('downloads a 5.6 MiB gzip homepage under the 8 MiB cap and rejects it under the old 2 MiB cap', async () => {
            const res = await get(MAX_HOMEPAGE_BYTES);
            assert.equal(res.statusCode, 200);
            assert.ok(res.bodyBytes > 5.5 * 1024 * 1024);
            await assert.rejects(get(MAX_BODY_BYTES), (err) => err instanceof SSRFError && err.code === 'BODY_TOO_LARGE');
        });
    });

    it('keeps peak RSS low with 5 stores of 5.6 MiB in flight in a 512 MB-sized heap (scripts/stress_memory.mjs)', () => {
        const out = execFileSync(process.execPath, ['--max-old-space-size=307', path.join(ROOT, 'scripts/stress_memory.mjs'), '--stores', '10', '--concurrency', '5', '--page-mib', '5.6', '--products', '500', '--json'], {
            cwd: ROOT,
            encoding: 'utf8',
            timeout: 120_000,
        });
        const summary = JSON.parse(out.trim().split('\n').pop());
        assert.equal(summary.ok, 10, JSON.stringify(summary));
        assert.ok(summary.homepageMiB >= 5.5);
        assert.equal(summary.allPixelsFound, true);
        assert.equal(summary.allFooterEmailsFound, true);
        assert.equal(summary.catalogSample, 500);
        assert.equal(summary.catalogTruncated, false);
        assert.ok(summary.peakRssMiB < 512, `peak RSS ${summary.peakRssMiB} MiB`);
    });
});

/** A mock `/products.json` endpoint serving `all` products with Shopify's limit/page semantics. */
function catalogServer(all, { tooLargeAbove = Infinity, failPages = new Map(), published = all.length } = {}) {
    const calls = [];
    const fetchFn = async (url, opts = {}) => {
        const u = new URL(url);
        if (u.pathname === '/meta.json') return jsonRes(url, { currency: 'USD', published_products_count: published, myshopify_domain: 'x.myshopify.com' });
        if (u.pathname !== '/products.json') return htmlRes(url, 'nope', 404);
        const limit = Number(u.searchParams.get('limit'));
        const page = Number(u.searchParams.get('page') || 1);
        calls.push({ limit, page, cap: opts.maxBodyBytes });
        const failure = failPages.get(`${limit}:${page}`);
        if (failure) {
            const next = failure.shift();
            if (next instanceof Error) throw next;
            if (typeof next === 'number') return jsonRes(url, '{"errors":"x"}', next);
        }
        if (limit > tooLargeAbove) throw new SSRFError('Response wire size exceeds 4194304 byte limit', 'BODY_TOO_LARGE');
        return jsonRes(url, { products: all.slice((page - 1) * limit, page * limit) });
    };
    return { fetchFn, calls };
}
const syntheticProducts = (n, price = (i) => 10 + i) =>
    Array.from({ length: n }, (_, i) => ({ id: i + 1, vendor: 'V', product_type: 'T', variants: [{ price: String(price(i)), available: true }] }));

describe('T-040 catalog pagination (benchmark: 7/33 price misses from a silent 50-product fallback)', () => {
    it('mokobara.com: 250-product pages too large -> 50 per page, all 119 products, matches the live snapshot', async () => {
        const products = JSON.parse(FIX('products_inr_mokobara.com.json'));
        const { fetchFn, calls } = catalogServer(products, { tooLargeAbove: 50 });
        const sample = await fetchCatalogSample({ origin: 'https://mokobara.com', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.status, 'ok');
        assert.equal(sample.productCount, 119);
        assert.equal(sample.reachedEnd, true);
        // T-045: a short page is not the end; the empty page 4 is
        assert.deepEqual(calls.map((c) => `${c.limit}:${c.page}`), ['250:1', '50:1', '50:2', '50:3', '50:4']);
        assert.ok(calls.every((c) => c.cap === MAX_CATALOG_PAGE_BYTES));
        const m = sample.accumulator.finish('INR');
        // Benchmark: the Actor reported [899, 5459.54, 12999] from 49-50 products; live snapshot [599, 8214.51, 33499] over 119
        assert.deepEqual([m.priceMin, m.priceAvg, m.priceMax], [599, 8214.51, 33499]);
    });

    it('maglfell.com: the first 250 products match the live snapshot; 731 published -> catalogTruncated', async () => {
        const products = JSON.parse(FIX('products_usd_maglfell.com.json'));
        const { fetchFn, calls } = catalogServer(products, { tooLargeAbove: 50, published: 731 });
        const row = await analyzeStore('maglfell.com', {
            fetchFn: async (url, opts) => (new URL(url).pathname === '/' ? htmlRes(url, shopifyPage('webPixelsConfigList: []'), 200, { 'x-shopid': '1' }) : fetchFn(url, opts)),
            verifyEmailMx: false,
            extractContacts: false,
            maxCatalogProducts: 250,
        });
        assert.equal(row.status, 'ok');
        assert.equal(row.productSampleCount, 250);
        // Benchmark: the Actor reported [12.99, 17.16, 18.99] (first 50); snapshot of 250: [1.99, 21.81, 100]
        assert.deepEqual([row.priceMin, row.priceAvg, row.priceMax], [1.99, 21.81, 100]);
        assert.equal(row.catalogTruncated, true);
        assert.equal(row.catalog.catalogTruncated, true);
        assert.equal(row.catalog.publishedProductsCount, 731);
        assert.equal(row.catalog.status, 'ok');
        assert.equal(row.catalog.pagesFetched, 5);
        assert.deepEqual(calls.map((c) => `${c.limit}:${c.page}`), ['250:1', '50:1', '50:2', '50:3', '50:4', '50:5']);
    });

    it('default cap: 4 pages of 250 (1,000 products); bigger stores are flagged truncated, smaller ones are not', async () => {
        assert.equal(CATALOG_PAGE_SIZE, 250);
        assert.equal(DEFAULT_MAX_CATALOG_PRODUCTS, 1000);
        const bigStore = catalogServer(syntheticProducts(1300));
        const big = await fetchCatalogSample({ origin: 'https://big.example', fetchFn: bigStore.fetchFn, timeoutMs: 1000 });
        assert.equal(big.productCount, 1000);
        assert.equal(big.reachedCap, true);
        assert.equal(big.reachedEnd, false);
        assert.deepEqual(bigStore.calls.map((c) => c.page), [1, 2, 3, 4]);

        const mid = catalogServer(syntheticProducts(600));
        const midSample = await fetchCatalogSample({ origin: 'https://mid.example', fetchFn: mid.fetchFn, timeoutMs: 1000 });
        assert.equal(midSample.productCount, 600);
        assert.equal(midSample.reachedEnd, true);
        assert.deepEqual(mid.calls.map((c) => c.page), [1, 2, 3, 4]);

        // Exactly 1,000 products: the last page is full, /meta.json confirms nothing is missing
        const exact = catalogServer(syntheticProducts(1000), { published: 1000 });
        const row = await analyzeStore('exact.example', {
            fetchFn: async (url, opts) => (new URL(url).pathname === '/' ? htmlRes(url, shopifyPage('webPixelsConfigList: []'), 200, { 'x-shopid': '1' }) : exact.fetchFn(url, opts)),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(row.productSampleCount, 1000);
        assert.equal(row.catalogTruncated, false);
        assert.equal(row.priceMax, 1009);
    });

    it('page URLs follow /products.json?limit=250&page=N', async () => {
        const urls = [];
        const all = syntheticProducts(260);
        await fetchCatalogSample({
            origin: 'https://s.example',
            timeoutMs: 1000,
            fetchFn: async (url) => {
                urls.push(url);
                const u = new URL(url);
                const page = Number(u.searchParams.get('page') || 1);
                return jsonRes(url, { products: all.slice((page - 1) * 250, page * 250) });
            },
        });
        assert.deepEqual(urls, [
            'https://s.example/products.json?limit=250',
            'https://s.example/products.json?limit=250&page=2',
            'https://s.example/products.json?limit=250&page=3',
        ]);
    });

    it('separates a disabled endpoint from a failed fetch, retries one transient failure, and never truncates silently', async () => {
        const disabled = await fetchCatalogSample({ origin: 'https://d.example', timeoutMs: 1000, fetchFn: async (url) => htmlRes(url, 'Not Found', 404) });
        assert.equal(disabled.status, 'disabled');
        assert.equal(disabled.errorCode, 'HTTP_404');

        const html = await fetchCatalogSample({ origin: 'https://h.example', timeoutMs: 1000, fetchFn: async (url) => htmlRes(url, '<html></html>') });
        assert.equal(html.status, 'disabled');
        assert.equal(html.errorCode, 'NOT_JSON');

        let n = 0;
        const throttled = await fetchCatalogSample({ origin: 'https://t.example', timeoutMs: 1000, retryDelayMs: 0, fetchFn: async (url) => { n += 1; return jsonRes(url, 'slow down', 429); } });
        assert.equal(throttled.status, 'failed');
        assert.equal(throttled.errorCode, 'HTTP_429');
        assert.equal(n, 2, 'one retry');

        const flaky = catalogServer(syntheticProducts(30), { failPages: new Map([['250:1', [new SSRFError('timed out', 'TIMEOUT')]]]) });
        const recovered = await fetchCatalogSample({ origin: 'https://f.example', fetchFn: flaky.fetchFn, timeoutMs: 1000, retryDelayMs: 0 });
        assert.equal(recovered.status, 'ok');
        assert.equal(recovered.productCount, 30);

        // Page 3 fails for good: the sample keeps 500 products and is reported truncated, not complete
        const broken = catalogServer(syntheticProducts(900), { failPages: new Map([['250:3', [503, 503]]]) });
        const row = await analyzeStore('broken.example', {
            fetchFn: async (url, opts) => (new URL(url).pathname === '/' ? htmlRes(url, shopifyPage('webPixelsConfigList: []'), 200, { 'x-shopid': '1' }) : broken.fetchFn(url, opts)),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(row.status, 'ok');
        assert.equal(row.productSampleCount, 500);
        assert.equal(row.catalogTruncated, true);
        assert.equal(row.catalog.errorCode, 'HTTP_503');
    });

    it('an endpoint over the byte cap at every page size is reported, not silently cut to 50', async () => {
        const { fetchFn } = catalogServer(syntheticProducts(100), { tooLargeAbove: 0 });
        const sample = await fetchCatalogSample({ origin: 'https://huge.example', fetchFn, timeoutMs: 1000 });
        assert.equal(sample.status, 'failed');
        assert.equal(sample.errorCode, 'BODY_TOO_LARGE');
        assert.equal(sample.productCount, 0);
    });
});

describe('T-040 currency labels (benchmark: converted Markets prices labelled with the base currency)', () => {
    it('reads the presentment rate from Shopify.currency', () => {
        assert.deepEqual(
            [extractShopifyMetadata('Shopify.currency = {"active":"EUR","rate":"0.93281342"};').currency, extractShopifyMetadata('Shopify.currency = {"active":"EUR","rate":"0.93281342"};').currencyRate],
            ['EUR', 0.93281342],
        );
        assert.equal(extractShopifyMetadata('Shopify.currency = {"active":"GBP","rate":"1.0"};').currencyRate, 1);
        assert.equal(extractShopifyMetadata('Shopify.currency = {"active":"GBP"};').currencyRate, null);
    });

    const storeWithCatalog = (products, { currency, base }) => async (url) => {
        const u = new URL(url);
        if (u.pathname === '/') return htmlRes(url, shopifyPage('webPixelsConfigList: []', { currency }), 200, { 'x-shopid': '1' });
        if (u.pathname === '/meta.json') return jsonRes(url, { currency: base, myshopify_domain: 's.myshopify.com', published_products_count: products.length });
        if (u.pathname === '/products.json') {
            const limit = Number(u.searchParams.get('limit'));
            const page = Number(u.searchParams.get('page') || 1);
            return jsonRes(url, { products: products.slice((page - 1) * limit, page * limit) });
        }
        return htmlRes(url, 'nope', 404);
    };

    it('dandysworld.gg (base USD) seen from an EUR market: prices are labelled EUR and flagged as converted', async () => {
        const products = JSON.parse(FIX('products_eur_dandysworld.gg.json'));
        const row = await analyzeStore('dandysworld.gg', {
            fetchFn: storeWithCatalog(products, { currency: '"active":"EUR","rate":"0.93281342"', base: 'USD' }),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(row.status, 'ok');
        assert.equal(row.productSampleCount, 85);
        assert.equal(row.catalogTruncated, false);
        // The live EUR snapshot of these products: [9.95, 32.06, 179.95]
        assert.deepEqual([row.priceMin, row.priceAvg, row.priceMax], [9.95, 32.06, 179.95]);
        assert.equal(row.priceCurrency, 'EUR');
        assert.equal(row.catalog.currency, 'EUR');
        assert.equal(row.catalog.storeCurrency, 'USD');
        assert.equal(row.catalog.currencyConverted, true);
        assert.equal(row.catalog.currencyRate, 0.93281342);
        assert.equal(row.currency, 'USD', 'top-level currency stays the shop base currency (/meta.json)');
        assert.deepEqual(row.detectedCurrencies, ['USD', 'EUR']);
    });

    it('esterella.nl (base EUR) seen from a USD market: USD prices are no longer labelled EUR', async () => {
        const row = await analyzeStore('esterella.nl', {
            fetchFn: storeWithCatalog(syntheticProducts(3), { currency: '"active":"USD","rate":"1.10908309589"', base: 'EUR' }),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(row.priceCurrency, 'USD');
        assert.equal(row.catalog.storeCurrency, 'EUR');
        assert.equal(row.catalog.currencyConverted, true);
        assert.equal(row.currency, 'EUR');
    });

    it('same currency: not converted; no Shopify.currency: falls back to the base currency', async () => {
        const same = await analyzeStore('gb.example', {
            fetchFn: storeWithCatalog(syntheticProducts(3), { currency: '"active":"GBP","rate":"1.0"', base: 'GBP' }),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(same.priceCurrency, 'GBP');
        assert.equal(same.catalog.currencyConverted, false);

        const html = '<html><head><title>S</title><link href="//cdn.shopify.com/x.css"></head><body>Shopify</body></html>';
        const noActive = await analyzeStore('na.example', {
            fetchFn: async (url, opts) => (new URL(url).pathname === '/' ? htmlRes(url, html, 200, { 'x-shopid': '1' }) : storeWithCatalog(syntheticProducts(2), { currency: '', base: 'CAD' })(url, opts)),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(noActive.priceCurrency, 'CAD');
        assert.equal(noActive.catalog.currencyConverted, false);
    });

    it('no catalog: priceCurrency stays null, the catalog status says why', async () => {
        const row = await analyzeStore('nocat.example', {
            fetchFn: async (url) => (new URL(url).pathname === '/' ? htmlRes(url, shopifyPage('webPixelsConfigList: []'), 200, { 'x-shopid': '1' }) : htmlRes(url, 'nope', 404)),
            verifyEmailMx: false,
            extractContacts: false,
        });
        assert.equal(row.status, 'ok');
        assert.equal(row.priceCurrency, null);
        assert.equal(row.catalog.status, 'disabled');
        assert.equal(row.catalogTruncated, null);
    });
});

describe('T-040 password-protected and closed stores are $0 (benchmark: 3 password pages billed)', () => {
    const password = FIX('password_bruce-test-dev.myshopify.com.html');
    const openingSoon = FIX('password_tail_shopatsc.com.html');
    const closed = FIX('closed_402_latresora.shop.html');

    it('detects Shopify password pages: /password URL, password form, template-password class', () => {
        assert.equal(detectStorefrontGate({ statusCode: 200, finalUrl: 'https://bruce-test-dev.myshopify.com/password', body: password }).status, 'password_protected');
        // The "Opening soon" page of shopatsc.com, even if the final URL were the root
        assert.equal(detectStorefrontGate({ statusCode: 200, finalUrl: 'https://shopatsc.com/', body: openingSoon }).status, 'password_protected');
        assert.equal(detectStorefrontGate({ statusCode: 200, finalUrl: 'https://x.example/', body: password }).status, 'password_protected');
        assert.equal(
            detectStorefrontGate({ statusCode: 200, finalUrl: 'https://m.example/', body: '<html><body class="x"><script>var meta = {"page":{"pageType":"password"}};</script></body></html>' }).status,
            'password_protected',
        );
    });

    it('detects closed stores: HTTP 402 "Store unavailable" and Shopify unavailable pages', () => {
        const gate = detectStorefrontGate({ statusCode: 402, finalUrl: 'https://latresora.shop/', body: closed });
        assert.equal(gate.status, 'store_closed');
        assert.equal(gate.code, 'STORE_CLOSED');
        assert.equal(detectStorefrontGate({ statusCode: 404, finalUrl: 'https://x.example/', body: closed }).status, 'store_closed');
        assert.equal(
            detectStorefrontGate({ statusCode: 200, finalUrl: 'https://x.example/', body: '<html><head><title>Opening soon</title><link href="https://cdn.shopify.com/a.css"></head><body>Soon</body></html>' }).status,
            'store_closed',
        );
    });

    it('never gates a live store, a customer login form or a non-Shopify 404', () => {
        const live = shopifyPage(FIX('webpixels_dreamdrive.co.za.txt'), {
            footer: '<form action="/account/login" method="post"><input type="password" name="customer[password]"></form><a href="/account/password">Forgot your password?</a><p>Opening soon: our new Paris store!</p>',
        });
        assert.equal(detectStorefrontGate({ statusCode: 200, finalUrl: 'https://store.example/', body: live }), null);
        assert.equal(detectStorefrontGate({ statusCode: 404, finalUrl: 'https://magento.example/', body: '<html><body>404 Not Found</body></html>' }), null);
        assert.equal(detectStorefrontGate({ statusCode: 403, finalUrl: 'https://x.example/', body: 'Forbidden' }), null);
        assert.equal(detectStorefrontGate({ statusCode: 200, finalUrl: 'https://x.example/password-reset-help', body: '<p>Help</p>' }), null);
    });

    it('a password store yields a free row with what the page tells, after a single request', async () => {
        const requests = [];
        const row = await analyzeStore('bruce-test-dev.myshopify.com', {
            fetchFn: async (url) => {
                requests.push(url);
                return htmlRes('https://bruce-test-dev.myshopify.com/password', password, 200, { 'x-shopid': '1' });
            },
            verifyEmailMx: false,
        });
        assert.equal(row.status, 'password_protected');
        assert.equal(row.errorCode, 'PASSWORD_PROTECTED');
        assert.equal(row.billable, false);
        assert.equal(row.isShopify, true);
        assert.equal(row.platform, 'Shopify');
        assert.equal(row.url, 'https://bruce-test-dev.myshopify.com/password');
        assert.equal(requests.length, 1, 'no catalog, sitemap or contact requests');

        const closedRow = await analyzeStore('latresora.shop', { fetchFn: async (url) => htmlRes(url, closed, 402, { 'x-shopid': '1' }), verifyEmailMx: false });
        assert.equal(closedRow.status, 'store_closed');
        assert.equal(closedRow.httpStatus, 402);
        assert.equal(closedRow.billable, false);
    });

    const fixtures = {
        'live.example': async (url) => (new URL(url).pathname === '/' ? htmlRes(url, shopifyPage(FIX('webpixels_mokobara.com.txt')), 200, { 'x-shopid': '1' }) : htmlRes(url, 'nope', 404)),
        'locked.example': async () => htmlRes('https://locked.example/password', password, 200, { 'x-shopid': '1' }),
        'closed.example': async (url) => htmlRes(url, closed, 402),
        'live2.example': async (url) => (new URL(url).pathname === '/' ? htmlRes(url, shopifyPage(FIX('webpixels_dreamdrive.co.za.txt')), 200, { 'x-shopid': '1' }) : htmlRes(url, 'nope', 404)),
    };
    const analyze = (domain) => analyzeStore(domain, { fetchFn: fixtures[domain], verifyEmailMx: false, extractContacts: false });

    it('the billed pipeline charges only live stores; password and closed rows are delivered free', async () => {
        const charges = [];
        const rows = [];
        const state = {};
        const result = await runBilledPipeline({
            domains: Object.keys(fixtures),
            maxConcurrency: 2,
            isPpe: true,
            state,
            getRemainingBudget: () => 100,
            analyze,
            charge: async (opts) => {
                charges.push(opts.idempotencyKey);
                return { chargedCount: 1, eventChargeLimitReached: false };
            },
            pushData: async (row) => rows.push(row),
            logger: quiet,
        });
        assert.equal(charges.length, 2);
        assert.deepEqual(rows.filter((r) => r.status === 'ok').map((r) => r.inputDomain).sort(), ['live.example', 'live2.example']);
        assert.deepEqual(rows.filter((r) => r.status !== 'ok').map((r) => r.status).sort(), ['password_protected', 'store_closed']);
        assert.equal(result.chargedEvents, 2);
        assert.equal(state.done['locked.example'], 'error');
        assert.equal(state.done['closed.example'], 'error');
    });

    it('kill + resurrect: gated stores stay free and live stores are billed exactly once (T-035 ledger)', async () => {
        const RUN_ID = 'run-t040';
        const kv = new Map();
        const dataset = [];
        const ledger = new Map();
        const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
        const domains = Object.keys(fixtures);

        const segment = ({ killAfterCharges = Infinity }) => {
            let dead = false;
            let charged = 0;
            const io = async () => {
                if (dead) return hang();
                await sleep(1);
                return dead ? hang() : undefined;
            };
            const done = executeRun({
                domains,
                maxConcurrency: 1,
                isPpe: true,
                runId: RUN_ID,
                logger: quiet,
                analyze: async (d) => {
                    await io();
                    return analyze(d);
                },
                charge: async ({ idempotencyKey, count = 1 }) => {
                    await io();
                    if (!ledger.has(idempotencyKey)) ledger.set(idempotencyKey, count);
                    charged += 1;
                    if (charged >= killAfterCharges) dead = true; // killed right after the platform billed
                    await io();
                    return { chargedCount: count, eventChargeLimitReached: false };
                },
                pushData: async (row) => {
                    await io();
                    dataset.push(clone(row));
                },
                getValue: async (key) => clone(kv.get(key)) ?? null,
                setValue: async (key, value) => {
                    await io();
                    kv.set(key, clone(value));
                },
                findDeliveredRows: async (keys) => {
                    const found = new Map();
                    for (const row of [...dataset].reverse()) {
                        const key = storeKey(row.inputDomain);
                        if (keys.has(key) && !found.has(key)) found.set(key, row.status === 'ok' ? 'ok' : 'error');
                    }
                    return found;
                },
                getRemainingBudget: () => 100,
                getChargedEventCount: () => ledger.size,
            });
            return { done, isDead: () => dead };
        };

        // Segment 1 dies right after the first live store is billed
        const first = segment({ killAfterCharges: 1 });
        while (!first.isDead()) await sleep(5);
        assert.equal(ledger.size, 1);
        // Resurrect: same key-value store and dataset, fresh process
        const summary = await segment({}).done;
        assert.equal(summary.status, 'completed');

        const keyOf = (d) => chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, storeKey(d));
        assert.equal(ledger.size, 2, 'two live stores billed');
        assert.equal(ledger.get(keyOf('live.example')), 1);
        assert.equal(ledger.get(keyOf('live2.example')), 1);
        assert.equal(ledger.has(keyOf('locked.example')), false, 'password store never billed');
        assert.equal(ledger.has(keyOf('closed.example')), false, 'closed store never billed');
        const perStore = new Map();
        for (const row of dataset) perStore.set(row.inputDomain, (perStore.get(row.inputDomain) ?? 0) + 1);
        for (const d of domains) assert.equal(perStore.get(d), 1, `exactly one row for ${d}`);
        const state = kv.get(STATE_KEY);
        assert.equal(state.charged, 2);
        assert.equal(state.segments, 2);
    });
});
