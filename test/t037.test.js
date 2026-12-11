import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import { analyzeStore, extractHomepageFields, stripHeavyMarkup } from '../src/analyzer.js';
import { SITEMAP_CHILD_CONCURRENCY, fetchSitemapVelocity, mapWithConcurrency } from '../src/sitemap.js';
import { MX_CACHE_MAX_ENTRIES, clearMxCache, mxCacheSize, verifyDomainMx } from '../src/email_mx.js';
import {
    BASELINE_MEMORY_MB,
    MAX_CONCURRENCY,
    PER_STORE_MEMORY_MB,
    heapLimitMbytes,
    memorySafeConcurrency,
    resolveConcurrency,
    runMemoryMbytes,
} from '../src/memory.js';
import { CHARGE_EVENT_NAME, runBilledPipeline } from '../src/main.js';

/**
 * T-037: default run options and bounded memory. Field benchmark 2026-12-09: default
 * 512 MB / 300 s runs crashed 4/4 times on 25-155 stores; 1024 MB timed out; 2048 MB peaked at
 * 672 MiB. Root causes: a 30 GB V8 heap limit from the base image, one full cheerio DOM (20-25x
 * the HTML) kept alive per store across all its network waits, and unbounded sitemap fan-out.
 */

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const readJson = (rel) => JSON.parse(fs.readFileSync(path.join(ROOT, rel), 'utf8'));
const quiet = { info() {}, warning() {}, error() {}, debug() {} };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

describe('T-037 stripHeavyMarkup (DOM input reduction)', () => {
    it('drops scripts, styles, inline SVG, noscript and comments but keeps JSON-LD and markup', () => {
        const html = [
            '<html><head><title>Shop</title>',
            '<script>var huge = "<a href=\\"https://www.instagram.com/fake\\">";</script>',
            '<script type="application/ld+json">{"email":"ld@shop.example"}</script>',
            "<script type='application/ld+json'>{\"sameAs\":\"https://www.tiktok.com/@shop\"}</script>",
            '<style>.a{color:red}</style><!-- <a href="mailto:hidden@shop.example">x</a> -->',
            '</head><body><a href="https://www.instagram.com/shop"><svg viewBox="0 0 1 1"><title>Instagram</title><path d="M0 0"/></svg></a>',
            '<noscript><img src="/pixel"></noscript><SCRIPT src="/x.js"></SCRIPT><p>Hi</p></body></html>',
        ].join('');
        const out = stripHeavyMarkup(html);
        assert.ok(!/var huge|color:red|<svg|<path|hidden@|<noscript|x\.js/i.test(out), out);
        assert.ok(out.includes('{"email":"ld@shop.example"}'));
        assert.ok(out.includes('"sameAs":"https://www.tiktok.com/@shop"'));
        assert.ok(out.includes('<a href="https://www.instagram.com/shop">'));
        assert.ok(out.includes('<title>Shop</title>') && out.includes('<p>Hi</p>'));
    });

    it('handles abrupt comments and leaves documents without heavy blocks untouched', () => {
        assert.equal(stripHeavyMarkup('<p>a</p><!--><p>b</p>'), '<p>a</p> <p>b</p>');
        const plain = '<html><body><p>plain</p></body></html>';
        assert.equal(stripHeavyMarkup(plain), plain);
        assert.equal(stripHeavyMarkup(''), '');
        assert.equal(stripHeavyMarkup(null), '');
    });

    it('keeps the remainder of the document when a block is never closed', () => {
        const html = '<p>a</p><script>x<p>b</p><a href="mailto:x@y.io">m</a>';
        assert.equal(stripHeavyMarkup(html), html);
        assert.equal(stripHeavyMarkup('<style>a{}</style><p>a</p><svg><p>b</p>'), ' <p>a</p><svg><p>b</p>');
    });

    it('runs in linear time on hostile input (many unclosed openers)', () => {
        for (const hostile of ['<script>'.repeat(200_000), '<svg '.repeat(200_000), '<!--'.repeat(200_000), '<script></style>'.repeat(100_000)]) {
            const started = Date.now();
            stripHeavyMarkup(hostile);
            assert.ok(Date.now() - started < 1500, `took ${Date.now() - started}ms`);
        }
    });

    it('no longer reads emails out of inline JavaScript (app config placeholders)', () => {
        // Before T-037 domhandler's `type: "script"` nodes slipped past SKIP_TEXT_TAGS, so inline JS
        // counted as visible text (replay: a wishlist app's "johndoe@wearesyde.com" placeholder).
        const html = '<html><body><script>const cfg = {"email":"johndoe@wearesyde.com"};</script><p>Mail info@brand.example</p></body></html>';
        const fields = extractHomepageFields(html, { finalUrl: 'https://brand.example/', headers: {} }, 'brand.example', false);
        assert.deepEqual(fields.emails.map((e) => e.email), ['info@brand.example']);
    });

    it('extracts the same homepage fields as before from a script/SVG-heavy page', () => {
        const scripts = Array.from({ length: 200 }, (_, i) => `<script>window.x${i}=${JSON.stringify('y'.repeat(500))}</script>`).join('');
        const html = `<!doctype html><html lang="de"><head><title>Brand Store</title>
            <meta name="description" content="Desc"><meta property="og:site_name" content="Brand">
            <meta property="og:price:currency" content="eur">
            <script type="application/ld+json">{"@type":"Organization","email":"info@brand.example","telephone":"+49 30 1234567","sameAs":["https://www.facebook.com/brand"]}</script>
            ${scripts}<style>${'.c{}'.repeat(5000)}</style></head>
            <body><svg><title>icon</title></svg><a href="https://www.instagram.com/brand"><svg><path d="M0"/></svg></a>
            <a href="/pages/contact-us">Contact us</a><a href="mailto:support@brand.example">mail</a>
            <p>Call (888) 963-8944</p></body></html>`;
        const fields = extractHomepageFields(html, { finalUrl: 'https://brand.example/', headers: {} }, 'brand.example', true);
        assert.equal(fields.title, 'Brand Store');
        assert.equal(fields.metaDescription, 'Desc');
        assert.equal(fields.language, 'de');
        assert.equal(fields.ogSiteName, 'Brand');
        assert.equal(fields.fallbackCurrency, 'EUR');
        assert.deepEqual(fields.socials, { instagram: 'https://www.instagram.com/brand', facebook: 'https://www.facebook.com/brand' });
        assert.deepEqual(fields.emails.map((e) => e.email).sort(), ['info@brand.example', 'support@brand.example']);
        assert.deepEqual(fields.phones.sort(), ['(888) 963-8944', '+49 30 1234567'].sort());
        assert.ok(fields.contactUrls.includes('https://brand.example/pages/contact-us'));
        assert.equal(extractHomepageFields(html, { finalUrl: 'https://brand.example/', headers: {} }, 'brand.example', false).contactUrls.length, 0);
    });
});

describe('T-037 analyzeStore releases pages and keeps results deterministic', () => {
    const SHOP = 'https://shop.example';
    // Klaviyo is a storefront signal: pages with no storefront data are free since T-053
    const home = `<html><head><title>Shop</title><script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script></head><body>
        <a href="/pages/contact">Contact</a><a href="/policies/legal-notice">Legal notice</a></body></html>`;
    const contactPage = (email, ig) => `<html><body><a href="mailto:${email}">m</a><a href="https://www.instagram.com/${ig}">i</a></body></html>`;

    it('merges contact pages in discovery order whatever order they arrive in', async () => {
        const delays = { '/policies/legal-notice': 5, '/pages/contact': 60, '/policies/contact-information': 30 };
        const fetchFn = async (url) => {
            const { pathname } = new URL(url);
            if (pathname === '/') return { finalUrl: url, statusCode: 200, headers: { 'content-type': 'text/html', 'x-shopid': '1' }, body: home };
            await sleep(delays[pathname] ?? 0);
            return { finalUrl: url, statusCode: 200, headers: { 'content-type': 'text/html' }, body: contactPage(`${pathname.split('/').pop()}@shop.example`, pathname.split('/').pop().replace(/-/g, '')) };
        };
        const result = await analyzeStore(SHOP, { fetchFn, checkCatalog: false, verifyEmailMx: false });
        assert.equal(result.status, 'ok');
        // Discovery order is by score: legal-notice link (12) > contact link (11) > contact-information (10)
        assert.deepEqual(result.contactPagesChecked, [
            `${SHOP}/policies/legal-notice`,
            `${SHOP}/pages/contact`,
            `${SHOP}/policies/contact-information`,
        ]);
        assert.equal(result.socials.instagram, 'https://www.instagram.com/legalnotice');
    });

    it('never mutates the fetch responses (shared mock or cached objects stay intact)', async () => {
        const response = Object.freeze({ finalUrl: `${SHOP}/`, statusCode: 200, headers: Object.freeze({ 'content-type': 'text/html' }), body: home });
        const result = await analyzeStore(SHOP, { fetchFn: async () => response, checkCatalog: false, extractContacts: false, verifyEmailMx: false });
        assert.equal(result.status, 'ok');
        assert.equal(result.title, 'Shop');
    });

    it('turns a hostile contact page into empty fields without failing the store', async () => {
        const fetchFn = async (url) => {
            const { pathname } = new URL(url);
            const body = pathname === '/' ? home : '<div>'.repeat(100_000);
            return { finalUrl: url, statusCode: 200, headers: { 'content-type': 'text/html' }, body };
        };
        const result = await analyzeStore(SHOP, { fetchFn, checkCatalog: false, verifyEmailMx: false });
        assert.equal(result.status, 'ok');
        assert.ok(result.contactPagesChecked.length > 0);
        assert.deepEqual(result.emails, []);
    });
});

describe('T-037 bounded sitemap fan-out', () => {
    it('mapWithConcurrency keeps order and never exceeds the limit', async () => {
        let inFlight = 0;
        let peak = 0;
        const out = await mapWithConcurrency([30, 5, 20, 1, 10, 2], 2, async (ms) => {
            inFlight += 1;
            peak = Math.max(peak, inFlight);
            await sleep(ms);
            inFlight -= 1;
            return ms * 2;
        });
        assert.deepEqual(out, [60, 10, 40, 2, 20, 4]);
        assert.equal(peak, 2);
        assert.deepEqual(await mapWithConcurrency([], 2, async () => 1), []);
    });

    it('fetches child sitemaps at most SITEMAP_CHILD_CONCURRENCY at a time with unchanged totals', async () => {
        const ORIGIN = 'https://shop.example';
        const urlset = (kind, n, lastmod) => `<?xml version="1.0"?><urlset>${Array.from({ length: n }, (_, i) => `<url><loc>${ORIGIN}/${kind}/p${i}</loc><lastmod>${lastmod}</lastmod></url>`).join('')}</urlset>`;
        const index = `<?xml version="1.0"?><sitemapindex>${[1, 2, 3, 4, 5].map((i) => `<sitemap><loc>${ORIGIN}/sitemap_products_${i}.xml</loc></sitemap>`).join('')}${[1, 2, 3].map((i) => `<sitemap><loc>${ORIGIN}/sitemap_collections_${i}.xml</loc><lastmod>2026-01-0${i}T00:00:00Z</lastmod></sitemap>`).join('')}</sitemapindex>`;
        let inFlight = 0;
        let peak = 0;
        const fetchFn = async (url) => {
            inFlight += 1;
            peak = Math.max(peak, inFlight);
            await sleep(10);
            inFlight -= 1;
            const { pathname } = new URL(url);
            let body = index;
            if (pathname.startsWith('/sitemap_products_')) body = urlset('products', 10, '2026-02-01T00:00:00Z');
            if (pathname.startsWith('/sitemap_collections_')) {
                const n = Number(pathname.match(/(\d+)\.xml$/)[1]);
                body = urlset('collections', 3, `2026-03-0${n}T00:00:00Z`);
            }
            return { finalUrl: url, statusCode: 200, headers: {}, body };
        };
        const metrics = await fetchSitemapVelocity(ORIGIN, { fetchFn });
        assert.deepEqual(metrics, { productCount: 50, collectionCount: 9, newestCollectionAt: '2026-03-03T00:00:00.000Z' });
        assert.equal(peak, SITEMAP_CHILD_CONCURRENCY);
    });
});

describe('T-037 memory-aware concurrency and heap sizing', () => {
    it('fits the concurrency to the run memory', () => {
        assert.equal(BASELINE_MEMORY_MB + 5 * PER_STORE_MEMORY_MB, 512);
        assert.equal(memorySafeConcurrency(512), 5);
        assert.equal(memorySafeConcurrency(1024), 13);
        assert.equal(memorySafeConcurrency(2048), MAX_CONCURRENCY);
        assert.equal(memorySafeConcurrency(256), 1);
        assert.equal(memorySafeConcurrency(128), 1);
        assert.equal(memorySafeConcurrency(null), MAX_CONCURRENCY);
        assert.equal(memorySafeConcurrency(Number.NaN), MAX_CONCURRENCY);
    });

    it('never raises the requested concurrency, only lowers it when memory is short', () => {
        assert.deepEqual(resolveConcurrency(5, 1024), { effective: 5, memoryCap: 13, clamped: false });
        assert.deepEqual(resolveConcurrency(20, 512), { effective: 5, memoryCap: 5, clamped: true });
        assert.deepEqual(resolveConcurrency(20, 1024), { effective: 13, memoryCap: 13, clamped: true });
        assert.deepEqual(resolveConcurrency(3, null), { effective: 3, memoryCap: 20, clamped: false });
    });

    it('reads the run memory from the platform environment', () => {
        assert.equal(runMemoryMbytes({ ACTOR_MEMORY_MBYTES: '1024' }), 1024);
        assert.equal(runMemoryMbytes({ APIFY_MEMORY_MBYTES: '2048' }), 2048);
        assert.equal(runMemoryMbytes({ ACTOR_MEMORY_MBYTES: 'abc', APIFY_MEMORY_MBYTES: '512' }), 512);
        assert.equal(runMemoryMbytes({}), null);
    });

    it('start.sh caps the V8 heap exactly like heapLimitMbytes() and execs node directly', () => {
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sxr-start-'));
        try {
            const fakeNode = path.join(dir, 'node');
            fs.writeFileSync(fakeNode, '#!/bin/sh\necho "$@"\n', { mode: 0o755 });
            const run = (env) => execFileSync('sh', [path.join(ROOT, 'start.sh')], {
                cwd: ROOT,
                env: { PATH: `${dir}:${process.env.PATH}`, ...env },
                encoding: 'utf8',
            }).trim();
            for (const mem of [128, 256, 512, 1024, 2048, 4096, 32768]) {
                assert.equal(run({ ACTOR_MEMORY_MBYTES: String(mem) }), `--max-old-space-size=${heapLimitMbytes(mem)} src/main.js`);
            }
            assert.equal(heapLimitMbytes(512), 307);
            assert.equal(heapLimitMbytes(1024), 614);
            assert.equal(heapLimitMbytes(128), 128);
            assert.equal(run({ APIFY_MEMORY_MBYTES: '1024' }), '--max-old-space-size=614 src/main.js');
            assert.equal(run({}), 'src/main.js');
            assert.equal(run({ ACTOR_MEMORY_MBYTES: '1024; rm -rf /' }), 'src/main.js');
            assert.equal(run({ ACTOR_MEMORY_MBYTES: '0' }), 'src/main.js');
        } finally {
            fs.rmSync(dir, { recursive: true, force: true });
        }
    });
});

describe('T-037 bounded MX cache', () => {
    it('evicts the oldest lookups beyond MX_CACHE_MAX_ENTRIES', async () => {
        clearMxCache();
        const originalLimit = MX_CACHE_MAX_ENTRIES;
        assert.ok(originalLimit >= 1000);
        const resolveMxFn = async () => [{ exchange: 'mx.example.net', priority: 10 }];
        const lookups = [];
        for (let i = 0; i < originalLimit + 25; i += 1) {
            lookups.push(verifyDomainMx(`d${i}.example`, { resolveMxFn, useCache: true }));
        }
        assert.equal(mxCacheSize(), originalLimit);
        await Promise.all(lookups);
        clearMxCache();
    });
});

describe('T-037 RUN_STATE stays minimal (keys and counters only)', () => {
    it('holds one short status per store and the counters, never row payloads', async () => {
        const state = {};
        const domains = Array.from({ length: 40 }, (_, i) => `store${i}.example`);
        await runBilledPipeline({
            domains,
            maxConcurrency: 5,
            isPpe: true,
            state,
            logger: quiet,
            getRemainingBudget: () => 1000,
            analyze: async (d) => (d.endsWith('3.example')
                ? { domain: d, inputDomain: d, status: 'error', errorCode: 'HTTP_404', error: 'x' }
                : { domain: d, inputDomain: d, status: 'ok', html: 'x'.repeat(100_000), emails: ['a@b.io'] }),
            charge: async () => ({ chargedCount: 1, eventChargeLimitReached: false }),
            pushData: async () => {},
        });
        assert.deepEqual(Object.keys(state).sort(), ['charged', 'done', 'failed', 'segments', 'succeeded']);
        assert.equal(Object.keys(state.done).length, 40);
        assert.ok(Object.values(state.done).every((v) => v === 'ok' || v === 'error'));
        assert.equal(state.charged, state.succeeded);
        assert.ok(JSON.stringify(state).length < 40 * 40, 'about 30 bytes per store');
    });
});

describe('T-037 default run options and packaging', () => {
    const actor = readJson('.actor/actor.json');
    const spec = readJson('docs/APIFY_DEPLOY_SPEC.json');

    it('defaults give a 200+ store list memory headroom and time (and forbid unsafe memory)', () => {
        assert.equal(actor.defaultMemoryMbytes, 1024);
        assert.equal(actor.minMemoryMbytes, 512);
        assert.equal(spec.default_run_options.memoryMbytes, actor.defaultMemoryMbytes);
        assert.ok(spec.default_run_options.timeoutSecs >= 900);
        assert.equal(spec.default_run_options.build, 'latest');
        // Measured worst-case peak (every store at every cap) stays under 60% of the default memory
        assert.ok(memorySafeConcurrency(actor.defaultMemoryMbytes) >= 5, 'the default concurrency (5) fits the default memory');
        assert.ok(memorySafeConcurrency(actor.minMemoryMbytes) >= 5, 'the default concurrency fits the minimum memory');
    });

    it('keeps the output schema, the single PPE event and the non-root Node 22 image', () => {
        assert.equal(actor.output, './output_schema.json');
        assert.ok(fs.existsSync(path.join(ROOT, '.actor/output_schema.json')));
        assert.deepEqual(Object.keys(spec.ppe_event), [CHARGE_EVENT_NAME]);
        assert.ok(!JSON.stringify(spec.ppe_event).includes('apify-default-dataset-item'));
        const dockerfile = fs.readFileSync(path.join(ROOT, 'Dockerfile'), 'utf8');
        assert.match(dockerfile, /^FROM apify\/actor-node:22$/m);
        assert.match(dockerfile, /^USER myuser$/m);
        assert.match(dockerfile, /^CMD \["sh", "start\.sh"\]$/m);
        assert.ok(dockerfile.indexOf('USER myuser') < dockerfile.indexOf('CMD'));
    });
});
