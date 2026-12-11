import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import {
    parseSitemapXml,
    resolveSameOriginSitemapUrl,
    fetchSitemapVelocity,
    normalizeLastmod,
    MAX_PRODUCT_SITEMAPS,
} from '../src/sitemap.js';
import { detectTechnologies, detectShopifySignals, APP_SIGNATURES } from '../src/signatures.js';
import { analyzeStore } from '../src/analyzer.js';
import { safeFetch, SSRFError } from '../src/ssrf.js';
import { CHARGE_EVENT_NAME, runBilledPipeline } from '../src/main.js';

const ORIGIN = 'https://shop.example';
const xmlRes = (url, body, extra = {}) => ({
    url,
    finalUrl: url,
    statusCode: 200,
    headers: { 'content-type': 'application/xml' },
    body,
    bodyBytes: body.length,
    redirectChain: [],
    elapsedMs: 1,
    ...extra,
});
const notFound = (url) => ({ url, finalUrl: url, statusCode: 404, headers: {}, body: '', bodyBytes: 0, redirectChain: [], elapsedMs: 1 });

const indexXml = (children) =>
    `<?xml version="1.0" encoding="UTF-8"?><sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${children
        .map(({ loc, lastmod }) => `<sitemap><loc>${loc}</loc>${lastmod ? `<lastmod>${lastmod}</lastmod>` : ''}</sitemap>`)
        .join('')}</sitemapindex>`;
const urlsetXml = (locs) =>
    `<?xml version="1.0"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" xmlns:image="http://www.google.com/schemas/sitemap-image/1.1">${locs
        .map((l) => {
            const [loc, lastmod] = Array.isArray(l) ? l : [l];
            return `<url><loc>${loc}</loc>${lastmod ? `<lastmod>${lastmod}</lastmod>` : ''}<image:image><image:loc>https://cdn.shopify.com/a.jpg</image:loc></image:image></url>`;
        })
        .join('')}</urlset>`;

/** Map-driven fake fetcher that records every requested URL. */
function fakeFetch(routes) {
    const calls = [];
    const fn = async (url, opts = {}) => {
        calls.push({ url, opts });
        const route = routes[url];
        if (route === undefined) return notFound(url);
        if (route instanceof Error) throw route;
        if (typeof route === 'function') return route(url, opts);
        return xmlRes(url, route);
    };
    fn.calls = calls;
    return fn;
}

describe('T-012 sitemap parsing (src/sitemap.js)', () => {
    it('parses sitemap index and urlset documents, normalizing lastmod to UTC ISO', () => {
        const idx = parseSitemapXml(
            indexXml([{ loc: `${ORIGIN}/sitemap_products_1.xml?from=1&amp;to=2`, lastmod: '2026-12-01T10:00:00-08:00' }]),
        );
        assert.equal(idx.kind, 'index');
        assert.equal(idx.entries[0].loc, `${ORIGIN}/sitemap_products_1.xml?from=1&to=2`);
        assert.equal(idx.entries[0].lastmod, '2026-12-01T18:00:00.000Z');

        const set = parseSitemapXml(urlsetXml([`${ORIGIN}/products/a`, [`${ORIGIN}/products/b`, '2026-11-30']]));
        assert.equal(set.kind, 'urlset');
        assert.equal(set.entries.length, 2);
        assert.equal(set.entries[1].lastmod, '2026-11-30T00:00:00.000Z');
    });

    it('rejects malformed, DTD/entity-bearing and non-sitemap documents without throwing', () => {
        assert.equal(parseSitemapXml(''), null);
        assert.equal(parseSitemapXml(null), null);
        assert.equal(parseSitemapXml('<html><body>nope</body></html>'), null);
        assert.equal(
            parseSitemapXml('<?xml version="1.0"?><!DOCTYPE lolz [<!ENTITY a "x">]><urlset><url><loc>&a;</loc></url></urlset>'),
            null,
        );
        // truncated / garbage inside an otherwise valid wrapper -> zero entries, no crash
        const broken = parseSitemapXml('<urlset><url><loc>https://shop.example/products/a</loc><url><loc>');
        assert.ok(broken && broken.entries.length <= 1);
    });

    it('normalizes lastmod conservatively', () => {
        assert.equal(normalizeLastmod('not a date'), null);
        assert.equal(normalizeLastmod('1970-01-01'), null);
        assert.equal(normalizeLastmod('2999-01-01'), null);
        assert.equal(normalizeLastmod('2026-12-08T06:17:32-08:00'), '2026-12-08T14:17:32.000Z');
    });

    it('scans hostile documents in linear time', () => {
        const started = Date.now();
        const noLoc = `<urlset>${'<url></url>'.repeat(250_000)}</urlset>`;
        assert.deepEqual(parseSitemapXml(noLoc).entries, []);
        const unclosed = `<urlset>${'<url><loc>https://shop.example/products/x</loc>'.repeat(40_000)}`;
        parseSitemapXml(unclosed);
        const huge = `<urlset><url><loc>${'a'.repeat(3_000_000)}</loc></url></urlset>`;
        assert.deepEqual(parseSitemapXml(huge).entries, []);
        assert.ok(Date.now() - started < 3000, `took ${Date.now() - started}ms`);
    });
});

describe('T-012 sitemap SSRF / same-origin validation', () => {
    it('resolves only same-host, http(s), .xml sitemap URLs', () => {
        const ok = (loc) => resolveSameOriginSitemapUrl(loc, ORIGIN);
        assert.equal(ok(`${ORIGIN}/sitemap_products_1.xml?from=1&to=2`), `${ORIGIN}/sitemap_products_1.xml?from=1&to=2`);
        assert.equal(ok('https://www.shop.example/sitemap_products_1.xml'), `${ORIGIN}/sitemap_products_1.xml`);
        assert.equal(ok('http://shop.example/sitemap_products_1.xml'), `${ORIGIN}/sitemap_products_1.xml`);
        for (const bad of [
            'https://evil.example/sitemap_products_1.xml',
            'https://shop.example.evil.example/sitemap_products_1.xml',
            'https://169.254.169.254/sitemap_products_1.xml',
            'http://127.0.0.1/sitemap_products_1.xml',
            'http://10.0.0.5/sitemap_products_1.xml',
            'http://[::1]/sitemap_products_1.xml',
            'http://localhost/sitemap_products_1.xml',
            'file:///etc/passwd',
            'ftp://shop.example/sitemap_products_1.xml',
            'https://user:pw@shop.example/sitemap_products_1.xml',
            'https://shop.example:8443/sitemap_products_1.xml',
            'https://shop.example/admin/secret.json',
            `https://shop.example/sitemap_products_1.xml?${'a'.repeat(600)}`,
        ]) {
            assert.equal(ok(bad), null, bad);
        }
    });

    it('never fetches external or private-IP <loc> URLs and reports null for the affected metric', async () => {
        const fetchFn = fakeFetch({
            [`${ORIGIN}/sitemap.xml`]: indexXml([
                { loc: 'https://evil.example/sitemap_products_1.xml' },
                { loc: 'http://169.254.169.254/sitemap_products_2.xml' },
                { loc: 'http://10.1.2.3/sitemap_collections_1.xml' },
            ]),
        });
        const res = await fetchSitemapVelocity(ORIGIN, { fetchFn });
        assert.deepEqual(res, { productCount: null, collectionCount: null, newestCollectionAt: null });
        assert.deepEqual(
            fetchFn.calls.map((c) => c.url),
            [`${ORIGIN}/sitemap.xml`],
            'only the store-origin /sitemap.xml may be requested',
        );
    });

    it('discards sitemaps whose redirect leaves the store host', async () => {
        const fetchFn = fakeFetch({
            [`${ORIGIN}/sitemap.xml`]: (url) => xmlRes(url, indexXml([]), { finalUrl: 'https://evil.example/sitemap.xml' }),
        });
        assert.deepEqual(await fetchSitemapVelocity(ORIGIN, { fetchFn }), {
            productCount: null,
            collectionCount: null,
            newestCollectionAt: null,
        });
    });

    it('keeps the real safeFetch SSRF guard active: private-IP hosts are rejected before any socket', async () => {
        await assert.rejects(safeFetch('http://127.0.0.1/sitemap.xml'), SSRFError);
        const res = await fetchSitemapVelocity('http://127.0.0.1', { fetchFn: safeFetch, timeoutMs: 1500 });
        assert.equal(res.productCount, null);
    });
});

describe('T-012 sitemap catalog velocity', () => {
    const routes = () => ({
        [`${ORIGIN}/sitemap.xml`]: indexXml([
            { loc: `${ORIGIN}/sitemap_products_1.xml?from=1&amp;to=9`, lastmod: '2026-12-05T00:00:00Z' },
            { loc: `${ORIGIN}/sitemap_products_2.xml?from=10&amp;to=19`, lastmod: '2026-12-06T00:00:00Z' },
            { loc: `${ORIGIN}/sitemap_collections_1.xml`, lastmod: '2026-12-07T00:00:00Z' },
            { loc: `${ORIGIN}/sitemap_pages_1.xml` },
            { loc: `${ORIGIN}/sitemap_blogs_1.xml` },
        ]),
        [`${ORIGIN}/sitemap_products_1.xml?from=1&to=9`]: urlsetXml([`${ORIGIN}/products/a`, `${ORIGIN}/products/b`, `${ORIGIN}/products/c`]),
        [`${ORIGIN}/sitemap_products_2.xml?from=10&to=19`]: urlsetXml([`${ORIGIN}/products/d`, `${ORIGIN}/products/e`]),
        [`${ORIGIN}/sitemap_collections_1.xml`]: urlsetXml([
            [`${ORIGIN}/collections/new`, '2026-12-01T00:00:00Z'],
            [`${ORIGIN}/collections/sale`, '2026-12-08T10:30:00-05:00'],
            [`${ORIGIN}/collections/old`, '2025-01-01T00:00:00Z'],
        ]),
    });

    it('sums product/collection URLs across child sitemaps and finds the newest collection date', async () => {
        const fetchFn = fakeFetch(routes());
        const res = await fetchSitemapVelocity(ORIGIN, { fetchFn });
        assert.deepEqual(res, {
            productCount: 5,
            collectionCount: 3,
            newestCollectionAt: '2026-12-08T15:30:00.000Z',
        });
        // pages/blogs sitemaps are never fetched; every request carries a byte cap and redirect cap
        assert.equal(fetchFn.calls.length, 4);
        for (const { opts } of fetchFn.calls) {
            assert.ok(opts.maxBodyBytes > 0 && opts.maxBodyBytes <= 3 * 1024 * 1024);
            assert.ok(opts.maxRedirects <= 2);
            assert.ok(opts.timeoutMs > 0);
        }
    });

    it('supports a flat urlset served at /sitemap.xml', async () => {
        const fetchFn = fakeFetch({
            [`${ORIGIN}/sitemap.xml`]: urlsetXml([
                `${ORIGIN}/products/a`,
                `${ORIGIN}/products/b`,
                [`${ORIGIN}/collections/x`, '2026-10-01T00:00:00Z'],
                `${ORIGIN}/pages/about`,
            ]),
        });
        assert.deepEqual(await fetchSitemapVelocity(ORIGIN, { fetchFn }), {
            productCount: 2,
            collectionCount: 1,
            newestCollectionAt: '2026-10-01T00:00:00.000Z',
        });
    });

    it('returns null counts (never partial totals) when a child sitemap is missing, oversized or malformed', async () => {
        const base = routes();
        // product child 2 -> 404; collections child -> body too large
        delete base[`${ORIGIN}/sitemap_products_2.xml?from=10&to=19`];
        base[`${ORIGIN}/sitemap_collections_1.xml`] = new SSRFError('Response body exceeded 3145728 bytes', 'BODY_TOO_LARGE');
        const res = await fetchSitemapVelocity(ORIGIN, { fetchFn: fakeFetch(base) });
        assert.equal(res.productCount, null);
        assert.equal(res.collectionCount, null);
        // falls back to the index-level lastmod for the collection sitemap
        assert.equal(res.newestCollectionAt, '2026-12-07T00:00:00.000Z');

        const malformed = routes();
        malformed[`${ORIGIN}/sitemap_products_1.xml?from=1&to=9`] = '<html>blocked</html>';
        assert.equal((await fetchSitemapVelocity(ORIGIN, { fetchFn: fakeFetch(malformed) })).productCount, null);
    });

    it('caps child fetches and refuses to report totals for catalogs beyond the cap', async () => {
        const many = Array.from({ length: 40 }, (_, i) => ({ loc: `${ORIGIN}/sitemap_products_${i + 1}.xml` }));
        const fetchFn = fakeFetch({ [`${ORIGIN}/sitemap.xml`]: indexXml(many) });
        const res = await fetchSitemapVelocity(ORIGIN, { fetchFn });
        assert.equal(res.productCount, null);
        assert.ok(fetchFn.calls.length <= 1 + MAX_PRODUCT_SITEMAPS + 3, `made ${fetchFn.calls.length} requests`);
    });

    it('never throws: missing sitemap, network error, non-200 and timeouts all yield nulls', async () => {
        const nulls = { productCount: null, collectionCount: null, newestCollectionAt: null };
        assert.deepEqual(await fetchSitemapVelocity(ORIGIN, { fetchFn: fakeFetch({}) }), nulls);
        assert.deepEqual(
            await fetchSitemapVelocity(ORIGIN, { fetchFn: fakeFetch({ [`${ORIGIN}/sitemap.xml`]: new SSRFError('t', 'TIMEOUT') }) }),
            nulls,
        );
        assert.deepEqual(
            await fetchSitemapVelocity(ORIGIN, {
                fetchFn: async () => {
                    throw new TypeError('boom');
                },
            }),
            nulls,
        );
        assert.deepEqual(await fetchSitemapVelocity('not a url', { fetchFn: fakeFetch({}) }), nulls);
    });
});

describe('T-012 Shopify Plus / Hydrogen / Markets / Checkout Extensibility signals', () => {
    it('detects Shopify Plus only with sufficient evidence', () => {
        const strong = detectShopifySignals('<a href="/account/login/multipass/abc">SSO</a>');
        assert.equal(strong.isShopifyPlus, true);
        assert.equal(strong.shopifyPlusConfidence, 'medium');

        const marker = detectShopifySignals('<script>var shopify_plus = true;</script><script>Shopify.Checkout = {};</script>');
        assert.equal(marker.isShopifyPlus, true);
        assert.equal(marker.shopifyPlusConfidence, 'high');

        const two = detectShopifySignals('<script>Shopify.Checkout={}</script><a href="/checkouts/cn/abc123">x</a>');
        assert.equal(two.isShopifyPlus, true);

        // Negative: a single weak signal, or marketing prose, is NOT Plus
        const weak = detectShopifySignals('<a href="/checkouts/cn/abc123">checkout</a>');
        assert.equal(weak.isShopifyPlus, false);
        assert.equal(weak.shopifyPlusConfidence, 'low');
        assert.ok(weak.platformSignals.includes('plus:checkouts-cn-link'));
        assert.equal(detectShopifySignals('<p>We migrated to Shopify Plus last year</p>').isShopifyPlus, false);
        assert.equal(detectShopifySignals('<html></html>').shopifyPlusConfidence, 'none');
    });

    it('detects Hydrogen/Oxygen headless via headers, markers, or Remix + Storefront API', () => {
        assert.equal(detectShopifySignals('', { 'powered-by': 'Shopify, Hydrogen' }).isHydrogenHeadless, true);
        assert.equal(detectShopifySignals('', { 'oxygen-full-page-cache': 'HIT' }).isHydrogenHeadless, true);
        assert.equal(detectShopifySignals('<meta name="generator" content="Hydrogen v2025.1">').isHydrogenHeadless, true);
        const remixSf = detectShopifySignals(
            '<script>window.__remixContext = {};</script><script>fetch("/api/2025-01/graphql.json")</script>',
        );
        assert.equal(remixSf.isHydrogenHeadless, true);
        // Negative: Remix alone, a Liquid theme, or Storefront API alone are not Hydrogen
        assert.equal(detectShopifySignals('<script>window.__remixContext = {};</script>').isHydrogenHeadless, false);
        assert.equal(detectShopifySignals('<script>fetch("/api/2025-01/graphql.json")</script>').isHydrogenHeadless, false);
        assert.equal(
            detectShopifySignals('<script>Shopify.theme={"name":"Dawn"}</script>', { 'x-shopid': '1', server: 'cloudflare' }).isHydrogenHeadless,
            false,
        );
    });

    it('detects Markets multi-currency via localization form, currency rate, URL prefix, and hreflang', () => {
        const form = detectShopifySignals(`<form method="post" action="/localization" id="x">
            <ul><li data-value="US">United States (USD $)</li><li data-value="CA">Canada (CAD $)</li><li>United Kingdom (GBP £)</li></ul></form>
            <script>Shopify.currency = {"active":"USD","rate":"1.0"};</script>`);
        assert.equal(form.hasShopifyMarkets, true);
        assert.deepEqual(form.detectedCurrencies, ['CAD', 'GBP', 'USD']);
        assert.ok(form.platformSignals.includes('markets:localization-form'));
        assert.ok(form.platformSignals.includes('markets:multi-currency'));

        assert.equal(detectShopifySignals('<script>Shopify.currency = {"active":"EUR","rate":"0.92"};</script>').hasShopifyMarkets, true);
        assert.equal(detectShopifySignals('<script>Shopify.routes.root = "/en-ca/";</script>').hasShopifyMarkets, true);
        assert.equal(
            detectShopifySignals('<link rel="alternate" hreflang="en-us" href="/"><link rel="alternate" hreflang="de-de" href="/de"><link hreflang="x-default" href="/">')
                .hasShopifyMarkets,
            true,
        );

        // Negative: single-currency, single-locale stores
        const single = detectShopifySignals(
            '<script>Shopify.currency = {"active":"USD","rate":"1.0"};Shopify.routes.root = "/";</script><link rel="alternate" hreflang="en-us" href="/"><link hreflang="x-default" href="/">',
        );
        assert.equal(single.hasShopifyMarkets, false);
        assert.deepEqual(single.detectedCurrencies, ['USD']);
        // junk 3-letter codes are not currencies
        assert.deepEqual(detectShopifySignals('<form action="/localization">(USA $) (ABC)</form>').detectedCurrencies, []);
    });

    it('detects Checkout Extensibility from explicit markers or the web-pixels + checkout-api pair', () => {
        assert.equal(detectShopifySignals('<script src="x/checkout-extensibility.js"></script>').hasCheckoutExtensibility, true);
        assert.equal(detectShopifySignals('import "@shopify/checkout-ui-extensions"').hasCheckoutExtensibility, true);
        const pair = detectShopifySignals('<meta name="shopify-checkout-api-token" content="a"><script id="web-pixels-manager-setup"></script>');
        assert.equal(pair.hasCheckoutExtensibility, true);
        assert.ok(pair.platformSignals.includes('checkout:web-pixels-manager'));
        // Negative: only one weak signal / nothing
        assert.equal(detectShopifySignals('<script id="web-pixels-manager-setup"></script>').hasCheckoutExtensibility, false);
        assert.equal(detectShopifySignals('<html>checkout page</html>').hasCheckoutExtensibility, false);
    });

    it('stays linear-time on hostile input', () => {
        const fill = (unit) => unit.repeat(Math.ceil(200_000 / unit.length));
        const started = Date.now();
        for (const unit of [
            '<form action="/localization" ',
            '<link hreflang="',
            'Shopify.currency={',
            '<meta og:price:currency" ',
            'data-currency="',
            '<form action="/localization">(',
        ]) {
            detectShopifySignals(fill(unit));
        }
        assert.ok(Date.now() - started < 4000, `took ${Date.now() - started}ms`);
    });
});

describe('T-012 2026 e-commerce app signatures', () => {
    const cases = [
        ['Alia', 'marketing', '<script src="https://cdn.aliapopups.com/embed.js"></script>', false],
        ['Intelligems', 'analytics_testing', '<script type="module" src="https://cdn.intelligems.io/esm/abcdefghijk/bundle.js"></script>', false],
        ['UpCart', 'merchandising', '<script src="https://cdn.upcart.app/upcart.js"></script>', false],
        ['Aftersell', 'merchandising', '<script src="https://cdn.aftersell.app/acme.js"></script>', false],
        ['Gorgias AI', 'support', '<script src="https://config.gorgias.chat/gorgias-ai-agent-bundle.js"></script>', false],
        ['Triple Whale Sonar', 'pixels_attribution', '<script src="https://sonar.triplewhale.com/sonar.js"></script>', true],
        ['Shop Minis', 'merchandising', '<a href="https://shop.app/minis/acme">Open our Shop Mini</a>', false],
    ];

    for (const [name, category, html, isPixel] of cases) {
        it(`detects ${name} (positive) and ignores unrelated pages (negative)`, () => {
            const tech = detectTechnologies(html);
            assert.ok(tech.apps.includes(name), `${name} not detected in ${tech.apps}`);
            assert.ok(tech.appsByCategory[category].includes(name));
            assert.equal(tech.pixels.includes(name), isPixel);

            const neg = detectTechnologies(
                '<html><head><title>Aliases and sonar systems</title></head><body>We love intelligence, alia iacta est, upcarts, after selling, minis skirts</body></html>',
            );
            assert.equal(neg.apps.includes(name), false, `${name} false positive`);
        });
    }

    it('does not conflate plain Gorgias chat or plain Triple Pixel with the new AI/Sonar signatures', () => {
        const gorgias = detectTechnologies('<script src="https://config.gorgias.chat/gorgias-chat-bundle-loader.js"></script>');
        assert.ok(gorgias.apps.includes('Gorgias'));
        assert.equal(gorgias.apps.includes('Gorgias AI'), false);
        const tw = detectTechnologies('<script>window.TriplePixel = function(){};</script>');
        assert.ok(tw.apps.includes('Triple Whale'));
        assert.equal(tw.apps.includes('Triple Whale Sonar'), false);
    });

    it('has unique signature names and keeps the catalog >= 100 apps', () => {
        const names = APP_SIGNATURES.map((s) => s.name);
        assert.equal(new Set(names).size, names.length);
        assert.ok(names.length >= 100, `got ${names.length}`);
    });
});

describe('T-012 analyzeStore integration (new output fields + graceful degradation)', () => {
    const SHOP = 'https://velocity.example';
    const home = `<!doctype html><html lang="en"><head><title>Velocity</title>
        <script src="https://cdn.shopify.com/s/files/1/a.js"></script>
        <link rel="alternate" hreflang="en-us" href="${SHOP}/"><link rel="alternate" hreflang="fr-ca" href="${SHOP}/fr">
        <script>Shopify.shop="velocity.myshopify.com";Shopify.currency={"active":"USD","rate":"1.0"};Shopify.theme={"name":"Dawn","id":1};
        </script><script id="web-pixels-manager-setup"></script><meta name="shopify-checkout-api-token" content="t">
        <script src="https://cdn.intelligems.io/esm/abc/bundle.js"></script></head><body></body></html>`;

    const makeFetch = (extra = {}) => {
        const sitemap = {
            [`${SHOP}/sitemap.xml`]: indexXml([
                { loc: `${SHOP}/sitemap_products_1.xml` },
                { loc: `${SHOP}/sitemap_collections_1.xml` },
            ]),
            [`${SHOP}/sitemap_products_1.xml`]: urlsetXml([`${SHOP}/products/a`, `${SHOP}/products/b`]),
            [`${SHOP}/sitemap_collections_1.xml`]: urlsetXml([[`${SHOP}/collections/all`, '2026-12-02T00:00:00Z']]),
        };
        return async (url, opts) => {
            if (url === `${SHOP}/`) {
                return { url, finalUrl: url, statusCode: 200, headers: { 'x-shopid': '1', 'content-type': 'text/html' }, body: home, bodyBytes: home.length };
            }
            if (extra[url] !== undefined) {
                const r = extra[url];
                if (r instanceof Error) throw r;
                return r;
            }
            if (sitemap[url]) return xmlRes(url, sitemap[url]);
            return notFound(url);
        };
    };
    const base = { extractContacts: false, verifyEmailMx: false };

    it('returns catalog velocity plus Plus/Markets/Checkout/currency signals and new apps', async () => {
        const row = await analyzeStore('velocity.example', { ...base, fetchFn: makeFetch() });
        assert.equal(row.status, 'ok');
        assert.equal(row.sitemapProductCount, 2);
        assert.equal(row.sitemapCollectionCount, 1);
        assert.equal(row.newestCollectionAt, '2026-12-02T00:00:00.000Z');
        assert.equal(row.catalog.sitemapProductCount, 2);
        assert.equal(row.hasShopifyMarkets, true); // 2 hreflang locales
        assert.equal(row.hasCheckoutExtensibility, true);
        assert.equal(row.isShopifyPlus, false);
        assert.equal(row.shopifyPlusConfidence, 'none');
        assert.equal(row.isHydrogenHeadless, false);
        assert.deepEqual(row.detectedCurrencies, ['USD']);
        assert.ok(row.platformSignals.includes('markets:hreflang'));
        assert.ok(row.apps.includes('Intelligems'));
    });

    it('a broken sitemap never fails a valid store analysis', async () => {
        for (const sitemapRes of [
            new SSRFError('too big', 'BODY_TOO_LARGE'),
            new TypeError('socket hang up'),
            { url: 'u', finalUrl: 'u', statusCode: 200, headers: {}, body: '<html>captcha</html>', bodyBytes: 20 },
            { url: 'u', finalUrl: 'u', statusCode: 403, headers: {}, body: 'no', bodyBytes: 2 },
        ]) {
            const row = await analyzeStore('velocity.example', {
                ...base,
                fetchFn: makeFetch({ [`${SHOP}/sitemap.xml`]: sitemapRes }),
            });
            assert.equal(row.status, 'ok');
            assert.equal(row.sitemapProductCount, null);
            assert.equal(row.sitemapCollectionCount, null);
            assert.equal(row.newestCollectionAt, null);
            assert.equal(row.platform, 'Shopify');
        }
    });

    it('skips sitemap requests when checkCatalog is off or the store is not Shopify', async () => {
        const seen = [];
        const spy = (inner) => async (url, o) => {
            seen.push(url);
            return inner(url, o);
        };
        await analyzeStore('velocity.example', { ...base, checkCatalog: false, fetchFn: spy(makeFetch()) });
        assert.equal(seen.some((u) => u.includes('sitemap')), false);

        seen.length = 0;
        const woo = '<html><head><meta name="generator" content="WooCommerce 9.0"><script src="/wp-content/plugins/woocommerce/a.js"></script></head></html>';
        const row = await analyzeStore('velocity.example', {
            ...base,
            fetchFn: spy(async (url) =>
                url === `${SHOP}/`
                    ? { url, finalUrl: url, statusCode: 200, headers: { 'content-type': 'text/html' }, body: woo, bodyBytes: 10 }
                    : notFound(url)),
        });
        assert.equal(row.platform, 'WooCommerce');
        assert.equal(seen.some((u) => u.includes('sitemap')), false);
        assert.equal(row.hasShopifyMarkets, false);
        assert.deepEqual(row.detectedCurrencies, []);
    });

    it('error rows carry null/false defaults for every new field and satisfy the dataset schema', async () => {
        const err = await analyzeStore('http://127.0.0.1/', base);
        assert.equal(err.status, 'error');
        for (const k of ['sitemapProductCount', 'sitemapCollectionCount', 'newestCollectionAt']) assert.equal(err[k], null);
        assert.equal(err.isHydrogenHeadless, false);
        assert.equal(err.hasShopifyMarkets, false);
        assert.deepEqual(err.detectedCurrencies, []);

        const { fields } = JSON.parse(fs.readFileSync(new URL('../.actor/dataset_schema.json', import.meta.url)));
        const ok = await analyzeStore('velocity.example', { ...base, fetchFn: makeFetch() });
        const matches = (v, t) =>
            t === 'null' ? v === null : t === 'array' ? Array.isArray(v) : t === 'integer' ? Number.isInteger(v)
            : t === 'object' ? v !== null && typeof v === 'object' && !Array.isArray(v) : typeof v === t;
        for (const row of [ok, err]) {
            for (const [key, spec] of Object.entries(fields.properties)) {
                if (!(key in row)) continue;
                assert.ok([spec.type].flat().some((t) => matches(row[key], t)), `${row.status}.${key}=${JSON.stringify(row[key])}`);
                if (spec.enum) assert.ok(spec.enum.includes(row[key]), `${key} enum`);
            }
        }
        // every schema field exists on success rows (no drift between schema and output)
        for (const key of Object.keys(fields.properties)) assert.ok(key in ok, `success row missing ${key}`);
    });
});

describe('T-012 Apify metadata (output schema + dataset views)', () => {
    const read = (p) => JSON.parse(fs.readFileSync(new URL(p, import.meta.url)));
    const actor = read('../.actor/actor.json');
    const out = read('../.actor/output_schema.json');
    const ds = read('../.actor/dataset_schema.json');

    it('registers a valid output schema in actor.json', () => {
        assert.equal(actor.output, './output_schema.json');
        assert.equal(out.actorOutputSchemaVersion, 1);
        assert.equal(out.$schema, 'https://apify.com/schemas/v1/output.ide.json');
        assert.equal(out.properties.summary.template, '{{links.apiDefaultKeyValueStoreUrl}}/records/OUTPUT');
    });

    it('output schema links resolve to existing dataset views', () => {
        for (const view of ['overview', 'contacts', 'tech_stack']) {
            assert.ok(ds.views[view], `missing view ${view}`);
            assert.ok(
                Object.values(out.properties).some((p) => p.template === `{{links.apiDefaultDatasetUrl}}/items?view=${view}`),
                `output schema does not reference ${view}`,
            );
        }
        for (const p of Object.values(out.properties)) {
            const m = /items\?view=([a-z_]+)/.exec(p.template);
            if (m) assert.ok(ds.views[m[1]], `output schema references unknown view ${m[1]}`);
        }
    });

    it('views only reference declared fields and surface the T-012 fields', () => {
        const declared = new Set(Object.keys(ds.fields.properties));
        for (const [name, view] of Object.entries(ds.views)) {
            for (const f of view.transformation.fields) assert.ok(declared.has(f), `${name}: undeclared field ${f}`);
            assert.deepEqual(Object.keys(view.display.properties).sort(), [...view.transformation.fields].sort(), name);
        }
        const overview = new Set(ds.views.overview.transformation.fields);
        for (const f of ['sitemapProductCount', 'sitemapCollectionCount', 'newestCollectionAt', 'isShopifyPlus', 'isHydrogenHeadless', 'hasShopifyMarkets', 'hasCheckoutExtensibility']) {
            assert.ok(overview.has(f), `overview missing ${f}`);
        }
        const tech = new Set(ds.views.tech_stack.transformation.fields);
        for (const f of ['apps', 'pixels', 'payments', 'platformSignals', 'detectedCurrencies']) assert.ok(tech.has(f), `tech_stack missing ${f}`);
        assert.ok(ds.views.contacts.transformation.fields.includes('primaryEmail'));
    });

    it('README uses the live public slug and repo link', () => {
        const readme = fs.readFileSync(new URL('../README.md', import.meta.url), 'utf8');
        assert.ok(readme.includes('https://mcp.apify.com/?actors=velagrid/shopify-store-xray'));
        assert.ok(readme.includes('https://github.com/velagridlabs/shopify-store-xray'));
        assert.equal(/keratinous_molecule/.test(readme), false);
    });
});

describe('T-012 PPE billing invariance (ok-only, $0 for errors)', () => {
    const quiet = { info() {}, warning() {}, error() {} };

    it('charges exactly one store-analyzed event per ok row from the real analyzer, never for errors', async () => {
        const SHOP = 'https://billing.example';
        // A real storefront signal (theme): pages with no storefront data are free since T-053
        const html = '<html><head><script src="https://cdn.shopify.com/s/a.js"></script><script>Shopify.theme = {"name":"Dawn","id":1};</script></head></html>';
        const fetchFn = async (url) => {
            if (url.startsWith('https://billing.example')) {
                return url === `${SHOP}/`
                    ? { url, finalUrl: url, statusCode: 200, headers: { 'x-shopid': '9', 'content-type': 'text/html' }, body: html, bodyBytes: 10 }
                    : notFound(url);
            }
            return notFound(url); // everything else (incl. nxdomain-like) -> HTTP 404 homepage => error row
        };
        const charges = [];
        const rows = [];
        const totals = await runBilledPipeline({
            domains: ['billing.example', 'gone.example', 'http://127.0.0.1/', 'file:///etc/passwd'],
            maxConcurrency: 3,
            isPpe: true,
            state: {},
            logger: quiet,
            getRemainingBudget: () => 100,
            analyze: (d) => analyzeStore(d, { fetchFn, extractContacts: false, verifyEmailMx: false }),
            charge: async (o) => {
                charges.push(o);
                return { chargedCount: 1, eventChargeLimitReached: false };
            },
            pushData: async (r) => {
                rows.push(r);
            },
        });
        assert.deepEqual(charges.map(({ eventName, count }) => ({ eventName, count })), [{ eventName: 'store-analyzed', count: 1 }]);
        assert.equal(CHARGE_EVENT_NAME, 'store-analyzed');
        assert.equal(totals.succeeded, 1);
        assert.equal(totals.failed, 3);
        assert.deepEqual(rows.map((r) => r.status).sort(), ['error', 'error', 'error', 'ok']);
        const okRow = rows.find((r) => r.status === 'ok');
        assert.equal(okRow.sitemapProductCount, null); // sitemap miss does not change status or billing
    });

    it('a sitemap-only failure keeps status "ok" and never creates an extra billable event', async () => {
        const row = await analyzeStore('billing.example', {
            extractContacts: false,
            verifyEmailMx: false,
            fetchFn: async (url) =>
                url === 'https://billing.example/'
                    ? { url, finalUrl: url, statusCode: 200, headers: { 'x-shopid': '9', 'content-type': 'text/html' }, body: '<html><script src="https://cdn.shopify.com/s/a.js"></script><script>Shopify.theme = {"name":"Dawn","id":1};</script></html>', bodyBytes: 10 }
                    : url.endsWith('/sitemap.xml')
                      ? Promise.reject(new SSRFError('blocked', 'SSRF_IP'))
                      : notFound(url),
        });
        assert.equal(row.status, 'ok');
        assert.equal(row.newestCollectionAt, null);
    });

    it('package metadata never introduces the default dataset-item PPE event', () => {
        const files = ['../.actor/actor.json', '../.actor/input_schema.json', '../.actor/dataset_schema.json', '../.actor/output_schema.json', '../src/main.js', '../README.md'];
        for (const f of files) {
            const text = fs.readFileSync(new URL(f, import.meta.url), 'utf8');
            if (f.endsWith('README.md')) continue; // README may explain what is NOT charged
            assert.equal(/apify-default-dataset-item/.test(text), false, f);
        }
    });
});
