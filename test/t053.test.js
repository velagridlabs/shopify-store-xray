import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';

import { analyzeStore } from '../src/analyzer.js';
import { STATE_KEY, executeRun, runBilledPipeline } from '../src/main.js';
import {
    NON_STORE_STATUS,
    NO_STORE_DATA_STATUS,
    applyStoreDataGate,
    assessStoreData,
    storefrontEvidence,
} from '../src/store_quality.js';

/**
 * T-053: the 2026-12-11 round-2 field benchmark billed 4 of 204 holdout rows that carried no
 * storefront data: a 69-byte page with platform Unknown (bearcountrykitchen.ca), a non-store
 * redirect (shopify.io -> shopify.com) and two headless Hydrogen pages exposing only social links
 * (thegoodguys.com.au, myskylight.com). These rows are now free; real storefronts stay billed.
 */

const quiet = { info() {}, warning() {}, error() {}, debug() {} };
const read = (rel) => fs.readFileSync(new URL(rel, import.meta.url), 'utf8');
const readJson = (rel) => JSON.parse(read(rel));

const html = (url, body, headers = {}, finalUrl = url) => ({
    url,
    finalUrl,
    statusCode: 200,
    headers: { 'content-type': 'text/html; charset=utf-8', ...headers },
    body,
    bodyBytes: Buffer.byteLength(body),
});
const json = (url, value) => ({
    url,
    finalUrl: url,
    statusCode: 200,
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(value),
});
const notFound = (url) => ({ url, finalUrl: url, statusCode: 404, headers: {}, body: '', bodyBytes: 0 });

/** Route table -> fetchFn. Keys are full URLs; anything else is a 404. */
const router = (routes) => async (url) => {
    const hit = routes[url];
    if (typeof hit === 'function') return hit(url);
    return hit ?? notFound(url);
};

const NEAR_EMPTY = '<html><head><title></title></head><body>Loading</body></html>';
const SHOPIFY_CORPORATE = `<!doctype html><html lang="en"><head><title>Shopify: The All-in-One Commerce Platform</title>
<script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABC123"></script></head>
<body><a href="https://www.instagram.com/shopify">ig</a><a href="mailto:press@shopify.com">press</a>
<p>Start selling with shop_pay and Shopify Payments.</p></body></html>`;
const HYDROGEN_SOCIALS_ONLY = `<!doctype html><html lang="en-AU"><head><title>The Store</title>
<meta name="description" content="Shop TVs, laptops and appliances"></head>
<body><div id="root"></div>
<a href="https://www.facebook.com/thestore">Facebook</a><a href="https://www.instagram.com/thestore">Instagram</a>
<a href="https://www.youtube.com/@thestore">YouTube</a></body></html>`;
const HYDROGEN_HEADERS = { 'powered-by': 'Shopify, Hydrogen', server: 'cloudflare', 'cf-ray': '8a1b2c3d4e5f-SYD' };

const SHOPIFY_STORE = `<!doctype html><html lang="en"><head><title>Real Store</title>
<script>var Shopify = Shopify || {};Shopify.shop = "real-store.myshopify.com";Shopify.currency = {"active":"USD","rate":"1.0"};Shopify.theme = {"name":"Dawn","id":123};</script>
<script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
<link href="//cdn.shopify.com/s/files/1/base.css" rel="stylesheet"></head>
<body><a href="mailto:support@real-store.example">Support</a></body></html>`;
const WOO_STORE = `<!doctype html><html lang="en"><head><title>Woo Shop</title>
<meta name="generator" content="WooCommerce 9.1.0">
<link rel="stylesheet" href="/wp-content/plugins/woocommerce/assets/css/woocommerce.css"></head>
<body class="home woocommerce-js"><a href="tel:+15551234567">Call</a><a href="mailto:hello@woo.example">Mail</a></body></html>`;
const HEADLESS_REAL = `<!doctype html><html lang="en"><head><title>Headless Brand</title>
<script src="https://www.googletagmanager.com/gtag/js?id=G-ABCDEF1234"></script></head>
<body><div id="root"></div><a href="mailto:care@headless.example">Care</a>
<a href="https://www.instagram.com/headless">ig</a></body></html>`;

const products = (n) => ({
    products: Array.from({ length: n }, (_, i) => ({
        id: i + 1,
        title: `P${i}`,
        handle: `p-${i}`,
        vendor: 'Brand',
        product_type: 'Thing',
        updated_at: '2026-12-01T00:00:00Z',
        variants: [{ price: '19.00', available: true }],
    })),
});

const ANALYZE = { verifyEmailMx: false };

/** Run the analyzer rows of `domains` through the real billing pipeline. */
async function bill(domains, fetchFn, options = {}) {
    const charges = [];
    const rows = [];
    const state = {};
    const totals = await runBilledPipeline({
        domains,
        maxConcurrency: 2,
        isPpe: true,
        state,
        logger: quiet,
        getRemainingBudget: () => 100,
        analyze: (d) => analyzeStore(d, { ...ANALYZE, ...options, fetchFn }),
        charge: async (o) => {
            charges.push(o);
            return { chargedCount: 1, eventChargeLimitReached: false };
        },
        pushData: async (r) => {
            rows.push(r);
        },
    });
    return { charges, rows, totals, state };
}

describe('T-053 rows with no storefront data are free (benchmark: 4/204 billed)', () => {
    it('69-byte near-empty page with platform Unknown -> no_store_data, $0, charge never called', async () => {
        assert.equal(Buffer.byteLength(NEAR_EMPTY) <= 69, true);
        const fetchFn = router({ 'https://bearcountry.example/': html('https://bearcountry.example/', NEAR_EMPTY) });
        const { charges, rows, totals } = await bill(['bearcountry.example'], fetchFn);
        assert.equal(charges.length, 0);
        assert.equal(rows.length, 1);
        assert.equal(rows[0].status, NO_STORE_DATA_STATUS);
        assert.equal(rows[0].billable, false);
        assert.equal(rows[0].errorCode, 'NO_STORE_DATA');
        assert.equal(rows[0].platform, 'Unknown');
        assert.equal(totals.chargedEvents, 0);
        assert.equal(totals.succeeded, 0);
        assert.equal(totals.failed, 1);
    });

    it('non-store redirect to a platform corporate homepage (shopify.io -> shopify.com) -> non_store, $0', async () => {
        const fetchFn = router({
            'https://shopify.io/': html('https://shopify.io/', SHOPIFY_CORPORATE, {}, 'https://www.shopify.com/'),
        });
        const { charges, rows } = await bill(['shopify.io'], fetchFn);
        assert.equal(charges.length, 0);
        assert.equal(rows[0].status, NON_STORE_STATUS);
        assert.equal(rows[0].billable, false);
        assert.equal(rows[0].errorCode, 'NON_STORE');
        assert.equal(rows[0].domain, 'shopify.com');
        assert.match(rows[0].error, /shopify\.io redirects there/);
    });

    it('cross-domain redirect to a page with no platform and no storefront signal -> non_store, $0', async () => {
        const fetchFn = router({
            'https://parked.example/': html('https://parked.example/', '<html><head><title>Welcome</title></head><body>Hi</body></html>', {}, 'https://landing.other/'),
        });
        const { charges, rows } = await bill(['parked.example'], fetchFn);
        assert.equal(charges.length, 0);
        assert.equal(rows[0].status, NON_STORE_STATUS);
        assert.equal(rows[0].billable, false);
    });

    it('socials-only headless Hydrogen page (Cloudflare only, no theme/catalog/contacts) -> no_store_data, $0', async () => {
        const fetchFn = router({ 'https://headless-socials.example/': html('https://headless-socials.example/', HYDROGEN_SOCIALS_ONLY, HYDROGEN_HEADERS) });
        const { charges, rows } = await bill(['headless-socials.example'], fetchFn);
        assert.equal(charges.length, 0);
        const row = rows[0];
        assert.equal(row.status, NO_STORE_DATA_STATUS);
        assert.equal(row.billable, false);
        assert.equal(row.platform, 'Shopify');
        assert.equal(row.isHydrogenHeadless, true);
        assert.deepEqual(row.apps, ['Cloudflare']);
        assert.ok(row.socials.instagram, 'found fields are kept on the free row');
    });

    it('legitimate Shopify, WooCommerce and headless stores (with catalog/apps/contacts) stay ok and are billed once each', async () => {
        const fetchFn = router({
            'https://real-store.example/': html('https://real-store.example/', SHOPIFY_STORE, { 'x-shopid': '42' }),
            'https://woo.example/': html('https://woo.example/', WOO_STORE),
            // Headless Hydrogen with real data: a catalog and a GA4 tag and a contact email
            'https://headless.example/': html('https://headless.example/', HEADLESS_REAL, HYDROGEN_HEADERS),
            'https://headless.example/products.json?limit=250': json('x', products(3)),
            // Headless with a catalog only: the catalog alone is storefront data
            'https://catalog-only.example/': html('https://catalog-only.example/', HYDROGEN_SOCIALS_ONLY, HYDROGEN_HEADERS),
            'https://catalog-only.example/products.json?limit=250': json('x', products(2)),
        });
        const domains = ['real-store.example', 'woo.example', 'headless.example', 'catalog-only.example'];
        const { charges, rows, totals } = await bill(domains, fetchFn);
        const byDomain = Object.fromEntries(rows.map((r) => [r.domain, r]));
        for (const d of domains) {
            assert.equal(byDomain[d]?.status, 'ok', `${d}: ${byDomain[d]?.error}`);
            assert.equal(byDomain[d].billable, true, d);
        }
        assert.equal(byDomain['real-store.example'].platform, 'Shopify');
        assert.equal(byDomain['woo.example'].platform, 'WooCommerce');
        assert.equal(byDomain['headless.example'].isHydrogenHeadless, true);
        assert.equal(byDomain['catalog-only.example'].productSampleCount, 2);
        assert.equal(charges.length, 4);
        assert.equal(new Set(charges.map((c) => c.idempotencyKey)).size, 4);
        assert.equal(totals.chargedEvents, 4);
    });

    it('a free no-data row is recorded once in RUN_STATE and never charged on resume', async () => {
        const store = new Map();
        const fetchFn = router({
            'https://bearcountry.example/': html('https://bearcountry.example/', NEAR_EMPTY),
            'https://real-store.example/': html('https://real-store.example/', SHOPIFY_STORE, { 'x-shopid': '42' }),
        });
        const charges = [];
        const rows = [];
        const segment = () => executeRun({
            domains: ['bearcountry.example', 'real-store.example'],
            maxConcurrency: 2,
            isPpe: true,
            analyze: (d) => analyzeStore(d, { ...ANALYZE, fetchFn }),
            charge: async (o) => {
                charges.push(o);
                return { chargedCount: 1, eventChargeLimitReached: false };
            },
            pushData: async (r) => {
                rows.push(r);
            },
            getValue: async (k) => (store.has(k) ? structuredClone(store.get(k)) : null),
            setValue: async (k, v) => {
                store.set(k, structuredClone(v));
            },
            logger: quiet,
            runId: 'run-t053',
        });
        await segment();
        const summary = await segment(); // resurrect: nothing left to do
        assert.deepEqual(store.get(STATE_KEY).done, { 'bearcountry.example': 'error', 'real-store.example': 'ok' });
        assert.equal(charges.length, 1);
        assert.equal(rows.length, 2);
        assert.equal(summary.chargedEvents, 1);
        assert.equal(summary.failed, 1);
        assert.equal(summary.remainingDomains, 0);
    });
});

describe('T-053 storefront evidence rules', () => {
    const base = { status: 'ok', billable: true, inputDomain: 'brand.example', domain: 'brand.example', platform: 'Unknown', apps: [], pixels: [], payments: [], emails: [], phones: [], socials: {}, catalog: {} };

    it('each storefront signal alone keeps a row billable', () => {
        const cases = {
            theme: { themeName: 'Dawn' },
            catalog: { productSampleCount: 5, catalog: { accessible: true, productSampleCount: 5 } },
            sitemap: { catalog: { sitemapProductCount: 40 } },
            apps: { apps: ['Klaviyo'] },
            payments: { payments: ['PayPal'] },
            emails: { emails: ['hi@brand.example'] },
            phones: { phones: ['+1 555 123 4567'] },
            platform: { platform: 'Magento' },
        };
        for (const [name, extra] of Object.entries(cases)) {
            assert.equal(assessStoreData({ ...base, ...extra }), null, name);
        }
    });

    it('infrastructure apps, socials, a title and a bare Shopify label are not storefront data', () => {
        const row = { ...base, platform: 'Shopify', apps: ['Cloudflare'], socials: { instagram: 'x' }, title: 'Brand' };
        assert.deepEqual(storefrontEvidence(row), []);
        assert.equal(assessStoreData(row).status, NO_STORE_DATA_STATUS);
    });

    it('platform vendor homepages are non_store whatever they contain; merchant subdomains are not', () => {
        const vendor = { ...base, domain: 'shopify.com', inputDomain: 'shopify.com', apps: ['Google Tag Manager', 'Shop Pay'], emails: ['press@shopify.com'] };
        assert.equal(assessStoreData(vendor).status, NON_STORE_STATUS);
        const merchant = { ...base, domain: 'brand.myshopify.com', inputDomain: 'brand.myshopify.com', themeName: 'Dawn' };
        assert.equal(assessStoreData(merchant), null);
    });

    it('never touches non-ok rows and is idempotent', () => {
        const err = { ...base, status: 'password_protected', billable: false };
        assert.equal(applyStoreDataGate(err).status, 'password_protected');
        const row = applyStoreDataGate({ ...base });
        assert.equal(row.status, NO_STORE_DATA_STATUS);
        assert.equal(applyStoreDataGate(row).status, NO_STORE_DATA_STATUS);
    });
});

describe('T-053 schema, deploy spec and copy integrity', () => {
    const actor = readJson('../.actor/actor.json');
    const output = readJson('../.actor/output_schema.json');
    const dataset = readJson('../.actor/dataset_schema.json');
    const input = readJson('../.actor/input_schema.json');
    const spec = readJson('../docs/APIFY_DEPLOY_SPEC.json');
    const readme = read('../README.md');
    const files = ['../.actor/actor.json', '../.actor/input_schema.json', '../.actor/dataset_schema.json', '../.actor/output_schema.json', '../docs/APIFY_DEPLOY_SPEC.json', '../README.md'];

    it('output schema is valid (actorOutputSchemaVersion 1) and registered in actor.json', () => {
        assert.equal(output.actorOutputSchemaVersion, 1);
        assert.equal(actor.output, './output_schema.json');
        for (const [name, prop] of Object.entries(output.properties)) {
            assert.equal(prop.type, 'string', name);
            assert.match(prop.template, /^\{\{links\.apiDefault(Dataset|KeyValueStore)Url\}\}/, name);
        }
    });

    it('charge event copy matches the gate: every listed signal alone is billable, also on an Unknown platform', () => {
        const row = { status: 'ok', inputDomain: 'a.example', domain: 'a.example', platform: 'Unknown' };
        assert.equal(assessStoreData(row)?.status, 'no_store_data');
        for (const signal of [
            { themeName: 'Dawn' }, { productSampleCount: 3 }, { apps: ['Klaviyo'] }, { pixels: ['Meta Pixel'] },
            { payments: ['PayPal'] }, { primaryEmail: 'hi@a.example' }, { phones: ['+15550100'] }, { platform: 'WooCommerce' },
        ]) {
            assert.equal(assessStoreData({ ...row, ...signal }), null, JSON.stringify(signal));
        }
    });

    it('no "harged" typo anywhere, and the charge event covers every detected platform', () => {
        for (const f of files) assert.equal(/\bharged\b/i.test(read(f)), false, f);
        assert.equal(
            spec.ppe_event['store-analyzed'].eventDescription,
            'Charged once per site that is successfully analyzed and returns store data (theme, catalog, apps, pixels, payments, email, phone or a detected platform). Failed, blocked, password-protected, closed, and no-store-data rows cost $0.',
        );
    });

    it('no apify-default-dataset-item event in the Actor files or the spec events', () => {
        for (const f of files.filter((x) => x.includes('.actor/'))) assert.equal(/apify-default-dataset-item/.test(read(f)), false, f);
        assert.deepEqual(Object.keys(spec.ppe_event), ['store-analyzed']);
    });

    it('dataset schema lists the free no-data statuses', () => {
        const status = dataset.fields.properties.status;
        for (const s of ['ok', 'error', 'password_protected', 'store_closed', NO_STORE_DATA_STATUS, NON_STORE_STATUS]) assert.ok(status.enum.includes(s), s);
        assert.ok(readme.includes('`no_store_data`') && readme.includes('`non_store`'));
    });

    it('speed claim matches the round-2 measurement; the old 2 s claim is gone', () => {
        assert.equal(/About 2 s per store|225 stores in about 7 minutes|1\.8 s per store/.test(readme + JSON.stringify(spec)), false);
        assert.ok(readme.includes('3.3 s per store'));
        assert.ok(readme.includes('about 220 stores in about 12 minutes'));
        assert.ok(readme.includes('11.5 s'));
        assert.ok(JSON.stringify(spec).includes('3.3 s per store'));
    });

    it('512 MB caveat (about 18% fewer stores) is stated in README, input schema and deploy spec', () => {
        for (const [name, text] of [['README', readme], ['input_schema', JSON.stringify(input)], ['spec', JSON.stringify(spec)]]) {
            assert.ok(/512 MB/.test(text), name);
            assert.ok(/18%/.test(text), name);
            assert.ok(/169/.test(text) && /200/.test(text), name);
        }
        assert.equal(actor.minMemoryMbytes, 512);
        assert.equal(actor.defaultMemoryMbytes, 1024);
    });

    it('sitemapProductCount is not called an exact total', () => {
        for (const f of files) assert.equal(/exact totals?/i.test(read(f)), false, f);
        assert.match(readme, /multi-locale or duplicate child sitemaps can be overcounted/);
    });

    it('Public Beta notice, canonical slug and repo link stay; no cheapening wrapper phrases', () => {
        assert.ok(readme.includes('**Public Beta:**'));
        assert.ok(readme.includes('https://mcp.apify.com/?actors=velagrid/shopify-store-xray'));
        assert.ok(readme.includes('https://github.com/velagridlabs/shopify-store-xray'));
        const copy = files.map(read).join('\n');
        for (const banned of [/lightweight wrapper/i, /thin wrapper/i, /simple wrapper/i, /no browser, no proxies/i, /reads live from the (free|official) open API/i]) {
            assert.equal(banned.test(copy), false, String(banned));
        }
    });
});
