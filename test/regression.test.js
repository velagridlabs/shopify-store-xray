import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import zlib from 'node:zlib';
import * as cheerio from 'cheerio';

import { executePinnedRequest, isBlockedIp } from '../src/ssrf.js';
import { detectTechnologies, extractShopifyMetadata } from '../src/signatures.js';
import { extractEmails } from '../src/email_mx.js';
import { analyzeStore, discoverContactUrls, extractSocialLinks, normalizeStoreInput } from '../src/analyzer.js';
import { CHARGE_EVENT_NAME, runBilledPipeline, sanitizeDomains } from '../src/main.js';

/** Start a loopback server, run fn(port), and always tear it down. */
async function withServer(server, host, fn) {
    const sockets = new Set();
    server.on('connection', (socket) => {
        sockets.add(socket);
        socket.on('close', () => sockets.delete(socket));
        socket.on('error', () => {});
    });
    await new Promise((resolve) => server.listen(0, host, resolve));
    try {
        return await fn(server.address().port);
    } finally {
        for (const socket of sockets) socket.destroy();
        await new Promise((resolve) => server.close(resolve));
    }
}

const loopback = [{ address: '127.0.0.1', family: 4 }];
const requestOpts = (extra = {}) => ({ timeoutMs: 3000, maxBodyBytes: 64 * 1024, headers: {}, ...extra });

describe('SSRF address coverage', () => {
    it('blocks non-global and reserved addresses', () => {
        for (const ip of ['5f00::1', '4000::1', '3fff::1', '2001:2::1', '200::1', '168.63.129.16']) {
            assert.equal(isBlockedIp(ip), true, ip);
        }
        for (const ip of ['2606:4700::1111', '2001:4860:4860::8888', '2400:cb00::1', '168.63.129.17']) {
            assert.equal(isBlockedIp(ip), false, ip);
        }
    });
});

describe('Pinned request socket handling', () => {
    it('connects to the pinned IP while keeping the original Host header', async () => {
        const server = http.createServer((req, res) => res.end(req.headers.host));
        await withServer(server, '127.0.0.1', async (port) => {
            const res = await executePinnedRequest(new URL(`http://shop.example:${port}/`), loopback, requestOpts());
            assert.equal(res.body, `shop.example:${port}`);
        });
    });

    it('handles bracketed IPv6 literal URLs', async (t) => {
        const server = http.createServer((req, res) => res.end('v6'));
        try {
            await withServer(server, '::1', async (port) => {
                const res = await executePinnedRequest(
                    new URL(`http://[::1]:${port}/`),
                    [{ address: '::1', family: 6 }],
                    requestOpts(),
                );
                assert.equal(res.body, 'v6');
            });
        } catch (err) {
            if (err.code !== 'EADDRNOTAVAIL') throw err;
            t.skip('IPv6 loopback unavailable');
        }
    });

    it('closes the socket on a redirect with an endless body', async () => {
        let closed;
        const serverSawClose = new Promise((resolve) => { closed = resolve; });
        const server = http.createServer((req, res) => {
            res.writeHead(302, { location: 'https://elsewhere.example/' });
            const pump = setInterval(() => res.write('x'.repeat(1024)), 5);
            res.on('close', () => { clearInterval(pump); closed(true); });
        });
        await withServer(server, '127.0.0.1', async (port) => {
            const res = await executePinnedRequest(new URL(`http://a.example:${port}/`), loopback, requestOpts());
            assert.equal(res.statusCode, 302);
            const timeout = new Promise((resolve) => setTimeout(resolve, 2000, false).unref());
            assert.equal(await Promise.race([serverSawClose, timeout]), true, 'socket was left open');
        });
    });

    it('rejects decompression bombs, stalls, truncated bodies and bare protocol upgrades', async () => {
        const bomb = zlib.gzipSync(Buffer.alloc(5 * 1024 * 1024));
        const server = http.createServer((req, res) => {
            if (req.url === '/bomb') {
                res.writeHead(200, { 'content-encoding': 'gzip' });
                res.end(bomb);
            } else if (req.url === '/truncated') {
                res.writeHead(200, { 'content-length': '1000' });
                res.write('abc', () => res.socket.destroy());
            } else if (req.url === '/upgrade') {
                req.socket.end('HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n');
            }
        });
        await withServer(server, '127.0.0.1', async (port) => {
            const get = (path, extra) =>
                executePinnedRequest(new URL(`http://a.example:${port}${path}`), loopback, requestOpts(extra));
            await assert.rejects(get('/bomb'), { code: 'BODY_TOO_LARGE' });
            await assert.rejects(get('/stall', { timeoutMs: 200 }), { code: 'TIMEOUT' });
            await assert.rejects(get('/truncated'));
            await assert.rejects(get('/upgrade', { timeoutMs: 500 }));
        });
    });
});

describe('Hostile input performance and robustness', () => {
    const fill = (unit) => unit.repeat(Math.ceil(200_000 / unit.length));
    const within = (label, fn) => {
        const started = Date.now();
        fn();
        assert.ok(Date.now() - started < 2000, `${label} took ${Date.now() - started}ms`);
    };

    it('does not backtrack catastrophically on crafted pages', () => {
        within('meta generator', () => detectTechnologies(`<meta ${fill('name="generator" ')}`));
        within('window.router', () => detectTechnologies(fill('window.router={')));
        within('tidio', () => detectTechnologies(fill('tidio.co/')));
        within('Shopify.currency', () => extractShopifyMetadata(fill('Shopify.currency={')));
        const mailto = `<a href="mailto:${'.'.repeat(200_000)}a">x</a>`;
        within('mailto', () => extractEmails(mailto, cheerio.load(mailto)));
        const slashes = cheerio.load(`<a href="https://x.com/${'/'.repeat(200_000)}a">contact</a>`);
        within('social slashes', () => extractSocialLinks(slashes));
        within('contact slashes', () => discoverContactUrls(slashes, 'https://x.com/', false));
    });

    it('still detects signatures after bounding the patterns', () => {
        const apps = detectTechnologies(
            '<script src="https://code.tidio.co/x.js"></script><script src="https://www.aftership.com/a/widget.js"></script>',
        ).apps;
        assert.ok(apps.includes('Tidio') && apps.includes('AfterShip'));
        assert.equal(extractShopifyMetadata('Shopify.currency = {"active":"GBP","rate":"1.0"};').currency, 'GBP');
    });

    it('extracts an email that ends a sentence', () => {
        const $ = cheerio.load('<p>Write to hello@brand.io. Or sales@brand.co.uk.</p>');
        assert.deepEqual(extractEmails('', $).map((e) => e.email), ['hello@brand.io', 'sales@brand.co.uk']);
    });

    it('treats host:port input as a host, not a URL scheme', () => {
        assert.equal(normalizeStoreInput('allbirds.com:443').domain, 'allbirds.com');
        assert.throws(() => normalizeStoreInput('javascript:alert(1)'));
    });
});

const page = (overrides = {}) => async (url) => ({
    finalUrl: url,
    statusCode: 200,
    headers: { 'content-type': 'text/html; charset=utf-8' },
    body: '<html><body>Hello</body></html>',
    ...overrides,
});
const offline = { checkCatalog: false, extractContacts: false, verifyEmailMx: false };

describe('Only real storefronts count as success (billable)', () => {
    const cases = [
        ['HTTP_403', { statusCode: 403 }],
        ['HTTP_503', { statusCode: 503 }],
        ['HTTP_202', { statusCode: 202 }],
        ['HTTP_301', { statusCode: 301, body: '' }],
        ['EMPTY_RESPONSE', { body: '  ' }],
        ['NOT_HTML', { headers: { 'content-type': 'application/json' }, body: '{"a":1}' }],
        ['NOT_HTML', { headers: {}, body: 'plain text' }],
        ['BOT_CHALLENGE', { headers: { 'content-type': 'text/html', 'cf-mitigated': 'challenge' } }],
        ['HTML_TOO_DEEP', { body: '<div>'.repeat(100_000) }],
    ];

    it('reports unusable homepages as errors', async () => {
        for (const [code, overrides] of cases) {
            const result = await analyzeStore('shop.example', { ...offline, fetchFn: page(overrides) });
            assert.equal(result.status, 'error', code);
            assert.equal(result.errorCode, code);
        }
    });

    it('turns unexpected analysis exceptions into an error row', async () => {
        const result = await analyzeStore('shop.example', {
            fetchFn: page(),
            checkCatalog: false,
            extractContacts: false,
            verifyMxFn: async () => { throw new Error('boom'); },
        });
        assert.equal(result.status, 'error');
        assert.equal(result.domain, 'shop.example');
    });

    it('caps page-controlled output and the number of MX lookups', async () => {
        const body = `<html><head><title>${'t'.repeat(5000)}</title></head><body>${
            Array.from({ length: 500 }, (_, i) => `u@d${i}.io`).join(' ')
        }</body></html>`;
        let lookups = 0;
        const result = await analyzeStore('shop.example', {
            fetchFn: page({ body }),
            checkCatalog: false,
            extractContacts: false,
            verifyMxFn: async () => { lookups += 1; return { mxValid: true, mxStatus: 'valid', mxRecords: [] }; },
        });
        assert.equal(result.status, 'ok');
        assert.equal(result.emails.length, 50);
        assert.ok(lookups <= 51);
        assert.equal(result.title.length, 500);
    });

    it('produces success and error rows that satisfy the dataset schema types', async () => {
        const { fields } = JSON.parse(fs.readFileSync(new URL('../.actor/dataset_schema.json', import.meta.url)));
        const matches = (value, type) => {
            if (type === 'null') return value === null;
            if (type === 'array') return Array.isArray(value);
            if (type === 'integer') return Number.isInteger(value);
            if (type === 'object') return value !== null && typeof value === 'object' && !Array.isArray(value);
            return typeof value === type;
        };
        const rows = [
            await analyzeStore('http://127.0.0.1/', offline),
            await analyzeStore('file:///etc/passwd', offline),
            await analyzeStore('shop.example', { ...offline, fetchFn: page() }),
        ];
        for (const row of rows) {
            for (const [key, spec] of Object.entries(fields.properties)) {
                if (!(key in row)) continue;
                assert.ok([spec.type].flat().some((t) => matches(row[key], t)), `${row.status}.${key}=${row[key]}`);
            }
        }
    });
});

describe('Pay-per-Event billing', () => {
    const quiet = { info() {}, warning() {}, error() {} };

    /** Fake SDK: budget is reserved synchronously inside charge(), like ChargingManager. */
    function harness({ budget = Infinity, failing = new Set(), state = {} } = {}) {
        const charges = [];
        const rows = [];
        let remaining = budget;
        const run = (domains) => runBilledPipeline({
            domains,
            maxConcurrency: 5,
            isPpe: true,
            state,
            logger: quiet,
            getRemainingBudget: () => remaining,
            analyze: async (domain) => {
                await new Promise((resolve) => setImmediate(resolve));
                return failing.has(domain)
                    ? { status: 'error', domain, errorCode: 'HTTP_403' }
                    : { status: 'ok', domain, emails: [] };
            },
            charge: async (options) => {
                charges.push(options);
                remaining -= 1;
                return { chargedCount: 1, eventChargeLimitReached: remaining <= 0 };
            },
            pushData: async (row) => { rows.push(row); },
        });
        return { run, charges, rows, state };
    }

    const domains = Array.from({ length: 10 }, (_, i) => `s${i}.example`);

    it('never charges failed stores', async () => {
        const h = harness({ failing: new Set(['s1.example', 's2.example']) });
        const totals = await h.run(domains);
        assert.equal(h.charges.length, 8);
        assert.equal(h.charges[0].eventName, CHARGE_EVENT_NAME);
        assert.equal(h.charges[0].count, 1);
        // Deterministic per-item idempotency key, distinct per store
        assert.match(h.charges[0].idempotencyKey, /^local-store-analyzed-[0-9a-f]{32}$/);
        assert.equal(new Set(h.charges.map((c) => c.idempotencyKey)).size, 8);
        assert.equal(totals.failed, 2);
        assert.equal(h.rows.length, 10);
    });

    it('never exceeds the budget under concurrency', async () => {
        const h = harness({ budget: 2 });
        const totals = await h.run(domains);
        assert.equal(h.charges.length, 2);
        assert.equal(h.rows.length, 2);
        assert.equal(totals.chargeLimitReached, true);
        assert.equal(totals.skippedDueToBudget, 8);
    });

    it('does not re-charge stores already billed before a migration/restart', async () => {
        const state = {};
        await harness({ state }).run(domains.slice(0, 4));
        const resumed = harness({ state: JSON.parse(JSON.stringify(state)) });
        const totals = await resumed.run(domains);
        assert.equal(resumed.charges.length, 6);
        assert.equal(totals.succeeded, 10);
        assert.equal(totals.chargedEvents, 10);
    });

    it('collapses URL variants of one store into a single billable entry', () => {
        assert.deepEqual(
            sanitizeDomains(['allbirds.com', 'https://allbirds.com', 'http://www.allbirds.com/pages/x', 'ALLBIRDS.COM.']),
            ['allbirds.com'],
        );
        assert.equal(sanitizeDomains(['a.com', 'b.a.com', 'file:///etc/passwd', 'ftp://a.com']).length, 4);
    });

    const okAnalyze = async (domain) => ({ status: 'ok', domain, emails: [] });

    it('still delivers the row when the charge call throws after the platform billed it', async () => {
        const rows = [];
        const totals = await runBilledPipeline({
            domains: ['a.example'], maxConcurrency: 1, isPpe: true, state: {}, logger: quiet,
            getRemainingBudget: () => 10, analyze: okAnalyze,
            charge: async () => { throw new Error('timeout of 30000ms exceeded'); },
            pushData: async (row) => { rows.push(row); },
        });
        assert.equal(rows.length, 1);
        assert.equal(totals.succeeded, 1);
        assert.equal(totals.failed, 0);
    });

    it('retries a transient pushData failure so a billed row is not lost', async () => {
        const rows = [];
        let calls = 0;
        const totals = await runBilledPipeline({
            domains: ['a.example'], maxConcurrency: 1, isPpe: true, state: {}, logger: quiet,
            getRemainingBudget: () => 10, analyze: okAnalyze,
            charge: async () => ({ chargedCount: 1, eventChargeLimitReached: false }),
            pushData: async (row) => {
                calls += 1;
                if (calls === 1) throw new Error('timeout of 30000ms exceeded');
                rows.push(row);
            },
        });
        assert.equal(calls, 2);
        assert.equal(rows.length, 1);
        assert.equal(totals.chargedEvents, 1);
        assert.equal(totals.succeeded, 1);
    });
});
