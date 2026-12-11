#!/usr/bin/env node
/**
 * Peak-RSS stress test for multi-MB homepages (T-040).
 *
 * Starts a local HTTP server (in a child process, so its buffers do not count) that serves gzip
 * Shopify-like stores: a 5.6 MiB homepage modelled on the largest page of the 2026-12-09 field
 * benchmark (inline scripts and styles ~74% of the bytes, the webPixelsConfigList 2.9 MiB in,
 * non-Latin-1 text so V8 keeps it as a two-byte string), contact pages, /meta.json and a
 * 1,000-product /products.json in pages of 250. Then it analyzes the stores with the real
 * download path (executePinnedRequest: socket, gunzip, byte caps) at the Actor's concurrency and
 * samples the RSS of this process.
 *
 * Usage:
 *   node --max-old-space-size=614 scripts/stress_memory.mjs [--stores 30] [--concurrency 5] [--page-mib 5.6] [--json]
 *   (614 MB is the V8 heap start.sh gives a 1024 MB run; 307 MB for a 512 MB run)
 */
import { fork } from 'node:child_process';
import http from 'node:http';
import zlib from 'node:zlib';
import fs from 'node:fs';
import path from 'node:path';
import v8 from 'node:v8';
import { fileURLToPath, pathToFileURL } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, '..');

function arg(name, fallback) {
    const i = process.argv.indexOf(`--${name}`);
    return i === -1 ? fallback : process.argv[i + 1];
}

/** A Shopify-like homepage of about `targetBytes` UTF-8 bytes. */
export function buildBigHomepage(targetBytes, store = 'big-brand.example') {
    const pixelList = fs
        .readFileSync(path.join(ROOT, 'test/fixtures/t040/webpixels_dreamdrive.co.za.txt'), 'utf8')
        .trim();
    const head = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Big Brand – Official Store</title>
<meta name="description" content="Big Brand official store – free shipping over €50.">
<meta property="og:site_name" content="Big Brand">
<script>var Shopify = Shopify || {};Shopify.shop = "big-brand.myshopify.com";Shopify.locale = "en";Shopify.currency = {"active":"EUR","rate":"1.0"};Shopify.country = "DE";Shopify.theme = {"name":"Dawn – 2026","id":140000000001,"schema_name":"Dawn","schema_version":"15.0.0","theme_store_id":887};</script>
<link rel="stylesheet" href="//cdn.shopify.com/s/files/1/0001/t/1/assets/base.css">
`;
    const tail = `<footer><p>Kontakt: <a href="mailto:service@${store}">service@${store}</a> · Tel. +49 30 1234567</p>
<a href="https://www.instagram.com/bigbrand">Instagram</a> <a href="https://www.facebook.com/bigbrand">Facebook</a>
<a href="/pages/contact">Contact us</a> <a href="/policies/legal-notice">Impressum</a></footer></body></html>`;
    const chunks = [head];
    let size = Buffer.byteLength(head) + Buffer.byteLength(tail);
    let pixelsPlaced = false;
    let i = 0;
    while (size < targetBytes) {
        i += 1;
        // ~74% heavy markup (scripts, styles, SVG) and ~26% product-grid markup, like the 5.6 MB page
        const script = `<script>window.__sections_${i}=${JSON.stringify({ id: i, html: `Größe – “${'x'.repeat(2400)}”`, blocks: Array.from({ length: 20 }, (_, k) => ({ k, t: 'Schöne Grüße € ✓' })) })};</script>\n`;
        const style = `<style>.card-${i}{display:grid;gap:4px}.card-${i} .price{color:#111}${'.u{margin:0}'.repeat(60)}</style>\n`;
        const svg = `<svg viewBox="0 0 24 24"><path d="${'M1 1L2 2'.repeat(80)}"/></svg>\n`;
        const card = `<div class="grid__item"><div class="card"><a href="/products/item-${i}" class="card__link"><img src="//cdn.shopify.com/s/files/1/0001/products/${i}.jpg" alt="Produkt ${i} – Größe M" width="533" height="533" loading="lazy"></a><h3 class="card__heading">Produkt ${i} – “Edition”</h3><span class="price">€ ${(i % 300) + 9},95</span></div></div>\n`;
        let block = script + style + svg + card + card;
        if (!pixelsPlaced && size + Buffer.byteLength(block) > targetBytes * 0.52) {
            block += `<script id="web-pixels-manager-setup">(function e(e,d,r,n,o){})({shopId: 1,storefrontBaseUrl: "https://${store}",${pixelList},isMerchantRequest: false});</script>\n`;
            pixelsPlaced = true;
        }
        chunks.push(block);
        size += Buffer.byteLength(block);
    }
    chunks.push(tail);
    return chunks.join('');
}

function buildProductsPage(page, perPage, total) {
    const start = (page - 1) * perPage;
    const n = Math.max(0, Math.min(perPage, total - start));
    const products = Array.from({ length: n }, (_, k) => {
        const id = start + k + 1;
        return {
            id,
            title: `Produkt ${id}`,
            handle: `item-${id}`,
            body_html: `<p>${'Beschreibung mit Umlauten äöü. '.repeat(80)}</p>`,
            vendor: `Vendor ${id % 7}`,
            product_type: `Type ${id % 5}`,
            updated_at: '2026-12-01T10:00:00+01:00',
            variants: Array.from({ length: 4 }, (_, v) => ({ id: id * 10 + v, price: `${(id % 300) + 9}.95`, available: v % 2 === 0 })),
            images: Array.from({ length: 3 }, (_, m) => ({ src: `https://cdn.shopify.com/s/files/1/0001/products/${id}_${m}.jpg` })),
        };
    });
    return JSON.stringify({ products });
}

function serve({ pageBytes, products }) {
    const home = zlib.gzipSync(buildBigHomepage(pageBytes));
    const contact = zlib.gzipSync(
        `<html><body>${'<div class="rte"><p>Unsere Öffnungszeiten – Mo–Fr.</p></div>'.repeat(4000)}<a href="mailto:hilfe@big-brand.example">hilfe</a></body></html>`,
    );
    const productPages = new Map();
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, 'http://localhost');
        const send = (status, type, body, gz = true) => {
            res.writeHead(status, { 'content-type': type, ...(gz ? { 'content-encoding': 'gzip' } : {}), 'x-shopid': '1' });
            res.end(body);
        };
        if (url.pathname === '/') return send(200, 'text/html; charset=utf-8', home);
        if (url.pathname === '/meta.json') {
            return send(200, 'application/json', JSON.stringify({ name: 'Big Brand', currency: 'EUR', country: 'DE', myshopify_domain: 'big-brand.myshopify.com', published_products_count: products }), false);
        }
        if (url.pathname === '/products.json') {
            const limit = Number(url.searchParams.get('limit') || 30);
            const page = Number(url.searchParams.get('page') || 1);
            const key = `${limit}:${page}`;
            if (!productPages.has(key)) productPages.set(key, zlib.gzipSync(buildProductsPage(page, limit, products)));
            return send(200, 'application/json', productPages.get(key));
        }
        if (url.pathname.startsWith('/pages/') || url.pathname.startsWith('/policies/')) return send(200, 'text/html', contact);
        return send(404, 'text/html', '<html><body>Not found</body></html>', false);
    });
    server.listen(0, '127.0.0.1', () => process.send?.({ port: server.address().port, homepageBytes: zlib.gunzipSync(home).length }));
}

async function main() {
    const stores = Number(arg('stores', 30));
    const concurrency = Number(arg('concurrency', 5));
    const pageBytes = Math.round(Number(arg('page-mib', 5.6)) * 1024 * 1024);
    const products = Number(arg('products', 1000));
    const asJson = process.argv.includes('--json');

    const child = fork(fileURLToPath(import.meta.url), ['--serve', '--page-bytes', String(pageBytes), '--products', String(products)], { stdio: ['ignore', 'inherit', 'inherit', 'ipc'] });
    const { port, homepageBytes } = await new Promise((resolve, reject) => {
        child.once('message', resolve);
        child.once('exit', (code) => reject(new Error(`server exited (${code})`)));
    });

    const { analyzeStore } = await import('../src/analyzer.js');
    const { executePinnedRequest, MAX_BODY_BYTES } = await import('../src/ssrf.js');
    const fetchFn = async (url, opts = {}) => {
        const target = new URL(url);
        target.protocol = 'http:';
        target.host = `127.0.0.1:${port}`;
        const res = await executePinnedRequest(target, [{ address: '127.0.0.1', family: 4 }], {
            timeoutMs: opts.timeoutMs ?? 20000,
            maxBodyBytes: opts.maxBodyBytes ?? MAX_BODY_BYTES,
            headers: { 'Accept-Encoding': 'gzip', Accept: opts.accept ?? 'text/html' },
        });
        return { url, finalUrl: url, ...res };
    };

    let peakRss = 0;
    let peakHeap = 0;
    const sample = () => {
        const m = process.memoryUsage();
        peakRss = Math.max(peakRss, m.rss);
        peakHeap = Math.max(peakHeap, m.heapUsed);
    };
    const timer = setInterval(sample, 10);
    const baselineRss = process.memoryUsage().rss;

    const started = Date.now();
    const results = [];
    let next = 0;
    await Promise.all(
        Array.from({ length: concurrency }, async () => {
            while (next < stores) {
                const i = next++;
                const r = await analyzeStore(`https://store${i}.example`, { fetchFn, verifyEmailMx: false, requestTimeoutMs: 20000 });
                sample();
                results.push(r);
            }
        }),
    );
    clearInterval(timer);
    sample();
    child.kill();

    const ok = results.filter((r) => r.status === 'ok');
    const summary = {
        stores,
        concurrency,
        homepageMiB: Number((homepageBytes / 1048576).toFixed(2)),
        heapLimitMiB: Math.round(v8.getHeapStatistics().heap_size_limit / 1048576),
        ok: ok.length,
        errors: results.filter((r) => r.status !== 'ok').map((r) => r.errorCode),
        allPixelsFound: ok.every((r) => ['Meta Pixel', 'TikTok Pixel', 'Google Analytics 4', 'Google Ads'].every((p) => r.pixels.includes(p))),
        allFooterEmailsFound: ok.every((r) => r.emails.includes('service@big-brand.example')),
        catalogSample: ok[0]?.productSampleCount ?? null,
        catalogTruncated: ok[0]?.catalogTruncated ?? null,
        baselineRssMiB: Math.round(baselineRss / 1048576),
        peakRssMiB: Math.round(peakRss / 1048576),
        peakHeapUsedMiB: Math.round(peakHeap / 1048576),
        elapsedMs: Date.now() - started,
    };
    if (asJson) process.stdout.write(`${JSON.stringify(summary)}\n`);
    else console.log(summary);
}

// Run only as a script (tests import buildBigHomepage)
const isEntryPoint = Boolean(process.argv[1]) && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;
if (isEntryPoint && process.argv.includes('--serve')) {
    serve({ pageBytes: Number(arg('page-bytes', 5.6 * 1048576)), products: Number(arg('products', 1000)) });
} else if (isEntryPoint) {
    main().catch((err) => {
        console.error(err);
        process.exit(1);
    });
}
