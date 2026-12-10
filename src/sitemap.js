/**
 * Bounded Shopify sitemap "catalog velocity" probe.
 *
 * Fetches `/sitemap.xml` (a sitemap index on Shopify) and a hard-capped number of child
 * product/collection sitemaps to derive:
 *   - sitemapProductCount     total `/products/` URLs across ALL product sitemaps
 *   - sitemapCollectionCount  total `/collections/` URLs across ALL collection sitemaps
 *   - newestCollectionAt      newest `<lastmod>` seen in the collection sitemaps (UTC ISO-8601)
 *
 * Safety model:
 *   - every fetch goes through the injected `fetchFn` (production: `safeFetch` from ssrf.js,
 *     which DNS-validates + IP-pins every hop and caps redirects/body size/time)
 *   - child `<loc>` URLs must be http(s), same host as the store (www-insensitive), same port,
 *     `.xml` paths, with no credentials; they are rebuilt on the store origin before fetching
 *   - the final URL after redirects must stay on the store host
 *   - the XML is scanned with linear `indexOf` passes (no XML parser => no XXE / entity
 *     expansion / billion-laughs, no regex backtracking); DOCTYPE/ENTITY documents are rejected
 *   - at most MAX_PRODUCT_SITEMAPS + MAX_COLLECTION_SITEMAPS child fetches
 *   - any failure yields `null` for the affected metric and NEVER throws
 */

export const MAX_SITEMAP_INDEX_BYTES = 1024 * 1024; // 1 MB
export const MAX_SITEMAP_CHILD_BYTES = 3 * 1024 * 1024; // 3 MB (5,000 product URLs + images)
export const MAX_PRODUCT_SITEMAPS = 5;
export const MAX_COLLECTION_SITEMAPS = 3;
// Child sitemaps in flight per store: each may be 3 MB, and parsing one yields up to 60k entries
export const SITEMAP_CHILD_CONCURRENCY = 3;
const MAX_ENTRIES_PER_DOCUMENT = 60_000;
const MAX_LOC_LENGTH = 2048;
const MAX_SITEMAP_REDIRECTS = 2;
const MIN_PLAUSIBLE_LASTMOD_MS = Date.UTC(1995, 0, 1);

/** @returns {{ productCount: null, collectionCount: null, newestCollectionAt: null }} */
export function emptySitemapMetrics() {
    return { productCount: null, collectionCount: null, newestCollectionAt: null };
}

const decodeXmlText = (text) =>
    text
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&quot;/g, '"')
        .replace(/&apos;/g, "'")
        .replace(/&amp;/g, '&');

/**
 * Forward-only tag finder: remembers the next position of `<tag>` so that entries lacking the
 * tag never trigger a rescan of the remaining document (keeps the whole scan linear).
 */
function createTagReader(xml, tag) {
    const openToken = `<${tag}>`;
    const closeToken = `</${tag}>`;
    let nextOpen = -2; // -2 = not searched yet, -1 = no more occurrences
    return (start, end) => {
        if (nextOpen === -2 || (nextOpen !== -1 && nextOpen < start)) {
            nextOpen = xml.indexOf(openToken, start);
        }
        if (nextOpen === -1 || nextOpen >= end) return null;
        const contentStart = nextOpen + openToken.length;
        const close = xml.indexOf(closeToken, contentStart);
        if (close === -1 || close > end || close - contentStart > MAX_LOC_LENGTH) return null;
        let text = xml.slice(contentStart, close).trim();
        const cdata = /^<!\[CDATA\[([\s\S]*)\]\]>$/.exec(text);
        if (cdata) text = cdata[1].trim();
        return decodeXmlText(text);
    };
}

/** Normalize a sitemap `<lastmod>` into a UTC ISO-8601 string, or null if implausible. */
export function normalizeLastmod(raw) {
    if (typeof raw !== 'string' || raw.length < 8 || raw.length > 40) return null;
    if (!/^\d{4}-\d{2}-\d{2}/.test(raw)) return null;
    const ms = Date.parse(raw);
    if (!Number.isFinite(ms) || ms < MIN_PLAUSIBLE_LASTMOD_MS) return null;
    // Tolerate clock skew of one day but ignore absurd future dates
    if (ms > Date.now() + 24 * 60 * 60 * 1000) return null;
    return new Date(ms).toISOString();
}

/**
 * Linear-time, non-validating sitemap scanner.
 *
 * @param {string} xml
 * @returns {{ kind: 'index' | 'urlset', entries: { loc: string, lastmod: string | null }[] } | null}
 *          null when the document is not a recognizable (and safe) sitemap.
 */
export function parseSitemapXml(xml) {
    if (typeof xml !== 'string' || xml.length === 0) return null;
    const head = xml.slice(0, 4096);
    // We never expand entities, but refuse DTD-bearing documents outright.
    if (/<!DOCTYPE|<!ENTITY/i.test(head)) return null;

    let kind;
    let itemTag;
    if (xml.includes('<sitemapindex')) {
        kind = 'index';
        itemTag = 'sitemap';
    } else if (xml.includes('<urlset')) {
        kind = 'urlset';
        itemTag = 'url';
    } else {
        return null;
    }

    const openToken = `<${itemTag}>`;
    const closeToken = `</${itemTag}>`;
    const readLoc = createTagReader(xml, 'loc');
    const readLastmod = createTagReader(xml, 'lastmod');
    /** @type {{ loc: string, lastmod: string | null }[]} */
    const entries = [];
    let pos = 0;

    while (entries.length < MAX_ENTRIES_PER_DOCUMENT) {
        const open = xml.indexOf(openToken, pos);
        if (open === -1) break;
        const close = xml.indexOf(closeToken, open);
        const end = close === -1 ? xml.length : close;
        const loc = readLoc(open, end);
        if (loc) {
            entries.push({ loc, lastmod: normalizeLastmod(readLastmod(open, end) ?? '') });
        }
        pos = close === -1 ? xml.length : close + closeToken.length;
        if (pos >= xml.length) break;
    }

    return { kind, entries };
}

const stripWww = (host) => host.toLowerCase().replace(/^www\./, '');

/**
 * Validate a sitemap `<loc>` against the store and rebuild it on the store origin.
 * Rejects foreign hosts, private/literal IPs (never same-host), credentials, odd ports,
 * non-http(s) schemes and non-.xml paths.
 *
 * @param {string} loc
 * @param {string} storeOrigin e.g. "https://www.shop.com"
 * @returns {string | null}
 */
export function resolveSameOriginSitemapUrl(loc, storeOrigin) {
    if (typeof loc !== 'string' || loc.length > MAX_LOC_LENGTH) return null;
    let url;
    let store;
    try {
        store = new URL(storeOrigin);
        url = new URL(loc, storeOrigin);
    } catch {
        return null;
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') return null;
    if (url.username || url.password) return null;
    if (stripWww(url.hostname) !== stripWww(store.hostname)) return null;
    if (url.port !== store.port) return null;
    if (!/\.xml$/i.test(url.pathname)) return null;
    if (url.search.length > 512) return null;
    // Rebuild on the store's own origin so scheme/host can never diverge from what was vetted
    return `${store.origin}${url.pathname}${url.search}`;
}

function pathOf(loc) {
    try {
        return new URL(loc).pathname.toLowerCase();
    } catch {
        return '';
    }
}

const isProductSitemapPath = (p) => /sitemap[_-]?products?[^/]*\.xml$/.test(p);
const isCollectionSitemapPath = (p) => /sitemap[_-]?collections?[^/]*\.xml$/.test(p);
const isProductUrlPath = (p) => /\/products\/[^/]/.test(p);
const isCollectionUrlPath = (p) => /\/collections\/[^/]/.test(p);

const maxIso = (a, b) => (a && b ? (a > b ? a : b) : a || b || null);

/**
 * @param {string} storeOrigin e.g. "https://shop.com"
 * @param {{
 *   fetchFn: Function,
 *   timeoutMs?: number,
 * }} options
 * @returns {Promise<{ productCount: number | null, collectionCount: number | null, newestCollectionAt: string | null }>}
 */
export async function fetchSitemapVelocity(storeOrigin, { fetchFn, timeoutMs = 8000 }) {
    try {
        return await probe(storeOrigin, fetchFn, timeoutMs);
    } catch {
        return emptySitemapMetrics();
    }
}

/**
 * Run `worker` over `items` with at most `limit` calls in flight; results keep the input order.
 * @template T, R
 * @param {T[]} items
 * @param {number} limit
 * @param {(item: T) => Promise<R>} worker
 * @returns {Promise<R[]>}
 */
export async function mapWithConcurrency(items, limit, worker) {
    const results = new Array(items.length);
    let next = 0;
    const lanes = Array.from({ length: Math.max(1, Math.min(limit, items.length)) }, async () => {
        while (next < items.length) {
            const i = next;
            next += 1;
            results[i] = await worker(items[i]);
        }
    });
    await Promise.all(lanes);
    return results;
}

/**
 * Reduce a parsed child sitemap to the numbers the metrics need, so the XML string and its
 * entry list (which holds slices of that string) are released as soon as the child is parsed.
 * @param {{ kind: string, entries: { loc: string, lastmod: string | null }[] } | null} doc
 * @param {(path: string) => boolean} isWantedPath
 * @returns {{ count: number, newest: string | null } | null} null unless the child is a urlset
 */
function summarizeChild(doc, isWantedPath) {
    if (!doc || doc.kind !== 'urlset') return null;
    let count = 0;
    let newest = null;
    for (const e of doc.entries) {
        if (!isWantedPath(pathOf(e.loc))) continue;
        count += 1;
        newest = maxIso(newest, e.lastmod);
    }
    return { count, newest };
}

async function fetchXml(url, storeHost, fetchFn, timeoutMs, maxBodyBytes) {
    try {
        const res = await fetchFn(url, {
            timeoutMs,
            maxBodyBytes,
            maxRedirects: MAX_SITEMAP_REDIRECTS,
            accept: 'application/xml,text/xml;q=0.9,*/*;q=0.5',
        });
        if (!res || res.statusCode !== 200 || typeof res.body !== 'string' || !res.body) return null;
        // Redirects must not leave the store host
        let finalHost;
        try {
            finalHost = new URL(res.finalUrl || url).hostname;
        } catch {
            return null;
        }
        if (stripWww(finalHost) !== storeHost) return null;
        return parseSitemapXml(res.body);
    } catch {
        return null; // timeout, SSRF rejection, oversized body, network error ...
    }
}

async function probe(storeOrigin, fetchFn, timeoutMs) {
    const metrics = emptySitemapMetrics();
    const storeHost = stripWww(new URL(storeOrigin).hostname);

    const index = await fetchXml(
        `${new URL(storeOrigin).origin}/sitemap.xml`,
        storeHost,
        fetchFn,
        timeoutMs,
        MAX_SITEMAP_INDEX_BYTES,
    );
    if (!index) return metrics;

    // Flat urlset served directly at /sitemap.xml (non-Shopify layout): count in place.
    if (index.kind === 'urlset') {
        let products = 0;
        let collections = 0;
        let newest = null;
        for (const { loc, lastmod } of index.entries) {
            const p = pathOf(loc);
            if (isProductUrlPath(p)) products += 1;
            else if (isCollectionUrlPath(p)) {
                collections += 1;
                newest = maxIso(newest, lastmod);
            }
        }
        if (products === 0 && collections === 0) return metrics;
        return { productCount: products, collectionCount: collections, newestCollectionAt: newest };
    }

    // Sitemap index: classify children by their path, validate each against the store origin.
    const productChildren = [];
    const collectionChildren = [];
    let productRejected = false;
    let collectionRejected = false;
    let collectionIndexLastmod = null;

    for (const { loc, lastmod } of index.entries) {
        const p = pathOf(loc);
        const isProduct = isProductSitemapPath(p);
        const isCollection = !isProduct && isCollectionSitemapPath(p);
        if (!isProduct && !isCollection) continue;
        const safeUrl = resolveSameOriginSitemapUrl(loc, storeOrigin);
        if (isProduct) {
            if (safeUrl) productChildren.push(safeUrl);
            else productRejected = true;
        } else if (safeUrl) {
            collectionChildren.push(safeUrl);
            collectionIndexLastmod = maxIso(collectionIndexLastmod, lastmod);
        } else {
            collectionRejected = true;
        }
    }

    const productsExact = !productRejected && productChildren.length > 0 && productChildren.length <= MAX_PRODUCT_SITEMAPS;
    const collectionsExact =
        !collectionRejected && collectionChildren.length > 0 && collectionChildren.length <= MAX_COLLECTION_SITEMAPS;

    // Bounded fan-out, and every child is reduced to its counts right after parsing
    const jobs = [
        ...productChildren.slice(0, MAX_PRODUCT_SITEMAPS).map((u) => ({ u, wanted: isProductUrlPath })),
        ...collectionChildren.slice(0, MAX_COLLECTION_SITEMAPS).map((u) => ({ u, wanted: isCollectionUrlPath })),
    ];
    const summaries = await mapWithConcurrency(jobs, SITEMAP_CHILD_CONCURRENCY, async ({ u, wanted }) =>
        summarizeChild(await fetchXml(u, storeHost, fetchFn, timeoutMs, MAX_SITEMAP_CHILD_BYTES), wanted),
    );
    const productDocs = summaries.slice(0, Math.min(productChildren.length, MAX_PRODUCT_SITEMAPS));
    const collectionDocs = summaries.slice(productDocs.length);

    // Counts are only reported when EVERY child sitemap was fetched and parsed (no partial totals)
    if (productsExact && productDocs.every(Boolean)) {
        metrics.productCount = productDocs.reduce((sum, d) => sum + d.count, 0);
    }

    let newest = null;
    for (const doc of collectionDocs) {
        if (doc) newest = maxIso(newest, doc.newest);
    }
    if (collectionsExact && collectionDocs.every(Boolean)) {
        metrics.collectionCount = collectionDocs.reduce((sum, d) => sum + d.count, 0);
    }
    // Collection child bodies can fail independently; fall back to the index-level lastmod
    metrics.newestCollectionAt = newest ?? collectionIndexLastmod;

    return metrics;
}
