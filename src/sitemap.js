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

    const [productDocs, collectionDocs] = await Promise.all([
        Promise.all(
            productChildren
                .slice(0, MAX_PRODUCT_SITEMAPS)
                .map((u) => fetchXml(u, storeHost, fetchFn, timeoutMs, MAX_SITEMAP_CHILD_BYTES)),
        ),
        Promise.all(
            collectionChildren
                .slice(0, MAX_COLLECTION_SITEMAPS)
                .map((u) => fetchXml(u, storeHost, fetchFn, timeoutMs, MAX_SITEMAP_CHILD_BYTES)),
        ),
    ]);

    // Counts are only reported when EVERY child sitemap was fetched and parsed (no partial totals)
    if (productsExact && productDocs.every((d) => d && d.kind === 'urlset')) {
        metrics.productCount = productDocs.reduce(
            (sum, d) => sum + d.entries.filter((e) => isProductUrlPath(pathOf(e.loc))).length,
            0,
        );
    }

    let newest = null;
    for (const doc of collectionDocs) {
        if (!doc || doc.kind !== 'urlset') continue;
        for (const e of doc.entries) {
            if (isCollectionUrlPath(pathOf(e.loc))) newest = maxIso(newest, e.lastmod);
        }
    }
    if (collectionsExact && collectionDocs.every((d) => d && d.kind === 'urlset')) {
        metrics.collectionCount = collectionDocs.reduce(
            (sum, d) => sum + d.entries.filter((e) => isCollectionUrlPath(pathOf(e.loc))).length,
            0,
        );
    }
    // Collection child bodies can fail independently; fall back to the index-level lastmod
    metrics.newestCollectionAt = newest ?? collectionIndexLastmod;

    return metrics;
}
