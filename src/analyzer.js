import { createHash } from 'node:crypto';
import * as cheerio from 'cheerio';
import { safeFetch, validateUrlSyntax, SSRFError } from './ssrf.js';
import { detectTechnologies, detectShopifySignals, extractShopifyMetadata } from './signatures.js';
import { fetchSitemapVelocity } from './sitemap.js';
import { applyStoreDataGate } from './store_quality.js';
import {
    extractEmails,
    getRegistrableDomain,
    getSpacedVisibleText,
    sortEmails,
    verifyDomainMx,
} from './email_mx.js';

const MAX_CONTACT_PAGES = 3; // Plus 1 homepage = hard cap of 4 HTML pages per store
/**
 * Homepage byte cap. Real Shopify homepages reach 5.6 MB (2026-12-09 field benchmark: 9 of 155
 * stores, 5 of 30 top-100k brands, exceeded the old 2 MB cap). The page is reduced to plain fields
 * in one synchronous step, scripts and styles are stripped before the DOM is built, and the DOM
 * input is bounded by MAX_DOM_HTML_CHARS, so a large page costs a short spike, not a resident DOM.
 */
export const MAX_HOMEPAGE_BYTES = 8 * 1024 * 1024;
/** Contact and legal pages (3 per store, fetched in parallel; best-effort). */
export const MAX_CONTACT_PAGE_BYTES = 4 * 1024 * 1024;
/**
 * Most HTML handed to cheerio after stripping scripts, styles and SVG (the largest stripped
 * homepage in the benchmark was 2.4 MB). A cheerio DOM costs about 20-25x its input, so a longer
 * document keeps its head (title, meta) and its tail (footer: contacts, socials, policy links).
 */
export const MAX_DOM_HTML_CHARS = 3 * 1024 * 1024;
const DOM_HEAD_CHARS = 1024 * 1024;
const MAX_EMAILS = 50; // Bounds MX lookups and keeps dataset items far below the 9 MB limit
const MAX_HREF_LENGTH = 2048;
const MAX_NESTING_DEPTH = 5000;

const HEAVY_OPENER = /<(?:(script|style|svg|noscript)(?=[\s/>])|!--)/gi;
const HEAVY_CLOSERS = {
    script: /<\/script[\s/>]/gi,
    style: /<\/style[\s/>]/gi,
    svg: /<\/svg[\s/>]/gi,
    noscript: /<\/noscript[\s/>]/gi,
};
const JSON_LD_TYPE = /\btype\s*=\s*["']?application\/ld\+json/i;

/**
 * Drop markup that no DOM-based extractor reads before cheerio builds a DOM from it: inline
 * scripts (except JSON-LD), styles, inline SVG, <noscript> and comments. They are 40-85% of a
 * typical Shopify homepage, and a cheerio DOM costs about 20-25x the HTML it is built from, so
 * this roughly halves both the parse time and the DOM held per page. Regex-based detectors
 * (platform, apps, pixels, theme, Shopify signals) still run on the unmodified HTML.
 *
 * Single forward pass (linear time): when a block has no closing tag, the rest of the document
 * is kept unchanged rather than searched again.
 * @param {string} html
 * @returns {string}
 */
export function stripHeavyMarkup(html) {
    if (typeof html !== 'string' || html.length === 0) return '';
    const parts = [];
    let pos = 0;
    HEAVY_OPENER.lastIndex = 0;
    let match;
    while ((match = HEAVY_OPENER.exec(html)) !== null) {
        const start = match.index;
        const tag = match[1]?.toLowerCase();
        let end;
        if (!tag) {
            // "<!-->" and "<!--->" already end a comment (HTML spec), hence the search from +2
            end = html.indexOf('-->', start + 2);
            if (end === -1) break;
            end += 3;
        } else {
            const openEnd = html.indexOf('>', start);
            if (openEnd === -1) break;
            const closer = HEAVY_CLOSERS[tag];
            closer.lastIndex = openEnd + 1;
            const close = closer.exec(html);
            if (!close) break;
            const closeEnd = html.indexOf('>', close.index);
            end = closeEnd === -1 ? html.length : closeEnd + 1;
            if (tag === 'script' && JSON_LD_TYPE.test(html.slice(start, openEnd + 1))) {
                // JSON-LD feeds contacts, socials and currency: keep it, and skip past it
                HEAVY_OPENER.lastIndex = end;
                continue;
            }
        }
        parts.push(html.slice(pos, start), ' ');
        pos = end;
        HEAVY_OPENER.lastIndex = end;
    }
    if (pos === 0) return html;
    parts.push(html.slice(pos));
    return parts.join('');
}

/**
 * Keep the head and the tail of an over-long document (see MAX_DOM_HTML_CHARS). The cut points
 * move to a tag boundary so no element is split in the middle of its start tag.
 * @param {string} html
 * @param {number} [maxChars]
 * @returns {string}
 */
export function boundDomInput(html, maxChars = MAX_DOM_HTML_CHARS) {
    if (typeof html !== 'string' || html.length <= maxChars) return html;
    const headChars = Math.min(DOM_HEAD_CHARS, Math.floor(maxChars / 3));
    let headEnd = html.lastIndexOf('>', headChars);
    if (headEnd === -1) headEnd = headChars;
    let tailStart = html.indexOf('<', html.length - (maxChars - headChars));
    if (tailStart === -1) tailStart = html.length - (maxChars - headChars);
    return `${html.slice(0, headEnd + 1)} ${html.slice(tailStart)}`;
}

/**
 * cheerio's HTML parser is quadratic on pathologically deep block nesting and blocks the
 * event loop for minutes, so reject such documents before parsing.
 * @param {string} html
 */
function loadHtml(rawHtml) {
    const html = boundDomInput(stripHeavyMarkup(rawHtml));
    const blockTag = /<(\/?)(?:div|section|article|aside|nav|main|header|footer|ul|ol|blockquote|center|figure|form|details|dl|menu|fieldset|address)(?![a-z0-9-])/gi;
    let depth = 0;
    let match;
    while ((match = blockTag.exec(html)) !== null) {
        if (match[1]) {
            if (depth > 0) depth -= 1;
        } else {
            depth += 1;
            if (depth > MAX_NESTING_DEPTH) {
                throw Object.assign(new Error('HTML nesting is too deep to parse safely'), { code: 'HTML_TOO_DEEP' });
            }
        }
    }
    return cheerio.load(html);
}

/**
 * Collapse whitespace and cap the length of a page-controlled string.
 * @param {unknown} value
 * @param {number} max
 * @returns {string | null}
 */
function clip(value, max) {
    if (typeof value !== 'string') return null;
    return value.replace(/\s+/g, ' ').trim().slice(0, max) || null;
}

/** Linear-time trailing slash trim (a bare /\/+$/ is quadratic on long slash runs). */
const trimTrailingSlashes = (value) => value.replace(/(?<!\/)\/+$/, '');

/**
 * Normalize a user-supplied domain or URL and run syntax-level SSRF validation.
 *
 * @param {string} rawInput
 * @returns {{ originUrl: string, domain: string, hasExplicitScheme: boolean }}
 */
export function normalizeStoreInput(rawInput) {
    if (typeof rawInput !== 'string' || !rawInput.trim()) {
        throw new SSRFError('Empty domain or URL', 'SSRF_URL');
    }

    const trimmed = rawInput.trim();
    // "shop.com:443" is a host with a port, not a URL scheme
    const hasExplicitScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:[/?#]|$))/.test(trimmed);
    const candidate = hasExplicitScheme ? trimmed : `https://${trimmed}`;

    const parsed = validateUrlSyntax(candidate);
    const domain = parsed.hostname.replace(/^www\./i, '').toLowerCase();
    const originUrl = `${parsed.protocol}//${parsed.host}/`;

    return { originUrl, domain, hasExplicitScheme };
}

/**
 * Collect all JSON-LD objects embedded in the page safely.
 * @param {import('cheerio').CheerioAPI} $
 * @returns {any[]}
 */
function extractJsonLdObjects($) {
    const objects = [];
    $('script[type="application/ld+json"]').each((_, el) => {
        const raw = $(el).text();
        if (!raw || raw.length > 200_000) return;
        try {
            const parsed = JSON.parse(raw);
            if (Array.isArray(parsed)) {
                objects.push(...parsed);
            } else if (parsed && typeof parsed === 'object') {
                objects.push(parsed);
                if (Array.isArray(parsed['@graph'])) {
                    objects.push(...parsed['@graph']);
                }
            }
        } catch {
            // Ignore malformed JSON-LD blocks
        }
    });
    return objects;
}

const SOCIAL_MATCHERS = [
    {
        key: 'instagram',
        regex: /^https?:\/\/(?:www\.|m\.)?instagram\.com\/([a-z0-9._]{2,64})\/?$/i,
        deny: new Set(['p', 'reel', 'reels', 'explore', 'stories', 'accounts', 'share', 'sharer', 'direct', 'tv', 'about', 'legal']),
    },
    {
        key: 'tiktok',
        regex: /^https?:\/\/(?:www\.|m\.)?tiktok\.com\/(@[a-z0-9._-]{2,64})\/?$/i,
        deny: new Set(['tag', 'music', 'discover', 'video', 'explore', 'live']),
    },
    {
        key: 'facebook',
        regex: /^https?:\/\/(?:www\.|m\.|business\.)?facebook\.com\/([a-z0-9._-]{2,80})\/?$/i,
        deny: new Set(['sharer', 'sharer.php', 'share', 'share.php', 'dialog', 'tr', 'plugins', 'events', 'groups', 'watch', 'privacy', 'policies', 'help', 'login', 'login.php']),
    },
    {
        key: 'x',
        regex: /^https?:\/\/(?:www\.|mobile\.)?(?:twitter\.com|x\.com)\/([a-z0-9_]{1,50})\/?$/i,
        deny: new Set(['intent', 'share', 'home', 'search', 'hashtag', 'i', 'explore', 'login', 'signup', 'privacy', 'tos', 'status']),
    },
    {
        key: 'linkedin',
        regex: /^https?:\/\/(?:www\.|[a-z]{2}\.)?linkedin\.com\/((?:company|in|showcase)\/[a-z0-9._%-]{2,80})\/?$/i,
        deny: new Set(['sharearticle', 'sharing', 'feed']),
    },
    {
        key: 'youtube',
        regex: /^https?:\/\/(?:www\.|m\.)?youtube\.com\/((?:@[a-z0-9._-]+|(?:channel|c|user)\/[a-z0-9._-]+))\/?$/i,
        deny: new Set(['watch', 'embed', 'results', 'shorts', 'feed', 'playlist']),
    },
    {
        key: 'pinterest',
        regex: /^https?:\/\/(?:www\.|[a-z]{2}\.)?pinterest\.(?:com|co\.uk|de|fr|ca|com\.au)\/([a-z0-9._-]{2,64})\/?$/i,
        deny: new Set(['pin', 'search', 'ideas', 'today', 'login', 'business']),
    },
];

/**
 * Clean a social URL by stripping query parameters and fragments.
 * @param {string} rawHref
 * @returns {string | null}
 */
function stripUrlQuery(rawHref) {
    if (rawHref.length > MAX_HREF_LENGTH) return null;
    try {
        const u = new URL(rawHref);
        if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
        return `https://${u.hostname.toLowerCase()}${trimTrailingSlashes(u.pathname)}`;
    } catch {
        return null;
    }
}

/**
 * Extract official brand social profile links (IG, TikTok, FB, X, LinkedIn, YouTube, Pinterest).
 *
 * @param {import('cheerio').CheerioAPI} $
 * @param {any[]} [jsonLdObjects]
 * @returns {Record<string, string>}
 */
export function extractSocialLinks($, jsonLdObjects = []) {
    /** @type {Record<string, string>} */
    const socials = {};
    /** @type {string[]} */
    const candidates = [];

    $('a[href]').each((_, el) => {
        const href = $(el).attr('href');
        if (href && /^https?:\/\//i.test(href.trim())) {
            candidates.push(href.trim());
        }
    });

    for (const obj of jsonLdObjects) {
        const sameAs = obj?.sameAs;
        if (typeof sameAs === 'string') {
            candidates.push(sameAs.trim());
        } else if (Array.isArray(sameAs)) {
            for (const item of sameAs) {
                if (typeof item === 'string') candidates.push(item.trim());
            }
        }
    }

    for (const raw of candidates) {
        const cleaned = stripUrlQuery(raw);
        if (!cleaned) continue;

        for (const matcher of SOCIAL_MATCHERS) {
            if (socials[matcher.key]) continue;
            const m = cleaned.match(matcher.regex);
            if (!m) continue;
            const handle = m[1].toLowerCase();
            const firstSeg = handle.split('/')[0];
            if (matcher.deny.has(firstSeg)) continue;
            socials[matcher.key] = cleaned;
            break;
        }
    }

    return socials;
}

/**
 * Validate and normalize a phone number candidate.
 * @param {string} raw
 * @returns {{ formatted: string, digits: string } | null}
 */
function normalizePhoneCandidate(raw) {
    if (typeof raw !== 'string') return null;
    const cleaned = raw
        .replace(/^tel:/i, '')
        .replace(/\s+/g, ' ')
        .trim();
    if (!cleaned || cleaned.length > 26) return null;

    const digits = cleaned.replace(/\D/g, '');
    if (digits.length < 7 || digits.length > 15) return null;

    // Reject obvious placeholder or repeated digit sequences
    if (/^(\d)\1{6,}$/.test(digits)) return null;
    if (digits === '1234567890' || digits === '0123456789') return null;
    // Reject ISO-like dates disguised as numbers (e.g., 2024-12-08)
    if (/^(?:19|20)\d{2}[-./](?:0[1-9]|1[0-2])[-./](?:0[1-9]|[12]\d|3[01])$/.test(cleaned)) return null;

    const formatted = cleaned.replace(/^[^+\d(]+/, '').replace(/[^\d)]+$/, '');
    return { formatted, digits };
}

const TEXT_PHONE_PATTERNS = [
    // International formatted numbers: +1 888-963-8944, +44 20 7946 0958, +49 (0) 30 1234567
    /(?<![\d/-])(\+\d{1,3}[\s.-](?:\(0?\d{1,4}\)[\s.-]?)?\d{2,4}[\s.-]\d{2,4}(?:[\s.-]\d{2,4})?)(?![\d/-]|\.\d)/g,
    // US/CA parenthesized area code: (888) 963-8944 or 1 (888) 963-8944
    /(?<![\d/-])((?:\+?1[\s.-]?)?\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4})(?![\d/-]|\.\d)/g,
    // US/CA toll-free: 1-800-555-0199 / 888-963-8944
    /(?<![\d/-])((?:1[\s.-])?(?:800|888|877|866|855|844|833)[\s.-]\d{3}[\s.-]\d{4})(?![\d/-]|\.\d)/g,
];

/**
 * Extract phone numbers from tel: links, JSON-LD telephone fields, and formatted visible text.
 *
 * @param {import('cheerio').CheerioAPI} $
 * @param {any[]} [jsonLdObjects]
 * @param {string} [visibleText] precomputed getSpacedVisibleText($)
 * @returns {string[]}
 */
export function extractPhones($, jsonLdObjects = [], visibleText = undefined) {
    /** @type {Map<string, string>} */
    const found = new Map();

    const addPhone = (raw) => {
        if (found.size >= 5) return;
        const norm = normalizePhoneCandidate(raw);
        if (!norm) return;
        if (!found.has(norm.digits)) {
            found.set(norm.digits, norm.formatted);
        }
    };

    // 1. tel: links (highest signal)
    $('a[href^="tel:" i]').each((_, el) => {
        const href = $(el).attr('href');
        if (href) {
            try {
                addPhone(decodeURIComponent(href));
            } catch {
                addPhone(href);
            }
        }
    });

    // 2. JSON-LD telephone & contactPoint.telephone
    for (const obj of jsonLdObjects) {
        if (typeof obj?.telephone === 'string') addPhone(obj.telephone);
        const cp = obj?.contactPoint;
        if (Array.isArray(cp)) {
            for (const entry of cp) {
                if (typeof entry?.telephone === 'string') addPhone(entry.telephone);
            }
        } else if (cp && typeof cp.telephone === 'string') {
            addPhone(cp.telephone);
        }
    }

    // 3. Formatted phone numbers in visible text (excluding script/style/svg, preserving tag boundaries)
    const text = visibleText ?? getSpacedVisibleText($);

    for (const regex of TEXT_PHONE_PATTERNS) {
        regex.lastIndex = 0;
        let match;
        while ((match = regex.exec(text)) !== null) {
            addPhone(match[1]);
        }
    }

    return Array.from(found.values());
}

/**
 * Streaming catalog statistics: products are added page by page and only running totals are
 * kept, so a 1,000-product sample never holds more than one parsed `/products.json` page.
 */
export function createCatalogAccumulator() {
    let productCount = 0;
    let positiveCount = 0;
    let positiveSum = 0;
    let positiveMin = Infinity;
    let positiveMax = -Infinity;
    let zeroCount = 0;
    let productsWithAvailability = 0;
    let inStockProducts = 0;
    /** @type {Map<string, number>} */
    const vendorCounts = new Map();
    /** @type {Map<string, number>} */
    const typeCounts = new Map();
    let latestTs = -Infinity;
    let latestIso = null;

    const addProduct = (product) => {
        productCount += 1;
        if (!product || typeof product !== 'object') return;

        if (typeof product.vendor === 'string' && product.vendor.trim()) {
            const v = product.vendor.trim().slice(0, 200);
            vendorCounts.set(v, (vendorCounts.get(v) || 0) + 1);
        }

        if (typeof product.product_type === 'string' && product.product_type.trim()) {
            const pt = product.product_type.trim().slice(0, 200);
            typeCounts.set(pt, (typeCounts.get(pt) || 0) + 1);
        }

        const dateStr = product.updated_at || product.published_at || product.created_at;
        if (typeof dateStr === 'string' && dateStr.length <= 40) {
            const parsedMs = Date.parse(dateStr);
            if (!Number.isNaN(parsedMs) && parsedMs > latestTs) {
                latestTs = parsedMs;
                latestIso = dateStr;
            }
        }

        const variants = Array.isArray(product.variants) ? product.variants : [];
        let hasBooleanAvail = false;
        let anyAvailable = false;

        for (const variant of variants) {
            if (!variant || typeof variant !== 'object') continue;

            const rawPrice = Number.parseFloat(variant.price);
            if (Number.isFinite(rawPrice)) {
                if (rawPrice > 0) {
                    positiveCount += 1;
                    positiveSum += rawPrice;
                    if (rawPrice < positiveMin) positiveMin = rawPrice;
                    if (rawPrice > positiveMax) positiveMax = rawPrice;
                } else if (rawPrice === 0) {
                    zeroCount += 1;
                }
            }

            if (typeof variant.available === 'boolean') {
                hasBooleanAvail = true;
                if (variant.available) anyAvailable = true;
            }
        }

        if (hasBooleanAvail) {
            productsWithAvailability += 1;
            if (anyAvailable) inStockProducts += 1;
        }
    };

    const topN = (map, n = 5) =>
        Array.from(map.entries())
            .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
            .slice(0, n)
            .map(([name]) => name);

    return {
        /** @param {any[]} products */
        add(products) {
            if (!Array.isArray(products)) return;
            for (const product of products) addProduct(product);
        },
        get productCount() {
            return productCount;
        },
        /** @param {string | null} [currency] */
        finish(currency = null) {
            let priceMin = null;
            let priceAvg = null;
            let priceMax = null;
            if (positiveCount > 0) {
                priceMin = Number(positiveMin.toFixed(2));
                priceMax = Number(positiveMax.toFixed(2));
                priceAvg = Number((positiveSum / positiveCount).toFixed(2));
            } else if (zeroCount > 0) {
                // Only free variants: report 0 rather than nothing
                priceMin = 0;
                priceAvg = 0;
                priceMax = 0;
            }
            return {
                productSampleCount: productCount,
                priceMin,
                priceAvg,
                priceMax,
                currency: currency || null,
                inStockRatio:
                    productsWithAvailability > 0
                        ? Number((inStockProducts / productsWithAvailability).toFixed(4))
                        : null,
                topVendors: topN(vendorCounts, 5),
                topProductTypes: topN(typeCounts, 5),
                latestProductUpdatedAt: latestIso,
            };
        },
    };
}

/**
 * Compute catalog pricing, stock availability, vendor, product-type, and freshness metrics
 * from a Shopify `/products.json` products array.
 *
 * @param {any[]} products
 * @param {string | null} [currency]
 * @returns {{
 *   productSampleCount: number,
 *   priceMin: number | null,
 *   priceAvg: number | null,
 *   priceMax: number | null,
 *   currency: string | null,
 *   inStockRatio: number | null,
 *   topVendors: string[],
 *   topProductTypes: string[],
 *   latestProductUpdatedAt: string | null,
 * }}
 */
export function calculateCatalogMetrics(products, currency = null) {
    const acc = createCatalogAccumulator();
    if (Array.isArray(products)) acc.add(products);
    return acc.finish(currency);
}

/** Products per `/products.json` page (Shopify's maximum). */
export const CATALOG_PAGE_SIZE = 250;
/** Default catalog sample: up to 4 pages of 250. Configurable with the `maxCatalogProducts` input. */
export const DEFAULT_MAX_CATALOG_PRODUCTS = 1000;
export const MAX_CATALOG_PRODUCTS = 5000;
/**
 * Smaller page sizes tried when a 250-product page exceeds the per-page byte cap (stores with
 * long product descriptions). Each size divides the previous one, so the page number stays exact
 * at any offset already reached.
 */
export const CATALOG_PAGE_SIZES = [CATALOG_PAGE_SIZE, 50, 25];
/** Byte cap of one `/products.json` page: bounds the download and the parsed objects it becomes. */
export const MAX_CATALOG_PAGE_BYTES = 4 * 1024 * 1024;
/**
 * Hard cap on catalog requests per store (pages, smaller-page retries and transient retries): the
 * safe page ceiling. Short pages do not end the walk (see `fetchCatalogSample`), so this also
 * bounds a store that hides most products. Stopping here with more to read reports truncated.
 */
export const MAX_CATALOG_REQUESTS = 24;

/**
 * Identity of one `/products.json` product, for the repeated-page guard: its id, else its handle,
 * else a digest of the product (a fixed-size key, so 5,000 keys stay a few hundred KB).
 */
function catalogProductKey(product) {
    if (product && typeof product === 'object') {
        if (product.id != null && (typeof product.id === 'number' || typeof product.id === 'string')) return `i:${product.id}`;
        if (typeof product.handle === 'string' && product.handle) return `h:${product.handle.slice(0, 256)}`;
    }
    let text;
    try {
        text = JSON.stringify(product) ?? String(product);
    } catch {
        text = String(product);
    }
    return `d:${createHash('sha1').update(text).digest('base64')}`;
}
const CATALOG_RETRY_DELAY_MS = 1000;

const TRANSIENT_HTTP = new Set([408, 425, 429, 500, 502, 503, 504]);
const TRANSIENT_ERROR_CODES = new Set(['TIMEOUT', 'ECONNRESET', 'ETIMEDOUT', 'EPIPE', 'EAI_AGAIN', 'ECONNREFUSED']);

/**
 * Fetch a catalog sample from `/products.json?limit=250&page=N`, page by page, up to
 * `maxProducts` products. Nothing is truncated silently: `reachedEnd` says the whole catalog was
 * read, and `status` separates an endpoint the store has disabled from a fetch that failed.
 *
 * Shopify applies `limit` before it drops unpublished and hidden products, so a page can hold
 * fewer than `limit` products while later pages still hold more (T-045: teveo.com served 249 on
 * page 1 of ~3,300). A short page therefore never ends the walk. It ends, as the end of the
 * catalog, on a page with no products or a page whose products were all seen already (a store
 * that wraps around or repeats its last page); it ends short of the end at `maxProducts`, at
 * `MAX_CATALOG_REQUESTS`, or on an error. The page number follows the server's offset (each page
 * consumes `limit` slots however many products it returns), not the count of products kept.
 *
 * @param {{
 *   origin: string,
 *   fetchFn: Function,
 *   timeoutMs: number,
 *   maxProducts?: number,
 *   retryDelayMs?: number,
 * }} options
 * @returns {Promise<{
 *   status: 'ok' | 'disabled' | 'failed',
 *   accumulator: ReturnType<typeof createCatalogAccumulator>,
 *   productCount: number,
 *   pagesFetched: number,
 *   pageSize: number,
 *   reachedEnd: boolean,
 *   reachedCap: boolean,
 *   errorCode: string | null,
 *   httpStatus: number | null,
 * }>}
 */
export async function fetchCatalogSample({
    origin,
    fetchFn,
    timeoutMs,
    maxProducts = DEFAULT_MAX_CATALOG_PRODUCTS,
    retryDelayMs = CATALOG_RETRY_DELAY_MS,
}) {
    const accumulator = createCatalogAccumulator();
    const cap = Math.max(1, Math.min(MAX_CATALOG_PRODUCTS, Math.trunc(maxProducts) || DEFAULT_MAX_CATALOG_PRODUCTS));
    let sizeIndex = 0;
    let requests = 0;
    let pagesFetched = 0;
    /** Server-side offset: `limit` slots per page read, whatever the page returned. */
    let serverOffset = 0;
    /** @type {Set<string>} keys of the products kept, at most `cap` of them */
    const seen = new Set();
    let reachedEnd = false;
    let errorCode = null;
    let httpStatus = null;
    /** @type {'ok' | 'disabled' | 'failed'} */
    let status = 'failed';
    let retried = false;

    while (accumulator.productCount < cap && requests < MAX_CATALOG_REQUESTS) {
        const size = CATALOG_PAGE_SIZES[sizeIndex];
        const page = Math.floor(serverOffset / size) + 1;
        const url = `${origin}/products.json?limit=${size}${page > 1 ? `&page=${page}` : ''}`;
        requests += 1;

        let res = null;
        let failure = null;
        try {
            res = await fetchFn(url, {
                timeoutMs,
                accept: 'application/json,text/plain,*/*',
                maxBodyBytes: MAX_CATALOG_PAGE_BYTES,
            });
        } catch (err) {
            failure = err;
        }

        if (failure?.code === 'BODY_TOO_LARGE') {
            if (sizeIndex < CATALOG_PAGE_SIZES.length - 1) {
                sizeIndex += 1;
                continue;
            }
            errorCode = 'BODY_TOO_LARGE';
            break;
        }

        const transient = failure
            ? TRANSIENT_ERROR_CODES.has(failure.code) || !(failure instanceof SSRFError)
            : TRANSIENT_HTTP.has(res.statusCode);
        if (transient && !retried) {
            // One retry per sample for a timeout, reset or 429/5xx (Shopify throttles bursts)
            retried = true;
            if (retryDelayMs > 0) await new Promise((r) => setTimeout(r, retryDelayMs));
            continue;
        }
        if (failure) {
            errorCode = failure.code || 'FETCH_ERROR';
            break;
        }

        httpStatus = res.statusCode;
        const json = res.statusCode === 200 ? safeJsonParse(res.body) : null;
        res = null;
        if (!json || !Array.isArray(json.products)) {
            if (pagesFetched === 0) {
                // 401/403/404 or an HTML page: the store does not expose its catalog. 429/5xx: failed.
                status = TRANSIENT_HTTP.has(httpStatus) ? 'failed' : 'disabled';
                errorCode = httpStatus === 200 ? 'NOT_JSON' : `HTTP_${httpStatus}`;
                return { status, accumulator, productCount: 0, pagesFetched, pageSize: size, reachedEnd: false, reachedCap: false, errorCode, httpStatus };
            }
            errorCode = httpStatus === 200 ? 'NOT_JSON' : `HTTP_${httpStatus}`;
            break;
        }

        pagesFetched += 1;
        status = 'ok';
        serverOffset += size;
        const products = json.products;
        if (products.length === 0) {
            reachedEnd = true;
            break;
        }
        const room = cap - accumulator.productCount;
        const fresh = [];
        let newOnPage = 0;
        for (const product of products) {
            const key = catalogProductKey(product);
            if (seen.has(key)) continue;
            newOnPage += 1;
            if (fresh.length < room) {
                seen.add(key);
                fresh.push(product);
            }
        }
        if (newOnPage === 0) {
            // Every product repeats an earlier page: the store wrapped around past its last page
            reachedEnd = true;
            break;
        }
        accumulator.add(fresh);
    }

    if (pagesFetched === 0 && status !== 'disabled') status = 'failed';
    return {
        status,
        accumulator,
        productCount: accumulator.productCount,
        pagesFetched,
        pageSize: CATALOG_PAGE_SIZES[sizeIndex],
        reachedEnd,
        reachedCap: !reachedEnd && accumulator.productCount >= cap,
        errorCode,
        httpStatus,
    };
}

/**
 * Discover up to 3 high-signal same-domain contact/legal/imprint URLs to crawl.
 * Guarantees total HTML pages fetched per store never exceeds 4 (1 homepage + up to 3 pages).
 *
 * @param {import('cheerio').CheerioAPI} $
 * @param {string} finalUrl
 * @param {boolean} isShopify
 * @returns {string[]}
 */
export function discoverContactUrls($, finalUrl, isShopify) {
    const base = new URL(finalUrl);
    const baseRootDomain = getRegistrableDomain(base.hostname);
    const homeKey = `${base.origin}${trimTrailingSlashes(base.pathname) || '/'}`;

    /** @type {Map<string, { url: string, score: number }>} */
    const candidates = new Map();

    const addCandidate = (rawUrl, score) => {
        if (rawUrl.length > MAX_HREF_LENGTH) return;
        try {
            const u = new URL(rawUrl, base);
            if (u.protocol !== 'http:' && u.protocol !== 'https:') return;
            if (getRegistrableDomain(u.hostname) !== baseRootDomain) return;
            if (/\.(?:pdf|png|jpe?g|webp|gif|svg|css|js|zip|xml|json)$/i.test(u.pathname)) return;
            if (/\/(?:cart|checkout|account|login|register|products|collections)\b/i.test(u.pathname)) return;

            const normalizedPath = trimTrailingSlashes(u.pathname) || '/';
            const key = `${u.origin}${normalizedPath}`;
            if (key === homeKey) return;

            const existing = candidates.get(key);
            if (!existing || score > existing.score) {
                candidates.set(key, { url: `${u.origin}${u.pathname}`, score });
            }
        } catch {
            // Ignore invalid href
        }
    };

    // 1. Scan homepage links for contact / impressum / legal / imprint pages
    $('a[href]').each((_, el) => {
        const href = $(el).attr('href');
        if (!href || /^(?:mailto:|tel:|javascript:|#)/i.test(href.trim())) return;
        const text = $(el).text().trim();
        const combined = `${href} ${text}`;

        if (/(?:contact-information|legal-notice|impressum|imprint)/i.test(combined)) {
            addCandidate(href, 12);
        } else if (/(?:contact-us|\/contact\b|kontakt|get-in-touch|contact\s+us)/i.test(combined)) {
            addCandidate(href, 11);
        } else if (/(?:\/legal\b|legal\s+notice|privacy-policy|customer-service)/i.test(combined)) {
            addCandidate(href, 6);
        }
    });

    // 2. High-signal fallback paths (Shopify policies are especially rich in merchant emails)
    if (isShopify) {
        addCandidate('/policies/contact-information', 10);
        addCandidate('/policies/legal-notice', 9);
        addCandidate('/pages/contact', 8);
    } else {
        addCandidate('/contact', 9);
        addCandidate('/pages/contact', 7);
        addCandidate('/impressum', 7);
    }

    return Array.from(candidates.values())
        .sort((a, b) => b.score - a.score)
        .slice(0, MAX_CONTACT_PAGES)
        .map((entry) => entry.url);
}

/**
 * Extract currency fallback from meta tags or JSON-LD if Shopify.currency was not present.
 * @param {import('cheerio').CheerioAPI} $
 * @param {any[]} jsonLdObjects
 * @returns {string | null}
 */
function extractFallbackCurrency($, jsonLdObjects) {
    const metaCurrency =
        $('meta[property="og:price:currency"]').attr('content') ||
        $('meta[property="product:price:currency"]').attr('content') ||
        $('meta[name="currency"]').attr('content');
    if (metaCurrency && /^[A-Z]{3}$/i.test(metaCurrency.trim())) {
        return metaCurrency.trim().toUpperCase();
    }

    for (const obj of jsonLdObjects) {
        const curr = obj?.offers?.priceCurrency || obj?.priceCurrency;
        if (typeof curr === 'string' && /^[A-Z]{3}$/i.test(curr.trim())) {
            return curr.trim().toUpperCase();
        }
    }

    return null;
}

/**
 * Safely parse JSON text, returning null on invalid JSON.
 * @param {string} text
 * @returns {any | null}
 */
function safeJsonParse(text) {
    if (typeof text !== 'string' || !text.trim()) return null;
    try {
        return JSON.parse(text);
    } catch {
        return null;
    }
}

/**
 * Reduce a homepage to the plain fields the row needs, in one synchronous step. The DOM and the
 * HTML string are local to this call, so neither is retained while the store waits on its
 * catalog, sitemap, contact-page and MX requests: at most one DOM exists per process at a time.
 *
 * @param {string} html
 * @param {{ finalUrl: string, headers: Record<string, any> }} home
 * @param {string} finalDomain
 * @param {boolean} withContactUrls
 */
export function extractHomepageFields(html, home, finalDomain, withContactUrls = true) {
    // Raw-HTML detectors first: platform, 100+ apps, pixels (incl. Shopify's webPixelsConfigList
    // and pixel IDs), payments, theme, currency and Shopify signals all read inline scripts, which
    // loadHtml() strips before cheerio builds its DOM.
    const tech = detectTechnologies(html, home.headers);
    const shopifyMeta = extractShopifyMetadata(html);
    const shopifySignals = detectShopifySignals(html, home.headers);
    const $ = loadHtml(html);
    const jsonLdObjects = extractJsonLdObjects($);
    const visibleText = getSpacedVisibleText($);
    return {
        title: clip($('title').first().text(), 500),
        metaDescription: clip(
            $('meta[name="description"]').attr('content') ||
                $('meta[property="og:description"]').attr('content'),
            1000,
        ),
        language: clip(
            $('html').attr('lang') || $('meta[property="og:locale"]').attr('content'),
            35,
        ),
        tech,
        shopifyMeta,
        // Used only when the store turns out to be Shopify (possibly after the catalog probe)
        shopifySignals,
        fallbackCurrency: shopifyMeta.currency ? null : extractFallbackCurrency($, jsonLdObjects),
        ogSiteName: clip($('meta[property="og:site_name"]').attr('content'), 200),
        socials: extractSocialLinks($, jsonLdObjects),
        phones: extractPhones($, jsonLdObjects, visibleText),
        emails: extractEmails(html, $, finalDomain, visibleText),
        contactUrls: withContactUrls ? discoverContactUrls($, home.finalUrl, tech.isShopify) : [],
    };
}

/**
 * Reduce a secondary contact/legal page to emails, phones and socials (best-effort: a hostile
 * page yields empty fields instead of failing the store).
 * @param {string} html
 * @param {string} finalDomain
 */
function extractContactPageFields(html, finalDomain) {
    try {
        const $page = loadHtml(html);
        const pageLd = extractJsonLdObjects($page);
        const visibleText = getSpacedVisibleText($page);
        return {
            emails: extractEmails(html, $page, finalDomain, visibleText),
            phones: extractPhones($page, pageLd, visibleText),
            socials: extractSocialLinks($page, pageLd),
        };
    } catch {
        return { emails: [], phones: [], socials: {} };
    }
}

/**
 * Build the dataset row for a store that could not be analyzed (never billed).
 */
function createErrorResult({ rawDomain, domain, url, err, httpStatus = null, startedAt }) {
    return {
        inputDomain: String(rawDomain || ''),
        domain,
        url,
        status: 'error',
        billable: false,
        error: err instanceof Error ? err.message : String(err),
        errorCode: (err && typeof err === 'object' && 'code' in err && err.code) || 'ANALYZE_ERROR',
        httpStatus,
        platform: null,
        platformConfidence: null,
        isShopify: false,
        isShopifyPlus: false,
        shopifyPlusConfidence: 'none',
        isHydrogenHeadless: false,
        hasShopifyMarkets: false,
        hasCheckoutExtensibility: false,
        detectedCurrencies: [],
        platformSignals: [],
        myshopifyDomain: null,
        shopName: null,
        themeName: null,
        themeId: null,
        title: null,
        metaDescription: null,
        language: null,
        currency: null,
        country: null,
        priceCurrency: null,
        appCount: 0,
        apps: [],
        pixels: [],
        pixelIds: {},
        payments: [],
        appsByCategory: {},
        catalog: {
            checked: false,
            accessible: false,
            status: 'not_checked',
            errorCode: null,
            productSampleCount: null,
            publishedProductsCount: null,
            catalogTruncated: null,
            pagesFetched: 0,
            priceMin: null,
            priceAvg: null,
            priceMax: null,
            currency: null,
            storeCurrency: null,
            currencyConverted: null,
            currencyRate: null,
            inStockRatio: null,
            topVendors: [],
            topProductTypes: [],
            latestProductUpdatedAt: null,
            sitemapProductCount: null,
            sitemapCollectionCount: null,
            newestCollectionAt: null,
        },
        productSampleCount: null,
        catalogTruncated: null,
        sitemapProductCount: null,
        sitemapCollectionCount: null,
        newestCollectionAt: null,
        priceMin: null,
        priceAvg: null,
        priceMax: null,
        inStockRatio: null,
        primaryEmail: null,
        emails: [],
        emailDetails: [],
        domainMxValid: null,
        emailProvider: null,
        phones: [],
        socials: {},
        pagesFetched: 0,
        contactPagesChecked: [],
        analyzedAt: new Date().toISOString(),
        elapsedMs: Date.now() - startedAt,
    };
}

const PASSWORD_FORM = /<form\b[^>]{0,500}?\baction\s*=\s*["']?(?:https?:\/\/[^"'\s>\/]{1,253})?\/password\/?(?=["'\s>?])/i;
const PASSWORD_BODY_CLASS = /<body\b[^>]{0,500}?\bclass\s*=\s*["'][^"']{0,300}?\btemplate-password\b/i;
/** ShopifyAnalytics page meta of the password template (`"pageType":"password"`). */
const PASSWORD_PAGE_TYPE = /["']pageType["']\s{0,5}:\s{0,5}["']password["']/;
const PASSWORD_PHRASES = /This (?:store|shop) is password protected|Enter (?:store )?using password|Enter store password/i;
const CLOSED_PHRASES = /This (?:store|shop) is (?:currently )?unavailable|Sorry, this shop is currently unavailable|class\s*=\s*["'][^"']{0,100}\bshop-not-found\b|Only one step left!/i;
const CLOSED_TITLE = /<title[^>]{0,200}>\s{0,50}(?:Store unavailable|This store is unavailable|Opening soon|Coming soon)\b/i;
const SHOPIFY_EVIDENCE = /cdn\.shopify\.com|shopify|myshopify\.com/i;

/**
 * Classify a Shopify storefront that is not open to the public: a password page (also used for
 * "Opening soon" pages) or a closed, frozen or unavailable store. Such stores are delivered as
 * free rows with `status: "password_protected"` or `"store_closed"` and never billed.
 *
 * Detection is deliberately narrow so a live store is never withheld: a password page needs the
 * `/password` URL Shopify redirects to, the `template-password` body class, the storefront
 * password form (posting to `/password`) or Shopify's `"pageType":"password"` page meta; a closed store needs HTTP 402 (Shopify's "Store
 * unavailable") or Shopify's unavailable-shop page.
 *
 * @param {{ statusCode: number, finalUrl?: string, headers?: Record<string, any>, body?: string }} res
 * @returns {{ status: 'password_protected' | 'store_closed', code: string, message: string } | null}
 */
export function detectStorefrontGate(res) {
    const statusCode = res?.statusCode;
    const body = typeof res?.body === 'string' ? res.body : '';
    let path = '';
    try {
        path = new URL(res.finalUrl).pathname;
    } catch {
        // Unknown final URL
    }
    const closed = {
        status: 'store_closed',
        code: 'STORE_CLOSED',
        message: 'The store is closed or unavailable (not billed)',
    };
    if (statusCode === 402) return closed;

    // Every pattern is anchored on a literal with bounded repetition: linear on any page size
    const head = body;
    const shopify = SHOPIFY_EVIDENCE.test(head) || Object.keys(res?.headers || {}).some((h) => /^x-shop(?:id|ify)/i.test(h));

    if (statusCode === 200 || statusCode === 203) {
        const passwordUrl = /^\/password\/?$/i.test(path);
        if (passwordUrl || PASSWORD_BODY_CLASS.test(head) || PASSWORD_FORM.test(head) || PASSWORD_PAGE_TYPE.test(head)) {
            return {
                status: 'password_protected',
                code: 'PASSWORD_PROTECTED',
                message: 'The store is password protected (not billed)',
            };
        }
        if (shopify && CLOSED_TITLE.test(head) && !head.includes('/products/')) return closed;
        if (shopify && PASSWORD_PHRASES.test(head) && !head.includes('/products/')) {
            return {
                status: 'password_protected',
                code: 'PASSWORD_PROTECTED',
                message: 'The store is password protected (not billed)',
            };
        }
        return null;
    }

    if ([403, 404, 410, 423, 503].includes(statusCode) && shopify && (CLOSED_PHRASES.test(head) || CLOSED_TITLE.test(head))) {
        return closed;
    }
    return null;
}

/**
 * Free row for a password-protected or closed store, with the little the gate page tells.
 */
function createGatedResult({ rawDomain, domain, res, gate, startedAt }) {
    const row = createErrorResult({
        rawDomain,
        domain,
        url: res.finalUrl,
        err: Object.assign(new Error(gate.message), { code: gate.code }),
        httpStatus: res.statusCode,
        startedAt,
    });
    row.status = gate.status;
    const body = typeof res.body === 'string' ? res.body : '';
    const meta = extractShopifyMetadata(body.length > 1_000_000 ? body.slice(0, 1_000_000) : body);
    const isShopify = SHOPIFY_EVIDENCE.test(body.slice(0, 200_000)) || Boolean(meta.myshopifyDomain || meta.themeName);
    row.platform = isShopify ? 'Shopify' : null;
    row.isShopify = isShopify;
    row.myshopifyDomain = meta.myshopifyDomain;
    row.themeName = clip(meta.themeName, 200);
    row.themeId = meta.themeId;
    row.currency = meta.currency;
    row.country = meta.country;
    row.billable = false;
    return row;
}

/**
 * Return the reason a homepage response is not an analyzable storefront, or null if it is.
 * Anything flagged here is reported as an error and therefore never billed.
 * @param {{ statusCode: number, headers?: Record<string, any>, body?: string }} res
 * @returns {{ message: string, code: string } | null}
 */
function getHomepageProblem(res) {
    const headers = res.headers || {};
    if (headers['cf-mitigated'] === 'challenge') {
        return { message: 'Homepage returned a bot challenge instead of the store', code: 'BOT_CHALLENGE' };
    }
    // 202/204/206 and Location-less 3xx carry no real page (202 is typical for WAF challenges)
    if (res.statusCode !== 200 && res.statusCode !== 203) {
        return { message: `Homepage returned HTTP ${res.statusCode}`, code: `HTTP_${res.statusCode}` };
    }
    const body = String(res.body || '').trim();
    if (!body) {
        return { message: 'Homepage returned an empty body', code: 'EMPTY_RESPONSE' };
    }
    const contentType = String(headers['content-type'] || '').toLowerCase();
    const looksHtml = contentType
        ? /text\/html|application\/xhtml\+xml/.test(contentType)
        : body.startsWith('<');
    if (!looksHtml) {
        return { message: 'Homepage is not an HTML document', code: 'NOT_HTML' };
    }
    return null;
}

/**
 * Perform a complete Store X-Ray analysis for a single e-commerce domain or URL.
 *
 * @param {string} rawDomain
 * @param {{
 *   checkCatalog?: boolean,
 *   extractContacts?: boolean,
 *   verifyEmailMx?: boolean,
 *   requestTimeoutMs?: number,
 *   maxCatalogProducts?: number,
 *   fetchFn?: typeof safeFetch,
 *   verifyMxFn?: typeof verifyDomainMx,
 * }} [options]
 */
export async function analyzeStore(rawDomain, options = {}) {
    const startedAt = Date.now();
    try {
        return await runAnalysis(rawDomain, options, startedAt);
    } catch (err) {
        let domain = String(rawDomain || '').trim();
        let url = domain;
        try {
            ({ domain, originUrl: url } = normalizeStoreInput(rawDomain));
        } catch {
            // Keep the raw input
        }
        return createErrorResult({ rawDomain, domain, url, err, startedAt });
    }
}

async function runAnalysis(rawDomain, options, startedAt) {
    const checkCatalog = options.checkCatalog !== false;
    const extractContacts = options.extractContacts !== false;
    const verifyEmailMx = options.verifyEmailMx !== false;
    const requestTimeoutMs = options.requestTimeoutMs ?? 12000;
    const maxCatalogProducts = options.maxCatalogProducts ?? DEFAULT_MAX_CATALOG_PRODUCTS;
    const fetchFn = options.fetchFn ?? safeFetch;
    const verifyMxFn = options.verifyMxFn ?? verifyDomainMx;

    /** @type {string} */
    let normalizedDomain = String(rawDomain || '').trim();
    /** @type {string} */
    let originUrl = normalizedDomain;
    let hasExplicitScheme = false;

    const buildErrorResult = (err, httpStatus = null, finalUrl = originUrl) =>
        createErrorResult({ rawDomain, domain: normalizedDomain, url: finalUrl, err, httpStatus, startedAt });

    // Step 0: Syntax + SSRF validation
    try {
        const norm = normalizeStoreInput(rawDomain);
        originUrl = norm.originUrl;
        normalizedDomain = norm.domain;
        hasExplicitScheme = norm.hasExplicitScheme;
    } catch (err) {
        return buildErrorResult(err);
    }

    // Step 1: Fetch Homepage (Page 1 of max 4)
    let homeRes;
    try {
        homeRes = await fetchFn(originUrl, { timeoutMs: requestTimeoutMs, maxBodyBytes: MAX_HOMEPAGE_BYTES });
    } catch (err) {
        // Never fallback on SSRF violations; only fallback https -> http for bare domain network/TLS errors
        if (!hasExplicitScheme && !(err instanceof SSRFError) && originUrl.startsWith('https://')) {
            try {
                const httpOrigin = originUrl.replace(/^https:\/\//, 'http://');
                homeRes = await fetchFn(httpOrigin, { timeoutMs: requestTimeoutMs, maxBodyBytes: MAX_HOMEPAGE_BYTES });
            } catch (httpErr) {
                return buildErrorResult(httpErr);
            }
        } else {
            return buildErrorResult(err);
        }
    }

    // Password pages and closed stores are free rows, never billed (checked before any other
    // request is made for the store)
    const gate = detectStorefrontGate(homeRes);
    if (gate) {
        return createGatedResult({ rawDomain, domain: normalizedDomain, res: homeRes, gate, startedAt });
    }

    const problem = getHomepageProblem(homeRes);
    if (problem) {
        return buildErrorResult(
            Object.assign(new Error(problem.message), { code: problem.code }),
            homeRes.statusCode,
            homeRes.finalUrl,
        );
    }

    let pagesFetched = 1;
    // Keep only the response metadata: the homepage body and its DOM are reduced to plain fields
    // in one synchronous step and released before any further network wait (bounded memory).
    const home = { finalUrl: homeRes.finalUrl, statusCode: homeRes.statusCode, headers: homeRes.headers };
    const finalUrlObj = new URL(home.finalUrl);
    const finalOrigin = finalUrlObj.origin;
    const finalDomain = finalUrlObj.hostname.replace(/^www\./i, '').toLowerCase();
    const page = extractHomepageFields(homeRes.body || '', home, finalDomain, extractContacts);
    homeRes = null;

    const { title, metaDescription, language, tech, shopifyMeta } = page;

    let platform = tech.platform;
    let isShopify = tech.isShopify;
    let currency = shopifyMeta.currency || page.fallbackCurrency;
    let country = shopifyMeta.country;
    let myshopifyDomain = shopifyMeta.myshopifyDomain;
    let shopName = page.ogSiteName;

    // Contacts, socials, phones from homepage
    const socials = page.socials;
    /** @type {Set<string>} */
    const phoneDigitsSeen = new Set();
    /** @type {string[]} */
    const phones = [];
    const mergePhones = (list) => {
        for (const p of list) {
            if (phones.length >= 5) break;
            const digits = p.replace(/\D/g, '');
            if (!phoneDigitsSeen.has(digits)) {
                phoneDigitsSeen.add(digits);
                phones.push(p);
            }
        }
    };
    mergePhones(page.phones);

    /** @type {Map<string, { email: string, domain: string, isRole: boolean, matchesStoreDomain: boolean, source: 'mailto' | 'text' }>} */
    const emailMap = new Map();
    const mergeEmails = (list) => {
        for (const item of list) {
            const existing = emailMap.get(item.email);
            if (!existing) {
                emailMap.set(item.email, item);
            } else if (existing.source !== 'mailto' && item.source === 'mailto') {
                existing.source = 'mailto';
            }
        }
    };
    mergeEmails(page.emails);

    // Step 2: Shopify Catalog (/products.json?limit=250&page=N + /meta.json)
    const catalog = {
        checked: false,
        accessible: false,
        status: 'not_checked',
        errorCode: null,
        productSampleCount: null,
        publishedProductsCount: null,
        catalogTruncated: null,
        pagesFetched: 0,
        priceMin: null,
        priceAvg: null,
        priceMax: null,
        currency: null,
        storeCurrency: null,
        currencyConverted: null,
        currencyRate: null,
        inStockRatio: null,
        topVendors: [],
        topProductTypes: [],
        latestProductUpdatedAt: null,
        sitemapProductCount: null,
        sitemapCollectionCount: null,
        newestCollectionAt: null,
    };
    /** Base currency of the shop from /meta.json (prices may be shown in another one). */
    let baseCurrency = null;

    const shouldProbeCatalog = checkCatalog && (isShopify || platform === 'Unknown');
    const catalogPromise = shouldProbeCatalog
        ? (async () => {
              catalog.checked = true;

              const fetchMeta = async () => {
                  try {
                      return await fetchFn(`${finalOrigin}/meta.json`, {
                          timeoutMs: Math.min(requestTimeoutMs, 8000),
                          accept: 'application/json,text/plain,*/*',
                      });
                  } catch {
                      return null;
                  }
              };

              const [sample, metaRes] = await Promise.all([
                  fetchCatalogSample({ origin: finalOrigin, fetchFn, timeoutMs: requestTimeoutMs, maxProducts: maxCatalogProducts }),
                  fetchMeta(),
              ]);

              if (metaRes && metaRes.statusCode === 200) {
                  const metaJson = safeJsonParse(metaRes.body);
                  if (metaJson && typeof metaJson === 'object') {
                      if (typeof metaJson.myshopify_domain === 'string' && metaJson.myshopify_domain) {
                          myshopifyDomain = metaJson.myshopify_domain.toLowerCase().slice(0, 253);
                          if (platform === 'Unknown') {
                              platform = 'Shopify';
                              isShopify = true;
                          }
                      }
                      if (typeof metaJson.name === 'string' && metaJson.name.trim()) {
                          shopName = clip(metaJson.name, 200);
                      }
                      if (typeof metaJson.currency === 'string' && /^[A-Za-z]{3}$/.test(metaJson.currency.trim())) {
                          baseCurrency = metaJson.currency.trim().toUpperCase();
                          currency = baseCurrency;
                      }
                      if (typeof metaJson.country === 'string' && metaJson.country.trim()) {
                          country = metaJson.country.trim().toUpperCase().slice(0, 3);
                      }
                      if (
                          typeof metaJson.published_products_count === 'number' &&
                          Number.isFinite(metaJson.published_products_count)
                      ) {
                          catalog.publishedProductsCount = metaJson.published_products_count;
                      }
                  }
              }

              catalog.status = sample.status;
              catalog.errorCode = sample.errorCode;
              catalog.pagesFetched = sample.pagesFetched;
              if (sample.status === 'ok') {
                  if (platform === 'Unknown') {
                      platform = 'Shopify';
                      isShopify = true;
                  }
                  const published = catalog.publishedProductsCount;
                  const metrics = sample.accumulator.finish(null);
                  catalog.accessible = true;
                  catalog.productSampleCount = metrics.productSampleCount;
                  // Honest truncation flag: the end of the catalog was reached, or /meta.json
                  // confirms every published product is in the sample.
                  catalog.catalogTruncated = sample.reachedEnd
                      ? false
                      : !(Number.isFinite(published) && published > 0 && published <= metrics.productSampleCount);
                  catalog.priceMin = metrics.priceMin;
                  catalog.priceAvg = metrics.priceAvg;
                  catalog.priceMax = metrics.priceMax;
                  catalog.inStockRatio = metrics.inStockRatio;
                  catalog.topVendors = metrics.topVendors;
                  catalog.topProductTypes = metrics.topProductTypes;
                  catalog.latestProductUpdatedAt = metrics.latestProductUpdatedAt;
              }
          })()
        : Promise.resolve();

    // Step 2b: Bounded /sitemap.xml catalog velocity (Shopify only; best-effort, never fails the store)
    const sitemapPromise = shouldProbeCatalog
        ? (async () => {
              if (!isShopify) await catalogPromise; // platform may be confirmed by the catalog probe
              if (!isShopify) return;
              const velocity = await fetchSitemapVelocity(finalOrigin, {
                  fetchFn,
                  timeoutMs: Math.min(requestTimeoutMs, 8000),
              });
              catalog.sitemapProductCount = velocity.productCount;
              catalog.sitemapCollectionCount = velocity.collectionCount;
              catalog.newestCollectionAt = velocity.newestCollectionAt;
          })().catch(() => {})
        : Promise.resolve();

    // Step 3: Deep Contact & Legal Pages (max 3 additional HTML pages -> hard cap 4 pages/store)
    /** @type {string[]} */
    const contactPagesChecked = [];
    const contactsPromise = extractContacts
        ? (async () => {
              const results = await Promise.all(
                  page.contactUrls.map(async (pageUrl) => {
                      pagesFetched += 1;
                      let res;
                      try {
                          res = await fetchFn(pageUrl, {
                              timeoutMs: Math.min(requestTimeoutMs, 10000),
                              maxBodyBytes: MAX_CONTACT_PAGE_BYTES,
                          });
                      } catch {
                          return null; // Best-effort secondary contact page fetch
                      }
                      if (!(res.statusCode === 200 && res.body && res.finalUrl !== home.finalUrl)) return null;
                      // Parsed on arrival and reduced to small fields: no body or DOM outlives this tick
                      return { url: res.finalUrl, ...extractContactPageFields(res.body, finalDomain) };
                  }),
              );

              // Merged in discovery order, so results do not depend on which page answered first
              for (const contactPage of results) {
                  if (!contactPage) continue;
                  contactPagesChecked.push(contactPage.url);
                  mergeEmails(contactPage.emails);
                  mergePhones(contactPage.phones);
                  for (const [k, v] of Object.entries(contactPage.socials)) {
                      if (!socials[k]) socials[k] = v;
                  }
              }
          })()
        : Promise.resolve();

    await Promise.all([catalogPromise, contactsPromise, sitemapPromise]);

    // Currency labels. `/products.json` returns prices in the currency of the market Shopify picks
    // for the visitor (Shopify Markets converts by visitor country), which the homepage of the same
    // visit states as `Shopify.currency.active`; /meta.json gives the shop's base currency. Prices
    // are labelled with the currency they are actually in, and a conversion is flagged.
    const activeCurrency = shopifyMeta.currency;
    const currencyRate = shopifyMeta.currencyRate ?? null;
    const storeCurrency =
        baseCurrency || (activeCurrency && (currencyRate === null || currencyRate === 1) ? activeCurrency : null) || page.fallbackCurrency || null;
    const priceCurrency = activeCurrency || baseCurrency || page.fallbackCurrency || null;
    catalog.currency = priceCurrency;
    catalog.storeCurrency = storeCurrency;
    catalog.currencyRate = currencyRate;
    catalog.currencyConverted =
        priceCurrency && storeCurrency
            ? priceCurrency !== storeCurrency || (currencyRate !== null && currencyRate !== 1)
            : null;

    // Step 4: Live DNS MX Verification (cached per domain, 3s timeout)
    const rawEmailList = sortEmails(Array.from(emailMap.values())).slice(0, MAX_EMAILS);
    const storeRootDomain = getRegistrableDomain(finalDomain);
    let domainMxResult = null;
    let enrichedEmails;

    if (verifyEmailMx) {
        const uniqueDomains = new Set(rawEmailList.map((e) => e.domain));
        if (storeRootDomain) uniqueDomains.add(storeRootDomain);

        /** @type {Map<string, import('./email_mx.js').MxResult>} */
        const mxResultsByDomain = new Map();
        await Promise.all(
            Array.from(uniqueDomains).map(async (d) => {
                const mx = await verifyMxFn(d);
                mxResultsByDomain.set(d, mx);
            }),
        );

        domainMxResult = storeRootDomain ? mxResultsByDomain.get(storeRootDomain) ?? null : null;

        enrichedEmails = sortEmails(
            rawEmailList.map((entry) => {
                const mx = mxResultsByDomain.get(entry.domain);
                return {
                    ...entry,
                    mxValid: mx ? mx.mxValid : null,
                    mxStatus: mx ? mx.mxStatus : 'skipped',
                    mxProvider: mx ? mx.mxProvider : null,
                    mxRecords: mx ? mx.mxRecords : [],
                };
            }),
        );
    } else {
        enrichedEmails = sortEmails(
            rawEmailList.map((entry) => ({
                ...entry,
                mxValid: null,
                mxStatus: 'skipped',
                mxProvider: null,
                mxRecords: [],
            })),
        );
    }

    // Shopify Plus / Hydrogen / Markets / Checkout Extensibility (passive; Shopify stores only)
    const shopifySignals = isShopify
        ? page.shopifySignals
        : {
              isShopifyPlus: false,
              shopifyPlusConfidence: 'none',
              isHydrogenHeadless: false,
              hasShopifyMarkets: false,
              hasCheckoutExtensibility: false,
              detectedCurrencies: [],
              platformSignals: [],
          };
    // Primary store currency always leads the list; a lone currency is not evidence of Markets
    const detectedCurrencies = isShopify
        ? Array.from(new Set([...(currency && /^[A-Z]{3}$/.test(currency) ? [currency] : []), ...shopifySignals.detectedCurrencies]))
        : [];

    const emails = enrichedEmails.map((e) => e.email);
    const primaryEmailObj = enrichedEmails[0] ?? null;
    const primaryEmail = primaryEmailObj ? primaryEmailObj.email : null;
    const emailProvider =
        primaryEmailObj?.mxProvider ?? domainMxResult?.mxProvider ?? null;
    const domainMxValid = domainMxResult ? domainMxResult.mxValid : null;

    // Pre-charge quality gate: a row without storefront data is delivered free (T-053)
    return applyStoreDataGate({
        inputDomain: String(rawDomain),
        domain: finalDomain,
        url: home.finalUrl,
        status: 'ok',
        billable: true,
        error: null,
        errorCode: null,
        httpStatus: home.statusCode,
        platform,
        platformConfidence: tech.platformConfidence,
        isShopify,
        isShopifyPlus: shopifySignals.isShopifyPlus,
        shopifyPlusConfidence: shopifySignals.shopifyPlusConfidence,
        isHydrogenHeadless: shopifySignals.isHydrogenHeadless,
        hasShopifyMarkets: shopifySignals.hasShopifyMarkets || detectedCurrencies.length >= 2,
        hasCheckoutExtensibility: shopifySignals.hasCheckoutExtensibility,
        detectedCurrencies,
        platformSignals: shopifySignals.platformSignals,
        myshopifyDomain,
        shopName,
        themeName: clip(shopifyMeta.themeName, 200),
        themeId: shopifyMeta.themeId,
        themeSchemaName: clip(shopifyMeta.themeSchemaName, 200),
        themeSchemaVersion: clip(shopifyMeta.themeSchemaVersion, 50),
        title,
        metaDescription,
        language: language || shopifyMeta.locale || null,
        currency,
        priceCurrency: catalog.accessible ? priceCurrency : null,
        country,
        appCount: tech.appCount,
        apps: tech.apps,
        pixels: tech.pixels,
        pixelIds: tech.pixelIds,
        payments: tech.payments,
        appsByCategory: tech.appsByCategory,
        catalog,
        productSampleCount: catalog.productSampleCount,
        catalogTruncated: catalog.catalogTruncated,
        sitemapProductCount: catalog.sitemapProductCount,
        sitemapCollectionCount: catalog.sitemapCollectionCount,
        newestCollectionAt: catalog.newestCollectionAt,
        priceMin: catalog.priceMin,
        priceAvg: catalog.priceAvg,
        priceMax: catalog.priceMax,
        inStockRatio: catalog.inStockRatio,
        primaryEmail,
        emails,
        emailDetails: enrichedEmails,
        domainMxValid,
        emailProvider,
        phones,
        socials,
        pagesFetched,
        contactPagesChecked,
        analyzedAt: new Date().toISOString(),
        elapsedMs: Date.now() - startedAt,
    });
}
