import { getRegistrableDomain } from './email_mx.js';

/**
 * Pre-charge quality gate (T-053). A row reaches billing only when it carries real storefront
 * data. Rows that fetched fine but tell the customer nothing about a store are delivered free:
 *
 * - `non_store`: the page is a platform vendor's corporate site (e.g. `shopify.io` redirecting to
 *   `shopify.com`), or the input redirected to another registrable domain whose page has no
 *   platform and no storefront signal;
 * - `no_store_data`: no theme, no catalog, no apps beyond infrastructure (Cloudflare), no
 *   payments, no email or phone, and no non-Shopify e-commerce platform. This covers near-empty
 *   pages (a 69-byte page with platform `Unknown`) and headless storefronts that expose only
 *   social links.
 *
 * Deterministic: it reads only the analyzed row.
 */

export const NO_STORE_DATA_STATUS = 'no_store_data';
export const NON_STORE_STATUS = 'non_store';

/** Apps that describe hosting or delivery infrastructure, not the storefront. */
export const INFRASTRUCTURE_APPS = new Set(['Cloudflare']);

/**
 * Corporate and marketing sites of e-commerce platform vendors. Matched on the exact host (or
 * its `www.`), so merchant subdomains such as `brand.myshopify.com` are never matched.
 */
export const PLATFORM_VENDOR_HOSTS = new Set([
    'shopify.com',
    'shopify.io',
    'shopify.dev',
    'shopify.engineering',
    'shopifyplus.com',
    'myshopify.com',
    'shop.app',
    'hydrogen.shopify.dev',
    'bigcommerce.com',
    'woocommerce.com',
    'wordpress.com',
    'wordpress.org',
    'wix.com',
    'squarespace.com',
    'magento.com',
    'business.adobe.com',
    'shopware.com',
    'prestashop.com',
    'webflow.com',
    'ecwid.com',
]);

const positive = (n) => typeof n === 'number' && Number.isFinite(n) && n > 0;
const nonEmpty = (v) => Array.isArray(v) && v.length > 0;

/**
 * @param {string} value
 * @returns {string | null}
 */
function hostOf(value) {
    const raw = String(value || '').trim().toLowerCase();
    if (!raw) return null;
    try {
        const url = new URL(/^https?:\/\//.test(raw) ? raw : `https://${raw}`);
        return url.hostname.replace(/^www\./, '').replace(/\.+$/, '') || null;
    } catch {
        return null;
    }
}

/**
 * Storefront signals found in an analyzed row (empty list = nothing a customer can use).
 * @param {any} row
 * @returns {string[]}
 */
export function storefrontEvidence(row) {
    const evidence = [];
    if (row?.themeName || row?.themeId) evidence.push('theme');
    const catalog = row?.catalog || {};
    if (
        (catalog.accessible && positive(catalog.productSampleCount ?? row?.productSampleCount)) ||
        positive(row?.productSampleCount) ||
        positive(catalog.publishedProductsCount) ||
        positive(catalog.sitemapProductCount ?? row?.sitemapProductCount)
    ) {
        evidence.push('catalog');
    }
    const apps = Array.isArray(row?.apps) ? row.apps : [];
    if (apps.some((name) => !INFRASTRUCTURE_APPS.has(name))) evidence.push('apps');
    if (nonEmpty(row?.pixels)) evidence.push('pixels');
    if (nonEmpty(row?.payments)) evidence.push('payments');
    if (nonEmpty(row?.emails) || row?.primaryEmail) evidence.push('emails');
    if (nonEmpty(row?.phones)) evidence.push('phones');
    // The platform itself is the main finding for a non-Shopify store (no catalog probe runs there)
    if (row?.platform && row.platform !== 'Unknown' && row.platform !== 'Shopify') evidence.push('platform');
    return evidence;
}

/**
 * Decide whether an `ok` row may be billed.
 * @param {any} row
 * @returns {{ status: string, code: string, message: string } | null} null when billable
 */
export function assessStoreData(row) {
    if (!row || row.status !== 'ok') return null;

    const finalHost = hostOf(row.domain || row.url);
    if (finalHost && PLATFORM_VENDOR_HOSTS.has(finalHost)) {
        const inputHost = hostOf(row.inputDomain);
        const via = inputHost && inputHost !== finalHost ? ` (${inputHost} redirects there)` : '';
        return {
            status: NON_STORE_STATUS,
            code: 'NON_STORE',
            message: `${finalHost} is an e-commerce platform vendor's own site, not a storefront${via}.`,
        };
    }

    const evidence = storefrontEvidence(row);
    if (evidence.length > 0) return null;

    const inputHost = hostOf(row.inputDomain);
    const inputRoot = inputHost ? getRegistrableDomain(inputHost) : null;
    const finalRoot = finalHost ? getRegistrableDomain(finalHost) : null;
    if (inputRoot && finalRoot && inputRoot !== finalRoot && (!row.platform || row.platform === 'Unknown')) {
        return {
            status: NON_STORE_STATUS,
            code: 'NON_STORE',
            message: `${inputHost} redirects to ${finalHost}, which shows no storefront data.`,
        };
    }

    return {
        status: NO_STORE_DATA_STATUS,
        code: 'NO_STORE_DATA',
        message: 'The page loaded but carries no storefront data (no theme, catalog, apps, payments, email or phone).',
    };
}

/**
 * Apply the gate in place: a row without storefront data becomes a free row with
 * `billable: false`; the fields that were found (title, socials, platform) are kept.
 * @template T
 * @param {T} row
 * @returns {T}
 */
export function applyStoreDataGate(row) {
    const verdict = assessStoreData(row);
    if (!verdict) return row;
    const r = /** @type {any} */ (row);
    r.status = verdict.status;
    r.billable = false;
    r.error = verdict.message;
    r.errorCode = verdict.code;
    return row;
}
