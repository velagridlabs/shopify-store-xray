import dns from 'node:dns/promises';

export const MX_TIMEOUT_MS = 3000;

const EMAIL_REGEX =
    /(?<![a-z0-9._%+-])([a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?![a-z0-9_%+-]|\.[a-z0-9])/gi;

const BLOCKED_EXTENSIONS = new Set([
    'png', 'jpg', 'jpeg', 'webp', 'gif', 'svg', 'ico', 'avif', 'bmp', 'tiff',
    'css', 'js', 'mjs', 'cjs', 'jsx', 'ts', 'tsx', 'map', 'json', 'xml',
    'woff', 'woff2', 'ttf', 'eot', 'otf', 'pdf', 'mp4', 'mp3', 'webm', 'zip',
]);

const BLOCKED_DOMAINS = new Set([
    'example.com',
    'example.org',
    'example.net',
    'test.com',
    'domain.com',
    'yourdomain.com',
    'yourcompany.com',
    'yourstore.com',
    'store.com',
    'company.com',
    'email.com',
    'mysite.com',
    'website.com',
    'placeholder.com',
    'sentry.io',
    'wixpress.com',
    'w3.org',
    'schema.org',
    'myshopify.com',
    'shopifyemail.com',
    'klaviyomail.com',
    'localhost',
]);

const BLOCKED_DOMAIN_SUFFIXES = [
    '.sentry.io',
    '.wixpress.com',
    '.example.com',
    '.example.org',
    '.example.net',
    '.local',
    '.internal',
    '.invalid',
    '.test',
];

const DISPOSABLE_DOMAINS = new Set([
    'mailinator.com',
    'guerrillamail.com',
    'guerrillamail.net',
    'guerrillamail.org',
    'sharklasers.com',
    'grr.la',
    '10minutemail.com',
    '10minutemail.net',
    'tempmail.com',
    'temp-mail.org',
    'temp-mail.io',
    'yopmail.com',
    'yopmail.fr',
    'trashmail.com',
    'trashmail.net',
    'throwaway.email',
    'throwawaymail.com',
    'getnada.com',
    'nada.email',
    'dispostable.com',
    'maildrop.cc',
    'fakeinbox.com',
    'mintemail.com',
    'mytemp.email',
    'mohmal.com',
    'mailnesia.com',
    'burnermail.io',
    'getairmail.com',
    'harakirimail.com',
    'inboxkitten.com',
    'mailsac.com',
    'moakt.com',
    'spamgourmet.com',
    'tempail.com',
    'tempr.email',
    'tmpmail.org',
    'tmpmail.net',
    'wegwerfmail.de',
    'byom.de',
    'discard.email',
    'emailondeck.com',
    'fakemail.net',
    'guerrillamailblock.com',
    'pokemail.net',
    'spam4.me',
]);

const ROLE_LOCAL_PARTS = new Set([
    'info', 'support', 'sales', 'hello', 'contact', 'help', 'helpdesk',
    'care', 'customercare', 'customerservice', 'customer-service', 'customer_service',
    'service', 'services', 'team', 'press', 'media', 'pr', 'marketing',
    'partnerships', 'partner', 'partners', 'wholesale', 'b2b', 'orders',
    'order', 'returns', 'shipping', 'billing', 'accounts', 'accounting',
    'finance', 'admin', 'office', 'legal', 'privacy', 'gdpr', 'dpo',
    'security', 'abuse', 'compliance', 'hr', 'jobs', 'careers', 'recruiting',
    'feedback', 'hi', 'hey', 'shop', 'store', 'concierge', 'general',
    'enquiries', 'inquiries', 'enquiry', 'inquiry', 'kontakt', 'impressum',
    'imprint', 'hola', 'bonjour', 'ciao', 'customersupport', 'clientcare',
    'clientservices', 'vip', 'retail', 'pressinquiries', 'community',
]);

const IGNORED_LOCAL_PARTS = new Set([
    'noreply', 'no-reply', 'no_reply', 'donotreply', 'do-not-reply',
    'do_not_reply', 'mailer-daemon', 'postmaster', 'bounce', 'bounces',
]);

const MULTI_PART_TLDS = new Set([
    'co.uk', 'org.uk', 'ac.uk', 'gov.uk',
    'com.au', 'net.au', 'org.au',
    'co.nz', 'co.jp', 'co.kr', 'co.za', 'co.in', 'co.il',
    'com.br', 'com.mx', 'com.ar', 'com.tr', 'com.sg', 'com.hk', 'com.tw', 'com.cn',
    'com.es', 'com.pl', 'com.ua',
]);

/**
 * Extract the registrable domain (eTLD+1 approximation) from a hostname.
 * @param {string} hostname
 * @returns {string}
 */
export function getRegistrableDomain(hostname) {
    if (!hostname || typeof hostname !== 'string') return '';
    const clean = hostname.trim().toLowerCase().replace(/^www\./, '').replace(/\.+$/, '');
    const parts = clean.split('.').filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_TLDS.has(lastTwo) && parts.length >= 3) {
        return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
}

/**
 * Returns true if the email address passes syntax, asset-extension, telemetry, and disposable filters.
 * @param {string} rawEmail
 * @returns {boolean}
 */
export function isValidBusinessEmail(rawEmail) {
    if (typeof rawEmail !== 'string') return false;
    const email = rawEmail.trim().toLowerCase();
    if (email.length < 6 || email.length > 254) return false;

    const atIdx = email.indexOf('@');
    if (atIdx <= 0 || atIdx !== email.lastIndexOf('@')) return false;

    const local = email.slice(0, atIdx);
    const domain = email.slice(atIdx + 1);

    if (!local || local.length > 64 || !domain || domain.length > 253) return false;
    if (local.startsWith('.') || local.endsWith('.') || local.includes('..')) return false;
    if (!domain.includes('.') || domain.includes('..')) return false;

    const tld = domain.slice(domain.lastIndexOf('.') + 1);
    if (tld.length < 2 || tld.length > 24 || !/^[a-z]+$/.test(tld)) return false;

    // Filter disguised image/asset filenames (e.g., icon@2x.png, hero@3x.webp)
    if (BLOCKED_EXTENSIONS.has(tld)) return false;

    // Filter Sentry/telemetry hashes & UUIDs
    if (/^[0-9a-f]{20,}$/i.test(local)) return false;
    if (/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(local)) return false;

    // Filter system no-reply mailboxes
    if (IGNORED_LOCAL_PARTS.has(local)) return false;

    // Filter placeholder, telemetry, and disposable domains
    if (BLOCKED_DOMAINS.has(domain) || DISPOSABLE_DOMAINS.has(domain)) return false;
    if (BLOCKED_DOMAIN_SUFFIXES.some((suffix) => domain.endsWith(suffix))) return false;

    const rootDomain = getRegistrableDomain(domain);
    if (BLOCKED_DOMAINS.has(rootDomain) || DISPOSABLE_DOMAINS.has(rootDomain)) return false;

    return true;
}

/**
 * Determine whether an email address is a generic role-based inbox (info@, support@, sales@, etc.).
 * @param {string} email
 * @returns {boolean}
 */
export function isRoleEmail(email) {
    const local = String(email || '').trim().toLowerCase().split('@')[0] || '';
    const baseLocal = local.split('+')[0];
    return ROLE_LOCAL_PARTS.has(baseLocal);
}

/**
 * Clean a raw email candidate (decode percent-encoding, strip mailto/query params/punctuation).
 * @param {string} raw
 * @returns {string}
 */
function cleanEmailCandidate(raw) {
    let val = String(raw || '').trim();
    if (val.toLowerCase().startsWith('mailto:')) {
        val = val.slice(7);
    }
    const queryIdx = val.indexOf('?');
    if (queryIdx !== -1) {
        val = val.slice(0, queryIdx);
    }
    // Bound input before the trailing-punctuation regex (quadratic on hostile multi-KB hrefs)
    if (val.length > 320) return '';
    try {
        val = decodeURIComponent(val);
    } catch {
        // Keep raw value on malformed URI sequences
    }
    val = val
        .replace(/^[\s<"'(\[]+/, '')
        .replace(/[\s>"')\].,;:!?]+$/, '')
        .trim()
        .toLowerCase();
    return val;
}

const SKIP_TEXT_TAGS = new Set(['script', 'style', 'noscript', 'svg', 'template']);

/**
 * Walk DOM text nodes and join with spaces so adjacent block/inline tags
 * (e.g., `<p>help@brand.com</p><p>Phone:</p>`) never glue words onto email TLDs.
 *
 * @param {import('cheerio').CheerioAPI} $
 * @returns {string}
 */
export function getSpacedVisibleText($) {
    /** @type {string[]} */
    const parts = [];
    // Iterative traversal: deeply nested hostile markup must not overflow the call stack
    const stack = [$('body')[0] || $.root()[0]];
    while (stack.length > 0) {
        const node = stack.pop();
        if (!node) continue;
        if (node.type === 'text') {
            if (node.data) parts.push(node.data);
            continue;
        }
        if (node.type === 'tag' && SKIP_TEXT_TAGS.has(String(node.name || '').toLowerCase())) {
            continue;
        }
        if (Array.isArray(node.children)) {
            for (let i = node.children.length - 1; i >= 0; i -= 1) stack.push(node.children[i]);
        }
    }
    return parts.join(' ');
}

/**
 * Extract, clean, filter, and deduplicate emails from HTML (mailto links + HTML/text body).
 *
 * @param {string} html
 * @param {import('cheerio').CheerioAPI} [$]
 * @param {string} [storeDomain]
 * @param {string} [visibleText] precomputed getSpacedVisibleText($), to walk the DOM only once per page
 * @returns {Array<{
 *   email: string,
 *   domain: string,
 *   isRole: boolean,
 *   matchesStoreDomain: boolean,
 *   source: 'mailto' | 'text',
 * }>}
 */
export function extractEmails(html, $, storeDomain = '', visibleText = undefined) {
    /** @type {Map<string, { email: string, domain: string, isRole: boolean, matchesStoreDomain: boolean, source: 'mailto' | 'text' }>} */
    const found = new Map();
    const storeRoot = getRegistrableDomain(storeDomain);

    const recordEmail = (candidate, source) => {
        const cleaned = cleanEmailCandidate(candidate);
        if (!isValidBusinessEmail(cleaned)) return;

        const existing = found.get(cleaned);
        // Prefer 'mailto' source over 'text' if discovered via both
        if (existing) {
            if (existing.source !== 'mailto' && source === 'mailto') {
                existing.source = 'mailto';
            }
            return;
        }

        const domain = cleaned.slice(cleaned.indexOf('@') + 1);
        const emailRoot = getRegistrableDomain(domain);
        found.set(cleaned, {
            email: cleaned,
            domain,
            isRole: isRoleEmail(cleaned),
            matchesStoreDomain: Boolean(storeRoot && emailRoot === storeRoot),
            source,
        });
    };

    // 1. High-signal mailto: links via Cheerio if available
    if ($) {
        $('a[href^="mailto:" i], a[href*="mailto:" i]').each((_, el) => {
            const href = $(el).attr('href');
            if (!href) return;
            const afterMailto = href.replace(/^.*mailto:/i, '').split('?')[0];
            for (const part of afterMailto.split(/[,;]/)) {
                recordEmail(part, 'mailto');
            }
        });
    } else if (typeof html === 'string') {
        const mailtoRegex = /href=["']mailto:([^"'?]+)/gi;
        let m;
        while ((m = mailtoRegex.exec(html)) !== null) {
            for (const part of m[1].split(/[,;]/)) {
                recordEmail(part, 'mailto');
            }
        }
    }

    // 2. Visible text + decoded HTML entities (with tag boundaries preserved as spaces)
    const sourcesToScan = [];
    if ($) {
        sourcesToScan.push(visibleText ?? getSpacedVisibleText($));

        // Also scan JSON-LD scripts specifically (often contain official contactPoint email)
        $('script[type="application/ld+json"]').each((_, el) => {
            const txt = $(el).text();
            if (txt) sourcesToScan.push(txt);
        });
    } else if (typeof html === 'string') {
        // Strip script/style blocks and replace remaining tags with spaces
        const stripped = html
            .replace(/<script\b[^>]*>[\s\S]*?<\/script>/gi, ' ')
            .replace(/<style\b[^>]*>[\s\S]*?<\/style>/gi, ' ')
            .replace(/<[^>]+>/g, ' ');
        sourcesToScan.push(stripped);
    }

    for (const chunk of sourcesToScan) {
        if (!chunk) continue;
        const decoded = chunk
            .replace(/&#64;|&#x40;|&commat;/gi, '@')
            .replace(/&#46;|&#x2e;/gi, '.');
        EMAIL_REGEX.lastIndex = 0;
        let match;
        while ((match = EMAIL_REGEX.exec(decoded)) !== null) {
            recordEmail(match[1], 'text');
        }
    }

    return sortEmails(Array.from(found.values()));
}

/**
 * Sort extracted email objects: store-domain first, then mailto, then role/alphabetical.
 * @template {{ email: string, matchesStoreDomain: boolean, source: string, mxValid?: boolean | null }} T
 * @param {T[]} emails
 * @returns {T[]}
 */
export function sortEmails(emails) {
    return [...emails].sort((a, b) => {
        // Prefer verified MX valid when available
        const mxA = a.mxValid === true ? 1 : a.mxValid === false ? -1 : 0;
        const mxB = b.mxValid === true ? 1 : b.mxValid === false ? -1 : 0;
        if (mxB !== mxA) return mxB - mxA;

        if (b.matchesStoreDomain !== a.matchesStoreDomain) {
            return Number(b.matchesStoreDomain) - Number(a.matchesStoreDomain);
        }
        if (a.source !== b.source) {
            return a.source === 'mailto' ? -1 : 1;
        }
        return a.email.localeCompare(b.email);
    });
}

/**
 * Identify the email hosting / security gateway provider from MX hostnames.
 * @param {string[]} mxExchanges
 * @returns {string | null}
 */
export function detectEmailProvider(mxExchanges) {
    if (!Array.isArray(mxExchanges) || mxExchanges.length === 0) return null;
    const joined = mxExchanges.map((h) => h.toLowerCase()).join(' ');

    if (/\b(?:google\.com|googlemail\.com|aspmx\.l\.google\.com|smtp\.google\.com)\b|google\.com$/.test(joined) ||
        mxExchanges.some((h) => /(?:^|\.)(?:google|googlemail)\.com$/i.test(h))) {
        return 'Google Workspace';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:mail\.protection\.outlook\.com|outlook\.com|eo\.outlook\.com|microsoft\.com)$/i.test(h))) {
        return 'Microsoft 365';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:pphosted\.com|ppe-hosted\.com|proofpoint\.com)$/i.test(h))) {
        return 'Proofpoint';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:mimecast\.com|mimecast-offshore\.com)$/i.test(h))) {
        return 'Mimecast';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:protonmail\.ch|proton\.me)$/i.test(h))) {
        return 'Proton';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:zoho\.com|zoho\.eu|zoho\.in|zohomail\.com|zoho\.com\.au)$/i.test(h))) {
        return 'Zoho';
    }
    if (mxExchanges.some((h) => /(?:^|\.)messagingengine\.com$/i.test(h))) {
        return 'Fastmail';
    }
    if (mxExchanges.some((h) => /(?:^|\.)mx\.cloudflare\.net$/i.test(h))) {
        return 'Cloudflare Email Routing';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:amazonaws\.com|awsapps\.com)$/i.test(h))) {
        return 'Amazon WorkMail / SES';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:icloud\.com|me\.com)$/i.test(h))) {
        return 'iCloud Mail';
    }
    if (mxExchanges.some((h) => /(?:^|\.)secureserver\.net$/i.test(h))) {
        return 'GoDaddy';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:privateemail\.com|registrar-servers\.com)$/i.test(h))) {
        return 'Namecheap';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:ionos\.com|ionos\.de|kundenserver\.de|perfora\.net)$/i.test(h))) {
        return 'IONOS';
    }
    if (mxExchanges.some((h) => /(?:^|\.)barracudanetworks\.com$/i.test(h))) {
        return 'Barracuda';
    }
    if (mxExchanges.some((h) => /(?:^|\.)sophos\.com$/i.test(h))) {
        return 'Sophos';
    }
    if (mxExchanges.some((h) => /(?:^|\.)emailsrvr\.com$/i.test(h))) {
        return 'Rackspace';
    }
    if (mxExchanges.some((h) => /(?:^|\.)improvmx\.com$/i.test(h))) {
        return 'ImprovMX';
    }
    if (mxExchanges.some((h) => /(?:^|\.)(?:yahoodns\.net|yahoo\.com)$/i.test(h))) {
        return 'Yahoo Mail';
    }

    return 'Custom / Self-Hosted';
}

/** @type {Map<string, Promise<MxResult>>} */
const mxCache = new Map();
// Shared mail domains (gmail.com, outlook.com ...) dominate the hits; the cap keeps a run over
// tens of thousands of stores from growing the cache without bound (oldest entries go first).
export const MX_CACHE_MAX_ENTRIES = 5000;

/**
 * @typedef {Object} MxResult
 * @property {string} domain
 * @property {boolean | null} mxValid
 * @property {'valid' | 'invalid' | 'null_mx' | 'timeout' | 'error' | 'skipped'} mxStatus
 * @property {string | null} mxProvider
 * @property {string[]} mxRecords
 */

/**
 * Clear the module-level MX DNS cache (useful between test suites).
 */
export function clearMxCache() {
    mxCache.clear();
}

/** Number of cached MX lookups (for tests and diagnostics). */
export function mxCacheSize() {
    return mxCache.size;
}

/**
 * Perform live DNS MX resolution with per-domain promise caching and a strict 3s timeout.
 *
 * @param {string} rawDomain
 * @param {{ timeoutMs?: number, resolveMxFn?: typeof dns.resolveMx, useCache?: boolean }} [options]
 * @returns {Promise<MxResult>}
 */
export async function verifyDomainMx(rawDomain, options = {}) {
    const domain = String(rawDomain || '').trim().toLowerCase().replace(/\.+$/, '');
    if (!domain || !domain.includes('.')) {
        return {
            domain,
            mxValid: false,
            mxStatus: 'invalid',
            mxProvider: null,
            mxRecords: [],
        };
    }

    // Injected resolvers (tests) bypass the cache unless they opt in explicitly
    const useCache = options.useCache ?? !options.resolveMxFn;
    if (useCache && mxCache.has(domain)) {
        return mxCache.get(domain);
    }

    const resolveMxFn = options.resolveMxFn ?? dns.resolveMx;
    const timeoutMs = options.timeoutMs ?? MX_TIMEOUT_MS;

    const lookupPromise = (async () => {
        let timer;
        try {
            const timeoutPromise = new Promise((_, reject) => {
                timer = setTimeout(() => {
                    const err = new Error(`MX lookup timed out after ${timeoutMs}ms`);
                    err.code = 'ETIMEOUT';
                    reject(err);
                }, timeoutMs);
                if (typeof timer.unref === 'function') timer.unref();
            });

            const records = await Promise.race([resolveMxFn(domain), timeoutPromise]);
            clearTimeout(timer);

            if (!Array.isArray(records) || records.length === 0) {
                return {
                    domain,
                    mxValid: false,
                    mxStatus: 'invalid',
                    mxProvider: null,
                    mxRecords: [],
                };
            }

            // RFC 7505 Null MX check (priority 0, exchange "." or "")
            const validExchanges = records
                .filter((r) => r && typeof r.exchange === 'string')
                .sort((a, b) => (a.priority ?? 0) - (b.priority ?? 0))
                .map((r) => r.exchange.trim().replace(/\.+$/, '').toLowerCase())
                .filter((ex) => ex.length > 0 && ex !== '.');

            if (validExchanges.length === 0) {
                return {
                    domain,
                    mxValid: false,
                    mxStatus: 'null_mx',
                    mxProvider: null,
                    mxRecords: [],
                };
            }

            const deduped = [...new Set(validExchanges)].slice(0, 5);
            return {
                domain,
                mxValid: true,
                mxStatus: 'valid',
                mxProvider: detectEmailProvider(deduped),
                mxRecords: deduped,
            };
        } catch (err) {
            clearTimeout(timer);
            const code = err?.code || '';
            if (code === 'ETIMEOUT' || code === 'TIMEOUT') {
                return {
                    domain,
                    mxValid: null,
                    mxStatus: 'timeout',
                    mxProvider: null,
                    mxRecords: [],
                };
            }
            if (code === 'ENODATA' || code === 'ENOTFOUND' || code === 'NXDOMAIN') {
                return {
                    domain,
                    mxValid: false,
                    mxStatus: 'invalid',
                    mxProvider: null,
                    mxRecords: [],
                };
            }
            return {
                domain,
                mxValid: null,
                mxStatus: 'error',
                mxProvider: null,
                mxRecords: [],
            };
        }
    })();

    if (useCache) {
        if (mxCache.size >= MX_CACHE_MAX_ENTRIES) {
            mxCache.delete(mxCache.keys().next().value);
        }
        mxCache.set(domain, lookupPromise);
    }

    return lookupPromise;
}
