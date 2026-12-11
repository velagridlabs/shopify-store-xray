/**
 * Ad-pixel detection from Shopify's web-pixels manager and from classic inline tags, with the
 * pixel IDs each store has configured.
 *
 * Most Shopify stores no longer paste `fbq('init')` or `gtag/js` snippets into their theme. Their
 * Meta, TikTok and Google pixels are installed through the official sales-channel apps, which
 * Shopify loads from a JSON list in the page source:
 *
 *   webPixelsConfigList: [{"id":"...","type":"APP","apiClientId":2329312,
 *     "configuration":"{\"pixel_id\":\"9642...\",\"pixel_type\":\"facebook_pixel\"}", ...}, ...]
 *
 * In the 2026-12-09 field benchmark 114 of 118 Shopify homepages carried this list, and reading
 * only inline tags found 4/73 Meta, 2/27 TikTok, 4/60 GA4 and 4/49 Google Ads pixels.
 *
 * Everything here runs on the raw homepage string, before `stripHeavyMarkup` drops the inline
 * scripts that hold the list, and uses only indexOf scans and bounded, anchored regexes (linear
 * time on hostile input).
 */

/** Shopify app client IDs of the official pixel channels (stable public app IDs). */
export const WEB_PIXEL_APP_IDS = {
    META: '2329312', // Facebook & Instagram
    TIKTOK: '4383523', // TikTok
    GOOGLE: '1780363', // Google & YouTube
    PINTEREST: '3009811', // Pinterest
    MICROSOFT: '2997493', // Microsoft Channel (UET)
};

/** Pixel names, identical to the names in APP_SIGNATURES so both sources merge into one list. */
export const PIXEL_NAMES = {
    META: 'Meta Pixel',
    TIKTOK: 'TikTok Pixel',
    GA4: 'Google Analytics 4',
    GOOGLE_ADS: 'Google Ads',
    PINTEREST: 'Pinterest Tag',
    MICROSOFT: 'Microsoft UET',
    REDDIT: 'Reddit Pixel',
};

const LIST_KEY = 'webPixelsConfigList';
/** The largest list seen in 124 saved benchmark homepages is ~60 KB; anything past 1 MB is not a pixel list. */
export const MAX_LIST_CHARS = 1024 * 1024;
const MAX_LIST_OCCURRENCES = 3;
const MAX_ENTRIES = 300;
const MAX_IDS_PER_PIXEL = 10;
const MAX_NESTED_JSON_DEPTH = 4;
const MAX_CONFIG_CHARS = 64 * 1024;

const ID_PATTERNS = {
    META: /^\d{6,20}$/,
    TIKTOK: /^[A-Z0-9]{15,25}$/,
    GA4: /^G-[A-Z0-9]{6,14}$/,
    GOOGLE_ADS: /^AW-\d{6,14}(?:\/[\w-]{1,64})?$/,
    PINTEREST: /^\d{10,16}$/,
    MICROSOFT: /^\d{4,12}$/,
    REDDIT: /^(?:a2|t2)_[a-z0-9]{4,20}$/i,
};

/**
 * Return the text of the JSON array or object that starts at `start`, or null when it is not
 * closed within `maxChars`. String-aware, so brackets inside strings are ignored.
 * @param {string} source
 * @param {number} start index of `[` or `{`
 * @param {number} maxChars
 * @returns {string | null}
 */
export function sliceBalancedJson(source, start, maxChars = MAX_LIST_CHARS) {
    const open = source[start];
    if (open !== '[' && open !== '{') return null;
    let depth = 0;
    let inString = false;
    const end = Math.min(source.length, start + maxChars);
    for (let i = start; i < end; i += 1) {
        const ch = source.charCodeAt(i);
        if (inString) {
            if (ch === 92 /* \ */) i += 1;
            else if (ch === 34 /* " */) inString = false;
            continue;
        }
        if (ch === 34) inString = true;
        else if (ch === 91 /* [ */ || ch === 123 /* { */) depth += 1;
        else if (ch === 93 /* ] */ || ch === 125 /* } */) {
            depth -= 1;
            if (depth === 0) return source.slice(start, i + 1);
        }
    }
    return null;
}

/**
 * Parse JSON, then keep parsing string values that are themselves JSON documents (the Google
 * channel nests `config` as a JSON string inside the `configuration` JSON string).
 * @param {unknown} value
 * @param {number} depth
 */
function deepParse(value, depth = 0) {
    if (depth > MAX_NESTED_JSON_DEPTH) return value;
    if (typeof value === 'string') {
        const trimmed = value.trim();
        if (trimmed.length < 2 || trimmed.length > MAX_CONFIG_CHARS) return value;
        const first = trimmed[0];
        if (first !== '{' && first !== '[') return value;
        try {
            return deepParse(JSON.parse(trimmed), depth + 1);
        } catch {
            return value;
        }
    }
    if (Array.isArray(value)) return value.map((item) => deepParse(item, depth + 1));
    if (value && typeof value === 'object') {
        const out = {};
        for (const [k, v] of Object.entries(value)) out[k] = deepParse(v, depth + 1);
        return out;
    }
    return value;
}

/**
 * Every string value (and object key value pair) inside a parsed configuration, depth-limited.
 * @param {unknown} value
 * @param {(key: string | null, str: string) => void} visit
 * @param {string | null} key
 * @param {number} depth
 */
function walkStrings(value, visit, key = null, depth = 0) {
    if (depth > 8) return;
    if (typeof value === 'string') {
        visit(key, value.trim());
    } else if (Array.isArray(value)) {
        for (const item of value) walkStrings(item, visit, key, depth + 1);
    } else if (value && typeof value === 'object') {
        for (const [k, v] of Object.entries(value)) walkStrings(v, visit, k, depth + 1);
    } else if (typeof value === 'number' && Number.isSafeInteger(value)) {
        visit(key, String(value));
    }
}

/**
 * Find and parse every `webPixelsConfigList` array in a page (raw HTML, scripts intact).
 * @param {string} html
 * @returns {any[] | null} entries, or null when the page has no parseable list
 */
export function parseWebPixelsConfigList(html) {
    if (typeof html !== 'string' || html.length === 0) return null;
    /** @type {any[] | null} */
    let entries = null;
    let from = 0;
    for (let n = 0; n < MAX_LIST_OCCURRENCES; n += 1) {
        const at = html.indexOf(LIST_KEY, from);
        if (at === -1) break;
        from = at + LIST_KEY.length;
        // `webPixelsConfigList: [`, `"webPixelsConfigList":[` or `webPixelsConfigList = [`
        let bracket = -1;
        for (let i = from; i < Math.min(html.length, from + 16); i += 1) {
            const ch = html[i];
            if (ch === '[') {
                bracket = i;
                break;
            }
            if (ch !== ':' && ch !== '=' && ch !== '"' && ch !== '\'' && ch !== '\\' && !/\s/.test(ch)) break;
        }
        if (bracket === -1) continue;
        const text = sliceBalancedJson(html, bracket);
        if (!text) continue;
        let parsed;
        try {
            parsed = JSON.parse(text);
        } catch {
            continue;
        }
        if (!Array.isArray(parsed)) continue;
        entries = (entries ?? []).concat(parsed.slice(0, MAX_ENTRIES));
        from = bracket + text.length;
    }
    return entries;
}

/**
 * Detect pixels configured in the web-pixels manager.
 * @param {string} html raw homepage HTML
 * @returns {{ found: boolean, entryCount: number, pixelIds: Record<string, string[]> }}
 */
export function extractWebPixels(html) {
    /** @type {Record<string, Set<string>>} */
    const ids = {};
    /** @type {Set<string>} */
    const names = new Set();
    const add = (name, id) => {
        names.add(name);
        if (!ids[name]) ids[name] = new Set();
        if (id && ids[name].size < MAX_IDS_PER_PIXEL) ids[name].add(id);
    };

    const entries = parseWebPixelsConfigList(html);
    if (!entries) return { found: false, entryCount: 0, pixelIds: {} };

    for (const entry of entries) {
        if (!entry || typeof entry !== 'object') continue;
        const appId = entry.apiClientId == null ? '' : String(entry.apiClientId);
        const config = deepParse(typeof entry.configuration === 'string' ? entry.configuration : '{}');
        const cfg = config && typeof config === 'object' && !Array.isArray(config) ? config : {};

        // Meta: the Facebook & Instagram channel, or any app writing a facebook_pixel config
        if (appId === WEB_PIXEL_APP_IDS.META || cfg.pixel_type === 'facebook_pixel') {
            const id = String(cfg.pixel_id ?? '').trim();
            add(PIXEL_NAMES.META, ID_PATTERNS.META.test(id) ? id : null);
        }

        // TikTok: the TikTok channel stores its pixel as `pixelCode`
        const pixelCode = typeof cfg.pixelCode === 'string' ? cfg.pixelCode.trim() : '';
        if (appId === WEB_PIXEL_APP_IDS.TIKTOK || ID_PATTERNS.TIKTOK.test(pixelCode)) {
            add(PIXEL_NAMES.TIKTOK, ID_PATTERNS.TIKTOK.test(pixelCode) ? pixelCode : null);
        }

        // Google: GA4 measurement IDs and Google Ads conversion IDs anywhere in the configuration
        // (the Google & YouTube channel keeps them in `config.google_tag_ids`). Only exact ID
        // strings count, so a `GT-` combined tag or a free-text field never adds a pixel.
        walkStrings(cfg, (_key, str) => {
            if (ID_PATTERNS.GA4.test(str)) add(PIXEL_NAMES.GA4, str);
            else if (ID_PATTERNS.GOOGLE_ADS.test(str)) add(PIXEL_NAMES.GOOGLE_ADS, str.split('/')[0]);
        });

        if (appId === WEB_PIXEL_APP_IDS.PINTEREST) {
            const tag = String(cfg.tagID ?? cfg.tagId ?? '').trim();
            add(PIXEL_NAMES.PINTEREST, ID_PATTERNS.PINTEREST.test(tag) ? tag : null);
        }

        if (appId === WEB_PIXEL_APP_IDS.MICROSOFT) {
            const candidates = [];
            walkStrings(cfg, (key, str) => {
                if ((key === 'ti' || key === 'tagIds') && ID_PATTERNS.MICROSOFT.test(str)) candidates.push(str);
            });
            add(PIXEL_NAMES.MICROSOFT, candidates[0] ?? null);
            for (const extra of candidates.slice(1)) add(PIXEL_NAMES.MICROSOFT, extra);
        }

        const redditId = typeof cfg.redditPixelId === 'string' ? cfg.redditPixelId.trim() : '';
        if (ID_PATTERNS.REDDIT.test(redditId)) add(PIXEL_NAMES.REDDIT, redditId);
    }

    /** @type {Record<string, string[]>} */
    const pixelIds = {};
    for (const name of names) pixelIds[name] = Array.from(ids[name] ?? []);
    return { found: true, entryCount: entries.length, pixelIds };
}

// Classic inline snippets. Each pattern is anchored on a fixed literal and has bounded repetition.
const INLINE_ID_PATTERNS = [
    { name: PIXEL_NAMES.META, regex: /fbq\s{0,5}\(\s{0,5}['"]init['"]\s{0,5},\s{0,5}['"](\d{6,20})['"]/g },
    { name: PIXEL_NAMES.TIKTOK, regex: /ttq\.load\s{0,5}\(\s{0,5}['"]([A-Z0-9]{15,25})['"]/g },
    { name: PIXEL_NAMES.GA4, regex: /['"\/=](G-[A-Z0-9]{6,14})(?![A-Z0-9])/g },
    { name: PIXEL_NAMES.GOOGLE_ADS, regex: /['"\/=](AW-\d{6,14})(?!\d)/g },
];
/** Google IDs only count next to a Google loader or gtag call (a bare `G-...` string can be anything). */
const GOOGLE_CONTEXT = /googletagmanager\.com\/gtag\/js|gtag\s{0,5}\(\s{0,5}['"]config['"]/;

/**
 * Pixel IDs from classic inline snippets (`fbq('init', ...)`, `ttq.load(...)`, gtag `G-`/`AW-`).
 * @param {string} html raw homepage HTML
 * @returns {Record<string, string[]>}
 */
export function extractInlinePixelIds(html) {
    /** @type {Record<string, string[]>} */
    const out = {};
    if (typeof html !== 'string' || html.length === 0) return out;
    const hasGoogle = GOOGLE_CONTEXT.test(html);
    for (const { name, regex } of INLINE_ID_PATTERNS) {
        if ((name === PIXEL_NAMES.GA4 || name === PIXEL_NAMES.GOOGLE_ADS) && !hasGoogle) continue;
        regex.lastIndex = 0;
        let match;
        const found = new Set();
        while ((match = regex.exec(html)) !== null && found.size < MAX_IDS_PER_PIXEL) found.add(match[1]);
        if (found.size > 0) out[name] = Array.from(found);
    }
    return out;
}

/**
 * Merge per-source pixel ID maps (deduplicated, at most MAX_IDS_PER_PIXEL per pixel, sorted keys).
 * @param {...Record<string, string[]>} maps
 * @returns {Record<string, string[]>}
 */
export function mergePixelIds(...maps) {
    /** @type {Map<string, Set<string>>} */
    const merged = new Map();
    for (const map of maps) {
        for (const [name, list] of Object.entries(map || {})) {
            if (!merged.has(name)) merged.set(name, new Set());
            const set = merged.get(name);
            for (const id of list) if (set.size < MAX_IDS_PER_PIXEL) set.add(id);
        }
    }
    /** @type {Record<string, string[]>} */
    const out = {};
    for (const name of Array.from(merged.keys()).sort((a, b) => a.localeCompare(b))) {
        out[name] = Array.from(merged.get(name));
    }
    return out;
}
