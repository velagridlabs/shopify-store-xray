import dns from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import zlib from 'node:zlib';

export const MAX_REDIRECTS = 5;
export const MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB hard cap

const ALLOWED_PROTOCOLS = new Set(['http:', 'https:']);
const ALLOWED_PORTS = new Set(['', '80', '443']);
const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

const BLOCKED_HOSTNAMES = new Set([
    'localhost',
    'ip6-localhost',
    'ip6-loopback',
    'metadata',
    'metadata.google.internal',
    'metadata.goog',
    'instance-data',
]);

const BLOCKED_HOST_SUFFIXES = [
    '.localhost',
    '.local',
    '.internal',
    '.localdomain',
    '.arpa',
];

export const DEFAULT_USER_AGENT =
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36';

/**
 * Typed error raised when an SSRF, redirect, timeout, or body-size policy is violated.
 */
export class SSRFError extends Error {
    /**
     * @param {string} message
     * @param {string} code
     */
    constructor(message, code = 'SSRF_BLOCKED') {
        super(message);
        this.name = 'SSRFError';
        this.code = code;
    }
}

/**
 * Parse a dotted-quad IPv4 string into an unsigned 32-bit integer.
 * @param {string} ip
 * @returns {number | null}
 */
export function parseIPv4ToInt(ip) {
    if (!net.isIPv4(ip)) return null;
    const parts = ip.split('.');
    if (parts.length !== 4) return null;
    let value = 0;
    for (const part of parts) {
        const octet = Number(part);
        if (!Number.isInteger(octet) || octet < 0 || octet > 255) return null;
        value = ((value << 8) | octet) >>> 0;
    }
    return value;
}

/**
 * Build an IPv4 CIDR checker tuple [networkInt, maskInt].
 * @param {string} cidr
 * @returns {[number, number]}
 */
function compileIPv4Cidr(cidr) {
    const [baseIp, prefixStr] = cidr.split('/');
    const baseInt = parseIPv4ToInt(baseIp);
    const prefix = Number(prefixStr);
    if (baseInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) {
        throw new Error(`Invalid IPv4 CIDR: ${cidr}`);
    }
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    return [(baseInt & mask) >>> 0, mask];
}

const BLOCKED_IPV4_CIDRS = [
    '0.0.0.0/8',       // Current network / unspecified
    '10.0.0.0/8',      // RFC 1918 private
    '100.64.0.0/10',   // RFC 6598 CGNAT / shared address space
    '127.0.0.0/8',     // Loopback
    '169.254.0.0/16',  // Link-local & cloud metadata (169.254.169.254)
    '172.16.0.0/12',   // RFC 1918 private
    '192.0.0.0/24',    // IETF protocol assignments
    '192.0.2.0/24',    // TEST-NET-1
    '192.88.99.0/24',  // 6to4 relay anycast
    '192.168.0.0/16',  // RFC 1918 private
    '198.18.0.0/15',   // Benchmarking
    '198.51.100.0/24', // TEST-NET-2
    '203.0.113.0/24',  // TEST-NET-3
    '224.0.0.0/4',     // Multicast
    '240.0.0.0/4',     // Reserved & broadcast (255.255.255.255)
    '168.63.129.16/32', // Azure platform / metadata endpoint (public-looking, host-local)
].map(compileIPv4Cidr);

/**
 * Returns true if an IPv4 address belongs to any blocked/non-public range.
 * @param {string} ip
 * @returns {boolean}
 */
export function isBlockedIPv4(ip) {
    const intVal = parseIPv4ToInt(ip);
    if (intVal === null) return true; // fail closed
    for (const [network, mask] of BLOCKED_IPV4_CIDRS) {
        if (((intVal & mask) >>> 0) === network) {
            return true;
        }
    }
    return false;
}

/**
 * Parse an IPv6 address (including compressed :: and embedded IPv4 tails) into a 128-bit BigInt.
 * Rejects zone identifiers (%).
 * @param {string} rawIp
 * @returns {bigint | null}
 */
export function parseIPv6ToBigInt(rawIp) {
    if (typeof rawIp !== 'string') return null;
    const ip = rawIp.trim().toLowerCase();
    if (!ip || ip.includes('%') || !net.isIPv6(ip)) return null;

    // Expand embedded IPv4 tail (e.g., ::ffff:127.0.0.1 -> ::ffff:7f00:1)
    let normalized = ip;
    if (normalized.includes('.')) {
        const lastColon = normalized.lastIndexOf(':');
        if (lastColon === -1) return null;
        const ipv4Part = normalized.slice(lastColon + 1);
        const ipv4Int = parseIPv4ToInt(ipv4Part);
        if (ipv4Int === null) return null;
        const high16 = ((ipv4Int >>> 16) & 0xffff).toString(16);
        const low16 = (ipv4Int & 0xffff).toString(16);
        normalized = `${normalized.slice(0, lastColon + 1)}${high16}:${low16}`;
    }

    const halves = normalized.split('::');
    if (halves.length > 2) return null;

    let groups;
    if (halves.length === 2) {
        const left = halves[0] ? halves[0].split(':') : [];
        const right = halves[1] ? halves[1].split(':') : [];
        const missing = 8 - (left.length + right.length);
        if (missing < 1) return null;
        groups = [...left, ...new Array(missing).fill('0'), ...right];
    } else {
        groups = normalized.split(':');
        if (groups.length !== 8) return null;
    }

    let result = 0n;
    for (const group of groups) {
        if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
        result = (result << 16n) | BigInt(parseInt(group, 16));
    }
    return result;
}

const FULL_IPV6_MASK = (1n << 128n) - 1n;

/**
 * Build an IPv6 CIDR checker tuple [networkBigInt, maskBigInt].
 * @param {string} cidr
 * @returns {[bigint, bigint]}
 */
function compileIPv6Cidr(cidr) {
    const [baseIp, prefixStr] = cidr.split('/');
    const baseVal = parseIPv6ToBigInt(baseIp);
    const prefix = Number(prefixStr);
    if (baseVal === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 128) {
        throw new Error(`Invalid IPv6 CIDR: ${cidr}`);
    }
    const shift = BigInt(128 - prefix);
    const mask = prefix === 0 ? 0n : ((FULL_IPV6_MASK >> shift) << shift);
    return [baseVal & mask, mask];
}

const BLOCKED_IPV6_CIDRS = [
    '::/128',           // Unspecified
    '::1/128',          // Loopback
    '::/96',            // Deprecated IPv4-compatible IPv6
    '::ffff:0:0/96',    // IPv4-mapped IPv6 (e.g., ::ffff:127.0.0.1, ::ffff:7f00:1)
    '::ffff:0:0:0/96',  // IPv4-translated (RFC 2765)
    '64:ff9b::/96',     // NAT64 well-known prefix
    '64:ff9b:1::/48',   // NAT64 local-use prefix
    '100::/64',         // Discard-only
    '2001::/32',        // Teredo tunneling (can encapsulate private IPv4)
    '2001::/23',        // IETF protocol assignments (incl. benchmarking 2001:2::/48)
    '3fff::/20',        // Documentation (RFC 9637)
    '2001:10::/28',     // ORCHID
    '2001:20::/28',     // ORCHIDv2
    '2001:db8::/32',    // Documentation
    '2002::/16',        // 6to4 (can encapsulate private IPv4)
    'fc00::/7',         // Unique Local Addresses (ULA)
    'fe80::/10',        // Link-local
    'fec0::/10',        // Deprecated site-local
    'ff00::/8',         // Multicast
].map(compileIPv6Cidr);

// Only global unicast space is ever publicly routable; everything outside it fails closed
const [GLOBAL_UNICAST_NETWORK, GLOBAL_UNICAST_MASK] = compileIPv6Cidr('2000::/3');

/**
 * Returns true if an IPv6 address belongs to any blocked/non-public range.
 * @param {string} ip
 * @returns {boolean}
 */
export function isBlockedIPv6(ip) {
    const val = parseIPv6ToBigInt(ip);
    if (val === null) return true; // fail closed
    if ((val & GLOBAL_UNICAST_MASK) !== GLOBAL_UNICAST_NETWORK) return true;
    for (const [network, mask] of BLOCKED_IPV6_CIDRS) {
        if ((val & mask) === network) {
            return true;
        }
    }
    return false;
}

/**
 * Strip optional IPv6 brackets and check whether an IPv4 or IPv6 address is blocked.
 * Fails closed for invalid IP strings.
 * @param {string} ip
 * @returns {boolean}
 */
export function isBlockedIp(ip) {
    if (typeof ip !== 'string') return true;
    const cleaned = ip.trim().replace(/^\[/, '').replace(/\]$/, '');
    if (!cleaned || cleaned.includes('%')) return true;
    if (net.isIPv4(cleaned)) return isBlockedIPv4(cleaned);
    if (net.isIPv6(cleaned)) return isBlockedIPv6(cleaned);
    return true;
}

/**
 * Strip trailing dots and lowercase a hostname for consistent matching.
 * @param {string} hostname
 * @returns {string}
 */
function normalizeHostname(hostname) {
    return hostname.trim().replace(/^\[/, '').replace(/\]$/, '').replace(/\.+$/, '').toLowerCase();
}

/**
 * Validate URL syntax, protocol, port, credentials, and hostname BEFORE any DNS lookup.
 * @param {string} rawUrl
 * @returns {URL}
 */
export function validateUrlSyntax(rawUrl) {
    if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
        throw new SSRFError('Empty or invalid URL', 'SSRF_URL');
    }

    let parsed;
    try {
        parsed = new URL(rawUrl.trim());
    } catch {
        throw new SSRFError(`Malformed URL: ${rawUrl}`, 'SSRF_URL');
    }

    if (!ALLOWED_PROTOCOLS.has(parsed.protocol)) {
        throw new SSRFError(`Blocked URL scheme "${parsed.protocol}" (only http/https allowed)`, 'SSRF_SCHEME');
    }

    if (parsed.username || parsed.password) {
        throw new SSRFError('Blocked URL containing embedded credentials', 'SSRF_CREDENTIALS');
    }

    if (!ALLOWED_PORTS.has(parsed.port)) {
        throw new SSRFError(`Blocked non-standard port "${parsed.port}"`, 'SSRF_PORT');
    }

    const hostname = normalizeHostname(parsed.hostname);
    if (!hostname || hostname.includes('%')) {
        throw new SSRFError(`Invalid hostname "${parsed.hostname}"`, 'SSRF_HOST');
    }

    if (
        BLOCKED_HOSTNAMES.has(hostname) ||
        BLOCKED_HOST_SUFFIXES.some((suffix) => hostname.endsWith(suffix))
    ) {
        throw new SSRFError(`Blocked internal/reserved hostname "${hostname}"`, 'SSRF_HOST');
    }

    const ipVersion = net.isIP(hostname);
    if (ipVersion !== 0 && isBlockedIp(hostname)) {
        throw new SSRFError(`Blocked private/reserved IP address "${hostname}"`, 'SSRF_IP');
    }

    return parsed;
}

/**
 * Run a promise with a strict timeout and clean timer disposal.
 * @template T
 * @param {Promise<T>} promise
 * @param {number} timeoutMs
 * @param {string} errorMessage
 * @param {string} errorCode
 * @returns {Promise<T>}
 */
function withTimeout(promise, timeoutMs, errorMessage, errorCode = 'TIMEOUT') {
    let timer;
    const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
            reject(new SSRFError(errorMessage, errorCode));
        }, Math.max(1, timeoutMs));
        if (typeof timer.unref === 'function') timer.unref();
    });
    return Promise.race([promise, timeoutPromise]).finally(() => {
        clearTimeout(timer);
    });
}

/**
 * Validate a URL, resolve all DNS A/AAAA records via dns.lookup(..., { all: true }),
 * and reject if ANY resolved IP falls inside a blocked/private/metadata CIDR.
 *
 * @param {string} rawUrl
 * @param {{ timeoutMs?: number, dnsLookup?: typeof dns.lookup }} [options]
 * @returns {Promise<{ url: URL, addresses: Array<{ address: string, family: number }> }>}
 */
export async function validateAndResolveUrl(rawUrl, options = {}) {
    const url = validateUrlSyntax(rawUrl);
    const hostname = normalizeHostname(url.hostname);
    const ipVersion = net.isIP(hostname);

    if (ipVersion !== 0) {
        if (isBlockedIp(hostname)) {
            throw new SSRFError(`Blocked private/reserved IP address "${hostname}"`, 'SSRF_IP');
        }
        return {
            url,
            addresses: [{ address: hostname, family: ipVersion }],
        };
    }

    const lookupFn = options.dnsLookup ?? dns.lookup;
    const dnsTimeoutMs = Math.min(options.timeoutMs ?? 5000, 5000);

    let records;
    try {
        records = await withTimeout(
            lookupFn(hostname, { all: true, verbatim: true }),
            dnsTimeoutMs,
            `DNS lookup timed out for "${hostname}"`,
            'DNS_TIMEOUT',
        );
    } catch (err) {
        if (err instanceof SSRFError) throw err;
        const wrapped = new Error(`DNS resolution failed for "${hostname}": ${err.message}`);
        wrapped.code = err.code || 'DNS_ERROR';
        throw wrapped;
    }

    if (!Array.isArray(records) || records.length === 0) {
        throw new SSRFError(`DNS resolution returned no addresses for "${hostname}"`, 'DNS_EMPTY');
    }

    for (const rec of records) {
        if (!rec || typeof rec.address !== 'string' || isBlockedIp(rec.address)) {
            throw new SSRFError(
                `Blocked DNS resolution for "${hostname}" -> "${rec?.address ?? 'invalid'}"`,
                'SSRF_IP',
            );
        }
    }

    // Prefer IPv4 first for reliable cloud egress while preserving all verified addresses
    const ordered = [...records].sort((a, b) => a.family - b.family);
    return { url, addresses: ordered };
}

/**
 * Perform a single HTTP/HTTPS GET pinned to pre-validated IP addresses (defeats DNS rebinding).
 * Enforces hard raw and decompressed body size limits and a total deadline timeout.
 *
 * @param {URL} url
 * @param {Array<{ address: string, family: number }>} addresses
 * @param {{ timeoutMs: number, maxBodyBytes: number, headers: Record<string, string> }} opts
 * @returns {Promise<{ statusCode: number, headers: Record<string, string | string[] | undefined>, body: string, bodyBytes: number }>}
 */
export function executePinnedRequest(url, addresses, opts) {
    return new Promise((resolve, reject) => {
        const isHttps = url.protocol === 'https:';
        const transport = isHttps ? https : http;
        let settled = false;
        let req = null;
        let resStream = null;
        let outStream = null;

        const finish = (err, value) => {
            if (settled) return;
            settled = true;
            clearTimeout(deadlineTimer);
            // Always tear down: redirect bodies and trailing bytes must never keep a socket open
            try { req?.destroy(); } catch { /* ignore */ }
            try { resStream?.destroy(); } catch { /* ignore */ }
            try { outStream?.destroy(); } catch { /* ignore */ }
            if (err) {
                reject(err);
            } else {
                resolve(value);
            }
        };

        const deadlineTimer = setTimeout(() => {
            finish(new SSRFError(`Request timed out after ${opts.timeoutMs}ms for ${url.href}`, 'TIMEOUT'));
        }, Math.max(100, opts.timeoutMs));

        // URL.hostname keeps brackets around IPv6 literals; sockets and TLS need the bare address
        const hostname = url.hostname.replace(/^\[|\]$/g, '');

        /** @type {import('node:https').RequestOptions} */
        const requestOptions = {
            protocol: url.protocol,
            hostname,
            // Never reuse pooled sockets: every request must connect through the pinned lookup
            agent: false,
            port: url.port || (isHttps ? 443 : 80),
            path: `${url.pathname}${url.search}`,
            method: 'GET',
            headers: opts.headers,
            // Pin DNS resolution to our verified public IPs (eliminates TOCTOU DNS rebinding)
            lookup: (_host, lookupOpts, cb) => {
                const callback = typeof lookupOpts === 'function' ? lookupOpts : cb;
                const wantAll =
                    typeof lookupOpts === 'object' && lookupOpts !== null && Boolean(lookupOpts.all);
                if (wantAll) {
                    callback(null, addresses);
                } else {
                    callback(null, addresses[0].address, addresses[0].family);
                }
            },
        };

        if (isHttps) {
            // SNI is only defined for DNS names; IP literals are verified against the certificate IP SAN
            if (net.isIP(hostname) === 0) {
                requestOptions.servername = hostname.replace(/\.+$/, '');
            }
            requestOptions.rejectUnauthorized = true;
        }

        req = transport.request(requestOptions, (res) => {
            resStream = res;
            const statusCode = res.statusCode ?? 0;
            res.on('error', (err) => {
                finish(err);
            });
            res.on('close', () => {
                if (!res.complete) {
                    finish(Object.assign(new Error('Connection closed mid-response'), { code: 'ECONNRESET' }));
                }
            });

            // Redirect responses: never download the body (finish() destroys the socket)
            if (REDIRECT_STATUS_CODES.has(statusCode)) {
                finish(null, {
                    statusCode,
                    headers: res.headers,
                    body: '',
                    bodyBytes: 0,
                });
                return;
            }

            const contentLengthRaw = res.headers['content-length'];
            if (contentLengthRaw) {
                const declaredLen = Number(contentLengthRaw);
                if (Number.isFinite(declaredLen) && declaredLen > opts.maxBodyBytes) {
                    finish(
                        new SSRFError(
                            `Response Content-Length (${declaredLen} bytes) exceeds ${opts.maxBodyBytes} byte limit`,
                            'BODY_TOO_LARGE',
                        ),
                    );
                    return;
                }
            }

            let rawBytes = 0;
            res.on('data', (chunk) => {
                rawBytes += chunk.length;
                if (rawBytes > opts.maxBodyBytes) {
                    finish(
                        new SSRFError(
                            `Response wire size exceeds ${opts.maxBodyBytes} byte limit`,
                            'BODY_TOO_LARGE',
                        ),
                    );
                }
            });

            const isEmptyResponse =
                statusCode === 204 ||
                statusCode === 304 ||
                res.headers['content-length'] === '0';

            const encoding = isEmptyResponse
                ? ''
                : String(res.headers['content-encoding'] || '')
                      .split(',')[0]
                      .trim()
                      .toLowerCase();

            let stream = res;
            if (encoding === 'gzip' || encoding === 'x-gzip') {
                const gunzip = zlib.createGunzip();
                res.pipe(gunzip);
                stream = gunzip;
            } else if (encoding === 'deflate') {
                const inflate = zlib.createInflate();
                res.pipe(inflate);
                stream = inflate;
            } else if (encoding === 'br') {
                const brotli = zlib.createBrotliDecompress();
                res.pipe(brotli);
                stream = brotli;
            }
            outStream = stream;

            const chunks = [];
            let decodedBytes = 0;

            stream.on('data', (chunk) => {
                decodedBytes += chunk.length;
                if (decodedBytes > opts.maxBodyBytes) {
                    finish(
                        new SSRFError(
                            `Decompressed response body exceeds ${opts.maxBodyBytes} byte limit`,
                            'BODY_TOO_LARGE',
                        ),
                    );
                    return;
                }
                chunks.push(chunk);
            });

            stream.on('error', (err) => {
                finish(err);
            });

            stream.on('end', () => {
                if (settled) return;
                const buffer = Buffer.concat(chunks, decodedBytes);
                chunks.length = 0; // release the chunk copies before the string is decoded
                finish(null, {
                    statusCode,
                    headers: res.headers,
                    body: buffer.toString('utf8'),
                    bodyBytes: decodedBytes,
                });
            });
        });

        req.on('error', (err) => {
            finish(err);
        });
        // e.g. an unsolicited "101 Switching Protocols" closes the socket without a response event
        req.on('close', () => {
            if (!resStream) {
                finish(Object.assign(new Error('Connection closed before a response'), { code: 'ECONNRESET' }));
            }
        });

        req.end();
    });
}

/**
 * SSRF-safe HTTP/HTTPS GET with manual redirect handling (up to 5 hops),
 * DNS re-validation + IP pinning on every hop, and a response body cap (2 MB unless the caller
 * passes `maxBodyBytes`, e.g. 8 MB for homepages).
 *
 * @param {string} rawUrl
 * @param {{
 *   timeoutMs?: number,
 *   maxRedirects?: number,
 *   maxBodyBytes?: number,
 *   accept?: string,
 *   headers?: Record<string, string>,
 *   dnsLookup?: typeof dns.lookup,
 *   requestExecutor?: typeof executePinnedRequest,
 * }} [options]
 * @returns {Promise<{
 *   url: string,
 *   finalUrl: string,
 *   statusCode: number,
 *   headers: Record<string, string | string[] | undefined>,
 *   body: string,
 *   bodyBytes: number,
 *   redirectChain: string[],
 *   elapsedMs: number,
 * }>}
 */
export async function safeFetch(rawUrl, options = {}) {
    const startTime = Date.now();
    const timeoutMs = options.timeoutMs ?? 12000;
    const maxRedirects = options.maxRedirects ?? MAX_REDIRECTS;
    const maxBodyBytes = options.maxBodyBytes ?? MAX_BODY_BYTES;
    const executor = options.requestExecutor ?? executePinnedRequest;

    const baseHeaders = {
        'User-Agent': DEFAULT_USER_AGENT,
        Accept:
            options.accept ??
            'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9',
        'Accept-Encoding': 'gzip, deflate, br',
        'Cache-Control': 'no-cache',
        ...options.headers,
    };

    let currentUrl = rawUrl;
    const redirectChain = [];

    for (let hop = 0; hop <= maxRedirects; hop += 1) {
        const elapsed = Date.now() - startTime;
        const remainingMs = timeoutMs - elapsed;
        if (remainingMs <= 100) {
            throw new SSRFError(`Request timed out after ${timeoutMs}ms`, 'TIMEOUT');
        }

        // Validate scheme, host, and ALL resolved DNS IPs on EVERY hop
        const { url, addresses } = await validateAndResolveUrl(currentUrl, {
            timeoutMs: remainingMs,
            dnsLookup: options.dnsLookup,
        });

        const response = await executor(url, addresses, {
            timeoutMs: Math.max(100, timeoutMs - (Date.now() - startTime)),
            maxBodyBytes,
            headers: baseHeaders,
        });

        if (REDIRECT_STATUS_CODES.has(response.statusCode)) {
            const locationHeader = response.headers.location;
            const location = Array.isArray(locationHeader) ? locationHeader[0] : locationHeader;
            if (!location) {
                return {
                    url: rawUrl,
                    finalUrl: url.href,
                    statusCode: response.statusCode,
                    headers: response.headers,
                    body: response.body,
                    bodyBytes: response.bodyBytes,
                    redirectChain,
                    elapsedMs: Date.now() - startTime,
                };
            }

            if (hop >= maxRedirects) {
                throw new SSRFError(
                    `Exceeded maximum of ${maxRedirects} redirects`,
                    'SSRF_REDIRECT',
                );
            }

            let nextUrl;
            try {
                nextUrl = new URL(location, url).href;
            } catch {
                throw new SSRFError(`Malformed redirect Location "${location}"`, 'SSRF_REDIRECT');
            }

            redirectChain.push(url.href);
            currentUrl = nextUrl;
            continue;
        }

        return {
            url: rawUrl,
            finalUrl: url.href,
            statusCode: response.statusCode,
            headers: response.headers,
            body: response.body,
            bodyBytes: response.bodyBytes,
            redirectChain,
            elapsedMs: Date.now() - startTime,
        };
    }

    throw new SSRFError(`Exceeded maximum of ${maxRedirects} redirects`, 'SSRF_REDIRECT');
}
