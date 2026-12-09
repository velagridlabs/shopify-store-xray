import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import * as cheerio from 'cheerio';

import {
    SSRFError,
    MAX_REDIRECTS,
    isBlockedIPv4,
    isBlockedIPv6,
    isBlockedIp,
    validateUrlSyntax,
    validateAndResolveUrl,
    safeFetch,
} from '../src/ssrf.js';
import {
    PLATFORM_SIGNATURES,
    APP_SIGNATURES,
    detectTechnologies,
    extractShopifyMetadata,
} from '../src/signatures.js';
import {
    isValidBusinessEmail,
    isRoleEmail,
    extractEmails,
    detectEmailProvider,
    verifyDomainMx,
    getRegistrableDomain,
} from '../src/email_mx.js';
import {
    extractSocialLinks,
    extractPhones,
    calculateCatalogMetrics,
    discoverContactUrls,
    analyzeStore,
} from '../src/analyzer.js';
import { clampInt, sanitizeDomains } from '../src/main.js';

describe('SSRF Protection (src/ssrf.js)', () => {
    it('blocks all private, loopback, link-local, CGNAT, multicast, and metadata IPv4 ranges', () => {
        const blocked = [
            '0.0.0.0',
            '0.10.20.30',
            '10.0.0.1',
            '10.255.255.254',
            '100.64.0.1',
            '100.127.255.254',
            '127.0.0.1',
            '127.0.1.1',
            '127.255.255.254',
            '169.254.169.254',
            '169.254.0.1',
            '172.16.0.1',
            '172.31.255.254',
            '192.0.2.1',
            '192.168.0.1',
            '192.168.1.100',
            '198.18.0.1',
            '224.0.0.1',
            '240.0.0.1',
            '255.255.255.255',
        ];
        for (const ip of blocked) {
            assert.equal(isBlockedIPv4(ip), true, `Expected IPv4 ${ip} to be blocked`);
            assert.equal(isBlockedIp(ip), true, `Expected isBlockedIp(${ip}) to be true`);
        }
    });

    it('allows valid public IPv4 addresses including range boundary neighbors', () => {
        const allowed = [
            '1.1.1.1',
            '8.8.8.8',
            '23.227.38.65',
            '100.63.255.255',
            '100.128.0.1',
            '172.15.255.255',
            '172.32.0.1',
            '192.167.255.255',
            '192.169.0.1',
        ];
        for (const ip of allowed) {
            assert.equal(isBlockedIPv4(ip), false, `Expected public IPv4 ${ip} to be allowed`);
        }
    });

    it('blocks loopback, ULA, link-local, multicast, and IPv4-mapped IPv6 addresses', () => {
        const blocked = [
            '::',
            '::1',
            '0:0:0:0:0:0:0:1',
            'fc00::1',
            'fd12:3456:789a::1',
            'fe80::1',
            'febf::1234',
            'ff02::1',
            '::ffff:127.0.0.1',
            '::ffff:169.254.169.254',
            '::ffff:10.0.0.1',
            '::ffff:192.168.1.1',
            '::ffff:7f00:1',
            '0:0:0:0:0:ffff:a9fe:a9fe',
            '64:ff9b::127.0.0.1',
            '2002:7f00:0001::1',
            'fe80::1%eth0',
        ];
        for (const ip of blocked) {
            assert.equal(isBlockedIPv6(ip), true, `Expected IPv6 ${ip} to be blocked`);
            assert.equal(isBlockedIp(ip), true, `Expected isBlockedIp(${ip}) to be true`);
        }
    });

    it('allows legitimate public IPv6 addresses', () => {
        const allowed = ['2606:4700:4700::1111', '2001:4860:4860::8888', '2a00:1450:4001:829::200e'];
        for (const ip of allowed) {
            assert.equal(isBlockedIPv6(ip), false, `Expected public IPv6 ${ip} to be allowed`);
        }
    });

    it('rejects non-HTTP schemes, localhost, metadata hosts, credentials, and non-standard ports', () => {
        const dangerousUrls = [
            'file:///etc/passwd',
            'ftp://example.com/file',
            'gopher://127.0.0.1:6379/_INFO',
            'javascript:alert(1)',
            'data:text/html,<h1>x</h1>',
            'http://localhost/',
            'https://sub.localhost/',
            'http://127.0.0.1/',
            'http://169.254.169.254/latest/meta-data/',
            'http://metadata.google.internal/computeMetadata/v1/',
            'http://10.0.0.5/',
            'http://192.168.1.1/',
            'http://[::1]/',
            'http://[::ffff:127.0.0.1]/',
            'http://2130706433/', // Decimal IP for 127.0.0.1 normalized by WHATWG URL
            'https://admin:secret@allbirds.com/',
            'https://allbirds.com:6379/',
        ];

        for (const u of dangerousUrls) {
            assert.throws(
                () => validateUrlSyntax(u),
                (err) => err instanceof SSRFError,
                `Expected validateUrlSyntax("${u}") to throw SSRFError`,
            );
        }
    });

    it('blocks DNS responses containing any private IP (even mixed with public IPs)', async () => {
        const mockLookup = async () => [
            { address: '23.227.38.65', family: 4 },
            { address: '169.254.169.254', family: 4 },
        ];

        await assert.rejects(
            () => validateAndResolveUrl('https://evil-dual-dns.example/', { dnsLookup: mockLookup }),
            (err) => err instanceof SSRFError && err.code === 'SSRF_IP',
        );
    });

    it('re-validates SSRF on every redirect hop and enforces max 5 redirects', async () => {
        const publicDns = async () => [{ address: '23.227.38.65', family: 4 }];

        // Redirect from public host -> AWS metadata IP must be blocked before contacting metadata
        let hopCalls = 0;
        await assert.rejects(
            () =>
                safeFetch('https://public-shop.example/', {
                    dnsLookup: publicDns,
                    requestExecutor: async () => {
                        hopCalls += 1;
                        return {
                            statusCode: 302,
                            headers: { location: 'http://169.254.169.254/latest/meta-data/' },
                            body: '',
                            bodyBytes: 0,
                        };
                    },
                }),
            (err) => err instanceof SSRFError && err.code === 'SSRF_IP',
        );
        assert.equal(hopCalls, 1, 'Request executor must never be called for blocked redirect target');

        // Redirect loop > 5 hops must be rejected
        let loopCount = 0;
        await assert.rejects(
            () =>
                safeFetch('https://loop-shop.example/0', {
                    dnsLookup: publicDns,
                    requestExecutor: async () => {
                        loopCount += 1;
                        return {
                            statusCode: 302,
                            headers: { location: `https://loop-shop.example/${loopCount}` },
                            body: '',
                            bodyBytes: 0,
                        };
                    },
                }),
            (err) => err instanceof SSRFError && err.code === 'SSRF_REDIRECT',
        );
        assert.equal(loopCount, MAX_REDIRECTS + 1);
    });
});

describe('Platform, Theme & App Detection (src/signatures.js)', () => {
    it('maintains >= 8 platform signatures and >= 70 app/pixel/payment signatures', () => {
        assert.ok(PLATFORM_SIGNATURES.length >= 8, `Expected >= 8 platforms, got ${PLATFORM_SIGNATURES.length}`);
        assert.ok(APP_SIGNATURES.length >= 70, `Expected >= 70 apps, got ${APP_SIGNATURES.length}`);
    });

    it('accurately detects Shopify platform, theme metadata, apps, pixels, and payments', () => {
        const html = `<!doctype html>
        <html lang="en">
        <head>
            <meta name="shopify-digital-wallet" content="/12345/digital_wallets/dialog">
            <script src="https://cdn.shopify.com/s/files/1/theme.js"></script>
            <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
            <script src="https://config.gorgias.chat/gorgias-chat-bundle.js"></script>
            <script src="https://cdn.judge.me/widget_preloader.js"></script>
            <script src="https://static.rechargecdn.com/assets/static/js/widget.min.js"></script>
            <script src="https://connect.facebook.net/en_US/fbevents.js"></script>
            <script src="https://analytics.tiktok.com/i18n/pixel/events.js"></script>
            <script src="https://www.googletagmanager.com/gtm.js?id=GTM-ABC1234"></script>
            <script src="https://www.googletagmanager.com/gtag/js?id=G-XYZ9876543"></script>
            <script src="https://static.hotjar.com/c/hotjar-1234.js"></script>
            <script src="https://www.clarity.ms/tag/abc123"></script>
            <script src="https://x.klarnacdn.net/kp/lib/v1/api.js"></script>
            <script src="https://js.afterpay.com/afterpay-1.x.js"></script>
            <script src="https://cdn.cookielaw.org/scripttemplates/otSDKStub.js"></script>
            <script>
                Shopify.shop = "acme-gear.myshopify.com";
                Shopify.locale = "en";
                Shopify.currency = {"active":"USD","rate":"1.0"};
                Shopify.country = "US";
                Shopify.theme = {"name":"Dawn Custom v4","id":145901234,"schema_name":"Dawn","schema_version":"15.2.0","theme_store_id":887,"role":"main"};
                window.TriplePixel = function() {};
            </script>
        </head>
        <body><div class="shopify-section-header"></div></body>
        </html>`;

        const tech = detectTechnologies(html, {
            'x-shopid': '55443322',
            server: 'cloudflare',
            'cf-ray': '8f123456-FRA',
        });

        assert.equal(tech.platform, 'Shopify');
        assert.equal(tech.platformConfidence, 'high');
        assert.equal(tech.isShopify, true);

        for (const expectedApp of [
            'Klaviyo',
            'Gorgias',
            'Judge.me',
            'Recharge',
            'Meta Pixel',
            'TikTok Pixel',
            'Google Tag Manager',
            'Google Analytics 4',
            'Triple Whale',
            'Hotjar',
            'Microsoft Clarity',
            'Klarna',
            'Afterpay',
            'Shop Pay',
            'OneTrust',
            'Cloudflare',
        ]) {
            assert.ok(tech.apps.includes(expectedApp), `Expected app "${expectedApp}" to be detected`);
        }
        assert.ok(tech.pixels.includes('Meta Pixel'));
        assert.ok(tech.pixels.includes('Triple Whale'));
        assert.ok(tech.payments.includes('Klarna'));
        assert.ok(tech.payments.includes('Shop Pay'));

        const meta = extractShopifyMetadata(html);
        assert.equal(meta.themeName, 'Dawn Custom v4');
        assert.equal(meta.themeId, 145901234);
        assert.equal(meta.themeSchemaName, 'Dawn');
        assert.equal(meta.themeSchemaVersion, '15.2.0');
        assert.equal(meta.myshopifyDomain, 'acme-gear.myshopify.com');
        assert.equal(meta.currency, 'USD');
        assert.equal(meta.country, 'US');
        assert.equal(meta.locale, 'en');
    });

    it('detects WooCommerce, Shopware, PrestaShop, Magento, BigCommerce, Wix, Squarespace, and Webflow', () => {
        const samples = [
            ['WooCommerce', '<meta name="generator" content="WooCommerce 9.3.1"><script src="/wp-content/plugins/woocommerce/assets/js/cart.js"></script>', {}],
            ['Shopware', '<script src="/bundles/storefront/assets/js/app.js"></script>', { 'sw-context-token': 'abc' }],
            ['PrestaShop', '<meta name="generator" content="PrestaShop"><script>var prestashop = {};</script>', {}],
            ['Magento', '<script type="text/x-magento-init">{}</script>', { 'x-magento-vary': '123' }],
            ['BigCommerce', '<script src="https://cdn11.bigcommerce.com/s-abc123/stencil/theme.js"></script>', {}],
            ['Wix', '<meta name="generator" content="Wix.com Website Builder"><img src="https://static.wixstatic.com/media/a.jpg">', {}],
            ['Squarespace', '<script>Static.SQUARESPACE_CONTEXT = {};</script>', { server: 'Squarespace' }],
            ['Webflow', '<html data-wf-site="abc123" data-wf-page="def456"><script src="https://cdn.prod.website-files.com/app.js"></script></html>', {}],
        ];

        for (const [expected, html, headers] of samples) {
            const detected = detectTechnologies(html, headers);
            assert.equal(detected.platform, expected, `Expected platform ${expected}, got ${detected.platform}`);
        }
    });
});

describe('Email Extraction, Filtering & MX Verification (src/email_mx.js)', () => {
    it('extracts clean emails, removes garbage/assets/sentry/disposable, and tags role accounts', () => {
        const html = `<!doctype html>
        <html><body>
            <a href="mailto:Support@AcmeStore.com?subject=Help">Contact Support</a>
            <a href="mailto:jane.doe@acmestore.com">Founder</a>
            <p>Press inquiries: press&#64;acmestore.com</p><p>Phone: +1 (415) 555-0142</p>
            <img src="hero@2x.png" alt="logo@3x.webp">
            <p>Ignore: user@example.com, test@mailinator.com, noreply@acmestore.com</p>
            <p>Sentry: a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4@o12345.ingest.sentry.io</p>
            <script>var fake = "bundle@2x.js";</script>
        </body></html>`;

        const $ = cheerio.load(html);
        const extracted = extractEmails(html, $, 'www.acmestore.com');
        const list = extracted.map((e) => e.email);

        assert.deepEqual(list, ['jane.doe@acmestore.com', 'support@acmestore.com', 'press@acmestore.com']);

        const support = extracted.find((e) => e.email === 'support@acmestore.com');
        const founder = extracted.find((e) => e.email === 'jane.doe@acmestore.com');
        assert.equal(support.isRole, true);
        assert.equal(support.source, 'mailto');
        assert.equal(support.matchesStoreDomain, true);
        assert.equal(founder.isRole, false);
        assert.equal(founder.source, 'mailto');

        assert.equal(isValidBusinessEmail('icon@2x.png'), false);
        assert.equal(isValidBusinessEmail('foo@yopmail.com'), false);
        assert.equal(isValidBusinessEmail('abc@sentry.wixpress.com'), false);
        assert.equal(isRoleEmail('sales@brand.io'), true);
        assert.equal(isRoleEmail('alex@brand.io'), false);
        assert.equal(getRegistrableDomain('shop.brand.co.uk'), 'brand.co.uk');
    });

    it('detects major email providers and handles valid, null-MX, NXDOMAIN, and timeout MX responses', async () => {
        assert.equal(detectEmailProvider(['aspmx.l.google.com']), 'Google Workspace');
        assert.equal(detectEmailProvider(['acme-com.mail.protection.outlook.com']), 'Microsoft 365');
        assert.equal(detectEmailProvider(['mail.protonmail.ch']), 'Proton');
        assert.equal(detectEmailProvider(['mx.zoho.eu']), 'Zoho');
        assert.equal(detectEmailProvider(['mxa-00123.gslb.pphosted.com']), 'Proofpoint');
        assert.equal(detectEmailProvider(['us-smtp-inbound-1.mimecast.com']), 'Mimecast');
        assert.equal(detectEmailProvider(['mx-01-us-west-2.prod.hydra.sophos.com']), 'Sophos');
        assert.equal(detectEmailProvider(['mail.customhost.org']), 'Custom / Self-Hosted');

        const validRes = await verifyDomainMx('acme.com', {
            resolveMxFn: async () => [
                { priority: 20, exchange: 'alt1.aspmx.l.google.com.' },
                { priority: 10, exchange: 'aspmx.l.google.com.' },
            ],
        });
        assert.equal(validRes.mxValid, true);
        assert.equal(validRes.mxStatus, 'valid');
        assert.equal(validRes.mxProvider, 'Google Workspace');
        assert.deepEqual(validRes.mxRecords, ['aspmx.l.google.com', 'alt1.aspmx.l.google.com']);

        const nullMx = await verifyDomainMx('no-mail.example', {
            resolveMxFn: async () => [{ priority: 0, exchange: '.' }],
        });
        assert.equal(nullMx.mxValid, false);
        assert.equal(nullMx.mxStatus, 'null_mx');

        const nxdomain = await verifyDomainMx('nonexistent.invalid', {
            resolveMxFn: async () => {
                const err = new Error('NXDOMAIN');
                err.code = 'ENOTFOUND';
                throw err;
            },
        });
        assert.equal(nxdomain.mxValid, false);
        assert.equal(nxdomain.mxStatus, 'invalid');

        // verifyDomainMx unrefs its timeout timer; hold the loop open so Node 22's test runner
        // does not cancel the test while the never-resolving resolver is pending.
        const keepAlive = setInterval(() => {}, 20);
        let timedOut;
        try {
            timedOut = await verifyDomainMx('slow.example', {
                timeoutMs: 30,
                resolveMxFn: () => new Promise(() => {}),
            });
        } finally {
            clearInterval(keepAlive);
        }
        assert.equal(timedOut.mxValid, null);
        assert.equal(timedOut.mxStatus, 'timeout');
    });
});

describe('Phones, Socials, Contact Discovery & Catalog Metrics (src/analyzer.js)', () => {
    it('extracts brand socials while ignoring share links and extracts clean phones while ignoring dates', () => {
        const html = `<!doctype html>
        <html><body>
            <a href="https://www.instagram.com/acmestore/?hl=en">IG</a>
            <a href="https://www.instagram.com/p/ABC123/">Post</a>
            <a href="https://www.tiktok.com/@acmestore">TikTok</a>
            <a href="https://www.facebook.com/sharer/sharer.php?u=x">Share</a>
            <a href="https://www.facebook.com/acmestore">FB</a>
            <a href="https://x.com/intent/tweet?text=hi">Tweet</a>
            <a href="https://x.com/acmestore">X</a>
            <a href="https://www.linkedin.com/company/acmestore/">LI</a>
            <a href="https://www.youtube.com/@acmestore">YT</a>
            <a href="https://www.pinterest.com/acmestore/">Pin</a>
            <a href="tel:+1-888-555-0199">Call us</a>
            <p>Updated 2026-12-08. Office: (415) 555-0142. Fake: 000-000-0000</p>
        </body></html>`;

        const $ = cheerio.load(html);
        const socials = extractSocialLinks($);
        assert.equal(socials.instagram, 'https://www.instagram.com/acmestore');
        assert.equal(socials.tiktok, 'https://www.tiktok.com/@acmestore');
        assert.equal(socials.facebook, 'https://www.facebook.com/acmestore');
        assert.equal(socials.x, 'https://x.com/acmestore');
        assert.equal(socials.linkedin, 'https://www.linkedin.com/company/acmestore');
        assert.equal(socials.youtube, 'https://www.youtube.com/@acmestore');
        assert.equal(socials.pinterest, 'https://www.pinterest.com/acmestore');

        const phones = extractPhones($);
        assert.deepEqual(phones, ['+1-888-555-0199', '(415) 555-0142']);
    });

    it('calculates Shopify catalog pricing, in-stock ratio, top vendors, types, and freshness', () => {
        const products = [
            {
                vendor: 'Acme',
                product_type: 'Shoes',
                updated_at: '2026-11-01T10:00:00Z',
                variants: [
                    { price: '98.00', available: true },
                    { price: '110.00', available: false },
                ],
            },
            {
                vendor: 'Acme',
                product_type: 'Shoes',
                updated_at: '2026-12-05T15:30:00Z',
                variants: [{ price: '120.00', available: false }],
            },
            {
                vendor: 'Beta',
                product_type: 'Apparel',
                updated_at: '2026-12-01T08:00:00Z',
                variants: [{ price: '42.00', available: true }],
            },
        ];

        const metrics = calculateCatalogMetrics(products, 'USD');
        assert.equal(metrics.productSampleCount, 3);
        assert.equal(metrics.priceMin, 42);
        assert.equal(metrics.priceMax, 120);
        assert.equal(metrics.priceAvg, 92.5);
        assert.equal(metrics.currency, 'USD');
        assert.equal(metrics.inStockRatio, 0.6667);
        assert.deepEqual(metrics.topVendors, ['Acme', 'Beta']);
        assert.deepEqual(metrics.topProductTypes, ['Shoes', 'Apparel']);
        assert.equal(metrics.latestProductUpdatedAt, '2026-12-05T15:30:00Z');
    });

    it('caps discovered contact URLs at 3 and excludes external third-party domains', () => {
        const html = `<html><body>
            <a href="https://external-helpdesk.zendesk.com/contact">External</a>
            <a href="/pages/contact-us">Contact Us</a>
            <a href="/pages/impressum">Impressum</a>
            <a href="/policies/contact-information">Contact Info</a>
            <a href="/policies/legal-notice">Legal Notice</a>
            <a href="/pages/privacy-policy">Privacy</a>
        </body></html>`;
        const $ = cheerio.load(html);
        const urls = discoverContactUrls($, 'https://www.acmestore.com/', true);
        assert.ok(urls.length <= 3, `Expected <= 3 contact URLs, got ${urls.length}`);
        for (const u of urls) {
            assert.ok(u.startsWith('https://www.acmestore.com/'), `Unexpected external URL: ${u}`);
        }
    });

    it('runs full analyzeStore pipeline with mocked fetcher and returns structured error on SSRF target', async () => {
        const ssrfRes = await analyzeStore('http://169.254.169.254/latest/meta-data/');
        assert.equal(ssrfRes.status, 'error');
        assert.equal(ssrfRes.errorCode, 'SSRF_IP');
        assert.equal(ssrfRes.pagesFetched, 0);

        const mockFetch = async (url) => {
            if (url === 'https://demo-shop.example/') {
                return {
                    url,
                    finalUrl: 'https://demo-shop.example/',
                    statusCode: 200,
                    headers: { 'x-shopid': '999999' },
                    body: `<!doctype html><html lang="en"><head>
                        <title>Demo Shop</title>
                        <meta name="description" content="Best widgets online">
                        <script src="https://static.klaviyo.com/onsite/js/klaviyo.js"></script>
                        <script>Shopify.theme = {"name":"Impulse","id":777}; Shopify.currency = {"active":"EUR"};</script>
                    </head><body>
                        <a href="/pages/contact">Contact</a>
                        <a href="https://www.instagram.com/demoshop">IG</a>
                    </body></html>`,
                    bodyBytes: 512,
                    redirectChain: [],
                    elapsedMs: 12,
                };
            }
            if (url.includes('/products.json')) {
                return {
                    url,
                    finalUrl: url,
                    statusCode: 200,
                    headers: {},
                    body: JSON.stringify({
                        products: [
                            {
                                vendor: 'DemoCo',
                                product_type: 'Gadgets',
                                updated_at: '2026-12-07T00:00:00Z',
                                variants: [{ price: '50.00', available: true }],
                            },
                        ],
                    }),
                    bodyBytes: 128,
                    redirectChain: [],
                    elapsedMs: 10,
                };
            }
            if (url.includes('/meta.json')) {
                return {
                    url,
                    finalUrl: url,
                    statusCode: 200,
                    headers: {},
                    body: JSON.stringify({
                        name: 'Demo Shop GmbH',
                        myshopify_domain: 'demo-shop.myshopify.com',
                        currency: 'EUR',
                        country: 'DE',
                    }),
                    bodyBytes: 90,
                    redirectChain: [],
                    elapsedMs: 8,
                };
            }
            if (url.includes('/pages/contact')) {
                return {
                    url,
                    finalUrl: url,
                    statusCode: 200,
                    headers: {},
                    body: '<html><body><a href="mailto:hello@demo-shop.example">Email us</a></body></html>',
                    bodyBytes: 80,
                    redirectChain: [],
                    elapsedMs: 9,
                };
            }
            return {
                url,
                finalUrl: url,
                statusCode: 404,
                headers: {},
                body: '',
                bodyBytes: 0,
                redirectChain: [],
                elapsedMs: 5,
            };
        };

        const mockMx = async (domain) => ({
            domain,
            mxValid: true,
            mxStatus: 'valid',
            mxProvider: 'Google Workspace',
            mxRecords: ['aspmx.l.google.com'],
        });

        const res = await analyzeStore('demo-shop.example', {
            fetchFn: mockFetch,
            verifyMxFn: mockMx,
        });

        assert.equal(res.status, 'ok');
        assert.equal(res.platform, 'Shopify');
        assert.equal(res.themeName, 'Impulse');
        assert.equal(res.themeId, 777);
        assert.equal(res.shopName, 'Demo Shop GmbH');
        assert.equal(res.currency, 'EUR');
        assert.equal(res.productSampleCount, 1);
        assert.equal(res.priceAvg, 50);
        assert.equal(res.primaryEmail, 'hello@demo-shop.example');
        assert.equal(res.emailProvider, 'Google Workspace');
        assert.equal(res.domainMxValid, true);
        assert.ok(res.apps.includes('Klaviyo'));
        assert.ok(res.pagesFetched <= 4, `Expected pagesFetched <= 4, got ${res.pagesFetched}`);
    });
});

describe('Input Helpers (src/main.js)', () => {
    it('clamps integer inputs and deduplicates domain lists cleanly', () => {
        assert.equal(clampInt(100, 1, 20, 5), 20);
        assert.equal(clampInt(0, 1, 20, 5), 1);
        assert.equal(clampInt('invalid', 1, 20, 5), 5);
        assert.equal(clampInt(8.9, 1, 20, 5), 8);

        assert.deepEqual(
            sanitizeDomains([' allbirds.com ', 'ALLBIRDS.COM/', '', null, 'gymshark.com', 'ridge.com']),
            ['allbirds.com', 'gymshark.com', 'ridge.com'],
        );
    });
});
