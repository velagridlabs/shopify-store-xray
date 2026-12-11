# Shopify & E-Com Store X-Ray — Apps, Theme, Catalog & Verified Emails

> **Public Beta:** Verify critical outputs independently while active hardening is underway.

**High-throughput, zero-maintenance e-commerce store intelligence for sales, RevOps, and AI agents — by [VelaGrid Labs](https://velagridlabs.com).**

Turn any list of e-commerce domains into enriched B2B lead & competitive intelligence records in seconds — **flat predictable per-store pricing ($3.00 / 1,000 stores)**, 113+ maintained app/pixel signatures, Shopify Plus/Hydrogen/Markets detection, sitemap catalog velocity, and **live DNS MX email verification** built in. Connect in 30 seconds via scheduled runs, webhooks, n8n/Make, or MCP without maintaining parsers or proxy infrastructure yourself.

---

## Why Shopify & E-Com Store X-Ray?

| Feature | Shopify & E-Com Store X-Ray (VelaGrid Labs) | Typical Legacy Scrapers |
| --- | --- | --- |
| **Pricing** | **$3.00 / 1,000 stores** (`$0.003` / store) | $5.99+ / 1,000 stores + proxy fees |
| **Operations & Pricing** | **Zero-maintenance hosted pipeline** (flat per-store fee, no hidden add-ons) | Complex setup & variable add-ons |
| **Throughput** | **About 3.3 s per store wall clock** on the default 1,024 MB with `maxConcurrency: 5` (about 220 stores in about 12 minutes; per-store p50 about 11.5 s), up to 20× concurrency on more memory | Slow run queues & frequent retries |
| **Platforms Detected** | **9 platforms** (Shopify, WooCommerce, Shopware, PrestaShop, Magento, BigCommerce, Wix, Squarespace, Webflow) | Shopify-only |
| **Tech Stack Detection** | **100+ apps, ad pixels & payment providers** incl. 2026 apps (Alia, Intelligems, UpCart, Aftersell, Gorgias AI, Triple Whale Sonar, Shop Minis) | Basic or outdated signatures |
| **Shopify Depth** | **Plus, Hydrogen headless, Markets multi-currency & Checkout Extensibility** signals + **sitemap catalog velocity** | Platform = "Shopify" and nothing else |
| **Email Quality** | Deep contact/legal crawl + **live DNS MX & provider check** | Raw unverified regex dumps |
| **Ad Pixels** | Reads Shopify's web-pixels manager (`webPixelsConfigList`) **and** inline tags, with the **pixel IDs** (Meta, TikTok, GA4, Google Ads, Pinterest, Microsoft UET, Reddit) | Inline `<script>` tags only (misses most app-installed pixels) |
| **Failed Stores** | **$0 charged** (only pay on successful analysis; password-protected and closed shops, and pages with no storefront data, are free) | Charged on empty/error rows |

---

## What It Extracts

For every store domain or URL, the Actor returns structured intelligence across six layers:

1. **Platform & Shopify Theme X-Ray**
   - Detects **9 e-commerce platforms**: Shopify, WooCommerce, Shopware, PrestaShop, Magento, BigCommerce, Wix, Squarespace, and Webflow.
   - Extracts `myshopifyDomain`, `shopName`, `themeName`, `themeId`, `themeSchemaName`, `themeSchemaVersion`, HTML `language`, `title`, `metaDescription`, `currency`, and `country`.
2. **100+ E-Commerce Apps, Ad Pixels & Payment Methods**
   - **Email & SMS Marketing:** Klaviyo, Omnisend, Attentive, Postscript, Privy, Yotpo SMSBump, Drip, Mailchimp, ActiveCampaign, HubSpot, Brevo, Sendlane, Retention.com, **Alia** (popups)
   - **Reviews & UGC:** Judge.me, Yotpo, Loox, Okendo, Stamped.io, Reviews.io, Trustpilot, Junip, Bazaarvoice, Fera.ai
   - **Subscriptions & Loyalty:** Recharge, Skio, Bold Commerce, Loop Subscriptions, Stay AI, Smile.io, LoyaltyLion, Yotpo Loyalty, Rivo
   - **Support & Live Chat:** Gorgias, Zendesk, Intercom, Tidio, Crisp, LiveChat, Freshchat, Richpanel, Gladly, Shopify Inbox, **Gorgias AI**
   - **Merchandising & Builders:** Rebuy, Shogun, PageFly, GemPages, Zipify, Algolia, Searchspring, Klevu, Boost Commerce, Nosto, AfterShip, Loop Returns, Route, Tolstoy, Videowise, **UpCart** (slide cart), **Aftersell** (post-purchase), **Shop Minis**
   - **Ad Pixels & Attribution:** Meta Pixel, TikTok Pixel, Google Tag Manager, Google Analytics 4, Google Ads, Pinterest Tag, Snapchat Pixel, Reddit Pixel, Triple Whale, Northbeam, Elevar, Criteo, Microsoft UET, **Triple Whale Sonar**
     - Most Shopify stores install Meta, TikTok and Google through the official sales-channel apps, which load from the web-pixels manager list (`webPixelsConfigList`) rather than inline tags. The Actor reads that list as well as inline snippets and returns the configured IDs in `pixelIds` (e.g. `{"Meta Pixel": ["…"], "Google Analytics 4": ["G-…"], "Google Ads": ["AW-…"]}`). A `GT-` combined Google tag alone is not reported as GA4 or Google Ads.
   - **Analytics & Testing:** Hotjar, Microsoft Clarity, FullStory, Segment, Mixpanel, Optimizely, VWO, Dynamic Yield, **Intelligems** (price testing), Cloudflare
   - **Payments & BNPL:** Shop Pay, Klarna, Afterpay, Affirm, Sezzle, Stripe, PayPal, Apple Pay, Mollie, Adyen, Amazon Pay
   - **Compliance & Localization:** OneTrust, Cookiebot, Pandectes, Usercentrics, accessiBe, Weglot, Global-e
3. **Catalog & Pricing Intelligence (Shopify `/products.json` + `/meta.json`)**
   - `productSampleCount` (up to `maxCatalogProducts`, default 1,000, read in pages of 250), `catalogTruncated` (`true` when the store has more products than were sampled), `publishedProductsCount` (as reported by `/meta.json`; Shopify caps it at 25001 for very large catalogs), `priceMin`, `priceAvg`, `priceMax`, `inStockRatio`, `topVendors`, `topProductTypes`, and `latestProductUpdatedAt`.
   - **Currency labels:** Shopify Markets converts `/products.json` prices into the visitor's market currency. Prices are labelled with the currency they are actually in (`priceCurrency` / `catalog.currency`, from `Shopify.currency.active`), next to the shop's base currency (`currency` / `catalog.storeCurrency`, from `/meta.json`); `catalog.currencyConverted` and `catalog.currencyRate` show a conversion.
   - `catalog.status` tells why there is no catalog: `disabled` (the store does not expose `/products.json`) or `failed` (timeout, throttling or a 5xx after one retry).
4. **Shopify Plus, Hydrogen, Markets & Checkout Signals (passive, zero extra requests)**
   - `isShopifyPlus` + `shopifyPlusConfidence` (`none` / `low` / `medium` / `high`), `isHydrogenHeadless`, `hasShopifyMarkets`, `hasCheckoutExtensibility`, `detectedCurrencies`, and `platformSignals` (the raw evidence behind each flag, e.g. `markets:localization-form`, `hydrogen:oxygen-header`).
   - Conservative by design: Plus needs at least two evidence points (a single weak hint stays `low` and does **not** set the flag); Hydrogen needs a Hydrogen/Oxygen marker or Remix + Storefront API together; Markets needs a localization form, market URL prefix, non-1.0 currency rate, 2+ hreflang locales or 2+ currencies.
5. **Sitemap Catalog Velocity (bounded `/sitemap.xml` probe)**
   - `sitemapProductCount`, `sitemapCollectionCount` (product and collection URLs counted in the child sitemaps that were read; stores with multi-locale or duplicate child sitemaps can be overcounted, so treat them as catalog-size estimates; `productSampleCount` is read from the catalog itself) and `newestCollectionAt` (UTC ISO-8601 date of the freshest collection) — how big the full catalog is and how actively the merchant is launching collections.
   - Hard-bounded: max 1 index + 5 product + 3 collection sitemaps, 1 MB / 3 MB response caps, same-host only, SSRF-validated on every hop, linear-time scanning (no XML parser, no XXE). A missing, blocked, oversized or malformed sitemap returns `null` and **never** fails (or bills differently) the store analysis. Counts are `null` rather than partial when a catalog exceeds the caps.
   - Controlled by `checkCatalog` (Shopify stores only).
6. **Contact, Legal & Social Discovery (Max 4 Pages / Store)**
   - Automatically inspects up to 3 high-signal same-domain pages (`/pages/contact`, `/policies/contact-information`, `/policies/legal-notice`, or discovered `contact` / `impressum` / `imprint` / `legal` links) to uncover merchant emails, phone numbers, and official social links (**Instagram, TikTok, Facebook, X/Twitter, LinkedIn, YouTube, Pinterest**).
7. **Live DNS MX Verification & Provider Identification**
   - Filters asset false positives (`.png`, `.webp`), Sentry/telemetry hashes, placeholders (`@example.com`), `noreply@`, and disposable domains.
   - Tags role-based inboxes (`info@`, `support@`, `sales@`, `press@`) vs. personal addresses.
   - Runs cached live DNS `resolveMx()` lookups (3s timeout) and identifies mail providers (**Google Workspace, Microsoft 365, Mimecast, Proofpoint, Sophos, Proton, Zoho, Fastmail, Cloudflare Email Routing, Amazon WorkMail/SES**, and more).

---

## Input Parameters

| Field | Type | Default | Description |
| --- | --- | --- | --- |
| `domains` | `string[]` (required) | `["allbirds.com", "brooklinen.com", "colourpop.com"]` | Store domains or full URLs to analyze. Duplicates are automatically removed. |
| `checkCatalog` | `boolean` | `true` | Fetch `/products.json`, `/meta.json` and a bounded set of `/sitemap.xml` files on Shopify stores for catalog pricing, stock metrics and sitemap catalog velocity. |
| `maxCatalogProducts` | `integer` (`50–5000`) | `1000` | Most products sampled per store from `/products.json?limit=250&page=N`. `catalogTruncated` flags stores with more products. |
| `extractContacts` | `boolean` | `true` | Visit up to 3 high-signal contact/legal pages (hard cap: 4 HTML pages per store). |
| `verifyEmailMx` | `boolean` | `true` | Verify discovered email domains and store domains via live DNS MX lookups. |
| `maxConcurrency` | `integer` (`1–20`) | `5` | Number of stores analyzed in parallel. Lowered automatically if the run memory cannot hold that many stores safely (13 at the default 1,024 MB). |
| `requestTimeoutMs` | `integer` (`3000–30000`) | `12000` | Per-request HTTP timeout in milliseconds. |

### Run settings

- **Defaults:** 1,024 MB memory and a 60-minute timeout. They are sized for lists of 200+ stores: in a 220-store test the run took about 12 minutes (about 3.3 s per store wall clock at `maxConcurrency: 5`) and peaked at 213 MiB.
- **512 MB is accepted but not recommended:** the minimum allowed memory is 512 MB, but its smaller CPU share makes large pages time out. In the same 220-store test, 512 MB analyzed 169 stores against 200 at 1,024 MB, roughly **18% fewer**. Failed stores are free, but keep the 1,024 MB default for complete results.
- **Bounded memory:** each page is reduced to its fields as soon as it arrives. The Node.js heap is capped to the run memory, and concurrency is limited to what the memory can hold. In a 225-store test with every page at the 2 MB size cap, peak memory stayed at about a third of the default.
- **Large homepages:** homepages up to 8 MB are analyzed (big brands' Shopify homepages reach 5.6 MB). Scripts and styles are stripped before the page is parsed, so in a stress test with 5 stores of 5.6 MB each in flight, peak memory stayed under 400 MB.
- **Long lists:** shortly before the timeout the run stops cleanly and saves its progress. Resurrect it, or raise the timeout, to continue. Stores already billed are never charged again.

---

## Example JSON Output

```json
{
  "inputDomain": "allbirds.com",
  "domain": "allbirds.com",
  "url": "https://www.allbirds.com/",
  "status": "ok",
  "httpStatus": 200,
  "platform": "Shopify",
  "platformConfidence": "high",
  "isShopify": true,
  "isShopifyPlus": false,
  "shopifyPlusConfidence": "none",
  "isHydrogenHeadless": false,
  "hasShopifyMarkets": true,
  "hasCheckoutExtensibility": true,
  "detectedCurrencies": ["USD", "CAD", "GBP"],
  "platformSignals": ["markets:localization-form", "markets:multi-currency", "checkout:web-pixels-manager", "checkout:checkout-api-token"],
  "sitemapProductCount": 412,
  "sitemapCollectionCount": 38,
  "newestCollectionAt": "2026-12-04T17:21:09.000Z",
  "myshopifyDomain": "weareallbirds.myshopify.com",
  "shopName": "Allbirds",
  "themeName": "[DNAM Theme July 2026]",
  "themeId": 130450260048,
  "title": "Allbirds: Comfortable, Sustainable Shoes & Apparel",
  "language": "en-US",
  "currency": "USD",
  "priceCurrency": "USD",
  "country": "US",
  "appCount": 10,
  "apps": [
    "Amazon Pay",
    "Apple Pay",
    "Attentive",
    "Cloudflare",
    "Elevar",
    "Google Tag Manager",
    "Microsoft Clarity",
    "OneTrust",
    "Shop Pay",
    "Triple Whale"
  ],
  "pixels": ["Elevar", "Google Tag Manager", "Triple Whale"],
  "pixelIds": {},
  "payments": ["Amazon Pay", "Apple Pay", "Shop Pay"],
  "catalog": {
    "checked": true,
    "accessible": true,
    "status": "ok",
    "errorCode": null,
    "productSampleCount": 321,
    "publishedProductsCount": 321,
    "catalogTruncated": false,
    "pagesFetched": 3,
    "priceMin": 11.95,
    "priceAvg": 85.93,
    "priceMax": 467.75,
    "currency": "USD",
    "storeCurrency": "USD",
    "currencyConverted": false,
    "currencyRate": 1,
    "inStockRatio": 0.98,
    "topVendors": ["Allbirds"],
    "topProductTypes": ["Shoes", "Socks", "Apparel", "Gift Cards"],
    "latestProductUpdatedAt": "2026-12-08T06:17:32-08:00"
  },
  "primaryEmail": "help@allbirds.com",
  "emails": ["help@allbirds.com"],
  "emailDetails": [
    {
      "email": "help@allbirds.com",
      "domain": "allbirds.com",
      "isRole": true,
      "matchesStoreDomain": true,
      "source": "mailto",
      "mxValid": true,
      "mxStatus": "valid",
      "mxProvider": "Microsoft 365",
      "mxRecords": ["allbirds-com.mail.protection.outlook.com"]
    }
  ],
  "domainMxValid": true,
  "emailProvider": "Microsoft 365",
  "phones": ["+1 (424) 363-8064"],
  "socials": {
    "instagram": "https://www.instagram.com/allbirds",
    "tiktok": "https://www.tiktok.com/@weareallbirds",
    "facebook": "https://www.facebook.com/weareallbirds",
    "x": "https://twitter.com/allbirds",
    "pinterest": "https://pinterest.com/weareallbirds",
    "youtube": "https://www.youtube.com/channel/UCnGErLCau5qNJ0Xwe6uEyTw"
  },
  "pagesFetched": 4,
  "elapsedMs": 1473
}
```

Dataset views (also linked from the Output tab and usable as `?view=` on the dataset API): **`overview`**, **`contacts`**, **`tech_stack`**.

### Output Field Summary

| Column | Description |
| --- | --- |
| `platform` / `themeName` | Detected e-commerce engine and active Shopify theme |
| `status` | `ok` (billed), `error`, `password_protected`, `store_closed`, `no_store_data` or `non_store` (all free) |
| `apps` / `pixels` / `payments` | Installed apps, ad/attribution pixels, and payment/BNPL gateways |
| `pixelIds` | Configured IDs per pixel (Meta, TikTok, GA4 `G-`, Google Ads `AW-`, Pinterest, Microsoft UET, Reddit) |
| `productSampleCount` / `catalogTruncated` / `priceAvg` / `priceCurrency` / `inStockRatio` | Catalog sample size and whether the store has more, average SKU price and the currency it is in, live inventory availability |
| `sitemapProductCount` / `sitemapCollectionCount` / `newestCollectionAt` | Product and collection URLs counted in the store's sitemaps (multi-locale or duplicate sitemaps can overcount) and freshness of the newest collection (`null` if unavailable) |
| `isShopifyPlus` / `isHydrogenHeadless` / `hasShopifyMarkets` / `hasCheckoutExtensibility` | Shopify Plus, headless Hydrogen, Markets multi-currency and Checkout Extensibility signals (`platformSignals` lists the evidence) |
| `primaryEmail` / `domainMxValid` / `emailProvider` | Best contact email with DNS MX validity and detected mail provider |
| `phones` / `socials` | Extracted phone numbers and verified brand social handles |

---

## Pay-per-Event Pricing

This Actor uses transparent **Apify Pay-per-Event (PPE)** billing — no monthly subscription and no hidden usage surcharges:

| Event Name | Price | When It Is Charged |
| --- | --- | --- |
| `store-analyzed` | **$0.003 per store** (`$3.00 / 1,000 stores`) | Charged **only** after a site is successfully fetched and analyzed and returns store data: theme, catalog, apps, pixels, payments, email, phone or a detected platform (`status: "ok"`). A site whose platform cannot be identified (`platform: "Unknown"`) is charged when it returns any of these. |

- **Sitemap, Plus/Hydrogen/Markets signals and 2026 app detection are included** in the same per-store price — no new events.
- **Zero charge on failures:** Unreachable domains, DNS errors, HTTP 4xx/5xx blocks, bot challenges, empty or non-HTML pages, or invalid URLs are logged with `status: "error"` at **$0.00**.
- **Zero charge on locked or closed shops:** Shopify password pages (including "Opening soon" pages) are delivered with `status: "password_protected"`, and closed or unavailable stores (HTTP 402 "Store unavailable", Shopify's unavailable-shop page) with `status: "store_closed"`, both at **$0.00** and with `billable: false`.
- **Zero charge on pages with no storefront data:** a page that loads but shows no theme, catalog, apps (beyond infrastructure such as Cloudflare), pixels, payments, email or phone (for example a near-empty page, or a headless storefront that exposes only social links) is delivered with `status: "no_store_data"`; an e-commerce platform's own corporate site, or a redirect to another domain with no storefront on it, is delivered with `status: "non_store"`. Both cost **$0.00** with `billable: false`, and the fields that were found are kept.
- **No double billing:** `https://`, `www.`, and path variants of the same store count once. Progress (`RUN_STATE`) is saved to the key-value store right after every charge, and each charge carries a per-run, per-store idempotency key, so a crashed, aborted, timed-out or migrated run that you **Resurrect** skips every store it already billed and never writes its row twice.
- **Cumulative run summary:** the `OUTPUT` record is written at start, during the run, on abort, migration and shortly before the run timeout, and always reports totals for the whole run (including resurrected segments): processed, succeeded, failed and charged stores.
- **Strict budget control:** Set `maxTotalChargeUsd` on any run; the Actor automatically monitors remaining budget (`eventChargeLimitReached`) and stops cleanly without overcharging.

---

## Use with AI Agents & MCP (`mcp.apify.com`)

**Shopify & E-Com Store X-Ray** is MCP-ready out of the box via the [Apify MCP Server](https://mcp.apify.com), enabling Claude Desktop, Cursor, Windsurf, OpenAI Agents, and custom LangGraph/CrewAI workflows to qualify e-commerce leads on demand.

### Connect via Apify MCP (`mcp.apify.com`)

Add the Apify MCP server to your MCP client configuration (Claude Desktop, Cursor, etc.):

```json
{
  "mcpServers": {
    "apify": {
      "url": "https://mcp.apify.com/?actors=velagrid/shopify-store-xray",
      "headers": {
        "Authorization": "Bearer YOUR_APIFY_API_TOKEN"
      }
    }
  }
}
```

### Example AI Agent Prompts

- *"Run Shopify & E-Com Store X-Ray on `allbirds.com`, `brooklinen.com`, and `colourpop.com`. Compare their ad pixel stacks, average product prices, and tell me which ones already use Klaviyo vs. Attentive."*
- *"Which of these 40 DTC brands run Shopify Plus or Hydrogen, sell in 3+ currencies, and use Intelligems, Aftersell or UpCart? Rank by `sitemapProductCount`."*
- *"Qualify these 25 DTC skincare brands: filter to Shopify stores with average price > $40, no Gorgias installed, and an MX-verified contact email."*

---

## Security & Reliability

- **Deterministic high-throughput pipeline:** Maintained signature engine with bounded timeouts, concurrent HTTP/HTTPS analysis, and predictable per-store billing.
- **Hardened SSRF protection:** Validates URL schemes (`http`/`https` only), resolves and verifies all DNS A/AAAA records against private, loopback, link-local, CGNAT, multicast, and cloud metadata IPv4/IPv6 ranges before every request and across every redirect hop (max 5 redirects), pins sockets to verified IPs, and caps response bodies (8 MB homepages, 4 MB contact pages and `/products.json` pages, 2 MB otherwise; sitemap probes use 1 MB / 3 MB caps, same-host validation and a hard child-sitemap limit).

---

Source code & issues: [github.com/velagridlabs/shopify-store-xray](https://github.com/velagridlabs/shopify-store-xray)

Built and maintained by **VelaGrid Labs** — Apify Store: [apify.com/velagrid/shopify-store-xray](https://apify.com/velagrid/shopify-store-xray).
