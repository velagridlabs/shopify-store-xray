/**
 * E-commerce platform & 90+ app/pixel/payment signature engine.
 * Operates purely on response headers + HTML/script content (zero headless browser needed).
 */

import { extractInlinePixelIds, extractWebPixels, mergePixelIds } from './web_pixels.js';

/**
 * Normalize HTTP response headers to lowercase string map.
 * @param {Record<string, string | string[] | undefined>} headers
 * @returns {Record<string, string>}
 */
function normalizeHeaders(headers = {}) {
    /** @type {Record<string, string>} */
    const out = {};
    for (const [k, v] of Object.entries(headers)) {
        if (v === undefined) continue;
        out[k.toLowerCase()] = Array.isArray(v) ? v.join(', ') : String(v);
    }
    return out;
}

/**
 * Platform detection definitions (9 platforms).
 * Each rule has a weight so strong structural/header signals dominate incidental text mentions.
 */
export const PLATFORM_SIGNATURES = [
    {
        name: 'Shopify',
        headerRules: [
            { header: 'x-shopid', pattern: /^\d+$/, weight: 10 },
            { header: 'x-shopify-stage', pattern: /.+/, weight: 10 },
            { header: 'x-sorting-hat-shopid', pattern: /^\d+$/, weight: 10 },
            { header: 'powered-by', pattern: /shopify/i, weight: 8 },
            { header: 'x-dc', pattern: /gcp-|aws-/i, weight: 1 },
        ],
        htmlRules: [
            { pattern: /cdn\.shopify\.com\//i, weight: 6 },
            { pattern: /Shopify\.theme\s*=/i, weight: 8 },
            { pattern: /Shopify\.shop\s*=/i, weight: 8 },
            { pattern: /<meta[^<>]{1,300}name=["']shopify-digital-wallet["']/i, weight: 8 },
            { pattern: /monorail-edge\.shopifysvc\.com/i, weight: 7 },
            { pattern: /shopify-section-/i, weight: 5 },
            { pattern: /web-pixels-manager-setup/i, weight: 6 },
            { pattern: /\/checkouts\/internal\/preloads\.js/i, weight: 6 },
        ],
    },
    {
        name: 'WooCommerce',
        headerRules: [
            { header: 'x-wc-store-api-nonce', pattern: /.+/, weight: 10 },
            { header: 'link', pattern: /wp-json/i, weight: 2 },
        ],
        htmlRules: [
            { pattern: /wp-content\/plugins\/woocommerce\//i, weight: 9 },
            { pattern: /<meta[^<>]{1,300}name=["']generator["'][^<>]{1,300}WooCommerce/i, weight: 10 },
            { pattern: /woocommerce_params\s*=/i, weight: 8 },
            { pattern: /wc-add-to-cart/i, weight: 6 },
            { pattern: /class=["'][^"']*\bwoocommerce(?:-no-js|-js)?\b/i, weight: 6 },
            { pattern: /wc-block-components/i, weight: 6 },
        ],
    },
    {
        name: 'Shopware',
        headerRules: [
            { header: 'sw-context-token', pattern: /.+/, weight: 10 },
            { header: 'sw-invalidation-states', pattern: /.+/, weight: 10 },
            { header: 'x-shopware-cache-id', pattern: /.+/, weight: 10 },
        ],
        htmlRules: [
            { pattern: /\/bundles\/storefront\//i, weight: 8 },
            { pattern: /window\.router\s*=\s*\{[^{}]{0,4000}frontend\./i, weight: 8 },
            { pattern: /<meta[^<>]{1,300}name=["']generator["'][^<>]{1,300}Shopware/i, weight: 10 },
            { pattern: /sw-csrf-mode/i, weight: 7 },
            { pattern: /data-shopware/i, weight: 7 },
            { pattern: /theme\/[a-f0-9]{32}\/js\/all\.js/i, weight: 6 },
        ],
    },
    {
        name: 'PrestaShop',
        headerRules: [
            { header: 'powered-by', pattern: /prestashop/i, weight: 10 },
        ],
        htmlRules: [
            { pattern: /var\s+prestashop\s*=/i, weight: 9 },
            { pattern: /prestashop\.urls/i, weight: 8 },
            { pattern: /<meta[^<>]{1,300}name=["']generator["'][^<>]{1,300}PrestaShop/i, weight: 10 },
            { pattern: /\/modules\/ps_[a-z0-9_]+\//i, weight: 8 },
            { pattern: /prestashop-core\.js/i, weight: 8 },
        ],
    },
    {
        name: 'Magento',
        headerRules: [
            { header: 'x-magento-vary', pattern: /.+/, weight: 10 },
            { header: 'x-magento-cache-debug', pattern: /.+/, weight: 10 },
            { header: 'x-magento-tags', pattern: /.+/, weight: 10 },
        ],
        htmlRules: [
            { pattern: /text\/x-magento-init/i, weight: 10 },
            { pattern: /Mage\.Cookies/i, weight: 9 },
            { pattern: /\/static\/version\d+\/frontend\//i, weight: 8 },
            { pattern: /Magento_Catalog\/js\//i, weight: 9 },
            { pattern: /requirejs-config\.js/i, weight: 4 },
            { pattern: /mage\/cookies/i, weight: 7 },
        ],
    },
    {
        name: 'BigCommerce',
        headerRules: [
            { header: 'x-bc-storefront-type', pattern: /.+/, weight: 10 },
            { header: 'x-bc-edge-cache-status', pattern: /.+/, weight: 10 },
        ],
        htmlRules: [
            { pattern: /cdn\d*\.bigcommerce\.com\/s-[a-z0-9]+/i, weight: 9 },
            { pattern: /window\.BCData\s*=/i, weight: 9 },
            { pattern: /stencil-utils/i, weight: 6 },
            { pattern: /bigcommerce\.com\/s-[a-z0-9]+\/stencil/i, weight: 9 },
        ],
    },
    {
        name: 'Wix',
        headerRules: [
            { header: 'x-wix-request-id', pattern: /.+/, weight: 10 },
            { header: 'x-wix-renderer-server', pattern: /.+/, weight: 10 },
        ],
        htmlRules: [
            { pattern: /<meta[^<>]{1,300}name=["']generator["'][^<>]{1,300}Wix\.com/i, weight: 10 },
            { pattern: /static\.wixstatic\.com\//i, weight: 8 },
            { pattern: /static\.parastorage\.com\//i, weight: 8 },
            { pattern: /wix-thunderbolt/i, weight: 9 },
        ],
    },
    {
        name: 'Squarespace',
        headerRules: [
            { header: 'x-servedby', pattern: /squarespace/i, weight: 10 },
            { header: 'server', pattern: /squarespace/i, weight: 10 },
        ],
        htmlRules: [
            { pattern: /Static\.SQUARESPACE_CONTEXT/i, weight: 10 },
            { pattern: /static\d*\.squarespace\.com\//i, weight: 8 },
            { pattern: /images\.squarespace-cdn\.com\//i, weight: 7 },
            { pattern: /class=["'][^"']*\bsqs-block\b/i, weight: 6 },
        ],
    },
    {
        name: 'Webflow',
        headerRules: [
            { header: 'x-webflow-region', pattern: /.+/, weight: 10 },
        ],
        htmlRules: [
            { pattern: /<html[^<>]{1,500}data-wf-site=/i, weight: 10 },
            { pattern: /<html[^<>]{1,500}data-wf-page=/i, weight: 9 },
            { pattern: /<meta[^<>]{1,300}name=["']generator["'][^<>]{1,300}Webflow/i, weight: 10 },
            { pattern: /cdn\.prod\.website-files\.com\//i, weight: 7 },
            { pattern: /assets(?:-global)?\.website-files\.com\//i, weight: 7 },
            { pattern: /w-commerce-commercecartwrapper/i, weight: 8 },
        ],
    },
];

/**
 * 100+ real e-commerce apps, ad pixels, payment providers, support tools, review widgets,
 * subscription engines, merchandising/search apps, analytics, and compliance platforms.
 *
 * Categories:
 * - marketing
 * - reviews
 * - subscriptions_loyalty
 * - support
 * - merchandising
 * - pixels_attribution
 * - analytics_testing
 * - payments
 * - compliance_localization
 */
export const APP_SIGNATURES = [
    // === Email & SMS Marketing (13) ===
    {
        name: 'Klaviyo',
        category: 'marketing',
        patterns: [/static\.klaviyo\.com/i, /a\.klaviyo\.com/i, /klaviyo\.js/i, /_learnq\s*=/i],
    },
    {
        name: 'Omnisend',
        category: 'marketing',
        patterns: [/omnisnippet1\.com/i, /omnisend\.com\/inshop/i, /window\.omnisend/i],
    },
    {
        name: 'Attentive',
        category: 'marketing',
        patterns: [/cdn\.attn\.tv/i, /attentivemobile\.com/i],
    },
    {
        name: 'Postscript',
        category: 'marketing',
        patterns: [/sdk\.postscript\.io/i, /postscript\.io\/sdk/i],
    },
    {
        name: 'Privy',
        category: 'marketing',
        patterns: [/widget\.privy\.com/i, /privy\.com\/assets\/widget/i],
    },
    {
        name: 'Yotpo SMSBump',
        category: 'marketing',
        patterns: [/smsbump\.com/i, /d18eg7dreypte5\.cloudfront\.net/i],
    },
    {
        name: 'Drip',
        category: 'marketing',
        patterns: [/tag\.getdrip\.com/i, /_dcq\s*=\s*_dcq/i],
    },
    {
        name: 'Mailchimp',
        category: 'marketing',
        patterns: [/chimpstatic\.com/i, /list-manage\.com\/subscribe/i, /mcjs\.js/i],
    },
    {
        name: 'ActiveCampaign',
        category: 'marketing',
        patterns: [/trackcmp\.net/i, /activehosted\.com\/f\/embed/i],
    },
    {
        name: 'HubSpot',
        category: 'marketing',
        patterns: [/js\.hs-scripts\.com/i, /js\.hsforms\.net/i, /js\.hs-analytics\.net/i],
    },
    {
        name: 'Brevo',
        category: 'marketing',
        patterns: [/sibautomation\.com/i, /cdn\.brevo\.com/i],
    },
    {
        name: 'Sendlane',
        category: 'marketing',
        patterns: [/sendlane\.com\/scripts/i, /track\.sendlane\.com/i],
    },
    {
        name: 'Retention.com',
        category: 'marketing',
        patterns: [/cdn\.retention\.com/i, /getemails\.com\/geq/i, /window\.geq/i],
    },

    {
        name: 'Alia',
        category: 'marketing',
        patterns: [/aliapopups\.com/i, /\balia[-_]popups?\b/i],
    },

    // === Reviews & UGC (10) ===
    {
        name: 'Judge.me',
        category: 'reviews',
        patterns: [/cdn\.judge\.me/i, /cdnwidget\.judge\.me/i, /jdgm-rev-widg/i],
    },
    {
        name: 'Yotpo',
        category: 'reviews',
        patterns: [/staticw2\.yotpo\.com/i, /cdn-widgetsrepository\.yotpo\.com/i, /yotpo-widget/i],
    },
    {
        name: 'Loox',
        category: 'reviews',
        patterns: [/loox\.io\/widget/i, /loox-reviews/i],
    },
    {
        name: 'Okendo',
        category: 'reviews',
        patterns: [/cdn-static\.okendo\.io/i, /d3hw6dc1ow8pp2\.cloudfront\.net/i, /okendo-reviews/i],
    },
    {
        name: 'Stamped.io',
        category: 'reviews',
        patterns: [/cdn1\.stamped\.io/i, /stamped\.io\/files\/widget/i, /stamped-main-widget/i],
    },
    {
        name: 'Reviews.io',
        category: 'reviews',
        patterns: [/widget\.reviews\.io/i, /widget\.reviews\.co\.uk/i],
    },
    {
        name: 'Trustpilot',
        category: 'reviews',
        patterns: [/widget\.trustpilot\.com/i, /trustpilot-widget/i],
    },
    {
        name: 'Junip',
        category: 'reviews',
        patterns: [/cdn\.juniphq\.com/i, /juniphq\.com\/v\d/i, /junip-product-summary/i],
    },
    {
        name: 'Bazaarvoice',
        category: 'reviews',
        patterns: [/apps\.bazaarvoice\.com/i, /display\.ugc\.bazaarvoice\.com/i],
    },
    {
        name: 'Fera.ai',
        category: 'reviews',
        patterns: [/cdn\.fera\.ai/i, /fera-reviews/i],
    },

    // === Subscriptions & Loyalty (9) ===
    {
        name: 'Recharge',
        category: 'subscriptions_loyalty',
        patterns: [/static\.rechargecdn\.com/i, /rechargepayments\.com/i, /rechargeapps\.com/i],
    },
    {
        name: 'Skio',
        category: 'subscriptions_loyalty',
        patterns: [/cdn\.skio\.com/i, /skio-plan-picker/i, /skio\.com\/js/i],
    },
    {
        name: 'Bold Commerce',
        category: 'subscriptions_loyalty',
        patterns: [/static\.boldcommerce\.com/i, /ro\.boldapps\.net/i, /boldapps\.net\/js/i],
    },
    {
        name: 'Loop Subscriptions',
        category: 'subscriptions_loyalty',
        patterns: [/loopwork\.co/i, /loopsubscriptions\.com/i, /loop-subscription-widget/i],
    },
    {
        name: 'Stay AI',
        category: 'subscriptions_loyalty',
        patterns: [/cdn\.stay\.ai/i, /ret\.stay\.ai/i],
    },
    {
        name: 'Smile.io',
        category: 'subscriptions_loyalty',
        patterns: [/cdn\.sweettooth\.io/i, /js\.smile\.io/i, /smile-ui-container/i],
    },
    {
        name: 'LoyaltyLion',
        category: 'subscriptions_loyalty',
        patterns: [/sdk\.loyaltylion\.net/i, /loyaltylion\.com\/static/i],
    },
    {
        name: 'Yotpo Loyalty',
        category: 'subscriptions_loyalty',
        patterns: [/cdn-loyalty\.yotpo\.com/i, /swellrewards\.com/i],
    },
    {
        name: 'Rivo',
        category: 'subscriptions_loyalty',
        patterns: [/cdn\.rivo\.io/i, /rivo-loyalty/i],
    },

    // === Customer Support & Live Chat (10) ===
    {
        name: 'Gorgias',
        category: 'support',
        patterns: [/config\.gorgias\.chat/i, /gorgias\.io\/chat/i, /gorgias-chat-bundle/i],
    },
    {
        name: 'Zendesk',
        category: 'support',
        patterns: [/static\.zdassets\.com/i, /v2\.zopim\.com/i, /zendesk\.com\/ekr/i],
    },
    {
        name: 'Intercom',
        category: 'support',
        patterns: [/widget\.intercom\.io/i, /js\.intercomcdn\.com/i],
    },
    {
        name: 'Tidio',
        category: 'support',
        patterns: [/code\.tidio\.co/i, /tidio\.co\/[^"'\s<>]{0,200}render/i],
    },
    {
        name: 'Crisp',
        category: 'support',
        patterns: [/client\.crisp\.chat/i, /CRISP_WEBSITE_ID/i],
    },
    {
        name: 'LiveChat',
        category: 'support',
        patterns: [/cdn\.livechatinc\.com/i, /livechatinc\.com\/tracking/i],
    },
    {
        name: 'Freshchat',
        category: 'support',
        patterns: [/wchat\.freshchat\.com/i, /fw-cdn\.com\/[^"'\s<>]{0,200}freshchat/i, /freshdesk\.com\/[^"'\s<>]{0,200}widget/i],
    },
    {
        name: 'Richpanel',
        category: 'support',
        patterns: [/app\.richpanel\.com/i, /cdn\.richpanel\.com/i],
    },
    {
        name: 'Gladly',
        category: 'support',
        patterns: [/cdn\.gladly\.com/i, /gladly\.com\/chat-sdk/i],
    },
    {
        name: 'Shopify Inbox',
        category: 'support',
        patterns: [/shopify-chat/i, /ShopifyChat/i, /cdn\.shopify\.com\/extensions\/[^"'\s<>]{0,300}inbox/i],
    },

    {
        name: 'Gorgias AI',
        category: 'support',
        patterns: [
            /gorgias[^"'\s<>]{0,100}ai[-_]?agent/i,
            /ai[-_]?agent[^"'\s<>]{0,100}gorgias/i,
            /gorgias-chat-ai/i,
            /gorgias[-_]ai[-_](?:agent|assistant|shopping)/i,
        ],
    },

    // === Merchandising, Upsell, Search, Page Builders & Post-Purchase (14) ===
    {
        name: 'Rebuy',
        category: 'merchandising',
        patterns: [/cdn\.rebuyengine\.com/i, /rebuyengine\.com\/onsite/i, /data-rebuy-id/i],
    },
    {
        name: 'Shogun',
        category: 'merchandising',
        patterns: [/getshogun\.com/i, /shgcdn\.com/i, /shogun-root/i],
    },
    {
        name: 'PageFly',
        category: 'merchandising',
        patterns: [/cdn\.pagefly\.io/i, /pagefly-main\.css/i, /__pagefly_/i],
    },
    {
        name: 'GemPages',
        category: 'merchandising',
        patterns: [/cdn\.gempages\.net/i, /gempages\.net\/v\d/i],
    },
    {
        name: 'Zipify',
        category: 'merchandising',
        patterns: [/zipifypages\.com/i, /zipify\.com\/assets/i, /oneclickupsell/i],
    },
    {
        name: 'Algolia',
        category: 'merchandising',
        patterns: [/algoliasearch/i, /algolianet\.com/i, /algolia_init/i],
    },
    {
        name: 'Searchspring',
        category: 'merchandising',
        patterns: [/cdn\.searchspring\.net/i, /searchspring\.io/i],
    },
    {
        name: 'Klevu',
        category: 'merchandising',
        patterns: [/js\.klevu\.com/i, /klevu-landing/i],
    },
    {
        name: 'Boost Commerce',
        category: 'merchandising',
        patterns: [/boost-pfs/i, /boostcommerce\.net/i, /services\.mybcapps\.com/i],
    },
    {
        name: 'Nosto',
        category: 'merchandising',
        patterns: [/connect\.nosto\.com/i, /nosto_element/i],
    },
    {
        name: 'AfterShip',
        category: 'merchandising',
        patterns: [/sdks\.automizely\.com/i, /aftership\.com\/[^"'\s<>]{0,200}widget/i, /automizely-marketing/i],
    },
    {
        name: 'Loop Returns',
        category: 'merchandising',
        patterns: [/cdn\.loopreturns\.com/i, /loopreturns\.com/i],
    },
    {
        name: 'Route',
        category: 'merchandising',
        patterns: [/cdn\.routeapp\.io/i, /route-protect/i, /routeapp\.io/i],
    },
    {
        name: 'Tolstoy',
        category: 'merchandising',
        patterns: [/widget\.gotolstoy\.com/i, /gotolstoy\.com/i],
    },
    {
        name: 'Videowise',
        category: 'merchandising',
        patterns: [/videowise\.com\/cdn/i, /cdn\.videowise\.com/i],
    },

    {
        name: 'UpCart',
        category: 'merchandising',
        patterns: [
            /\bupcart\.(?:app|io)\b/i,
            /cdn\.shopify\.com\/extensions\/[^"'\s<>]{0,300}upcart/i,
            /(?:id|class)=["'][^"']{0,80}\bupcart[-_](?:cart|container|drawer|sticky|slide)/i,
        ],
    },
    {
        name: 'Aftersell',
        category: 'merchandising',
        patterns: [
            /cdn\.aftersell\.app/i,
            /(?:^|[^a-z0-9.-])(?:[a-z0-9-]{1,63}\.)?aftersell\.app\b/i,
            /window\.AfterSell\b/,
            /cdn\.shopify\.com\/extensions\/[^"'\s<>]{0,300}aftersell/i,
        ],
    },
    {
        name: 'Shop Minis',
        category: 'merchandising',
        patterns: [/shop\.app\/minis/i, /@shopify\/shop-minis/i, /shopify-shop-minis/i, /\bshop-minis?-(?:sdk|embed|link)\b/i],
    },

    // === Ad Pixels & Attribution (13) ===
    {
        name: 'Meta Pixel',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/connect\.facebook\.net\/[^"'\s<>]{0,200}fbevents\.js/i, /fbq\s*\(\s*['"]init['"]/i],
    },
    {
        name: 'TikTok Pixel',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/analytics\.tiktok\.com\/i18n\/pixel/i, /ttq\.load\s*\(/i],
    },
    {
        name: 'Google Tag Manager',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/googletagmanager\.com\/gtm\.js/i, /['"]GTM-[A-Z0-9]{5,}['"]/],
    },
    {
        name: 'Google Analytics 4',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [
            /googletagmanager\.com\/gtag\/js\?id=G-/i,
            /gtag\s*\(\s*['"]config['"]\s*,\s*['"]G-[A-Z0-9]+['"]/i,
            /google-analytics\.com\/g\/collect/i,
        ],
    },
    {
        name: 'Google Ads',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [
            /googleadservices\.com\/pagead\/conversion/i,
            /googletagmanager\.com\/gtag\/js\?id=AW-/i,
            /gtag\s*\(\s*['"]config['"]\s*,\s*['"]AW-\d+['"]/i,
        ],
    },
    {
        name: 'Pinterest Tag',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/s\.pinimg\.com\/ct\/core\.js/i, /pintrk\s*\(\s*['"]load['"]/i],
    },
    {
        name: 'Snapchat Pixel',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/sc-static\.net\/scevent\.min\.js/i, /snaptr\s*\(\s*['"]init['"]/i],
    },
    {
        name: 'Reddit Pixel',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/redditstatic\.com\/ads\/pixel\.js/i, /rdt\s*\(\s*['"]init['"]/i],
    },
    {
        name: 'Triple Whale',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/triplewhale\.com/i, /TriplePixel/i, /api\.config-security\.com\/event/i],
    },
    {
        name: 'Triple Whale Sonar',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [
            /sonar\.triplewhale\.com/i,
            /triplewhale[^"'\s<>]{0,100}sonar/i,
            /sonar[^"'\s<>]{0,100}triplewhale/i,
            /\bTripleSonar\b/,
            /\bTriplePixel[A-Za-z]{0,20}Sonar\b/,
        ],
    },
    {
        name: 'Northbeam',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/j\.northbeam\.io/i, /northbeam\.io\/[^"'\s<>]{0,200}pixel/i],
    },
    {
        name: 'Elevar',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/getelevar\.com/i, /elevar-gtm/i, /window\.ElevarDataLayer/i],
    },
    {
        name: 'Criteo',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/static\.criteo\.net\/js\/ld\/ld\.js/i, /window\.criteo_q/i],
    },
    {
        name: 'Microsoft UET',
        category: 'pixels_attribution',
        isPixel: true,
        patterns: [/bat\.bing\.com\/bat\.js/i, /window\.uetq\s*=/i],
    },

    // === Analytics, Heatmaps, A/B Testing & Edge Infrastructure (10) ===
    {
        name: 'Intelligems',
        category: 'analytics_testing',
        patterns: [/cdn\.intelligems\.io/i, /intelligems\.io\/esm\//i, /window\.igData\b/],
    },
    {
        name: 'Hotjar',
        category: 'analytics_testing',
        patterns: [/static\.hotjar\.com/i, /hotjar\.com\/c\/hotjar-/i],
    },
    {
        name: 'Microsoft Clarity',
        category: 'analytics_testing',
        patterns: [/clarity\.ms\/tag\//i, /window\.clarity\s*=/i],
    },
    {
        name: 'FullStory',
        category: 'analytics_testing',
        patterns: [/fullstory\.com\/s\/fs\.js/i, /edge\.fullstory\.com/i],
    },
    {
        name: 'Segment',
        category: 'analytics_testing',
        patterns: [/cdn\.segment\.com\/analytics\.js/i, /cdn\.segment\.io\/analytics\.js/i],
    },
    {
        name: 'Mixpanel',
        category: 'analytics_testing',
        patterns: [/cdn\.mxpnl\.com/i, /cdn4\.mxpnl\.com/i],
    },
    {
        name: 'Optimizely',
        category: 'analytics_testing',
        patterns: [/cdn\.optimizely\.com/i],
    },
    {
        name: 'VWO',
        category: 'analytics_testing',
        patterns: [/dev\.visualwebsiteoptimizer\.com/i],
    },
    {
        name: 'Dynamic Yield',
        category: 'analytics_testing',
        patterns: [/cdn\.dynamicyield\.com/i, /cdn-eu\.dynamicyield\.com/i],
    },
    {
        name: 'Cloudflare',
        category: 'analytics_testing',
        headerRules: [
            { header: 'server', pattern: /cloudflare/i },
            { header: 'cf-ray', pattern: /.+/ },
        ],
        patterns: [/challenges\.cloudflare\.com/i],
    },

    // === Payments & BNPL (11) ===
    {
        name: 'Shop Pay',
        category: 'payments',
        isPayment: true,
        patterns: [
            /shop\.app\/pay/i,
            /shopify-digital-wallet/i,
            /shop_pay/i,
            /shop-pay-payment-terms/i,
        ],
    },
    {
        name: 'Klarna',
        category: 'payments',
        isPayment: true,
        patterns: [/x\.klarnacdn\.net/i, /js\.klarna\.com/i, /klarna-placement/i, /osm\.klarnacdn\.net/i],
    },
    {
        name: 'Afterpay',
        category: 'payments',
        isPayment: true,
        patterns: [
            /js\.afterpay\.com/i,
            /static\.afterpay\.com/i,
            /afterpay-placement/i,
            /js\.squarecdn\.com\/square-marketplace/i,
            /clearpay-placement/i,
        ],
    },
    {
        name: 'Affirm',
        category: 'payments',
        isPayment: true,
        patterns: [/cdn1\.affirm\.com/i, /affirm-as-low-as/i],
    },
    {
        name: 'Sezzle',
        category: 'payments',
        isPayment: true,
        patterns: [/widget\.sezzle\.com/i, /media\.sezzle\.com/i],
    },
    {
        name: 'Stripe',
        category: 'payments',
        isPayment: true,
        patterns: [/js\.stripe\.com\/v\d/i, /checkout\.stripe\.com/i],
    },
    {
        name: 'PayPal',
        category: 'payments',
        isPayment: true,
        patterns: [/paypal\.com\/sdk\/js/i, /paypalobjects\.com/i, /paypal-button/i, /braintreegateway\.com/i],
    },
    {
        name: 'Apple Pay',
        category: 'payments',
        isPayment: true,
        patterns: [/apple-pay-button/i, /ApplePaySession/i, /apple_pay/i],
    },
    {
        name: 'Mollie',
        category: 'payments',
        isPayment: true,
        patterns: [/js\.mollie\.com/i, /mollie\.com\/v\d/i],
    },
    {
        name: 'Adyen',
        category: 'payments',
        isPayment: true,
        patterns: [/checkoutshopper-live\.adyen\.com/i, /checkoutshopper-live-[a-z]+\.adyen\.com/i, /adyen\.js/i],
    },
    {
        name: 'Amazon Pay',
        category: 'payments',
        isPayment: true,
        patterns: [/static-(?:na|eu|fe)\.payments-amazon\.com/i, /payments\.amazon\.com/i, /amazon_pay/i],
    },

    // === Consent, Accessibility & Internationalization (7) ===
    {
        name: 'OneTrust',
        category: 'compliance_localization',
        patterns: [/cdn\.cookielaw\.org/i, /optanon\.blob\.core\.windows\.net/i, /OptanonWrapper/i],
    },
    {
        name: 'Cookiebot',
        category: 'compliance_localization',
        patterns: [/consent\.cookiebot\.com/i, /CookiebotCallback/i],
    },
    {
        name: 'Pandectes',
        category: 'compliance_localization',
        patterns: [/pandectes-rules/i, /pandectes\.com/i],
    },
    {
        name: 'Usercentrics',
        category: 'compliance_localization',
        patterns: [/app\.usercentrics\.eu/i, /web\.cmp\.usercentrics\.eu/i],
    },
    {
        name: 'accessiBe',
        category: 'compliance_localization',
        patterns: [/acsbapp\.com/i, /acsbap\.com/i],
    },
    {
        name: 'Weglot',
        category: 'compliance_localization',
        patterns: [/cdn\.weglot\.com/i, /Weglot\.initialize/i],
    },
    {
        name: 'Global-e',
        category: 'compliance_localization',
        patterns: [/webservices\.global-e\.com/i, /crossborder-integration\.global-e\.com/i, /glbe-sdk/i],
    },
];

/**
 * ISO-4217 codes accepted by the currency extractor (guards against 3-letter junk such as "USA").
 */
const KNOWN_CURRENCIES = new Set(
    ('AED ARS AUD BGN BHD BRL CAD CHF CLP CNY COP CZK DKK DZD EGP EUR GBP GEL GHS HKD HRK HUF IDR ILS INR ISK JMD JOD JPY KES KRW KWD KZT LKR MAD MXN MYR NGN NOK NZD OMR PEN PHP PKR PLN QAR RON RSD RUB SAR SEK SGD THB TRY TWD UAH USD UYU VND XAF XOF ZAR').split(' '),
);
const MAX_DETECTED_CURRENCIES = 20;
const MAX_HREFLANG_LINKS = 200;

/**
 * Passive Shopify Plus / Hydrogen / Markets / Checkout-Extensibility detection.
 * Pure function over HTML + response headers (no extra requests). Patterns are bounded so
 * hostile pages cannot trigger catastrophic backtracking.
 *
 * Honesty rules:
 *  - `isShopifyPlus` needs >= 2 evidence points (one strong signal or two weak ones);
 *    weak signals alone (e.g. a `/checkouts/cn/` link, which every modern Shopify checkout
 *    uses) never set the flag. The raw evidence is always listed in `platformSignals`.
 *  - `isHydrogenHeadless` needs a Hydrogen/Oxygen header or marker, or Remix runtime +
 *    Storefront API token together.
 *  - `hasShopifyMarkets` needs a localization form, a market URL prefix, an explicit
 *    non-1.0 currency rate, >= 2 distinct hreflang locales, or >= 2 detected currencies.
 *  - `hasCheckoutExtensibility` needs an explicit extensibility marker or the modern
 *    web-pixels-manager + checkout-api-token pair.
 *
 * @param {string} html
 * @param {Record<string, string | string[] | undefined>} [rawHeaders]
 * @returns {{
 *   isShopifyPlus: boolean,
 *   shopifyPlusConfidence: 'none' | 'low' | 'medium' | 'high',
 *   isHydrogenHeadless: boolean,
 *   hasShopifyMarkets: boolean,
 *   hasCheckoutExtensibility: boolean,
 *   detectedCurrencies: string[],
 *   platformSignals: string[],
 * }}
 */
export function detectShopifySignals(html, rawHeaders = {}) {
    const safeHtml = typeof html === 'string' ? html : '';
    const headers = normalizeHeaders(rawHeaders);
    /** @type {string[]} */
    const signals = [];
    const note = (label) => {
        if (!signals.includes(label)) signals.push(label);
    };

    // --- Shopify Plus -------------------------------------------------------------------
    let plusScore = 0;
    if (/(?<![a-z0-9])shopify[_-]plus(?![a-z0-9])/i.test(safeHtml)) {
        plusScore += 2;
        note('plus:shopify-plus-marker');
    }
    if (/\/account\/login\/multipass\b/i.test(safeHtml) || /(?<![a-z0-9])multipass_token(?![a-z0-9])/i.test(safeHtml)) {
        plusScore += 2;
        note('plus:multipass-login');
    }
    if (/Shopify\.Checkout\b/.test(safeHtml)) {
        plusScore += 1;
        note('plus:shopify-checkout-object');
    }
    if (/\/checkouts\/cn\/[A-Za-z0-9]/.test(safeHtml)) {
        plusScore += 1;
        note('plus:checkouts-cn-link');
    }
    if (/checkout\.shopifycs\.com/i.test(safeHtml)) {
        plusScore += 1;
        note('plus:checkout-shopifycs');
    }
    if (/(?<![a-z0-9])b2b[-_](?:company|location|catalog|price-list|login|wholesale)(?![a-z0-9])/i.test(safeHtml)) {
        plusScore += 1;
        note('plus:b2b-wholesale');
    }
    const isShopifyPlus = plusScore >= 2;
    const shopifyPlusConfidence = plusScore >= 3 ? 'high' : plusScore === 2 ? 'medium' : plusScore === 1 ? 'low' : 'none';

    // --- Hydrogen / Oxygen headless -----------------------------------------------------
    let hydrogenStrong = false;
    if (/hydrogen/i.test(headers['powered-by'] || '') || /hydrogen/i.test(headers['x-powered-by'] || '')) {
        hydrogenStrong = true;
        note('hydrogen:powered-by-header');
    }
    if (Object.keys(headers).some((h) => h.startsWith('oxygen-') || h === 'x-shopify-oxygen' || h.startsWith('x-oxygen-'))) {
        hydrogenStrong = true;
        note('hydrogen:oxygen-header');
    }
    if (
        /<meta[^<>]{1,300}name=["']generator["'][^<>]{1,300}Hydrogen/i.test(safeHtml) ||
        /cdn\.shopify\.com\/oxygen\//i.test(safeHtml) ||
        /@shopify\/hydrogen/i.test(safeHtml)
    ) {
        hydrogenStrong = true;
        note('hydrogen:html-marker');
    }
    const hasRemix = /window\.__remixContext\b|__remixManifest\b|window\.__reactRouterContext\b/.test(safeHtml);
    const hasStorefrontApi =
        /\/api\/(?:20\d{2}-\d{2}|unstable)\/graphql\.json/i.test(safeHtml) ||
        /X-Shopify-Storefront-Access-Token/i.test(safeHtml) ||
        /(?:publicStorefrontToken|storefrontAccessToken|PUBLIC_STOREFRONT_API_TOKEN)/.test(safeHtml);
    if (hasRemix) note('hydrogen:remix-runtime');
    if (hasStorefrontApi) note('hydrogen:storefront-api');
    const isHydrogenHeadless = hydrogenStrong || (hasRemix && hasStorefrontApi);

    // --- Checkout Extensibility ---------------------------------------------------------
    const extensibilityMarker =
        /checkout[-_]extensibility|checkout[-_]ui[-_]extensions?|@shopify\/checkout-ui-extensions/i.test(safeHtml);
    const hasWebPixels = /web-pixels-manager|webPixelsManager/.test(safeHtml);
    const hasCheckoutApiToken = /shopify-checkout-api-token|shopify-checkout-api/i.test(safeHtml);
    if (extensibilityMarker) note('checkout:extensibility-marker');
    if (hasWebPixels) note('checkout:web-pixels-manager');
    if (hasCheckoutApiToken) note('checkout:checkout-api-token');
    const hasCheckoutExtensibility = extensibilityMarker || (hasWebPixels && hasCheckoutApiToken);

    // --- Markets / multi-currency -------------------------------------------------------
    /** @type {Set<string>} */
    const currencies = new Set();
    const addCurrency = (code) => {
        const upper = String(code || '').toUpperCase();
        if (KNOWN_CURRENCIES.has(upper) && currencies.size < MAX_DETECTED_CURRENCIES) currencies.add(upper);
    };

    const active = /Shopify\.currency\s*=\s*\{[^{}]{0,200}?["']?active["']?\s*:\s*["']([A-Z]{3})["']/.exec(safeHtml);
    if (active) addCurrency(active[1]);

    let marketsEvidence = false;
    const rate = /Shopify\.currency\s*=\s*\{[^{}]{0,200}?["']?rate["']?\s*:\s*["']?(\d{1,6}(?:\.\d{1,8})?)["']?/.exec(safeHtml);
    if (rate && Math.abs(Number(rate[1]) - 1) > 1e-9) {
        marketsEvidence = true;
        note('markets:currency-rate');
    }

    const localizationForm = /<form[^<>]{0,400}action=["'](?:https?:\/\/[^"'\s<>]{1,200})?\/localization["']/i.exec(safeHtml);
    if (localizationForm) {
        marketsEvidence = true;
        note('markets:localization-form');
        const block = safeHtml.slice(localizationForm.index, localizationForm.index + 30_000);
        for (const m of block.matchAll(/\(([A-Z]{3})\s{0,3}[^\s()<>]{0,4}\)/g)) addCurrency(m[1]);
        for (const m of block.matchAll(/data-currency(?:-code)?=["']([A-Za-z]{3})["']/g)) addCurrency(m[1]);
    }

    for (const m of safeHtml.matchAll(/data-currency(?:-code)?=["']([A-Z]{3})["']/g)) {
        addCurrency(m[1]);
        if (currencies.size >= MAX_DETECTED_CURRENCIES) break;
    }
    const ogCurrency = /<meta[^<>]{1,200}(?:og|product):price:currency["'][^<>]{1,200}content=["']([A-Z]{3})["']/i.exec(safeHtml);
    if (ogCurrency) addCurrency(ogCurrency[1]);

    if (/Shopify\.routes\.root\s*=\s*["']\/[a-z]{2}(?:-[a-z]{2})?\/["']/i.test(safeHtml)) {
        marketsEvidence = true;
        note('markets:locale-url-prefix');
    }

    const hreflangs = new Set();
    let hreflangSeen = 0;
    for (const m of safeHtml.matchAll(/<link[^<>]{0,300}\bhreflang=["']([A-Za-z]{2,3}(?:-[A-Za-z0-9]{2,8})?|x-default)["']/gi)) {
        hreflangSeen += 1;
        if (hreflangSeen > MAX_HREFLANG_LINKS) break;
        if (m[1].toLowerCase() !== 'x-default') hreflangs.add(m[1].toLowerCase());
    }
    if (hreflangs.size >= 2) {
        marketsEvidence = true;
        note('markets:hreflang');
    }

    if (currencies.size >= 2) note('markets:multi-currency');
    const hasShopifyMarkets = marketsEvidence || currencies.size >= 2;

    return {
        isShopifyPlus,
        shopifyPlusConfidence,
        isHydrogenHeadless,
        hasShopifyMarkets,
        hasCheckoutExtensibility,
        detectedCurrencies: Array.from(currencies).sort(),
        platformSignals: signals,
    };
}

/**
 * Detect e-commerce platform and all installed apps, ad pixels, and payment methods.
 *
 * @param {string} html
 * @param {Record<string, string | string[] | undefined>} [rawHeaders]
 * @returns {{
 *   platform: string,
 *   platformConfidence: 'high' | 'medium' | 'low',
 *   platformSignals: string[],
 *   isShopify: boolean,
 *   isShopifyPlus: boolean,
 *   apps: string[],
 *   pixels: string[],
 *   pixelIds: Record<string, string[]>,
 *   webPixelsConfigFound: boolean,
 *   payments: string[],
 *   appsByCategory: Record<string, string[]>,
 *   appCount: number,
 * }}
 */
export function detectTechnologies(html, rawHeaders = {}) {
    const safeHtml = typeof html === 'string' ? html : '';
    const headers = normalizeHeaders(rawHeaders);

    // 1. Platform scoring
    let bestPlatform = 'Unknown';
    let bestScore = 0;
    /** @type {string[]} */
    let bestSignals = [];

    for (const spec of PLATFORM_SIGNATURES) {
        let score = 0;
        const signals = [];

        for (const hr of spec.headerRules || []) {
            const val = headers[hr.header];
            if (val && hr.pattern.test(val)) {
                score += hr.weight;
                signals.push(`header:${hr.header}`);
            }
        }

        for (const rule of spec.htmlRules || []) {
            if (rule.pattern.test(safeHtml)) {
                score += rule.weight;
                signals.push(`html:${rule.pattern.source.slice(0, 32)}`);
            }
        }

        if (score > bestScore) {
            bestScore = score;
            bestPlatform = spec.name;
            bestSignals = signals;
        }
    }

    if (bestScore < 5) {
        bestPlatform = 'Unknown';
        bestSignals = [];
    }

    const platformConfidence =
        bestScore >= 12 ? 'high' : bestScore >= 6 ? 'medium' : 'low';

    const isShopify = bestPlatform === 'Shopify';
    const isShopifyPlus = isShopify && detectShopifySignals(safeHtml, rawHeaders).isShopifyPlus;

    // 2. Apps, Pixels & Payments detection
    /** @type {string[]} */
    const apps = [];
    /** @type {string[]} */
    const pixels = [];
    /** @type {string[]} */
    const payments = [];
    /** @type {Record<string, string[]>} */
    const appsByCategory = {};

    for (const sig of APP_SIGNATURES) {
        let matched = false;

        if (sig.headerRules) {
            for (const hr of sig.headerRules) {
                const val = headers[hr.header];
                if (val && hr.pattern.test(val)) {
                    matched = true;
                    break;
                }
            }
        }

        if (!matched && sig.patterns) {
            for (const pattern of sig.patterns) {
                if (pattern.test(safeHtml)) {
                    matched = true;
                    break;
                }
            }
        }

        if (matched) {
            apps.push(sig.name);
            if (sig.isPixel) pixels.push(sig.name);
            if (sig.isPayment) payments.push(sig.name);
            if (!appsByCategory[sig.category]) appsByCategory[sig.category] = [];
            appsByCategory[sig.category].push(sig.name);
        }
    }

    // 3. Pixels installed through Shopify's web-pixels manager (`webPixelsConfigList`), plus the
    // IDs of every detected pixel. Runs on the raw HTML: the list lives in an inline script.
    const webPixels = extractWebPixels(safeHtml);
    const pixelIds = mergePixelIds(webPixels.pixelIds, extractInlinePixelIds(safeHtml));
    for (const name of Object.keys(pixelIds)) {
        if (apps.includes(name)) continue;
        apps.push(name);
        pixels.push(name);
        if (!appsByCategory.pixels_attribution) appsByCategory.pixels_attribution = [];
        appsByCategory.pixels_attribution.push(name);
    }

    apps.sort((a, b) => a.localeCompare(b));
    pixels.sort((a, b) => a.localeCompare(b));
    payments.sort((a, b) => a.localeCompare(b));

    return {
        platform: bestPlatform,
        platformConfidence,
        platformSignals: bestSignals,
        isShopify,
        isShopifyPlus,
        apps,
        pixels,
        pixelIds,
        webPixelsConfigFound: webPixels.found,
        payments,
        appsByCategory,
        appCount: apps.length,
    };
}

/**
 * Safely extract a balanced JSON object starting at `{` from a JS assignment in HTML.
 * @param {string} source
 * @param {number} openBraceIdx
 * @returns {string | null}
 */
function extractBalancedJsonObject(source, openBraceIdx) {
    if (source[openBraceIdx] !== '{') return null;
    let depth = 0;
    let inString = false;
    let escape = false;
    const maxScan = Math.min(source.length, openBraceIdx + 4096);

    for (let i = openBraceIdx; i < maxScan; i += 1) {
        const ch = source[i];
        if (escape) {
            escape = false;
            continue;
        }
        if (ch === '\\' && inString) {
            escape = true;
            continue;
        }
        if (ch === '"') {
            inString = !inString;
            continue;
        }
        if (!inString) {
            if (ch === '{') depth += 1;
            else if (ch === '}') {
                depth -= 1;
                if (depth === 0) {
                    return source.slice(openBraceIdx, i + 1);
                }
            }
        }
    }
    return null;
}

/**
 * Extract Shopify-specific theme, shop handle, currency, country, and locale from HTML.
 *
 * @param {string} html
 * @returns {{
 *   themeName: string | null,
 *   themeId: number | null,
 *   themeSchemaName: string | null,
 *   themeSchemaVersion: string | null,
 *   themeStoreId: number | null,
 *   myshopifyDomain: string | null,
 *   currency: string | null,
 *   currencyRate: number | null,
 *   country: string | null,
 *   locale: string | null,
 * }}
 */
export function extractShopifyMetadata(html) {
    const result = {
        themeName: null,
        themeId: null,
        themeSchemaName: null,
        themeSchemaVersion: null,
        themeStoreId: null,
        myshopifyDomain: null,
        currency: null,
        currencyRate: null,
        country: null,
        locale: null,
    };

    if (typeof html !== 'string' || !html) return result;

    // 1. Shopify.theme = { ... }
    const themeAssign = html.match(/Shopify\.theme\s*=\s*\{/);
    if (themeAssign && themeAssign.index !== undefined) {
        const braceIdx = html.indexOf('{', themeAssign.index);
        const jsonStr = extractBalancedJsonObject(html, braceIdx);
        if (jsonStr) {
            try {
                const parsed = JSON.parse(jsonStr);
                if (typeof parsed.name === 'string' && parsed.name.trim()) {
                    result.themeName = parsed.name.trim();
                }
                if (typeof parsed.id === 'number' && Number.isFinite(parsed.id)) {
                    result.themeId = parsed.id;
                }
                if (typeof parsed.schema_name === 'string' && parsed.schema_name.trim()) {
                    result.themeSchemaName = parsed.schema_name.trim();
                }
                if (typeof parsed.schema_version === 'string' && parsed.schema_version.trim()) {
                    result.themeSchemaVersion = parsed.schema_version.trim();
                }
                if (typeof parsed.theme_store_id === 'number' && Number.isFinite(parsed.theme_store_id)) {
                    result.themeStoreId = parsed.theme_store_id;
                }
            } catch {
                // Fallback regex for non-strict JS object literals
                const nameMatch = jsonStr.match(/["']?name["']?\s*:\s*["']([^"']+)["']/);
                const idMatch = jsonStr.match(/["']?id["']?\s*:\s*(\d+)/);
                if (nameMatch) result.themeName = nameMatch[1].trim();
                if (idMatch) result.themeId = Number(idMatch[1]);
            }
        }
    }

    // 2. Shopify.shop = "store.myshopify.com"
    const shopMatch = html.match(/Shopify\.shop\s*=\s*["']([a-z0-9.-]+\.myshopify\.com)["']/i);
    if (shopMatch) {
        result.myshopifyDomain = shopMatch[1].toLowerCase();
    }

    // 3. Shopify.currency = {"active":"USD","rate":"1.0"}
    const currencyMatch = html.match(
        /Shopify\.currency\s*=\s*\{[^{}]{0,200}?["']?active["']?\s*:\s*["']([A-Z]{3})["']/,
    );
    if (currencyMatch) {
        result.currency = currencyMatch[1].toUpperCase();
        // "rate" converts the shop's base currency into the visitor's active (presentment) one
        const rateMatch = html
            .slice(currencyMatch.index, currencyMatch.index + 300)
            .match(/^Shopify\.currency\s*=\s*\{[^{}]{0,200}?["']?rate["']?\s*:\s*["']?(\d{1,9}(?:\.\d{1,15})?)["']?/);
        const rate = rateMatch ? Number(rateMatch[1]) : NaN;
        if (Number.isFinite(rate) && rate > 0) result.currencyRate = rate;
    }

    // 4. Shopify.country = "US"
    const countryMatch = html.match(/Shopify\.country\s*=\s*["']([A-Z]{2})["']/);
    if (countryMatch) {
        result.country = countryMatch[1].toUpperCase();
    }

    // 5. Shopify.locale = "en"
    const localeMatch = html.match(/Shopify\.locale\s*=\s*["']([a-z]{2}(?:-[A-Z]{2})?)["']/i);
    if (localeMatch) {
        result.locale = localeMatch[1];
    }

    return result;
}
