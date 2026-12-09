import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { analyzeStore } from './analyzer.js';

export const CHARGE_EVENT_NAME = 'store-analyzed';

/**
 * Push one record, retrying transient platform errors (e.g. API timeouts) so a billed row is
 * never silently lost. Throws the last error after `attempts` tries.
 */
export async function pushWithRetry(pushData, record, logger = log, { attempts = 3, baseDelayMs = 1000 } = {}) {
    let lastErr;
    for (let i = 1; i <= attempts; i += 1) {
        try {
            return await pushData(record);
        } catch (err) {
            lastErr = err;
            if (i < attempts) {
                logger.warning(`pushData failed (attempt ${i}/${attempts}): ${err?.message || err}; retrying.`);
                await new Promise((r) => setTimeout(r, baseDelayMs * i));
            }
        }
    }
    throw lastErr;
}

/**
 * Clamp a numeric input into an integer within [min, max], falling back to defaultVal.
 * @param {unknown} value
 * @param {number} min
 * @param {number} max
 * @param {number} defaultVal
 * @returns {number}
 */
export function clampInt(value, min, max, defaultVal) {
    const num = Number(value);
    if (!Number.isFinite(num)) return defaultVal;
    const intVal = Math.trunc(num);
    if (intVal < min) return min;
    if (intVal > max) return max;
    return intVal;
}

/**
 * Billing identity of an input entry. Only the origin is analyzed, so scheme, "www.",
 * path and query variants of one store must collapse into a single (single-charge) entry.
 * @param {string} input
 * @returns {string}
 */
export function storeKey(input) {
    const lower = input.trim().toLowerCase();
    try {
        const url = new URL(/^https?:\/\//.test(lower) ? lower : `https://${lower}`);
        // Leave credentials and other schemes untouched so they are still reported as errors
        if (url.username || url.password) return lower;
        const host = url.hostname.replace(/^www\./, '').replace(/(?<!\.)\.+$/, '');
        return url.port ? `${host}:${url.port}` : host;
    } catch {
        return lower;
    }
}

/**
 * Deduplicate and sanitize raw domain list from Actor input while preserving order.
 * @param {unknown} rawDomains
 * @returns {string[]}
 */
export function sanitizeDomains(rawDomains) {
    if (!Array.isArray(rawDomains)) return [];
    /** @type {Set<string>} */
    const seen = new Set();
    /** @type {string[]} */
    const result = [];

    for (const item of rawDomains) {
        if (typeof item !== 'string') continue;
        const trimmed = item.trim();
        if (!trimmed) continue;
        const dedupeKey = storeKey(trimmed);
        if (seen.has(dedupeKey)) continue;
        seen.add(dedupeKey);
        result.push(trimmed);
    }
    return result;
}

/**
 * Bounded concurrent dispatcher that bills successful stores only and respects the
 * Pay-per-Event budget. Dependencies are injected so billing rules are unit-testable.
 *
 * `state` is persisted across platform migrations/restarts so no store is charged twice.
 */
export async function runBilledPipeline({
    domains,
    maxConcurrency,
    isPpe,
    state,
    getRemainingBudget,
    analyze,
    charge,
    pushData,
    logger = log,
}) {
    state.done ??= {};
    state.succeeded ??= 0;
    state.failed ??= 0;
    state.charged ??= 0;

    const pending = domains.filter((domain) => !Object.hasOwn(state.done, storeKey(domain)));

    let nextIndex = 0;
    let inFlight = 0;
    let skippedDueToBudget = 0;
    let chargeLimitReached = false;

    const remainingBudget = () => (isPpe ? getRemainingBudget() : Infinity);

    if (pending.length > 0 && remainingBudget() <= 0) {
        chargeLimitReached = true;
        logger.warning(
            'maxTotalChargeUsd budget is already insufficient for a single "store-analyzed" event. Exiting cleanly without processing stores.',
        );
    }

    /**
     * @param {string} domain
     */
    const processDomain = async (domain) => {
        const result = await analyze(domain);

        if (result.status !== 'ok') {
            // Failed stores are NEVER charged, but written to dataset for error visibility
            await pushData(result);
            state.done[storeKey(domain)] = 'error';
            state.failed += 1;
            logger.warning(`Failed to analyze "${domain}": [${result.errorCode}] ${result.error}`);
            return;
        }

        // Re-check budget right before charging. No await may sit between this check and
        // charge(): the SDK reserves the budget synchronously, which makes this race-free.
        if (chargeLimitReached || remainingBudget() <= 0) {
            chargeLimitReached = true;
            skippedDueToBudget += 1;
            return;
        }

        // Charge Pay-per-Event ONLY after successful store analysis
        let chargeResult;
        let chargeFailed = false;
        try {
            chargeResult = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
        } catch (err) {
            // The platform may have registered the charge before the client call failed
            // (e.g. an API timeout). Deliver the row anyway so a user is never billed for nothing.
            chargeFailed = true;
            logger.warning(`Charge call for "${result.domain}" failed (${err?.message || err}); delivering the record anyway.`);
        }

        if (!chargeFailed && isPpe && (chargeResult?.chargedCount ?? 0) <= 0) {
            chargeLimitReached = true;
            skippedDueToBudget += 1;
            logger.info(`Skipped pushing "${result.domain}" because Pay-per-Event budget limit was reached.`);
            return;
        }

        // Recorded before the push so a restart can never bill this store again
        state.done[storeKey(domain)] = 'ok';
        state.charged += chargeResult?.chargedCount ?? 0;

        // A billed row must reach the dataset: retry transient platform errors
        await pushWithRetry(pushData, result, logger);
        state.succeeded += 1;

        logger.info(
            `Analyzed ${result.domain} | platform=${result.platform} | apps=${result.appCount} | products=${result.productSampleCount ?? 'n/a'} | emails=${result.emails.length} | ${result.elapsedMs}ms`,
        );

        if (chargeResult?.eventChargeLimitReached) {
            chargeLimitReached = true;
            logger.info('Pay-per-Event charge limit (maxTotalChargeUsd) reached; stopping further analysis.');
        }
    };

    await new Promise((resolve) => {
        const dispatchNext = () => {
            while (!chargeLimitReached && nextIndex < pending.length && inFlight < maxConcurrency) {
                const remaining = remainingBudget();
                if (remaining <= 0) {
                    chargeLimitReached = true;
                    break;
                }
                // Do not launch more concurrent requests than remaining chargeable budget slots
                if (inFlight >= remaining) break;

                const domain = pending[nextIndex];
                nextIndex += 1;
                inFlight += 1;

                processDomain(domain)
                    .catch((err) => {
                        state.failed += 1;
                        logger.error(`Unexpected error analyzing "${domain}": ${err?.message || err}`);
                    })
                    .finally(() => {
                        inFlight -= 1;
                        dispatchNext();
                    });
            }

            if (inFlight === 0 && (nextIndex >= pending.length || chargeLimitReached)) {
                resolve();
            }
        };

        dispatchNext();
    });

    if (chargeLimitReached) {
        skippedDueToBudget += pending.length - nextIndex;
    }

    return {
        succeeded: state.succeeded,
        failed: state.failed,
        chargedEvents: state.charged,
        skippedDueToBudget,
        chargeLimitReached,
    };
}

/**
 * Execute the Actor run.
 */
async function main() {
    await Actor.init();

    const startedAt = Date.now();
    const input = (await Actor.getInput()) ?? {};

    const domains = sanitizeDomains(input.domains);
    if (domains.length === 0) {
        await Actor.fail(
            'Input field "domains" is required and must contain at least one store domain or URL (e.g., ["allbirds.com"]).',
        );
        return;
    }

    const checkCatalog = input.checkCatalog !== false;
    const extractContacts = input.extractContacts !== false;
    const verifyEmailMx = input.verifyEmailMx !== false;
    const maxConcurrency = clampInt(input.maxConcurrency, 1, 20, 5);
    const requestTimeoutMs = clampInt(input.requestTimeoutMs, 3000, 30000, 12000);

    const chargingManager = Actor.getChargingManager();
    const pricingInfo = chargingManager.getPricingInfo();
    const isPpe = Boolean(pricingInfo?.isPayPerEvent);

    log.info('Starting Shopify & E-Com Store X-Ray (VelaGrid Labs)', {
        totalDomains: domains.length,
        checkCatalog,
        extractContacts,
        verifyEmailMx,
        maxConcurrency,
        requestTimeoutMs,
        payPerEventEnabled: isPpe,
    });

    const totals = await runBilledPipeline({
        domains,
        maxConcurrency,
        isPpe,
        // Auto-persisted by the SDK, including right before a platform migration
        state: await Actor.useState('RUN_STATE', {}),
        getRemainingBudget: () => chargingManager.calculateMaxEventChargeCountWithinLimit(CHARGE_EVENT_NAME),
        analyze: (domain) =>
            analyzeStore(domain, { checkCatalog, extractContacts, verifyEmailMx, requestTimeoutMs }),
        charge: (options) => Actor.charge(options),
        pushData: (item) => Actor.pushData(item),
    });

    const summary = {
        actor: 'shopify-store-xray',
        vendor: 'VelaGrid Labs',
        chargeEvent: CHARGE_EVENT_NAME,
        totalInputDomains: domains.length,
        ...totals,
        elapsedMs: Date.now() - startedAt,
        finishedAt: new Date().toISOString(),
    };

    await Actor.setValue('OUTPUT', summary);
    log.info('Store X-Ray run finished', summary);

    await Actor.exit();
}

// Only auto-run when executed directly as the entry script (allows unit testing helpers cleanly)
const isEntryPoint =
    Boolean(process.argv[1]) &&
    pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntryPoint) {
    main().catch(async (err) => {
        log.exception(err, 'Fatal Actor error');
        await Actor.fail(err?.message || 'Fatal Actor error');
    });
}
