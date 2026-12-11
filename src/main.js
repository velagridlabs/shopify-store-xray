import path from 'node:path';
import v8 from 'node:v8';
import { pathToFileURL } from 'node:url';
import { Actor, log } from 'apify';
import { analyzeStore, DEFAULT_MAX_CATALOG_PRODUCTS, MAX_CATALOG_PRODUCTS } from './analyzer.js';
import { heapLimitMbytes, resolveConcurrency, runMemoryMbytes } from './memory.js';
import {
    chargeIdempotencyKey,
    createRunControl,
    createSerialPersister,
    registerShutdownHandlers,
    scheduleTimeoutGuard,
} from './run_state.js';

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

export const STATE_KEY = 'RUN_STATE';
export const SUMMARY_KEY = 'OUTPUT';

/**
 * Normalize a persisted RUN_STATE record (or nothing) into the cumulative ledger shape.
 * `done[storeKey]` is one of:
 * - `'ok'`: row delivered and charge recorded (never charged or delivered again);
 * - `'error'`: free error row delivered;
 * - `'delivering'`: about to push the row (on resume, the dataset tells whether it landed);
 * - `'delivered'`: row delivered, charge not confirmed (settled on resume with the same
 *   idempotency key, which the platform deduplicates within the run).
 * @param {any} raw
 */
export function normalizeState(raw) {
    const state = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
    if (!state.done || typeof state.done !== 'object') state.done = {};
    for (const field of ['succeeded', 'failed', 'charged', 'segments']) {
        if (!Number.isFinite(state[field])) state[field] = 0;
    }
    return state;
}

/**
 * Bounded concurrent dispatcher that bills successful stores only and respects the
 * Pay-per-Event budget. Dependencies are injected so billing rules are unit-testable.
 *
 * Billing commit per store (write-then-charge, crash-safe):
 *   persist `delivering` -> push row (with retries) -> charge (idempotency key) -> persist `ok`.
 * `persist` resolves only once the state is durable, so a run killed at any point is resumed
 * without charging or re-delivering any store it already billed:
 * - killed before the row landed: the dataset has no row, the store is analyzed again;
 * - killed after the row landed: `findDeliveredRows` finds it and an `ok` store is only settled
 *   (charged with the same idempotency key, deduplicated by the platform if the charge had
 *   already been registered), never pushed again.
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
    persist = async () => {},
    findDeliveredRows = null,
    idempotencyKey = (key) => chargeIdempotencyKey(null, CHARGE_EVENT_NAME, key),
    control = createRunControl(),
    stats = {},
    logger = log,
}) {
    normalizeState(state);

    let nextIndex = 0;
    let inFlight = 0;
    // Budget units promised to stores inside the billing section but not yet passed to charge()
    let reserved = 0;
    stats.skippedDueToBudget = 0;
    stats.interrupted = 0;
    stats.unexpectedErrors = 0;
    stats.chargeLimitReached = false;

    const remainingBudget = () => (isPpe ? getRemainingBudget() : Infinity);
    const limitReached = () => {
        stats.chargeLimitReached = true;
    };

    const chargeStore = async (key, label) => {
        let chargeResult;
        try {
            // Called synchronously: the SDK reserves the budget before its first await
            const pending = charge({ eventName: CHARGE_EVENT_NAME, count: 1, idempotencyKey: idempotencyKey(key) });
            return { chargeResult: await pending };
        } catch (err) {
            // The platform may have registered the charge before the client call failed. The row is
            // already delivered; the store stays `delivered` and a resume settles it with the same key.
            logger.warning(`Charge call for "${label}" failed (${err?.message || err}); the row is delivered and the charge will be reconciled idempotently on resume.`);
            return { chargeResult, chargeFailed: true };
        }
    };

    const recordCharge = async (key, chargeResult, label) => {
        const chargedCount = chargeResult?.chargedCount ?? 0;
        if (isPpe && chargedCount <= 0) {
            limitReached();
            logger.info(`Pay-per-Event budget prevented charging "${label}"; its row stays free of charge.`);
        }
        state.done[key] = 'ok';
        state.charged += chargedCount;
        await persist();
        if (chargeResult?.eventChargeLimitReached) {
            limitReached();
            logger.info('Pay-per-Event charge limit (maxTotalChargeUsd) reached; stopping further analysis.');
        }
    };

    // Resume, step 1: stores killed around their push. Only the dataset knows whether the row landed.
    const unsure = Object.keys(state.done).filter((key) => state.done[key] === 'delivering');
    if (unsure.length > 0) {
        /** @type {Map<string, string>} */
        let landed = new Map();
        if (findDeliveredRows) {
            try {
                landed = await findDeliveredRows(new Set(unsure));
            } catch (err) {
                logger.warning(`Could not check the dataset for rows delivered before the restart (${err?.message || err}); re-analyzing those stores (charges stay idempotent).`);
            }
        }
        for (const key of unsure) {
            const rowStatus = landed.get(key);
            if (rowStatus === 'ok') {
                state.done[key] = 'delivered';
                state.succeeded += 1;
            } else if (rowStatus === 'error') {
                state.done[key] = 'error';
                state.failed += 1;
            } else {
                delete state.done[key];
            }
        }
        await persist();
    }

    // Resume, step 2: settle stores whose rows were delivered but whose charge was unconfirmed
    for (const [key, status] of Object.entries(state.done)) {
        if (status !== 'delivered') continue;
        if (stats.chargeLimitReached || control.hardStopped) break;
        if (remainingBudget() <= 0) {
            limitReached();
            break;
        }
        const { chargeResult, chargeFailed } = await chargeStore(key, key);
        if (!chargeFailed) await recordCharge(key, chargeResult, key);
    }

    const pending = domains.filter((domain) => !Object.hasOwn(state.done, storeKey(domain)));

    if (pending.length > 0 && remainingBudget() <= 0) {
        limitReached();
        logger.warning(
            'maxTotalChargeUsd budget is already insufficient for a single "store-analyzed" event. Exiting cleanly without processing stores.',
        );
    }

    /**
     * Deliver, persist, charge, persist. Runs to completion once entered, even after a stop request.
     * @param {string} key
     * @param {any} result
     */
    const commit = async (key, result) => {
        let released = false;
        const release = () => {
            if (!released) {
                released = true;
                reserved -= 1;
            }
        };
        try {
            state.done[key] = 'delivering';
            await persist();
            try {
                // A billed row must reach the dataset: retry transient platform errors
                await pushWithRetry(pushData, result, logger);
            } catch (err) {
                // Delivery failed for good: nothing is charged and the store stays pending
                delete state.done[key];
                await persist();
                throw err;
            }

            const chargePromise = chargeStore(key, result.domain);
            release(); // the SDK has now taken the unit out of the remaining budget itself
            const { chargeResult, chargeFailed } = await chargePromise;
            state.succeeded += 1;
            if (chargeFailed) {
                state.done[key] = 'delivered';
                await persist();
            } else {
                await recordCharge(key, chargeResult, result.domain);
            }
        } finally {
            release();
        }

        logger.info(
            `Analyzed ${result.domain} | platform=${result.platform} | apps=${result.appCount} | pixels=${result.pixels?.length ?? 0} | products=${result.productSampleCount ?? 'n/a'}${result.catalogTruncated ? '+' : ''} | emails=${result.emails?.length ?? 0} | ${result.elapsedMs}ms`,
        );
    };

    /**
     * Deliver a free error row exactly once (same `delivering` marker as billed rows).
     * @param {string} key
     * @param {any} result
     */
    const commitError = async (key, result) => {
        state.done[key] = 'delivering';
        await persist();
        try {
            await pushWithRetry(pushData, result, logger);
        } catch (err) {
            delete state.done[key];
            await persist();
            throw err;
        }
        state.done[key] = 'error';
        state.failed += 1;
        await persist();
    };

    /**
     * @param {string} domain
     */
    const processDomain = async (domain) => {
        const key = storeKey(domain);
        const result = await analyze(domain);

        if (control.hardStopped) {
            // Shutdown in progress: leave the store pending so a resume analyzes and bills it once
            stats.interrupted += 1;
            return;
        }

        if (result.status !== 'ok') {
            // Failed, password-protected and closed stores are NEVER charged, but written to the
            // dataset (free) so every input has a row
            await control.track(commitError(key, result));
            if (result.status === 'password_protected' || result.status === 'store_closed') {
                logger.info(`Not billed: "${domain}" is ${result.status === 'password_protected' ? 'password protected' : 'closed or unavailable'} (status=${result.status}).`);
            } else if (result.status === 'no_store_data' || result.status === 'non_store') {
                logger.info(`Not billed: "${domain}" carries no storefront data (status=${result.status}): ${result.error}`);
            } else {
                logger.warning(`Failed to analyze "${domain}": [${result.errorCode}] ${result.error}`);
            }
            return;
        }

        // Budget gate. No await may sit between this check and the reservation, and the reservation
        // is released only when charge() has taken the unit itself, so concurrent stores can never
        // overspend the budget even though the row is pushed before the charge.
        if (stats.chargeLimitReached || remainingBudget() - reserved <= 0) {
            limitReached();
            stats.skippedDueToBudget += 1;
            logger.info(`Skipped "${result.domain}" because the Pay-per-Event budget limit was reached.`);
            return;
        }
        reserved += 1;
        await control.track(commit(key, result));
    };

    await new Promise((resolve) => {
        const dispatchNext = () => {
            while (!stats.chargeLimitReached && !control.stopped && nextIndex < pending.length && inFlight < maxConcurrency) {
                const remaining = remainingBudget();
                if (remaining <= 0) {
                    limitReached();
                    break;
                }
                // Do not launch more concurrent requests than remaining chargeable budget slots
                if (inFlight >= remaining) break;

                const domain = pending[nextIndex];
                nextIndex += 1;
                inFlight += 1;

                processDomain(domain)
                    .catch((err) => {
                        // Not recorded as done: a resume retries the store (nothing was charged)
                        stats.unexpectedErrors += 1;
                        logger.error(`Unexpected error analyzing "${domain}": ${err?.message || err}`);
                    })
                    .finally(() => {
                        inFlight -= 1;
                        dispatchNext();
                    });
            }

            if (inFlight === 0 && (nextIndex >= pending.length || stats.chargeLimitReached || control.stopped)) {
                resolve();
            }
        };

        dispatchNext();
    });

    if (stats.chargeLimitReached) {
        stats.skippedDueToBudget += pending.length - nextIndex;
    }

    return {
        succeeded: state.succeeded,
        failed: state.failed,
        chargedEvents: state.charged,
        skippedDueToBudget: stats.skippedDueToBudget,
        chargeLimitReached: stats.chargeLimitReached,
        interrupted: stats.interrupted,
        unexpectedErrors: stats.unexpectedErrors,
        stopReason: control.stopReason,
    };
}

/**
 * Cumulative run summary (OUTPUT). Built from the persisted ledger, so a resurrected or migrated
 * run reports totals for the whole run, not only its last segment.
 */
export function buildRunSummary({ state, domains, stats = {}, status, startedAt, now = Date.now, platformChargedEventCount = null }) {
    const inputKeys = new Set(domains.map(storeKey));
    let processed = 0;
    let awaitingChargeConfirmation = 0;
    for (const [key, value] of Object.entries(state.done)) {
        if (!inputKeys.has(key)) continue;
        processed += 1;
        if (value === 'delivered') awaitingChargeConfirmation += 1;
    }
    return {
        actor: 'shopify-store-xray',
        vendor: 'VelaGrid Labs',
        chargeEvent: CHARGE_EVENT_NAME,
        status,
        totalInputDomains: domains.length,
        processedDomains: processed,
        remainingDomains: inputKeys.size - processed,
        succeeded: state.succeeded,
        failed: state.failed,
        chargedEvents: state.charged,
        platformChargedEventCount,
        awaitingChargeConfirmation,
        skippedDueToBudget: stats.skippedDueToBudget ?? 0,
        chargeLimitReached: stats.chargeLimitReached ?? false,
        interruptedInThisSegment: stats.interrupted ?? 0,
        unexpectedErrorsInThisSegment: stats.unexpectedErrors ?? 0,
        runSegments: state.segments,
        elapsedMs: now() - startedAt,
        updatedAt: new Date(now()).toISOString(),
        finishedAt: status === 'running' ? null : new Date(now()).toISOString(),
    };
}

/**
 * One run segment (a fresh start, a resurrect or a post-migration restart), with every platform
 * dependency injected: loads the ledger, registers shutdown handlers and the timeout guard, runs
 * the pipeline and always leaves a durable RUN_STATE and a cumulative OUTPUT behind.
 */
export async function executeRun({
    domains,
    maxConcurrency,
    isPpe,
    analyze,
    charge,
    pushData,
    getValue,
    setValue,
    on = () => {},
    getRemainingBudget = () => Infinity,
    getChargedEventCount = null,
    findDeliveredRows = null,
    runId = null,
    timeoutAt = null,
    logger = log,
    now = Date.now,
    summaryIntervalMs = 5_000,
}) {
    const startedAt = now();
    const state = normalizeState(await getValue(STATE_KEY));
    state.segments += 1;
    if (state.segments > 1) {
        logger.info(`Resuming run (segment ${state.segments}): ${Object.keys(state.done).length} stores already processed, ${state.charged} events already charged. They will not be charged again.`);
    }

    const control = createRunControl();
    const stats = {};
    let status = 'running';

    const statePersister = createSerialPersister({
        write: (snapshot) => setValue(STATE_KEY, snapshot),
        snapshot: () => state,
        logger,
        label: STATE_KEY,
    });
    const currentSummary = () => buildRunSummary({
        state,
        domains,
        stats,
        status: control.stopReason ?? status,
        startedAt,
        now,
        platformChargedEventCount: isPpe && getChargedEventCount ? getChargedEventCount() : null,
    });
    const summaryPersister = createSerialPersister({
        write: (snapshot) => setValue(SUMMARY_KEY, snapshot),
        snapshot: currentSummary,
        logger,
        label: SUMMARY_KEY,
    });

    registerShutdownHandlers({
        on,
        control,
        flushState: statePersister.flush,
        flushSummary: summaryPersister.flush,
        logger,
    });
    const cancelTimeoutGuard = scheduleTimeoutGuard({
        timeoutAt,
        control,
        logger,
        now,
        onHardStop: async () => {
            await control.drain();
            await statePersister.flushSafe();
            await summaryPersister.flushSafe();
        },
    });

    // State after every billing step; the summary at start and then at most every few seconds, so
    // even a hard kill (OOM) leaves a recent cumulative OUTPUT behind
    let lastSummaryAt = now();
    const persist = async () => {
        await statePersister.flushSafe();
        if (now() - lastSummaryAt >= summaryIntervalMs) {
            lastSummaryAt = now();
            summaryPersister.flushSafe();
        }
    };

    await statePersister.flushSafe();
    await summaryPersister.flushSafe();
    try {
        await runBilledPipeline({
            domains,
            maxConcurrency,
            isPpe,
            state,
            getRemainingBudget,
            analyze,
            charge,
            pushData,
            persist,
            findDeliveredRows,
            idempotencyKey: (key) => chargeIdempotencyKey(runId, CHARGE_EVENT_NAME, key),
            control,
            stats,
            logger,
        });
        status = 'completed';
    } catch (err) {
        status = 'failed';
        throw err;
    } finally {
        cancelTimeoutGuard();
        await statePersister.flushSafe();
        await summaryPersister.flushSafe();
    }

    return currentSummary();
}

/**
 * Find rows of the given stores among the newest dataset rows (store key -> row status). Used only
 * on resume, for the few stores (at most the concurrency) whose push was in flight when the
 * previous segment died.
 * @param {Set<string>} keys
 * @param {{ pageSize?: number, maxRows?: number }} [options]
 * @returns {Promise<Map<string, string>>}
 */
export async function findDeliveredStoreRows(keys, { pageSize = 1000, maxRows = 10_000 } = {}) {
    const dataset = await Actor.openDataset();
    const found = new Map();
    for (let offset = 0; offset < maxRows && found.size < keys.size; offset += pageSize) {
        const { items } = await dataset.getData({ desc: true, offset, limit: pageSize, fields: ['inputDomain', 'status'] });
        for (const row of items) {
            const key = storeKey(String(row?.inputDomain ?? ''));
            if (keys.has(key) && !found.has(key)) found.set(key, row.status === 'ok' ? 'ok' : 'error');
        }
        if (items.length < pageSize) break;
    }
    return found;
}

/**
 * Execute the Actor run.
 */
async function main() {
    await Actor.init();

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
    const requestedConcurrency = clampInt(input.maxConcurrency, 1, 20, 5);
    const memoryMbytes = runMemoryMbytes();
    const { effective: maxConcurrency, memoryCap, clamped } = resolveConcurrency(requestedConcurrency, memoryMbytes);
    if (clamped) {
        log.warning(
            `maxConcurrency ${requestedConcurrency} lowered to ${maxConcurrency}: ${memoryMbytes} MB of run memory fits ${memoryCap} stores in parallel. Give the run more memory to analyze more stores at once.`,
        );
    }
    const heapLimitMb = Math.round(v8.getHeapStatistics().heap_size_limit / 1048576);
    if (memoryMbytes && heapLimitMb > memoryMbytes) {
        log.warning(
            `V8 heap limit (${heapLimitMb} MB) exceeds the run memory (${memoryMbytes} MB); start the Actor with start.sh (node --max-old-space-size=${heapLimitMbytes(memoryMbytes)}) to avoid an out-of-memory kill.`,
        );
    }
    const requestTimeoutMs = clampInt(input.requestTimeoutMs, 3000, 30000, 12000);
    const maxCatalogProducts = clampInt(input.maxCatalogProducts, 50, MAX_CATALOG_PRODUCTS, DEFAULT_MAX_CATALOG_PRODUCTS);

    const chargingManager = Actor.getChargingManager();
    const pricingInfo = chargingManager.getPricingInfo();
    const isPpe = Boolean(pricingInfo?.isPayPerEvent);
    const env = Actor.getEnv();

    log.info('Starting Shopify & E-Com Store X-Ray (VelaGrid Labs)', {
        totalDomains: domains.length,
        checkCatalog,
        extractContacts,
        verifyEmailMx,
        maxConcurrency,
        requestTimeoutMs,
        maxCatalogProducts,
        memoryMbytes,
        heapLimitMb,
        payPerEventEnabled: isPpe,
    });

    const summary = await executeRun({
        domains,
        maxConcurrency,
        isPpe,
        analyze: (domain) =>
            analyzeStore(domain, { checkCatalog, extractContacts, verifyEmailMx, requestTimeoutMs, maxCatalogProducts }),
        charge: (options) => Actor.charge(options),
        pushData: (item) => Actor.pushData(item),
        // RUN_STATE is written right after every charge, not only on the SDK's periodic event
        getValue: (key) => Actor.getValue(key),
        setValue: (key, value) => Actor.setValue(key, value),
        on: (event, handler) => Actor.on(event, handler),
        getRemainingBudget: () => chargingManager.calculateMaxEventChargeCountWithinLimit(CHARGE_EVENT_NAME),
        getChargedEventCount: () => chargingManager.getChargedEventCount(CHARGE_EVENT_NAME),
        findDeliveredRows: findDeliveredStoreRows,
        runId: env.actorRunId,
        timeoutAt: env.timeoutAt,
    });

    log.info('Store X-Ray run finished', summary);

    if (summary.status === 'timeout' && summary.remainingDomains > 0) {
        await Actor.exit(
            `Stopped before the run timeout: ${summary.processedDomains}/${summary.totalInputDomains} stores processed. `
            + 'Resurrect the run or raise its timeout to continue; already billed stores are never charged again.',
        );
        return;
    }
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
