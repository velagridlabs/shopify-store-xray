import { createHash } from 'node:crypto';

/**
 * Crash-safe run-state helpers shared by the billing pipeline.
 *
 * Why this exists: the SDK's `Actor.useState()` only writes on the periodic `persistState`
 * event (every 60 s). A run that is OOM-killed, timed out or aborted between two events forgets
 * which items it already billed, so a resurrect bills them again. Here, state is written to the
 * key-value store right after every billing step, through a serial queue so concurrent workers can
 * never overwrite a newer snapshot with an older one.
 */

const silentLogger = { info() {}, warning() {}, error() {}, debug() {} };

/**
 * Serial, coalescing writer for one JSON record.
 *
 * - Writes never overlap: each one starts after the previous one settled.
 * - The snapshot is taken when a write *starts*, so a later write always contains everything an
 *   earlier one did (the state only grows) and a stale snapshot can never land last.
 * - Callers that request a flush while a write is already queued (not yet started) share that
 *   write, so N concurrent completions cost at most two writes, not N.
 * - `flush()` resolves only after a write that started after the call has completed, i.e. after
 *   every mutation made before the call is durable.
 *
 * @param {{
 *   write: (snapshot: any) => Promise<unknown>,
 *   snapshot: () => any,
 *   logger?: { warning: Function, error: Function },
 *   label?: string,
 *   attempts?: number,
 *   baseDelayMs?: number,
 * }} options
 */
export function createSerialPersister({
    write,
    snapshot,
    logger = silentLogger,
    label = 'state',
    attempts = 3,
    baseDelayMs = 250,
}) {
    /** @type {Promise<void> | null} queued write that has not started yet */
    let queued = null;
    /** @type {Promise<void>} tail of the write chain */
    let tail = Promise.resolve();
    let writes = 0;
    let failures = 0;

    const writeOnce = async () => {
        // Deep copy taken synchronously at write start: later mutations go into the next write
        const data = JSON.parse(JSON.stringify(snapshot()));
        let lastErr;
        for (let i = 1; i <= attempts; i += 1) {
            try {
                await write(data);
                writes += 1;
                return;
            } catch (err) {
                lastErr = err;
                if (i < attempts) {
                    logger.warning(`Persisting ${label} failed (attempt ${i}/${attempts}): ${err?.message || err}; retrying.`);
                    await new Promise((r) => { setTimeout(r, baseDelayMs * i); });
                }
            }
        }
        failures += 1;
        throw lastErr;
    };

    /** @returns {Promise<void>} */
    const flush = () => {
        if (queued) return queued;
        const run = tail.then(() => {
            queued = null; // mutations from now on need a new write
            return writeOnce();
        });
        queued = run;
        tail = run.catch(() => {});
        return run;
    };

    /**
     * Like `flush()` but never rejects: a failed write is logged, and the next flush retries with a
     * superset snapshot. Used on the hot path so a transient storage error never aborts billing.
     */
    const flushSafe = () => flush().catch((err) => {
        logger.error(`Could not persist ${label}: ${err?.message || err}`);
    });

    return {
        flush,
        flushSafe,
        get writes() { return writes; },
        get failures() { return failures; },
    };
}

/**
 * Deterministic per-run, per-item idempotency key for `Actor.charge()`. The platform scopes the key
 * to the run, and a resurrected run keeps its run ID, so a charge repeated after a crash is
 * deduplicated by the platform even in the tiny window before the state write lands.
 *
 * @param {string | null | undefined} runId
 * @param {string} eventName
 * @param {string} itemKey
 */
export function chargeIdempotencyKey(runId, eventName, itemKey) {
    const digest = createHash('sha256').update(itemKey).digest('hex').slice(0, 32);
    return `${runId || 'local'}-${eventName}-${digest}`;
}

/**
 * Cooperative stop switch plus a tracker for "commits" (the push + charge + persist section of an
 * item). A soft stop prevents new items from starting; a hard stop also prevents items that
 * finished analysis from entering the billing section. Commits already inside the section always
 * run to completion, and `drain()` waits for them.
 */
export function createRunControl() {
    /** @type {string | null} */
    let stopReason = null;
    let hard = false;
    /** @type {Set<Promise<unknown>>} */
    const commits = new Set();

    return {
        get stopReason() { return stopReason; },
        /** No new item may start. */
        get stopped() { return stopReason !== null; },
        /** No new item may enter the billing section either. */
        get hardStopped() { return hard; },
        /**
         * @param {string} reason
         * @param {{ hard?: boolean }} [options]
         */
        stop(reason, { hard: isHard = true } = {}) {
            stopReason ??= reason;
            if (isHard) hard = true;
        },
        /**
         * @template T
         * @param {Promise<T>} promise
         * @returns {Promise<T>}
         */
        track(promise) {
            commits.add(promise);
            const forget = () => { commits.delete(promise); };
            promise.then(forget, forget);
            return promise;
        },
        get inFlightCommits() { return commits.size; },
        /**
         * Wait (bounded) until every commit in progress has finished.
         * @param {number} timeoutMs
         */
        async drain(timeoutMs = 15_000) {
            const deadline = Date.now() + timeoutMs;
            while (commits.size > 0 && Date.now() < deadline) {
                let timer;
                const left = deadline - Date.now();
                await Promise.race([
                    Promise.allSettled([...commits]),
                    new Promise((r) => { timer = setTimeout(r, left); }),
                ]);
                clearTimeout(timer);
            }
            return commits.size === 0;
        },
    };
}

/**
 * Register graceful-shutdown handlers. On `aborting` / `migrating` the run stops taking new items,
 * lets in-progress billing commits finish, persists state and writes the run summary. The SDK's
 * own graceful shutdown (Actor.exit / Actor.reboot) waits for these async listeners to settle.
 * `persistState` (periodic, and the final one emitted by Actor.exit) persists state and summary.
 *
 * @param {{
 *   on: (event: string, handler: (data?: any) => Promise<void>) => void,
 *   control: ReturnType<typeof createRunControl>,
 *   flushState: () => Promise<void>,
 *   flushSummary: () => Promise<void>,
 *   logger?: { info: Function, warning: Function, error: Function },
 *   drainTimeoutMs?: number,
 * }} options
 */
export function registerShutdownHandlers({
    on,
    control,
    flushState,
    flushSummary,
    logger = silentLogger,
    drainTimeoutMs = 15_000,
}) {
    const persistAll = async () => {
        await flushState().catch((err) => logger.error(`State flush failed: ${err?.message || err}`));
        await flushSummary().catch((err) => logger.error(`Summary flush failed: ${err?.message || err}`));
    };

    const stopAndFlush = (reason) => async () => {
        logger.warning(`Received "${reason}" event: stopping new work, persisting progress and the run summary.`);
        control.stop(reason === 'aborting' ? 'aborted' : 'migrating');
        const drained = await control.drain(drainTimeoutMs);
        if (!drained) logger.warning('Some billing commits were still in progress at shutdown; their state is persisted as soon as each completes.');
        await persistAll();
    };

    const handlers = {
        aborting: stopAndFlush('aborting'),
        migrating: stopAndFlush('migrating'),
        persistState: persistAll,
    };
    for (const [event, handler] of Object.entries(handlers)) on(event, handler);
    return handlers;
}

/**
 * Stop gracefully before the platform's hard run timeout: first stop starting new items (soft),
 * then stop billing new items and persist everything (hard), so a timed-out run never loses
 * progress or its summary.
 *
 * @param {{
 *   timeoutAt: Date | number | null | undefined,
 *   control: ReturnType<typeof createRunControl>,
 *   onHardStop: () => Promise<void>,
 *   logger?: { warning: Function },
 *   now?: () => number,
 *   softMarginMs?: number,
 *   hardMarginMs?: number,
 * }} options
 * @returns {() => void} cancel
 */
export function scheduleTimeoutGuard({
    timeoutAt,
    control,
    onHardStop,
    logger = silentLogger,
    now = Date.now,
    softMarginMs = 30_000,
    hardMarginMs = 10_000,
}) {
    if (timeoutAt === null || timeoutAt === undefined) return () => {};
    const deadline = timeoutAt instanceof Date ? timeoutAt.getTime() : Number(timeoutAt);
    if (!Number.isFinite(deadline)) return () => {};
    const total = Math.max(0, deadline - now());
    // Short runs keep most of their budget: never reserve more than 15% / 5% of the remaining time
    const soft = Math.min(softMarginMs, total * 0.15);
    const hard = Math.min(hardMarginMs, total * 0.05);

    const softTimer = setTimeout(() => {
        logger.warning('Run timeout is near: no new items will be started; finishing the ones in progress.');
        control.stop('timeout', { hard: false });
    }, Math.max(0, total - soft));
    const hardTimer = setTimeout(() => {
        control.stop('timeout', { hard: true });
        onHardStop().catch(() => {});
    }, Math.max(0, total - hard));
    softTimer.unref?.();
    hardTimer.unref?.();
    return () => {
        clearTimeout(softTimer);
        clearTimeout(hardTimer);
    };
}
