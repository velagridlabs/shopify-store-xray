import { describe, it } from 'node:test';
import assert from 'node:assert/strict';

import {
    CHARGE_EVENT_NAME,
    STATE_KEY,
    SUMMARY_KEY,
    executeRun,
    storeKey,
} from '../src/main.js';
import {
    chargeIdempotencyKey,
    createRunControl,
    createSerialPersister,
    registerShutdownHandlers,
    scheduleTimeoutGuard,
} from '../src/run_state.js';

/**
 * Kill + resurrect regression suite for the 2026-12-09 field benchmark: crashed runs had no
 * RUN_STATE (it was only written on the periodic persistState event), so a resurrect billed
 * 14 of 21 stores twice. Every scenario below runs WITHOUT ever firing `persistState`.
 *
 * The fake platform mirrors what matters on Apify:
 * - the key-value store and dataset survive a kill; a dead process writes nothing more;
 * - a charge is registered by the platform before the client sees the response, and the platform
 *   deduplicates charges by idempotency key within a run (a resurrect keeps the run ID).
 */

const quiet = { info() {}, warning() {}, error() {}, debug() {} };
const RUN_ID = 'Rz9TestRun0000001';
const clone = (v) => (v === undefined ? undefined : JSON.parse(JSON.stringify(v)));
const hang = () => new Promise(() => {});
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

/** Deterministic latency source (mulberry32). */
function seeded(seed) {
    let a = seed >>> 0;
    return (max = 4) => {
        a = (a + 0x6d2b79f5) >>> 0;
        let t = a;
        t = Math.imul(t ^ (t >>> 15), t | 1);
        t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
        return Math.floor((((t ^ (t >>> 14)) >>> 0) / 4294967296) * (max + 1));
    };
}

function createPlatform() {
    return {
        kv: new Map(),
        dataset: [],
        /** idempotencyKey -> count actually billed by the platform */
        ledger: new Map(),
        /** every charge request that reached the platform (including deduplicated repeats) */
        chargeRequests: [],
        stateWrites: [],
    };
}

const domainsOf = (n) => Array.from({ length: n }, (_, i) => `store${i}.example`);
const keyOf = (domain) => chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, storeKey(domain));

/**
 * Start one run segment (one container) against a shared platform.
 */
function startSegment(platform, {
    domains,
    failing = new Set(),
    maxConcurrency = 4,
    budget = Infinity,
    seed = 1,
    hooks = {},
    timeoutAt = null,
    analyzeMs = null,
    summaryIntervalMs = 5_000,
}) {
    const latency = seeded(seed);
    const handlers = new Map();
    let killResolve;
    const proc = {
        dead: false,
        killed: new Promise((r) => { killResolve = r; }),
        kill() {
            if (!proc.dead) {
                proc.dead = true;
                killResolve();
            }
        },
        activeStateWrites: 0,
        maxConcurrentStateWrites: 0,
        persistStateEvents: 0,
        async emit(event) {
            if (event === 'persistState') proc.persistStateEvents += 1;
            await Promise.all((handlers.get(event) ?? []).map((h) => h({})));
        },
    };
    // Simulated I/O: once the process is dead, nothing completes and nothing lands
    const io = async (ms) => {
        if (proc.dead) return hang();
        await sleep(ms);
        if (proc.dead) return hang();
        return undefined;
    };
    // The SDK counts charges locally (reserved synchronously); a resurrect reloads the platform total
    let localCharged = [...platform.ledger.values()].reduce((a, b) => a + b, 0);

    const done = executeRun({
        domains,
        maxConcurrency,
        isPpe: true,
        runId: RUN_ID,
        timeoutAt,
        summaryIntervalMs,
        logger: quiet,
        analyze: async (domain) => {
            await io(analyzeMs ?? latency(6));
            return failing.has(domain)
                ? { inputDomain: domain, domain: storeKey(domain), status: 'error', errorCode: 'HTTP_404', error: 'not a store' }
                : { inputDomain: domain, domain: storeKey(domain), status: 'ok', emails: [] };
        },
        charge: async ({ eventName, count = 1, idempotencyKey }) => {
            if (proc.dead) return hang();
            assert.equal(eventName, CHARGE_EVENT_NAME);
            localCharged += count; // synchronous, like ChargingManager's critical section
            await io(latency());
            platform.chargeRequests.push(idempotencyKey);
            if (!platform.ledger.has(idempotencyKey)) platform.ledger.set(idempotencyKey, count);
            hooks.afterPlatformCharge?.(idempotencyKey, proc);
            await io(latency()); // response travelling back to the client
            return { chargedCount: count, eventChargeLimitReached: budget - localCharged <= 0 };
        },
        pushData: async (row) => {
            await io(latency());
            platform.dataset.push(clone(row));
            hooks.afterPush?.(row, proc);
            await io(0);
        },
        getValue: async (key) => {
            await io(0);
            return clone(platform.kv.get(key)) ?? null;
        },
        setValue: async (key, value) => {
            if (proc.dead) return hang();
            if (key === STATE_KEY) {
                proc.activeStateWrites += 1;
                proc.maxConcurrentStateWrites = Math.max(proc.maxConcurrentStateWrites, proc.activeStateWrites);
            }
            await io(latency());
            platform.kv.set(key, clone(value));
            if (key === STATE_KEY) {
                proc.activeStateWrites -= 1;
                platform.stateWrites.push(clone(value));
            }
            hooks.afterSetValue?.(key, value, proc);
            return undefined;
        },
        findDeliveredRows: async (keys) => {
            await io(0);
            const found = new Map();
            for (const row of [...platform.dataset].reverse()) {
                const key = storeKey(row.inputDomain);
                if (keys.has(key) && !found.has(key)) found.set(key, row.status === 'ok' ? 'ok' : 'error');
            }
            return found;
        },
        on: (event, handler) => {
            handlers.set(event, [...(handlers.get(event) ?? []), handler]);
        },
        getRemainingBudget: () => budget - localCharged,
        getChargedEventCount: () => localCharged,
    });
    return { proc, done };
}

/** The invariants the benchmark broke: exactly-once billing and delivery across segments. */
function assertExactlyOnce(platform, domains, failing) {
    const okDomains = domains.filter((d) => !failing.has(d));
    // 0 duplicate charges: every billed idempotency key belongs to a distinct ok store, billed once
    assert.equal(platform.ledger.size, okDomains.length, 'one billed event per ok store');
    for (const d of okDomains) assert.equal(platform.ledger.get(keyOf(d)), 1, `billed exactly once: ${d}`);
    for (const d of failing) assert.equal(platform.ledger.has(keyOf(d)), false, `never billed: ${d}`);
    // 0 duplicate dataset rows
    const rowsPerStore = new Map();
    for (const row of platform.dataset) {
        const key = storeKey(row.inputDomain);
        rowsPerStore.set(key, (rowsPerStore.get(key) ?? 0) + 1);
    }
    for (const d of domains) assert.equal(rowsPerStore.get(storeKey(d)), 1, `exactly one row: ${d}`);
    assert.equal(platform.dataset.length, domains.length);
    // charged === unique ok rows
    const okRows = new Set(platform.dataset.filter((r) => r.status === 'ok').map((r) => storeKey(r.inputDomain)));
    assert.equal(okRows.size, platform.ledger.size);
}

function assertCumulativeSummary(platform, domains, failing, { segments }) {
    const summary = platform.kv.get(SUMMARY_KEY);
    const state = platform.kv.get(STATE_KEY);
    const okCount = domains.length - failing.size;
    assert.equal(summary.status, 'completed');
    assert.equal(summary.totalInputDomains, domains.length);
    assert.equal(summary.processedDomains, domains.length);
    assert.equal(summary.remainingDomains, 0);
    assert.equal(summary.succeeded, okCount, 'cumulative ok across segments');
    assert.equal(summary.failed, failing.size, 'cumulative failed across segments');
    assert.equal(summary.chargedEvents, okCount, 'cumulative charged across segments, not only the last one');
    assert.equal(summary.awaitingChargeConfirmation, 0);
    assert.equal(summary.runSegments, segments);
    assert.equal(state.charged, okCount);
    assert.equal(Object.values(state.done).filter((v) => v === 'ok').length, okCount);
}

describe('Kill + resurrect: RUN_STATE is persisted right after every charge (no persistState needed)', { timeout: 30_000 }, () => {
    const domains = domainsOf(24);
    const failing = new Set(['store3.example', 'store10.example', 'store17.example']);

    it('crash right after the 7th charge is registered (client never sees the response)', async () => {
        const platform = createPlatform();
        const seg1 = startSegment(platform, {
            domains,
            failing,
            seed: 7,
            hooks: {
                afterPlatformCharge: (_key, proc) => {
                    if (platform.ledger.size === 7) proc.kill();
                },
            },
        });
        await seg1.proc.killed;
        assert.equal(seg1.proc.persistStateEvents, 0, 'no periodic persistState event fired');

        // Every charge the platform registered is already in the durable RUN_STATE
        const persisted = platform.kv.get(STATE_KEY);
        for (const d of domains) {
            if (!platform.ledger.has(keyOf(d))) continue;
            assert.ok(['ok', 'delivered', 'delivering'].includes(persisted.done[storeKey(d)]), `charged store persisted: ${d}`);
        }
        const billedBeforeCrash = platform.ledger.size;
        const requestsBeforeCrash = platform.chargeRequests.length;
        const okInState = Object.entries(persisted.done).filter(([, v]) => v === 'ok').map(([k]) => k);

        // Resurrect with the same storage and the full input list
        const seg2 = startSegment(platform, { domains, failing, seed: 8 });
        await seg2.done;

        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 2 });
        // Stores persisted as `ok` were never even re-requested
        const seg2Requests = platform.chargeRequests.slice(requestsBeforeCrash);
        for (const k of okInState) {
            const idem = chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, k);
            assert.equal(seg2Requests.includes(idem), false, `no repeat charge request for ${k}`);
        }
        assert.ok(billedBeforeCrash >= 7);
    });

    it('a hard kill still leaves a recent cumulative OUTPUT (written at start and periodically)', async () => {
        const platform = createPlatform();
        const seg1 = startSegment(platform, {
            domains,
            failing,
            seed: 9,
            summaryIntervalMs: 0,
            hooks: {
                afterPlatformCharge: (_key, proc) => {
                    if (platform.ledger.size === 6) proc.kill();
                },
            },
        });
        await seg1.proc.killed;
        const output = platform.kv.get(SUMMARY_KEY);
        assert.equal(output.status, 'running');
        assert.ok(output.chargedEvents >= 1 && output.chargedEvents <= 6);
        assert.equal(seg1.proc.persistStateEvents, 0);
    });

    it('crash right after the RUN_STATE write that follows the 5th charge', async () => {
        const platform = createPlatform();
        const seg1 = startSegment(platform, {
            domains,
            failing,
            seed: 3,
            hooks: {
                afterSetValue: (key, value, proc) => {
                    if (key === STATE_KEY && value.charged >= 5) proc.kill();
                },
            },
        });
        await seg1.proc.killed;
        const persisted = platform.kv.get(STATE_KEY);
        assert.ok(persisted.charged >= 5);
        // The ledger never claims more than the platform billed, and nothing billed is missing
        for (const [k, v] of Object.entries(persisted.done)) {
            if (v === 'ok') assert.ok(platform.ledger.has(chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, k)));
        }
        const requestsBeforeCrash = platform.chargeRequests.length;

        const seg2 = startSegment(platform, { domains, failing, seed: 4 });
        await seg2.done;
        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 2 });
        // Only stores without a persisted `ok` were charged in segment 2
        const seg2Requests = new Set(platform.chargeRequests.slice(requestsBeforeCrash));
        for (const [k, v] of Object.entries(persisted.done)) {
            if (v === 'ok') assert.equal(seg2Requests.has(chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, k)), false);
        }
    });

    it('crash after a row landed but before its charge: settled once, never pushed twice', async () => {
        const platform = createPlatform();
        let okRowsPushed = 0;
        const seg1 = startSegment(platform, {
            domains,
            failing,
            maxConcurrency: 1,
            seed: 5,
            hooks: {
                afterPush: (row, proc) => {
                    if (row.status === 'ok' && ++okRowsPushed === 4) proc.kill();
                },
            },
        });
        await seg1.proc.killed;
        assert.equal(platform.ledger.size, 3, 'the 4th row was delivered but not yet charged');
        assert.equal(platform.kv.get(STATE_KEY).done[storeKey(platform.dataset.at(-1).inputDomain)], 'delivering');

        const seg2 = startSegment(platform, { domains, failing, seed: 6 });
        await seg2.done;
        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 2 });
    });

    it('survives three consecutive crashes at different points', async () => {
        const platform = createPlatform();
        const killAt = [4, 9, 15];
        for (let i = 0; i < killAt.length; i += 1) {
            const seg = startSegment(platform, {
                domains,
                failing,
                seed: 20 + i,
                hooks: {
                    afterPlatformCharge: (_key, proc) => {
                        if (platform.ledger.size >= killAt[i]) proc.kill();
                    },
                },
            });
            await seg.proc.killed;
        }
        const last = startSegment(platform, { domains, failing, seed: 99 });
        await last.done;
        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 4 });
    });
});

describe('Abort + resurrect: the aborting event stops work, persists RUN_STATE and writes OUTPUT', { timeout: 30_000 }, () => {
    const domains = domainsOf(20);
    const failing = new Set(['store2.example', 'store11.example']);

    it('writes a cumulative OUTPUT on aborting and resumes with 0 duplicate charges or rows', async () => {
        const platform = createPlatform();
        let abortSent = null;
        const seg1 = startSegment(platform, {
            domains,
            failing,
            seed: 11,
            hooks: {
                afterPlatformCharge: (_key, proc) => {
                    if (platform.ledger.size === 6 && !abortSent) abortSent = proc.emit('aborting');
                },
            },
        });
        // Graceful shutdown: the handler drains billing commits, then persists state and summary
        await seg1.done;
        await abortSent;
        assert.equal(seg1.proc.persistStateEvents, 0);

        const state = platform.kv.get(STATE_KEY);
        const output = platform.kv.get(SUMMARY_KEY);
        assert.equal(output.status, 'aborted');
        assert.ok(output.finishedAt);
        // Every billed store is in RUN_STATE and the summary matches the platform exactly
        for (const d of domains) {
            if (platform.ledger.has(keyOf(d))) assert.equal(state.done[storeKey(d)], 'ok', d);
        }
        assert.equal(output.chargedEvents, platform.ledger.size);
        assert.equal(output.platformChargedEventCount, platform.ledger.size);
        assert.equal(state.charged, platform.ledger.size);
        assert.ok(output.remainingDomains > 0, 'abort stopped new work');
        const billedAtAbort = platform.ledger.size;

        // Nothing is billed after the abort completes, even if the container lingers
        await sleep(30);
        assert.equal(platform.ledger.size, billedAtAbort);
        seg1.proc.kill();

        const seg2 = startSegment(platform, { domains, failing, seed: 12 });
        await seg2.done;
        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 2 });
        assert.equal(platform.kv.get(SUMMARY_KEY).platformChargedEventCount, domains.length - failing.size);
    });

    it('migrating stops work and persists state; persistState writes state and a running summary', async () => {
        const platform = createPlatform();
        let migrateSent = null;
        let persistSent = null;
        let onPersisted;
        const persisted = new Promise((r) => { onPersisted = r; });
        const seg1 = startSegment(platform, {
            domains,
            failing,
            seed: 13,
            hooks: {
                afterPlatformCharge: (_key, proc) => {
                    if (platform.ledger.size === 3 && !persistSent) persistSent = proc.emit('persistState').then(onPersisted);
                    if (platform.ledger.size === 8 && !migrateSent) migrateSent = proc.emit('migrating');
                },
            },
        });
        await persisted;
        assert.equal(platform.kv.get(SUMMARY_KEY).status, 'running');
        // Every store the platform had billed when persistState fired is in the durable state
        const snapshot = platform.kv.get(STATE_KEY);
        for (const d of domains) {
            if (platform.ledger.has(keyOf(d))) assert.ok(['ok', 'delivering', 'delivered'].includes(snapshot.done[storeKey(d)]), d);
        }
        await seg1.done;
        await migrateSent;
        assert.equal(platform.kv.get(SUMMARY_KEY).status, 'migrating');
        seg1.proc.kill();

        const seg2 = startSegment(platform, { domains, failing, seed: 14 });
        await seg2.done;
        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 2 });
    });
});

describe('Timeout: stops before the platform kill and leaves state + OUTPUT behind', { timeout: 30_000 }, () => {
    it('stops near timeoutAt, writes a timeout OUTPUT, and a resurrect finishes without double billing', async () => {
        const domains = domainsOf(40);
        const failing = new Set(['store5.example']);
        const platform = createPlatform();
        const seg1 = startSegment(platform, {
            domains,
            failing,
            maxConcurrency: 2,
            analyzeMs: 15,
            timeoutAt: Date.now() + 250,
            seed: 31,
        });
        const summary = await seg1.done;
        assert.equal(summary.status, 'timeout');
        assert.ok(summary.remainingDomains > 0);
        const output = platform.kv.get(SUMMARY_KEY);
        assert.equal(output.status, 'timeout');
        assert.equal(output.chargedEvents, platform.ledger.size);
        seg1.proc.kill();

        const seg2 = startSegment(platform, { domains, failing, seed: 32 });
        await seg2.done;
        assertExactlyOnce(platform, domains, failing);
        assertCumulativeSummary(platform, domains, failing, { segments: 2 });
    });
});

describe('Concurrent completions never lose a charged key to a stale snapshot', { timeout: 30_000 }, () => {
    it('serial persister: no overlapping writes, every write is a superset, the last one has every key', async () => {
        const state = { done: {} };
        const writes = [];
        let active = 0;
        let maxActive = 0;
        const latency = seeded(42);
        const persister = createSerialPersister({
            snapshot: () => state,
            write: async (snapshot) => {
                active += 1;
                maxActive = Math.max(maxActive, active);
                await sleep(latency(5));
                writes.push(snapshot);
                active -= 1;
            },
        });
        // 200 workers complete concurrently, each mutating then awaiting its own durable flush
        await Promise.all(Array.from({ length: 200 }, async (_, i) => {
            await sleep(latency(8));
            state.done[`k${i}`] = 'ok';
            await persister.flush();
            // Durable: some completed write already contains this key
            assert.ok(writes.some((w) => w.done[`k${i}`] === 'ok'), `k${i} durable after its flush`);
        }));
        assert.equal(maxActive, 1, 'writes never overlap');
        for (let i = 1; i < writes.length; i += 1) {
            for (const k of Object.keys(writes[i - 1].done)) assert.ok(k in writes[i].done, 'monotonic snapshots');
        }
        assert.equal(Object.keys(writes.at(-1).done).length, 200);
        assert.ok(writes.length < 200, `coalesced (${writes.length} writes for 200 completions)`);
    });

    it('high-concurrency pipeline: RUN_STATE writes are serialized and the final state has every charged key', async () => {
        const domains = domainsOf(60);
        const platform = createPlatform();
        const seg = startSegment(platform, { domains, maxConcurrency: 20, seed: 77 });
        await seg.done;
        assert.equal(seg.proc.maxConcurrentStateWrites, 1);
        const finalState = platform.kv.get(STATE_KEY);
        assert.equal(Object.values(finalState.done).filter((v) => v === 'ok').length, 60);
        // Every intermediate snapshot is a superset of the previous one: no key ever disappears
        for (let i = 1; i < platform.stateWrites.length; i += 1) {
            for (const [k, v] of Object.entries(platform.stateWrites[i - 1].done)) {
                if (v === 'ok') assert.equal(platform.stateWrites[i].done[k], 'ok');
            }
        }
        assertExactlyOnce(platform, domains, new Set());
    });

    it('a failed state write is retried and never rejects the billing path', async () => {
        let calls = 0;
        const persisted = [];
        const persister = createSerialPersister({
            snapshot: () => ({ n: calls }),
            write: async (s) => {
                calls += 1;
                if (calls === 1) throw new Error('kv 503');
                persisted.push(s);
            },
            baseDelayMs: 1,
        });
        await persister.flushSafe();
        assert.equal(persisted.length, 1);
        const failing = createSerialPersister({ snapshot: () => ({}), write: async () => { throw new Error('down'); }, baseDelayMs: 1, logger: quiet });
        await failing.flushSafe(); // resolves
        await assert.rejects(failing.flush());
    });
});

describe('Shutdown helpers', { timeout: 30_000 }, () => {
    it('registers aborting, migrating and persistState handlers', async () => {
        const registered = {};
        const control = createRunControl();
        let stateFlushes = 0;
        let summaryFlushes = 0;
        registerShutdownHandlers({
            on: (event, handler) => { registered[event] = handler; },
            control,
            flushState: async () => { stateFlushes += 1; },
            flushSummary: async () => { summaryFlushes += 1; },
        });
        assert.deepEqual(Object.keys(registered).sort(), ['aborting', 'migrating', 'persistState']);
        await registered.persistState();
        assert.equal(control.stopped, false);
        assert.deepEqual([stateFlushes, summaryFlushes], [1, 1]);
        await registered.aborting();
        assert.equal(control.stopReason, 'aborted');
        assert.equal(control.hardStopped, true);
        assert.deepEqual([stateFlushes, summaryFlushes], [2, 2]);
    });

    it('drain waits for in-progress billing commits before flushing', async () => {
        const control = createRunControl();
        const order = [];
        control.track(sleep(20).then(() => order.push('commit')));
        const registered = {};
        registerShutdownHandlers({
            on: (event, handler) => { registered[event] = handler; },
            control,
            flushState: async () => { order.push('flush'); },
            flushSummary: async () => {},
        });
        await registered.aborting();
        assert.deepEqual(order, ['commit', 'flush']);
    });

    it('timeout guard: soft stop, then hard stop with a flush; no guard without timeoutAt', async () => {
        const control = createRunControl();
        let flushed = 0;
        scheduleTimeoutGuard({ timeoutAt: new Date(Date.now() + 200), control, onHardStop: async () => { flushed += 1; } });
        await sleep(185);
        assert.equal(control.stopReason, 'timeout');
        await sleep(30);
        assert.equal(control.hardStopped, true);
        assert.equal(flushed, 1);

        const idle = createRunControl();
        const cancel = scheduleTimeoutGuard({ timeoutAt: null, control: idle, onHardStop: async () => {} });
        cancel();
        assert.equal(idle.stopped, false);
    });

    it('idempotency keys are deterministic per run and per store', () => {
        const a = chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, 'shop.example');
        assert.equal(a, chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, 'shop.example'));
        assert.notEqual(a, chargeIdempotencyKey(RUN_ID, CHARGE_EVENT_NAME, 'other.example'));
        assert.notEqual(a, chargeIdempotencyKey('AnotherRun', CHARGE_EVENT_NAME, 'shop.example'));
        assert.ok(a.startsWith(`${RUN_ID}-${CHARGE_EVENT_NAME}-`));
    });
});
