/**
 * Memory sizing for a run. Two things keep a run inside its Apify memory limit:
 *
 * 1. The V8 heap is capped to a share of the run memory (see `start.sh`). The `apify/actor-node`
 *    base image sets `NODE_OPTIONS=--max_old_space_size=30000`, so without the cap V8 believes it
 *    has a 30 GB heap, collects garbage lazily, and the platform kills the container (512 MB runs
 *    died about 11 s in, with no error in the log).
 * 2. The number of stores in flight is capped by the memory each one may need at worst.
 */

/** Resident memory of Node, the Apify SDK, cheerio and the signature tables, with headroom. */
export const BASELINE_MEMORY_MB = 192;
/**
 * Worst-case memory per store in flight. The homepage (8 MB cap) is downloaded and reduced to
 * plain fields before any other request of the store starts; after it, up to 3 contact pages
 * (4 MB caps) as strings and download buffers, one 4 MB `/products.json` page at a time and its
 * parsed objects, three 3 MB child sitemaps, plus garbage awaiting collection. DOMs are built and
 * dropped synchronously and their input is capped (MAX_DOM_HTML_CHARS), so at most one exists per
 * process at a time. Measured with `npm run stress` (real socket + gunzip path, 30 stores, 5 in
 * flight, 1,000-product catalogs): peak RSS 330-335 MiB with 0.6-1.9 MB homepages (the same as
 * before the cap was raised) and 382-390 MiB when every homepage is 5.6 MB.
 */
export const PER_STORE_MEMORY_MB = 64;
export const MAX_CONCURRENCY = 20;
/** Share of the run memory given to the V8 old space; the rest covers young space, code and buffers. */
export const HEAP_SHARE = 0.6;
export const MIN_HEAP_MB = 128;

/**
 * Parse the run memory in MB from the platform environment (null when unknown, e.g. locally).
 * @param {NodeJS.ProcessEnv} [env]
 * @returns {number | null}
 */
export function runMemoryMbytes(env = process.env) {
    for (const key of ['ACTOR_MEMORY_MBYTES', 'APIFY_MEMORY_MBYTES']) {
        const value = Number(env[key]);
        if (Number.isFinite(value) && value > 0) return Math.trunc(value);
    }
    return null;
}

/**
 * Highest concurrency that fits the run memory at the worst-case per-store footprint.
 * @param {number | null | undefined} memoryMbytes
 * @returns {number} MAX_CONCURRENCY when the memory is unknown
 */
export function memorySafeConcurrency(memoryMbytes) {
    if (!Number.isFinite(memoryMbytes) || memoryMbytes <= 0) return MAX_CONCURRENCY;
    const fit = Math.floor((memoryMbytes - BASELINE_MEMORY_MB) / PER_STORE_MEMORY_MB);
    return Math.max(1, Math.min(MAX_CONCURRENCY, fit));
}

/**
 * The concurrency a run actually uses: the requested value, lowered to what the memory allows.
 * @param {number} requested
 * @param {number | null | undefined} memoryMbytes
 * @returns {{ effective: number, memoryCap: number, clamped: boolean }}
 */
export function resolveConcurrency(requested, memoryMbytes) {
    const memoryCap = memorySafeConcurrency(memoryMbytes);
    const effective = Math.max(1, Math.min(requested, memoryCap));
    return { effective, memoryCap, clamped: effective < requested };
}

/**
 * V8 old-space limit for a run of the given memory (mirrored by `start.sh`).
 * @param {number} memoryMbytes
 * @returns {number}
 */
export function heapLimitMbytes(memoryMbytes) {
    return Math.max(MIN_HEAP_MB, Math.floor(memoryMbytes * HEAP_SHARE));
}
