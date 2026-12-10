#!/bin/sh
# Start the Actor with a V8 heap sized to the run memory.
#
# The apify/actor-node base image exports NODE_OPTIONS=--max_old_space_size=30000, so V8 assumes
# a 30 GB heap inside a 512-2048 MB container, collects garbage lazily and the platform kills the
# run for exceeding its memory. The command-line flag below overrides that value. The share
# (60% of the run memory, at least 128 MB) is mirrored by heapLimitMbytes() in src/memory.js.
#
# node runs via exec (no npm wrapper), so a fatal error is printed instead of being silenced.
MEM="${ACTOR_MEMORY_MBYTES:-${APIFY_MEMORY_MBYTES:-}}"
case "$MEM" in
    '' | *[!0-9]*) exec node src/main.js ;;
esac
if [ "$MEM" -le 0 ]; then
    exec node src/main.js
fi
HEAP=$((MEM * 60 / 100))
if [ "$HEAP" -lt 128 ]; then
    HEAP=128
fi
exec node --max-old-space-size="$HEAP" src/main.js
