FROM apify/actor-node:22

# Copy dependency manifests first for optimal Docker layer caching
COPY --chown=myuser:myuser package*.json ./

# Install production dependencies only
RUN npm --quiet set progress=false \
    && npm ci --omit=dev --omit=optional \
    && echo "Installed NPM packages:" \
    && (npm list --omit=dev --all || true) \
    && echo "Node.js version:" \
    && node --version

# Copy Actor source code and configuration
COPY --chown=myuser:myuser . ./

# The base image creates "myuser" but still defaults to root, so drop privileges explicitly
# (after "npm ci", which must replace the root-owned node_modules shipped in the base image)
USER myuser

# start.sh caps the V8 heap to the run memory (the base image's NODE_OPTIONS sets a 30 GB heap)
CMD ["sh", "start.sh"]
