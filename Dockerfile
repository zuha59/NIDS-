# ========================================================
# STAGE 1: BUILD ENVIRONMENT
# ========================================================
FROM node:20-alpine AS builder

# Set the working directory
WORKDIR /usr/src/app

# Install dependencies required for compiling native modules (like sqlite3)
# apk add is used for building tools; these are discarded in the final stage
RUN apk add --no-cache python3 make g++

# Copy package descriptors
COPY package*.json ./

# Install all dependencies (including devDependencies)
RUN npm ci

# Copy application source files
COPY . .

# ========================================================
# STAGE 2: PRODUCTION ENVIRONMENT
# ========================================================
FROM node:20-alpine

# Set node environment to production
ENV NODE_ENV=production

# Set directory
WORKDIR /usr/src/app

# Copy production package descriptors
COPY package*.json ./

# Install only production dependencies (excluding devDependencies)
# Clean npm cache immediately to reduce image size
RUN npm ci --only=production && npm cache clean --force

# Copy database & server logic from the builder stage
COPY --from=builder /usr/src/app/db.js ./db.js
COPY --from=builder /usr/src/app/app.js ./app.js
COPY --from=builder /usr/src/app/public ./public

# Ensure the logs directory or log files are writable by the non-privileged user
RUN touch security_audit.log && chown node:node security_audit.log

# Switch to the non-root user 'node' provided by the official alpine image
USER node

# Expose application port
EXPOSE 3000

# Run the node app
CMD ["node", "app.js"]
