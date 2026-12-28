FROM node:22-bookworm-slim

ENV DEBIAN_FRONTEND=noninteractive \
    HOME=/home/coder \
    XDG_CONFIG_HOME=/data/opencode-config \
    XDG_DATA_HOME=/data/opencode-data \
    XDG_STATE_HOME=/data/opencode-state \
    XDG_CACHE_HOME=/data/opencode-cache

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash ca-certificates curl git python3 python3-venv python3-pip \
      build-essential jq ripgrep fd-find unzip zip gosu sudo \
    && rm -rf /var/lib/apt/lists/*

# Install OpenCode CLI globally so both root and the coder user can run it.
RUN npm install --global @opencode/cli

# Render's Docker SSH support needs a usable shell and ~/.ssh with strict permissions.
RUN useradd --create-home --shell /bin/bash --uid 10001 coder \
    && mkdir -p /root/.ssh /home/coder/.ssh /data /usr/local/lib/subzero \
    && chmod 0700 /root/.ssh /home/coder/.ssh \
    && chown -R coder:coder /home/coder \
    && usermod --unlock root

COPY server.js proxy.js /usr/local/lib/subzero/
COPY start.sh /usr/local/bin/start-workstation
RUN chmod 0755 /usr/local/bin/start-workstation

EXPOSE 10000
CMD ["/usr/local/bin/start-workstation"]
