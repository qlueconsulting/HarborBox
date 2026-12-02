FROM caddy:2 AS caddy-bin
FROM ghcr.io/astral-sh/uv:latest AS uv-bin

FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/opt/harborbox

RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    supervisor \
    python3 \
    python3-pip \
    python3-venv \
    python3-dev \
    git \
    curl \
    wget \
    ca-certificates \
    gnupg \
    openssl \
    sqlite3 \
    rsync \
    unzip \
    zip \
    nano \
    vim-tiny \
    htop \
    tmux \
    build-essential \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Node.js 22 LTS + pnpm
RUN mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && npm install -g pnpm \
    && npm cache clean --force \
    && rm -rf /var/lib/apt/lists/*

# Install Caddy and uv binaries
COPY --from=caddy-bin /usr/bin/caddy /usr/bin/caddy
COPY --from=uv-bin /uv /usr/local/bin/uv
COPY --from=uv-bin /uvx /usr/local/bin/uvx

# Install HarborBox panel in an isolated virtualenv
WORKDIR /opt/harborbox
COPY panel/requirements.txt /opt/harborbox/requirements.txt
RUN python3 -m venv /opt/harborbox/.venv \
    && /opt/harborbox/.venv/bin/pip install --no-cache-dir --upgrade pip \
    && /opt/harborbox/.venv/bin/pip install --no-cache-dir -r /opt/harborbox/requirements.txt

COPY panel/harborbox /opt/harborbox/harborbox

# Install system configs and scripts
COPY config/sshd_config /etc/ssh/sshd_config
COPY config/supervisord.conf /etc/supervisor/supervisord.conf
COPY config/profile-harborbox.sh /etc/profile.d/harborbox.sh
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY scripts/harborbox-launch.py /usr/local/bin/harborbox-launch
COPY scripts/site-cli.py /usr/local/bin/site

RUN sed -i 's/\r$//' \
      /etc/ssh/sshd_config \
      /etc/supervisor/supervisord.conf \
      /etc/profile.d/harborbox.sh \
      /usr/local/bin/entrypoint.sh \
      /usr/local/bin/harborbox-launch \
      /usr/local/bin/site \
    && chmod 0755 \
      /etc/profile.d/harborbox.sh \
      /usr/local/bin/entrypoint.sh \
      /usr/local/bin/harborbox-launch \
      /usr/local/bin/site \
    && mkdir -p /run/sshd /data /home

EXPOSE 8000 22
VOLUME ["/data", "/home"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
