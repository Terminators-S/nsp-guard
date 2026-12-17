FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
ENV PYTHONUNBUFFERED=1

# Install system dependencies, ClamAV, YARA, and utilities
RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-dev \
    clamav clamav-daemon clamav-freshclam \
    yara libyara-dev \
    supervisor p7zip-full unrar-free \
    curl ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

# Configure ClamAV socket and directory permissions
RUN mkdir -p /run/clamav /var/log/clamav /var/lib/clamav /tmp/quarantine \
    && chown -R clamav:clamav /run/clamav /var/log/clamav /var/lib/clamav /tmp/quarantine \
    && chmod 777 /tmp/quarantine

# Ensure local socket is configured in clamd.conf
RUN sed -i 's/^LocalSocket .*/LocalSocket \/run\/clamav\/clamd.ctl/' /etc/clamav/clamd.conf || echo "LocalSocket /run/clamav/clamd.ctl" >> /etc/clamav/clamd.conf \
    && echo "LocalSocketMode 666" >> /etc/clamav/clamd.conf \
    && echo "FixStaleSocket true" >> /etc/clamav/clamd.conf

# Fetch initial ClamAV virus signatures
RUN freshclam --quiet || true

WORKDIR /app

# Install Python requirements
COPY requirements.txt /app/
RUN pip3 install --no-cache-dir -r requirements.txt

# Copy application source code and YARA rules
COPY . /app/

# Hugging Face Spaces standard web port
EXPOSE 7860

CMD ["/usr/bin/supervisord", "-c", "/app/supervisord.conf"]
