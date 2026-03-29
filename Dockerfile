# ════════════════════════════════════════════════════════
# GetNexova v4.0.0 OMEGA — Main Container
# ════════════════════════════════════════════════════════
FROM python:3.12-slim

LABEL maintainer="GetNexova Team"
LABEL version="4.0.0"
LABEL description="GetNexova Bug Bounty Automation Platform"

# System dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    wget \
    git \
    jq \
    unzip \
    ca-certificates \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Install Go for ProjectDiscovery tools
ENV GOPATH=/root/go
ENV PATH=$GOPATH/bin:/usr/local/go/bin:$PATH
RUN wget -q https://go.dev/dl/go1.22.4.linux-amd64.tar.gz \
    && tar -C /usr/local -xzf go1.22.4.linux-amd64.tar.gz \
    && rm go1.22.4.linux-amd64.tar.gz

# Set Go proxy
ENV GOPROXY=https://proxy.golang.org,direct
ENV GO111MODULE=on

# ---------- Install tools ----------
# gitleaks: pre-compiled binary (reliable)
RUN curl -sL https://github.com/gitleaks/gitleaks/releases/download/v8.18.2/gitleaks_8.18.2_linux_x64.tar.gz | tar xz && \
    mv gitleaks /usr/local/bin/ && \
    chmod +x /usr/local/bin/gitleaks

# subfinder
RUN go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest || \
    (sleep 5 && go install -v github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest)

# httpx
RUN go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest || \
    (sleep 5 && go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest)

# nuclei
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest || \
    (sleep 5 && go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest)

# dalfox (pinned version)
RUN go install -v github.com/hahwul/dalfox/v2@v2.9.0 || \
    (sleep 5 && go install -v github.com/hahwul/dalfox/v2@v2.9.0)

# Update nuclei templates
RUN nuclei -update-templates 2>/dev/null || true

# Working directory
WORKDIR /app

# Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy project
COPY . .

# Create required directories
RUN mkdir -p data reports logs memory/store

# Health check
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python --version || exit 1

ENTRYPOINT ["python", "cli.py"]
CMD ["--help"]