# syntax=docker/dockerfile:1
#
# Unbound, built from NLnet Labs' own signed release tarball.
#
# Why this exists: NLnet Labs does not publish a Docker image
# (github.com/NLnetLabs/unbound/issues/1305 is still open). Every image on
# Docker Hub is a third party's build. This Dockerfile removes that third
# party: the base is the Docker Official `debian` image, the source is
# nlnetlabs.nl, and the tarball is verified against NLnet Labs' pinned
# release key before anything is compiled.
#
# Two targets are built from one builder stage, so unbound is compiled once:
#   --target resolver    the DNS resolver
#   --target dashboard   the control/analytics web UI

# Pinned by digest, not just tag: a tag is a mutable pointer, so "debian:13-slim"
# can change underneath a rebuild that claims to reproduce an existing image.
# Bump this deliberately (and note why) rather than inheriting whatever the tag
# resolves to today.
ARG DEBIAN_BASE=debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

# =====================================================================
# 1. Fetch, VERIFY, and compile Unbound
# =====================================================================
FROM ${DEBIAN_BASE} AS builder

ARG UNBOUND_VERSION=1.26.1
# SHA256 published alongside the release (nlnetlabs.nl/.../unbound-1.26.1.tar.gz.sha256)
ARG UNBOUND_SHA256=35a6dc0e425a9282c3426d9a3043144011bf0534aed4b73ab62c52aee0af1503
# NLnet Labs releases signing key G2 <releases@nlnetlabs.nl>, in use since
# 2026-01-01. Fingerprint independently confirmed against
# https://nlnetlabs.nl/signing-keys/ by parsing the key packet's v4
# fingerprint (SHA1 over the 0x99-prefixed public key body) -- not by
# trusting the page's own prose.
ARG NLNET_FPR=231018690C4D903EF419146AA144323DEAACDF45

RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential ca-certificates curl gnupg gpgv \
      libssl-dev libexpat1-dev libevent-dev libnghttp2-dev zlib1g-dev \
 && rm -rf /var/lib/apt/lists/*

# The trust root is vendored, not fetched: pulling the key from the same host
# that serves the tarball would prove nothing.
COPY build/nlnetlabs.certs /tmp/nlnetlabs.certs

WORKDIR /usr/src
RUN set -eux; \
    base="https://nlnetlabs.nl/downloads/unbound/unbound-${UNBOUND_VERSION}.tar.gz"; \
    curl -fsSLO "$base"; \
    curl -fsSLO "$base.asc"; \
    curl -fsSLO "$base.sha256"; \
    \
    gpg --batch --no-default-keyring --keyring /tmp/nlnetlabs.gpg \
        --import /tmp/nlnetlabs.certs; \
    fpr="$(gpg --batch --no-default-keyring --keyring /tmp/nlnetlabs.gpg \
             --with-colons --fingerprint releases@nlnetlabs.nl \
           | awk -F: '/^fpr:/{print $10; exit}')"; \
    if [ "$fpr" != "$NLNET_FPR" ]; then \
        echo "FATAL: signing key fingerprint is $fpr, expected $NLNET_FPR"; exit 1; \
    fi; \
    echo "signing key fingerprint OK: $fpr"; \
    \
    gpgv --keyring /tmp/nlnetlabs.gpg \
         "unbound-${UNBOUND_VERSION}.tar.gz.asc" \
         "unbound-${UNBOUND_VERSION}.tar.gz"; \
    echo "PGP signature OK"; \
    \
    echo "${UNBOUND_SHA256}  unbound-${UNBOUND_VERSION}.tar.gz" | sha256sum -c -; \
    echo "published sha256 OK"; \
    \
    tar xzf "unbound-${UNBOUND_VERSION}.tar.gz"; \
    cd "unbound-${UNBOUND_VERSION}"; \
    ./configure \
        --prefix=/usr \
        --sysconfdir=/etc \
        --localstatedir=/var \
        --with-libevent \
        --with-pthreads \
        --with-ssl \
        --disable-flto; \
    make -j"$(nproc)"; \
    make DESTDIR=/out install; \
    rm -rf /out/usr/lib/debug; \
    \
    /out/usr/sbin/unbound -V

# =====================================================================
# 2. Runtime - no compilers, no build tooling
# =====================================================================
FROM ${DEBIAN_BASE} AS runtime

# libssl3t64/libevent-2.1-7t64 are the Debian 13 names; the fallbacks cover
# the pre-t64 names should the base move.
RUN apt-get update \
 && (apt-get install -y --no-install-recommends \
        libssl3t64 libexpat1 libevent-2.1-7t64 libnghttp2-14 openssl ca-certificates \
     || apt-get install -y --no-install-recommends \
        libssl3 libexpat1 libevent-2.1-7 libnghttp2-14 openssl ca-certificates) \
 && rm -rf /var/lib/apt/lists/*

COPY --from=builder /out/ /

# unbound.conf lives in /etc/unbound (--sysconfdir), state in /var/lib/unbound
# (--localstatedir). These are upstream's own defaults, so the paths in the
# config file are the ones the Unbound documentation describes.
#
# Both services run as an unprivileged uid/gid 1000. Host bind mounts under
# /etc/unbound and /var/lib/unbound must be writable by that uid on Linux;
# Docker Desktop maps permissions automatically. /state is image-owned so a
# fresh named volume is initialized with the right owner.
RUN groupadd --gid 1000 uc \
 && useradd --uid 1000 --gid 1000 --no-create-home --shell /usr/sbin/nologin uc \
 && mkdir -p /etc/unbound /var/lib/unbound /state \
 && chown 1000:1000 /state

# Client config for unbound-control, used by the healthcheck below and by
# `docker exec ... unbound-control`. chroot is blanked so the certificate
# paths are absolute.
#
# It lives in /etc, NOT /etc/unbound: /etc/unbound is a bind mount on the host,
# and a bind mount SHADOWS anything the image put at that path. Baking it into
# /etc/unbound silently produced "Could not open /etc/unbound/unbound-control.conf"
# and a permanently unhealthy container.
COPY build/unbound-control.conf /etc/unbound-control.conf

# =====================================================================
# 3a. resolver
# =====================================================================
FROM runtime AS resolver

COPY --chmod=0755 build/entrypoint.sh /entrypoint.sh

EXPOSE 53/tcp
EXPOSE 53/udp

# Queries the resolver over the control channel. Deliberately makes NO external
# DNS lookup: the previous base image health-checked with
# `drill @127.0.0.1 cloudflare.com` every 30s, which showed up in the query log
# as ~3,000 bogus lookups a day for a domain nothing ever connects to.
HEALTHCHECK --interval=60s --timeout=10s --start-period=30s --retries=3 \
  CMD ["/usr/sbin/unbound-control", "-c", "/etc/unbound-control.conf", "status"]

USER 1000:1000

ENTRYPOINT ["/entrypoint.sh"]

# =====================================================================
# 3b. dashboard
# =====================================================================
FROM runtime AS dashboard

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY dashboard/control.conf /app/control.conf
COPY dashboard/app.py       /app/app.py
COPY dashboard/index.html   /app/index.html
COPY dashboard/catalog.json /app/catalog.json
COPY dashboard/cctlds.json /app/cctlds.json
COPY dashboard/actors.json  /app/actors.json
COPY dashboard/firstparty.json /app/firstparty.json
COPY dashboard/static       /app/static

EXPOSE 8080

# Shallow probe on purpose: ?deep=1 resolves a real name, so a WAN outage would
# mark this container unhealthy -- and unbound-autoupdate.sh treats "unhealthy"
# as a failed upgrade and rolls back. Deep is for the host watchdog instead.
HEALTHCHECK --interval=60s --timeout=10s --start-period=15s --retries=3 \
  CMD python3 -c "import json,urllib.request;d=json.load(urllib.request.urlopen('http://127.0.0.1:8080/api/health',timeout=8));raise SystemExit(0 if d.get('ok') else 1)" || exit 1

USER 1000:1000

CMD ["python3", "/app/app.py"]
