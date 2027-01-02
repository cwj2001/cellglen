# Build context: the verified linux-amd64 release archive, stripped of its top directory.
FROM debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
LABEL org.opencontainers.image.source="https://github.com/cwj2001/cellglen"

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# /opt/cellglen is a host mount. Keep runtime files root-owned and usable by either pod UID.
COPY --chmod=0755 bin/cellglen bin/vmm-helper bin/vmm-jailer /usr/local/bin/
COPY --chmod=0755 share/cellglen/envd /usr/local/share/cellglen/
COPY --chmod=0644 LICENSE NOTICE THIRD_PARTY_NOTICES.txt /usr/local/share/cellglen/
# Preserve the release modes (0755 for init.sh and directories, 0644 for recipe data).
COPY scripts/fc-template/ /usr/local/share/cellglen/fc-template/

ENV PATH="/usr/local/bin:/usr/bin:/bin"
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/cellglen"]
