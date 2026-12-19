ARG BASE_IMAGE=alpine:3.23
ARG INCLUDE_S3FS=0
ARG INCLUDE_CODE_INTERPRETER=0
ARG EXTRA_PACKAGES=""

FROM ${BASE_IMAGE} AS platform-runtime
ARG EXTRA_PACKAGES
RUN <<'RUNTIME'
set -eu
if command -v apk >/dev/null 2>&1; then
  set -f
  apk add --no-cache bash busybox iproute2 ca-certificates curl git openssl ${EXTRA_PACKAGES:-}
  set +f
  if ! id -u user >/dev/null 2>&1; then
    existing="$(awk -F: '$3 == 1000 { print $1; exit }' /etc/passwd)"
    if [ -n "$existing" ]; then
      deluser "$existing" || true
    fi
    existing_grp="$(awk -F: '$3 == 1000 { print $1; exit }' /etc/group)"
    if [ -n "$existing_grp" ] && [ "$existing_grp" != "user" ]; then
      delgroup "$existing_grp" || true
    fi
    addgroup -g 1000 user 2>/dev/null || true
    adduser -D -u 1000 -G user user
  fi
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  set -f
  apt-get install -y --no-install-recommends bash iproute2 ca-certificates curl git openssl util-linux ${EXTRA_PACKAGES:-}
  set +f
  rm -rf /var/lib/apt/lists/*
  if ! id -u user >/dev/null 2>&1; then
    existing="$(awk -F: '$3 == 1000 { print $1; exit }' /etc/passwd)"
    if [ -n "$existing" ]; then
      usermod -l user -d /home/user -m "$existing"
    else
      useradd -m -u 1000 -s /bin/bash user
    fi
  fi
else
  echo "unsupported BASE_IMAGE: requires apk (Alpine) or apt-get (Debian/Ubuntu)" >&2
  exit 1
fi
mkdir -p /run /proc /sys /dev /tmp /home/user /etc
chown 1000:1000 /home/user
RUNTIME

FROM platform-runtime AS platform-s3fs-0

FROM platform-runtime AS platform-s3fs-build
WORKDIR /tmp/platform-s3fs-source
# Pinned s3fs with per-instance TLS initialization (CURL_CA_BUNDLE).
RUN <<'BUILD'
set -eu
if command -v apk >/dev/null 2>&1; then
  apk add --no-cache build-base autoconf automake libtool pkgconf patch fuse3-dev curl-dev libxml2-dev openssl-dev
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends build-essential autoconf automake libtool pkg-config patch libfuse3-dev libcurl4-openssl-dev libxml2-dev libssl-dev
  rm -rf /var/lib/apt/lists/*
fi
curl -fsSL -o /tmp/platform-s3fs-source.tar.gz https://codeload.github.com/s3fs-fuse/s3fs-fuse/tar.gz/refs/tags/v1.97
echo '28413457cbf923b9b81e546caffabb8edd5c18f263e698ad86f564fd4b5b344d  /tmp/platform-s3fs-source.tar.gz' | sha256sum -c -
tar -xzf /tmp/platform-s3fs-source.tar.gz --strip-components=1
patch -p1 <<'PATCH'
--- a/src/curl.cpp
+++ b/src/curl.cpp
@@ -146,6 +146,13 @@
 bool S3fsCurl::InitS3fsCurl()
 {
+    // Platform storage supplies per-instance trust, never a global CA change.
+    // Apply it before the first request, including when retries is exactly one.
+    const char* bundle = getenv("CURL_CA_BUNDLE");
+    if(bundle && *bundle && !S3fsCurl::LocateBundle()){
+        return false;
+    }
+
     if(!S3fsCurl::InitGlobalCurl()){
         return false;
     }
PATCH
./autogen.sh
./configure --with-openssl
make -C src -j"$(nproc)" s3fs
mkdir -p /opt/platform-build
cp src/s3fs /opt/platform-build/s3fs
BUILD

FROM platform-runtime AS platform-s3fs-1
RUN <<'S3FS_RUNTIME'
set -eu
if command -v apk >/dev/null 2>&1; then
  apk add --no-cache fuse3 libstdc++ libxml2 libcurl
elif command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update
  apt-get install -y --no-install-recommends fuse3 libstdc++6 libxml2
  rm -rf /var/lib/apt/lists/*
fi
S3FS_RUNTIME
COPY --from=platform-s3fs-build /opt/platform-build/s3fs /usr/bin/s3fs
RUN /usr/bin/s3fs --version

FROM platform-s3fs-${INCLUDE_S3FS} AS platform-ci-0

FROM platform-s3fs-${INCLUDE_S3FS} AS platform-ci-1
RUN pip install --no-cache-dir numpy pandas matplotlib pillow
COPY codeinterp-kernel.py /usr/local/lib/cellglen/codeinterp-kernel.py
RUN <<'KERNEL'
set -eu
printf '%s\n' '#!/bin/sh' 'exec python3 -u /usr/local/lib/cellglen/codeinterp-kernel.py "$@"' > /usr/local/bin/cellglen-codeinterp-kernel
chmod 755 /usr/local/bin/cellglen-codeinterp-kernel
python3 -m py_compile /usr/local/lib/cellglen/codeinterp-kernel.py
KERNEL

FROM platform-ci-${INCLUDE_CODE_INTERPRETER}
COPY envd /usr/local/bin/envd
COPY init.sh /init.sh
RUN chmod 755 /init.sh /usr/local/bin/envd
