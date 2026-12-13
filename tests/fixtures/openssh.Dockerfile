ARG IMAGE=opsguard-local:test-only
FROM ${IMAGE}
# Test image only. Unpack binaries without daemon installation scripts or host keys.
USER root
RUN apt-get update && apt-get --no-install-recommends --download-only -y install openssh-server \
    && for package in /var/cache/apt/archives/*.deb; do dpkg-deb -x "$package" /; done \
    && mkdir -p /run/sshd && usermod -s /bin/sh -d /tmp/fixture opsguard
ENV HOME=/tmp/fixture
USER opsguard:opsguard
