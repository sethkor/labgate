# ##############################################################################################################
# TRY-ONLY. Do not run labgate this way for real.
#
# The point of labgate is that the machine running your AI agent holds no device credentials. A container usually
# runs on that same machine, and anyone in the `docker` group (or with the Docker socket) can read every key inside
# it: `docker exec`, `docker cp`, or the image's volumes. That's the agent's machine holding the keys again.
# Use it to see how labgate behaves for ten minutes, then install it properly: packaging/proxmox/create-lxc.sh,
# packaging/cloud-init/user-data.yaml or install.sh on a dedicated Debian or Ubuntu machine (README.md,
# "Install").
# ##############################################################################################################
#
#   docker build -f packaging/docker/Dockerfile -t labgate-try .
#   docker run --rm -p 127.0.0.1:2222:22 -v "$PWD/try-keys:/run/labgate/authorized_keys:ro" \
#     -v "$PWD/try.yaml:/run/labgate/labgate.yaml:ro" labgate-try
#
# To mount the two files somewhere else in the container, name the places with -e LABGATE_KEYS=<path> and
# -e LABGATE_CONFIG=<path>.
#
# Host keys are made when the container starts, never baked into the image. The keys file is checked by
# install.sh --keys-only at every start (from= is optional here: the container sees the bridge's address); a
# mounted labgate.yaml is copied into place as root's (otherwise the example's, notify: none and read-only).
FROM debian:13-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0

LABEL org.opencontainers.image.title="labgate (try-only)" \
      org.opencontainers.image.description="TRY-ONLY: the labgate API gateway in a container. Not for real use: see README.md" \
      org.opencontainers.image.source="https://github.com/sethkor/labgate" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY . /usr/src/labgate
# --no-auto-updates: a container is rebuilt, not patched in place
RUN /usr/src/labgate/install.sh --no-auto-updates \
 && rm -f /etc/ssh/ssh_host_* \
 && install -m 0755 /usr/src/labgate/packaging/docker/entrypoint.sh /usr/local/sbin/labgate-entrypoint \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/labgate-entrypoint"]
