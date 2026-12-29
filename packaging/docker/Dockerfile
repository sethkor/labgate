# The labgate gateway in a container, for a Docker host that your AI agent can't log in to, such as a NAS: docs/docker.md.
#
# NEVER BESIDE THE AGENT. Anyone who can run `docker` on a host can read every key in its containers. On the machine the
# agent runs on, that hands it the device keys, which is the one thing labgate exists to prevent. There, only try it
# out, with test credentials (LABGATE_TRY=1; README.md, "Try it in 10 minutes").
#
# Each release publishes this image (.github/workflows/release.yml) as ghcr.io/sethkor/labgate:X.Y.Z, for amd64 and
# arm64. To build it yourself, from an unpacked release or a clone:
#
#   docker build --pull -f packaging/docker/Dockerfile -t labgate .
#
# The container has no systemd: labgate-container (its main process) runs sshd and the scheduled jobs, and prints
# labgate's audit lines to the container's log. packaging/docker/entrypoint.sh says what happens at each start.
FROM debian:13-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979

LABEL org.opencontainers.image.title="labgate" \
      org.opencontainers.image.description="API gateway that keeps your devices' keys away from your AI agent. Only for a Docker host the agent can't log in to: see docs/docker.md" \
      org.opencontainers.image.source="https://github.com/sethkor/labgate" \
      org.opencontainers.image.licenses="Apache-2.0"

COPY . /usr/src/labgate
# The gateway's user has the same number in every image: it owns the device keys on the volume.
# --no-auto-updates: a container is replaced, not patched in place. So Debian's fixes since the base image come in here
# /etc/default/locale: sshd's login checks log an error at every call without one
RUN apt-get update -q \
 && DEBIAN_FRONTEND=noninteractive apt-get -y -q upgrade \
 && groupadd --system --gid 970 labgate \
 && useradd --system --uid 970 --gid 970 --home-dir /var/lib/labgate --no-create-home --shell /bin/sh \
      --comment "labgate gateway" labgate \
 && /usr/src/labgate/install.sh --no-auto-updates \
 && rm -f /etc/ssh/ssh_host_* \
 && touch /etc/default/locale \
 && echo "HostKey /etc/labgate/ssh/ssh_host_ed25519_key" > /etc/ssh/sshd_config.d/10-labgate-host-key.conf \
 && install -m 0755 /usr/src/labgate/packaging/docker/entrypoint.sh /usr/local/sbin/labgate-entrypoint \
 && install -m 0755 /usr/src/labgate/packaging/docker/labgate-container.py /usr/local/sbin/labgate-container \
 && apt-get clean && rm -rf /var/lib/apt/lists/*

EXPOSE 22
ENTRYPOINT ["/usr/local/sbin/labgate-entrypoint"]
