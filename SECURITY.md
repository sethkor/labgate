# Security policy

labgate holds the keys to people's networks, so security reports are welcome and taken seriously.

## Reporting a vulnerability

**Report privately**, through GitHub's private vulnerability reporting:
[Report a vulnerability](https://github.com/sethkor/labgate/security/advisories/new) (the repo's **Security** tab,
**Report a vulnerability**). Please don't open a public issue, discussion or pull request for one.

Include what you can: the version, the install path, the steps to reproduce, and what an attacker gains (for
example: a call outside the caller's role, a write without its Slack post, a device key read from the gateway, a
shell or forwarding through the forced command). Leave out real addresses, keys and tokens; a documentation
address (`192.0.2.x`) is fine.

## What to expect

- **Supported:** the latest release only. Fixes go into a new release; older ones aren't patched.
- **Best effort, no SLA.** labgate is maintained in spare time. You'll get an acknowledgement when the report is
  read, and the advisory is published with the fixed release, crediting you unless you'd rather not be named.
- **Sponsoring buys no priority.** Every report is handled the same way.

## Scope

In scope: the gateway code, `install.sh`, [`labgate-node`](docs/proxmox-node.md), the packaging under `packaging/`,
the release tarballs, the Docker image and the workflows that build them. The [threat model](docs/threat-model.md)
says what labgate defends against; a way around one of its claims is a vulnerability.

Out of scope: the devices labgate fronts (report those to their vendors), the Docker image's documented weakness (anyone
who can run `docker` on its host can read its keys), keys and connections that aren't post-quantum yet, where
[the status page](docs/post-quantum.md) says so, and setups that ignore the documented placement (for example the
gateway on the agent's own machine).
