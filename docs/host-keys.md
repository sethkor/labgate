# The gateway's own SSH keys, and stricter SSH

A gateway proves who it is with its *host key*. Your computer remembers that key the first time it connects, and `ssh`
refuses to go on if it ever changes. This page is about changing it on purpose without that happening, and about
allowing only post-quantum connections. You need neither to use labgate.
[Post-quantum status](post-quantum.md) says why you might want them.

## Change the host key with no warnings

**Why care:** an agent's connection can't answer `ssh`'s questions. If the host key changes under it, every call fails
with `Host key verification failed` until you fix that computer's `known_hosts`. So offer the old and the new key
together for a while, and drop the old one last.

An upgrade never changes your host key. These steps move a gateway from Debian's or Ubuntu's usual Ed25519 key to a
P-384 one. On Docker, use [the Docker steps](#in-docker) in place of 1 and 3.

**1. Make the new key, and offer both.** On the gateway, as root:

```sh
ssh-keygen -q -t ecdsa -b 384 -N '' -C labgate -f /etc/ssh/ssh_host_p384_key
cat > /etc/ssh/sshd_config.d/10-host-keys.conf <<'EOF'
HostKey /etc/ssh/ssh_host_p384_key
HostKey /etc/ssh/ssh_host_ed25519_key
HostKey /etc/ssh/ssh_host_ecdsa_key
HostKey /etc/ssh/ssh_host_rsa_key
EOF
sshd -t && systemctl try-restart ssh.service
ssh-keygen -lf /etc/ssh/ssh_host_p384_key.pub
```

Keep a second session open until you've logged in again, in case of a mistake. Once a `HostKey` line exists, sshd offers
only the keys that are listed, so list every one you had. (`ssh_host_ecdsa_key` is the system's P-256 key, which is why
the new one has a name of its own.) If you have `HostKey` lines somewhere else already, change those instead. Note the
fingerprint the last command prints.

**2. Let each computer learn the new key.** OpenSSH does it by itself: when it connects and knows the old key, it saves
the gateway's other keys too. So make one call from each computer that uses the gateway, agents' and your own, as the
user that normally makes it. Then check, for each `Host` entry:

```sh
ssh labgate help >/dev/null
ssh -o BatchMode=yes -o HostKeyAlgorithms=ecdsa-sha2-nistp384 labgate help >/dev/null && echo "knows the new key"
```

The second command accepts only the new key and never asks. If it says `Host key verification failed`, that computer
hasn't learned it, usually because its `ssh` settings name a `UserKnownHostsFile` or turn `UpdateHostKeys` off. Run it
once without `-o BatchMode=yes`, and compare the fingerprint it shows with the one from step 1 before you say yes.

**3. Drop the old keys,** once every computer passes that check. On the gateway, leave this in
`/etc/ssh/sshd_config.d/10-host-keys.conf`:

```
HostKey /etc/ssh/ssh_host_p384_key
```

Then run `sshd -t && systemctl try-restart ssh.service` again. A computer you forgot gets the changed-key warning. To
put it right, add the old key's line back, and do step 2 there.

### In Docker

A gateway first started with 0.15.2 or earlier has an Ed25519 host key. labgate offers every key that's on the `config`
volume, so there's no sshd setting to change.

- **Step 1:** make the new key, then restart. The log gives both fingerprints.

  ```sh
  docker exec labgate ssh-keygen -q -t ecdsa -b 384 -N '' -C labgate -f /etc/labgate/ssh/ssh_host_ecdsa_key
  docker restart labgate
  docker logs labgate 2>&1 | grep 'SSH host key'
  ```

- **Step 3:** remove the old one, then restart.

  ```sh
  docker exec labgate rm /etc/labgate/ssh/ssh_host_ed25519_key /etc/labgate/ssh/ssh_host_ed25519_key.pub
  docker restart labgate
  ```

  After that, going back to 0.15.2 or earlier makes a new Ed25519 key, which no computer knows.

## Allow only post-quantum connections

OpenSSH already picks a post-quantum key exchange when both ends have one. This setting makes the gateway refuse any
other, so an old client can't connect at all. labgate doesn't set it for you, because it can't know what your computers
can do, and the list needs changing as OpenSSH's does.

1. On **every** computer that uses the gateway, run the check in
   [Check your own connection](post-quantum.md#check-your-own-connection). Go on only if each says `mlkem768x25519` or
   `sntrup761x25519`.
2. On the gateway, as root, see which ones its OpenSSH has: `ssh -Q kex | grep -E 'mlkem|sntrup'`. sshd refuses a
   setting that names one it doesn't know.
3. Put those, with commas between them, in `/etc/ssh/sshd_config.d/20-post-quantum.conf`. For Debian 13:

   ```
   KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com
   ```

   For Debian 12 and Ubuntu 24.04, which have only one:

   ```
   KexAlgorithms sntrup761x25519-sha512@openssh.com
   ```

4. Keep a session open, and run `sshd -t && systemctl try-restart ssh.service`. Then try each computer again. One that
   can't do it says `no matching key exchange method found`: update its OpenSSH, or delete the file and restart ssh.

This applies to everyone who logs in to that machine, not just labgate's user. It covers the key exchange only: the keys
themselves are [a separate matter](post-quantum.md#ssh-keys).

**In Docker,** save the Debian 13 line as `labgate/20-post-quantum.conf` beside `compose.yaml`, add this under `volumes:`
there, and run `docker compose up -d`:

```yaml
      - ./labgate/20-post-quantum.conf:/etc/ssh/sshd_config.d/20-post-quantum.conf:ro
```
