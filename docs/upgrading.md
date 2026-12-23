# Moving a gateway to a newer version

What to change in your own `labgate.yaml` when an upgrade needs it. How to run the upgrade itself is in the
[README](../README.md#upgrading-and-checking-a-release).

## From 0.6.0 or older to 0.7.0 or later

Most setups need no change. Steps 1 and 2 say how to tell, and both edits are safe to make while you're still on the
old version.

### 1. Before: look for webhook rules

On the gateway:

```sh
grep -n webhook /etc/labgate/labgate.yaml
```

Ignore the lines with `webhook_file`: they're for Slack. What matters is a rule under `writes:` with `webhook` in its
path, like this one:

```text
    writes:
      rules:
        - POST /webhook/{id}
```

It never worked. From 0.7.0 it makes the gateway refuse **every call**, because a webhook's ID decides what happens, so a
placeholder can't stand in for it. Name each webhook your agent may call instead:

```yaml
targets:
  home-assistant:
    url: https://homeassistant.home.arpa:8123
    writes:
      rules:
        - POST /webhook/porch-light
```

If your agent shouldn't call any, delete the rule. Do that too if the rule already names a webhook in full: it never
worked before either, and from 0.7.0 it does.

### 2. Before: check UniFi Access

Older versions ignored a `writes:` line on a UniFi Access target. From 0.7.0 it takes effect, and can let your agent
unlock doors if the token has an `edit:` scope. If yours has one, delete the line to keep Access read-only, or narrow it
to the one door you mean:

```yaml
targets:
  unifi-access:
    url: https://unifi.home.arpa:12445
    cert_sha256: <64 hex digits>
    writes:
      rules:
        - PUT /doors/11111111-2222-3333-4444-555555555555/unlock
```

[What to think about before you allow it](devices.md#6-writes-unlocking-a-door).

### 3. Upgrade, then test

Run the new release's `install.sh`, then, from the agent's machine:

```sh
ssh gw check
```

If a rule can't be used, the answer names the file and the line to fix.

### 4. After: use the new options, if you want them

Add these only once the gateway runs 0.7.0. An older version refuses every call when it finds a line it doesn't know.

A rule can now list the options a call may have after a `?`. This one lets the agent delete the test guests 900 to 999,
with `?purge=1` if it likes:

```yaml
targets:
  proxmox-ve:
    url: https://pve-a.home.arpa:8006
    writes:
      rules:
        - method: DELETE
          path: /nodes/{node}/qemu/{vmid}
          match: {vmid: '9[0-9]{2}'}
          query: [purge]
```

If you set `writes: open` only because a call needed such an option, you can now replace it with a rule. To let your
agent fetch files, such as a camera's picture, see [`downloads:`](design.md#downloads-which-files-may-be-returned).

**Going back to 0.6.0?** First take out `query:` under `writes:`, every `downloads:` line and `max_download_mib`.
