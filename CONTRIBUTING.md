# Contributing

Thanks for your interest. labgate starts with a narrow front door, and this page says why.

## Issues and questions

- **Bugs** and **integration requests**: through the [issue forms](https://github.com/sethkor/labgate/issues/new/choose)
  only (blank issues are off). Redact addresses, host names, MACs, keys and tokens from anything you paste.
- **Questions**, ideas and show-and-tell: [Discussions](https://github.com/sethkor/labgate/discussions).
- **Vulnerabilities**: privately, never in an issue: [SECURITY.md](SECURITY.md).

## Pull requests

For now, **pull requests are limited to collaborators**. Outside pull requests will open up later, once the review
setup described below is settled; until then, an integration request or a discussion is the way to propose a change.

Why: changes here are reviewed with the help of an AI agent, and an outside diff is untrusted input to that
reviewer (prompt injection) until its review setup is settled. labgate holds device keys, so the review has to be
trustworthy before outside code goes through it.

When they do open:

- **One integration or change per pull request**, with tests and docs in the same PR.
- **Standard library and PyYAML only.** The gateway is Python 3 (Debian 12's 3.11 and up) and the system's
  `python3-yaml` for `labgate.yaml`, nothing else and nothing from pip, so it installs with `apt` and is easy to
  audit. `packaging/node/labgate-node` runs as root on people's Proxmox nodes, so it's stricter: one file, the standard
  library only, and every built-in command only reads.
- **No site data:** run `tools/scan-site-data.sh --history --allow tools/site-data-allow .` (and with `--denylist`
  your own site's patterns, kept outside the repo; see `tools/denylist.example`). CI runs `main`'s copy of the scanner
  with `main`'s allowlist, so a branch can't weaken or allow its own check. `tools/site-data-allow` lists what
  is meant to be published, such as the release signing key in `.github/allowed_signers`. Examples use
  documentation addresses (RFC 5737 `192.0.2.0/24`, RFC 3849 `2001:db8::/32`) and `example.com`/`example.org`.
- **CI must pass:** shellcheck, Python compile and lint (Python 3.11 to 3.14), the tests (`tests/run.sh`) and the
  install test in Debian 12 and 13 and Ubuntu 24.04 and 26.04 containers, the Docker image on amd64 and arm64
  (`tests/docker-image.sh`), the site-data scan, and zizmor on the workflows and `dependabot.yml`
  (`.github/workflows/zizmor.yml`). CodeQL (`.github/workflows/codeql.yml`) also analyses the Python; its findings go to
  the Security tab, and it isn't a required check.
- **Running the tests yourself:** `tests/run.sh` needs the system's `python3-yaml` and, for the fuzz tests of the config
  loader and the `writes:` rules (`tests/test_fuzz.py`), `python3-hypothesis`: a test-only dependency, never needed
  by the gateway. Without Hypothesis that file is skipped, outside CI only (in CI a missing import fails the job).
  `LABGATE_FUZZ_EXAMPLES` (default 150 per test) runs more examples for a longer local run. CI runs the files in four
  parts side by side (`tests/run.sh 2/4` is the second); a new test file joins one without being listed anywhere.

## Changes that affect an upgrade

People run labgate with a `labgate.yaml` they wrote for an older version. **After an upgrade, what worked before should
still work, and what's new should work too.**

**labgate has to be easy to use.** Someone who isn't a network person should be able to upgrade and just ask their agent
for the new thing. So a new feature needs no set-up, its defaults suit most people, and a setting is only for changing
that. When labgate refuses a call, it says in plain words what to change.

**Something new is on by default**, within what the file already allows. A new kind of read works wherever reads do. A
new kind of write needs `writes: open` or a rule that allows it, so a read-only target stays read-only. This holds for
sensitive things too, such as unlocking a door. Which files a call may return is up to
[`downloads:`](docs/design.md#downloads-which-files-may-be-returned), whatever kind of read it is. Each new feature
comes with:

- a setting that turns it off, if someone may want that;
- a note in `docs/upgrading.md` that says it's on, what it lets an agent do, and how to turn it off;
- a `tell` step in `tools/upgrade-config.py`, with its tests, if a target can now do more with the file as it is.
  `install.sh` then names the targets, as it does for uploads.

Ask the owner before the merge if you think it should be off by default, or if it would go beyond what the file already
allows.

**Decided by the owner for 0.11.0: `downloads:` is on by default.** From that release, a target with no `downloads:` line
returns any file its device key can read, on existing installs too, and `downloads: none` turns that off. This knowingly
goes beyond what such a file allowed before, and a download that is a read is only logged. It includes:

- camera pictures, and UniFi Access's door videos and people's pictures;
- a UniFi Access visitor's QR code, which opens doors, if the token has `view:credential`;
- Home Assistant's backups, which hold its secrets, if the token is an administrator's;
- files from Proxmox backups, if the token's role can read them;
- UniFi Network's backup file, which holds the console's secrets, but only where `writes:` allows that call.

Up to 0.10.0, a target without the line returned no files. How it works now is in
[the design](docs/design.md#downloads-which-files-may-be-returned).

**Decided by the owner for 0.11.0: listing Home Assistant's notifications is a read** (2026-12-24). From that release,
an agent can list them (`persistent_notification/get`) on any Home Assistant target, with no `writes:` line, and that's
only logged. Up to 0.10.0 it counts as a write. A notification can hold a code: HomeKit Bridge shows its pairing code in
one until something pairs with it, and whoever has that code and can reach the bridge can control all it exposes, locks
included. That is accepted, on the condition that the threat model, the upgrade notes and `install.sh` say so. No setting
turns this read off alone. Creating or dismissing a notification stays a write.

Before you change what an existing line does:

1. **Look for a way that breaks nothing.** Add a new, optional setting, say, or leave the old behaviour alone. A small
   tidy-up isn't worth a break: note it in an issue, to go with the next change that has to break something.
2. **If it has to break, batch it.** Breaking changes wait for one minor release together, not one release each. A fix
   for a security hole doesn't wait.

**A released write preset (`PRESETS` in `lib/labgate/targets/`) never gains or loses a call or a key.** Its name is in
people's files, so a change there would change what they allow. A wider one gets a new name. The `writes:` tests list each
one in full. Say in its `note` what it can reach at worst.

A pull request that changes what an existing line allows, refuses or means has all of these in it:

- **A step in `tools/upgrade-config.py`** for the version it will be released in, with tests in
  `tests/test_upgrade_config.py`. `install.sh` runs it. A `convert` step comments out lines that did nothing before and
  would start to matter, and only lines whose removal takes permissions away; a `tell` step names the targets
  affected. A line that did nothing before isn't something the file already allows, so it gets a `convert` step, not a
  `tell` one. An earlier version's step doesn't cover a later change: it doesn't run for someone who already has that
  version.
- **A note in `docs/upgrading.md`**: what changes, what to use instead, and what to take out before going back. Changes
  to output or logs that a script may read go there too.
- **A line in README.md**, under ["Upgrading and checking a release"](README.md#upgrading-and-checking-a-release).

## Releasing (maintainers)

Versions follow [semver](https://semver.org/), where only a major version may break something from 1.0. For 0.x, where
semver promises nothing, the rule here is that a minor version may and a patch version never does. The version number
is the breaking-change signal, so there is no separate notice in the release notes. What a user has to do about a
breaking change goes in the release's docs (step 1 below says where).

Releases come only from `main`, and only the repository owner makes one: a signed version tag on `main`'s head,
then **Actions → Release → Run workflow** on `main` with that version. `.github/workflows/release.yml` does the
rest. A tag push on its own releases nothing.

0. Once, before the first release: a PR adding your signing key's public half to `.github/allowed_signers`
   (below). Until there's one, every tag is refused. For a new key, use P-384
   (`ssh-keygen -t ecdsa -b 384`), or RSA with 4096 bits if the password manager that holds it can't do P-384
   ([why not Ed25519](docs/post-quantum.md#ssh-keys)). The tests take P-384, and RSA from 3072 bits.
1. Merge a PR that sets `VERSION` to the new `X.Y.Z`, and the same version in `lib/labgate/__init__.py`
   (`__version__`), `mcp/labgate_mcp.py` and `plugin/server/labgate_mcp.py` (`SERVER_VERSION`) and
   `plugin/.claude-plugin/plugin.json` (`version`), and `vX.Y.Z` in `.claude-plugin/marketplace.json` (`ref`, the tag
   Claude Code installs the plugin from), which the tests check match. Until step 2 pushes that tag, a new plugin
   install or an update fails (an installed plugin keeps working), so do step 2 soon after the merge. What
   upgrading needs is in README.md's "Upgrading and checking a release" by then
   ([above](#changes-that-affect-an-upgrade)). Settle every open question about the release before this PR: nothing
   else merges between it and the published release.
2. On your own machine, tag `main`'s head (that merge, with nothing merged after it) with an SSH key listed in
   `.github/allowed_signers`, and push the tag:
   `git -c gpg.format=ssh -c user.signingkey=<your key> tag -s vX.Y.Z -m "labgate vX.Y.Z" -m "<summary>" <merge>`,
   then run the site-data scan again ([above](#pull-requests)), since CI scans a tag only after it's public, and read
   the lines that start with `tags/vX.Y.Z:`. If your denylist has your own name, the scan always reports it, in commits
   and in the tagger line of each tag (once for each pattern that line matches): those are expected, and any other for
   the new tag means delete it and tag again. Then `git push origin vX.Y.Z`. The summary, everything in the tag's
   message after its first line and a blank line, says in a few plain sentences what changed since the last release; it
   becomes the top of the release notes, and a tag without one is refused. For a longer one in Markdown, write the whole
   message to a file and tag with `-F <file> --cleanup=whitespace` instead of the `-m`s (the default cleanup drops lines
   starting with `#` as comments), and leave a blank line after the first: git reads every line before the first blank
   one as the subject.
   Keep that key off GitHub, protected by a passphrase, and out of any ssh-agent an automated session (CI, a coding
   agent) can reach: a signature is the one thing a consumer checks that a stolen GitHub login alone can't make.
3. **Actions → Release → Run workflow**, branch `main`, version `vX.Y.Z`. The workflow refuses unless you started it, on
   `main`, and `tools/verify-release-tag.sh` passes (vX.Y.Z, matching `VERSION`, signed by an allowed key, with a
   summary, on `main`'s first-parent history) with the tag on the commit the run is for. The CI checks
   aren't run a second time: it waits for the run that commit had on `main` after its merge, and refuses unless that
   run passed (`tools/main-ci-passed.sh`). If a check failed there only because a download did, say, use "Re-run failed
   jobs" on that run. If it was cancelled before it started, because a newer push to `main` arrived while it waited, it
   has no failed jobs: use "Re-run all jobs" on it. Either way, once it has passed, use "Re-run failed jobs" on the
   Release run that refused, which keeps its commit (if `main` has moved since, a new Release run would be for the
   newer head, and refuse the tag).
   It then publishes the tarball (without CI, tests or the dev tooling), the guided installer
   `labgate-install.sh` with the version and the tarball's sha256 built in (`tools/pin-installer.sh`), the Claude
   Desktop extension `labgate-vX.Y.Z.mcpb` (`tools/build-mcpb.py`, which takes its version from `VERSION`), `SHA256SUMS`
   of all three, and a build provenance attestation of all three, attached as `labgate-vX.Y.Z.tar.gz.sigstore.json`,
   and the Docker image, built from the tarball, as `ghcr.io/sethkor/labgate:X.Y.Z` with an attestation of its own
   (and one for each processor's, `X.Y.Z-amd64` and `X.Y.Z-arm64`)
   (README.md, "Install", says how to check the tarball, and the release notes how to fetch and check the installer),
   with release notes that start with the tag's summary. If `main` moved between the tag and the run, it refuses: tag
   the new head with a new version. **The first time an image is published, GitHub makes its package private:** open it
   under the repository's Packages, then **Package settings → Change visibility → Public** (once; later releases stay
   public). Check that `docker pull` of the notes' `image:` line works without signing in.
4. Run the end-to-end install test on the published release. It runs outside this repository (CI can only stand in
   for Proxmox VE): the release's own `labgate-install.sh`, with `--non-interactive`, installs it on a freshly built
   Proxmox VE node, then the test calls the gateway as an agent would. A read must answer; a write, a key change
   (`setkey`) from the agent's key, an unknown key and the agent's key from another address must all be refused. The
   release is good, and can be announced, only once that test passes and the next step finds nothing wrong with the
   release; if something is, fix it with a new version.
5. Ask a real agent the README's ["Prompts to try"](README.md#prompts-to-try) that only look. In a clone that has the
   tag, on a computer where `claude` (Claude Code) is signed in and `ssh labgate help` reaches a gateway with real
   devices:

   ```bash
   tools/try-prompts.py vX.Y.Z --host labgate --skip Frigate
   ```

   `--host` is your gateway's ssh alias. Leave `--skip Frigate` out if you have Frigate; give `--skip` again for any
   other device you don't have. It asks each prompt word for word in a new session, with the plugin from the release's
   tag and its Read-only setting on, and refuses to go on if a session has another version of the plugin or any tool
   that isn't one of labgate's read tools. It uses your Claude account, and says what the run cost.

   **You check the answers.** The script only fails a prompt that got no answer in time, whose session ended in an
   error, or that had a tool call fail or not be allowed (one that the agent then got around counts too, so read what
   it says). An answer that sounds right isn't a pass: check the main
   facts in each against the device's own app. **The answers hold names, addresses and times from your home.** They're
   kept in a private directory under `~/.local/state/labgate-try-prompts`: never put them in this repository, an issue or
   a pull request, and delete them when you've finished.

   What this doesn't cover:

   - the released gateway's code, unless the gateway you ask runs this release;
   - whether an agent loads the plugin's skill, since the sessions have only labgate's tools (they can read its text
     with the guide tool);
   - prompts that change something, fetch a picture or a file, play live video or wait for something to happen: they
     need a person there, and some act on real doors and lights;
   - Frigate, or any other device you skipped.

Fix a mistake with a new version, not by editing the release: with the repository's immutable releases setting on
(it should be), a published release can't be changed at all. Because a release is a Run workflow on `main`, its
provenance names `refs/heads/main` and this workflow, which the pinned `gh attestation verify` in README.md checks: a
release made any other way (a workflow on a pushed branch, say) fails that check. A `v*` tag ruleset blocking updates
and deletions keeps a published tag where it is.

Adding or replacing a key is a PR to `.github/allowed_signers` (`ssh-keygen`'s format: `<name> namespaces="git"
<public key>` per line), merged before the first tag it signs, after a PR adding the key's base64 to
`tools/site-data-allow` (the site-data scan reports key material, and reads `main`'s allowlist, never a branch's),
each `+` written `\+` and any `=` at the end left off, as the scan's match stops before it.
Consumers that check the signature keep their own copy of the key, so tell them too: publish the new key in a release
that the old one still signs, then take the old line out before anything is signed with the new one. The Ed25519 key
that signed the releases up to 0.16.0 was replaced that way, by an RSA-4096 one:
[docs/verify-release.md](docs/verify-release.md#the-signed-tag) has both, and the object IDs of the tags the old one
signed.

## Licence of contributions

labgate is under the [Apache License 2.0](LICENSE). By contributing, you agree your contribution is licensed under
it (section 5); there's no separate contributor agreement. If you change an existing file, keep its notices and
note the change (section 4).
