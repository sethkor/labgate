# Verifying a release

Optional: checks that a release tarball was built by this repository's release workflow from `main`, and that its
tag is the maintainer's.

## The tarball's provenance

Each release has a build provenance attestation of its tarball, attached as `labgate-vX.Y.Z.tar.gz.sigstore.json`.
Check it anywhere with the [GitHub CLI](https://cli.github.com/), using the command in the [README's "Upgrading and
checking a release"](../README.md#upgrading-and-checking-a-release). It pins the release workflow on `main`: without
`--signer-workflow` and `--source-ref`, `gh` accepts provenance made by any workflow in the repository, a branch's
too.

## The Claude Desktop extension

`labgate-vX.Y.Z.mcpb` is covered by the same bundle, in releases after 0.13.0. Use the same command with its name as the
file to check. The file itself isn't signed, so this check is the way to know where it came from.

## The Docker image

The [Docker image](docker.md) has an attestation of its own, in releases after 0.15.1. The release notes give the
command, with the image's digest filled in. Sign in to `gh` first (`gh auth login`). As with the tarball, it needs both
`--signer-workflow` and `--source-ref`:

```sh
gh attestation verify oci://ghcr.io/sethkor/labgate@sha256:<digest> -R sethkor/labgate \
  --signer-workflow sethkor/labgate/.github/workflows/release.yml --source-ref refs/heads/main
```

Pin the image by that digest, as `compose.yaml` does: a tag can be moved to another image, a digest can't.

## The signed tag

The release's tag is signed with the maintainer's SSH key. Check it against a copy of the key you got earlier and keep
yourself, never one read from the clone you're checking: a compromised repository would carry a matching key. The key
changed after 0.16.0 ([why](post-quantum.md)):

| Releases | Key | Fingerprint | Keep it in |
|---|---|---|---|
| After 0.16.0 | RSA, 4096 bits | `SHA256:RODf/tuslHLuv+njfk8QoHbvD4Z/CB5n6KYbOytbIzY` | `signers` |
| Up to 0.16.0 | Ed25519 | `SHA256:g3h1Npq9PHDH3sNmC6BG6YpNWYrIDVQVAZlWHiWKQyg` | `signers-old` |

**Keep each key in a file of its own.** The old key signs nothing new, so a later release signed with it isn't genuine.
With both keys in one file, `git` would accept it. (0.16.0's copy of this page puts them in one file: split yours if you
followed it.)

The line for `signers`. If you have the old key, take this line from 0.16.0's signed tag instead, not from this page
([how](#the-release-key-changes-after-0160)):

```text
labgate-release namespaces="git" ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAACAQDno4INC7ID3ohBfWb1mG2cszxOwO0yFWgNJuSWlW+Wy+wkC2wto3YYSrLtrM4XhMmTuQ5Op4S0p1IBWPtBfI7xWnAXbqWB7ZszzmAhswNcUTSZnTdjUzMqqh3gQTOi1HLR7gvMkp113Sfwa2MjWEWLEBHwsTa47w0Q98wQyNSLFtD7pCPLn40JqGtITBqoPVFlVGZnLq1YOMaaFULyZ1AqDRZlxHeNtgpiHfMppVvhnucJgj5DhdyJn9ChUJ7GswUbvyqI4EZd8Jo1xZKMtZtIPsCXpsXAJtSFz4E9OZSoqcQVWwikRYqCXgbafXsAmZ7z/6M7HVDwuyCyJXagWMbF1OltHGx95xj2XcRHMGJZrlEka8+9ljBjHhCz3sz3coL1+lFkvPN3I7ZT9OHCtiFRLlQRP+FdzSRJMA3qf+L8CDTiJnQZ+By36MEPCgBWArKylWZi32df2YIKyy1rtlsQ7ONAdUoET575N2mw5V/EL5nVs2hZp9ZmiFp66HJCDAKKrXgIseOnf0XgCrFPYqBTR9AqSbMmKVjF7/XIHPFcJHn1rCsfLQRpcjWSLL8FTellfN7iGEt98nyImCknkls7KU/9YgvmcdazBhDx4Z8Iv3JxexZ0oq3DVPbxHej2ygajAYYSLoPjxx0I6FVE7h88+YLW1+N8bKAiZ7Mv7hERFQ==
```

The line for `signers-old`:

```text
labgate-release namespaces="git" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILa6xBpg1/xyymQVt/FSCKfxk4ajOtKzuptJrqa6NJ+c
```

**A release after 0.16.0:** in your clone, with that file's path and the version you want:

```sh
git fetch --tags
git -c gpg.ssh.allowedSignersFile=<path to signers> verify-tag -v vX.Y.Z
```

It must say `Good "git" signature for labgate-release`, and its `tag` line must name the version you asked for. If it
says `Good "git" signature with` and then `No principal matched.`, the key isn't the one in your file: don't trust that
tag.

**A release up to 0.16.0:** the same with `signers-old`. Then `git rev-parse refs/tags/vX.Y.Z` must print the object ID
listed [below](#the-tags-the-old-key-signed). A tag with another ID isn't the one released, even if its signature is good.

### The release key changes after 0.16.0

How to get the new key:

- **You have a copy of the old key:** check the tag `v0.16.0` with it, as above. Then copy the `ssh-rsa` line that
  `git show v0.16.0:docs/verify-release.md` prints into `signers`. 0.16.0 is the last release signed with the old key, and
  it publishes the new one for this.
- **You have neither key:** you have to trust one copy to start with. Take the line for `signers` above, and compare its
  fingerprint (`ssh-keygen -lf` on a file that holds the line from `ssh-rsa` on) with the one in
  [0.16.0's release notes](https://github.com/sethkor/labgate/releases/tag/v0.16.0). Both come from the same GitHub
  account, so that catches a changed page here, not a stolen account. After that, keep your copy.

### The tags the old key signed

Whoever can change this repository can change this list too. The first release after 0.16.0 is the first to have it in a
signed tag: check that tag with the new key, then keep its copy of the list with your keys. `v0.2.0` was tagged on the
wrong commit and never released: use 0.2.1.

| Tag | Object ID |
|---|---|
| `v0.1.0` | `134ade4a6929a3adffce36dbc99c450b41923c31` |
| `v0.2.0` | `46b321b5da8ab807b01787dd467ea1da69d35462` |
| `v0.2.1` | `45c5acc31c132e875a57f154bde2eb71ee57d8cc` |
| `v0.2.2` | `76a91a5ea5a1fdb86fadb1f924ce41eab86c03e2` |
| `v0.3.0` | `0403f97127348c6a1bd82d912bdab91329cd8c05` |
| `v0.4.0` | `03c52ecd27f225dd095491fb28b32c455086f50e` |
| `v0.5.0` | `97fd3c337d1d8ed584faa663d7336fce05b579a7` |
| `v0.6.0` | `c78a0a030e86012400a4f6db5cc668ffceb2c434` |
| `v0.7.0` | `df968bd80fa64030c856216ea0f43a94f315d9b4` |
| `v0.8.0` | `de4a62d14326455969d24fa729eaeafb10b2f5ca` |
| `v0.9.0` | `58fe0407c4932c6648ccfde5836695c62d1a9a88` |
| `v0.10.0` | `3f926039f5fac47d6a14e929aefaac88ed38c917` |
| `v0.11.0` | `958ff08e209b04c483912af1f3f58212b48b3489` |
| `v0.11.1` | `a8cb99e17604075de98c391af03a4c15e0d78a5f` |
| `v0.12.0` | `d6394bc186d49d8b95eb8901814706000c35b22c` |
| `v0.12.1` | `f20395a2eb0a4e0a210d0cee2c0cd802423dd139` |
| `v0.13.0` | `7a775be6c8ee05a47e47e606c84d5fe12cb32646` |
| `v0.14.0` | `481f23ddd890779452685644ad0695259131f324` |
| `v0.14.1` | `808c1a1f8adf04cffa7f5d83b63fd34297f3d838` |
| `v0.15.0` | `14096a6f4112d3309c0ed86a1ab1568aaa3a946a` |
| `v0.15.1` | `58ad7750cca23269a7397fe2d36c034df09ae2ea` |
| `v0.15.2` | `8723be4ee2b2f9f21368504faccff5114865507b` |
| `v0.16.0` | `29b5487f58a98a50be1983726766b3bc5e2ac199` |

### If git can't check it

Without `gpg.ssh.allowedSignersFile` git can't check an SSH signature at all. More on the key:
[CONTRIBUTING.md](../CONTRIBUTING.md), "Releasing".
