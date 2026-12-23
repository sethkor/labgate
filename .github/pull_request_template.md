## What and why

<!-- What this changes, and the issue it fixes (Fixes #N) -->

## Checklist

- [ ] One integration or change, with its tests and docs in the same pull request
- [ ] What worked with an existing `labgate.yaml` still works after an upgrade, or this has the upgrade step and notes;
      anything new is on by default, or the owner agreed it's off (CONTRIBUTING.md, "Changes that affect an upgrade")
- [ ] CI passes: shellcheck, Python compile and lint, the tests (`tests/run.sh`), the install test, the site-data
      scan and zizmor
- [ ] `tools/scan-site-data.sh --history --allow tools/site-data-allow .` is clean, with your own denylist too
      (`tools/denylist.example`)
- [ ] No addresses, host names, MACs, keys, tokens or other personal details in the code, tests or this description
