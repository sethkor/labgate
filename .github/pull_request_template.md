## What and why

<!-- What this changes, and the issue it fixes (Fixes #N) -->

## Checklist

- [ ] One integration or change, with its tests and docs in the same pull request
- [ ] CI passes: shellcheck, Python compile and lint, the tests (`tests/run.sh`), the install test, the site-data
      scan and zizmor
- [ ] `tools/scan-site-data.sh --history --allow tools/site-data-allow .` is clean, with your own denylist too
      (`tools/denylist.example`)
- [ ] No addresses, host names, MACs, keys, tokens or other personal details in the code, tests or this description
