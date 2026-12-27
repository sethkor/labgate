# GitHub, through a bot account

labgate can let your agent work on GitHub as a **bot account of its own**, without the agent machine holding the
bot's token. The agent asks the gateway (`ssh labgate@gh-gw.example.com gh POST /repos/example-org/app/issues/12/comments @-`),
the gateway checks the call and sends it to GitHub with the token, which never leaves the gateway.

```mermaid
flowchart LR
  A[Agent machine<br/>no GitHub token] -- "ssh: issue, comment,<br/>label, open PR" --> G[GitHub gateway<br/>bot account's token]
  G -- "fixed writes only" --> GH[GitHub]
  P[You] -- "review and merge" --> GH
```

**Use a gateway of its own** for GitHub: a separate small guest, never the labgate that holds your device keys or
your AWS gateway. They're different trust domains, so taking over one must not give the other
([design](design.md#one-gateway-per-trust-domain)). labgate enforces it: `gh` calls are refused, and `check` warns,
while the gateway also has a device target, or another plugin's target or role.

**What the agent can do**, in the repositories you list and nothing else:

- open an issue, comment, add or remove a label, close an issue
- open a pull request from a branch into the default branch
- edit the title or body of an issue, comment or pull request the bot wrote, and close the bot's own pull request
  while nobody has approved it
- read `/user`, `/rate_limit` and the listed repositories

**What it can't do**, ever: merge, approve, reopen, edit anyone else's text, change settings, make releases, change
files or workflows through the API, or add or remove a protected label (one only a person sets, such as `next`), or
close an issue that has one. Every write is logged on the gateway and, with Slack set up, announced before it's sent.

**Public repositories:** anything the bot writes there is published at once. Mark a repository `public: true` and the
gateway scans each title, body and label first, with labgate's site-data scanner and your own denylist (your domain,
host and people names), and refuses the call on a match. It scans each text as sent and as GitHub shows it: HTML
entities decoded, Markdown backslash escapes, fullwidth forms and zero-width characters undone, so `example&#46;net`
is `example.net`. Other Markdown (emphasis or a link splitting a name) and inline HTML (an empty tag or an HTML
comment inside a name) aren't undone: keep names out. The scanner also refuses private and public IP addresses, MAC
addresses and tokens, so write a four-part version number another way (v2.1.0 build 5). A repository you don't mark
public must be private on GitHub: the gateway checks before each write, so one made public later isn't written to
unscanned.

## 1. Make the bot account and its token

1. Make a GitHub account for the bot (a new email address, its own password and two-factor login).
2. Add it to each repository it will work on with **Write** access, never Admin.
3. Signed in as the bot, make its token (Settings, Developer settings, Personal access tokens):
   - Repositories in an **organisation** the bot is a member of: a **fine-grained token**, resource owner the
     organisation, **Only select repositories** (the ones you listed), and these repository permissions: Issues
     read and write, Pull requests read and write, Contents read-only, Metadata read-only. Add Actions read and write
     only if you turn on `rerun` or `dispatch` below. Nothing else.
   - Repositories under **your personal account** (the bot a collaborator): fine-grained tokens can't reach those, so
     use a **classic token** with the `repo` scope. It's much broader, which is why the gateway's fixed writes and
     the branch rule below matter.

The gateway doesn't push code. The agent pushes its branches itself, with an SSH key you add to the bot account (a
key can push, nothing more); the rule below keeps those pushes off the default branch. In a public repository, scan
commits before they're pushed ([tools/scan-site-data.sh](../tools/scan-site-data.sh)): the gateway only scans the
text it sends.

**The push key is the weak spot.** A branch the agent pushes can add a workflow, and a workflow can ask GitHub for
write access of its own, so the agent could make writes the gateway refuses that way. If that matters to you, close
it with one of these:

- don't give the agent a push key: it only opens issues and comments, or pushes to a fork of its own;
- or, with push access: a ruleset that stops the bot changing `.github/workflows/` (push rulesets, where your GitHub
  plan has them), a tag rule so only you create tags, and your Actions secrets in environments limited to the
  default branch.

Protect each repository's default branch with a rule that requires a pull request and **a code owner's approval**,
where you are the code owner, and give the bot no way to bypass it. A plain "one approval" isn't enough: any account
with write access can approve someone else's pull request.

## 2. Make the gateway

A small guest of its own (an unprivileged container with 256 MB is fine). Install labgate on it as usual
([README](../README.md#install)), with this `labgate.yaml` (no `targets:`: the GitHub gateway has no devices):

```yaml
notify: none          # or your Slack settings (slack.md)
plugins:
  gh:
    bot: example-bot                      # the bot account's login
    repos:                                # the only repositories it may write to
      example-org/app:                    # private; its default branch is main
      example-org/website: {public: true, base: master}
    protected_labels: [next]              # labels only a person adds or removes
    denylist: /etc/labgate/gh-denylist    # needed once any repository is public
```

Then, as root, from the unpacked release:

```sh
sudo packaging/gh/install-gh.sh
```

It installs the `gh` plugin and labgate's site-data scanner. Run it again after every labgate upgrade, to update them.

If a repository is public, write your denylist: one regular expression per line, matched without regard to case
(start from [tools/denylist.example](../tools/denylist.example)). It names your site, so keep it on the gateway only:

```sh
sudo install -m 0640 -o root -g labgate my-denylist /etc/labgate/gh-denylist
```

Its SSH keys (`install.sh --keys`) are the agent's and your admin key, as on any labgate. Then give it the token,
from your admin key (it asks for the token, hidden):

```sh
ssh -t labgate@gh-gw.example.com setkey GITHUB_TOKEN
```

`gh-gw.example.com` is the gateway's DNS name; an IP address works too.

## Try it

```sh
ssh labgate@gh-gw.example.com check                    # "gh    ok, signed in as example-bot, 2 repositories"
ssh labgate@gh-gw.example.com gh GET /repos/example-org/app/issues --jq '.[].title'
echo '{"body": "Hello from the agent"}' | ssh labgate@gh-gw.example.com gh POST /repos/example-org/app/issues/1/comments @-
```

A refused call says why and exits 3, and the write isn't sent (some checks read from GitHub first). `help --json` lists the writes the agent may make,
for its tools to read.

## Optional extras

Each is off until you set it:

```yaml
plugins:
  gh:
    rerun:                                # re-run a run or job of these workflows
      example-org/app: [checks.yml]
    dispatch:                             # start these workflows on a branch (never the default branch)
      example-org/app: [checks.yml]
    accept_invitations: true              # `gh invitations` accepts invitations to the listed repositories
```

Name only workflows that check code, never ones that deploy or release: a re-run replays its commit with the rights of
whoever started it, and `dispatch` runs the copy of the workflow file on the branch the agent names, which the agent
may have changed. `dispatch` takes a branch only, never a tag. An invitation with Admin access is never accepted; you
accept that one yourself.

**GitHub at another address.** The gateway talks to `https://api.github.com`. If your GitHub is your company's own
(GitHub Enterprise), set `api_url` to its API's address, with no `/` at the end:

```yaml
plugins:
  gh:
    api_url: https://github.example.com/api/v3
```

labgate is tested only against a stand-in for github.com's API, never a GitHub Enterprise server, so try it on a test
repository first. The bot's token goes to whatever address this names, and that server's certificate is always checked.
