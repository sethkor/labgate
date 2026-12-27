#!/usr/bin/env bash
# Refuses a release unless CI passed on main for the exact commit being released (release.yml runs main's copy of
# this instead of running the checks a second time):
#
#   tools/main-ci-passed.sh OWNER/REPO COMMIT
#
# It waits for the ci.yml run that the push of COMMIT to main started, and exits 0 only if that run succeeded. A run
# of any other workflow, event, branch, repository or commit doesn't count. A failed or cancelled run refuses the
# release at once; no run, or no answer from GitHub, after CI_START_WAIT seconds; and one still going after CI_WAIT
# seconds. Of several, the newest decides. A re-run is the same run, so after a refusal use "Re-run failed jobs" on
# main's run ("Re-run all jobs" if it was cancelled before it started, because a newer push to main came while it
# waited: it has no failed jobs). Once it has passed, use "Re-run failed jobs" on the Release run that refused, which
# keeps its commit: a new Release run would be for main's newer head if main has moved, and refuse the tag.
#
# Needs gh (GH_TOKEN with actions: read) and jq.
set -euo pipefail

fail() { echo "::error::$*"; exit 1; }

(($# == 2)) || { echo "usage: $0 OWNER/REPO COMMIT" >&2; exit 2; }
repo=$1 sha=$2
[[ $repo =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$ ]] || fail "'$repo' isn't OWNER/REPO"
[[ $sha =~ ^[0-9a-f]{40}$ ]] || fail "'$sha' isn't a full commit SHA"
start_wait=${CI_START_WAIT:-180} wait=${CI_WAIT:-2400} poll=${CI_POLL:-15}

said=
say() { if [[ $1 != "$said" ]]; then echo "$1"; said=$1; fi; }

SECONDS=0 read_at=0
while :; do
  # The query narrows the list; the filter checks every field again, so nothing depends on how GitHub reads the query
  if answer=$(gh api "repos/$repo/actions/workflows/ci.yml/runs?head_sha=$sha&event=push&branch=main&per_page=100") &&
    run=$(jq -er --arg repo "$repo" --arg sha "$sha" '
      if (.workflow_runs | type) != "array" then error("no workflow_runs") else . end
      | [.workflow_runs[] | select(.head_sha == $sha and .event == "push" and .head_branch == "main"
          and .path == ".github/workflows/ci.yml" and .head_repository.full_name == $repo)]
      | if length == 0 then "none - -"
        else max_by(.run_number) | "\(.status) \(.conclusion // "-") \(.html_url)" end' <<<"$answer"); then
    read_at=$SECONDS
    read -r status conclusion url <<<"$run"
    case $status in
      completed)
        [[ $conclusion == success ]] ||
          fail "CI on main for $sha ended as $conclusion, not success: $url (re-run it there and, once it has" \
            "passed, use 'Re-run failed jobs' on this Release run)"
        echo "CI passed on main for $sha: $url"
        exit 0
        ;;
      none)
        ((SECONDS < start_wait)) || fail "no CI run from a push to main for $sha: nothing to rely on, so no release"
        say "No CI run on main for $sha yet"
        ;;
      *)
        ((SECONDS < wait)) || fail "CI on main for $sha is still $status after $SECONDS seconds: $url"
        say "CI on main for $sha is $status: $url"
        ;;
    esac
  else
    ((SECONDS - read_at < start_wait)) || fail "can't read the CI runs of $repo, so no release"
    echo "Couldn't read the CI runs of $repo: trying again"
  fi
  sleep "$poll"
done
