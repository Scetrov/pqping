#!/usr/bin/env bash
set -euo pipefail

readonly repo=Scetrov/pqping
readonly branch=main
readonly url="https://github.com/$repo.git"
readonly ruleset='Protect default branch from deletion and force pushes'

fail() { printf 'Error: %s\n' "$*" >&2; exit 1; }

if [[ $# == 0 || ( $# == 1 && $1 == --dry-run ) ]]; then
  printf '%s\n' "Dry run: create public $repo, publish one reviewed signed root commit to $branch," \
    'enable issues, disable the wiki, and enforce a default-branch ruleset blocking deletion and force pushes.' \
    'No GitHub calls made. To execute, pass --apply <reviewed-full-commit-SHA>.'
  exit 0
fi
[[ $# == 2 && $1 == --apply ]] || fail 'usage: bootstrap-github.sh [--dry-run | --apply <reviewed-full-commit-SHA>]'

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
[[ $(git rev-parse --show-toplevel) == "$(pwd -P)" ]] || fail 'run from the pqping checkout'
[[ $(git symbolic-ref --quiet --short HEAD) == "$branch" ]] || fail "check out $branch first"
commit=$(git rev-parse --verify HEAD) || fail 'create and review the signed initial commit first'
[[ $2 == "$commit" ]] || fail 'the reviewed full SHA must match HEAD'
[[ $(git rev-list --count "$commit") == 1 ]] || fail 'expected exactly one commit for the initial publication'
status=$(git status --porcelain --untracked-files=all)
[[ -z $status ]] || fail 'review and resolve all working tree and index changes first'
git verify-commit "$commit" || fail 'the initial commit signature must verify locally'
[[ $(git ls-remote --get-url "$url") == "$url" ]] || fail 'Git rewrites the intended URL'
if git config --get-regexp '^url\..*\.pushinsteadof$' >/dev/null; then
  fail 'Git has pushInsteadOf rewrites configured; review and disable them for this run'
else
  [[ $? == 1 ]] || fail 'could not check for Git pushInsteadOf rewrites'
fi

export GH_HOST=github.com GH_PROMPT_DISABLED=1 GIT_TERMINAL_PROMPT=0
login=$(gh api --hostname github.com user --jq '.login | ascii_downcase')
[[ $login == scetrov ]] || fail 'the active github.com identity must be Scetrov'

# A failure after creation can leave a partially configured public repository.
# Do not delete or reconfigure any existing repository on retry.
trap 'printf "Bootstrap stopped. Inspect https://github.com/%s before attempting recovery.\n" "$repo" >&2' ERR

gh repo create "$repo" --public --disable-wiki \
  --description 'Check post-quantum key exchange on HTTPS and SSH endpoints'
git -c credential.helper= -c 'credential.helper=!gh auth git-credential' \
  push --no-follow-tags --recurse-submodules=no "$url" "$commit:refs/heads/$branch"
gh repo edit "$repo" --default-branch "$branch" --enable-issues --enable-wiki=false

id=$(gh api --hostname github.com --method POST "repos/$repo/rulesets" --input - --jq '.id' <<JSON
{
  "name": "$ruleset",
  "target": "branch",
  "enforcement": "active",
  "bypass_actors": [],
  "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
  "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}]
}
JSON
)
[[ $id =~ ^[0-9]+$ ]] || fail "no ruleset ID returned; inspect https://github.com/$repo/settings/rules"

settings_ok=$(gh api --hostname github.com "repos/$repo" --jq \
  '.visibility == "public" and .default_branch == "main" and .has_issues and (.has_wiki == false)')
remote_commit=$(gh api --hostname github.com "repos/$repo/branches/$branch" --jq '.commit.sha')
rules_ok=$(gh api --hostname github.com "repos/$repo/rulesets/$id" --jq '
  .target == "branch" and .enforcement == "active" and .bypass_actors == []
  and .conditions.ref_name.include == ["~DEFAULT_BRANCH"]
  and .conditions.ref_name.exclude == []
  and ([.rules[].type] | sort) == ["deletion", "non_fast_forward"]')
[[ $settings_ok == true && $remote_commit == "$commit" && $rules_ok == true ]] ||
  fail "GitHub readback differs from the plan; inspect https://github.com/$repo"

printf 'Verified public repository, %s at %s, issue tracker, disabled wiki, and active ruleset %s: %s\n' \
  "$branch" "$commit" "$id" "https://github.com/$repo"
