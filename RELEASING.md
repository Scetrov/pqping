# Releasing pqping

Release only from a reviewed `main` commit with successful CI. GitHub protects `v*` tags against moves and deletion and makes new published releases immutable. Decide on the version and commit **before** creating the tag; do not publish a draft until every file is present and verified. `v0.1.0` predates the immutable release setting and was not retroactively converted.

## 1. Sign the tag

Verify the intended commit is the current GitHub `main` and that the CI push run for that exact SHA passed. Prepare human-readable release notes, including upgrade and security impact if applicable. For a fresh version, create and verify a signed annotated tag, then push only that tag:

```sh
repo=Scetrov/pqping
remote="https://github.com/$repo.git"
tag=v0.2.0 # Replace with the approved stable version.
git fetch --no-tags "$remote" refs/heads/main
sha=$(git rev-parse FETCH_HEAD)
gh run list --repo "$repo" --workflow ci.yml --branch main --commit "$sha" --event push --status success
```

Check that the command lists a successful run, and independently confirm that `$sha` is the approved commit. Then:

```sh
git tag -s -m "pqping $tag" "$tag" "$sha" &&
  git verify-tag "$tag" &&
  git push "$remote" "refs/tags/$tag:refs/tags/$tag"
```

## 2. Stage and verify the attached files

Run **Prepare source release** on `main` with the tag as input. Run it before `main` advances: the workflow checks that the tag is signed, points directly to the commit for this run, and has successful CI on `main`. It bundles the tracked source with `git archive`, writes `SHA256SUMS`, and attests both files. It has no permission to publish a release.

```sh
gh workflow run release.yml --repo "$repo" --ref main -f tag="$tag"
```

From that workflow run, copy its numeric run ID into `run_id`. After it succeeds, download the artifact into an empty, dedicated directory:

```sh
archive="pqping-$tag.tar.gz"
(
  set -e
  gh run watch "$run_id" --repo "$repo" --exit-status
  gh run download "$run_id" --repo "$repo" --name source-release
  sha256sum --check --strict SHA256SUMS
  for file in "$archive" SHA256SUMS; do
    gh attestation verify "$file" --repo "$repo" \
      --signer-workflow "$repo/.github/workflows/release.yml" \
      --source-ref refs/heads/main --source-digest "$sha" --deny-self-hosted-runners
  done
)
```

Proceed only if both attestations and the checksum passed. Do not substitute GitHub's auto-generated “Source code” links: they are not the attached archive or covered by its `SHA256SUMS`.

## 3. Publish once

Set `notes_file` to the path to the approved release notes. Check that the repository's immutable release setting is on. Upload both files to a draft and inspect the draft before publishing:

```sh
gh api "repos/$repo/immutable-releases" --jq .enabled
gh release create "$tag" "$archive" SHA256SUMS --repo "$repo" --verify-tag \
  --draft --title "pqping $tag" --notes-file "$notes_file"
```

Check that immutability was enabled and both files appear in the draft. Then publish and verify the independent GitHub release attestation for the tag and its uploaded assets:

```sh
gh release edit "$tag" --repo "$repo" --draft=false
gh release verify "$tag" --repo "$repo"
gh release verify-asset "$tag" "$archive" --repo "$repo"
gh release verify-asset "$tag" SHA256SUMS --repo "$repo"
```

## Verify a published download

Download the named tarball and `SHA256SUMS` from the same release. Run `gh release verify` and `gh release verify-asset` as above to authenticate both files, then run `sha256sum --check --strict SHA256SUMS` next to the archive. You can also verify the separate Actions provenance using the signer workflow, source ref, and release commit shown above. A checksum by itself detects corruption, but does not establish who published the files.
