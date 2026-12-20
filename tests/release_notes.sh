#!/usr/bin/env bash
# Check release-note selection from immutable reviewed commits.
set -euo pipefail

source_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
notes="$source_root/tools/release-notes.sh"
tmp=$(mktemp -d)
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
git init -q
git config user.name 'Release notes test'
git config user.email notes@example.invalid

commit_changelog() {
    git add CHANGELOG.md
    git commit -qm changelog
    git rev-parse HEAD
}

reject() {
    if "$notes" "$@"; then
        echo "Expected note selection failure: $*" >&2
        exit 1
    fi
}

cat > CHANGELOG.md <<'CHANGELOG'
# Changelog

## 0.1.0 (planned)

- Initial release.
CHANGELOG
planned=$(commit_changelog)
reject "$planned" v0.1.0
sed -i 's/ (planned)$//' CHANGELOG.md
initial=$(commit_changelog)
printf '## 0.1.0\n\n- Initial release.\n' > expected
"$notes" "$initial" v0.1.0 | cmp expected -
cat > CHANGELOG.md <<'CHANGELOG'
# Changelog

## Unreleased

- Unreleased changes.

## 0.1.1

- Patch release.

### Fixes

- Correct a bug.

## 0.1.0

- Initial release.
CHANGELOG
future=$(commit_changelog)
printf '## 0.1.1\n\n- Patch release.\n\n### Fixes\n\n- Correct a bug.\n\n' > expected
"$notes" "$future" v0.1.1 | cmp expected -
printf '## 0.1.0\n\n- Initial release.\n' > expected
"$notes" "$future" v0.1.0 | cmp expected -
# A later checkout does not change the selected approved commit's notes.
"$notes" "$initial" v0.1.0 | cmp expected -
reject "$future" v0.1.2
reject HEAD v0.1.0
printf '\n## 0.1.0\n\n- Duplicate release.\n' >> CHANGELOG.md
duplicate=$(commit_changelog)
reject "$duplicate" v0.1.0
printf '## 0.1.0\n\n' > CHANGELOG.md
empty=$(commit_changelog)
reject "$empty" v0.1.0
printf '## 0.1.0\n\n- Final release.\n\n## 0.1.0 (planned)\n\n- Duplicate planned release.\n' > CHANGELOG.md
mixed=$(commit_changelog)
reject "$mixed" v0.1.0

echo 'Release note selection regressions passed'
