#!/usr/bin/env bash
# Select one finalized version entry from the changelog in an approved commit.
set -euo pipefail

if [[ $# != 2 || -z "$1" || ! "$2" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "Usage: $0 APPROVED_COMMIT_ID vMAJOR.MINOR.PATCH" >&2
    exit 2
fi

commit=$1
version=${2#v}
if [[ $(git --no-replace-objects rev-parse --verify "$commit^{commit}") != "$commit" ]]; then
    echo "Expected the full approved commit object ID" >&2
    exit 1
fi

git --no-replace-objects show "$commit:CHANGELOG.md" | awk -v version="$version" '
    /^##[[:space:]]/ {
        selected = 0
        if ($2 == version) {
            matches++
            if ($0 == "## " version) {
                selected = 1
                notes = $0 "\n"
                next
            }
        }
    }
    selected {
        notes = notes $0 "\n"
        if ($0 ~ /[^[:space:]]/) content = 1
    }
    END {
        if (matches != 1 || !content) {
            print "Expected exactly one nonempty finalized changelog entry for " version > "/dev/stderr"
            exit 1
        }
        printf "%s", notes
    }
'
