#!/bin/sh
# The notes of release vX.Y.Z[-pre]: CHANGELOG.md's section for the version, then its compare
# link ending at the tag. A prerelease without a section of its own gets its base version's; a
# version whose link reference is no compare link (the first release) gets no link.
# Usage: release-notes.sh <tag> [changelog]
set -eu
tag=$1
changelog=${2:-CHANGELOG.md}
version=${tag#v}
base=${version%%-*}
# `## [X.Y.Z] - date` up to the next `## ` heading or the link references at the end.
section() {
  awk -v v="[$1]" '$1 == "##" && $2 == v {on = 1; next}
    on && (/^## / || /^\[[^]]+\]: /) {exit} on && (NF || seen) {seen = 1; print}' "$changelog"
}
key=$version
notes=$(section "$key")
if [ -z "$notes" ]; then key=$base; notes=$(section "$key"); fi
test -n "$notes" || { echo "$changelog has no ## [$version] section" >&2; exit 1; }
printf '%s\n' "$notes"
link=$(awk -v v="[$key]:" '$1 == v && $2 ~ /\/compare\// {print $2; exit}' "$changelog")
if [ -n "$link" ]; then printf '\n**Full Changelog**: %s...%s\n' "${link%...*}" "$tag"; fi
