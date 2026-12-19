#!/bin/sh
# The notes of release vX.Y.Z[-pre]: CHANGELOG.md's section for X.Y.Z, then its compare link
# ending at the tag. A prerelease gets its base version's section; a version whose link
# reference is no compare link (the first release) gets no link.
# Usage: release-notes.sh <tag> [changelog]
set -eu
tag=$1
changelog=${2:-CHANGELOG.md}
version=${tag#v}
base=${version%%-*}
# `## [X.Y.Z] - date` up to the next `## ` heading or the link references at the end.
notes=$(awk -v v="[$base]" '$1 == "##" && $2 == v {on = 1; next}
  on && (/^## / || /^\[[^]]+\]: /) {exit} on && (NF || seen) {seen = 1; print}' "$changelog")
test -n "$notes" || { echo "$changelog has no ## [$base] section" >&2; exit 1; }
printf '%s\n' "$notes"
link=$(awk -v v="[$base]:" '$1 == v && $2 ~ /\/compare\// {print $2; exit}' "$changelog")
if [ -n "$link" ]; then printf '\n**Full Changelog**: %s...%s\n' "${link%...*}" "$tag"; fi
