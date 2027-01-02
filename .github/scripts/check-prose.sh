#!/bin/sh
# Fails when a tracked text file holds a character or phrase CONTRIBUTING.md
# bans. Needs git and GNU grep (for -P). A line carrying the marker prose-ok
# is skipped.
set -eu

top=$(git rev-parse --show-toplevel)
cd "$top"
export LC_ALL=C.UTF-8

# Code points, not literals, so this file passes its own check:
# en dash, em dash, curly quotes, ellipsis, no-break space, rightwards arrow,
# emoji and dingbats.
chars='[\x{2013}\x{2014}\x{2018}\x{2019}\x{201C}\x{201D}\x{2026}\x{00A0}\x{2192}\x{2600}-\x{27BF}\x{1F000}-\x{1FAFF}]'

phrases='\b(robust\w*|seamless\w*|comprehensive\w*|leverag(e|es|ed|ing)|delv(e|es|ed|ing)|crucial\w*|utili[sz]\w*|ensur(e|es|ed|ing) that|worth noting)\b'

tag='[A-KW][0-9]{1,2}[a-c]?'
refs="(?-i:(?<!\\w)\\(${tag}(, ?${tag})*\\)|\\bSpec ${tag}\\b|^\\s*(//[/!]?|#|/?\\*+)\\s*${tag}((,| and) ${tag})*[.:](\\s|\$))|\\bponytail\\b|\\binv-[0-9]+\\b"

# The scan below throws away grep's exit status, so a grep without -P or a
# missing UTF-8 locale would pass every file. Refuse to run instead.
if ! printf '\342\200\224\n' | grep -q -P "$chars" 2>/dev/null; then
    echo "check-prose.sh needs GNU grep with -P and the C.UTF-8 locale." >&2
    exit 2
fi

# Text we did not write or do not edit by hand.
skip=':!LICENSE :!Cargo.lock :!flake.lock'

scan() {
    pattern=$1
    shift
    git ls-files -z -- "$@" |
        xargs -0 -r grep -I -H -n -s -i -P -e "$pattern" -- |
        grep -v 'prose-ok' || true
}

# CONTRIBUTING.md and this script have to spell the phrases out, so they get
# the character check alone. The two file sets don't overlap, which keeps a
# line that breaks both rules from being printed twice.
# shellcheck disable=SC2086
found=$(
    scan "$chars|$phrases|$refs" . $skip ':!CONTRIBUTING.md' ':!.github/scripts/check-prose.sh'
    scan "$chars" CONTRIBUTING.md .github/scripts/check-prose.sh
)

if [ -n "$found" ]; then
    printf '%s\n' "$found"
    echo
    echo "Banned characters or phrases, see CONTRIBUTING.md." >&2
    exit 1
fi
