#!/usr/bin/env bash
# Copyright (C) 2026 Postquant Labs Incorporated
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Print the release summary held in a release merge request's
# description: the text between the `release-notes:start` and
# `release-notes:end` marker comments of .gitlab/merge_request_templates/
# release.md, with HTML comments removed and blank lines trimmed from
# both ends. scripts/auto-tag-release.sh pipes the merged MR's
# description through this and uses the result as the annotated tag
# message; release:notes reads the tag message back as the top of the
# GitLab Release page.
#
# Never fails on content. When the markers are missing, hold nothing but
# comments and whitespace, or hold a ticket id, it prints PLACEHOLDER and
# warns on stderr: a release merge must always produce its tag, and a
# page with a visible "summary missing" notice is the signal to add one
# by hand (RELEASING.md, "Release page"). A ticket id is caught here, not
# on the page, because the tag is public and the packages publish before
# release:notes runs; the merge request's own pipeline cannot check it,
# since GitLab passes only the first 2700 characters of a description to
# CI and the summary sits below them. A `<!--` that nothing closes before
# the end marker is kept as text, with a warning, rather than dropping
# the rest of the summary.
#
# Usage: release-summary.sh < description.md
#
# POSIX awk only: release:auto-tag runs on alpine, whose awk is busybox.

set -euo pipefail

PLACEHOLDER='**Release summary missing.** This page was published without its summary. Maintainers: add it by hand (RELEASING.md, "Release page").'

# CR first: a description edited in the GitLab web form can carry CRLF
# line endings, and a stray CR would keep a marker line from matching.
summary=$(tr -d '\r' | awk '
    # Drop every <!-- ... --> span, across lines. A line that held
    # nothing but comment is dropped whole rather than left blank. When a
    # comment opens and stays open, `rest` keeps its raw text from the
    # `<!--` on, in case the end marker comes before its `-->`.
    function uncomment(line,    out, at) {
        out = ""
        while (line != "") {
            if (in_comment) {
                at = index(line, "-->")
                if (at == 0) { line = ""; break }
                line = substr(line, at + 3)
                in_comment = 0
            } else {
                at = index(line, "<!--")
                if (at == 0) { out = out line; line = ""; break }
                out = out substr(line, 1, at - 1)
                line = substr(line, at + 4)
                rest = "<!--" line
                in_comment = 1
                had_comment = 1
                opened = 1
            }
        }
        return out
    }
    # Reads to the end of the input rather than calling exit at the end
    # marker: exiting early closes the pipe while tr is still writing a
    # long description, and under pipefail that SIGPIPE fails the tag.
    done { next }
    /^[ \t]*<!--[ \t]*release-notes:start[ \t]*-->[ \t]*$/ { inside = 1; in_comment = 0; next }
    /^[ \t]*<!--[ \t]*release-notes:end[ \t]*-->[ \t]*$/ {
        if (!inside) next
        # An unclosed comment would drop everything after its `<!--`
        # (one written in a code span, say): put back the raw lines
        # from where it opened.
        if (in_comment) {
            print "warning: a <!-- in the release summary is never closed -- keeping it and the text after it" > "/dev/stderr"
            n = kept
            for (i = 1; i <= held; i++) lines[++n] = raw[i]
        }
        done = 1
        next
    }
    inside {
        had_comment = 0
        opened = 0
        before = n
        text = uncomment($0)
        if (in_comment) {
            if (opened) { kept = before; held = 0; raw[++held] = text rest }
            else raw[++held] = $0
        }
        if (had_comment && text ~ /^[ \t]*$/) next
        lines[++n] = text
    }
    END {
        # A start marker with no end marker would make the rest of the
        # description, preview included, the summary: use none.
        if (!done) n = 0
        first = 1
        while (first <= n && lines[first] ~ /^[ \t]*$/) first++
        last = n
        while (last >= first && lines[last] ~ /^[ \t]*$/) last--
        for (i = first; i <= last; i++) print lines[i]
    }
')

ids=$(printf '%s\n' "$summary" | grep -Eoi 'QUI-[0-9]+' | sort -u | tr '\n' ' ' || true)
if [ -z "$summary" ]; then
    echo "warning: no release summary between the release-notes markers -- tagging with the placeholder" >&2
    printf '%s\n' "$PLACEHOLDER"
elif [ -n "$ids" ]; then
    echo "warning: the release summary names ticket ids (${ids% }) and the tag is public -- tagging with the placeholder" >&2
    printf '%s\n' "$PLACEHOLDER"
else
    printf '%s\n' "$summary"
fi
