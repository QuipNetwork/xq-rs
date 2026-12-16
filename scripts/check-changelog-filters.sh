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
# Release-notes filter guard.
#
# The rendered changelog is the body of the public release page, so
# cliff.toml decides what a user reads there. This renders a throwaway
# repository's history through the repository's own cliff.toml and
# checks every entry that reaches the page and the group it lands in:
#
#   - ticket ids are stripped from subjects, in any position and any
#     case, and a ticket footer line goes whole, so it cannot hide a
#     `BREAKING CHANGE:` footer below it;
#   - the types chore, style, test, ci, build and release are left out,
#     and so are the scopes ci, scripts, plan, agents and conformance
#     under any type, and any commit with a `Changelog: skip` trailer,
#     in any case, wherever it sits in the last paragraph, but not a
#     commit that names the trailer higher up in its body;
#   - a breaking change (`!` or a `BREAKING CHANGE:` footer) is always
#     listed, in its type's group, or in Changed for a type the
#     changelog drops -- never under a raw `### Ci` heading.
#
# scripts/check-release-notes.sh counts the sections a real release
# renders, not what is in them, so it stays green when a parser change
# drops or regroups an entry. This is the check for that.
#
# Runs in verify:policy through lint-policy, beside check-release-notes:
# that job already installs git-cliff, and needs nothing else.
#
# Usage:
#   scripts/check-changelog-filters.sh
#
# Exit codes:
#   0  -- every entry rendered as expected
#   1  -- the render differs from the expected entries
#   2  -- usage / tooling error (git-cliff or git not on PATH)

set -euo pipefail

die() {
    echo "error: $*" >&2
    exit 2
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CLIFF_TOML="$(cd "${SCRIPT_DIR}/.." && pwd)/cliff.toml"

command -v git-cliff >/dev/null 2>&1 \
    || die "git-cliff is not on PATH (scripts/install-cargo-tools.sh --only git-cliff, or 'cargo install git-cliff')"
command -v git >/dev/null 2>&1 || die "git is not on PATH"
[[ -f "${CLIFF_TOML}" ]] || die "cliff.toml not found at ${CLIFF_TOML}"

# Each commit message and the entry it must render as, `Group|line`;
# an empty expectation means the commit is left out of the page.
messages=(
    "feat(xqvm): add a thing (QUI-12)"
    "fix(xqsa): fix two things (QUI-12, QUI-34)"
    "feat: add the QUI-167 sweep"
    "fix(xqsa): fix a pair (QUI-12 and QUI-13)"
    "fix(xqsa): fix one more [QUI-12]"
    "feat: carry the qui-1896 page (qui-12)"
    $'fix: keep me\n\nFixes QUI-56'
    "perf(xqvm): speed up a loop"
    "refactor(xqsa): split a module"
    "revert: undo a change"
    "docs: explain a thing"
    "security: patch a thing"
    "deprecate(xqcp): retire an option"
    "fix(ci): an internal fix"
    "feat(scripts): an internal feature"
    "docs(plan): an internal plan"
    "refactor(agents): an internal refactor"
    "fix(conformance): an internal harness fix"
    $'fix(xqsa): a fixup\n\nChangelog: skip'
    $'fix(xqsa): a fixup under a ticket line\n\nFixes QUI-78\nChangelog: skip\nSigned-off-by: A <a@example.com>'
    $'fix(xqsa): a fixup above a ticket line\n\nChangelog: Skip\n\nFixes QUI-79'
    $'fix(xqsa): name the trailer in the body\n\nThe old way was\nChangelog: skip\nand it is gone.\n\nSigned-off-by: A <a@example.com>'
    "chore: bump something"
    "style: reformat something"
    "test: cover something"
    "ci: run something"
    "build: package something"
    "release: cut something"
    "ci!: change the pipeline for everyone"
    "feat(ci)!: break from an internal scope"
    $'fix(xqvm)!: break while skipped\n\nChangelog: skip'
    $'feat(ci): break by footer\n\nBREAKING CHANGE: gone'
    "perf(xqvm)!: speed up a thing"
    "docs!: rewrite the guide"
    "security(xqsa)!: harden a thing"
    "deprecate!: retire a thing"
    $'fix(xqvm): break under a ticket footer\n\nFixes: QUI-12\nBREAKING CHANGE: gone'
    $'fix(xqvm): break under a bare ticket line\n\nFixes QUI-13\nBREAKING CHANGE: gone'
)
expected=(
    "Added|- **xqvm**: Add a thing"
    "Fixed|- **xqsa**: Fix two things"
    "Added|- Add the sweep"
    "Fixed|- **xqsa**: Fix a pair"
    "Fixed|- **xqsa**: Fix one more"
    "Added|- Carry the page"
    "Fixed|- Keep me"
    "Performance|- **xqvm**: Speed up a loop"
    "Changed|- **xqsa**: Split a module"
    "Changed|- Undo a change"
    "Documentation|- Explain a thing"
    "Security|- Patch a thing"
    "Deprecated|- **xqcp**: Retire an option"
    ""
    ""
    ""
    ""
    ""
    ""
    ""
    ""
    "Fixed|- **xqsa**: Name the trailer in the body"
    ""
    ""
    ""
    ""
    ""
    ""
    "Changed|- Change the pipeline for everyone **[BREAKING]**"
    "Added|- **ci**: Break from an internal scope **[BREAKING]**"
    "Fixed|- **xqvm**: Break while skipped **[BREAKING]**"
    "Added|- **ci**: Break by footer **[BREAKING]**"
    "Performance|- **xqvm**: Speed up a thing **[BREAKING]**"
    "Documentation|- Rewrite the guide **[BREAKING]**"
    "Security|- **xqsa**: Harden a thing **[BREAKING]**"
    "Deprecated|- Retire a thing **[BREAKING]**"
    "Fixed|- **xqvm**: Break under a ticket footer **[BREAKING]**"
    "Fixed|- **xqvm**: Break under a bare ticket line **[BREAKING]**"
)
[[ "${#messages[@]}" -eq "${#expected[@]}" ]] || die "messages and expected entries differ in length"

repo="$(mktemp -d)"
trap 'rm -rf "${repo}"' EXIT

# Keep the developer's and the runner's git config out of the throwaway
# repository: a commit template, signing or hooks would change or break
# the commits below, and a runner may have no identity at all. A GIT_DIR
# inherited from a git hook would override -C and put the commits and
# the v1.0.0 tag into the caller's repository instead.
unset GIT_DIR GIT_WORK_TREE GIT_INDEX_FILE
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1
export GIT_AUTHOR_NAME="Changelog Check" GIT_AUTHOR_EMAIL="check@example.com"
export GIT_COMMITTER_NAME="Changelog Check" GIT_COMMITTER_EMAIL="check@example.com"

g() {
    git -C "${repo}" -c commit.gpgsign=false -c tag.gpgsign=false -c core.hooksPath=/dev/null "$@" >/dev/null
}

g init -q -b main
g commit -q --allow-empty -m "chore: start"
g tag -a v1.0.0 -m v1.0.0
for message in "${messages[@]}"; do
    printf '%s\n' "${message}" | g commit -q --allow-empty --cleanup=verbatim -F -
done

rendered="$(cd "${repo}" && git-cliff --config "${CLIFF_TOML}" --tag v1.1.0 v1.0.0..HEAD --strip all)"

# Every entry of the render as `Group|line`, under the `### Group`
# heading it sits beneath.
actual="$(awk '/^### /{group=substr($0, 5); next} /^- /{print group "|" $0}' <<< "${rendered}" | LC_ALL=C sort)"
want="$(printf '%s\n' "${expected[@]}" | grep -v '^$' | LC_ALL=C sort)"

status=0
if [[ "${actual}" != "${want}" ]]; then
    echo "FAIL: the release notes do not list the expected entries" >&2
    diff <(printf '%s\n' "${want}") <(printf '%s\n' "${actual}") | sed 's/^/  /' >&2 || true
    status=1
fi
if grep -qi 'QUI-' <<< "${rendered}"; then
    echo "FAIL: a ticket id survived into the release notes" >&2
    status=1
fi

if [[ "${status}" -ne 0 ]]; then
    echo "" >&2
    echo "Render:" >&2
    printf '%s\n' "${rendered}" | sed 's/^/  /' >&2
    exit 1
fi
echo "pass: ${#messages[@]} commits, $(grep -c . <<< "${want}") entries listed as expected"
