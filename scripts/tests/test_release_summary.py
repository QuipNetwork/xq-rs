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
"""Behavioural tests for scripts/release-summary.sh.

The script turns a release merge request's description into the
annotated tag message release:notes publishes, so each test feeds it a
description on stdin and checks what would become the top of the page.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "release-summary.sh"
TEMPLATE = ROOT / ".gitlab" / "merge_request_templates" / "release.md"

START = "<!-- release-notes:start -->"
END = "<!-- release-notes:end -->"
PLACEHOLDER = (
    "**Release summary missing.** This page was published without its summary. "
    'Maintainers: add it by hand (RELEASING.md, "Release page").'
)


def summarize(description: str) -> subprocess.CompletedProcess[str]:
    """Run the script over `description` and return the finished process."""
    if sys.platform == "win32":
        pytest.skip("drives a bash script with POSIX tools on PATH; native Windows has neither")
    return subprocess.run(["bash", str(SCRIPT)], input=description, capture_output=True, text=True, check=True)


def test_returns_the_text_between_the_markers() -> None:
    body = "The release does a thing.\n\n### Highlights\n\n- one\n- two"
    result = summarize(f"## Before\n\nignored\n\n{START}\n\n{body}\n\n{END}\n\n## After\n\nignored\n")
    assert result.stdout == body + "\n"
    assert result.stderr == ""


def test_drops_html_comments_inside_the_markers() -> None:
    description = f"{START}\n<!-- guidance\n   over two lines -->\nSummary line.\n- a <!-- aside --> b\n{END}\n"
    assert summarize(description).stdout == "Summary line.\n- a  b\n"


def test_strips_carriage_returns() -> None:
    description = f"{START}\r\nSummary line.\r\n{END}\r\n"
    assert summarize(description).stdout == "Summary line.\n"


@pytest.mark.parametrize(
    "description",
    [
        pytest.param("## Release vX.Y.Z\n\nno markers at all\n", id="no-markers"),
        pytest.param(f"{START}\n\n{END}\n", id="empty"),
        pytest.param(f"{START}\n<!-- only a comment -->\n   \n{END}\n", id="comment-only"),
        pytest.param("", id="no-description"),
        pytest.param(f"{START}\nhalf a summary\n\n## Release notes preview\n", id="no-end-marker"),
    ],
)
def test_falls_back_to_the_placeholder(description: str) -> None:
    result = summarize(description)
    assert result.stdout == PLACEHOLDER + "\n"
    assert "placeholder" in result.stderr


@pytest.mark.parametrize("summary", ["Fixes QUI-12.", "Work from feature/qui-1896."], ids=["upper", "lower"])
def test_a_ticket_id_gives_the_placeholder(summary: str) -> None:
    # The tag is public and the packages publish before release:notes
    # can check the page, so the id never reaches the tag.
    result = summarize(f"{START}\n{summary}\n{END}\n")
    assert result.stdout == PLACEHOLDER + "\n"
    assert "ticket ids" in result.stderr


def test_an_unclosed_comment_keeps_the_rest_of_the_summary() -> None:
    body = "Use `<!--` to open a comment.\n\n### Breaking changes\n\n- something important"
    result = summarize(f"{START}\n{body}\n{END}\n")
    assert result.stdout == body + "\n"
    assert "never closed" in result.stderr


def test_an_unclosed_comment_after_a_closed_one_keeps_only_its_own_text() -> None:
    result = summarize(f"{START}\n<!-- note -->\nA <!-- x --> b <!-- open\nmore\n{END}\n")
    assert result.stdout == "A  b <!-- open\nmore\n"


def test_a_long_description_after_the_markers_is_read_to_the_end() -> None:
    # Far past a pipe buffer: stopping at the end marker would leave the
    # writer to die of SIGPIPE, and pipefail would fail the tag with it.
    preview = "".join(f"- entry {i} with enough text to fill the pipe\n" for i in range(4000))
    result = summarize(f"{START}\nSummary line.\n{END}\n\n## Release notes preview\n\n{preview}")
    assert result.stdout == "Summary line.\n"


def test_the_release_template_yields_the_placeholder_until_filled() -> None:
    template = TEMPLATE.read_text()
    assert template.count(START) == 1
    assert template.count(END) == 1
    assert summarize(template).stdout == PLACEHOLDER + "\n"

    filled = template.replace(START, f"{START}\n\nThe release does a thing.\n")
    assert summarize(filled).stdout == "The release does a thing.\n"
