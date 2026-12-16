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

"""Behavioural tests for scripts/check-python-deps.py.

The network is the boundary: PyPI metadata comes through an injected
fetcher, and pip-audit through a canned JSON report or a stubbed
`subprocess.run`. Everything the gate decides -- SPDX parsing, license
resolution order, allow and exception matching, advisory ignores, and the
stale-entry rule -- runs for real. One test reads the committed
python-deny.toml, so a malformed edit to it fails here before CI.
"""

from __future__ import annotations

import http.client
import importlib.util
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "check-python-deps.py"
REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_gate():
    """Import the gate by path; see test_check_version_sites.py for why it registers first."""
    spec = importlib.util.spec_from_file_location("check_python_deps", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


gate = _load_gate()

POLICY = """
[advisories]
ignore = [
    { id = "PYSEC-1", package = "Some_Pkg", reason = "no fix" },
]

[licenses]
allow = [ "MIT", "Apache-2.0", "Apache-2.0 WITH LLVM-exception" ]
clarify = [
    { package = "vague", version = "2.0", expression = "MIT", reason = "LICENSE is MIT" },
]
exceptions = [
    { package = "vendor", allow = [ "LicenseRef-Vendor" ], reason = "optional extra" },
]
"""

LOCK = """
version = 1

[[package]]
name = "xquad"
source = { editable = "." }

[[package]]
name = "plain"
version = "1.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "vague"
version = "2.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "vendor"
version = "3.0"
source = { registry = "https://pypi.org/simple" }
"""


def write(tmp_path: Path, name: str, text: str) -> Path:
    path = tmp_path / name
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def policy(tmp_path: Path):
    return gate.load_policy(write(tmp_path, "policy.toml", POLICY))


TOOL = gate.PipAudit(version="2.10.1", exclude_newer="2026-12-09")


def pkg(name: str, version: str = "1.0", from_pypi: bool = True):
    return gate.Package(name=name, version=version, from_pypi=from_pypi)


# -- SPDX ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "allowed", "expected"),
    [
        ("MIT", {"MIT"}, True),
        ("GPL-3.0-only", {"MIT"}, False),
        ("MIT OR GPL-3.0-only", {"MIT"}, True),
        ("MIT AND GPL-3.0-only", {"MIT"}, False),
        # AND binds tighter than OR: GPL alone satisfies nothing here.
        ("GPL-3.0-only OR MIT AND Zlib", {"MIT", "Zlib"}, True),
        ("(GPL-3.0-only OR MIT) AND Zlib", {"MIT"}, False),
        ("MPL-2.0 AND (Apache-2.0 OR MIT)", {"MPL-2.0", "MIT"}, True),
        ("Apache-2.0 WITH LLVM-exception", {"Apache-2.0 WITH LLVM-exception"}, True),
        # An exception is part of the license: bare Apache-2.0 does not cover it.
        ("Apache-2.0 WITH LLVM-exception", {"Apache-2.0"}, False),
    ],
)
def test_expression_satisfaction(text: str, allowed: set[str], expected: bool) -> None:
    assert gate.satisfied(gate.parse_spdx(text), frozenset(allowed)) is expected


@pytest.mark.parametrize(
    "text",
    ["", "Apache 2.0", "MIT OR", "(MIT", "MIT)", "AND MIT", "Apache-2.0 WITH", "BSD, Public Domain"],
)
def test_malformed_expressions_are_rejected(text: str) -> None:
    with pytest.raises(ValueError):
        gate.parse_spdx(text)


# -- License resolution -------------------------------------------------------


@pytest.mark.parametrize(
    ("info", "expected"),
    [
        # License-Expression wins over the other two fields.
        (
            {"license_expression": "MIT", "license": "GPL-3.0-only", "classifiers": []},
            ("MIT", "License-Expression"),
        ),
        ({"license": "Apache-2.0", "classifiers": []}, ("Apache-2.0", "License")),
        # Free text that is not SPDX falls through to the classifier.
        (
            {"license": "Apache 2.0", "classifiers": ["License :: OSI Approved :: Apache Software License"]},
            ("Apache-2.0", "classifier"),
        ),
        ({"license": None, "classifiers": ["License :: OSI Approved :: MIT License"]}, ("MIT", "classifier")),
        # One word of free text is not an SPDX identifier either.
        (
            {"license": "Apache", "classifiers": ["License :: OSI Approved :: Apache Software License"]},
            ("Apache-2.0", "classifier"),
        ),
        ({"license": "BSD", "classifiers": []}, None),
        # SPDX identifiers are case-insensitive.
        ({"license": "mit", "classifiers": []}, ("MIT", "License")),
        # Ambiguous classifiers resolve to nothing.
        ({"license": "", "classifiers": ["License :: OSI Approved :: BSD License"]}, None),
        (
            {
                "license": "Dual License",
                "classifiers": [
                    "License :: OSI Approved :: Apache Software License",
                    "License :: OSI Approved :: MIT License",
                ],
            },
            None,
        ),
        ({}, None),
    ],
)
def test_resolve_license(info: dict[str, Any], expected: tuple[str, str] | None) -> None:
    assert gate.resolve_license(info) == expected


def test_allowed_license_passes(policy) -> None:
    assert gate.check_package_license(pkg("plain"), {"license_expression": "MIT"}, policy) is None


def test_disallowed_license_names_the_offender(policy) -> None:
    problem = gate.check_package_license(pkg("plain"), {"license_expression": "MIT AND GPL-3.0-only"}, policy)
    assert problem is not None
    assert "plain 1.0" in problem and "GPL-3.0-only" in problem and "outside the allow list: GPL-3.0-only" in problem


def test_unresolved_license_asks_for_clarify(policy) -> None:
    problem = gate.check_package_license(pkg("plain"), {"license": "BSD, Public Domain"}, policy)
    assert problem is not None and "licenses.clarify" in problem


def test_clarify_overrides_metadata(policy) -> None:
    assert gate.check_package_license(pkg("vague", "2.0"), {"license": "GPL-3.0-only"}, policy) is None


def test_clarify_for_another_version_fails(policy) -> None:
    problem = gate.check_package_license(pkg("vague", "2.1"), {"license_expression": "MIT"}, policy)
    assert problem is not None
    assert "vague 2.1" in problem and "read from 2.0" in problem


def test_exception_applies_only_to_its_package(policy) -> None:
    info = {"license": "LicenseRef-Vendor"}
    assert gate.check_package_license(pkg("vendor"), info, policy) is None
    assert gate.check_package_license(pkg("plain"), info, policy) is not None


def test_non_pypi_package_needs_clarify(policy) -> None:
    problem = gate.check_package_license(pkg("plain", from_pypi=False), None, policy)
    assert problem is not None and "not from PyPI" in problem


def test_check_licenses_skips_fetch_for_clarified_packages(policy) -> None:
    fetched: list[str] = []

    def fetch(package) -> dict[str, Any]:
        fetched.append(package.name)
        return {"license_expression": "LicenseRef-Vendor" if package.name == "vendor" else "MIT"}

    packages = [pkg("plain"), pkg("vague", "2.0"), pkg("vendor")]
    assert gate.check_licenses(packages, policy, fetch) == []
    assert sorted(fetched) == ["plain", "vendor"]


def test_stale_clarify_and_exception_entries_fail(policy) -> None:
    problems = gate.check_licenses([pkg("plain")], policy, lambda _: {"license_expression": "MIT"})
    assert problems == [
        "licenses.clarify entry for vague matches no locked package; remove the stale entry",
        "licenses.exceptions entry for vendor matches no locked package; remove the stale entry",
    ]


# -- Advisories ---------------------------------------------------------------


def report(*dependencies: dict[str, Any]) -> dict[str, Any]:
    return {"dependencies": list(dependencies), "fixes": []}


def vuln(id_: str, aliases: list[str] | None = None, fixes: list[str] | None = None) -> dict[str, Any]:
    return {"id": id_, "aliases": aliases or [], "fix_versions": fixes or [], "description": ""}


def test_ignored_advisory_passes(policy) -> None:
    audit = report({"name": "some-pkg", "version": "1", "vulns": [vuln("PYSEC-1")]})
    assert gate.evaluate_advisories(audit, policy.ignores) == []


def test_ignore_matches_an_alias(policy) -> None:
    audit = report({"name": "some_pkg", "version": "1", "vulns": [vuln("GHSA-x", aliases=["PYSEC-1"])]})
    assert gate.evaluate_advisories(audit, policy.ignores) == []


def test_ignore_is_scoped_to_its_package(policy) -> None:
    audit = report(
        {"name": "some-pkg", "version": "1", "vulns": [vuln("PYSEC-1")]},
        {"name": "other", "version": "2", "vulns": [vuln("PYSEC-1", fixes=["2.1"])]},
    )
    assert gate.evaluate_advisories(audit, policy.ignores) == ["other 2: PYSEC-1 (fixed in: 2.1)"]


def test_duplicate_reports_count_once(policy) -> None:
    audit = report({"name": "other", "version": "2", "vulns": [vuln("PYSEC-9"), vuln("PYSEC-9")]})
    assert gate.evaluate_advisories(audit, policy.ignores) == [
        "other 2: PYSEC-9 (fixed in: none published)",
        "advisories.ignore PYSEC-1 for some-pkg matches no reported advisory; remove the stale entry",
    ]


def test_unaudited_package_fails(policy) -> None:
    audit = report(
        {"name": "some-pkg", "version": "1", "vulns": [vuln("PYSEC-1")]},
        {"name": "private", "version": "0.1", "skip_reason": "not found on PyPI"},
    )
    assert gate.evaluate_advisories(audit, policy.ignores) == ["private 0.1: not audited (not found on PyPI)"]


def test_pip_audit_without_report_is_a_setup_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **_kwargs):
        return subprocess.CompletedProcess(command, 1, "", "network unreachable")

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    with pytest.raises(gate.SetupError, match="network unreachable"):
        gate.run_pip_audit(TOOL, [pkg("plain")])


def test_failing_pip_audit_is_a_setup_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_run(command, **_kwargs):
        return subprocess.CompletedProcess(command, 2, "", "no such option")

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    with pytest.raises(gate.SetupError, match="pip-audit@2.10.1 .* exited 2"):
        gate.run_pip_audit(TOOL, [pkg("plain")])


def stub_pip_audit(monkeypatch: pytest.MonkeyPatch, omit: str | None = None) -> list[list[str]]:
    """Report every requested pin as clean except `omit`; returns the pins of each run."""
    runs: list[list[str]] = []

    def fake_run(command, **_kwargs):
        pins = Path(command[command.index("--requirement") + 1]).read_text(encoding="utf-8").splitlines()
        runs.append(pins)
        split = [pin.split("==") for pin in pins]
        audit = report(*({"name": n, "version": v, "vulns": []} for n, v in split if n != omit))
        Path(command[command.index("--output") + 1]).write_text(json.dumps(audit), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, "", "")

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    return runs


NO_IGNORES = gate.Policy(ignores=(), allow=frozenset({"MIT"}), clarify={}, exceptions={})


def test_every_locked_version_is_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    """A name locked twice, as a resolution fork leaves it, is audited at both versions."""
    runs = stub_pip_audit(monkeypatch)
    packages = [pkg("forked", "1.0"), pkg("forked", "2.0"), pkg("plain")]
    assert gate.check_advisories(packages, NO_IGNORES, TOOL) == []
    assert runs == [["forked==1.0", "plain==1.0"], ["forked==2.0"]]


def test_package_missing_from_the_report_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    stub_pip_audit(monkeypatch, omit="dropped")
    assert gate.check_advisories([pkg("plain"), pkg("dropped")], NO_IGNORES, TOOL) == [
        "dropped 1.0: not audited (missing from pip-audit's report)"
    ]


def test_non_pypi_package_is_not_audited_by_name(monkeypatch: pytest.MonkeyPatch) -> None:
    runs = stub_pip_audit(monkeypatch)
    problems = gate.check_advisories([pkg("plain"), pkg("fork", from_pypi=False)], NO_IGNORES, TOOL)
    assert problems == ["fork 1.0: not audited (not from PyPI)"]
    assert runs == [["plain==1.0"]]


# -- PyPI metadata ------------------------------------------------------------


DROPPED = [http.client.RemoteDisconnected("closed"), ConnectionResetError("reset"), http.client.IncompleteRead(b"")]


@pytest.mark.parametrize("error", DROPPED, ids=lambda error: type(error).__name__)
def test_dropped_connection_is_retried(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    replies = [error, io.BytesIO(b'{"info": {"license": "MIT"}}')]

    def urlopen(*_args, **_kwargs):
        reply = replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        return reply

    monkeypatch.setattr(gate.time, "sleep", lambda _: None)
    monkeypatch.setattr(gate.urllib.request, "urlopen", urlopen)
    assert gate.fetch_pypi_info(pkg("plain")) == {"license": "MIT"}


@pytest.mark.parametrize("error", DROPPED, ids=lambda error: type(error).__name__)
def test_persistent_network_failure_is_a_setup_error(monkeypatch: pytest.MonkeyPatch, error: Exception) -> None:
    attempts: list[None] = []

    def urlopen(*_args, **_kwargs):
        attempts.append(None)
        raise error

    monkeypatch.setattr(gate.time, "sleep", lambda _: None)
    monkeypatch.setattr(gate.urllib.request, "urlopen", urlopen)
    with pytest.raises(gate.SetupError, match="cannot read PyPI metadata for plain 1.0"):
        gate.fetch_pypi_info(pkg("plain"))
    assert len(attempts) == gate.FETCH_ATTEMPTS


# -- Policy and lock loading --------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        ('[licenses]\nallow = [ "MIT" ]\n[advisories]\nignore = [ { id = "X", package = "p" } ]', "reason"),
        ("[licenses]\nallow = []", "non-empty list"),
        ('[licenses]\nallow = [ "MIT OR Zlib" ]', "one license per entry"),
        (
            '[licenses]\nallow = [ "MIT" ]\n'
            'clarify = [ { package = "p", version = "1", expression = "MIT OR", reason = "r" } ]',
            "clarify for p",
        ),
        (
            '[licenses]\nallow = [ "MIT" ]\nclarify = [ { package = "p", expression = "MIT", reason = "r" } ]',
            "non-empty string 'version'",
        ),
        ("[licenses\n", "cannot read policy"),
        ("[licenses]\nallow = [ 1 ]", "1 is not a string"),
        (
            '[licenses]\nallow = [ "MIT" ]\nclarify = [ { package = [ "p" ], expression = "MIT", reason = "r" } ]',
            "non-empty string 'package'",
        ),
        (
            '[licenses]\nallow = [ "MIT" ]\nexceptions = [ { package = "p", allow = "Zlib", reason = "r" } ]',
            "allow for p must be a non-empty list",
        ),
        (
            '[licenses]\nallow = [ "MIT" ]\n'
            'clarify = [ { package = "a-b", version = "1", expression = "MIT", reason = "r" },\n'
            '            { package = "A_b", version = "2", expression = "MIT", reason = "r" } ]',
            "licenses.clarify has two entries for a-b",
        ),
        (
            '[licenses]\nallow = [ "MIT" ]\n'
            'exceptions = [ { package = "p", allow = [ "Zlib" ], reason = "r" },\n'
            '               { package = "p", allow = [ "ISC" ], reason = "r" } ]',
            "licenses.exceptions has two entries for p",
        ),
    ],
)
def test_malformed_policy_is_rejected(tmp_path: Path, text: str, message: str) -> None:
    with pytest.raises(gate.SetupError, match=message):
        gate.load_policy(write(tmp_path, "policy.toml", text))


def test_read_lock_skips_the_workspace_project(tmp_path: Path) -> None:
    packages = gate.read_lock(write(tmp_path, "uv.lock", LOCK))
    assert [p.name for p in packages] == ["plain", "vague", "vendor"]
    assert all(p.from_pypi for p in packages)


@pytest.mark.parametrize("kind", ["editable", "virtual", "directory"])
def test_read_lock_keeps_other_local_sources(tmp_path: Path, kind: str) -> None:
    local = f'\n[[package]]\nname = "local"\nversion = "1.0"\nsource = {{ {kind} = "vendor/local" }}\n'
    packages = gate.read_lock(write(tmp_path, "uv.lock", LOCK + local))
    assert [p.name for p in packages if not p.from_pypi] == ["local"]


def test_read_lock_skips_a_virtual_root(tmp_path: Path) -> None:
    packages = gate.read_lock(write(tmp_path, "uv.lock", LOCK.replace("editable", "virtual")))
    assert [p.name for p in packages] == ["plain", "vague", "vendor"]


def test_committed_policy_loads() -> None:
    policy = gate.load_policy(REPO_ROOT / "python-deny.toml")
    assert "MIT" in policy.allow
    assert policy.ignores


# -- Entry point --------------------------------------------------------------


def test_main_audits_the_lock_it_is_given(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    runs = stub_pip_audit(monkeypatch)
    policy = write(tmp_path, "policy.toml", '[licenses]\nallow = [ "MIT" ]')
    lock = write(tmp_path, "candidate.lock", LOCK)
    pins = ["--pip-audit-version", "2.10.1", "--pip-audit-exclude-newer", "2026-12-09"]
    assert gate.main(["--policy", str(policy), "--lock", str(lock), "advisories", *pins]) == 0
    assert runs == [["plain==1.0", "vague==2.0", "vendor==3.0"]]


def test_main_reports_license_violations(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys) -> None:
    monkeypatch.setattr(gate, "fetch_pypi_info", lambda package: {"license_expression": "GPL-3.0-only"})
    policy = write(tmp_path, "policy.toml", POLICY)
    lock = write(tmp_path, "uv.lock", LOCK)
    status = gate.main(["--policy", str(policy), "--lock", str(lock), "licenses"])
    assert status == gate.EXIT_VIOLATION
    assert "plain 1.0: GPL-3.0-only" in capsys.readouterr().err


def test_main_returns_setup_status_on_bad_policy(tmp_path: Path, capsys) -> None:
    policy = write(tmp_path, "policy.toml", "[licenses]\nallow = []")
    status = gate.main(["--policy", str(policy), "--lock", str(write(tmp_path, "uv.lock", LOCK)), "licenses"])
    assert status == gate.EXIT_SETUP
    assert "error: licenses.allow must be a non-empty list" in capsys.readouterr().err
