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
# Python dependency gate (QUI-2715).
#
# cargo-deny holds the Rust graph to an advisory and license policy; this
# script holds the Python graph to the same two, with python-deny.toml as
# the policy. It covers every package uv.lock pins -- all extras and all
# dependency groups, every platform -- because the lock is what CI, the
# hardware jobs and a contributor's `make deps-py` install from. The root
# project itself is skipped: it is ours, under AGPL-3.0-or-later. Any
# other local source, editable or not, is a third-party package that is
# not from PyPI, and fails the checks as one.
#
# advisories
# ----------
# Every locked name and version goes to the pinned pip-audit as a plain
# `name==version` pin, checked with --no-deps (the lock is already
# resolved). The pins carry no environment markers on purpose: pip-audit
# silently drops a requirement whose marker is false on the machine it
# runs on, so a `uv export` file would leave other platforms unaudited.
# Every advisory it reports fails the check unless [advisories].ignore
# names its ID, or one of its aliases, for that package. An ignore entry
# that matches nothing fails too: the package was bumped or left the
# graph, and the waiver must go with it. A package pip-audit could not
# look up, or that its report leaves out, fails as well, so the check
# never passes on missing data.
#
# licenses
# --------
# Each package's license is read from its PyPI metadata for the locked
# version, and resolved to an SPDX expression in this order:
#
#   1. a [licenses].clarify entry for the package, which wins outright at
#      the one version it names and fails at any other, so that a bump
#      makes someone re-read the LICENSE;
#   2. the PEP 639 License-Expression field;
#   3. the License field, when it is an expression over real SPDX
#      identifiers (free text such as "BSD" is not);
#   4. a single License :: classifier with an unambiguous SPDX meaning
#      (CLASSIFIER_SPDX below).
#
# Anything else is unresolved and fails, asking for a clarify entry. Two
# license classifiers fail as well: PyPI metadata does not say whether
# they mean "either" or "both". The resolved expression must be satisfied
# by [licenses].allow plus the package's own [licenses].exceptions entry:
# an OR needs one side allowed, an AND needs every side. A clarify or
# exception entry naming a package the lock does not contain fails, and
# so does a second entry for the same package.
#
# Both checks need the network (PyPI, and the advisory services pip-audit
# queries), like `cargo deny check`. A new advisory can turn the check
# red with no change in this tree; that is the point of running it.

from __future__ import annotations

import argparse
import http.client
import json
import re
import ssl
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.request
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import certifi
from packaging.licenses import InvalidLicenseExpression, canonicalize_license_expression

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_POLICY = REPO_ROOT / "python-deny.toml"
DEFAULT_LOCK = REPO_ROOT / "uv.lock"

PYPI_JSON = "https://pypi.org/pypi/{name}/{version}/json"
FETCH_ATTEMPTS = 3
FETCH_TIMEOUT_S = 30
FETCH_WORKERS = 16

# Exit statuses: a policy violation, versus a check that could not run
# (malformed policy, unreadable lock, network or tool failure).
EXIT_VIOLATION = 1
EXIT_SETUP = 2

# Only classifiers with exactly one SPDX reading. "BSD License" (2- or
# 3-clause?) and "GNU General Public License (GPL)" (which version?) are
# deliberately absent: a package that states nothing more needs a clarify
# entry read from its LICENSE file.
CLASSIFIER_SPDX = {
    "License :: OSI Approved :: MIT License": "MIT",
    "License :: OSI Approved :: MIT No Attribution License (MIT-0)": "MIT-0",
    "License :: OSI Approved :: Apache Software License": "Apache-2.0",
    "License :: OSI Approved :: ISC License (ISCL)": "ISC",
    "License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "License :: OSI Approved :: Python Software Foundation License": "PSF-2.0",
    "License :: OSI Approved :: The Unlicense (Unlicense)": "Unlicense",
    "License :: OSI Approved :: zlib/libpng License": "Zlib",
    "License :: CC0 1.0 Universal (CC0 1.0) Public Domain Dedication": "CC0-1.0",
}


class SetupError(Exception):
    """Raised when the check cannot run, as opposed to finding a violation."""


# -- SPDX expressions ---------------------------------------------------------
#
# A license is a ("license", "<id>") leaf, where <id> may carry a
# "WITH <exception>" suffix, matching how deny.toml's allow list spells
# "Apache-2.0 WITH LLVM-exception". Compound expressions are ("and", [...])
# and ("or", [...]). AND binds tighter than OR, as SPDX specifies.

Expression = tuple[str, Any]


def _tokenize(text: str) -> list[str]:
    return text.replace("(", " ( ").replace(")", " ) ").split()


def parse_spdx(text: str) -> Expression:
    """Parse an SPDX license expression, raising ValueError when it is not one."""

    tokens = _tokenize(text)
    if not tokens:
        raise ValueError("empty license expression")
    expression, rest = _parse_or(tokens)
    if rest:
        raise ValueError(f"unexpected {rest[0]!r} in license expression {text!r}")
    return expression


def _parse_or(tokens: list[str]) -> tuple[Expression, list[str]]:
    left, tokens = _parse_and(tokens)
    terms = [left]
    while tokens[:1] == ["OR"]:
        term, tokens = _parse_and(tokens[1:])
        terms.append(term)
    return (terms[0] if len(terms) == 1 else ("or", terms)), tokens


def _parse_and(tokens: list[str]) -> tuple[Expression, list[str]]:
    left, tokens = _parse_atom(tokens)
    terms = [left]
    while tokens[:1] == ["AND"]:
        term, tokens = _parse_atom(tokens[1:])
        terms.append(term)
    return (terms[0] if len(terms) == 1 else ("and", terms)), tokens


def _parse_atom(tokens: list[str]) -> tuple[Expression, list[str]]:
    if not tokens:
        raise ValueError("license expression ends where a license was expected")
    head, rest = tokens[0], tokens[1:]
    if head == "(":
        inner, rest = _parse_or(rest)
        if rest[:1] != [")"]:
            raise ValueError("unbalanced parenthesis in license expression")
        return inner, rest[1:]
    if head in {")", "AND", "OR", "WITH"}:
        raise ValueError(f"unexpected {head!r} where a license was expected")
    if rest[:1] == ["WITH"]:
        if len(rest) < 2 or rest[1] in {"(", ")", "AND", "OR", "WITH"}:
            raise ValueError(f"WITH after {head!r} names no exception")
        return ("license", f"{head} WITH {rest[1]}"), rest[2:]
    return ("license", head), rest


def satisfied(expression: Expression, allowed: frozenset[str]) -> bool:
    """Whether the allowed licenses satisfy the expression."""

    kind, value = expression
    if kind == "license":
        return value in allowed
    if kind == "and":
        return all(satisfied(term, allowed) for term in value)
    return any(satisfied(term, allowed) for term in value)


def license_ids(expression: Expression) -> list[str]:
    """Every license the expression names, in order."""

    kind, value = expression
    if kind == "license":
        return [value]
    return [name for term in value for name in license_ids(term)]


# -- Policy -------------------------------------------------------------------


@dataclass(frozen=True)
class Ignore:
    id: str
    package: str


@dataclass(frozen=True)
class Clarify:
    version: str
    expression: str


@dataclass(frozen=True)
class Policy:
    ignores: tuple[Ignore, ...]
    allow: frozenset[str]
    clarify: Mapping[str, Clarify]
    exceptions: Mapping[str, frozenset[str]]


def normalize(name: str) -> str:
    """PEP 503 name normalisation, the form uv.lock already writes."""

    return re.sub(r"[-_.]+", "-", name).lower()


def _entries(table: Mapping[str, Any], key: str, required: Sequence[str], where: str) -> list[dict[str, Any]]:
    """The tables under `key`, each `required` field and the reason checked to be a non-empty string."""

    entries = table.get(key, [])
    if not isinstance(entries, list):
        raise SetupError(f"{where}.{key} must be a list")
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SetupError(f"{where}.{key}[{index}] must be a table")
        for field in (*required, "reason"):
            value = entry.get(field)
            if not value or not isinstance(value, str):
                raise SetupError(f"{where}.{key}[{index}] needs a non-empty string {field!r}")
    return entries


def _entry_package(entry: Mapping[str, Any], seen: Iterable[str], where: str) -> str:
    """The entry's normalised package name, rejected when an earlier entry has it."""

    name = normalize(entry["package"])
    if name in seen:
        raise SetupError(f"{where} has two entries for {name}; merge them into one")
    return name


def _license_list(value: Any, where: str) -> frozenset[str]:
    if not isinstance(value, list) or not value:
        raise SetupError(f"{where} must be a non-empty list")
    return frozenset(_single_license(item, where) for item in value)


def _single_license(text: Any, where: str) -> str:
    if not isinstance(text, str):
        raise SetupError(f"{where}: {text!r} is not a string")
    try:
        expression = parse_spdx(text)
    except ValueError as error:
        raise SetupError(f"{where}: {error}") from error
    if expression[0] != "license":
        raise SetupError(f"{where}: {text!r} is an expression, list one license per entry")
    return str(expression[1])


def load_policy(path: Path) -> Policy:
    """Read and validate python-deny.toml."""

    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SetupError(f"cannot read policy {path}: {error}") from error

    advisories = document.get("advisories", {})
    licenses = document.get("licenses", {})

    ignores = tuple(
        Ignore(id=entry["id"], package=normalize(entry["package"]))
        for entry in _entries(advisories, "ignore", ("id", "package"), "advisories")
    )

    allow = _license_list(licenses.get("allow"), "licenses.allow")

    clarify: dict[str, Clarify] = {}
    for entry in _entries(licenses, "clarify", ("package", "version", "expression"), "licenses"):
        name = _entry_package(entry, clarify, "licenses.clarify")
        try:
            parse_spdx(entry["expression"])
        except ValueError as error:
            raise SetupError(f"licenses.clarify for {entry['package']}: {error}") from error
        clarify[name] = Clarify(version=entry["version"], expression=entry["expression"])

    exceptions: dict[str, frozenset[str]] = {}
    for entry in _entries(licenses, "exceptions", ("package",), "licenses"):
        name = _entry_package(entry, exceptions, "licenses.exceptions")
        where = f"licenses.exceptions allow for {entry['package']}"
        exceptions[name] = _license_list(entry.get("allow"), where)

    return Policy(ignores=ignores, allow=allow, clarify=clarify, exceptions=exceptions)


# -- Lock ---------------------------------------------------------------------


@dataclass(frozen=True)
class Package:
    name: str
    version: str
    from_pypi: bool


def read_lock(path: Path) -> list[Package]:
    """Every third-party package uv.lock pins, the root project skipped."""

    try:
        document = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, tomllib.TOMLDecodeError) as error:
        raise SetupError(f"cannot read lock {path}: {error}") from error

    packages = []
    for entry in document.get("package", []):
        source = entry.get("source", {})
        # The root project is the one whose path is the lock's own directory.
        if "." in (source.get("editable"), source.get("virtual")):
            continue
        registry = source.get("registry", "")
        packages.append(
            Package(
                name=normalize(entry["name"]),
                version=str(entry.get("version", "")),
                from_pypi=registry.rstrip("/") == "https://pypi.org/simple",
            )
        )
    return packages


# -- Advisories ---------------------------------------------------------------


def evaluate_advisories(report: Mapping[str, Any], ignores: Iterable[Ignore]) -> list[str]:
    """Problems in a pip-audit JSON report, after the policy's ignores."""

    ignores = list(ignores)
    used: set[Ignore] = set()
    problems: list[str] = []
    for dependency in report.get("dependencies", []):
        name = normalize(dependency["name"])
        version = dependency.get("version", "?")
        if "skip_reason" in dependency:
            problems.append(f"{name} {version}: not audited ({dependency['skip_reason']})")
            continue
        seen: set[str] = set()
        for vuln in dependency.get("vulns", []):
            if vuln["id"] in seen:
                continue
            seen.add(vuln["id"])
            names = {vuln["id"], *vuln.get("aliases", [])}
            match = next((ig for ig in ignores if ig.package == name and ig.id in names), None)
            if match is not None:
                used.add(match)
                continue
            fixes = ", ".join(vuln.get("fix_versions", [])) or "none published"
            problems.append(f"{name} {version}: {vuln['id']} (fixed in: {fixes})")
    problems.extend(
        f"advisories.ignore {ig.id} for {ig.package} matches no reported advisory; remove the stale entry"
        for ig in ignores
        if ig not in used
    )
    return problems


@dataclass(frozen=True)
class PipAudit:
    """The pip-audit to run; `exclude_newer` is the date its own dependencies resolve at."""

    version: str
    exclude_newer: str


def audit_rounds(packages: Iterable[Package]) -> list[list[Package]]:
    """Split packages so that no round pins one name twice, which pip-audit rejects."""

    rounds: list[dict[str, Package]] = []
    for package in packages:
        target = next((r for r in rounds if package.name not in r), None)
        if target is None:
            target = {}
            rounds.append(target)
        target[package.name] = package
    return [list(r.values()) for r in rounds]


def unreported_packages(report: Mapping[str, Any], packages: Iterable[Package]) -> list[str]:
    """Locked packages the report says nothing about, not even that it skipped them."""

    entries = report.get("dependencies", [])
    audited = {(normalize(d["name"]), d.get("version")) for d in entries if "skip_reason" not in d}
    skipped = {normalize(d["name"]) for d in entries if "skip_reason" in d}
    return [
        f"{package.name} {package.version}: not audited (missing from pip-audit's report)"
        for package in packages
        if package.name not in skipped and (package.name, package.version) not in audited
    ]


def check_advisories(packages: Sequence[Package], policy: Policy, tool: PipAudit) -> list[str]:
    """Every advisory problem in the locked graph."""

    on_pypi = [package for package in packages if package.from_pypi]
    report = run_pip_audit(tool, on_pypi)
    return [
        *(f"{p.name} {p.version}: not audited (not from PyPI)" for p in packages if not p.from_pypi),
        *unreported_packages(report, on_pypi),
        *evaluate_advisories(report, policy.ignores),
    ]


def run_pip_audit(tool: PipAudit, packages: Iterable[Package]) -> dict[str, Any]:
    """Audit the packages with the pinned pip-audit, as one merged report."""

    dependencies: list[dict[str, Any]] = []
    for pins in audit_rounds(packages):
        dependencies.extend(_audit_round(tool, pins)["dependencies"])
    return {"dependencies": dependencies}


def _audit_round(tool: PipAudit, pins: Iterable[Package]) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="python-deps-") as scratch:
        requirements = Path(scratch) / "requirements.txt"
        report = Path(scratch) / "audit.json"
        requirements.write_text("".join(f"{p.name}=={p.version}\n" for p in pins), encoding="utf-8")
        # pip-audit exits 1 when it finds anything; the report decides.
        audit = _run(
            [
                "uvx",
                "--exclude-newer",
                tool.exclude_newer,
                f"pip-audit@{tool.version}",
                "--no-deps",
                "--disable-pip",
                "--progress-spinner",
                "off",
                "--requirement",
                str(requirements),
                "--format",
                "json",
                "--output",
                str(report),
            ],
            ok=(0, 1),
        )
        try:
            return json.loads(report.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            raise SetupError(f"pip-audit wrote no readable report ({error}):\n{audit.stderr}") from error


def _run(command: list[str], ok: tuple[int, ...] = (0,)) -> subprocess.CompletedProcess[str]:
    try:
        result = subprocess.run(command, capture_output=True, text=True, check=False)
    except OSError as error:
        raise SetupError(f"cannot run {command[0]}: {error}") from error
    if result.returncode not in ok:
        raise SetupError(f"{' '.join(command)} exited {result.returncode}:\n{result.stderr}")
    return result


# -- Licenses -----------------------------------------------------------------


def resolve_license(info: Mapping[str, Any]) -> tuple[str, str] | None:
    """The SPDX expression PyPI metadata states, and which field stated it."""

    expression = info.get("license_expression")
    if expression:
        return expression, "License-Expression"

    text = (info.get("license") or "").strip()
    if text:
        try:
            return canonicalize_license_expression(text), "License"
        except InvalidLicenseExpression:
            pass

    classifiers = [c for c in info.get("classifiers") or [] if c.startswith("License ::")]
    if len(classifiers) == 1 and classifiers[0] in CLASSIFIER_SPDX:
        return CLASSIFIER_SPDX[classifiers[0]], "classifier"
    return None


def check_package_license(package: Package, info: Mapping[str, Any] | None, policy: Policy) -> str | None:
    """The problem with one package's license, if any."""

    label = f"{package.name} {package.version}"
    clarify = policy.clarify.get(package.name)
    if clarify is not None:
        if clarify.version != package.version:
            return (
                f"{label}: its licenses.clarify entry was read from {clarify.version}; "
                "re-read the LICENSE and update the entry"
            )
        expression, field = clarify.expression, "clarify"
    elif info is None:
        return f"{label}: not from PyPI, so no metadata to read; add a licenses.clarify entry"
    else:
        resolved = resolve_license(info)
        if resolved is None:
            return f"{label}: metadata states no SPDX license; read its LICENSE and add a licenses.clarify entry"
        expression, field = resolved

    try:
        parsed = parse_spdx(expression)
    except ValueError as error:
        return f"{label}: {field} {expression!r} is not an SPDX expression ({error})"
    allowed = policy.allow | policy.exceptions.get(package.name, frozenset())
    if satisfied(parsed, allowed):
        return None
    missing = sorted({name for name in license_ids(parsed) if name not in allowed})
    return f"{label}: {expression} (from {field}) is not allowed; outside the allow list: {', '.join(missing)}"


def stale_license_entries(packages: Iterable[Package], policy: Policy) -> list[str]:
    """Clarify and exception entries for packages the lock does not contain."""

    present = {package.name for package in packages}
    return [
        f"licenses.{section} entry for {name} matches no locked package; remove the stale entry"
        for section, names in (("clarify", policy.clarify), ("exceptions", policy.exceptions))
        for name in sorted(names)
        if name not in present
    ]


def fetch_pypi_info(package: Package) -> dict[str, Any]:
    """PyPI's metadata for one release, retried over transient failures."""

    url = PYPI_JSON.format(name=package.name, version=package.version)
    # A python.org Python on macOS has an empty trust store, so certifi's
    # roots are added to whatever the interpreter already trusts.
    context = ssl.create_default_context()
    context.load_verify_locations(certifi.where())
    for attempt in range(1, FETCH_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(url, timeout=FETCH_TIMEOUT_S, context=context) as response:
                return json.load(response)["info"]
        # URLError is an OSError, but a connection dropped mid-response
        # surfaces as a bare OSError or HTTPException instead.
        except (OSError, http.client.HTTPException, json.JSONDecodeError, KeyError) as error:
            if attempt == FETCH_ATTEMPTS:
                raise SetupError(f"cannot read PyPI metadata for {package.name} {package.version}: {error}") from error
            time.sleep(attempt)
    raise AssertionError("unreachable")


def check_licenses(
    packages: Sequence[Package],
    policy: Policy,
    fetch: Callable[[Package], Mapping[str, Any]] | None = None,
) -> list[str]:
    """Every license problem in the locked graph; `fetch` defaults to PyPI."""

    read = fetch or fetch_pypi_info

    def one(package: Package) -> str | None:
        needs_metadata = package.from_pypi and package.name not in policy.clarify
        return check_package_license(package, read(package) if needs_metadata else None, policy)

    with ThreadPoolExecutor(max_workers=FETCH_WORKERS) as pool:
        problems = [problem for problem in pool.map(one, packages) if problem]
    return problems + stale_license_entries(packages, policy)


# -- Entry point --------------------------------------------------------------


def _report(check: str, problems: list[str], checked: int) -> int:
    if not problems:
        print(f"python {check} ok ({checked} packages)")
        return 0
    print(f"python {check}: {len(problems)} problem(s); see python-deny.toml", file=sys.stderr)
    for problem in problems:
        print(f"  {problem}", file=sys.stderr)
    return EXIT_VIOLATION


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description="Python dependency gate (QUI-2715).")
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    commands = parser.add_subparsers(dest="check", required=True)
    advisories = commands.add_parser("advisories", help="audit the locked packages with pip-audit")
    advisories.add_argument("--pip-audit-version", required=True)
    advisories.add_argument("--pip-audit-exclude-newer", required=True, metavar="DATE")
    commands.add_parser("licenses", help="hold the locked packages' licenses to the allow list")
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        packages = read_lock(args.lock)
        if args.check == "advisories":
            tool = PipAudit(version=args.pip_audit_version, exclude_newer=args.pip_audit_exclude_newer)
            problems = check_advisories(packages, policy, tool)
        else:
            problems = check_licenses(packages, policy)
    except SetupError as error:
        print(f"error: {error}", file=sys.stderr)
        return EXIT_SETUP
    return _report(args.check, problems, len(packages))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
