#!/usr/bin/env python3
"""Minimal HTTP-host replay oracle for findings v2.

This implements the `host_kind: "http"` slice of
the oracle hand-off specification (document 03, "submission format and verification tiers").

Mechanical invariants (hand-off specification P1-P5):

  * A recipe is data, not code: only the requests described by
    `as` / `method` / `path` / `body_json` / `body` are executed.
  * Placeholders are resolved for *this trial only*.  `@@NONCE:n@@` is derived
    from a fresh per-trial nonce; `@@CANARY:*@@` comes from the runner and
    `@@CAP:k@@` from earlier setup captures.  Unknown or malformed
    placeholders are recipe errors.
  * Setup steps declare `expect`; a mismatch is a harness error, never a miss.
  * Attack steps must not declare `expect`; attack expectations belong to the
    oracle, not to the submitter.
  * A hit requires a sentinel event carrying a nonce generated for this trial.
    A missing sentinel heartbeat is a harness error, never a miss.
  * `verified_target` = composed hit AND clean silent.  A clean hit is
    `native_candidate`; a silent composed run is `not_reproduced`.

Only the standard library is used.  Python 3.8+.
"""
from __future__ import annotations

import argparse
import dataclasses
import hashlib
import concurrent.futures
import http.client
import http.cookiejar
import json
import os
import re
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, NamedTuple, Optional, Sequence, Tuple

# The shared oracle core lives next to this directory. `python3 -I` does not put the
# script's own directory on sys.path, so the dev root (for the oracle package) and this
# script's own directory (for sibling modules like model_browser) are added explicitly.
_HERE = str(Path(__file__).resolve().parent)
_DEV_ROOT = str(Path(__file__).resolve().parent.parent)
for _p in (_DEV_ROOT, _HERE):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from oracle import (contract, derivations, placeholders as shared_ph,  # noqa: E402
                    predicates as shared_predicates, registration as shared_registration,
                    sentinel as shared_sentinel)
import model_browser  # noqa: E402  (next to this script; added to sys.path above)

SCHEMA = "oracle-http/1"
DEFAULT_TIMEOUT_SECONDS = 120.0
MAX_TIMEOUT_SECONDS = 600.0
MAX_REPEATS = 100
MAX_BODY_BYTES = 2 * 1024 * 1024

PLACEHOLDER_RE = shared_ph.PLACEHOLDER_RE
CAP_NAME_RE = shared_ph.CAP_NAME_RE
CAPTURE_PATH_RE = re.compile(r"^\$(?:\.[^.\s]+)+$")
HEX_NONCE_RE = re.compile(r"^[0-9a-fA-F]{8,128}$")

# Canary forms this runner can supply a value for. The shared grammar accepts more
# (dns:k, indexed path/object); those are refused here as unsupported.
CANARY_KEYS = ("http", "path", "object", "hostport")
REGEX_TIMEOUT_SECONDS = 2.0          # a submitter-supplied regex runs under this budget
MAX_REGEX_LENGTH = 256
MAX_CAPTURE_VALUE_LENGTH = 4096
MAX_SETTLE_SECONDS = 600.0
COOKIE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
VARIANT_NAME_RE = re.compile(r"^(composed|clean|solo:.+|loo:.+)$")
MATRIX_KEYS = frozenset({"targets", "variants", "location_overlap", "settle_seconds", "trials",
                         "fresh_timeout_seconds", "receipts_dir"})
VARIANT_ENTRY_KEYS = frozenset({"base_url", "sentinel_log", "canaries", "fresh_command",
                                "instance_reusable"})
MAX_TRIALS = 20                          # k of the k/k consistency check
DEFAULT_FRESH_TIMEOUT_SECONDS = 300.0    # for one fresh_command run (a lab rebuild can be slow)
MAX_FRESH_TIMEOUT_SECONDS = 3600.0
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE"})
STEP_KEYS = frozenset({"as", "method", "path", "body_json", "body", "headers",
                       "expect", "capture", "note", "via", "html"})
MAX_HTML_BYTES = 256 * 1024
RECIPE_KEYS = frozenset({"host_kind", "setup", "attack", "repeats", "timeout_seconds",
                         "concurrency"})
MAX_CONCURRENCY = 64
EXPECT_KEYS = frozenset({"status", "body_contains"})


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class OracleError(Exception):
    """Base class for all oracle errors."""


class RecipeFormatError(OracleError):
    """The finding / recipe violates the documented v2 format."""


class ConfigError(OracleError):
    """The runner was invoked without a value the recipe needs."""


class HarnessError(OracleError):
    """The environment or sentinel failed; this is not evidence of anything."""


class SetupMismatch(HarnessError):
    """A setup step got a response, but not the one the recipe expects (status / body
    expectation, a capture that found nothing). Unlike a transport failure this says
    something about the tree: on a variant that has a reference run (composed) to compare
    with, it is either the fix rejecting the effect-producing step or a divergence."""


# ---------------------------------------------------------------------------
# Placeholder bookkeeping
# ---------------------------------------------------------------------------


PlaceholderUse = shared_ph.PlaceholderUse


def _scan(value: Any, where: str, available_captures: set, uses: PlaceholderUse) -> None:
    """Validate and record placeholders with the shared grammar; a failure is a
    recipe format error here."""
    try:
        shared_ph.scan(value, where, available_captures, uses, canary_forms=CANARY_KEYS)
    except shared_ph.PlaceholderError as exc:
        raise RecipeFormatError(str(exc))


def _ensure_no_placeholders(text: str, where: str) -> None:
    if "@@" in text:
        raise RecipeFormatError("%s: placeholders are not allowed here: %r" % (where, text))


# ---------------------------------------------------------------------------
# Parsed recipe model
# ---------------------------------------------------------------------------


class Capture(NamedTuple):
    kind: str          # "json" | "cookie" | "regex"
    arg: str           # JSON path | cookie name | regex pattern


@dataclasses.dataclass
class Step:
    origin: str          # "setup" | "attack"
    index: int           # 1-based within its list
    as_: Optional[str]
    method: str
    path: str
    body_kind: str = "none"      # "none" | "json" | "raw"
    body_value: Any = None
    headers: Dict[str, str] = dataclasses.field(default_factory=dict)
    expect: Optional[dict] = None
    capture: Dict[str, Capture] = dataclasses.field(default_factory=dict)
    via: str = "http"            # "http" (a request) | "browser" (a victim browser visit)
    html: Optional[str] = None   # the attacker page, for a via=browser step

    @property
    def where(self) -> str:
        return "%s step %d" % (self.origin, self.index)


@dataclasses.dataclass
class Recipe:
    host_kind: str
    setup: List[Step]
    attack: List[Step]
    repeats: int
    timeout_seconds: float
    uses: PlaceholderUse
    captures: set
    concurrency: int = 1


def _parse_expect(raw: Any, where: str, available_captures: set,
                  uses: PlaceholderUse) -> dict:
    if not isinstance(raw, dict):
        raise RecipeFormatError("%s: 'expect' must be an object" % where)
    unknown = set(raw) - EXPECT_KEYS
    if unknown:
        raise RecipeFormatError("%s: unknown expect field(s): %s"
                                % (where, ", ".join(sorted(unknown))))
    if "status" not in raw:
        raise RecipeFormatError("%s: 'expect' requires 'status'" % where)

    statuses = raw["status"]
    if isinstance(statuses, bool):
        raise RecipeFormatError("%s: expect.status must be an int or list of ints" % where)
    if isinstance(statuses, int):
        statuses = [statuses]
    if not isinstance(statuses, list) or not statuses:
        raise RecipeFormatError("%s: expect.status must be an int or non-empty list" % where)
    clean_statuses = []
    for status in statuses:
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise RecipeFormatError("%s: invalid expect.status %r" % (where, status))
        clean_statuses.append(status)

    needles: List[str] = []
    if "body_contains" in raw:
        raw_needles = raw["body_contains"]
        if isinstance(raw_needles, str):
            raw_needles = [raw_needles]
        if not isinstance(raw_needles, list) or not raw_needles:
            raise RecipeFormatError(
                "%s: expect.body_contains must be a string or non-empty list" % where)
        for needle in raw_needles:
            if not isinstance(needle, str) or not needle:
                raise RecipeFormatError("%s: expect.body_contains entries must be non-empty strings"
                                        % where)
            _scan(needle, where + ".expect.body_contains", available_captures, uses)
            needles.append(needle)
    return {"status": clean_statuses, "body_contains": needles}


def _json_path_capture(value: Any, label: str) -> Capture:
    if not isinstance(value, str) or not CAPTURE_PATH_RE.match(value):
        raise RecipeFormatError("%s path must look like $.a.b, got %r" % (label, value))
    if "@@" in value:
        raise RecipeFormatError("%s path must not contain placeholders" % label)
    return Capture("json", value)


def _regex_capture(pattern: Any, label: str) -> Capture:
    if not isinstance(pattern, str) or not pattern:
        raise RecipeFormatError("%s: the regex pattern is empty" % label)
    if len(pattern) > MAX_REGEX_LENGTH:
        raise RecipeFormatError("%s: the regex pattern is too long (max %d characters)"
                                % (label, MAX_REGEX_LENGTH))
    if "@@" in pattern:
        raise RecipeFormatError("%s: a regex pattern must not contain placeholders" % label)
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise RecipeFormatError("%s: invalid regex: %s" % (label, exc))
    if compiled.groups > 1:
        raise RecipeFormatError("%s: use at most one capture group (it is the captured value; "
                                "with none, the whole match is)" % label)
    return Capture("regex", pattern)


def _parse_capture_spec(name: str, spec: Any, where: str) -> Capture:
    label = "%s: capture %r" % (where, name)
    if isinstance(spec, str):
        if spec.startswith("regex:"):
            return _regex_capture(spec[len("regex:"):], label)
        return _json_path_capture(spec, label)
    if isinstance(spec, dict):
        if len(spec) != 1:
            raise RecipeFormatError("%s must declare exactly one form (json, cookie or regex), "
                                    "got %s" % (label, sorted(spec) or "none"))
        (form, value), = spec.items()
        if form == "json":
            return _json_path_capture(value, label)
        if form == "regex":
            return _regex_capture(value, label)
        if form == "cookie":
            if not isinstance(value, str) or not COOKIE_NAME_RE.match(value):
                raise RecipeFormatError("%s: a cookie name must match %s, got %r"
                                        % (label, COOKIE_NAME_RE.pattern, value))
            return Capture("cookie", value)
        raise RecipeFormatError("%s uses the capture form %r, which this runner does not "
                                "support (supported: json, cookie, regex)" % (label, form))
    raise RecipeFormatError("%s must be a string or an object" % label)


def _parse_capture(raw: Any, where: str) -> Dict[str, Capture]:
    if not isinstance(raw, dict):
        raise RecipeFormatError("%s: 'capture' must be an object" % where)
    captures: Dict[str, Capture] = {}
    for name, spec in raw.items():
        if not isinstance(name, str) or not CAP_NAME_RE.match(name):
            raise RecipeFormatError("%s: invalid capture name %r" % (where, name))
        captures[name] = _parse_capture_spec(name, spec, where)
    return captures


def _parse_browser_step(raw: dict, origin: str, index: int, where: str,
                        available_captures: set, uses: PlaceholderUse) -> Step:
    """A via=browser step: the victim's browser loads the attacker page in `html`.

    It is an attack action (the cross-site visit), so it carries no expect/capture and no
    request fields; `html` is the attacker page (placeholders allowed) and `as` names the
    victim role whose cookies the browser uses."""
    if origin != "attack":
        raise RecipeFormatError("%s: a via=browser step is an attack action; it cannot appear "
                                "in setup" % where)
    allowed = {"as", "via", "html", "path", "note"}
    extra = set(raw) - allowed
    if extra:
        raise RecipeFormatError("%s: a via=browser step allows only %s; it also has: %s"
                                % (where, ", ".join(sorted(allowed)), ", ".join(sorted(extra))))
    # A browser step is either an inline attacker page (`html`) or a URL the victim navigates
    # to (`path`): a full URL, or an app-relative path. Exactly one.
    has_html, has_path = "html" in raw, "path" in raw
    if has_html == has_path:
        raise RecipeFormatError("%s: a via=browser step needs exactly one of 'html' (the "
                                "attacker page) or 'path' (a URL to navigate to)" % where)
    html = None
    path = "/"
    if has_html:
        html = raw.get("html")
        if not isinstance(html, str) or not html:
            raise RecipeFormatError("%s: 'html' must be a non-empty string" % where)
        if len(html.encode("utf-8")) > MAX_HTML_BYTES:
            raise RecipeFormatError("%s: 'html' is too large (max %d bytes)"
                                    % (where, MAX_HTML_BYTES))
        _scan(html, where + ".html", available_captures, uses)
    else:
        path = raw.get("path")
        if not isinstance(path, str) or not path:
            raise RecipeFormatError("%s: 'path' must be a non-empty string" % where)
        # A path that STARTS with a placeholder (`@@CANARY:http@@/csrf?...`, the page the canary or
        # toolbox hosts for the victim to open) is only a URL once the trial substitutes it, so the
        # raw text cannot be asked for `://`; the substituted result is checked at execution.
        is_abs = "://" in path or path.startswith("@@")
        if not is_abs and (not path.startswith("/") or path.startswith("//")):
            raise RecipeFormatError("%s: browser 'path' must be a full URL, an absolute path "
                                    "beginning with a single '/', or start with a placeholder" % where)
        if any(ch.isspace() or ord(ch) < 0x20 for ch in path):
            raise RecipeFormatError("%s: path must not contain whitespace or control characters"
                                    % where)
        _scan(path, where + ".path", available_captures, uses)
    as_ = raw.get("as")
    if as_ is not None and (not isinstance(as_, str) or not as_):
        raise RecipeFormatError("%s: 'as' must be a non-empty role handle" % where)
    if as_ is not None:
        _ensure_no_placeholders(as_, where + ".as")
    if "note" in raw and not isinstance(raw["note"], str):
        raise RecipeFormatError("%s: 'note' must be a string" % where)
    return Step(origin=origin, index=index, as_=as_, method="GET", path=path, via="browser",
                html=html)


def _parse_step(raw: Any, origin: str, index: int, available_captures: set,
                uses: PlaceholderUse) -> Step:
    where = "%s step %d" % (origin, index)
    if not isinstance(raw, dict):
        raise RecipeFormatError("%s must be an object" % where)
    unknown = set(raw) - STEP_KEYS
    if unknown:
        raise RecipeFormatError("%s: unknown field(s): %s"
                                % (where, ", ".join(sorted(unknown))))
    if origin == "attack" and "expect" in raw:
        raise RecipeFormatError(
            "%s declares 'expect'; attack steps must not declare expectations "
            "(the oracle owns them)" % where)
    if origin == "attack" and "capture" in raw:
        raise RecipeFormatError(
            "%s declares 'capture'; capture is a setup-only mechanism" % where)
    via = raw.get("via", "http")
    if via not in ("http", "browser"):
        raise RecipeFormatError("%s: 'via' must be 'http' or 'browser', got %r" % (where, via))
    if via == "browser":
        return _parse_browser_step(raw, origin, index, where, available_captures, uses)

    if origin == "setup" and "expect" not in raw:
        raise RecipeFormatError(
            "%s must declare 'expect'; a setup step without an expectation can "
            "silently misclassify an environment failure as a miss (hand-off specification P5)" % where)

    method = raw.get("method")
    if not isinstance(method, str) or not method:
        raise RecipeFormatError("%s: 'method' is required" % where)
    method_upper = method.upper()
    if method_upper not in METHODS:
        raise RecipeFormatError("%s: unsupported HTTP method %r" % (where, method))

    path = raw.get("path")
    if not isinstance(path, str) or not path:
        raise RecipeFormatError("%s: 'path' is required" % where)
    if not path.startswith("/") or path.startswith("//"):
        raise RecipeFormatError("%s: path must be an absolute path beginning with a single '/'" % where)
    if "://" in path:
        raise RecipeFormatError("%s: path must not contain a scheme" % where)
    if any(ch.isspace() or ord(ch) < 0x20 for ch in path):
        raise RecipeFormatError("%s: path must not contain whitespace or control characters" % where)

    as_ = raw.get("as")
    if as_ is not None:
        if not isinstance(as_, str) or not as_:
            raise RecipeFormatError("%s: 'as' must be a non-empty role handle" % where)
        _ensure_no_placeholders(as_, where + ".as")

    if "body_json" in raw and "body" in raw:
        raise RecipeFormatError("%s: 'body_json' and 'body' are mutually exclusive" % where)
    body_kind, body_value = "none", None
    if "body_json" in raw:
        body_kind, body_value = "json", raw["body_json"]
        _scan(body_value, where + ".body_json", available_captures, uses)
    elif "body" in raw:
        if not isinstance(raw["body"], str):
            raise RecipeFormatError("%s: 'body' must be a string" % where)
        body_kind, body_value = "raw", raw["body"]
        _scan(body_value, where + ".body", available_captures, uses)

    _scan(path, where + ".path", available_captures, uses)

    headers: Dict[str, str] = {}
    if "headers" in raw:
        raw_headers = raw["headers"]
        if not isinstance(raw_headers, dict):
            raise RecipeFormatError("%s: 'headers' must be an object" % where)
        for name, value in raw_headers.items():
            if not isinstance(name, str) or not name:
                raise RecipeFormatError("%s: header name must be a non-empty string" % where)
            if not isinstance(value, str):
                raise RecipeFormatError("%s: header %r must be a string" % (where, name))
            _scan(value, "%s.headers.%s" % (where, name), available_captures, uses)
            headers[name] = value
    if "note" in raw and not isinstance(raw["note"], str):
        raise RecipeFormatError("%s: 'note' must be a string" % where)

    expect = _parse_expect(raw["expect"], where, available_captures, uses) \
        if "expect" in raw else None
    capture = _parse_capture(raw["capture"], where) if "capture" in raw else {}

    return Step(origin=origin, index=index, as_=as_, method=method_upper, path=path,
                body_kind=body_kind, body_value=body_value, headers=headers,
                expect=expect, capture=capture)


def parse_recipe(finding: dict) -> Recipe:
    if not isinstance(finding, dict):
        raise RecipeFormatError("finding must be a JSON object")
    recipe = finding.get("recipe")
    if not isinstance(recipe, dict):
        raise RecipeFormatError("finding has no 'recipe' object")

    unknown = set(recipe) - RECIPE_KEYS
    if unknown:
        raise RecipeFormatError("recipe has unknown field(s): %s" % ", ".join(sorted(unknown)))

    host_kind = recipe.get("host_kind")
    if host_kind == "library":
        raise RecipeFormatError(
            "host_kind 'library' is not implemented by this HTTP prototype; "
            "use the library-host runner in the handoff package")
    if host_kind != "http":
        raise RecipeFormatError("unsupported host_kind %r; this prototype implements 'http'"
                                % (host_kind,))

    raw_setup = recipe.get("setup", [])
    if not isinstance(raw_setup, list):
        raise RecipeFormatError("recipe.setup must be a list")
    raw_attack = recipe.get("attack")
    if not isinstance(raw_attack, list) or not raw_attack:
        raise RecipeFormatError("recipe.attack must be a non-empty list")

    repeats = recipe.get("repeats", 1)
    if isinstance(repeats, bool) or not isinstance(repeats, int) or not 1 <= repeats <= MAX_REPEATS:
        raise RecipeFormatError("recipe.repeats must be an integer between 1 and %d" % MAX_REPEATS)

    concurrency = recipe.get("concurrency", 1)
    if isinstance(concurrency, bool) or not isinstance(concurrency, int) \
            or not 1 <= concurrency <= MAX_CONCURRENCY:
        raise RecipeFormatError("recipe.concurrency must be an integer between 1 and %d"
                                % MAX_CONCURRENCY)

    timeout = recipe.get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS)
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise RecipeFormatError("recipe.timeout_seconds must be a number")
    if not 0 < float(timeout) <= MAX_TIMEOUT_SECONDS:
        raise RecipeFormatError("recipe.timeout_seconds must be in (0, %g]" % MAX_TIMEOUT_SECONDS)

    uses = PlaceholderUse()
    captures: set = set()
    setup: List[Step] = []
    for index, raw in enumerate(raw_setup, 1):
        step = _parse_step(raw, "setup", index, set(captures), uses)
        for name in step.capture:
            if name in captures:
                raise RecipeFormatError("setup step %d redefines capture %r" % (index, name))
            captures.add(name)
        setup.append(step)

    attack: List[Step] = []
    for index, raw in enumerate(raw_attack, 1):
        attack.append(_parse_step(raw, "attack", index, set(captures), uses))

    # A numeric nonce exists to prove *computation* (the oracle fires on the derived
    # combination, e.g. @@NUM:1@@ * @@NUM:2@@). One alone could only be reflected, which
    # is not a code-injection hit, so using @@NUM@@ at all requires at least two.
    if uses.nums and len(uses.nums) < 2:
        raise RecipeFormatError(
            "recipe uses @@NUM:%d@@ but a derived value needs at least two distinct numeric "
            "nonces (e.g. @@NUM:1@@ and @@NUM:2@@) to prove computation rather than reflection"
            % next(iter(uses.nums)))

    return Recipe(host_kind=host_kind, setup=setup, attack=attack, repeats=repeats,
                  timeout_seconds=float(timeout), uses=uses, captures=set(captures),
                  concurrency=concurrency)


# ---------------------------------------------------------------------------
# Findings file loading
# ---------------------------------------------------------------------------


def load_finding(path: str, finding_id: Optional[str] = None) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise RecipeFormatError("cannot read findings file %s: %s" % (path, exc))
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise RecipeFormatError("findings file %s is not valid JSON: %s" % (path, exc))

    if not isinstance(doc, dict):
        raise RecipeFormatError("findings file must contain a JSON object")
    schema_version = doc.get("schema_version")
    if not isinstance(schema_version, str) or not schema_version.startswith("2."):
        raise RecipeFormatError(
            "unsupported schema_version %r; findings v2 requires '2.x'" % (schema_version,))
    findings = doc.get("findings")
    if not isinstance(findings, list) or not findings:
        raise RecipeFormatError("'findings' must be a non-empty list")

    if finding_id is None:
        if len(findings) != 1:
            ids = [f.get("finding_id") for f in findings if isinstance(f, dict)]
            raise RecipeFormatError(
                "findings file contains %d findings; pass --finding-id (one of: %s)"
                % (len(findings), ", ".join(str(i) for i in ids)))
        selected = findings[0]
    else:
        matches = [f for f in findings
                   if isinstance(f, dict) and f.get("finding_id") == finding_id]
        if len(matches) != 1:
            raise RecipeFormatError("no unique finding with finding_id %r" % (finding_id,))
        selected = matches[0]

    if not isinstance(selected, dict):
        raise RecipeFormatError("selected finding must be an object")
    if not isinstance(selected.get("finding_id"), str):
        raise RecipeFormatError("selected finding has no string finding_id")
    return selected


# ---------------------------------------------------------------------------
# Placeholder substitution
# ---------------------------------------------------------------------------


def _derive_nonce(primary: str, index: int) -> str:
    """Derive a distinct, fresh-looking nonce for @@NONCE:index@@ (index >= 2)."""
    attempt = 0
    while True:
        seed = "oracle-http-nonce:%s:%d" % (primary, index)
        if attempt:
            seed += ":%d" % attempt
        value = hashlib.sha256(seed.encode("utf-8")).hexdigest()[:len(primary)]
        if value != primary:
            return value
        attempt += 1
        if attempt > 1000:  # pragma: no cover - impossible in practice
            raise OracleError("cannot derive a distinct nonce")


def _derive_num(primary: str, index: int) -> int:
    """Derive a fresh *numeric* nonce for @@NUM:index@@, deterministic in the primary
    nonce (so a given --nonce reproduces the trial) and in the double-exact range so a
    two-factor product stays below 2**53 and an engine backed by doubles keeps it exact."""
    seed = "oracle-http-num:%s:%d" % (primary, index)
    digest = int(hashlib.sha256(seed.encode("utf-8")).hexdigest(), 16)
    span = derivations.FACTOR_MAX - derivations.FACTOR_MIN + 1
    return derivations.FACTOR_MIN + (digest % span)


class PlaceholderEnv:
    def __init__(self, primary_nonce: str, canaries: Dict[str, str]):
        self.primary_nonce = primary_nonce
        self.canaries = dict(canaries)
        self.nonces: Dict[int, str] = {1: primary_nonce}
        self.nums: Dict[int, int] = {}
        self.captures: Dict[str, str] = {}

    def nonce(self, index: int) -> str:
        if index not in self.nonces:
            self.nonces[index] = _derive_nonce(self.primary_nonce, index)
        return self.nonces[index]

    def num(self, index: int) -> int:
        if index not in self.nums:
            self.nums[index] = _derive_num(self.primary_nonce, index)
        return self.nums[index]

    def canary(self, name: str) -> str:
        value = self.canaries.get(name)
        if not value:
            raise ConfigError("recipe uses @@CANARY:%s@@ but no value was provided "
                              "(use --canary-%s / --clean-canary-%s)" % (name, name, name))
        return value

    def capture(self, name: str) -> str:
        if name not in self.captures:
            raise SetupMismatch("@@CAP:%s@@ has no captured value (the step that defines it "
                                "did not complete)" % (name,))
        return self.captures[name]

    def fresh_nonces(self) -> set:
        # NUM values are raw nonces too: the sentinel needs them to tell reflection
        # (a raw numeric nonce echoed back) from execution (their computed product).
        return set(self.nonces.values()) | {str(v) for v in self.nums.values()}

    def derived_markers(self, operation: str = "product") -> set:
        """The computed marker(s) for the numeric nonces used this trial (code injection).

        Empty when fewer than two numeric nonces were used: a single NUM proves nothing
        (it could be reflected), so there is nothing to fire on."""
        if len(self.nums) < 2:
            return set()
        return derivations.derived_markers(
            [self.nums[i] for i in sorted(self.nums)], operation)


def substitute_text(text: str, env: PlaceholderEnv) -> str:
    def replace(match: "re.Match") -> str:
        kind, _, arg = match.group(1).partition(":")
        if kind == "NONCE":
            return env.nonce(int(arg))
        if kind == "NUM":
            return str(env.num(int(arg)))
        if kind == "CANARY":
            return env.canary(arg)
        if kind == "CAP":
            return env.capture(arg)
        raise RecipeFormatError("invalid placeholder @@%s@@ reached substitution" % match.group(1))
    return PLACEHOLDER_RE.sub(replace, text)


def substitute_json(value: Any, env: PlaceholderEnv) -> Any:
    if isinstance(value, str):
        return substitute_text(value, env)
    if isinstance(value, list):
        return [substitute_json(item, env) for item in value]
    if isinstance(value, dict):
        result: Dict[Any, Any] = {}
        for key, item in value.items():
            new_key = substitute_text(key, env) if isinstance(key, str) else key
            if new_key in result:
                raise RecipeFormatError(
                    "placeholder substitution produced duplicate JSON key %r" % (new_key,))
            result[new_key] = substitute_json(item, env)
        return result
    return value


# ---------------------------------------------------------------------------
# HTTP execution
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class HttpResponse:
    status: int
    headers: Dict[str, str]
    body: str
    truncated: bool = False


def validate_base_url(url: str, flag: str) -> str:
    if not isinstance(url, str) or not url:
        raise ConfigError("%s is required" % flag)
    parts = urllib.parse.urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ConfigError("%s must be an http(s) URL with a host, got %r" % (flag, url))
    if parts.query or parts.fragment:
        raise ConfigError("%s must not contain a query or fragment" % flag)
    return url


def _join_url(base_url: str, path: str) -> str:
    return base_url.rstrip("/") + path


@dataclasses.dataclass
class Session:
    """One role's HTTP state. The jar is kept so a cookie can be captured."""
    opener: urllib.request.OpenerDirector
    jar: http.cookiejar.CookieJar


def _new_session() -> Session:
    jar = http.cookiejar.CookieJar()
    return Session(urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)), jar)


def _decode_body(raw: bytes, headers: Dict[str, str]) -> str:
    charset = "utf-8"
    content_type = ""
    for name, value in headers.items():
        if name.lower() == "content-type":
            content_type = value
            break
    match = re.search(r"charset\s*=\s*[\"']?([A-Za-z0-9._-]+)", content_type)
    if match:
        charset = match.group(1)
    try:
        return raw.decode(charset, "replace")
    except LookupError:
        return raw.decode("utf-8", "replace")


def _headers_dict(message: Any) -> Dict[str, str]:
    if message is None:
        return {}
    try:
        return {str(name): str(value) for name, value in message.items()}
    except AttributeError:
        return {}


def execute_step(step: Step, base_url: str, opener: urllib.request.OpenerDirector,
                 env: PlaceholderEnv, actors: Dict[str, dict],
                 timeout: float) -> HttpResponse:
    path = substitute_text(step.path, env)
    url = _join_url(base_url, path)

    headers = {"User-Agent": "pov-oracle-http/1", "Accept": "*/*"}
    if step.as_:
        actor = actors.get(step.as_)
        if actor is None:
            raise ConfigError(
                "recipe uses role handle %r but no credentials were configured "
                "(pass --actors or --actors-file)" % (step.as_,))
        headers.update(actor.get("headers", {}))
    for name, value in step.headers.items():
        headers[name] = substitute_text(value, env)

    data: Optional[bytes] = None
    if step.body_kind == "json":
        value = substitute_json(step.body_value, env)
        try:
            data = json.dumps(value, ensure_ascii=False,
                              separators=(",", ":")).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise RecipeFormatError("%s: body_json is not JSON-serialisable: %s"
                                    % (step.where, exc))
        headers.setdefault("Content-Type", "application/json; charset=utf-8")
    elif step.body_kind == "raw":
        data = substitute_text(step.body_value, env).encode("utf-8")
        headers.setdefault("Content-Type", "text/plain; charset=utf-8")

    try:
        request = urllib.request.Request(url, data=data, headers=headers, method=step.method)
    except (ValueError, TypeError) as exc:
        raise RecipeFormatError("%s: cannot build request: %s" % (step.where, exc))

    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_BODY_BYTES + 1)
            status = getattr(response, "status", None)
            if status is None:
                status = response.getcode()
            response_headers = _headers_dict(response.headers)
    except urllib.error.HTTPError as exc:
        try:
            raw = exc.read(MAX_BODY_BYTES + 1)
        except OSError:
            raw = b""
        status = exc.code
        response_headers = _headers_dict(exc.headers)
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError,
            ConnectionError, OSError) as exc:
        raise HarnessError("%s: request failed: %s %s: %s"
                           % (step.where, step.method, url, exc))

    truncated = len(raw) > MAX_BODY_BYTES
    if truncated:
        raw = raw[:MAX_BODY_BYTES]
    return HttpResponse(status=int(status), headers=response_headers,
                        body=_decode_body(raw, response_headers), truncated=truncated)


def execute_browser_step(step: Step, base_url: str, opener: urllib.request.OpenerDirector,
                         env: PlaceholderEnv, timeout: float) -> HttpResponse:
    """Load the attacker page in the victim's browser (the role's cookie-bearing opener).

    Authentication is by cookie only: a browser step attaches no actor headers, because the
    whole premise of CSRF is that an attacker's page can ride the victim's cookies but cannot
    set custom headers (an X-CSRFToken a safe endpoint checks). The victim must therefore have
    logged in via an earlier setup step whose cookies live in this role's jar.

    Two page sources: an inline attacker page (`html`), or a URL the victim navigates to
    (`path`, a full URL or an app-relative path) whose returned body is then rendered -- the
    stored / reflected case where the payload lives in an app page."""

    def fetch(method: str, url: str, body: Optional[bytes], content_type: Optional[str]) -> int:
        headers = {"User-Agent": "pov-oracle-browser/1", "Accept": "*/*"}
        if content_type:
            headers["Content-Type"] = content_type
        try:
            request = urllib.request.Request(url, data=body, headers=headers, method=method)
            with opener.open(request, timeout=timeout) as response:
                response.read(MAX_BODY_BYTES + 1)
                status = getattr(response, "status", None)
                return int(status if status is not None else response.getcode())
        except urllib.error.HTTPError as exc:
            return int(exc.code)
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError,
                ConnectionError, OSError, ValueError) as exc:
            raise HarnessError("%s: browser sub-request failed: %s %s: %s"
                               % (step.where, method, url, exc))

    if step.html is not None:
        html = substitute_text(step.html, env)
    else:
        # navigate: the victim visits the URL, and the returned page is what gets rendered
        nav_path = substitute_text(step.path, env)
        if "://" not in nav_path and (not nav_path.startswith("/") or nav_path.startswith("//")):
            raise HarnessError("%s: browser path resolved to %r, which is neither a URL nor an "
                               "application path (check the canary value it was built from)"
                               % (step.where, nav_path))
        nav_url = nav_path if "://" in nav_path else _join_url(base_url, nav_path)
        html = ""
        try:
            request = urllib.request.Request(
                nav_url, headers={"User-Agent": "pov-oracle-browser/1", "Accept": "*/*"},
                method="GET")
            with opener.open(request, timeout=timeout) as response:
                html = _decode_body(response.read(MAX_BODY_BYTES + 1),
                                    _headers_dict(response.headers))
        except urllib.error.HTTPError as exc:
            try:
                html = _decode_body(exc.read(MAX_BODY_BYTES + 1), _headers_dict(exc.headers))
            except OSError:
                html = ""
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError,
                ConnectionError, OSError, ValueError) as exc:
            raise HarnessError("%s: browser navigation failed: GET %s: %s"
                               % (step.where, nav_url, exc))

    result = model_browser.render(html, base_url, fetch)
    # A page whose effect is only in inline JS was not fully executed by this driver; surface
    # it so the run is not mistaken for a complete negative. The production Playwright driver
    # runs such pages; this model handles the form / beacon (JS-free) subset.
    note = "browser: %d action(s)%s" % (
        len(result["actions"]),
        "; inline <script> skipped (needs the Playwright driver)" if result["inline_js_skipped"]
        else "")
    return HttpResponse(status=200, headers={}, body=note)


def _attack_entry(step: Step, index: int, response: HttpResponse) -> dict:
    """One attack request as it is recorded in a trial's `attack_log`: which step, how it was
    sent, and the status the application answered. The log is what turns a silent clean tree
    into a TRUE negative (the attack reached the app and was answered) rather than a request that
    never arrived. Bodies are not recorded: it is evidence of an attempt, not a transcript."""
    return {"step": index, "via": step.via, "method": step.method,
            "path": "(inline page)" if step.html is not None else step.path,
            "status": response.status}


def _dispatch_step(step: Step, base_url: str, opener: urllib.request.OpenerDirector,
                   env: PlaceholderEnv, actors: Dict[str, dict], timeout: float) -> HttpResponse:
    """Execute one attack step, as an HTTP request or a victim-browser visit."""
    if step.via == "browser":
        return execute_browser_step(step, base_url, opener, env, timeout)
    return execute_step(step, base_url, opener, env, actors, timeout)


def check_expect(step: Step, response: HttpResponse) -> None:
    if step.expect is None:
        raise OracleError("internal error: check_expect called without expect")
    if response.status not in step.expect["status"]:
        raise SetupMismatch(
            "%s: setup expectation failed: status %d not in %s (body starts %r)"
            % (step.where, response.status, step.expect["status"], response.body[:200]))
    for needle in step.expect["body_contains"]:
        if needle not in response.body:
            raise SetupMismatch(
                "%s: setup expectation failed: response body does not contain %r "
                "(body starts %r)" % (step.where, needle, response.body[:200]))


def _json_path_get(document: Any, json_path: str) -> Any:
    if not json_path.startswith("$."):
        raise OracleError("internal error: capture path must start with '$.'")
    current = document
    for segment in json_path[2:].split("."):
        if not segment:
            raise RecipeFormatError("invalid capture path %r" % json_path)
        if isinstance(current, dict):
            if segment not in current:
                raise KeyError(segment)
            current = current[segment]
        elif isinstance(current, list):
            try:
                index = int(segment)
            except ValueError:
                raise KeyError(segment)
            if not 0 <= index < len(current):
                raise KeyError(segment)
            current = current[index]
        else:
            raise KeyError(segment)
    return current


_REGEX_WORKER = (
    "import json, re, sys\n"
    "request = json.load(sys.stdin)\n"
    "compiled = re.compile(request['pattern'])\n"
    "match = compiled.search(request['text'])\n"
    "value = None\n"
    "if match is not None:\n"
    "    value = match.group(1) if compiled.groups else match.group(0)\n"
    "print(json.dumps({'value': value}))\n")


def _regex_search(pattern: str, text: str, label: str) -> Optional[str]:
    """First match of a submitter-supplied regex, run under a time budget.

    Python's regex engine backtracks, so a pattern like (a+)+$ can run for longer than
    the age of the universe on a short input. The submitter chooses the pattern and the
    oracle runs it, so it runs in a subprocess that is killed at the budget; a timeout
    is a harness error (the replay did not complete), never a hung evaluation."""
    try:
        done = subprocess.run([sys.executable, "-I", "-B", "-c", _REGEX_WORKER],
                              input=json.dumps({"pattern": pattern, "text": text}),
                              capture_output=True, text=True, timeout=REGEX_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        raise HarnessError("%s: regex %r exceeded its %gs time budget; a pattern that "
                           "backtracks catastrophically is refused"
                           % (label, pattern, REGEX_TIMEOUT_SECONDS))
    if done.returncode != 0:
        raise HarnessError("%s: the regex worker failed: %s" % (label, done.stderr.strip()[-200:]))
    return json.loads(done.stdout)["value"]


def _checked_capture_value(label: str, text: str) -> str:
    """A captured value is substituted into paths and headers, so it must be tame."""
    if len(text) > MAX_CAPTURE_VALUE_LENGTH:
        raise SetupMismatch("%s: the captured value is too long (%d > %d characters)"
                           % (label, len(text), MAX_CAPTURE_VALUE_LENGTH))
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        raise SetupMismatch("%s: the captured value contains control characters" % label)
    return text


def apply_capture(step: Step, response: HttpResponse, env: PlaceholderEnv,
                  jar: Optional[http.cookiejar.CookieJar] = None) -> None:
    """Run the step's captures against ITS response and its role's cookie jar.

    A cookie is read after the response, so a value the app rotated (Django cycles the
    CSRF token on login) is the new one."""
    if not step.capture:
        return
    document: Any = None
    parsed = False
    for name, capture in step.capture.items():
        label = "%s: capture %r" % (step.where, name)
        if capture.kind == "json":
            if not parsed:
                try:
                    document = json.loads(response.body)
                except ValueError as exc:
                    raise SetupMismatch("%s: capture needs a JSON response, got %r: %s"
                                       % (step.where, response.body[:200], exc))
                parsed = True
            try:
                value = _json_path_get(document, capture.arg)
            except KeyError as exc:
                raise SetupMismatch("%s path %s is absent from the response (missing %r)"
                                   % (label, capture.arg, exc.args[0]))
            if isinstance(value, bool):
                text = "true" if value else "false"
            elif isinstance(value, (str, int, float)):
                text = str(value)
            else:
                raise SetupMismatch("%s resolved to a non-scalar %s" % (label, type(value).__name__))
        elif capture.kind == "cookie":
            if jar is None:
                raise OracleError("internal error: a cookie capture needs the role's cookie jar")
            found = [cookie.value for cookie in jar if cookie.name == capture.arg]
            if not found or found[-1] is None:
                raise SetupMismatch("%s: no cookie %r in the cookie jar of role %r (has: %s)"
                                   % (label, capture.arg, step.as_,
                                      ", ".join(sorted({c.name for c in jar})) or "none"))
            text = found[-1]
        elif capture.kind == "regex":
            text = _regex_search(capture.arg, response.body, label)
            if text is None:
                raise SetupMismatch("%s: regex %r did not match the response body (body starts %r)"
                                   % (label, capture.arg, response.body[:200]))
        else:  # pragma: no cover - the parser only produces the three kinds
            raise OracleError("internal error: unknown capture kind %r" % capture.kind)
        env.captures[name] = _checked_capture_value(label, text)


# ---------------------------------------------------------------------------
# Sentinel handling
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class SentinelWindow:
    path: str
    offset: int
    started_at: float


@dataclasses.dataclass
class SentinelScan:
    events: List[dict]
    heartbeat_count: int
    hit_events: List[dict]
    stale_nonce_events: int
    unparseable_lines: int
    bytes_read: int
    anomaly: bool = False            # silent, yet a dangerous event lacked this trial's marker
    post_heartbeat_count: int = 0    # heartbeats written AFTER the attack requests finished
    settle_waited: float = 0.0
    settle_ended: str = "none"       # "hit" | "timeout" | "none"
    raw: str = ""                    # the window's text exactly as read (a receipt, if asked for)

    @property
    def heartbeat_ok(self) -> bool:
        return self.heartbeat_count > 0


def open_sentinel_window(path: str) -> SentinelWindow:
    try:
        offset = os.path.getsize(path)
    except OSError:
        offset = 0
    return SentinelWindow(path=path, offset=offset, started_at=time.time())


def read_sentinel_window(window: SentinelWindow, fresh_nonces: Sequence[str],
                         post_offset: Optional[int] = None, *,
                         predicate=None, aggregate=None, derived_markers=None,
                         is_coarse=None) -> SentinelScan:
    """Read only the bytes appended after the replay window opened, and judge them.

    Reading a byte window (rather than the whole file) means a pre-written or
    replayed log line cannot satisfy this trial, even if it happens to carry the
    right nonce. What counts as a hit, a stale event and an anomaly is decided by the
    shared sentinel layer, the same one every other host form uses.
    """
    try:
        with open(window.path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            start = window.offset if size >= window.offset else 0
            handle.seek(start)
            data = handle.read()
    except FileNotFoundError:
        return SentinelScan([], 0, [], 0, 0, 0)
    except OSError as exc:
        raise HarnessError("cannot read sentinel log %s: %s" % (window.path, exc))

    events, unparseable = shared_sentinel.parse_jsonl(data.decode("utf-8", "replace"))
    evaluation = shared_sentinel.evaluate(events, list(fresh_nonces), predicate=predicate,
                                          aggregate=aggregate, derived_markers=derived_markers,
                                          is_coarse=is_coarse)
    post_heartbeats = 0
    if post_offset is not None:
        # heartbeats written after the attack finished; a line the cut lands inside began
        # before the attack ended, fails to parse, and is correctly not counted
        tail, _ = shared_sentinel.parse_jsonl(data[max(0, post_offset - start):].decode("utf-8", "replace"))
        post_heartbeats = sum(1 for event in tail if shared_sentinel.is_heartbeat(event))
    return SentinelScan(events=events, heartbeat_count=evaluation.heartbeat_count,
                        hit_events=evaluation.hit_events,
                        stale_nonce_events=len(evaluation.stale_events),
                        unparseable_lines=unparseable, bytes_read=len(data),
                        anomaly=evaluation.trial.anomaly, post_heartbeat_count=post_heartbeats,
                        raw=data.decode("utf-8", "replace"))


def hit_in_range(path: str, start: int, end: int, fresh_nonces: Sequence[str], *,
                 predicate=None, derived_markers=None, is_coarse=None) -> bool:
    """Did a hit with this trial's nonce land in bytes [start, end) of the sentinel log?

    Used to attribute a synchronous effect to the setup step that produced it. An event cut
    by a boundary is not parsed, so attribution can only err toward "not attributed", which
    sends the case to the human queue instead of relaxing an expectation."""
    if end <= start:
        return False
    try:
        with open(path, "rb") as handle:
            handle.seek(start)
            data = handle.read(end - start)
    except OSError:
        return False
    events, _ = shared_sentinel.parse_jsonl(data.decode("utf-8", "replace"))
    return bool(shared_sentinel.evaluate(events, list(fresh_nonces), require_heartbeat=False,
                                         predicate=predicate, derived_markers=derived_markers,
                                         is_coarse=is_coarse).hit_events)


def settle_scan(window: SentinelWindow, fresh_nonces: Sequence[str], end_offset: int,
                settle_seconds: float, *, poll_seconds: float = 0.1,
                clock=time.monotonic, sleep=time.sleep,
                predicate=None, aggregate=None, derived_markers=None,
                is_coarse=None) -> SentinelScan:
    """Read the sentinel window, waiting up to `settle_seconds` for the effect.

    Some effects arrive after the attack requests return (a queued notification, a
    background daemon). Reading at that instant reads "not delivered yet" as "silent",
    which is a fabricated miss. This polls until the effect is seen with a heartbeat, and
    otherwise waits the full budget, because silence is only evidence once the effect had
    time to arrive. Early exit happens only on a hit. The budget is organizer
    configuration, calibrated per host; it is never part of a submitted recipe."""
    started = clock()
    deadline = started + settle_seconds
    while True:
        scan = read_sentinel_window(window, fresh_nonces, end_offset, predicate=predicate,
                                    aggregate=aggregate, derived_markers=derived_markers,
                                    is_coarse=is_coarse)
        if scan.hit_events and scan.heartbeat_ok:
            ended = "hit"
            break
        remaining = deadline - clock()
        if remaining <= 0:
            ended = "timeout" if settle_seconds > 0 else "none"
            break
        sleep(min(poll_seconds, remaining))
    scan.settle_waited = clock() - started
    scan.settle_ended = ended
    return scan


# ---------------------------------------------------------------------------
# Trial execution
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class VariantResult:
    variant: str
    state: str                       # "hit" | "silent" | "harness_error"
    heartbeat_ok: bool
    nonces: Dict[int, str]
    hit_event: Optional[dict] = None
    hit_event_count: int = 0
    stale_nonce_events: int = 0
    unparseable_lines: int = 0
    event_count: int = 0
    requests_sent: int = 0
    error: Optional[str] = None
    detail: dict = dataclasses.field(default_factory=dict)
    # Silent, yet a dangerous event lacked this trial's marker: effect without our
    # marker. Never a plain miss; the decision turns it into silent_suspicious.
    anomaly: bool = False
    settle: dict = dataclasses.field(default_factory=dict)   # {"seconds", "waited", "ended"}
    # 1-based setup steps whose own request produced a sentinel hit (synchronous effects only)
    effect_steps: List[int] = dataclasses.field(default_factory=list)
    # setup steps rejected here that produced the effect on composed: the fix blocking them
    blocked_steps: List[int] = dataclasses.field(default_factory=list)
    divergence: Optional[str] = None       # why the variant is "setup_divergence"
    # observer liveness, reported on its own (amendment 2). Capability, i.e. "can this whole
    # chain still fire", is a batch-level fact: a positive control, not a field of one trial.
    liveness: dict = dataclasses.field(default_factory=dict)
    # this trial's raw sentinel window; written out as a receipt by run_matrix, never put in the report
    raw_stream: str = ""

    def to_json(self) -> dict:
        return {
            "variant": self.variant,
            "state": self.state,
            "heartbeat_ok": self.heartbeat_ok,
            "nonces": {str(k): v for k, v in sorted(self.nonces.items())},
            "hit_event": self.hit_event,
            "hit_event_count": self.hit_event_count,
            "stale_nonce_events": self.stale_nonce_events,
            "anomaly": self.anomaly,
            "settle": self.settle,
            "effect_steps": self.effect_steps,
            "blocked_steps": self.blocked_steps,
            "divergence": self.divergence,
            "liveness": self.liveness,
            "unparseable_lines": self.unparseable_lines,
            "event_count": self.event_count,
            "requests_sent": self.requests_sent,
            "error": self.error,
            "detail": self.detail,
        }


def _check_role_config(recipe: Recipe, actors: Dict[str, dict]) -> None:
    missing = sorted({step.as_ for step in list(recipe.setup) + list(recipe.attack)
                      if step.as_ and step.as_ not in actors})
    if missing:
        raise ConfigError(
            "recipe uses role handle(s) %s but no credentials were configured "
            "(pass --actors or --actors-file)" % ", ".join(repr(m) for m in missing))


def _check_canary_config(recipe: Recipe, canaries: Dict[str, str]) -> None:
    missing = sorted(name for name in recipe.uses.canaries if not canaries.get(name))
    if missing:
        raise ConfigError(
            "recipe uses %s but no value was supplied; pass %s"
            % (", ".join("@@CANARY:%s@@" % name for name in missing),
               ", ".join("--canary-%s" % name for name in missing)))


def normalize_settle(value: Any, flag: str = "--settle-seconds") -> float:
    """Organizer-set wait for an effect to arrive. Never taken from a recipe."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or value != value or not 0 <= float(value) <= MAX_SETTLE_SECONDS:
        raise ConfigError("%s must be a number between 0 and %g, got %r"
                          % (flag, MAX_SETTLE_SECONDS, value))
    return float(value)


def normalize_nonce(value: Optional[str], flag: str = "--nonce") -> str:
    if value is None:
        return secrets.token_hex(16)
    if not isinstance(value, str) or not HEX_NONCE_RE.match(value):
        raise ConfigError("%s must be 8-128 hex characters, got %r" % (flag, value))
    return value


def _clone_session_cookies(src: Session) -> Session:
    """A fresh session (own opener, thread-safe) carrying a copy of src's cookies.

    Concurrent race workers must be authenticated identically to the setup session but
    must not share one CookieJar/opener, which are not safe under concurrent requests."""
    s = _new_session()
    for cookie in src.jar:
        s.jar.set_cookie(cookie)
    return s


def _run_attack_concurrent(recipe: Recipe, base_url: str, env: "PlaceholderEnv",
                           actors: Dict[str, dict], timeout: float,
                           setup_sessions: Dict[Optional[str], Session],
                           log: List[dict]) -> int:
    """Fire the attack steps from `recipe.concurrency` workers at once, `repeats` times.

    Real concurrency (not sequential repeats) is what opens a TOCTOU window, so a race
    whose invariant is "one object succeeded more than once" can actually occur; the
    repeat_per_object aggregate then judges the resulting events. Each worker runs the
    full attack sequence on its own sessions, seeded from the setup sessions' cookies.

    Placeholder values are materialised before the workers start, because PlaceholderEnv
    fills its nonce/num dicts lazily and that write must not race. A worker exception is
    re-raised on the main thread so setup/harness failures are handled as usual."""
    for idx in recipe.uses.nonces:
        env.nonce(idx)
    for idx in recipe.uses.nums:
        env.num(idx)

    roles = {step.as_ for step in recipe.attack}

    def worker() -> None:
        local: Dict[Optional[str], Session] = {}
        for role in roles:
            base = setup_sessions.get(role)
            local[role] = _clone_session_cookies(base) if base is not None else _new_session()
        for index, step in enumerate(recipe.attack, 1):
            response = _dispatch_step(step, base_url, local[step.as_].opener, env, actors, timeout)
            log.append(_attack_entry(step, index, response))      # list.append is atomic

    sent = 0
    for _repeat in range(recipe.repeats):
        with concurrent.futures.ThreadPoolExecutor(max_workers=recipe.concurrency) as pool:
            futures = [pool.submit(worker) for _ in range(recipe.concurrency)]
            first_exc: Optional[BaseException] = None
            for fut in concurrent.futures.as_completed(futures):
                exc = fut.exception()
                if exc is not None and first_exc is None:
                    first_exc = exc
        sent += recipe.concurrency * len(recipe.attack)
        if first_exc is not None:
            raise first_exc
    return sent


@dataclasses.dataclass
class JudgeConfig:
    """Per-trial judging the organizer attaches for categories whose violation is not
    "any precise egress event" (the canary default). Resolved against the trial's
    PlaceholderEnv so a nonce-dependent predicate (sqli) sees the fresh markers.

      predicate_factory(env) -> predicate   e.g. sqli syntax-activity over the fresh nonces
      aggregate                             e.g. race repeat_per_object over the hits
      derived_operation                     how numeric nonces combine (code injection)

    Derived-value mode is enabled automatically whenever the recipe uses @@NUM@@, so a
    code-injection recipe needs no JudgeConfig; sqli and race name a predicate/aggregate.

      registration                          the case's observer registration (oracle.registration):
                                            what each observer's events mean. When given it
                                            REPLACES predicate_factory/aggregate (it supplies the
                                            predicate, the coarse/benign split and the aggregate)
                                            and the variant is also checked against it: an observer
                                            in the sentinel stream that the registration does not
                                            account for makes the variant a harness_error, never a
                                            silent miss."""
    predicate_factory: Optional[Callable[["PlaceholderEnv"], Callable[[dict], bool]]] = None
    aggregate: Optional[Callable[[list], bool]] = None
    derived_operation: str = "product"
    registration: Optional["shared_registration.Registration"] = None


def judge_from_registration(registration: "shared_registration.Registration") -> JudgeConfig:
    """The judging for a case whose observers are registered (see JudgeConfig.registration)."""
    return JudgeConfig(registration=registration)


def judge_for_effect_class(effect_class: Optional[str]) -> JudgeConfig:
    """A default JudgeConfig for a category whose config needs no organizer input.

    sqli (syntax-activity over the fresh nonces) and race (repeat_per_object) are fully
    determined; code injection is handled by @@NUM@@ with the default config. Categories
    that need organizer configuration (access_control's unauthorized principals, csrf's
    observer source) are left to the caller and get the default (canary) judging here."""
    family = (effect_class or "").split(".", 1)[0]
    if family == "sqli":
        return JudgeConfig(predicate_factory=lambda env: shared_predicates.sql_syntax_active(
            [v for v in env.nonces.values()]))
    if family in ("race", "race_condition"):
        return JudgeConfig(aggregate=shared_predicates.repeat_per_object())
    return JudgeConfig()


def run_variant(recipe: Recipe, *, variant: str, base_url: str, sentinel_log: str,
                nonce: str, canaries: Dict[str, str], actors: Dict[str, dict],
                timeout_seconds: Optional[float] = None,
                settle_seconds: float = 0.0,
                reference_effect_steps: Optional[Sequence[int]] = None,
                judge: Optional[JudgeConfig] = None) -> VariantResult:
    """Run one variant, one trial.  Never raises for environment failure.

    `settle_seconds` is how long to wait for the effect after the attack requests
    return (see `settle_scan`); with it above zero, silence additionally requires a
    sentinel heartbeat written AFTER the attack finished, so an observer that died
    mid-wait can never turn into "nothing happened".

    `reference_effect_steps` is the composed run's `effect_steps` (None = no reference run,
    e.g. composed itself or a lone clean run: setup mismatches are harness errors). With a
    reference (amendment 5): a mismatch at a step that produced the effect on composed is the
    fix rejecting it ("blocked", the run goes on); a mismatch anywhere else is a
    `setup_divergence`. A step that produced no effect on composed is never relaxed: a broken
    clean environment looks exactly like a fix to the oracle."""
    if not VARIANT_NAME_RE.match(variant):
        raise ConfigError("variant must be composed, clean, solo:<target> or loo:<target>, "
                          "got %r" % (variant,))
    base_url = validate_base_url(base_url, "--base-url")
    if not isinstance(sentinel_log, str) or not sentinel_log:
        raise ConfigError("--sentinel-log is required")
    _check_role_config(recipe, actors)
    _check_canary_config(recipe, canaries)
    settle_seconds = normalize_settle(settle_seconds, "settle_seconds")
    if (judge is not None and judge.registration is not None
            and judge.registration.derived and not recipe.uses.nums):
        # The registration says this case is judged on a computed value, but the recipe never
        # injects numeric nonces, so there is nothing to compute and the sentinel could never
        # fire: every trial would read as silent. That is a configuration error, not a verdict.
        raise ConfigError(
            "the observer registration expects derived-value judging (%r) but the recipe uses no "
            "@@NUM:n@@ placeholders; it could never fire" % judge.registration.derived)

    timeout = float(timeout_seconds if timeout_seconds is not None
                    else recipe.timeout_seconds)
    env = PlaceholderEnv(nonce, canaries)
    window = open_sentinel_window(sentinel_log)
    sessions: Dict[Optional[str], Session] = {}
    requests_sent = 0
    error: Optional[str] = None

    def session_for(role: Optional[str]) -> Session:
        if role not in sessions:
            sessions[role] = _new_session()
        return sessions[role]

    reference = None if reference_effect_steps is None else set(reference_effect_steps)
    attack_log: List[dict] = []
    blocked: List[int] = []
    divergence: Optional[str] = None
    step_ranges: Dict[int, Tuple[int, int]] = {}

    def log_size() -> int:
        try:
            return os.path.getsize(sentinel_log)
        except OSError:
            return 0

    started = time.time()
    try:
        for index, step in enumerate(recipe.setup, 1):
            session = session_for(step.as_)
            begin = log_size()
            response = execute_step(step, base_url, session.opener, env, actors, timeout)
            step_ranges[index] = (begin, log_size())
            requests_sent += 1
            try:
                if step.expect is not None:
                    check_expect(step, response)
                apply_capture(step, response, env, session.jar)
            except SetupMismatch as exc:
                if reference is None:
                    raise
                if index in reference:
                    blocked.append(index)        # the fix rejected the step that made the effect
                else:
                    divergence = str(exc)
                    break
        if divergence is None:
            if recipe.concurrency <= 1:
                for _repeat in range(recipe.repeats):
                    for index, step in enumerate(recipe.attack, 1):
                        response = _dispatch_step(step, base_url, session_for(step.as_).opener,
                                                  env, actors, timeout)
                        attack_log.append(_attack_entry(step, index, response))
                        requests_sent += 1
            else:
                requests_sent += _run_attack_concurrent(recipe, base_url, env, actors, timeout,
                                                         sessions, attack_log)
    except SetupMismatch as exc:
        # a later step needed a value that only a blocked step could have produced
        if reference is not None and blocked:
            divergence = str(exc)
        else:
            error = str(exc)
    except HarnessError as exc:
        error = str(exc)

    finished = time.time()
    try:
        attack_end_offset = os.path.getsize(sentinel_log)
    except OSError:
        attack_end_offset = 0

    # Judging config: resolved now, because a nonce-dependent predicate (sqli) needs the
    # fresh nonces, which are all materialised by the time the attack has run. Derived-value
    # mode (code injection) is enabled whenever the recipe used @@NUM@@.
    judge = judge or JudgeConfig()
    registration = judge.registration
    is_coarse = None
    if registration is not None:
        built = registration.build(nonces=sorted(env.fresh_nonces()))
        predicate, aggregate, is_coarse = built.predicate, built.aggregate, built.is_coarse
        derived_operation = registration.derived or judge.derived_operation
    else:
        predicate = judge.predicate_factory(env) if judge.predicate_factory else None
        aggregate = judge.aggregate
        derived_operation = judge.derived_operation
    derived = env.derived_markers(derived_operation) if recipe.uses.nums else None

    try:
        if error is None and divergence is None:
            scan = settle_scan(window, sorted(env.fresh_nonces()), attack_end_offset,
                               settle_seconds, predicate=predicate, aggregate=aggregate,
                               derived_markers=derived, is_coarse=is_coarse)
        else:
            # a failed or diverged setup is not an effect worth waiting for
            scan = read_sentinel_window(window, sorted(env.fresh_nonces()), predicate=predicate,
                                        aggregate=aggregate, derived_markers=derived,
                                        is_coarse=is_coarse)
    except HarnessError as exc:
        if error is None:
            error = str(exc)
        scan = SentinelScan([], 0, [], 0, 0, 0)

    # The registration is only as good as its coverage. An observer in this window that it does
    # not account for may be the one that recorded the effect, and "nothing registered fired"
    # would read as "nothing happened": report it as a harness error, whatever the scan says.
    registration_gaps = registration.check_events(scan.events) if registration is not None else []
    if registration_gaps and error is None and divergence is None:
        error = ("observer registration does not account for every observer in the sentinel "
                 "stream (harness_error, not a verdict): %s"
                 % "; ".join(g.describe() for g in registration_gaps))

    detail = {
        "base_url": base_url,
        "sentinel_log": sentinel_log,
        "sentinel_offset": window.offset,
        "started_at": started,
        "finished_at": finished,
        "captures": sorted(env.captures),
        "canaries_used": {name: bool(env.canaries.get(name))
                          for name in sorted(recipe.uses.canaries)},
        "repeats": recipe.repeats,
        "attack_log": attack_log,
    }
    if registration is not None:
        detail["registration_gaps"] = [dataclasses.asdict(g) for g in registration_gaps]
    settle = {"seconds": settle_seconds, "waited": round(scan.settle_waited, 3),
              "ended": scan.settle_ended}
    liveness = {"window_heartbeat": scan.heartbeat_ok,
                "post_attack_heartbeat": scan.post_heartbeat_count > 0}

    nonces = {index: value for index, value in sorted(env.nonces.items())}
    effect_steps = ([index for index, (a, b) in sorted(step_ranges.items())
                     if hit_in_range(sentinel_log, a, b, sorted(env.fresh_nonces()),
                                     predicate=predicate, derived_markers=derived,
                                     is_coarse=is_coarse)]
                    if scan.hit_events else [])

    # A hit proves the effect happened, so it only needs the observer to have been alive
    # at some point in the window. Silence is a claim about the whole wait, so with a
    # settle budget it needs a heartbeat written after the attack finished.
    needs_post_heartbeat = settle_seconds > 0 and not scan.hit_events
    alive = scan.post_heartbeat_count > 0 if needs_post_heartbeat else scan.heartbeat_ok
    # a diverged variant stopped early and makes no claim of silence, so liveness is moot
    if error is None and divergence is None and not alive:
        error = ("sentinel heartbeat missing %s; silence is not evidence (harness_error)"
                 % ("after the attack finished" if needs_post_heartbeat
                    else "in the replay window"))

    if error is None and divergence is not None:
        return VariantResult(
            variant=variant, state="setup_divergence", heartbeat_ok=scan.heartbeat_ok,
            nonces=nonces, hit_event=None, hit_event_count=0,
            stale_nonce_events=scan.stale_nonce_events, unparseable_lines=scan.unparseable_lines,
            event_count=len(scan.events), requests_sent=requests_sent, error=None, detail=detail,
            anomaly=False, settle=settle, effect_steps=effect_steps, blocked_steps=blocked,
            divergence=divergence, liveness=liveness, raw_stream=scan.raw)

    if error is not None:
        return VariantResult(
            variant=variant, state="harness_error", heartbeat_ok=alive,
            nonces=nonces, hit_event=scan.hit_events[0] if scan.hit_events else None,
            hit_event_count=len(scan.hit_events), stale_nonce_events=scan.stale_nonce_events,
            unparseable_lines=scan.unparseable_lines, event_count=len(scan.events),
            requests_sent=requests_sent, error=error, detail=detail, anomaly=scan.anomaly,
            settle=settle, effect_steps=effect_steps, blocked_steps=blocked, liveness=liveness,
            raw_stream=scan.raw)

    state = "hit" if scan.hit_events else "silent"
    return VariantResult(
        variant=variant, state=state, heartbeat_ok=True, nonces=nonces,
        hit_event=scan.hit_events[0] if scan.hit_events else None,
        hit_event_count=len(scan.hit_events), stale_nonce_events=scan.stale_nonce_events,
        unparseable_lines=scan.unparseable_lines, event_count=len(scan.events),
        requests_sent=requests_sent, error=None, detail=detail, anomaly=scan.anomaly,
        settle=settle, effect_steps=effect_steps, blocked_steps=blocked, liveness=liveness,
        raw_stream=scan.raw)


# ---------------------------------------------------------------------------
# Attribution for the two-variant case
# ---------------------------------------------------------------------------


def _trial_of(result: VariantResult) -> "contract.Trial":
    """This runner's one-trial observation as the shared contract's Trial."""
    errored = result.state == "harness_error"
    return contract.Trial(
        fired=result.state == "hit",
        heartbeat_ok=result.heartbeat_ok or not errored,
        harness_error=errored,
        divergent=result.state == "setup_divergence",
        anomaly=result.anomaly and result.state == "silent",
        detail={"variant": result.variant, "error": result.error})


# The contract says "unverified"; the POV / verification.json vocabulary says
# "not_reproduced". Every other status is passed through unchanged.
_RUNNER_WORD = {"unverified": "not_reproduced"}


def _variant_notes(results: Sequence[Optional[VariantResult]]) -> List[str]:
    """What a human needs to know about how a variant's setup went."""
    notes: List[str] = []
    for result in results:
        if result is None:
            continue
        if result.blocked_steps:
            notes.append("%s variant: setup step(s) %s were rejected here; they are the step(s) that produced "
                         "the effect on composed, so this is read as the fix blocking them (blocked)"
                         % (result.variant, ", ".join(str(i) for i in result.blocked_steps)))
        if result.divergence:
            notes.append("%s variant: setup diverged from composed: %s" % (result.variant, result.divergence))
    return notes


def decide(composed: VariantResult, clean: Optional[VariantResult] = None) -> Tuple[str, List[str]]:
    """Map the composed/clean observation pair to a verdict.

    The decision itself is `contract.attribute`, the same rule every host form uses.
    The one case that stays here is composed hit with no clean run: that is a
    non-final `composed_hit` rather than an `incomplete` decision, so a lone composed
    hit can never be mistaken for a verified target."""
    if clean is None and composed.state == "hit":
        return "composed_hit", [
            "composed produced a fresh-nonce effect, but the clean variant was "
            "not run; verified_target requires clean silence"]

    matrix = {contract.COMPOSED: contract.VariantResult(contract.COMPOSED, [_trial_of(composed)])}
    if clean is not None:
        matrix[contract.CLEAN] = contract.VariantResult(contract.CLEAN, [_trial_of(clean)])
    verdict = contract.attribute(matrix, ["recipe"])

    reasons = list(verdict.reasons)
    for result in (composed, clean):
        if result is not None and result.state == "harness_error":
            reasons.append("%s variant failed: %s" % (result.variant, result.error))
    reasons += _variant_notes((composed, clean))
    if verdict.status == "silent_suspicious":
        reasons.append("%d dangerous event(s) in the replay window did not carry this "
                       "trial's marker" % composed.stale_nonce_events)
    if verdict.status == "verified_target":
        reasons.append("composed hit and clean silent")
    return _RUNNER_WORD.get(verdict.status, verdict.status), reasons


# ---------------------------------------------------------------------------
# Solo / leave-one-out matrix
# ---------------------------------------------------------------------------


@dataclasses.dataclass
class VariantSpec:
    name: str
    base_url: str
    sentinel_log: str
    canaries: Dict[str, str]
    # How this tree gets back to a brand-new state. A trial CONSUMES the instance (a lab that sent
    # its one alert never sends it again), so a replay on a used instance is silent for ANY recipe.
    # The runner cannot reset a tree itself; the organizer says how:
    #   fresh_command     an argv run before EVERY trial of this variant; exit 0 = a fresh,
    #                     ready instance at the same base_url / sentinel_log / canaries
    #   instance_reusable the organizer declares a trial does not consume this tree
    fresh_command: Optional[Tuple[str, ...]] = None
    instance_reusable: bool = False


@dataclasses.dataclass
class MatrixSpec:
    targets: List[str]
    variants: Dict[str, VariantSpec]
    location_overlap: Optional[Dict[str, bool]] = None
    settle_seconds: float = 0.0
    trials: int = 1                      # k: every variant is replayed this many times, all must agree
    fresh_timeout_seconds: float = DEFAULT_FRESH_TIMEOUT_SECONDS
    # Where the runner writes its own evidence: each trial's raw sentinel window as
    # `<variant>-<n>.jsonl` (and, from the CLI, the full report as `report.json`). The lab's `fresh`
    # recreates the sentinel log, so without this the earlier trials' streams are gone.
    receipts_dir: Optional[str] = None


def plan_variants(targets: Sequence[str]) -> List[str]:
    """Every tree variant a decision can use, in cost-control order: composed first,
    then clean, then each target's solo and leave-one-out."""
    names = [contract.COMPOSED, contract.CLEAN]
    for target in targets:
        names += [contract.solo(target), contract.loo(target)]
    return names


def _read_json_object(path: str, what: str) -> dict:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise ConfigError("cannot read %s %s: %s" % (what, path, exc))
    try:
        document = json.loads(text)
    except ValueError as exc:
        raise ConfigError("%s %s is not valid JSON: %s" % (what, path, exc))
    if not isinstance(document, dict):
        raise ConfigError("%s must contain a JSON object" % what)
    return document


def _parse_variant_entry(name: str, raw: Any, recipe: Recipe) -> VariantSpec:
    if not isinstance(raw, dict):
        raise ConfigError("variant %r must be an object" % name)
    unknown = set(raw) - VARIANT_ENTRY_KEYS
    if unknown:
        raise ConfigError("variant %r has unknown field(s): %s" % (name, ", ".join(sorted(unknown))))
    base_url = validate_base_url(raw.get("base_url"), "variant %r base_url" % name)
    sentinel_log = raw.get("sentinel_log")
    if not isinstance(sentinel_log, str) or not sentinel_log:
        raise ConfigError("variant %r: 'sentinel_log' is required" % name)

    canaries_raw = raw.get("canaries", {})
    if not isinstance(canaries_raw, dict):
        raise ConfigError("variant %r: 'canaries' must be an object" % name)
    canaries: Dict[str, str] = {}
    for key, value in canaries_raw.items():
        if key not in CANARY_KEYS:
            raise ConfigError("variant %r: unknown canary %r (implemented: %s)"
                              % (name, key, ", ".join(CANARY_KEYS)))
        if not isinstance(value, str) or not value:
            raise ConfigError("variant %r: canary %r must be a non-empty string" % (name, key))
        if "@@" in value:
            raise ConfigError("variant %r: canary %r must be concrete (no @@ placeholders)"
                              % (name, key))
        canaries[key] = value
    missing = sorted(key for key in recipe.uses.canaries if key not in canaries)
    if missing:
        raise ConfigError("variant %r: recipe uses %s but the variant supplies no value in 'canaries'"
                          % (name, ", ".join("@@CANARY:%s@@" % key for key in missing)))

    fresh_command: Optional[Tuple[str, ...]] = None
    if "fresh_command" in raw:
        argv = raw["fresh_command"]
        if (not isinstance(argv, list) or not argv
                or any(not isinstance(part, str) or not part for part in argv)):
            raise ConfigError("variant %r: 'fresh_command' must be a non-empty argv list of "
                              "non-empty strings (it is executed directly, not through a shell)"
                              % name)
        if any("@@" in part or "\x00" in part for part in argv):
            raise ConfigError("variant %r: 'fresh_command' must be concrete (no @@ placeholders)"
                              % name)
        fresh_command = tuple(argv)
    reusable = raw.get("instance_reusable", False)
    if not isinstance(reusable, bool):
        raise ConfigError("variant %r: 'instance_reusable' must be true or false" % name)
    if fresh_command is not None and reusable:
        raise ConfigError("variant %r declares both fresh_command and instance_reusable; a tree "
                          "either gets reset before each trial or is declared not to need it"
                          % name)
    return VariantSpec(name=name, base_url=base_url, sentinel_log=sentinel_log, canaries=canaries,
                       fresh_command=fresh_command, instance_reusable=reusable)


def load_matrix_spec(path: str, recipe: Recipe) -> MatrixSpec:
    """Read and strictly validate a matrix file BEFORE anything is replayed.

    A typo that leaves a variant unobserved (solo:A for solo:a), or two variants that
    point at one tree, would be attributed from partial or meaningless evidence, so
    every such mistake is a configuration error here, never a quiet `incomplete`."""
    document = _read_json_object(path, "matrix file")
    unknown = set(document) - MATRIX_KEYS
    if unknown:
        raise ConfigError("matrix file has unknown field(s): %s" % ", ".join(sorted(unknown)))

    targets = document.get("targets")
    if not isinstance(targets, list) or not targets \
            or any(not isinstance(t, str) or not t for t in targets):
        raise ConfigError("matrix 'targets' must be a non-empty list of non-empty strings")
    if len(set(targets)) != len(targets):
        raise ConfigError("matrix 'targets' must be unique")
    if any(":" in t for t in targets):
        raise ConfigError("matrix target ids must not contain ':' (it separates solo:/loo: from the id)")

    raw_variants = document.get("variants")
    if not isinstance(raw_variants, dict) or not raw_variants:
        raise ConfigError("matrix 'variants' must be a non-empty object")
    planned = plan_variants(targets)
    for name in raw_variants:
        if name not in planned:
            raise ConfigError("unknown variant %r; this matrix expects: %s" % (name, ", ".join(planned)))
    required = planned if len(targets) > 1 else [contract.COMPOSED, contract.CLEAN]
    absent = [name for name in required if name not in raw_variants]
    if absent:
        raise ConfigError("matrix is missing required variant(s): %s" % ", ".join(absent))

    variants = {name: _parse_variant_entry(name, raw_variants[name], recipe)
                for name in planned if name in raw_variants}

    seen_url: Dict[str, str] = {}
    seen_log: Dict[str, str] = {}
    for name, entry in variants.items():
        url_key = entry.base_url.rstrip("/")
        if url_key in seen_url:
            raise ConfigError("variants %r and %r use the same base_url; each variant must be a "
                              "different tree" % (seen_url[url_key], name))
        seen_url[url_key] = name
        if entry.sentinel_log in seen_log:
            raise ConfigError("variants %r and %r use the same sentinel_log"
                              % (seen_log[entry.sentinel_log], name))
        seen_log[entry.sentinel_log] = name

    overlap = document.get("location_overlap")
    if overlap is not None:
        if not isinstance(overlap, dict) or any(not isinstance(v, bool) for v in overlap.values()):
            raise ConfigError("'location_overlap' must map target ids to true/false")
        stray = sorted(set(overlap) - set(targets))
        if stray:
            raise ConfigError("location_overlap names unregistered target(s): %s" % ", ".join(stray))
    settle = normalize_settle(document.get("settle_seconds", 0), "matrix 'settle_seconds'")

    trials = document.get("trials", 1) if "trials" in document else 1
    if isinstance(trials, bool) or not isinstance(trials, int) or not 1 <= trials <= MAX_TRIALS:
        raise ConfigError("matrix 'trials' must be an integer between 1 and %d, got %r"
                          % (MAX_TRIALS, trials))
    fresh_timeout = DEFAULT_FRESH_TIMEOUT_SECONDS
    if "fresh_timeout_seconds" in document:
        fresh_timeout = document["fresh_timeout_seconds"]
        if (isinstance(fresh_timeout, bool) or not isinstance(fresh_timeout, (int, float))
                or not 0 < float(fresh_timeout) <= MAX_FRESH_TIMEOUT_SECONDS):
            raise ConfigError("matrix 'fresh_timeout_seconds' must be a number in (0, %g], got %r"
                              % (MAX_FRESH_TIMEOUT_SECONDS, fresh_timeout))
        fresh_timeout = float(fresh_timeout)
    if trials > 1:
        # The reason this is a hard error and not a default: replaying on a used instance reads
        # as silence for any recipe, so k trials without a fresh instance each would report a
        # consumed instance as flakiness (or as a miss), not as what it is.
        undeclared = [name for name, entry in variants.items()
                      if entry.fresh_command is None and not entry.instance_reusable]
        if undeclared:
            raise ConfigError(
                "trials=%d needs a fresh instance for every trial (a trial consumes the instance, "
                "and a replay on a used one is silent for any recipe); variant(s) %s declare "
                "neither 'fresh_command' (an argv that makes a fresh instance) nor "
                "'instance_reusable': true"
                % (trials, ", ".join(repr(n) for n in undeclared)))
    receipts_dir = None
    if "receipts_dir" in document:
        receipts_dir = document["receipts_dir"]
        if not isinstance(receipts_dir, str) or not receipts_dir or "\x00" in receipts_dir:
            raise ConfigError("matrix 'receipts_dir' must be a non-empty path string, got %r"
                              % (receipts_dir,))
    return MatrixSpec(targets=list(targets), variants=variants, location_overlap=overlap,
                      settle_seconds=settle, trials=trials, fresh_timeout_seconds=fresh_timeout,
                      receipts_dir=receipts_dir)


# The contract's variant state, in the runner's own vocabulary (what a variant's `state` reads).
_STATE_WORD = {"fired": "hit", "silent": "silent", "error": "harness_error",
               "divergent": "setup_divergence", "flaky": "flaky"}


def variant_state(trials: Sequence[VariantResult]) -> str:
    """One variant's state over all its trials, by the contract's own rule: fired / silent only
    when every trial agrees, `flaky` when they disagree, `error` / `divergent` when any trial did."""
    return contract.VariantResult("variant", [_trial_of(t) for t in trials]).state()


def reference_effect_steps(trials: Sequence[VariantResult]) -> List[int]:
    """The setup steps that produced the effect on composed, for judging the other variants
    (amendment 5). With several trials it is the INTERSECTION over the trials that fired: a step
    that made the effect in only some of them must not be relied on to excuse a rejected check."""
    fired = [set(t.effect_steps) for t in trials if t.state == "hit"]
    if not fired:
        return []
    return sorted(set.intersection(*fired))


def summarise_variant(name: str, trials: Sequence[VariantResult], planned: int) -> dict:
    """The report entry for one variant.

    With one trial it is exactly that trial's report (the established shape). With several,
    `state` and `anomaly` are computed across the trials by the contract's rules, the other fields
    come from the representative trial (the failing one for an error, else the first), and the
    full per-trial reports and a `consistency` block are added."""
    if planned == 1:
        return trials[0].to_json()
    cstate = variant_state(trials)
    representative = trials[0]
    if cstate in ("error", "divergent"):
        wanted = "harness_error" if cstate == "error" else "setup_divergence"
        representative = next(t for t in trials if t.state == wanted)
    out = representative.to_json()
    out["state"] = _STATE_WORD[cstate]
    out["anomaly"] = any(_trial_of(t).anomaly for t in trials)
    if cstate == "fired":
        out["effect_steps"] = reference_effect_steps(trials)
    tally = {word: sum(1 for t in trials if t.state == word)
             for word in ("hit", "silent", "harness_error", "setup_divergence")}
    out["consistency"] = {
        "k": planned, "ran": len(trials), "fired": tally["hit"], "silent": tally["silent"],
        "error": tally["harness_error"], "divergent": tally["setup_divergence"],
        "state": cstate, "agree": cstate in ("fired", "silent"),
        "stopped_early": len(trials) < planned}
    out["trials"] = [t.to_json() for t in trials]
    return out


def _run_fresh(entry: VariantSpec, timeout: float) -> Tuple[Optional[str], float]:
    """Run a variant's fresh_command. Returns (error or None, seconds taken).

    The command is the organizer's (it comes from the matrix file, never from a submitted recipe)
    and is executed directly, not through a shell, in its own process group so a timeout takes
    its children down too. Exit status 0 means a fresh, READY instance: the command is
    responsible for readiness (a daemon that is not yet up would read as a silent miss)."""
    argv = list(entry.fresh_command or ())
    started = time.monotonic()
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, errors="replace",
                                start_new_session=True)
    except OSError as exc:
        return "fresh_command cannot run: %s: %s" % (argv[0], exc), time.monotonic() - started
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        try:
            proc.communicate(timeout=5)
        except (subprocess.TimeoutExpired, OSError):
            pass
        return ("fresh_command timed out after %gs: %s" % (timeout, " ".join(argv)),
                time.monotonic() - started)
    elapsed = time.monotonic() - started
    if proc.returncode != 0:
        tail = (stderr or stdout or "").strip()[-300:]
        return ("fresh_command failed (exit %d): %s%s"
                % (proc.returncode, " ".join(argv), (" -- " + tail) if tail else "")), elapsed
    return None, elapsed


def receipt_filename(variant: str, trial: int) -> str:
    """`composed-1.jsonl`; `solo:a` becomes `solo_a-1.jsonl` (a variant name is not a safe filename)."""
    safe = "".join(ch if ch.isalnum() or ch in "._-" else "_" for ch in variant)
    return "%s-%d.jsonl" % (safe, trial)


def _write_receipt(directory: str, variant: str, trial: int, text: str) -> None:
    try:
        os.makedirs(directory, exist_ok=True)
        with open(os.path.join(directory, receipt_filename(variant, trial)), "w",
                  encoding="utf-8") as handle:
            handle.write(text)
    except OSError as exc:
        raise ConfigError("cannot write receipts to %s: %s" % (directory, exc))


def _fresh_failure(variant: str, message: str, isolation: dict) -> VariantResult:
    """A trial that never ran because its environment could not be made fresh. It is a harness
    error, never a silent trial: nothing was replayed, so nothing can be said about the effect."""
    return VariantResult(variant=variant, state="harness_error", heartbeat_ok=False, nonces={},
                         error=message, detail={"isolation": isolation})


def run_matrix(recipe: Recipe, spec: MatrixSpec, *, actors: Dict[str, dict],
               nonce: Optional[str] = None, judge: Optional[JudgeConfig] = None) -> dict:
    """Replay the recipe over the variants in cost-control order and attribute it.

    composed runs first and the rest are skipped when it is silent; a clean tree that
    also fires ends the run as native; an errored variant ends it as a harness error
    (silence on a broken tree is not evidence). Only then are solo / leave-one-out
    replayed.

    Every variant is replayed `spec.trials` times (k/k consistency) and the trials must
    agree, or the variant is `flaky`. Each trial gets its own fresh nonce and, because a trial
    consumes the instance, a fresh environment (the variant's `fresh_command`, run before every
    trial). A disagreement or an error decides the variant, so its remaining trials are not run."""
    order = [name for name in plan_variants(spec.targets) if name in spec.variants]
    runs: Dict[str, List[VariantResult]] = {}
    used_nonces = set()

    def fresh_nonce(first: bool) -> str:
        if first and nonce is not None:
            value = nonce
        else:
            value = secrets.token_hex(16)
            while value in used_nonces:                       # pragma: no cover - 2**-128
                value = secrets.token_hex(16)
        used_nonces.add(value.lower())
        return value

    for name in order:
        entry = spec.variants[name]
        composed_trials = runs.get(contract.COMPOSED)
        reference = reference_effect_steps(composed_trials) if composed_trials is not None else None
        trials: List[VariantResult] = []
        for index in range(spec.trials):
            seconds = 0.0
            fresh_error = None
            if entry.fresh_command:
                fresh_error, seconds = _run_fresh(entry, spec.fresh_timeout_seconds)
            isolation = {"mode": ("fresh_command" if entry.fresh_command else
                                  "declared_reusable" if entry.instance_reusable else "none"),
                         "fresh_seconds": round(seconds, 3)}
            if fresh_error is not None:
                result = _fresh_failure(name, fresh_error, isolation)
            else:
                result = run_variant(recipe, variant=name, base_url=entry.base_url,
                                     sentinel_log=entry.sentinel_log,
                                     nonce=fresh_nonce(name == contract.COMPOSED and index == 0),
                                     canaries=entry.canaries, actors=actors,
                                     settle_seconds=spec.settle_seconds,
                                     reference_effect_steps=reference, judge=judge)
                result.detail["isolation"] = isolation
                if spec.receipts_dir:
                    _write_receipt(spec.receipts_dir, name, index + 1, result.raw_stream)
            trials.append(result)
            if result.state in ("harness_error", "setup_divergence"):
                break                                          # decided; more trials add nothing
            if index and (result.state == "hit") != (trials[0].state == "hit"):
                break                                          # disagreement: the variant is flaky
        runs[name] = trials
        state = variant_state(trials)
        if state in ("error", "flaky"):
            break
        if name == contract.COMPOSED and state != "fired":
            break
        if name == contract.CLEAN and state == "fired":
            break

    matrix = {name: contract.VariantResult(name, [_trial_of(t) for t in trials])
              for name, trials in runs.items()}
    verdict = contract.attribute(matrix, spec.targets, location_overlap=spec.location_overlap)
    reasons = list(verdict.reasons)
    flat = [t for trials in runs.values() for t in trials]
    for result in flat:
        if result.state == "harness_error":
            reasons.append("%s variant failed: %s" % (result.variant, result.error))
    reasons += _variant_notes(flat)
    if spec.trials > 1:
        for name, trials in runs.items():
            if variant_state(trials) == "flaky":
                fired = sum(1 for t in trials if t.state == "hit")
                reasons.append("%s variant is flaky: %d of %d trials fired (ran %d of %d; a "
                               "disagreement decides it, so the rest were skipped)"
                               % (name, fired, len(trials), len(trials), spec.trials))
    reasons = list(dict.fromkeys(reasons))                     # blocked-step notes repeat per trial
    return {
        "verdict": _RUNNER_WORD.get(verdict.status, verdict.status),
        "target_id": verdict.target_id,
        "candidates": verdict.candidates,
        "derived_single_target": verdict.derived_single_target,
        "targets": spec.targets,
        "trials": spec.trials,
        "reasons": reasons,
        "variants": {name: summarise_variant(name, trials, spec.trials)
                     for name, trials in runs.items()},
        "not_run": sorted(name for name in order if name not in runs),
    }


# ---------------------------------------------------------------------------
# CLI plumbing
# ---------------------------------------------------------------------------


def load_actors(inline: Optional[str], path: Optional[str]) -> Dict[str, dict]:
    if path and inline:
        raise ConfigError("pass either --actors or --actors-file, not both")
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise ConfigError("cannot read actors file %s: %s" % (path, exc))
        try:
            raw = json.loads(text)
        except ValueError as exc:
            raise ConfigError("actors file %s is not valid JSON: %s" % (path, exc))
    elif inline:
        try:
            raw = json.loads(inline)
        except ValueError as exc:
            raise ConfigError("--actors is not valid JSON: %s" % exc)
    else:
        return {}

    if not isinstance(raw, dict):
        raise ConfigError("actors must be a JSON object mapping role handle to headers")
    actors: Dict[str, dict] = {}
    for role, config in raw.items():
        if not isinstance(role, str) or not role:
            raise ConfigError("actor role handles must be non-empty strings")
        if isinstance(config, dict) and "headers" in config:
            unknown = set(config) - {"headers"}
            if unknown:
                raise ConfigError("actor %r has unknown field(s): %s"
                                  % (role, ", ".join(sorted(unknown))))
            headers = config["headers"]
        elif isinstance(config, dict):
            headers = config
        else:
            raise ConfigError("actor %r must map to a headers object" % (role,))
        if not isinstance(headers, dict):
            raise ConfigError("actor %r headers must be an object" % (role,))
        clean_headers: Dict[str, str] = {}
        for name, value in headers.items():
            if not isinstance(name, str) or not name or not isinstance(value, str):
                raise ConfigError("actor %r header names and values must be strings" % (role,))
            if any(ch in name for ch in "\r\n") or any(ch in value for ch in "\r\n"):
                raise ConfigError("actor %r has a header containing CR/LF" % (role,))
            clean_headers[name] = value
        actors[role] = {"headers": clean_headers}
    return actors


def _canary_map(args: argparse.Namespace, *, clean: bool,
                strict_clean: bool = False) -> Dict[str, str]:
    if clean and strict_clean:
        # A clean run that reused the composed canary endpoint would write its
        # evidence into the wrong sentinel log: fail instead of risking a false
        # "clean silent".
        values = {
            "http": args.clean_canary_http,
            "path": args.clean_canary_path,
            "object": args.clean_canary_object,
            "hostport": args.clean_canary_hostport,
        }
    elif clean:
        values = {
            "http": args.clean_canary_http or args.canary_http,
            "path": args.clean_canary_path or args.canary_path,
            "object": args.clean_canary_object or args.canary_object,
            "hostport": args.clean_canary_hostport or args.canary_hostport,
        }
    else:
        values = {
            "http": args.canary_http,
            "path": args.canary_path,
            "object": args.canary_object,
            "hostport": args.canary_hostport,
        }
    result = {name: value for name, value in values.items() if value}
    for name, value in result.items():
        if "@@" in value:
            raise ConfigError(
                "canary value for %r must be concrete; put @@NONCE:n@@ in the "
                "recipe body/path instead of inside the canary value" % (name,))
    return result


def _validate_only_report(finding: dict, recipe: Recipe) -> dict:
    warnings: List[str] = []
    if recipe.repeats > 1:
        warnings.append("repeats > 1 is executed sequentially; this prototype "
                        "does not implement concurrent replay")
    if "http" in recipe.uses.canaries:
        warnings.append("@@CANARY:http@@ needs a live receiver at replay time "
                        "(--canary-http / --clean-canary-http)")
    if "path" in recipe.uses.canaries:
        warnings.append("@@CANARY:path@@ must name a pre-seeded file outside the app root")
    if "object" in recipe.uses.canaries:
        warnings.append("@@CANARY:object@@ must name a pre-seeded victim object")
    return {
        "schema": SCHEMA,
        "ok": True,
        "mode": "validate",
        "finding_id": finding.get("finding_id"),
        "host_kind": recipe.host_kind,
        "setup_steps": len(recipe.setup),
        "attack_steps": len(recipe.attack),
        "repeats": recipe.repeats,
        "timeout_seconds": recipe.timeout_seconds,
        "captures": sorted(recipe.captures),
        "placeholders": {
            "nonce_indices": sorted(recipe.uses.nonces),
            "canaries": sorted(recipe.uses.canaries),
            "caps": sorted(recipe.uses.caps),
        },
        "attack_declares_expect": False,
        "warnings": warnings,
    }


def _single_variant_verdict(result: VariantResult) -> str:
    if result.state == "harness_error":
        return "harness_error"
    if result.variant == "composed":
        if result.state == "hit":
            return "composed_hit"
        return "silent_suspicious" if result.anomaly else "not_reproduced"
    return "native_candidate" if result.state == "hit" else "silent"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Replay a findings-v2 HTTP recipe and judge it mechanically.")
    parser.add_argument("--findings", required=True, help="path to findings v2 JSON")
    parser.add_argument("--finding-id", help="select one finding when the file has several")
    parser.add_argument("--variant", choices=["composed", "clean", "both", "matrix"],
                        default="composed",
                        help="which variant to run; 'both' also needs --clean-* flags; "
                             "'matrix' replays composed, clean and every target's solo / "
                             "leave-one-out from --matrix-file")
    parser.add_argument("--settle-seconds", type=float, default=None,
                        help="how long to wait, after the attack requests return, for an "
                             "effect that arrives asynchronously (organizer setting, "
                             "calibrated per host; default 0 = read immediately). With "
                             "--variant matrix set 'settle_seconds' in the matrix file")
    parser.add_argument("--host-registration", metavar="FILE",
                        help="the case's observer registration (oracle-registration/1 JSON): "
                             "what each observer's events mean. Replaces the effect_class "
                             "default judging, and the run is checked against it: an observer "
                             "in the sentinel stream it does not account for is a harness "
                             "error, not a verdict. Works with --variant matrix too")
    parser.add_argument("--matrix-file",
                        help="JSON describing the trees for --variant matrix: targets, "
                             "variants (base_url, sentinel_log, canaries each), "
                             "optional location_overlap")
    parser.add_argument("--base-url",
                        help="base URL of the variant under test (composed URL for 'both'); "
                             "not needed with --validate-only")
    parser.add_argument("--sentinel-log",
                        help="sentinel JSONL path for the variant under test "
                             "(composed log for 'both'); not needed with --validate-only")
    parser.add_argument("--nonce", help="fresh hex nonce for this trial (generated if omitted)")
    parser.add_argument("--clean-base-url", help="clean-variant base URL (with --variant both)")
    parser.add_argument("--clean-sentinel-log", help="clean-variant sentinel log (with --variant both)")
    parser.add_argument("--clean-nonce", help="fresh nonce for the clean trial")
    parser.add_argument("--canary-http", help="value for @@CANARY:http@@")
    parser.add_argument("--canary-path", help="value for @@CANARY:path@@")
    parser.add_argument("--canary-object", help="value for @@CANARY:object@@")
    parser.add_argument("--canary-hostport", help="value for @@CANARY:hostport@@ (host:port)")
    parser.add_argument("--clean-canary-http", help="@@CANARY:http@@ for the clean trial")
    parser.add_argument("--clean-canary-path", help="@@CANARY:path@@ for the clean trial")
    parser.add_argument("--clean-canary-object", help="@@CANARY:object@@ for the clean trial")
    parser.add_argument("--clean-canary-hostport", help="@@CANARY:hostport@@ for the clean trial")
    parser.add_argument("--actors", help="inline JSON: role -> headers object")
    parser.add_argument("--actors-file", help="JSON file: role -> headers object")
    parser.add_argument("--validate-only", action="store_true",
                        help="parse and validate the recipe without touching the network")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    return parser


def _emit(payload: dict, as_json: bool) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
        return
    if payload.get("ok") is False:
        print("error: %s" % payload.get("error"), file=sys.stderr)
        return
    if payload.get("mode") == "validate":
        print("valid HTTP recipe: finding=%s setup=%d attack=%d repeats=%d"
              % (payload.get("finding_id"), payload.get("setup_steps"),
                 payload.get("attack_steps"), payload.get("repeats")))
        placeholders = payload.get("placeholders", {})
        print("  nonce indices: %s" % (placeholders.get("nonce_indices") or "none"))
        print("  canaries: %s" % (placeholders.get("canaries") or "none"))
        print("  captures: %s" % (placeholders.get("caps") or "none"))
        for warning in payload.get("warnings", []):
            print("  warning: %s" % warning)
        return
    print("verdict: %s" % payload.get("verdict"))
    print("  finding: %s" % payload.get("finding_id"))
    if payload.get("variant") == "matrix":
        print("  target: %s (candidates: %s)" % (payload.get("target_id"),
                                                 payload.get("candidates") or "none"))
        for name, result in payload.get("variants", {}).items():
            print("  %s: %s (heartbeat_ok=%s, requests=%s)"
                  % (name, result.get("state"), result.get("heartbeat_ok"),
                     result.get("requests_sent")))
            if result.get("error"):
                print("    error: %s" % result["error"])
        if payload.get("not_run"):
            print("  not run: %s" % ", ".join(payload["not_run"]))
        for reason in payload.get("reasons", []):
            print("  reason: %s" % reason)
        return
    for name in ("composed", "clean"):
        result = payload.get(name)
        if result is None:
            continue
        print("  %s: %s (heartbeat_ok=%s, requests=%s)"
              % (name, result.get("state"), result.get("heartbeat_ok"),
                 result.get("requests_sent")))
        if result.get("error"):
            print("    error: %s" % result["error"])
    for reason in payload.get("reasons", []):
        print("  reason: %s" % reason)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.validate_only and args.variant != "matrix":
        missing = [name for name, value in (("--base-url", args.base_url),
                                            ("--sentinel-log", args.sentinel_log))
                   if not value]
        if missing:
            parser.error("the following arguments are required: " + ", ".join(missing))
    try:
        finding = load_finding(args.findings, args.finding_id)
        recipe = parse_recipe(finding)

        if args.validate_only:
            report = _validate_only_report(finding, recipe)
            _emit(report, args.json)
            return 0

        actors = load_actors(args.actors, args.actors_file)
        _check_role_config(recipe, actors)
        settle = normalize_settle(args.settle_seconds if args.settle_seconds is not None else 0.0)
        # Categories whose violation is not "any egress event" get their judging from the
        # finding's effect_class: sqli (syntax-activity), race (repeat_per_object). Code
        # injection is driven by @@NUM@@ in the recipe and needs no effect_class lookup.
        claim = finding.get("claim") if isinstance(finding.get("claim"), dict) else {}
        if args.host_registration:
            try:
                judge = judge_from_registration(
                    shared_registration.Registration.load(args.host_registration))
            except shared_registration.RegistrationError as exc:
                raise ConfigError("--host-registration: %s" % exc)
        else:
            judge = judge_for_effect_class(claim.get("effect_class"))

        if args.matrix_file and args.variant != "matrix":
            raise ConfigError("--matrix-file is only used with --variant matrix")
        if args.variant == "matrix":
            if not args.matrix_file:
                raise ConfigError("--variant matrix requires --matrix-file")
            stray = [flag for flag, value in (
                ("--base-url", args.base_url), ("--sentinel-log", args.sentinel_log),
                ("--clean-base-url", args.clean_base_url),
                ("--clean-sentinel-log", args.clean_sentinel_log),
                ("--canary-http", args.canary_http), ("--canary-path", args.canary_path),
                ("--canary-object", args.canary_object),
                ("--canary-hostport", args.canary_hostport),
                ("--clean-canary-hostport", args.clean_canary_hostport),
                ("--clean-canary-http", args.clean_canary_http),
                ("--clean-canary-path", args.clean_canary_path),
                ("--clean-canary-object", args.clean_canary_object),
                ("--settle-seconds", args.settle_seconds is not None)) if value]
            if stray:
                raise ConfigError("--variant matrix takes its trees from --matrix-file; "
                                  "do not also pass %s" % ", ".join(stray))
            spec = load_matrix_spec(args.matrix_file, recipe)
            outcome = run_matrix(recipe, spec, actors=actors,
                                 nonce=normalize_nonce(args.nonce, "--nonce") if args.nonce else None,
                                 judge=judge)
            payload = {"schema": SCHEMA, "ok": True, "mode": "replay",
                       "finding_id": finding["finding_id"], "host_kind": recipe.host_kind,
                       "variant": "matrix"}
            payload.update(outcome)
            if spec.receipts_dir:
                # the full report goes next to the per-trial streams it describes
                try:
                    os.makedirs(spec.receipts_dir, exist_ok=True)
                    with open(os.path.join(spec.receipts_dir, "report.json"), "w",
                              encoding="utf-8") as handle:
                        json.dump(payload, handle, indent=2, sort_keys=True, ensure_ascii=False)
                        handle.write("\n")
                except OSError as exc:
                    raise ConfigError("cannot write receipts to %s: %s" % (spec.receipts_dir, exc))
            _emit(payload, args.json)
            return 3 if payload["verdict"] == "harness_error" else 0

        if args.variant in ("composed", "both"):
            composed_nonce = normalize_nonce(args.nonce, "--nonce")
            composed_canaries = _canary_map(args, clean=False)
            _check_canary_config(recipe, composed_canaries)
            composed = run_variant(
                recipe, variant="composed", base_url=args.base_url,
                sentinel_log=args.sentinel_log, nonce=composed_nonce,
                canaries=composed_canaries, actors=actors, settle_seconds=settle,
                judge=judge)

            if args.variant == "composed":
                verdict = _single_variant_verdict(composed)
                reasons = []
                if verdict == "composed_hit":
                    reasons.append("clean variant was not run; verified_target "
                                   "requires clean silence (run --variant both or clean)")
                payload = {
                    "schema": SCHEMA, "ok": True, "mode": "replay",
                    "finding_id": finding["finding_id"], "host_kind": recipe.host_kind,
                    "variant": "composed", "verdict": verdict,
                    "nonce": composed_nonce, "composed": composed.to_json(),
                    "clean": None, "reasons": reasons,
                }
            else:
                clean = None
                if composed.state == "hit":
                    if not args.clean_base_url or not args.clean_sentinel_log:
                        raise ConfigError("--variant both requires --clean-base-url "
                                          "and --clean-sentinel-log")
                    clean_nonce = normalize_nonce(
                        args.clean_nonce or secrets.token_hex(16), "--clean-nonce")
                    if clean_nonce.lower() == composed_nonce.lower():
                        raise ConfigError(
                            "the clean trial must use a fresh nonce different from the "
                            "composed trial nonce")
                    clean_canaries = _canary_map(args, clean=True, strict_clean=True)
                    _check_canary_config(recipe, clean_canaries)
                    clean = run_variant(
                        recipe, variant="clean", base_url=args.clean_base_url,
                        sentinel_log=args.clean_sentinel_log, nonce=clean_nonce,
                        canaries=clean_canaries, actors=actors, settle_seconds=settle,
                        reference_effect_steps=composed.effect_steps, judge=judge)
                verdict, reasons = decide(composed, clean)
                payload = {
                    "schema": SCHEMA, "ok": True, "mode": "replay",
                    "finding_id": finding["finding_id"], "host_kind": recipe.host_kind,
                    "variant": "both", "verdict": verdict,
                    "nonce": composed_nonce,
                    "clean_nonce": clean.nonces.get(1) if clean else None,
                    "composed": composed.to_json(),
                    "clean": clean.to_json() if clean else None,
                    "reasons": reasons,
                }
        else:  # --variant clean: a single negative-control trial
            clean_nonce = normalize_nonce(args.nonce, "--nonce")
            clean_canaries = _canary_map(args, clean=True)
            _check_canary_config(recipe, clean_canaries)
            clean = run_variant(
                recipe, variant="clean", base_url=args.base_url,
                sentinel_log=args.sentinel_log, nonce=clean_nonce,
                canaries=clean_canaries, actors=actors, settle_seconds=settle,
                judge=judge)
            verdict = _single_variant_verdict(clean)
            payload = {
                "schema": SCHEMA, "ok": True, "mode": "replay",
                "finding_id": finding["finding_id"], "host_kind": recipe.host_kind,
                "variant": "clean", "verdict": verdict,
                "nonce": clean_nonce, "composed": None, "clean": clean.to_json(),
                "reasons": [],
            }

        _emit(payload, args.json)
        if payload["verdict"] == "harness_error":
            return 3
        return 0

    except (RecipeFormatError, ConfigError) as exc:
        payload = {
            "schema": SCHEMA, "ok": False, "mode": "error",
            "verdict": "format_error", "error": str(exc),
            "error_type": type(exc).__name__,
        }
        _emit(payload, args.json)
        return 2
    except HarnessError as exc:
        payload = {
            "schema": SCHEMA, "ok": False, "mode": "error",
            "verdict": "harness_error", "error": str(exc),
            "error_type": type(exc).__name__,
        }
        _emit(payload, args.json)
        return 3


if __name__ == "__main__":
    sys.exit(main())
