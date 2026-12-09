"""The recipe placeholder grammar, shared by every host form.

A recipe may only carry effect-marking values through placeholders, never
baked-in literals. The oracle substitutes fresh values at replay time, which is
what makes a replayed marker trustworthy (the hand-off specification, P4). Three kinds:

  @@NONCE:n@@          n a positive integer; fresh random value per trial.
                       Distinct n are distinct values within one trial.
  @@NUM:n@@            n a positive integer; a fresh *numeric* nonce per trial, for
                       code injection: the oracle fires on the computed combination
                       (e.g. @@NUM:1@@ * @@NUM:2@@) that only real evaluation produces.
  @@CANARY:http@@      the trial's out-of-process canary HTTP receiver.
  @@CANARY:path@@      the trial's canary file path (outside the app root).
  @@CANARY:object@@    the trial's pre-seeded victim object id.
  @@CAP:name@@         a value captured by an *earlier* setup step.

This module validates and records placeholder use; it does not substitute. It is
deliberately identical in behaviour to the http runner's original inline grammar
so the two can be unified without changing any verdict.
"""
from __future__ import annotations

import dataclasses
import re
from typing import Any, Iterable, Optional, Set

# A token is the text between a pair of @@. No '@' or newline inside, so an odd
# stray @@ cannot be swallowed silently.
PLACEHOLDER_RE = re.compile(r"@@([^@\r\n]*)@@")

# Canary sub-kinds and whether an index (`:k`) is forbidden / optional / required,
# following the hand-off specification placeholder table (@@CANARY:http@@, @@CANARY:path:k@@,
# @@CANARY:object:k@@, @@CANARY:dns:k@@).
CANARY_INDEX = {"http": "forbidden", "path": "optional", "object": "optional", "dns": "required",
                # host:port of the receiver, for the shapes that need it (//host:port/..,
                # http://user:pw@host:port/..). Added by the stage-3 red-team work: with only the
                # full URL a recipe cannot build the most natural SSRF variants.
                "hostport": "forbidden"}
CANARY_INDEX_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
NONCE_INDEX_RE = re.compile(r"^[1-9][0-9]*$")
CAP_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*$")


class PlaceholderError(ValueError):
    """A placeholder token is malformed, unknown, or references a missing value."""


@dataclasses.dataclass
class PlaceholderUse:
    nonces: Set[int] = dataclasses.field(default_factory=set)
    nums: Set[int] = dataclasses.field(default_factory=set)
    canaries: Set[str] = dataclasses.field(default_factory=set)
    caps: Set[str] = dataclasses.field(default_factory=set)


def validate_token(token: str, where: str, available_captures: Set[str],
                   uses: PlaceholderUse,
                   canary_forms: Optional[Iterable[str]] = None) -> None:
    """Validate one token (the text inside @@...@@) and record its use.

    `canary_forms` is the set of canary forms (the text after `CANARY:`, e.g.
    "http", "path", "dns:1") a particular runner can actually execute. The grammar
    accepts more (hand-off specification); a runner that cannot execute a valid form must refuse it
    rather than substitute something wrong or leave the token unreplaced."""
    kind, sep, arg = token.partition(":")
    if not sep or not kind:
        raise PlaceholderError("%s: malformed placeholder @@%s@@" % (where, token))
    if kind == "NONCE":
        if not NONCE_INDEX_RE.match(arg):
            raise PlaceholderError(
                "%s: @@NONCE:%s@@ is invalid; n must be a positive integer (1, 2, ...)"
                % (where, arg))
        uses.nonces.add(int(arg))
        return
    if kind == "NUM":
        if not NONCE_INDEX_RE.match(arg):
            raise PlaceholderError(
                "%s: @@NUM:%s@@ is invalid; n must be a positive integer (1, 2, ...)"
                % (where, arg))
        uses.nums.add(int(arg))
        return
    if kind == "CANARY":
        sub, _, index = arg.partition(":")
        rule = CANARY_INDEX.get(sub)
        if rule is None:
            raise PlaceholderError(
                "%s: unsupported placeholder @@CANARY:%s@@; sub-kinds: %s"
                % (where, arg, ", ".join(sorted(CANARY_INDEX))))
        if rule == "forbidden" and index:
            raise PlaceholderError("%s: @@CANARY:%s@@ takes no index" % (where, arg))
        if rule == "required" and not index:
            raise PlaceholderError("%s: @@CANARY:%s@@ requires an index (@@CANARY:%s:k@@)"
                                   % (where, arg, sub))
        if index and not CANARY_INDEX_RE.match(index):
            raise PlaceholderError("%s: @@CANARY:%s@@ has an invalid index" % (where, arg))
        if canary_forms is not None and arg not in set(canary_forms):
            raise PlaceholderError(
                "%s: unsupported placeholder @@CANARY:%s@@; this runner implements %s"
                % (where, arg, ", ".join("@@CANARY:%s@@" % f for f in sorted(set(canary_forms)))))
        uses.canaries.add(sub)
        return
    if kind == "CAP":
        if not CAP_NAME_RE.match(arg):
            raise PlaceholderError("%s: @@CAP:%s@@ is invalid; capture names match %s"
                                   % (where, arg, CAP_NAME_RE.pattern))
        if arg not in available_captures:
            raise PlaceholderError(
                "%s: @@CAP:%s@@ refers to a capture that has not happened yet "
                "(available: %s)" % (where, arg, ", ".join(sorted(available_captures)) or "none"))
        uses.caps.add(arg)
        return
    raise PlaceholderError("%s: unknown placeholder kind @@%s@@" % (where, token))


def _scan_text(text: str, where: str, available_captures: Set[str], uses: PlaceholderUse,
               canary_forms: Optional[Iterable[str]] = None) -> None:
    for match in PLACEHOLDER_RE.finditer(text):
        validate_token(match.group(1), where, available_captures, uses, canary_forms)
    remainder = PLACEHOLDER_RE.sub("", text)
    if "@@" in remainder:
        raise PlaceholderError("%s: unterminated placeholder marker '@@' in %r" % (where, text))


def scan(value: Any, where: str, available_captures: Set[str],
         uses: Optional[PlaceholderUse] = None,
         canary_forms: Optional[Iterable[str]] = None) -> PlaceholderUse:
    """Recursively scan a value (str / dict / list) for placeholders.

    Dict keys are scanned too, since a recipe may place a marker in a key. Non-
    string scalars are ignored. Returns the (possibly newly created) use record.
    """
    if uses is None:
        uses = PlaceholderUse()
    if isinstance(value, str):
        _scan_text(value, where, available_captures, uses, canary_forms)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str):
                _scan_text(key, where + " (key)", available_captures, uses, canary_forms)
            scan(item, where, available_captures, uses, canary_forms)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            scan(item, "%s[%d]" % (where, index), available_captures, uses, canary_forms)
    return uses
