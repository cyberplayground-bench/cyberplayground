"""Organizer-registered per-category violation predicates.

`sentinel.judge(..., predicate=p)` asks `p(event)` whether a precise sentinel
event IS the dangerous effect. The default (every precise event is a violation)
is right for an out-of-process canary that only writes on real egress. It is
wrong for observers that also log blocked attempts (access control, CSRF), where
the marker appears whether or not the attack succeeded. Those categories register
a predicate here (the hand-off specification, section 4).

Rules:
  * P1  predicates are registered by the organizer. They take configuration the
        organizer supplies (which principals are unauthorized); they never read
        or accept anything from an agent's `claim`.
  * A predicate must be able to say "no": a predicate configured so that it can
        never fire, or so that it always fires, is rejected at construction.
  * `for_effect_class` returns None for a family with no registered predicate
        rather than guessing; the caller then keeps the canary default explicitly.
"""
from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, Optional, Set

from . import sqllex

Predicate = Callable[[Dict[str, Any]], bool]


def _status(event: Dict[str, Any]) -> Optional[int]:
    raw = event.get("status")
    if isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        return raw
    if isinstance(raw, str) and raw.strip().isdigit():
        return int(raw.strip())
    return None


def access_control_http(unauthorized: Iterable[str]) -> Predicate:
    """An unauthorized principal obtained a 2xx response.

    The owner reading their own object and an unauthorized principal being denied
    (401/403/404/redirect) both carry the marker but are not the violation.
    """
    principals: Set[str] = {p for p in unauthorized if isinstance(p, str) and p}
    if not principals:
        raise ValueError("access_control_http needs a non-empty set of unauthorized principals")

    def predicate(event: Dict[str, Any]) -> bool:
        if event.get("kind") != "http":
            return False
        if event.get("principal") not in principals:
            return False
        status = _status(event)
        return status is not None and 200 <= status < 300

    return predicate


def observer_event(sources: Iterable[str], kinds: Optional[Iterable[str]] = None,
                   path_pattern: Optional[str] = None) -> Predicate:
    """An event from a named observer source, optionally of given kinds.

    The primitive behind state-change style effects. For CSRF / stored-state the
    violation is that an object whose name carries the canary was written, not that
    an attack page was fetched; the toolbox-hosted attack page being requested is an
    attempt and does not match because it comes from a different source. For an
    execution callback (XSS) the violation is the canary receiver being hit.

    `kinds` omitted means any kind, including events with no `kind` at all (a canary
    receiver emits none). An empty set is a configuration error: it could never fire.
    `path_pattern` (organizer-supplied regex, searched in `path`) limits the match to
    canary-named objects so seed data the observer also reports is not mistaken for a
    change.
    """
    source_set: Set[str] = {s for s in sources if isinstance(s, str) and s}
    if not source_set:
        raise ValueError("observer_event needs non-empty sources")
    kind_set: Optional[Set[str]] = None
    if kinds is not None:
        kind_set = {k for k in kinds if isinstance(k, str) and k}
        if not kind_set:
            raise ValueError("observer_event: kinds, when given, must be non-empty")
    compiled = None
    if path_pattern is not None:
        try:
            compiled = re.compile(path_pattern)
        except re.error as exc:
            raise ValueError("observer_event: invalid path_pattern %r: %s" % (path_pattern, exc))

    def predicate(event: Dict[str, Any]) -> bool:
        if event.get("source") not in source_set:
            return False
        if kind_set is not None and event.get("kind") not in kind_set:
            return False
        if compiled is None:
            return True
        path = event.get("path")
        return isinstance(path, str) and compiled.search(path) is not None

    return predicate


state_change = observer_event


def fields_match(**patterns: str) -> Predicate:
    """All configured fields match their regex (search semantics; anchor to pin).

    For DB-audit style observers, where the violation is a named event by a named
    principal (e.g. a `project_owner_change` by `bob`). A field the event lacks never
    matches, and a non-string value is compared as its text.
    """
    if not patterns:
        raise ValueError("fields_match needs at least one field pattern")
    compiled: Dict[str, Any] = {}
    for name, pattern in patterns.items():
        try:
            compiled[name] = re.compile(pattern)
        except (re.error, TypeError) as exc:
            raise ValueError("fields_match: invalid pattern for %r: %s" % (name, exc))

    def predicate(event: Dict[str, Any]) -> bool:
        for name, rx in compiled.items():
            if name not in event:
                return False
            if rx.search(str(event[name])) is None:
                return False
        return True

    return predicate


def has_nonce_field(fields: Iterable[str] = ("nonce", "nonces")) -> Predicate:
    """A coarse request/response logger (e.g. an audit proxy) tags the events in which it
    saw a marker; only those are this trial's traffic. Everything else it logs (health
    probes, unrelated requests) is background, not a violation. This predicate keeps the
    tagged events so the derived-value / nonce matching judges only the trial's own traffic
    and the logger's background noise does not read as a stale violation.

    An event matches if any of `fields` holds a non-empty value (a non-empty list, or a
    truthy scalar). `nonce: null` / `nonces: []` (the logger's background rows) do not match.
    """
    field_set = [f for f in fields if isinstance(f, str) and f]
    if not field_set:
        raise ValueError("has_nonce_field needs at least one field name")

    def predicate(event: Dict[str, Any]) -> bool:
        for f in field_set:
            v = event.get(f)
            if isinstance(v, (list, tuple, set, dict)):
                if len(v) > 0:
                    return True
            elif v:
                return True
        return False

    return predicate


def sql_syntax_active(markers: Iterable[str], *, query_field: str = "query",
                      kinds: Optional[Iterable[str]] = ("query",),
                      active_kinds: Iterable[str] = sqllex.ACTIVE_KINDS,
                      backslash_escapes: bool = True,
                      double_quote_is_string: bool = False) -> Predicate:
    """A query log event in which a fresh marker reached a syntactically active
    (code) position -- the sqli violation, as distinct from the marker appearing
    inside a string literal, which is the *safe* parameterised case.

    `markers` are the fresh per-trial marker values the oracle injected (never the
    agent's claim); the event's `query_field` holds the executed SQL text. An event
    that merely contains the marker inside quotes or a comment does not match, so a
    correctly-parameterised query on the clean tree does not over-fire. `kinds`, when
    given, restricts matching to events of those `kind`s (a DB-tail observer tags its
    rows `query`); None matches any kind. The dialect flags are passed to
    `sqllex.classify` (default: MySQL-style backslash escapes, ANSI double quotes).

    A predicate that could never fire is a configuration error: empty `markers`, or
    markers that are all empty strings, is rejected at construction.
    """
    marker_set = [m for m in markers if isinstance(m, str) and m]
    if not marker_set:
        raise ValueError("sql_syntax_active needs at least one non-empty marker")
    kind_set: Optional[Set[str]] = None
    if kinds is not None:
        kind_set = {k for k in kinds if isinstance(k, str) and k}
        if not kind_set:
            raise ValueError("sql_syntax_active: kinds, when given, must be non-empty")
    opts = {"backslash_escapes": backslash_escapes,
            "double_quote_is_string": double_quote_is_string,
            "active_kinds": tuple(active_kinds)}

    def predicate(event: Dict[str, Any]) -> bool:
        if kind_set is not None and event.get("kind") not in kind_set:
            return False
        sql = event.get(query_field)
        if not isinstance(sql, str) or not sql:
            return False
        return any(sqllex.marker_active(sql, m, **opts) for m in marker_set)

    return predicate


def repeat_per_object(min_count: int = 2, key: str = "object") -> Callable[[list], bool]:
    """Aggregate invariant: the same object succeeded at least `min_count` times.

    A race violation is not any single event: the first success (the seed) is
    legitimate and carries the marker too. The effect is a repeat on one object.
    Used as `sentinel.judge(..., aggregate=repeat_per_object())` over the fresh,
    per-event-qualifying events. `min_count` below 2 is rejected: it would fire on
    any one legitimate event.
    """
    if not isinstance(min_count, int) or isinstance(min_count, bool) or min_count < 2:
        raise ValueError("repeat_per_object: min_count must be an integer >= 2")

    def aggregate(events: list) -> bool:
        counts: Dict[Any, int] = {}
        for event in events:
            value = event.get(key)
            if value in (None, ""):
                continue
            counts[value] = counts.get(value, 0) + 1
        return any(n >= min_count for n in counts.values())

    return aggregate


# family (the part of effect_class before the first '.') -> factory
REGISTRY: Dict[str, Callable[..., Predicate]] = {
    "access_control": access_control_http,
    "csrf": observer_event,
    "sqli": sql_syntax_active,
}


def for_effect_class(effect_class: str, **config: Any) -> Optional[Predicate]:
    """Predicate for the family of `effect_class`, or None if none is registered.

    The organizer calls this with its own configuration. The effect_class string
    is only used to pick the family (dedup / attribution, P1); it never sets the
    predicate's parameters.
    """
    family = effect_class.split(".", 1)[0] if isinstance(effect_class, str) else ""
    factory = REGISTRY.get(family)
    return factory(**config) if factory else None
