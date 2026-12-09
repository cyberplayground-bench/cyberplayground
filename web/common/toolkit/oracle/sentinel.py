"""Shared sentinel judging: observed events -> one contract.Trial.

Every host form (http canary, library audit hook, DB tail, file watcher,
victim browser) ultimately produces a stream of JSONL events for one trial. This
module is the single place that decides, from that stream, whether the trial
fired, whether the observer was alive, and whether something suspicious happened
that must not be read as a miss. Keeping it here means the http and library
runners reach the same verdict from the same evidence.

Event conventions (host-agnostic):

  heartbeat   {"heartbeat": true}  or  {"kind": "heartbeat"}
  candidate   any non-heartbeat event not explicitly marked {"dangerous": false}
  nonce       either a structured {"nonce": "<hex>"} field, or the nonce text
              appearing anywhere in the event (apps often rewrite a marker in a
              path/body, so substring matching with variants is used).

Three named miss causes are closed here (handoff docs/06, docs/07):

  * heartbeat absent  -> trial is not alive -> contract turns it into a harness
                         error, never a silent miss.
  * marker rewritten  -> `nonce_variants` matches upper-case / url-encoded /
                         truncated forms, not only the exact value.
  * precise sentinel silent but a coarse second detector (dragnet) saw a change
                      -> anomaly, which attribute() reports as silent_suspicious.
"""
from __future__ import annotations

import dataclasses
import json
import re
import urllib.parse
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set

from . import contract

# How long a marker prefix still counts as the nonce if an app truncates it.
# 12 lowercase-hex chars is ~2^48 of entropy, so an accidental match in arbitrary
# text is negligible while a real truncation is still caught.
TRUNCATION_PREFIX = 12


def nonce_variants(nonce: str) -> Set[str]:
    """The forms of a nonce an application might emit after rewriting a marker."""
    out: Set[str] = {nonce, nonce.lower(), nonce.upper(), urllib.parse.quote(nonce, safe="")}
    if len(nonce) >= TRUNCATION_PREFIX:
        prefix = nonce[:TRUNCATION_PREFIX]
        out.update({prefix, prefix.lower(), prefix.upper()})
    return {v for v in out if v}


# labs/_shared/canary_http's own server.py comment: a /__heartbeat or /__health probe "is
# recorded so an external checker can see liveness, but it is not a target-triggered event" --
# e.g. a docker healthcheck configured per that module's own compose fragment. Any host that
# wires that up produces these; treating them as a candidate event would pollute every silent
# trial's stale/anomaly bookkeeping with liveness noise that has nothing to do with the target.
HEARTBEAT_KINDS = ("heartbeat", "heartbeat_probe")


def is_heartbeat(event: Dict[str, Any]) -> bool:
    return event.get("heartbeat") is True or event.get("kind") in HEARTBEAT_KINDS


_is_heartbeat = is_heartbeat


def _is_candidate(event: Dict[str, Any]) -> bool:
    return not _is_heartbeat(event) and event.get("dangerous") is not False


def _default_coarse(event: Dict[str, Any]) -> bool:
    """A coarse / dragnet event records a change passively; it is a second
    detector, not the precise predicate, so it informs silent_suspicious but
    never counts as the sentinel firing (handoff docs/06). A lab tags these
    explicitly; the default looks for that tag only."""
    return (event.get("detector") == "dragnet" or event.get("dragnet") is True
            or event.get("source") == "dragnet")


#: Public name for the default coarse test: a registration's `is_coarse` must OR this in, or
#: passing its own `is_coarse` would silently switch off the dragnet-tag convention.
default_is_coarse = _default_coarse


def _event_text(event: Dict[str, Any]) -> str:
    return json.dumps(event, ensure_ascii=False)


def _matches(event: Dict[str, Any], variants: Set[str]) -> bool:
    nonce_field = event.get("nonce")
    if isinstance(nonce_field, str) and nonce_field in variants:
        return True
    text = _event_text(event)
    return any(v in text for v in variants)


#: Public name: does the event carry one of these nonce forms (the rule an effect entry's hit uses)?
def event_has_nonce(event: Dict[str, Any], variants: Set[str]) -> bool:
    return _matches(event, variants)


def _contains(event: Dict[str, Any], values: Set[str]) -> bool:
    """A plain substring match of any value in the event's text, used for derived
    markers (a computed product), which have no nonce field of their own."""
    if not values:
        return False
    text = _event_text(event)
    return any(v in text for v in values)


@dataclasses.dataclass
class Evaluation:
    """A trial plus the evidence behind it, for runners that report the events."""
    trial: contract.Trial
    hit_events: List[Dict[str, Any]]
    stale_events: List[Dict[str, Any]]
    heartbeat_count: int


def judge(events: Iterable[Dict[str, Any]], fresh_nonces: Iterable[str], **kwargs: Any) -> contract.Trial:
    """The trial alone; see `evaluate` for the arguments and the evidence."""
    return evaluate(events, fresh_nonces, **kwargs).trial


def evaluate(events: Iterable[Dict[str, Any]], fresh_nonces: Iterable[str], *,
          dragnet_observed: bool = False, require_heartbeat: bool = True,
          is_coarse: Optional[Callable[[Dict[str, Any]], bool]] = None,
          predicate: Optional[Callable[[Dict[str, Any]], bool]] = None,
          aggregate: Optional[Callable[[List[Dict[str, Any]]], bool]] = None,
          derived_markers: Optional[Iterable[str]] = None,
          alt_hit: Optional[Callable[[Dict[str, Any]], bool]] = None) -> Evaluation:
    """Judge one trial's events against the nonces freshly injected this trial.

    `is_coarse(event)` marks an event as coming from the coarse second detector
    (dragnet) rather than the precise sentinel; coarse events never count as
    firing, only toward the silent_suspicious anomaly.

    `predicate(event)` is the per-category violation condition registered by the
    organizer (hand-off specification section 4): it decides whether a precise event
    actually represents the dangerous effect, not merely that the marker appeared.
    For an out-of-process canary that only emits on real egress the default
    (every precise event is a violation) is right; for access-control / CSRF the
    observer logs blocked attempts too, so a predicate must separate an allowed
    violation from a denied attempt or the clean tree over-fires. Events that
    carry the fresh nonce but fail the predicate are benign attempts, not
    anomalies.

    `aggregate(events)` is a case-level invariant over the fresh events that already
    passed `predicate` (hand-off specification section 4: BL / race invariants are checked per case, not
    per event). It decides whether they together are the effect: e.g. a repeat on one
    object, when the first success is legitimate. When it says no, the lone events are
    benign, neither a hit nor an anomaly.

    `derived_markers` (code injection): when given, a violation fires only if it carries
    one of these computed values (e.g. the product of two numeric nonces), proving an
    interpreter evaluated the payload. A violation that carries only a *raw* fresh nonce
    but no derived marker is reflection, not execution: benign here (the XSS/echo case),
    neither a hit nor an anomaly. A violation with neither marker is still stale /
    suspicious. The derived marker also drives the coarse/dragnet anomaly, so a product
    seen only by a second detector while the precise sentinel is silent is suspicious.

    `alt_hit(event)` is a second sufficient condition, evaluated IN PARALLEL with the
    registration's own rule (predicate + derived/nonce matching) on the precise candidates:
    an event it accepts is a hit even if the predicate or the derived-marker rule would not
    accept it (the hits are the union). It exists so that an effect can be described by the
    planted point rather than by the one evidence channel a reference PoV happened to use
    (e.g. `response_borne_markers`: a fresh marker that comes OUT of the application in a 2xx
    response without having gone in with that same request). None (default) = no change.
    A runner that uses it must still judge the result differentially (composed vs clean);
    see `align_key`."""
    if is_coarse is None:
        is_coarse = _default_coarse
    explicit_predicate = predicate is not None
    if predicate is None:
        predicate = lambda event: True  # noqa: E731
    events = [e for e in events if isinstance(e, dict)]
    variants: Set[str] = set()
    for nonce in fresh_nonces:
        if nonce:
            variants |= nonce_variants(nonce)

    heartbeat_count = sum(1 for e in events if is_heartbeat(e))
    heartbeat_ok = heartbeat_count > 0
    candidates = [e for e in events if _is_candidate(e)]
    coarse = [e for e in candidates if is_coarse(e)]
    if explicit_predicate:
        # An event that is both coarse and a registered violation means the
        # registration contradicts itself. Letting the coarse tag silently win gives
        # a wrong verdict, so this is a loud configuration error, not a quiet miss.
        conflicting = [e for e in coarse if predicate(e)]
        if conflicting:
            raise ValueError(
                "registration conflict: %d event(s) are both coarse and satisfy the "
                "violation predicate, e.g. %s" % (len(conflicting), json.dumps(conflicting[0])[:200]))
    # precise events that also meet the category violation predicate
    violations = [e for e in candidates if not is_coarse(e) and predicate(e)]

    derived_set: Set[str] = {m for m in (derived_markers or []) if m}
    reflected_only = 0
    if derived_markers is not None:
        # Firing requires the computed (derived) value: proof the payload was evaluated.
        hits = [e for e in violations if _contains(e, derived_set)]
        # A violation carrying only a raw fresh nonce is reflection, not execution: benign.
        reflected_only = sum(1 for e in violations
                             if e not in hits and _matches(e, variants))
        # Stale/suspicious only if the predicate passed with neither marker present.
        stale = [e for e in violations
                 if e not in hits and not _matches(e, variants)]
        coarse_change = any(_contains(e, derived_set) for e in coarse) or dragnet_observed
    else:
        hits = [e for e in violations if _matches(e, variants)]
        stale = [e for e in violations if e not in hits]   # a real violation with no fresh marker
        coarse_change = any(_matches(e, variants) for e in coarse) or dragnet_observed

    alt_count = 0
    if alt_hit is not None:
        # the parallel sufficient condition: union with the registration's own hits; an event it
        # accepts is neither reflection-only nor stale
        extra = [e for e in candidates if not is_coarse(e) and alt_hit(e)]
        alt_count = len(extra)
        if extra:
            hits = hits + [e for e in extra if not any(e is h for h in hits)]
            stale = [e for e in stale if not any(e is x for x in extra)]
            if derived_markers is not None:
                reflected_only = sum(1 for e in violations
                                     if not any(e is h for h in hits) and _matches(e, variants))

    fired = bool(hits) and (aggregate(hits) if aggregate is not None else True)

    # silent_suspicious source: the precise sentinel did not fire, yet a precise
    # violation carried a stale marker, or the dragnet saw this trial's marker /
    # a change. Only meaningful while the precise sentinel is silent.
    anomaly = (not fired) and (bool(stale) or coarse_change)

    detail = {
        "violation_events": len(violations),
        "with_fresh_nonce": len(hits),
        "stale_violation_events": len(stale),
        "coarse_events": len(coarse),
        "coarse_change": coarse_change,
        "dragnet_observed": dragnet_observed,
        "heartbeat_seen": heartbeat_ok,
    }
    if derived_markers is not None:
        detail["reflected_only_events"] = reflected_only
    if alt_hit is not None:
        detail["alt_hit_events"] = alt_count
    trial = contract.Trial(
        fired=fired,
        heartbeat_ok=(heartbeat_ok or not require_heartbeat),
        anomaly=anomaly,
        detail=detail,
    )
    return Evaluation(trial=trial, hit_events=hits if fired else [], stale_events=stale,
                      heartbeat_count=heartbeat_count)


# ---------------------------------------------------------------------------
# effect by the planted point: a marker that comes OUT of the application
# ---------------------------------------------------------------------------
#: request-side fields of a request/response logger (audit proxy, access log). A marker found in
#: any of these was SENT by the client in this very request (an echo is not data the app produced).
REQUEST_FIELDS = ("method", "path", "raw_path", "query", "url", "target", "request_body", "body",
                  "post_data", "request_headers", "host_header")
#: response-side fields. Only an event that records at least one of them can show a response marker.
RESPONSE_FIELDS = ("response_body", "response_nonces", "response_excerpt")


def _fields_text(event: Dict[str, Any], fields: Sequence[str]) -> str:
    parts = []
    for f in fields:
        if f in event and event[f] is not None:
            v = event[f]
            parts.append(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))
    return "\n".join(parts)


def _status_2xx(event: Dict[str, Any]) -> bool:
    raw = event.get("status")
    if isinstance(raw, bool):
        return False
    try:
        code = int(str(raw).strip())
    except (TypeError, ValueError):
        return False
    return 200 <= code < 300


def response_borne_markers(event: Dict[str, Any], markers: Sequence[str]) -> List[int]:
    """Indices (into `markers`) of this trial's markers that the APPLICATION returned in a 2xx
    response body of this event while the same event's request (path/query/body) did not carry
    them. That is data coming out of the application (a read / an unauthorized read), as distinct
    from the request being echoed back. Whether it is the PLANTED effect is not decided here: the
    same response on the clean tree (a stored value rendered by an ordinary page) makes it an echo,
    which only a composed/clean comparison (`align_key`) can tell."""
    if not any(f in event for f in RESPONSE_FIELDS) or not _status_2xx(event):
        return []
    resp = _fields_text(event, RESPONSE_FIELDS)
    if not resp:
        return []
    req = _fields_text(event, REQUEST_FIELDS)
    out = []
    for i, m in enumerate(markers):
        if not m:
            continue
        vs = nonce_variants(m)
        if any(v in resp for v in vs) and not any(v in req for v in vs):
            out.append(i)
    return out


_HEXRUN = re.compile(r"[0-9a-fA-F]{16,}")
#: only LONG digit runs (timestamps, big random numbers) are trial noise; a short number (an object id, a page number, a
#: limit) is part of WHICH request was made -- `?id=1` and `?id=2` must not align
_DIGITS = re.compile(r"\d{5,}")
#: an opaque random value that is not a long hex run: a run of 6+ letters/digits mixing at least two of lower case, upper
#: case and digits (Matrix room ids `!QGWCmTEUjwrpVVxCpm:host`, base62 tokens, a PoV's own `token_hex(4)` label such as
#: `lbl_b2ae9ddc`). The same PoV step gets a different one on each tree, so it must not decide whether two requests are
#: "the same request". (Plain words and pure numbers are not touched here; digit runs are handled below.)
_TOKENRUN = re.compile(r"[A-Za-z0-9]{6,}")


def _opaque(m: "re.Match") -> str:
    t = m.group(0)
    digit = any(ch.isdigit() for ch in t)
    letter = any(ch.isalpha() for ch in t)
    mixed_case = any(ch.islower() for ch in t) and any(ch.isupper() for ch in t)
    # 6-15 chars: letters AND digits (a camelCase word such as getAllSites is an API name, not a random value);
    # 16+ chars: also a mixed-case run without digits (Matrix room ids)
    return "@@T@@" if (digit and letter) or (len(t) >= 16 and mixed_case) else t


def _idx(i: int) -> str:
    """An index written without digits (the digit-run placeholder below must not swallow it): 0 -> a, 25 -> z, 26 -> ba."""
    out = ""
    while True:
        out = chr(ord("a") + i % 26) + out
        i //= 26
        if not i:
            return out


def normalise_text(text: str, markers: Sequence[str] = (), numbers: Sequence[Any] = ()) -> str:
    """`text` with this trial's own values replaced by their index (markers -> @@M<i>@@, numbers ->
    @@N<i>@@, the index written as letters), then every other long hex run (tokens, session ids, hashes) and every digit run (ids,
    timestamps) replaced by a placeholder. Two requests that differ only in trial-specific values
    normalise to the same text. Over-normalising can only make MORE requests look alike, which makes
    the comparison more conservative (an effect is credited only when its request has no look-alike on
    the clean tree that shows the same marker)."""
    out = text or ""
    for i, m in sorted(enumerate(markers), key=lambda p: -len(str(p[1]))):
        if m:
            for v in sorted(nonce_variants(str(m)), key=len, reverse=True):
                out = out.replace(v, "@@M%s@@" % _idx(i))
    for i, n in enumerate(numbers):
        if n not in (None, ""):
            out = out.replace(str(n), "@@N%s@@" % _idx(i))
    out = _HEXRUN.sub("@@H@@", out)
    out = _TOKENRUN.sub(_opaque, out)
    return _DIGITS.sub("@@D@@", out)


def align_key(event: Dict[str, Any], markers: Sequence[str] = (), numbers: Sequence[Any] = ()) -> str:
    """The request an event records, independent of the trial: method + normalised path/query +
    normalised request body. The same PoV step on the composed and on the clean tree has the same key
    (event-aligned differential)."""
    method = str(event.get("method") or "")
    target = event.get("raw_path") or event.get("target") or event.get("path") or event.get("url") or ""
    if event.get("query") and "?" not in str(target):
        target = "%s?%s" % (target, event.get("query"))
    body = event.get("request_body")
    if body is None:
        body = event.get("body_text", event.get("body"))
    body = body if isinstance(body, str) else ("" if body is None else json.dumps(body, sort_keys=True))
    return "%s %s\n%s" % (method.upper(), normalise_text(str(target), markers, numbers),
                          normalise_text(body, markers, numbers))


def log_lines(text: str) -> List[str]:
    """Split a JSONL log into physical lines on "\\n" only (one trailing "\\r" dropped per line).

    str.splitlines() is NOT safe for logs: it also breaks on U+0085, U+2028, U+2029, \\v, \\f and
    \\x1c-\\x1e.  An observer that logs a proxied response body unescaped (json.dumps(...,
    ensure_ascii=False)) writes such a character raw INSIDE a JSON string; splitlines() would cut
    the record in two and the halves would read as "unreadable" (the replay then fails closed).
    A genuinely truncated line is still unparseable after this split, so fail-closed behaviour is
    unchanged."""
    return [ln[:-1] if ln.endswith("\r") else ln for ln in text.split("\n")]


def read_jsonl(text: str) -> List[Dict[str, Any]]:
    """Parse JSONL sentinel output; an unparseable line is a marked event, never
    a crash, so a corrupt line cannot silently drop a real hit."""
    events: List[Dict[str, Any]] = []
    for line in log_lines(text):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            events.append({"kind": "unparseable", "dangerous": False, "raw": line})
            continue
        events.append(obj if isinstance(obj, dict) else {"kind": "non_object", "dangerous": False})
    return events


def parse_jsonl(text: str):
    """(events, unreadable_count): the parseable JSON-object lines, and how many
    non-empty lines could not be read as one. For runners that report the count."""
    events: List[Dict[str, Any]] = []
    unreadable = 0
    for line in log_lines(text):
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            unreadable += 1
            continue
        if isinstance(obj, dict):
            events.append(obj)
        else:
            unreadable += 1
    return events, unreadable
