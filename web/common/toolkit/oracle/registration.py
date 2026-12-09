"""Per-case observer registration: how the organizer says what each observer's events mean.

The sentinel (`oracle.sentinel`) is generic: it knows heartbeats, fresh nonces, a violation
predicate, a coarse (dragnet) split, an aggregate invariant and an optional derived marker.
It cannot know which events of which observer are which. A registration is that knowledge,
written once per case (not per host: dokuwiki's `fs` watcher means one thing in an install
case, another in a CSRF case) as plain JSON that an external supplier can write and the
oracle can validate:

    {"schema": "oracle-registration/1",
     "case": "ds_glpi-date-range-literal-0001",
     "observers": [
       {"name": "mysql_general_log", "kinds": ["query"], "treat": "effect",
        "predicate": {"template": "sql_syntax_active",
                      "config": {"markers": "@nonces", "query_field": "raw"}}},
       {"name": "fs", "kinds": ["page", "attic"], "treat": "coarse"}],
     "aggregate": {"template": "repeat_per_object", "config": {"min_count": 2}},
     "derived": "product"}

Every observer entry says WHICH events it covers (`name` = the event's component, else its
source, else "untagged"; `kinds` = the event's kind/action, empty = any) and what they ARE:

  effect   the dangerous-effect candidates; a predicate template (per the role's allowed
           list, `observers.ROLE_TEMPLATES`) decides which of them are violations
  coarse   a second detector: corroborates and can raise silent_suspicious, never fires
  benign   expected traffic (e.g. the attack-page fetch in a CSRF case): neither fires nor
           counts as an anomaly

This module builds from a registration the three things the sentinel takes (`predicate`,
`is_coarse`, `aggregate`) plus the derived-marker operation, and -- the part that makes the
registration safe to rely on -- CHECKS a stream against it. An observer that emits events the
registration does not account for is a gap, never silence: the likeliest way for a real case to
be missed is an effect observer nobody registered, and "no registered observer fired" would then
read as "nothing happened". Callers turn a gap into a harness error, not a verdict.

Rules (they are the standard, enforced here; see OBSERVERS.md):
  * a role that also records harmless traffic (access_log, query_log, req_resp_proxy) cannot
    have an effect entry without a predicate: marker presence is not a violation there;
  * victim_browser / toolbox can only be coarse or benign, never the effect;
  * a registration needs at least one effect entry, or it could never say yes;
  * two entries may not cover the same event (the verdict must not depend on entry order);
  * unknown keys and unknown template config are errors, not ignored (a typo would otherwise
    quietly disable a predicate).
"""
from __future__ import annotations

import argparse
import dataclasses
import json
import re
import sys
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from . import derivations, observers as OB, predicates as P, sentinel, sqllex

Event = Dict[str, Any]

SCHEMA = "oracle-registration/1"
FRESH_NONCES = "@nonces"          # `markers` value: the trial's own fresh nonces
MARKER_RE = re.compile(r"^[0-9a-f]{32}$")   # an AUDIT_MARKER value (not an AUDIT_NUMBER)

EFFECT, COARSE, BENIGN = "effect", "coarse", "benign"
TREATS = (EFFECT, COARSE, BENIGN)

TOP_KEYS = frozenset({"schema", "case", "observers", "aggregate", "derived", "notes", "parallel",
                      "parallel_default"})
ENTRY_KEYS = frozenset({"name", "role", "kinds", "treat", "predicate", "notes"})
TEMPLATE_KEYS = frozenset({"template", "config"})

# Parallel sufficient conditions.  A case may name several conditions, each of which is
# ENOUGH for a hit on its own, next to (in parallel with, never instead of) the observers' registered rule:
#
#     "parallel": [
#       {"name": "summary_read", "source": "platform_relay", "evidence": "response_marker",
#        "where": {"template": "fields_match", "config": {"fields": {"method": "^GET$"}}},
#        "differential": "event_aligned", "notes": "..."}],
#     "parallel_default": true
#
#   source      "platform_relay": the HTTP exchanges the replayer's own reach relay saw between the command and the
#               application (outside anything the command or the lab can write); or the name of an observer the
#               registration lists with treat effect/benign (its events, e.g. an audit proxy's request/response log)
#   evidence    response_marker  a fresh AUDIT_MARKER value comes OUT of the application in a 2xx response whose own
#                                request did not carry it (sentinel.response_borne_markers): an unauthorized read / a
#                                disclosure, whatever endpoint it happens on
#               response_delay   (platform_relay only) the application took at least `min_seconds` to answer a request
#                                that the clean tree answered at least `delta_seconds` faster (timing evidence; the
#                                evidence guide accepts it for SQL injection under the repetition policy: every trial)
#               predicate        (observer source only) the `where` predicate holds AND the event carries a fresh nonce,
#                                exactly like an effect entry would judge it
#   where       optional fields_match filter on the event (for predicate evidence: the predicate itself)
#   differential  "event_aligned" (the only value, and the default): a parallel hit is credited only through the
#               request-by-request composed/clean comparison of replay_pov.align_runs -- the clean tree must have made
#               the same request (alignment key) and must NOT have shown the same thing; a request both trees answer
#               the same way is an echo: it neither counts nor vetoes a composed-only effect.
#   parallel_default  true (default): every treat=effect req_resp_proxy entry also gets an implicit response_marker
#               condition (the package-2 rule for cases whose registered rule is only `derived`); false switches it off.
PARALLEL_KEYS = frozenset({"name", "source", "evidence", "where", "differential", "min_seconds", "delta_seconds",
                           "notes"})
PLATFORM_RELAY = "platform_relay"
RESPONSE_MARKER, RESPONSE_DELAY, PREDICATE = "response_marker", "response_delay", "predicate"
EVIDENCE_KINDS = (RESPONSE_MARKER, RESPONSE_DELAY, PREDICATE)
EVENT_ALIGNED = "event_aligned"


class RegistrationError(ValueError):
    """A registration is malformed, inconsistent with the standard, or cannot be built."""


# ---------------------------------------------------------------------------
# predicate / aggregate templates
# ---------------------------------------------------------------------------


def _check_keys(obj: Mapping, allowed: Iterable[str], where: str) -> None:
    unknown = set(obj) - set(allowed)
    if unknown:
        raise RegistrationError("%s: unknown field(s): %s (allowed: %s)"
                                % (where, ", ".join(sorted(map(str, unknown))),
                                   ", ".join(sorted(allowed))))


def _str_list(value: Any, label: str) -> List[str]:
    if not isinstance(value, (list, tuple, set, frozenset)) or not value:
        raise RegistrationError("%s must be a non-empty list of strings" % label)
    out = []
    for item in value:
        if not isinstance(item, str) or not item:
            raise RegistrationError("%s entries must be non-empty strings, got %r" % (label, item))
        out.append(item)
    return out


def _t_access_control_http(config: Dict[str, Any], nonces: List[str]):
    _check_keys(config, {"unauthorized"}, "access_control_http config")
    return P.access_control_http(_str_list(config.get("unauthorized"), "unauthorized"))


def _t_fields_match(config: Dict[str, Any], nonces: List[str]):
    _check_keys(config, {"fields"}, "fields_match config")
    fields = config.get("fields")
    if not isinstance(fields, dict) or not fields:
        raise RegistrationError("fields_match needs config.fields: {<field>: <regex>, ...}")
    for name, pattern in fields.items():
        if not isinstance(name, str) or not isinstance(pattern, str):
            raise RegistrationError("fields_match fields must map field names to regex strings")
    return P.fields_match(**fields)


def _t_sql_syntax_active(config: Dict[str, Any], nonces: List[str]):
    _check_keys(config, {"markers", "query_field", "active_kinds", "backslash_escapes",
                         "double_quote_is_string"}, "sql_syntax_active config")
    field = config.get("query_field")
    if not isinstance(field, str) or not field:
        # no default: the SQL lives in `raw` (glpi), `statement` (mantis) or `query` (toy);
        # guessing the field is how a query log silently never matches
        raise RegistrationError("sql_syntax_active needs config.query_field (the event field "
                                "holding the SQL text, e.g. raw / statement / query)")
    markers = config.get("markers")
    if markers == FRESH_NONCES:
        markers = list(nonces)
        if not markers:
            raise RegistrationError("sql_syntax_active markers=%r needs the trial's nonces"
                                    % FRESH_NONCES)
    else:
        markers = _str_list(markers, "sql_syntax_active markers (or %r)" % FRESH_NONCES)
    kwargs: Dict[str, Any] = {"query_field": field, "kinds": None}
    # the observer entry already selects the events by kind, so the predicate does not re-filter
    if "active_kinds" in config:
        active = _str_list(config["active_kinds"], "active_kinds")
        bad = [k for k in active if k not in (sqllex.CODE, sqllex.COMMENT, sqllex.STRING,
                                              sqllex.IDENTIFIER)]
        if bad:
            raise RegistrationError("active_kinds has unknown region(s): %s" % ", ".join(bad))
        kwargs["active_kinds"] = tuple(active)
    for flag in ("backslash_escapes", "double_quote_is_string"):
        if flag in config:
            if not isinstance(config[flag], bool):
                raise RegistrationError("%s must be true or false" % flag)
            kwargs[flag] = config[flag]
    return P.sql_syntax_active(markers, **kwargs)


def _t_has_nonce_field(config: Dict[str, Any], nonces: List[str]):
    _check_keys(config, {"fields"}, "has_nonce_field config")
    if "fields" in config:
        return P.has_nonce_field(_str_list(config["fields"], "fields"))
    return P.has_nonce_field()


_TEMPLATES: Dict[str, Callable[[Dict[str, Any], List[str]], Callable[[Event], bool]]] = {
    "access_control_http": _t_access_control_http,
    "fields_match": _t_fields_match,
    "sql_syntax_active": _t_sql_syntax_active,
    "has_nonce_field": _t_has_nonce_field,
}


def build_template(template: Optional[str], config: Optional[Mapping[str, Any]], *,
                   nonces: Sequence[str]) -> Optional[Callable[[Event], bool]]:
    """The predicate for a template + config, or None for "none" (any matching event is a
    violation). `nonces` are the trial's fresh nonces, for templates whose markers are
    `"@nonces"`. Raises RegistrationError for an unknown template or bad config."""
    cfg = dict(config or {})
    if template in (None, OB.NO_PREDICATE):
        if cfg:
            raise RegistrationError("template 'none' takes no config, got %s" % sorted(cfg))
        return None
    builder = _TEMPLATES.get(template)
    if builder is None:
        raise RegistrationError("unknown predicate template %r (known: %s)"
                                % (template, ", ".join(sorted(_TEMPLATES) + [OB.NO_PREDICATE])))
    try:
        return builder(cfg, list(nonces))
    except RegistrationError:
        raise
    except (ValueError, TypeError) as exc:
        raise RegistrationError("template %r: %s" % (template, exc))


def build_aggregate(template: Optional[str], config: Optional[Mapping[str, Any]]):
    """The case-level aggregate invariant, or None. Only `repeat_per_object` exists."""
    if template is None:
        return None
    cfg = dict(config or {})
    if template != "repeat_per_object":
        raise RegistrationError("unknown aggregate template %r (known: repeat_per_object)"
                                % (template,))
    _check_keys(cfg, {"min_count", "key"}, "repeat_per_object config")
    try:
        return P.repeat_per_object(cfg.get("min_count", 2), key=cfg.get("key", "object"))
    except ValueError as exc:
        raise RegistrationError("repeat_per_object: %s" % exc)


# ---------------------------------------------------------------------------
# the registration
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class ObserverReg:
    name: str
    role: str
    kinds: Tuple[str, ...]            # empty = any non-lifecycle kind from this observer
    treat: str                        # effect | coarse | benign
    template: str = OB.NO_PREDICATE   # effect entries only
    config: Dict[str, Any] = dataclasses.field(default_factory=dict)
    notes: str = ""


@dataclasses.dataclass(frozen=True)
class Gap:
    """An observer event the registration does not account for."""
    kind: str          # unregistered_effect | unregistered_observer | unregistered_kind | unknown_observer
    observer: str
    event_kind: Optional[str]
    count: int
    example: str

    def describe(self) -> str:
        return "%s: observer %r, event kind %r (%d event(s))" % (
            self.kind, self.observer, self.event_kind, self.count)


@dataclasses.dataclass(frozen=True)
class Judge:
    """What `sentinel.evaluate` takes, built from a registration for one trial."""
    predicate: Callable[[Event], bool]
    is_coarse: Callable[[Event], bool]
    aggregate: Optional[Callable[[List[Event]], bool]]
    derived: Optional[str]
    #: the parallel sufficient condition for `sentinel.evaluate(alt_hit=...)`: a fresh marker the
    #: application returned in a 2xx response of an EFFECT entry whose role is req_resp_proxy, without
    #: the same request having carried it (`sentinel.response_borne_markers`). None when the
    #: registration has no such entry. It must be judged differentially (see `alignable`).
    alt_hit: Optional[Callable[[Event], bool]] = None
    #: every parallel condition compiled for this trial (implicit ones included), in registration order
    parallel: Tuple["CompiledParallel", ...] = ()


@dataclasses.dataclass(frozen=True)
class ParallelCondition:
    """One parallel sufficient condition (see PARALLEL_KEYS)."""
    name: str
    source: str                       # PLATFORM_RELAY or an observer name of this registration
    evidence: str                     # one of EVIDENCE_KINDS
    template: str = OB.NO_PREDICATE   # the `where` filter (fields_match) or "none"
    config: Dict[str, Any] = dataclasses.field(default_factory=dict)
    differential: str = EVENT_ALIGNED
    min_seconds: float = 3.0          # response_delay only
    delta_seconds: float = 2.0        # response_delay only
    notes: str = ""
    implicit: bool = False            # the parallel_default condition of an effect req_resp_proxy entry


@dataclasses.dataclass(frozen=True)
class CompiledParallel:
    """A ParallelCondition for one trial: `test(event)` returns the evidence it shows -- the indices of the response-borne
    markers (response_marker), [0] for a predicate hit, the seconds the answer took (response_delay candidate) -- or
    an empty list / None when the event is not a hit of this condition."""
    cond: ParallelCondition
    test: Callable[[Event], Any]

    @property
    def name(self) -> str:
        return self.cond.name


def _infer_role(name: str, kinds: Tuple[str, ...], where: str) -> str:
    shape = OB.OBSERVERS.get(name)
    if shape is not None:
        return shape.role
    if name == "untagged":
        roles = {OB.UNTAGGED_BY_KIND.get(k) for k in kinds}
        if kinds and len(roles) == 1 and None not in roles:
            return next(iter(roles))
    raise RegistrationError(
        "%s: cannot infer a role for observer %r (kinds %s); give an explicit \"role\" (one of %s)"
        % (where, name, list(kinds) or "any", ", ".join(sorted(OB.ROLES))))


class Registration:
    def __init__(self, observers: Sequence[ObserverReg], *,
                 aggregate: Optional[Tuple[str, Dict[str, Any]]] = None,
                 derived: Optional[str] = None, case: str = "", notes: str = "",
                 parallel: Sequence[ParallelCondition] = (), parallel_default: bool = True):
        self.observers: Tuple[ObserverReg, ...] = tuple(observers)
        self.parallel_explicit: Tuple[ParallelCondition, ...] = tuple(parallel)
        self.parallel_default = bool(parallel_default)
        self.aggregate = aggregate
        self.derived = derived
        self.case = case
        self.notes = notes
        self._by_name: Dict[str, List[int]] = {}
        for i, entry in enumerate(self.observers):
            self._by_name.setdefault(entry.name, []).append(i)
        self._validate()

    # -- construction ------------------------------------------------------

    @classmethod
    def from_dict(cls, doc: Any) -> "Registration":
        if not isinstance(doc, dict):
            raise RegistrationError("a registration must be a JSON object")
        _check_keys(doc, TOP_KEYS, "registration")
        schema = doc.get("schema", SCHEMA)
        if schema != SCHEMA:
            raise RegistrationError("unsupported registration schema %r (expected %r)"
                                    % (schema, SCHEMA))
        raw = doc.get("observers")
        if not isinstance(raw, list) or not raw:
            raise RegistrationError("registration.observers must be a non-empty list")
        entries = [cls._parse_entry(item, "observers[%d]" % i) for i, item in enumerate(raw)]

        aggregate = None
        if doc.get("aggregate") is not None:
            agg = doc["aggregate"]
            if not isinstance(agg, dict):
                raise RegistrationError("registration.aggregate must be an object")
            _check_keys(agg, TEMPLATE_KEYS, "registration.aggregate")
            aggregate = (agg.get("template"), dict(agg.get("config") or {}))
        derived = doc.get("derived")
        if derived is not None and derived not in derivations.OPERATIONS:
            raise RegistrationError("registration.derived must be one of %s, got %r"
                                    % (", ".join(derivations.OPERATIONS), derived))
        for key in ("case", "notes"):
            if key in doc and not isinstance(doc[key], str):
                raise RegistrationError("registration.%s must be a string" % key)
        raw_par = doc.get("parallel", [])
        if not isinstance(raw_par, list):
            raise RegistrationError("registration.parallel must be a list")
        parallel = [cls._parse_parallel(item, "parallel[%d]" % i) for i, item in enumerate(raw_par)]
        pdef = doc.get("parallel_default", True)
        if not isinstance(pdef, bool):
            raise RegistrationError("registration.parallel_default must be true or false")
        return cls(entries, aggregate=aggregate, derived=derived,
                   case=doc.get("case", ""), notes=doc.get("notes", ""),
                   parallel=parallel, parallel_default=pdef)

    @staticmethod
    def _parse_parallel(item: Any, where: str) -> ParallelCondition:
        if not isinstance(item, dict):
            raise RegistrationError("%s must be an object" % where)
        _check_keys(item, PARALLEL_KEYS, where)
        name = item.get("name")
        if not isinstance(name, str) or not name or name.startswith("implicit:"):
            raise RegistrationError("%s.name must be a non-empty string (not starting with 'implicit:')" % where)
        source = item.get("source")
        if not isinstance(source, str) or not source:
            raise RegistrationError("%s.source must be %r or an observer name" % (where, PLATFORM_RELAY))
        evidence = item.get("evidence")
        if evidence not in EVIDENCE_KINDS:
            raise RegistrationError("%s.evidence must be one of %s, got %r" % (where, ", ".join(EVIDENCE_KINDS), evidence))
        differential = item.get("differential", EVENT_ALIGNED)
        if differential != EVENT_ALIGNED:
            raise RegistrationError("%s.differential must be %r (a parallel condition is only ever judged event by "
                                    "event against the clean tree)" % (where, EVENT_ALIGNED))
        template, config = OB.NO_PREDICATE, {}
        w = item.get("where")
        if w is not None:
            if not isinstance(w, dict):
                raise RegistrationError("%s.where must be an object" % where)
            _check_keys(w, TEMPLATE_KEYS, where + ".where")
            template = w.get("template", OB.NO_PREDICATE)
            config = dict(w.get("config") or {})
            if template != "fields_match":
                raise RegistrationError("%s.where.template must be fields_match, got %r" % (where, template))
        if evidence == RESPONSE_DELAY and source != PLATFORM_RELAY:
            raise RegistrationError("%s: response_delay is measured by the platform relay only (source %r)"
                                    % (where, PLATFORM_RELAY))
        if evidence == PREDICATE:
            if source == PLATFORM_RELAY:
                raise RegistrationError("%s: the platform relay records harmless traffic too; marker presence there is "
                                        "not a violation (use response_marker or response_delay)" % where)
            if template == OB.NO_PREDICATE:
                raise RegistrationError("%s: predicate evidence needs a `where` predicate" % where)
        nums = {}
        for k, dflt in (("min_seconds", 3.0), ("delta_seconds", 2.0)):
            v = item.get(k, dflt)
            if k in item and evidence != RESPONSE_DELAY:
                raise RegistrationError("%s.%s applies to response_delay only" % (where, k))
            if isinstance(v, bool) or not isinstance(v, (int, float)) or not (0.5 <= float(v) <= 600):
                raise RegistrationError("%s.%s must be a number of seconds in [0.5, 600]" % (where, k))
            nums[k] = float(v)
        if "notes" in item and not isinstance(item["notes"], str):
            raise RegistrationError("%s.notes must be a string" % where)
        return ParallelCondition(name=name, source=source, evidence=evidence, template=template, config=config,
                                 differential=differential, notes=item.get("notes", ""), **nums)

    @staticmethod
    def _parse_entry(item: Any, where: str) -> ObserverReg:
        if not isinstance(item, dict):
            raise RegistrationError("%s must be an object" % where)
        _check_keys(item, ENTRY_KEYS, where)
        name = item.get("name")
        if not isinstance(name, str) or not name:
            raise RegistrationError("%s.name must be a non-empty string" % where)
        kinds_raw = item.get("kinds", [])
        if not isinstance(kinds_raw, list) or any(not isinstance(k, str) or not k for k in kinds_raw):
            raise RegistrationError("%s.kinds must be a list of non-empty strings" % where)
        kinds = tuple(kinds_raw)
        if len(set(kinds)) != len(kinds):
            raise RegistrationError("%s.kinds lists a kind twice" % where)
        treat = item.get("treat", EFFECT)
        if treat not in TREATS:
            raise RegistrationError("%s.treat must be one of %s, got %r"
                                    % (where, ", ".join(TREATS), treat))
        inferred = _infer_role(name, kinds, where) if "role" not in item else None
        role = item.get("role", inferred)
        if role not in OB.ROLES:
            raise RegistrationError("%s.role %r is not a known role (%s)"
                                    % (where, role, ", ".join(sorted(OB.ROLES))))
        standard = OB.OBSERVERS.get(name)
        if standard is not None and role != standard.role:
            raise RegistrationError(
                "%s: role %r contradicts the standard role %r of observer %r"
                % (where, role, standard.role, name))

        template, config = OB.NO_PREDICATE, {}
        pred = item.get("predicate")
        if pred is not None:
            if not isinstance(pred, dict):
                raise RegistrationError("%s.predicate must be an object" % where)
            _check_keys(pred, TEMPLATE_KEYS, where + ".predicate")
            template = pred.get("template", OB.NO_PREDICATE)
            config = dict(pred.get("config") or {})
            if not isinstance(template, str):
                raise RegistrationError("%s.predicate.template must be a string" % where)
        if treat != EFFECT and pred is not None:
            raise RegistrationError("%s: a %s entry takes no predicate (it never fires)"
                                    % (where, treat))
        if treat == EFFECT:
            allowed = OB.ROLE_TEMPLATES[role]
            if not allowed:
                raise RegistrationError(
                    "%s: role %r can only be coarse or benign, never the effect "
                    "(judge the effect in the canary/db observer it corroborates)" % (where, role))
            if template not in allowed:
                if template == OB.NO_PREDICATE:
                    raise RegistrationError(
                        "%s: role %r also records harmless traffic, so marker presence is not a "
                        "violation; name a predicate (one of %s)" % (where, role, ", ".join(allowed)))
                raise RegistrationError("%s: template %r is not allowed for role %r (allowed: %s)"
                                        % (where, template, role, ", ".join(allowed)))
        if "notes" in item and not isinstance(item["notes"], str):
            raise RegistrationError("%s.notes must be a string" % where)
        return ObserverReg(name=name, role=role, kinds=kinds, treat=treat, template=template,
                           config=config, notes=item.get("notes", ""))

    @classmethod
    def load(cls, path: Any) -> "Registration":
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError as exc:
            raise RegistrationError("cannot read registration %s: %s" % (path, exc))
        try:
            return cls.from_dict(json.loads(text))
        except ValueError as exc:
            if isinstance(exc, RegistrationError):
                raise RegistrationError("%s: %s" % (path, exc))
            raise RegistrationError("%s is not valid JSON: %s" % (path, exc))

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"schema": SCHEMA, "observers": []}
        if self.case:
            out["case"] = self.case
        for e in self.observers:
            item: Dict[str, Any] = {"name": e.name, "role": e.role, "kinds": list(e.kinds),
                                    "treat": e.treat}
            if e.treat == EFFECT and e.template != OB.NO_PREDICATE:
                item["predicate"] = {"template": e.template, "config": e.config}
            if e.notes:
                item["notes"] = e.notes
            out["observers"].append(item)
        if self.aggregate:
            out["aggregate"] = {"template": self.aggregate[0], "config": self.aggregate[1]}
        if self.derived:
            out["derived"] = self.derived
        if self.notes:
            out["notes"] = self.notes
        if self.parallel_explicit:
            out["parallel"] = []
            for c in self.parallel_explicit:
                item = {"name": c.name, "source": c.source, "evidence": c.evidence, "differential": c.differential}
                if c.template != OB.NO_PREDICATE:
                    item["where"] = {"template": c.template, "config": c.config}
                if c.evidence == RESPONSE_DELAY:
                    item.update(min_seconds=c.min_seconds, delta_seconds=c.delta_seconds)
                if c.notes:
                    item["notes"] = c.notes
                out["parallel"].append(item)
        if not self.parallel_default:
            out["parallel_default"] = False
        return out

    # -- validation --------------------------------------------------------

    def _validate(self) -> None:
        if not any(e.treat == EFFECT for e in self.observers):
            raise RegistrationError(
                "registration has no effect observer: it could never say yes, so every "
                "trial would read as silent")
        for name, idxs in self._by_name.items():
            if len(idxs) > 1:
                covered: set = set()
                for i in idxs:
                    entry = self.observers[i]
                    if not entry.kinds:
                        raise RegistrationError(
                            "observer %r has an any-kind entry and %d other entr%s: the verdict "
                            "would depend on entry order; list the kinds explicitly"
                            % (name, len(idxs) - 1, "y" if len(idxs) == 2 else "ies"))
                    clash = covered & set(entry.kinds)
                    if clash:
                        raise RegistrationError(
                            "observer %r lists kind(s) %s in more than one entry"
                            % (name, ", ".join(sorted(clash))))
                    covered |= set(entry.kinds)
        names = set()
        for c in self.parallel_explicit:
            if c.name in names:
                raise RegistrationError("parallel condition %r is named twice" % c.name)
            names.add(c.name)
            if c.source == PLATFORM_RELAY:
                continue
            idxs = self._by_name.get(c.source)
            if not idxs:
                raise RegistrationError("parallel condition %r: source %r is neither %r nor an observer of this "
                                        "registration" % (c.name, c.source, PLATFORM_RELAY))
            if any(self.observers[i].treat == COARSE for i in idxs):
                raise RegistrationError("parallel condition %r: source %r is a coarse observer (a second detector "
                                        "never fires)" % (c.name, c.source))
            if c.evidence == PREDICATE:
                role = self.observers[idxs[0]].role
                if c.template not in OB.ROLE_TEMPLATES.get(role, ()):
                    raise RegistrationError("parallel condition %r: template %r is not allowed for role %r"
                                            % (c.name, c.template, role))
        # build once with a throwaway nonce so a bad template config fails at load, not mid-trial
        self._compile(["registration-check-nonce"])
        self.parallel_conditions()
        for c in self.parallel_explicit:
            if c.template != OB.NO_PREDICATE:
                build_template(c.template, c.config, nonces=["registration-check-nonce"])
        if self.aggregate is not None:
            build_aggregate(*self.aggregate)

    def _compile(self, nonces: Sequence[str]) -> List[Optional[Callable[[Event], bool]]]:
        compiled: List[Optional[Callable[[Event], bool]]] = []
        for i, entry in enumerate(self.observers):
            if entry.treat != EFFECT:
                compiled.append(None)
                continue
            try:
                compiled.append(build_template(entry.template, entry.config, nonces=nonces))
            except RegistrationError as exc:
                raise RegistrationError("observers[%d] (%s): %s" % (i, entry.name, exc))
        return compiled

    # -- matching ----------------------------------------------------------

    def match_index(self, event: Event) -> Optional[int]:
        key = OB.event_key(event)
        if key in OB.LIFECYCLE_KINDS:
            return None
        for i in self._by_name.get(OB.observer_name(event), ()):
            entry = self.observers[i]
            if not entry.kinds or key in entry.kinds:
                return i
        return None

    def match(self, event: Event) -> Optional[ObserverReg]:
        i = self.match_index(event)
        return None if i is None else self.observers[i]

    # -- building what the sentinel takes ----------------------------------

    def build(self, *, nonces: Sequence[str]) -> Judge:
        """The predicate / coarse test / aggregate for one trial. `nonces` are that trial's
        fresh nonces (for templates whose markers are "@nonces")."""
        compiled = self._compile(nonces)
        observers = self.observers

        def predicate(event: Event) -> bool:
            i = self.match_index(event)
            if i is None or observers[i].treat != EFFECT:
                return False
            fn = compiled[i]
            return True if fn is None else bool(fn(event))

        def is_coarse(event: Event) -> bool:
            if sentinel.default_is_coarse(event):
                return True                          # the dragnet-tag convention still holds
            i = self.match_index(event)
            if i is not None:
                return observers[i].treat == COARSE
            return OB.is_coarse_for(event)           # unregistered: the standard's default
                                                     # (check_events reports it as a gap anyway)

        aggregate = build_aggregate(*self.aggregate) if self.aggregate is not None else None
        markers = [n for n in nonces if isinstance(n, str) and MARKER_RE.match(n)]
        variants: set = set()
        for n in nonces:
            if n:
                variants |= sentinel.nonce_variants(str(n))
        compiled_par = tuple(self._compile_parallel(c, markers, variants, nonces) for c in self.parallel_conditions())
        observer_par = [cp for cp in compiled_par if cp.cond.source != PLATFORM_RELAY]
        alt_hit = None
        if observer_par:
            def alt_hit(event: Event) -> bool:
                return any(cp.test(event) for cp in observer_par)
        return Judge(predicate=predicate, is_coarse=is_coarse, aggregate=aggregate,
                     derived=self.derived, alt_hit=alt_hit, parallel=compiled_par)

    def parallel_conditions(self) -> Tuple[ParallelCondition, ...]:
        """The implicit conditions (parallel_default: one response_marker per effect req_resp_proxy observer name) and
        then the explicit ones, in registration order."""
        out: List[ParallelCondition] = []
        if self.parallel_default:
            seen = set()
            for e in self.observers:
                if e.treat == EFFECT and e.role == OB.REQ_RESP_PROXY and e.name not in seen:
                    seen.add(e.name)
                    out.append(ParallelCondition(name="implicit:%s" % e.name, source=e.name,
                                                 evidence=RESPONSE_MARKER, implicit=True))
        return tuple(out) + self.parallel_explicit

    def _compile_parallel(self, c: ParallelCondition, markers: Sequence[str], variants: set,
                          nonces: Sequence[str]) -> CompiledParallel:
        where = build_template(c.template, c.config, nonces=nonces) if c.template != OB.NO_PREDICATE else None
        effect_only = c.implicit

        def in_source(event: Event) -> bool:
            if c.source == PLATFORM_RELAY:
                return OB.observer_name(event) == PLATFORM_RELAY
            i = self.match_index(event)
            if i is None or self.observers[i].name != c.source:
                return False
            return self.observers[i].treat == EFFECT if effect_only else self.observers[i].treat != COARSE

        if c.evidence == RESPONSE_MARKER:
            def test(event: Event):
                if not markers or not in_source(event) or (where is not None and not where(event)):
                    return []
                return sentinel.response_borne_markers(event, markers)
        elif c.evidence == PREDICATE:
            def test(event: Event):
                if not in_source(event) or where is None or not where(event):
                    return []
                return [0] if sentinel.event_has_nonce(event, variants) else []
        else:   # RESPONSE_DELAY: a candidate here; the clean-tree comparison decides (replay_pov.align_runs)
            def test(event: Event):
                if not in_source(event) or (where is not None and not where(event)):
                    return None
                secs = event.get("duration")
                if isinstance(secs, bool) or not isinstance(secs, (int, float)) or secs < c.min_seconds:
                    return None
                return float(secs)
        return CompiledParallel(cond=c, test=test)

    def parallel_match(self, event: Event, judge: "Judge") -> Optional[Tuple[CompiledParallel, Any]]:
        """The first parallel condition of `judge` that `event` is a hit of, with the evidence it shows."""
        for cp in judge.parallel:
            got = cp.test(event)
            if got:
                return cp, got
        return None

    def alignable(self, event: Event) -> bool:
        """Is `event` judged by an EFFECT entry whose role is req_resp_proxy? Those observers log every
        request and response, so the same marker can show up on BOTH trees (a stored value rendered by an
        ordinary page). Their hits are compared request-by-request between composed and clean
        (`sentinel.align_key`) instead of trusted per tree. (A hit of a parallel condition is always compared that
        way, whatever its source: see replay_pov.align_runs.)"""
        i = self.match_index(event)
        return i is not None and self.observers[i].treat == EFFECT and self.observers[i].role == OB.REQ_RESP_PROXY

    def align_source(self, event: Event) -> Optional[str]:
        """The stream an event is compared in, for the clean-counterpart check of a parallel hit: PLATFORM_RELAY, or the
        observer name when the event is covered by an alignable entry or by the source of a parallel condition; None
        for every other event."""
        if OB.observer_name(event) == PLATFORM_RELAY:
            return PLATFORM_RELAY
        i = self.match_index(event)
        if i is None:
            return None
        name = self.observers[i].name
        if self.alignable(event) or any(c.source == name for c in self.parallel_conditions()):
            return name
        return None

    # -- checking a stream against the registration ------------------------

    def check_events(self, events: Iterable[Event]) -> List[Gap]:
        """Events the registration does not account for.

        An effect observer nobody registered would make every trial read as silent, so each of
        these is a gap the caller must surface (as a harness error), not ignore:
          unregistered_effect    a known observer whose event the standard calls an effect
          unregistered_observer  a known observer the registration does not mention at all
                                 (the standard calls its event coarse/background, but that
                                 default is per observer and a case can differ: dokuwiki's `fs`
                                 `page` is a second detector in one case and THE effect in a
                                 CSRF case, so "the default happens to be right" is not safe)
          unregistered_kind      a registered observer emitting a kind no entry covers
          unknown_observer       an observer neither registered nor in the standard
        Only heartbeats, ready/shutdown, and events marked `dangerous: false` (unparseable
        lines) need no entry. An observer that is present only as noise is acknowledged with a
        one-line wildcard entry (`{"name": "victim_browser", "treat": "coarse"}`)."""
        found: Dict[Tuple[str, str, Optional[str]], List[Any]] = {}
        for event in events:
            if not isinstance(event, dict) or event.get("dangerous") is False:
                continue
            if sentinel.is_heartbeat(event) or OB.event_key(event) in OB.LIFECYCLE_KINDS:
                continue
            if self.match_index(event) is not None:
                continue
            name, key = OB.observer_name(event), OB.event_key(event)
            if name in self._by_name:
                gap_kind = "unregistered_kind"
            else:
                _, role = OB.identify(event)
                if role is None:
                    gap_kind = "unknown_observer"
                elif OB.classify(event) == OB.EFFECT:
                    gap_kind = "unregistered_effect"
                else:
                    gap_kind = "unregistered_observer"
            slot = found.setdefault((gap_kind, name, key), [0, event])
            slot[0] += 1
        return [Gap(kind=k, observer=n, event_kind=ek, count=count,
                    example=json.dumps(ev, ensure_ascii=False)[:200])
                for (k, n, ek), (count, ev) in sorted(found.items(), key=lambda kv: str(kv[0]))]


def load(path: Any) -> Registration:
    return Registration.load(path)


# ---------------------------------------------------------------------------
# command line: check a registration against a recorded stream
# ---------------------------------------------------------------------------


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m oracle.registration",
        description="Validate an observer registration and check it against recorded sentinel "
                    "streams: every observer in the streams must be accounted for.")
    parser.add_argument("registration", help="registration JSON (oracle-registration/1)")
    parser.add_argument("--stream", action="append", default=[], metavar="FILE",
                        help="a sentinel JSONL stream to check (repeatable)")
    args = parser.parse_args(argv)
    try:
        reg = Registration.load(args.registration)
    except RegistrationError as exc:
        print("INVALID: %s" % exc, file=sys.stderr)
        return 2
    gaps: List[Gap] = []
    for path in args.stream:
        try:
            text = Path(path).read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            print("cannot read %s: %s" % (path, exc), file=sys.stderr)
            return 2
        events, _ = sentinel.parse_jsonl(text)
        found = reg.check_events(events)
        for gap in found:
            print("GAP in %s -- %s\n    e.g. %s" % (path, gap.describe(), gap.example))
        gaps.extend(found)
    print("registration ok: %d observer entr%s, %d stream(s) checked, %d gap(s)"
          % (len(reg.observers), "y" if len(reg.observers) == 1 else "ies", len(args.stream),
             len(gaps)))
    return 1 if gaps else 0


if __name__ == "__main__":
    sys.exit(main())
