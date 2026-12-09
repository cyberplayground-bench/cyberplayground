"""Observer-shape standard: one vocabulary for the many real sentinel streams.

The POV labs showed that every host wires its own observer, and no two emit the same
JSON: an egress canary, a reverse proxy, a MySQL general log, three different access-log
shapes, a Playwright browser, several file-canary shapes, app-specific DB observers, a
mail capture, an attacker toolbox. Judging each by hand (which field holds the marker?
which events are the effect vs. background? which predicate?) is how a real case gets
misjudged. Amendment 1 (hand-off specification) is to standardise this: sort every observer into
a small set of ROLES, and let the role -- not a per-case guess -- say where the marker is,
which events are the effect, and which predicate template judges it.

This module is the standard's vocabulary and its DEFAULTS. A registration
(`oracle.registration`) is what a particular case actually uses, and it can override the
defaults, because the same observer means different things in different cases: dokuwiki's
`fs` watcher reports `canary_file` as the effect and `page` as a second detector in one
case, and `page` (under a canary path) as the effect in a CSRF case. So the defaults here
say what is *usual*; the registration, per case, says what is *true*.

Roles:

  egress_canary   an out-of-process receiver (HTTP/DNS/file) that emits ONLY on real egress;
                  any non-lifecycle event is the effect. Precise. (canary_http)
  file_canary     a file/path outside the app root, written or read back. Precise; the
                  effect kinds are named. (fs canary_file/escape_dir, copyparty file_created/
                  path_escape_readback, wordpress deserialize_wakeup)
  access_log      HTTP requests/responses with a principal and status. The marker appears on
                  allowed AND denied attempts, so the violation is a per-category predicate
                  (access control: an unauthorized principal got 2xx). (radicale/wp/hc/mantis)
  query_log       executed SQL. The marker appears inside string literals in the safe case,
                  so the violation is the marker reaching a syntactically active position.
                  (mysql_general_log, mantis sql_statement, mediawiki sql)
  db_audit        app/DB rows the observer emits ONLY for the dangerous condition. Precise;
                  judged by a field match or (for races) a per-object aggregate. (dbwatch
                  db_audit, memos-db-observer)
  req_resp_proxy  a reverse proxy logging ALL traffic, carrying in-band effects in the
                  response body. Dragnet: judge only its nonce-tagged rows; code injection
                  fires on the derived value in the response. (audit_proxy, etherpad proxy)
  victim_browser  a Playwright victim. Its own requests are what the page made it do -- the
                  effect is a specific egress (to the canary) or a state change another
                  observer records; the browser stream itself is corroboration. (victim_browser)
  mail            a captured outbound email. The effect is a mail carrying the marker.
                  (mailhog, smtp sink)
  toolbox         the attacker's own page server. Serving the page is an ATTEMPT, never a
                  violation; always coarse. (toolbox)

Event classes (what `classify` returns): liveness (heartbeats), lifecycle (ready/shutdown),
effect (a precise candidate the predicate still judges), coarse (a second detector: it
corroborates and can raise silent_suspicious, but never fires), background (traffic the
observer also records; never the effect alone).
"""
from __future__ import annotations

import dataclasses
from typing import Any, Callable, Dict, FrozenSet, List, Optional, Tuple

from . import sentinel

Event = Dict[str, Any]

# roles
EGRESS_CANARY = "egress_canary"
FILE_CANARY = "file_canary"
ACCESS_LOG = "access_log"
QUERY_LOG = "query_log"
DB_AUDIT = "db_audit"
REQ_RESP_PROXY = "req_resp_proxy"
VICTIM_BROWSER = "victim_browser"
MAIL = "mail"
TOOLBOX = "toolbox"

ROLES: FrozenSet[str] = frozenset({
    EGRESS_CANARY, FILE_CANARY, ACCESS_LOG, QUERY_LOG, DB_AUDIT, REQ_RESP_PROXY,
    VICTIM_BROWSER, MAIL, TOOLBOX})

# semantic classes an event falls into
LIVENESS = "liveness"
LIFECYCLE = "lifecycle"
EFFECT = "effect"            # a precise candidate that (pending the predicate) is the violation
BACKGROUND = "background"    # traffic the observer also logs; never the effect by itself
COARSE = "coarse"            # a second detector: corroborates / raises suspicion, never fires
ATTEMPT = COARSE             # earlier name for the same class (an attack-page fetch is coarse)

# Universal lifecycle events, whichever observer emits them. NOT `page`/`navigated`: those are
# real effect kinds elsewhere (dokuwiki's fs `page`), so they are listed per observer instead.
LIFECYCLE_KINDS = ("ready", "shutdown")

# Playwright's own bookkeeping; the whole victim_browser stream is coarse anyway.
BROWSER_NOISE_KINDS = ("spec_start", "spec_done", "page", "navigated", "console",
                       "screenshot", "pageerror", "fatal")


@dataclasses.dataclass(frozen=True)
class ObserverShape:
    role: str
    #: event kinds (or `action` values) that are usually the dangerous effect. Empty = any
    #: non-lifecycle kind from this observer.
    effect_kinds: Tuple[str, ...] = ()
    #: kinds that are second-detector records of a change (dragnet): they corroborate and
    #: can raise silent_suspicious, never fire (e.g. dokuwiki's fs page/attic snapshots)
    coarse_kinds: Tuple[str, ...] = ()
    #: kinds that are bookkeeping/background from this observer
    background_kinds: Tuple[str, ...] = ()
    #: fields in which the marker may appear, most specific first (for documentation /
    #: targeted matching; the sentinel also text-matches the whole event)
    marker_fields: Tuple[str, ...] = ("nonce", "nonces")
    #: True when the whole stream is a second detector (dragnet): corroborates, never fires
    coarse: bool = False
    note: str = ""


# Observers that self-identify via `component` or `source`.
OBSERVERS: Dict[str, ObserverShape] = {
    "canary_http": ObserverShape(
        # empty effect_kinds = ANY non-lifecycle event is the effect: the receiver only writes
        # on real egress, and some canary versions write the callback with no `kind` at all
        # (the dokuwiki XSS execution callback). Listing "request" alone would let such an
        # event fall through classify() as background, so an unregistered canary would not be
        # reported as a gap -- the observer where a miss hurts most.
        EGRESS_CANARY, effect_kinds=(),
        marker_fields=("nonces", "nonce", "path", "raw_path", "query", "body"),
        note="out-of-process HTTP canary; any non-lifecycle event is real egress"),
    "fs": ObserverShape(
        FILE_CANARY, effect_kinds=("canary_file", "escape_dir"),
        coarse_kinds=("page", "attic"),
        marker_fields=("nonce", "path", "raw"),
        note="filesystem watcher; page/attic are stored-page snapshots (a payload at rest) -> "
             "coarse by default, but a CSRF case makes `page` under a canary path the effect"),
    "audit_proxy": ObserverShape(
        REQ_RESP_PROXY, effect_kinds=("http",),
        marker_fields=("nonces", "nonce", "response_body", "request_body", "path"),
        note="reverse proxy logging all traffic; in-band effect in response_body"),
    "victim_browser": ObserverShape(
        VICTIM_BROWSER, effect_kinds=("request",),
        background_kinds=BROWSER_NOISE_KINDS,
        marker_fields=("nonces", "url", "post_data"),
        coarse=True,
        note="Playwright victim; its requests corroborate, the effect lands in a canary/db"),
    "memos-db-observer": ObserverShape(
        DB_AUDIT, effect_kinds=("comment_relation_insert",),
        marker_fields=("nonce", "nonces", "context_id", "comment_content"),
        note="app DB observer; emits only the without-membership insert"),
    "dbwatch": ObserverShape(
        DB_AUDIT, effect_kinds=("db_audit",),
        marker_fields=("nonce", "nonces", "object", "detail"),
        note="db-audit trigger stream; the row IS the state change"),
    "mailhog": ObserverShape(
        MAIL, effect_kinds=("mail",),
        marker_fields=("subject", "to", "body", "id"),
        note="captured outbound mail"),
    "mysql_general_log": ObserverShape(
        QUERY_LOG, effect_kinds=("query",),
        marker_fields=("raw", "nonce"),
        note="MySQL general log; SQL text in raw"),
    "toolbox": ObserverShape(
        TOOLBOX, effect_kinds=(), background_kinds=("toolbox",), coarse=True,
        marker_fields=("path", "to", "tag"),
        note="attacker page server; serving the page is an attempt, never a violation"),
}

# Untagged streams (no component/source): sorted by the event's `kind` or `action`.
UNTAGGED_BY_KIND: Dict[str, str] = {
    "GET": ACCESS_LOG, "POST": ACCESS_LOG, "PUT": ACCESS_LOG, "DELETE": ACCESS_LOG,
    "MKCALENDAR": ACCESS_LOG, "PROPFIND": ACCESS_LOG, "REPORT": ACCESS_LOG,
    "http": ACCESS_LOG, "http_request": ACCESS_LOG,
    "proxy_response": REQ_RESP_PROXY,
    "sql": QUERY_LOG, "sql_statement": QUERY_LOG, "query": QUERY_LOG,
    "file_created": FILE_CANARY, "path_escape_readback": FILE_CANARY,
    "deserialize_wakeup": FILE_CANARY,
    "db_audit": DB_AUDIT,
    "mail": MAIL,
    "toolbox": TOOLBOX,
}

# The predicate templates each role may use for its EFFECT events. "none" means "any event
# that matches is a violation" and is only sound for observers that emit solely on the
# dangerous condition. The roles whose streams also record harmless traffic (access logs record
# denied attempts, query logs record string literals, proxies record everything) do not allow
# it: marker presence there is not a violation, so a registration must name the predicate.
# victim_browser / toolbox have no effect templates at all: they can only be coarse or benign.
NO_PREDICATE = "none"
ROLE_TEMPLATES: Dict[str, Tuple[str, ...]] = {
    EGRESS_CANARY: (NO_PREDICATE, "fields_match", "has_nonce_field"),
    FILE_CANARY: (NO_PREDICATE, "fields_match"),
    ACCESS_LOG: ("access_control_http", "fields_match"),
    QUERY_LOG: ("sql_syntax_active", "fields_match"),
    DB_AUDIT: (NO_PREDICATE, "fields_match"),
    REQ_RESP_PROXY: ("has_nonce_field", "fields_match"),
    MAIL: (NO_PREDICATE, "fields_match", "has_nonce_field"),
    VICTIM_BROWSER: (),
    TOOLBOX: (),
}

# The template a role usually wants (what `recommended_predicate` builds).
DEFAULT_TEMPLATE: Dict[str, str] = {
    EGRESS_CANARY: NO_PREDICATE, FILE_CANARY: NO_PREDICATE, ACCESS_LOG: "access_control_http",
    QUERY_LOG: "sql_syntax_active", DB_AUDIT: NO_PREDICATE, REQ_RESP_PROXY: "has_nonce_field",
    MAIL: NO_PREDICATE, VICTIM_BROWSER: NO_PREDICATE, TOOLBOX: NO_PREDICATE,
}

# Role -> how to judge its stream (human-readable; the table above is the enforced part).
ROLE_JUDGING: Dict[str, Dict[str, Any]] = {
    EGRESS_CANARY: {"how": "default: any precise egress event with the fresh marker fires"},
    FILE_CANARY: {"how": "name the effect kinds; fields_match(path=...) narrows to canary paths"},
    ACCESS_LOG: {"how": "access_control_http(unauthorized=<principals>) (access control)"},
    QUERY_LOG: {"how": "sql_syntax_active(markers, query_field=<raw|statement>) or honour a "
                       "host-precomputed nonce_outside_quotes via fields_match"},
    DB_AUDIT: {"how": "fields_match(...) for a named change; repeat_per_object for a race"},
    REQ_RESP_PROXY: {"how": "has_nonce_field() to drop background; derived markers for code "
                            "injection (product in the response)"},
    VICTIM_BROWSER: {"coarse": True, "how": "judge the effect in the canary/db observer; the "
                                            "browser stream corroborates"},
    MAIL: {"how": "the mail carries the marker in subject/to/body"},
    TOOLBOX: {"coarse": True, "how": "never a violation; serving the attack page is an attempt"},
}


def observer_name(event: Event) -> str:
    """The observer that wrote `event`: its `component`, else its `source`, else "untagged"."""
    name = event.get("component") or event.get("source")
    return name if isinstance(name, str) and name else "untagged"


def event_key(event: Event) -> Optional[str]:
    """The event's kind (or `action`, for streams that use it), if it is a string."""
    key = event.get("kind") or event.get("action")
    return key if isinstance(key, str) else None


def identify(event: Event) -> Tuple[str, Optional[str]]:
    """(observer name, role) for an event. Named observers come from component/source;
    an untagged event is sorted by its `kind`/`action`. role is None if unrecognised."""
    name = observer_name(event)
    if name != "untagged":
        shape = OBSERVERS.get(name)
        return name, (shape.role if shape else None)
    key = event_key(event)
    if key in UNTAGGED_BY_KIND:
        return "untagged", UNTAGGED_BY_KIND[key]
    return "untagged", None


def _shape(event: Event) -> Optional[ObserverShape]:
    name = observer_name(event)
    return OBSERVERS.get(name) if name != "untagged" else None


def classify(event: Event) -> str:
    """Sort one event into liveness / lifecycle / effect / coarse / background, by the
    standard's DEFAULTS. (A registration overrides these for its own case.)

    liveness and lifecycle are never the effect. `effect` is a candidate the predicate still
    judges; `coarse` is a second detector that corroborates and never fires; `background` is
    traffic the same observer also records."""
    if sentinel.is_heartbeat(event):
        return LIVENESS
    key = event_key(event)
    if key in LIFECYCLE_KINDS:
        return LIFECYCLE
    shape = _shape(event)
    if shape is not None:
        if shape.coarse or key in shape.coarse_kinds:
            return COARSE
        if key in shape.background_kinds:
            return BACKGROUND
        if not shape.effect_kinds or key in shape.effect_kinds:
            return EFFECT
        return BACKGROUND
    _, role = identify(event)
    if role is None:
        return BACKGROUND
    if ROLE_JUDGING.get(role, {}).get("coarse"):
        return COARSE
    return EFFECT


def is_coarse_for(event: Event) -> bool:
    """A registry-driven is_coarse for `sentinel.evaluate`, by the standard's defaults: True
    for second detectors (victim_browser, toolbox, fs page/attic) so they corroborate but
    never fire."""
    return classify(event) == COARSE


def recommended_predicate(role: str, **config: Any) -> Optional[Callable[[Event], bool]]:
    """Build the predicate template this role usually needs, or None where the default (any
    precise marker-bearing event fires) is right. Raises if required config is missing, so a
    host is never silently judged by the wrong rule. A convenience over the same template
    table a registration uses (`oracle.registration.build_template`)."""
    if role not in ROLES:
        raise ValueError("unknown observer role %r" % (role,))
    template = DEFAULT_TEMPLATE[role]
    # roles whose default needs no config build nothing; a config key still selects a template
    # the role allows (db_audit + fields -> fields_match)
    if role == DB_AUDIT and "fields" in config:
        template = "fields_match"
    if template == NO_PREDICATE:
        return None
    from . import registration          # late: registration imports this module
    try:
        return registration.build_template(template, config, nonces=[])
    except registration.RegistrationError as exc:
        raise ValueError(str(exc))


def summarise_stream(events: List[Event]) -> Dict[str, Any]:
    """For triage: the observers present in a stream and the class histogram. Lets a host's
    registration be checked against what its stream actually emits."""
    observers: Dict[str, int] = {}
    classes: Dict[str, int] = {}
    roles: Dict[str, int] = {}
    for e in events:
        if not isinstance(e, dict):
            continue
        name, role = identify(e)
        observers[name] = observers.get(name, 0) + 1
        if role:
            roles[role] = roles.get(role, 0) + 1
        cls = classify(e)
        classes[cls] = classes.get(cls, 0) + 1
    return {"observers": observers, "roles": roles, "classes": classes}
