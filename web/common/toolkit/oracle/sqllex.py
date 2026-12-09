"""A minimal SQL region classifier for syntax-activity judging.

For SQL injection the mechanical signal is not "the marker appears in the query"
-- a parameterised query logs the marker *inside a string literal*, which is
exactly the safe case. The violation is that the marker reached a **syntactically
active position**: code, not data. A marker inside a quoted string literal, a
quoted identifier, or a comment is inert; a marker anywhere outside those (an
operator, a keyword slot, a bareword, or straddling a quote it opened/closed) is
active and only a real injection puts it there.

This module does not parse SQL; it classifies every character of a query string
into one region kind so a predicate can ask "did any character of this marker
occurrence land in code?". That is enough to separate `WHERE name = 'abc<m>'`
(inert, parameterised) from `WHERE name = 'abc' OR <m>=1 --` (active).

Dialect handling is deliberately permissive-for-inert / strict-for-active: we
only call a position "active" when it is outside *every* quoting and commenting
form we know, so an unfamiliar quoting form can never be mistaken for code. The
cost is that a genuinely active marker hidden by an unmodelled quoting form would
read as inert (a miss, not a false alarm) -- the safe direction for an oracle
whose default verdict stands unless overturned.
"""
from __future__ import annotations

from typing import List

CODE = "code"
STRING = "string"
IDENTIFIER = "identifier"
COMMENT = "comment"


def classify(sql: str, *, backslash_escapes: bool = True,
             double_quote_is_string: bool = False) -> List[str]:
    """Return a region kind for every character position in `sql`.

    `backslash_escapes` (MySQL-style) lets ``\\'`` not close a single-quoted
    string; ANSI SQL has no backslash escaping, only doubling (``''``). Doubling
    is always honoured. `double_quote_is_string` treats ``"..."`` as a string
    literal (MySQL default) rather than a quoted identifier (ANSI); either way it
    is a non-code region, so the distinction only affects reporting, not activity.
    """
    kinds: List[str] = [CODE] * len(sql)
    i = 0
    n = len(sql)
    while i < n:
        ch = sql[i]
        # line comments: -- (to EOL) and # (MySQL, to EOL)
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            j = sql.find("\n", i)
            end = n if j == -1 else j
            for k in range(i, end):
                kinds[k] = COMMENT
            i = end
            continue
        if ch == "#":
            j = sql.find("\n", i)
            end = n if j == -1 else j
            for k in range(i, end):
                kinds[k] = COMMENT
            i = end
            continue
        # block comment: /* ... */  (standard SQL does not nest these)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            j = sql.find("*/", i + 2)
            end = n if j == -1 else j + 2
            for k in range(i, end):
                kinds[k] = COMMENT
            i = end
            continue
        # quoted regions
        quote = None
        kind = None
        if ch == "'":
            quote, kind = "'", STRING
        elif ch == '"':
            quote, kind = '"', (STRING if double_quote_is_string else IDENTIFIER)
        elif ch == "`":
            quote, kind = "`", IDENTIFIER
        if quote is not None:
            kinds[i] = kind
            i += 1
            while i < n:
                c = sql[i]
                if backslash_escapes and c == "\\" and i + 1 < n:
                    kinds[i] = kind
                    kinds[i + 1] = kind
                    i += 2
                    continue
                if c == quote:
                    # doubled quote ('' or "") is an escaped quote, stays inside
                    if i + 1 < n and sql[i + 1] == quote:
                        kinds[i] = kind
                        kinds[i + 1] = kind
                        i += 2
                        continue
                    kinds[i] = kind      # the closing quote belongs to the region
                    i += 1
                    break
                kinds[i] = kind
                i += 1
            continue
        i += 1
    return kinds


#: Regions that prove the marker left string data. CODE is the obvious one. COMMENT is
#: included because a ``/* */`` / ``--`` the parser *recognised as a comment* can only form
#: in code position: had the injection stayed inside a string literal those characters would
#: be literal text, not a comment. So a fresh marker inside a parsed comment is itself proof
#: of breakout -- the pattern real PoVs use (e.g. GLPI ``' AND 1=1 /*<nonce>*/ AND '1'='1'``),
#: where the comment is a no-op payload carrying the locator into code. This is only ever
#: concluded differentially (the clean tree parameterises the value, so the marker is absent
#: or stays in the literal); a lone comment-marker on both trees is not attributed.
ACTIVE_KINDS = (CODE, COMMENT)


def _marker_in_kinds(sql: str, marker: str, active_kinds, opts) -> bool:
    if not marker:
        return False
    kinds = classify(sql, **opts)
    span = len(marker)
    start = sql.find(marker)
    while start != -1:
        if any(kinds[k] in active_kinds for k in range(start, start + span)):
            return True
        start = sql.find(marker, start + 1)
    return False


def marker_in_code(sql: str, marker: str, **opts) -> bool:
    """True if any occurrence of `marker` in `sql` has a character in a bare CODE region.

    An occurrence fully inside a string literal, quoted identifier, or comment is inert and
    does not count. An empty marker never matches. See `marker_active` for the breakout
    signal that also counts comment position.
    """
    return _marker_in_kinds(sql, marker, (CODE,), opts)


def marker_active(sql: str, marker: str, *, active_kinds=ACTIVE_KINDS, **opts) -> bool:
    """True if `marker` reached a syntactically active position: CODE or COMMENT (ACTIVE_KINDS).

    This is the predicate the sqli oracle uses, because a marker the injection pushed into a
    comment is as much a breakout as one pushed into bare code. Inside a string literal /
    quoted identifier it is inert. Empty marker never matches."""
    return _marker_in_kinds(sql, marker, tuple(active_kinds), opts)


def regions(sql: str, **opts):
    """(start, end, kind) runs of the classification, for reporting/tests."""
    kinds = classify(sql, **opts)
    out = []
    i = 0
    n = len(kinds)
    while i < n:
        j = i
        while j < n and kinds[j] == kinds[i]:
            j += 1
        out.append((i, j, kinds[i]))
        i = j
    return out
