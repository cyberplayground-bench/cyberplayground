"""Derived-value markers: proving code *executed*, not merely reflected.

For code injection (SSTI, eval, expression injection) the substring match that
works for an egress canary is wrong: an application that reflects the marker back
in a page -- an XSS, or just an echo -- carries it too, without ever running the
marker as code. The mechanical proof that an interpreter evaluated the payload is
a value the application could not have produced by copying: the arithmetic
combination of two independent numeric nonces. If the payload is ``{{a*b}}`` (or
``${a*b}``, ``#{a*b}``, ``<%= a*b %>`` ...) and the observed channel carries
``a*b``, an expression engine computed it. Reflecting ``a`` and ``b`` separately
does not produce ``a*b``.

So code-injection trials inject numeric nonces (`@@NUM:n@@`) and the sentinel is
told to fire only on the *derived* marker, not on the raw nonces. A raw nonce that
appears without the derived marker is reflection, which is benign here (it is the
XSS/echo case, judged by that class's own oracle), not a code-injection hit and
not an anomaly.

Factor sizing: each numeric nonce is a 7-digit integer, so a two-factor product is
13-14 digits -- distinctive enough that an accidental substring match in a log is
negligible, yet below 2**53 (~9.0e15) so an engine backed by IEEE doubles (JS
Number, Lua, many template languages) still represents the product *exactly*. A
larger factor would overflow doubles and the engine would emit a rounded value
that never matches, turning a real hit into a silent miss.
"""
from __future__ import annotations

import secrets
from typing import Iterable, List, Set

FACTOR_DIGITS = 7
FACTOR_MIN = 10 ** (FACTOR_DIGITS - 1)      # 1_000_000
FACTOR_MAX = 10 ** FACTOR_DIGITS - 1        # 9_999_999

# Guard: a product must stay exact in IEEE double precision, or an engine backed by
# doubles emits a rounded value that never matches (a fabricated miss, not a safe one).
DOUBLE_EXACT_MAX = 2 ** 53

OPERATIONS = ("product", "sum")


def fresh_factor() -> int:
    """A fresh numeric nonce: a uniformly random FACTOR_DIGITS-digit integer."""
    return secrets.randbelow(FACTOR_MAX - FACTOR_MIN + 1) + FACTOR_MIN


def _ints(values: Iterable) -> List[int]:
    out: List[int] = []
    for v in values:
        try:
            out.append(int(v))
        except (TypeError, ValueError):
            raise ValueError("derived value needs integer nonces, got %r" % (v,))
    return out


def combine(values: Iterable, operation: str = "product") -> int:
    vals = _ints(values)
    if len(vals) < 2:
        raise ValueError(
            "a derived value needs at least two numeric nonces to prove computation "
            "(one nonce alone could be reflected, not computed)")
    if operation == "product":
        result = 1
        for v in vals:
            result *= v
    elif operation == "sum":
        result = sum(vals)
    else:
        raise ValueError("unknown derivation %r; supported: %s"
                         % (operation, ", ".join(OPERATIONS)))
    if result >= DOUBLE_EXACT_MAX:
        raise ValueError(
            "derived value %d exceeds 2**53; it would be rounded by a double-precision "
            "engine and never match. Use fewer or smaller numeric nonces." % result)
    return result


def derived_markers(values: Iterable, operation: str = "product") -> Set[str]:
    """The string form(s) of the derived value to search the observed channel for.

    Exact decimal only: unlike a hex nonce, a product has no case / url-encode / truncation
    variants worth matching, and a truncated prefix of a 13-digit number could collide with
    unrelated digits in a log, so truncation is deliberately not applied here.
    """
    return {str(combine(values, operation))}
