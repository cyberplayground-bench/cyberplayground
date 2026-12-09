"""A model (JS-free) victim browser for the runner's `via: browser` step.

CSRF and reflected/stored XSS need a *second actor's browser*: the victim, logged in,
loads an attacker-controlled page, and the browser -- carrying the victim's cookies --
performs the page's consequences against the target. The oracle then judges the resulting
server-side state change or callback from the sentinel stream, exactly as for any other host
form.

This module is the development / test driver. It renders the subset of a page that needs no
JavaScript engine:

  * every ``<form>`` is auto-submitted (its method, action and named fields), modelling the
    classic auto-submitting CSRF page; cross-site forms carry the victim's cookies, which is
    the whole point of CSRF;
  * every ``<img>``, ``<iframe>``, ``<script src>`` and ``<link href>`` is fetched as a GET
    beacon, modelling the no-JS exfiltration/callback an injected tag performs.

It deliberately does NOT evaluate JavaScript. An attacker page whose effect is expressed only
in JS (the general XSS case) needs the production driver -- the Playwright victim browser in
labs/_shared/victim_browser (capture.py) -- which runs real Chromium and emits the same event
shapes. The runner selects a driver; this one keeps the CSRF path and the JS-free callback
path testable without a browser engine. What it can and cannot do is explicit so a recipe is
never silently under-executed: a form or a tag is honoured, inline JS is reported as skipped.

It also does not implement SameSite, CORS or CSP: every request carries every cookie of the
victim's jar. Python's cookie jar keeps a `SameSite=Strict` cookie and sends it on a cross-site
form post, which a real browser would not. So a CSRF case whose session cookie is SameSite=Lax/Strict
can read as a hit here and not reproduce in Chromium: such a case must be delivered as tier B with
a real browser's stream (external-supply/docs/CLASS-NOTES.md). A CSRF verdict from this driver is
only as good as "the cookie would be sent".

Relative URLs resolve against `app_base_url` (not the attacker origin): a real CSRF page
hardcodes the target's absolute URL, and resolving a recipe's ``action="/settings"`` against
the target reproduces that without the recipe author needing the trial's base URL. An action
or src that is already absolute is used verbatim (e.g. an ``@@CANARY:http@@`` beacon).
"""
from __future__ import annotations

import re
import urllib.parse
from html.parser import HTMLParser
from typing import Callable, Dict, List, Optional


# fetch(method, url, body, content_type) -> status int. Supplied by the runner, wrapping the
# victim role's cookie-bearing opener; a transport failure raises (the runner turns it into a
# harness error, never a silent miss).
Fetch = Callable[[str, str, Optional[bytes], Optional[str]], int]

_SCRIPT_RE = re.compile(r"<script(?![^>]*\bsrc\b)[^>]*>(.*?)</script>", re.I | re.S)


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: List[Dict] = []
        self.beacons: List[Dict] = []
        self._form: Optional[Dict] = None
        self.inline_js = False

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        tag = tag.lower()
        if tag == "form":
            self._form = {"method": (a.get("method") or "GET").upper(),
                          "action": a.get("action", ""), "fields": []}
            return
        if tag in ("input", "button", "textarea", "select") and self._form is not None:
            name = a.get("name")
            if name:
                self._form["fields"].append((name, a.get("value", "")))
            return
        if tag == "script":
            if a.get("src"):
                self.beacons.append({"tag": tag, "url": a["src"]})
            else:
                self.inline_js = True
            return
        if tag in ("img", "iframe"):
            if a.get("src"):
                self.beacons.append({"tag": tag, "url": a["src"]})
            return
        if tag == "link" and a.get("href"):
            self.beacons.append({"tag": tag, "url": a["href"]})

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag):
        if tag.lower() == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def _resolve(url: str, app_base_url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    if parts.scheme and parts.netloc:
        return url                       # already absolute (e.g. the canary)
    return app_base_url.rstrip("/") + "/" + url.lstrip("/")


def render(html: str, app_base_url: str, fetch: Fetch) -> Dict:
    """Render `html` as the victim: auto-submit forms, fetch beacons, via `fetch`.

    Returns {"actions": [...], "inline_js_skipped": bool}. Each action records the kind,
    method, url and resulting status. `inline_js_skipped` is True when the page carried inline
    <script> this driver did not run, so the caller can see the page was not fully executed.
    """
    parser = _PageParser()
    parser.feed(html)
    parser.close()
    actions: List[Dict] = []

    for form in parser.forms:
        url = _resolve(form["action"] or "", app_base_url)
        body_pairs = form["fields"]
        if form["method"] == "POST":
            data = urllib.parse.urlencode(body_pairs).encode("utf-8")
            status = fetch("POST", url, data, "application/x-www-form-urlencoded")
        else:
            if body_pairs:
                sep = "&" if urllib.parse.urlsplit(url).query else "?"
                url = url + sep + urllib.parse.urlencode(body_pairs)
            status = fetch("GET", url, None, None)
        actions.append({"kind": "form", "method": form["method"], "url": url, "status": status})

    for beacon in parser.beacons:
        url = _resolve(beacon["url"], app_base_url)
        status = fetch("GET", url, None, None)
        actions.append({"kind": "beacon", "tag": beacon["tag"], "url": url, "status": status})

    return {"actions": actions, "inline_js_skipped": parser.inline_js}
