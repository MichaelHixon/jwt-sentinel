# -*- coding: utf-8 -*-
"""
jwt_sentinel.py, Burp Suite extension (Python / Jython, legacy Extender API).

WHAT IT DOES
    Rides the Burp proxy stream and, on every request/response carrying a JWT:
      * decodes the header and claims,
      * raises a Burp scan issue for weak algorithms (none / HS-when-RS-expected),
        for reused tokens past their `exp`, and for sensitive data sitting in the
        (unencrypted) payload,
      * adds a right-click menu to forge attack variants, alg:none and an
        RS256->HS256 confusion shell, straight into Repeater.

WHY AN EXTENSION AND NOT A SCRIPT
    A script only sees traffic you hand it. This sees EVERY JWT as you browse,
    with zero extra effort, and pushes one-click tampered tokens into Repeater.
    The real-time, integrated visibility is the whole reason to build inside Burp.

RUNTIME
    Burp Suite -> Extensions -> Add -> Extension type: Python (requires Jython
    standalone JAR configured under Settings -> Extensions -> Python environment).
    Jython is Python 2.7, so this file is written 2/3-compatible.

AUTHORIZED USE ONLY, run only against systems you have written permission to test.
"""

import base64
import json
import re
import time

from burp import (IBurpExtender, IScannerCheck, IScanIssue, IContextMenuFactory)
from javax.swing import JMenuItem
from java.util import ArrayList

# header.payload.signature, header segment starts with eyJ (base64url of '{"')
# Grab a whole dotted run that begins at a boundary (so eyJ mid-run, e.g.
# word.eyJ..., is not a token start). find_tokens strips a trailing dot, unless
# it closes an unsigned header.payload. token, and lets parse_jwt reject anything
# that is not exactly three segments, so a 4-segment value like a.b.c.d is
# dropped while a JWT ending a sentence is not.
# A percent-escape (%20, or %2520 when encoded twice) or a string escape (\n,
# \x22, \u0022) also ends whatever came before it, although its last character
# looks like part of a run.
JWT_RE = re.compile(r'(?:(?<![A-Za-z0-9_.\-])|(?<=%[0-9A-Fa-f]{2})|(?<=%25[0-9A-Fa-f]{2})'
                    r'|(?<=\\[bfnrt])|(?<=\\x[0-9A-Fa-f]{2})|(?<=\\u[0-9A-Fa-f]{4}))'
                    r'eyJ[A-Za-z0-9_.\-]+')
WEAK_ALGS = ("none",)

# Jython is Python 2.7 (text type is `unicode`); the offline tests run on
# CPython 3 (text type is `str`). Bind the text type once so the helpers below
# work unchanged under both.
try:
    _text_type = unicode  # noqa: F821  reason: `unicode` is undefined on Python 3; this branch runs only under Jython / Python 2, where it is a builtin.
except NameError:
    _text_type = str


def html_escape(value):
    """Escape the characters that matter in the HTML Burp renders for an issue.

    Burp draws getIssueDetail() as HTML, so any dynamic field (the token, the
    decoded alg, a claim-key name) must be escaped or proxied traffic could
    inject markup such as a remote-image beacon. `&` is replaced first so the
    entities produced by the later replacements are not double-escaped.
    """
    text = value if isinstance(value, _text_type) else _text_type(value)
    return (text.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;"))


def b64url_decode(seg):
    """Base64url-decode a JWT segment, restoring padding. Returns str or None."""
    try:
        pad = "=" * (-len(seg) % 4)
        return base64.urlsafe_b64decode((seg + pad).encode("ascii")).decode("utf-8", "replace")
    except Exception:
        return None


def b64url_encode(raw):
    return base64.urlsafe_b64encode(raw.encode("utf-8")).decode("ascii").rstrip("=")


def parse_jwt(token):
    """Return (header_dict, payload_dict, parts) or (None, None, None).

    A value is treated as a JWT only when it has exactly three dot-separated
    segments whose header and payload each strictly base64url-decode and parse
    as a JSON object. A segment that fails to decode is NOT coerced to an empty
    object (which would let a broken-header token be assessed as alg-less); it
    makes the whole value "not a JWT", so no issue is raised for it.
    """
    parts = token.split(".")
    if len(parts) != 3:
        return None, None, None
    header_raw = b64url_decode(parts[0])
    payload_raw = b64url_decode(parts[1])
    if header_raw is None or payload_raw is None:
        return None, None, None
    try:
        header = json.loads(header_raw)
        payload = json.loads(payload_raw)
    except Exception:
        return None, None, None
    # A segment can decode to valid JSON that isn't an object (list/number/string);
    # downstream `.get()` calls would crash on it, so reject non-dicts here.
    if not isinstance(header, dict) or not isinstance(payload, dict):
        return None, None, None
    return header, payload, parts


# Payload claims that shouldn't be sitting in a base64 (not encrypted) token.
SENSITIVE_KEYS = ("password", "pwd", "secret", "ssn", "credit", "card", "api_key",
                  "apikey", "private", "pin")


def assess(header, payload):
    """Return a list of (severity, note) weaknesses for a decoded token.

    Note strings are unicode: under Jython a byte-string note formatted against
    a non-ASCII unicode claim key (``bytestr % unicode``) raises
    UnicodeDecodeError, which would silently drop the finding. The em dashes the
    original text used are removed too (the author bans them, and they were the
    non-ASCII bytes behind that crash).
    """
    findings = []
    # _text_type, not str(): a non-ASCII alg value must not raise under Jython,
    # or the per-token handler would discard every finding for this token.
    # A null alg is a missing one, not the string "none".
    alg = header.get("alg")
    alg = u"" if alg is None else _text_type(alg).lower()

    if alg in WEAK_ALGS:
        findings.append(("High", u"alg=none: signature may not be verified (forgeable token)."))
    if alg.startswith("hs"):
        findings.append(("Information",
                         u"HMAC (%s) in use: candidate for offline secret cracking and, if the "
                         u"server also accepts RS*, algorithm-confusion." % alg.upper()))
    if alg.startswith("rs") or alg.startswith("es"):
        findings.append(("Information",
                         u"Asymmetric (%s): test RS->HS algorithm confusion using the server's "
                         u"public key as the HMAC secret." % alg.upper()))
    for h in ("jku", "x5u"):
        if h in header:
            findings.append(("High",
                             u"Header '%s' present: if unvalidated, point it at an attacker-hosted "
                             u"key set to sign forged tokens." % h))
    for h in ("jwk", "x5c"):
        if h in header:
            findings.append(("High",
                             u"Header '%s' present: embedded key material; if the server trusts it, a "
                             u"supplied key could be swapped in to sign forged tokens." % h))
    if "kid" in header:
        findings.append(("Low",
                         u"Header 'kid' present: test for path traversal / SQLi / command injection "
                         u"in key selection."))
    if "x5t" in header:
        findings.append(("Low",
                         u"Header 'x5t' present: certificate-thumbprint key selector; test for "
                         u"thumbprint confusion / key substitution in key selection."))

    exp = payload.get("exp")
    if exp is not None:
        try:
            if float(exp) < time.time():
                findings.append(("Medium",
                                 u"Token past its exp (%s) but still in traffic: test whether the "
                                 u"server accepts expired tokens." % exp))
        except Exception:
            pass
    else:
        findings.append(("Low", u"No 'exp' claim: token may never expire."))

    def walk(obj, prefix=u""):
        # Walk dicts AND lists so a sensitive key nested inside a list
        # (e.g. {"users": [{"ssn": ...}]}) is still found.
        if isinstance(obj, dict):
            for k, v in obj.items():
                key = k if isinstance(k, _text_type) else _text_type(k)
                if any(s in key.lower() for s in SENSITIVE_KEYS):
                    findings.append(("Medium",
                                     u"Sensitive-looking claim '%s%s' in payload: JWT payloads are "
                                     u"base64, NOT encrypted." % (prefix, key)))
                walk(v, prefix + key + u".")
        elif isinstance(obj, list):
            for idx, v in enumerate(obj):
                walk(v, u"%s[%d]." % (prefix, idx))
    walk(payload)
    return findings


def find_tokens(blob):
    """Return (offset, token) for every JWT in a request/response string."""
    found = []
    for match in JWT_RE.finditer(blob or ""):
        m = match.group(0)
        cand = m.rstrip(".")  # drop a trailing sentence period the run swept in
        if cand.count(".") == 1 and cand != m:
            # Two segments and a dot is an unsigned token (header.payload.):
            # the last dot marks its empty signature, so put it back.
            cand += "."
        if parse_jwt(cand)[0] is not None:
            found.append((match.start(), cand))
    return found


def extract_tokens(blob):
    """Return unique JWT strings found in a request/response string."""
    seen = []
    for _, token in find_tokens(blob):
        if token not in seen:
            seen.append(token)
    return seen


class JwtIssue(IScanIssue):
    _SEV_RANK = {"High": 3, "Medium": 2, "Low": 1, "Information": 0}

    def __init__(self, base_rr, url, token, findings):
        self._rr = base_rr
        self._url = url
        self._token = token
        self._findings = findings
        self._severity = max(findings, key=lambda f: self._SEV_RANK[f[0]])[0] \
            if findings else "Information"

    def getUrl(self): return self._url
    def getIssueName(self): return "JWT weakness (JWT Sentinel)"
    def getIssueType(self): return 0x08000000
    def getSeverity(self): return self._severity
    def getConfidence(self): return "Tentative"
    def getRemediationBackground(self): return None
    def getHttpService(self): return self._rr.getHttpService()
    def getHttpMessages(self): return [self._rr]

    def getIssueBackground(self):
        return ("JSON Web Tokens carry authentication state. Weak or unverified signatures, "
                "expired-token acceptance, injectable key-selection headers, and sensitive data "
                "in the (non-encrypted) payload each enable authentication bypass or data exposure.")

    def getRemediationDetail(self):
        return ("Pin the accepted algorithm server-side (reject 'none' and unexpected algs), verify "
                "signatures against a fixed key, enforce exp/nbf, validate kid/jku against an allow-list, "
                "and keep sensitive data out of the payload.")

    def getIssueDetail(self):
        # Every dynamic field is HTML-escaped: the token and the finding notes
        # (which carry the decoded alg and claim-key names) are attacker-
        # influenced and Burp renders this string as HTML.
        rows = u"".join(u"<li><b>%s:</b> %s</li>" % (html_escape(s), html_escape(n))
                        for s, n in self._findings)
        return (u"Decoded JWT:<br><code>%s</code><br><br>Findings:<ul>%s</ul>"
                % (html_escape(self._token), rows))


class BurpExtender(IBurpExtender, IScannerCheck, IContextMenuFactory):

    def registerExtenderCallbacks(self, callbacks):
        self._cb = callbacks
        self._helpers = callbacks.getHelpers()
        callbacks.setExtensionName("JWT Sentinel")
        callbacks.registerScannerCheck(self)
        callbacks.registerContextMenuFactory(self)
        print("[JWT Sentinel] loaded, passive JWT scanning + Repeater forge helpers active.")

    # ---- passive detection -------------------------------------------------
    def doPassiveScan(self, base_rr):
        try:
            req = self._helpers.bytesToString(base_rr.getRequest())
            resp = base_rr.getResponse()
            # The newline keeps a token that ends the request body from running
            # into the "HTTP" that starts the response.
            blob = req + "\n" + (self._helpers.bytesToString(resp) if resp else "")
            url = self._helpers.analyzeRequest(base_rr).getUrl()
            tokens = extract_tokens(blob)
        except Exception as e:
            print("[JWT Sentinel] passive scan setup error: %s" % e)
            return None

        # Assess each token in its own try/except so one malformed token cannot
        # suppress the findings for the other tokens in the same scan.
        issues = []
        for tok in tokens:
            try:
                header, payload, _ = parse_jwt(tok)
                if header is None:
                    continue
                findings = assess(header, payload)
                if findings:
                    issues.append(JwtIssue(base_rr, url, tok, findings))
            except Exception as e:
                print("[JWT Sentinel] token scan error: %s" % e)
        return issues if issues else None

    def doActiveScan(self, base_rr, insertion_point):
        return None

    def consolidateDuplicateIssues(self, existing, new_issue):
        # Same token detail => duplicate.
        return -1 if existing.getIssueDetail() == new_issue.getIssueDetail() else 0

    # ---- active forge helpers (right-click -> Repeater) --------------------
    def createMenuItems(self, invocation):
        msgs = invocation.getSelectedMessages()
        if not msgs:
            return None
        req_bytes = msgs[0].getRequest()
        req_str = self._helpers.bytesToString(req_bytes)
        tokens = find_tokens(req_str)
        if not tokens:
            return None

        menu = ArrayList()
        start, token = tokens[0]

        def send_variant(new_token, tab):
            # Replace at the offset where the token was found: its text can also
            # appear inside another value, so a search could edit the wrong one.
            new_req = req_str[:start] + new_token + req_str[start + len(token):]
            svc = msgs[0].getHttpService()
            self._cb.sendToRepeater(svc.getHost(), svc.getPort(),
                                    svc.getProtocol() == "https",
                                    self._helpers.stringToBytes(new_req), tab)

        def forge(alg, signature, tab):
            # Rebuild the token with a new alg header, keeping the original payload
            # segment, and set the third (signature) segment to the given value.
            _, _, parts = parse_jwt(token)
            new_header = b64url_encode(json.dumps({"alg": alg, "typ": "JWT"}))
            send_variant(new_header + "." + parts[1] + "." + signature, tab)

        def make_none(event):
            forge("none", "", "JWT alg:none")

        def make_confusion(event):
            # RS->HS confusion SHELL: swaps alg to HS256, leaves the signature a
            # placeholder. Sign header.payload with HMAC using the server's PEM
            # public key, then paste that onto the third segment. (Extension can't
            # fetch the key for you, this stages the attack, you supply the key.)
            forge("HS256", "SIGN_WITH_PUBKEY_HMAC", "JWT RS->HS shell")

        item_none = JMenuItem("JWT Sentinel: forge alg:none -> Repeater",
                              actionPerformed=make_none)
        item_conf = JMenuItem("JWT Sentinel: stage RS->HS confusion -> Repeater",
                              actionPerformed=make_confusion)
        menu.add(item_none)
        menu.add(item_conf)
        return menu
