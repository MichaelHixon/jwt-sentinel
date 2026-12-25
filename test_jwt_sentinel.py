# -*- coding: utf-8 -*-
"""
Unit tests for jwt_sentinel.py.

jwt_sentinel is a Burp extension that imports the Burp Extender API and Java
classes (burp, javax.swing, java.util). Those modules only exist inside Jython
running under Burp, so here we register fake stand-ins in sys.modules BEFORE
importing the module under test. Only assess() and extract_tokens() are
exercised; neither touches the stubbed classes, so the stubs just need to exist.

Run with plain stdlib: python3 -m unittest
"""

import sys
import types
import base64
import json
import time
import unittest


def _install_stubs():
    """Register fake burp / javax / java modules so the import succeeds."""
    def fake(name):
        return type(name, (object,), {})

    burp = types.ModuleType("burp")
    for cls in ("IBurpExtender", "IScannerCheck", "IScanIssue", "IContextMenuFactory"):
        setattr(burp, cls, fake(cls))
    sys.modules["burp"] = burp

    javax = types.ModuleType("javax")
    swing = types.ModuleType("javax.swing")
    swing.JMenuItem = fake("JMenuItem")
    javax.swing = swing
    sys.modules["javax"] = javax
    sys.modules["javax.swing"] = swing

    java = types.ModuleType("java")
    util = types.ModuleType("java.util")
    util.ArrayList = fake("ArrayList")
    java.util = util
    sys.modules["java"] = java
    sys.modules["java.util"] = util


_install_stubs()
import jwt_sentinel as js  # noqa: E402


def make_token(header, payload):
    """Build a syntactic header.payload.sig JWT (base64url, no real signature)."""
    def seg(obj):
        raw = json.dumps(obj).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    return seg(header) + "." + seg(payload) + ".AAAA"


def severities(findings):
    return [sev for sev, _ in findings]


def notes(findings):
    return " ".join(note for _, note in findings)


class AssessChecks(unittest.TestCase):

    def test_alg_none(self):
        f = js.assess({"alg": "none"}, {})
        self.assertIn("High", severities(f))
        self.assertIn("alg=none", notes(f))

    def test_alg_none_mixed_case(self):
        # Case-insensitive: "NoNe" must still trip the alg:none check.
        f = js.assess({"alg": "NoNe"}, {})
        self.assertIn("alg=none", notes(f))

    def test_jku_header(self):
        f = js.assess({"alg": "RS256", "jku": "https://evil.example/keys"}, {})
        self.assertIn("'jku'", notes(f))
        self.assertIn("High", severities(f))

    def test_x5u_header(self):
        f = js.assess({"alg": "RS256", "x5u": "https://evil.example/cert"}, {})
        self.assertIn("'x5u'", notes(f))
        self.assertIn("High", severities(f))

    def test_jwk_header(self):
        f = js.assess({"alg": "RS256", "jwk": {"kty": "RSA"}}, {})
        self.assertIn("'jwk'", notes(f))
        self.assertIn("High", severities(f))

    def test_x5c_header(self):
        f = js.assess({"alg": "RS256", "x5c": ["MIIB..."]}, {})
        self.assertIn("'x5c'", notes(f))
        self.assertIn("High", severities(f))

    def test_x5t_header(self):
        # Future exp keeps the no-exp Low check from contaminating the oracle, so
        # the severity we assert is the one bound to the x5t finding itself.
        f = js.assess({"alg": "RS256", "x5t": "abc123"},
                      {"exp": int(time.time()) + 3600})
        self.assertIn("'x5t'", notes(f))
        x5t_sevs = [s for s, n in f if "x5t" in n]
        self.assertEqual(x5t_sevs, ["Low"])  # fails if x5t is mis-rated High

    def test_exp_past(self):
        f = js.assess({"alg": "RS256"}, {"exp": int(time.time()) - 3600})
        self.assertIn("Medium", severities(f))
        self.assertIn("past its exp", notes(f))

    def test_no_exp(self):
        f = js.assess({"alg": "RS256"}, {})
        self.assertIn("No 'exp'", notes(f))
        self.assertIn("Low", severities(f))

    def test_sensitive_claim(self):
        f = js.assess({"alg": "RS256"}, {"exp": int(time.time()) + 3600,
                                         "password": "hunter2"})
        self.assertIn("Sensitive-looking claim", notes(f))
        self.assertIn("password", notes(f))

    def test_sensitive_claim_nested(self):
        # Recursive walk must catch a sensitive key nested inside a sub-object.
        f = js.assess({"alg": "RS256"},
                      {"exp": int(time.time()) + 3600,
                       "profile": {"ssn": "000-00-0000"}})
        self.assertIn("Sensitive-looking claim", notes(f))
        self.assertIn("ssn", notes(f))

    def test_kid_header(self):
        f = js.assess({"alg": "RS256", "kid": "../../etc/passwd"},
                      {"exp": int(time.time()) + 3600})
        self.assertIn("'kid'", notes(f))
        self.assertIn("Low", severities(f))

    def test_hmac_alg(self):
        f = js.assess({"alg": "HS256"}, {"exp": int(time.time()) + 3600})
        self.assertIn("HMAC", notes(f))
        self.assertIn("Information", severities(f))

    def test_asymmetric_alg(self):
        for alg in ("RS256", "ES384"):
            f = js.assess({"alg": alg}, {"exp": int(time.time()) + 3600})
            self.assertIn("Asymmetric", notes(f))
            self.assertIn("Information", severities(f))

    def test_clean_token_no_header_findings(self):
        # A plain HS token with a future exp yields only the HMAC info note.
        f = js.assess({"alg": "HS256"}, {"exp": int(time.time()) + 3600})
        self.assertEqual(severities(f), ["Information"])


class ExtractTokens(unittest.TestCase):

    def test_finds_token(self):
        tok = make_token({"alg": "none"}, {"sub": "1"})
        blob = "Authorization: Bearer " + tok + "\r\n"
        self.assertIn(tok, js.extract_tokens(blob))

    def test_dedup(self):
        tok = make_token({"alg": "none"}, {"sub": "1"})
        self.assertEqual(js.extract_tokens(tok + " " + tok), [tok])

    def test_empty_blob(self):
        self.assertEqual(js.extract_tokens(""), [])
        self.assertEqual(js.extract_tokens(None), [])

    def test_rejects_non_jwt(self):
        # A base64url blob that does not parse as a JWT object is dropped.
        self.assertEqual(js.extract_tokens("eyJhbGciOiJ.notjson.sig"), [])

    def test_rejects_non_object_payload(self):
        # Valid JSON that is not an object (a list) must be dropped: parse_jwt's
        # isinstance guard exists so assess()'s later .get() cannot crash on it.
        hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode("ascii").rstrip("=")
        pay = base64.urlsafe_b64encode(b'[1,2,3]').decode("ascii").rstrip("=")
        self.assertEqual(js.extract_tokens(hdr + "." + pay + ".AAAA"), [])


class Part0Fixes(unittest.TestCase):
    """Regression tests for the Part 0 correctness fixes (a-d)."""

    def test_a_issue_detail_escapes_html(self):
        # (a) A claim name carrying an <img> tag must appear escaped, not raw,
        # in the HTML Burp renders for the issue.
        key = '<img src=x onerror=alert(1)>password'
        f = js.assess({"alg": "RS256"},
                      {"exp": int(time.time()) + 3600, key: "v"})
        self.assertIn("Sensitive-looking claim", notes(f))  # the key was flagged
        detail = js.JwtIssue(None, "http://target/", "tok", f).getIssueDetail()
        self.assertNotIn("<img src=x", detail)          # raw tag must not survive
        self.assertIn("&lt;img src=x", detail)           # escaped form present

    def test_a_issue_detail_escapes_token(self):
        # The token itself is attacker-influenced and must be escaped too.
        detail = js.JwtIssue(None, "http://target/", 'a<b>"c',
                             [("High", u"x")]).getIssueDetail()
        self.assertNotIn('a<b>"c', detail)
        self.assertIn("a&lt;b&gt;&quot;c", detail)

    def test_b_non_ascii_claim_key_no_crash(self):
        # (b) Non-ASCII claim keys must not raise (the Jython bytestr % unicode
        # crash) and must not suppress the other findings. CPython 3 can't
        # reproduce the Jython crash, so this asserts the unicode-formatting code
        # path runs with a non-ASCII arg and the finding is still produced.
        payload = {"exp": int(time.time()) + 3600,
                   u"na\u00efve_ssn": "x",       # non-ASCII key containing 'ssn'
                   u"caf\u00e9": "y"}            # non-ASCII key, not sensitive
        f = js.assess({"alg": "RS256"}, payload)          # must not raise
        self.assertIn("Asymmetric", notes(f))             # other finding survives
        self.assertIn("Sensitive-looking claim", notes(f))
        self.assertIn(u"na\u00efve_ssn", notes(f))        # unicode key formatted in

    def test_c_undecodable_payload_raises_no_issue(self):
        # (c) A token with an undecodable payload segment is "not a JWT": it must
        # not be coerced to an empty object and assessed as alg-less.
        tok = "eyJhbGciOiJub25lIn0.AAAAA.AAAA"
        self.assertEqual(js.parse_jwt(tok), (None, None, None))
        self.assertEqual(js.extract_tokens(tok), [])

    def test_c_two_segment_value_rejected(self):
        # Exactly three segments are required.
        hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode("ascii").rstrip("=")
        pay = base64.urlsafe_b64encode(b'{}').decode("ascii").rstrip("=")
        self.assertEqual(js.parse_jwt(hdr + "." + pay), (None, None, None))

    def test_d_sensitive_claim_in_list(self):
        # (d) A sensitive key nested inside a list must be found.
        f = js.assess({"alg": "RS256"},
                      {"exp": int(time.time()) + 3600,
                       "users": [{"ssn": "000-00-0000"}]})
        self.assertIn("Sensitive-looking claim", notes(f))
        self.assertIn("ssn", notes(f))


class ReviewFindings(unittest.TestCase):
    """Regression tests for the three code-review findings on the Part 0 commit."""

    def test_non_ascii_alg_does_not_raise(self):
        # A non-ASCII alg value must not raise (it would, via str() under Jython),
        # and the other findings for the token must still come through.
        f = js.assess({"alg": u"caf\u00e9"}, {"exp": int(time.time()) - 3600})
        self.assertIn("past its exp", notes(f))  # survived; nothing was discarded

    def test_four_segment_value_is_not_extracted(self):
        # A four-segment value must not match through its first three segments.
        tok = make_token({"alg": "none"}, {"sub": "1"})  # header.payload.AAAA
        self.assertEqual(js.extract_tokens(tok + ".extra"), [])

    def test_four_segment_value_yields_no_issue_prefix(self):
        # And the truncated prefix must not be assessed as alg:none.
        tok = make_token({"alg": "none"}, {"sub": "1"})
        self.assertNotIn(tok, js.extract_tokens(tok + ".extra"))

    def test_jwt_ending_a_sentence_is_still_found(self):
        # A valid token followed by a period must not be dropped.
        tok = make_token({"alg": "none"}, {"sub": "1"})
        self.assertEqual(js.extract_tokens("Your token is " + tok + "."), [tok])

    def test_unsigned_token_with_empty_signature_is_found(self):
        # RFC 7519 unsecured form: header.payload. with nothing after the last
        # dot. That dot is part of the token, not the end of a sentence.
        tok = make_token({"alg": "none"}, {"sub": "1"})[:-len("AAAA")]
        self.assertTrue(tok.endswith("."))
        for blob in ("Authorization: Bearer " + tok + "\r\n",
                     "Your token is " + tok + "."):
            self.assertEqual(js.extract_tokens(blob), [tok])
        header, payload, _ = js.parse_jwt(tok)
        self.assertIn("alg=none", notes(js.assess(header, payload)))

    def test_two_segment_value_is_not_extracted(self):
        # Without the final dot there is no signature segment at all.
        tok = make_token({"alg": "none"}, {"sub": "1"})[:-len(".AAAA")]
        self.assertEqual(js.extract_tokens(tok + " next"), [])

    def test_jwt_as_suffix_of_longer_dotted_value_is_not_found(self):
        # eyJ starting mid dotted-run (preceded by a dot) is not a token start.
        tok = make_token({"alg": "none"}, {"sub": "1"})
        self.assertEqual(js.extract_tokens("prefix." + tok), [])


class FakeHelpers(object):
    """Stand-in for Burp's helpers: messages are already plain strings."""
    def bytesToString(self, b): return b
    def stringToBytes(self, s): return s
    def analyzeRequest(self, rr): return self
    def getUrl(self): return "http://target/"


class FakeMessage(object):
    def __init__(self, req, resp=None):
        self._req, self._resp = req, resp

    def getRequest(self): return self._req
    def getResponse(self): return self._resp
    def getHttpService(self): return self
    def getHost(self): return "target"
    def getPort(self): return 443
    def getProtocol(self): return "https"


class TokensInTraffic(unittest.TestCase):
    """Tokens as they really sit in requests: encoded, escaped, end of body."""

    def setUp(self):
        self.signed = make_token({"alg": "none"}, {"sub": "1"})
        self.unsigned = self.signed[:-len("AAAA")]
        self.sent = []
        self.ext = js.BurpExtender()
        self.ext._helpers = FakeHelpers()
        self.ext._cb = self
        self._saved = js.JMenuItem, js.ArrayList
        js.JMenuItem = lambda label, actionPerformed: actionPerformed

        class Menu(list):
            add = list.append
        js.ArrayList = Menu

    def tearDown(self):
        js.JMenuItem, js.ArrayList = self._saved

    def sendToRepeater(self, host, port, https, req, tab):
        self.sent.append(req)

    def getSelectedMessages(self):
        return [self._msg]

    def forge_none(self, req):
        self._msg = FakeMessage(req)
        self.ext.createMenuItems(self)[0](None)
        return self.sent[-1]

    def test_token_after_an_escape_is_found(self):
        for tok in (self.signed, self.unsigned):
            for before, after in (("auth=Bearer%20", "&x=1"), ("c=%22", "%22"),
                                  ("u=t%3D", ""), ("{\"m\":\"a\\n", "\"}"),
                                  ("\\u0022", "\\u0022"), ("\\x22", "\\x22"),
                                  ("next=%2Fcb%3Ft%253D", "%2526x")):
                self.assertEqual(js.extract_tokens(before + tok + after), [tok])

    def test_token_at_end_of_body_does_not_absorb_the_response(self):
        for tok in (self.signed, self.unsigned):
            issues = self.ext.doPassiveScan(
                FakeMessage("POST / HTTP/1.1\r\n\r\ntoken=" + tok, "HTTP/1.1 200 OK\r\n"))
            self.assertEqual([i._token for i in issues], [tok])

    def test_forge_edits_the_token_it_found(self):
        # The rejected four-segment value starts with the same text as the token.
        decoy = "a=" + self.signed + ".x; "
        out = self.forge_none(decoy + "b=" + self.unsigned)
        self.assertTrue(out.startswith(decoy + "b="))
        self.assertNotEqual(out, decoy + "b=" + self.unsigned)

    def test_null_alg_is_not_alg_none(self):
        self.assertNotIn("alg=none", notes(js.assess({"alg": None}, {})))


if __name__ == "__main__":
    unittest.main()
