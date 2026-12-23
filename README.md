# JWT Sentinel

Picture a festival wristband that tells the bouncer how to check it. Most say "look for the hologram." One says "no need to check this one," and a careless bouncer waves it through.

Many websites work with wristbands like that. After you log in, the site hands your browser a small piece of text that says who you are, and your browser shows it again with each request. A common kind is the JSON Web Token, or JWT. It has three parts: a header that says how to check it, a payload that says who you are and when it expires, and a signature that is supposed to prove nobody changed it.

Anyone holding a token can usually read the first two parts. If the site also trusts a token that has been tampered with, a stranger can write their own and walk into someone else's account.

JWT Sentinel is an extension for [Burp Suite](https://portswigger.net/burp), a tool testers use to see the traffic between a browser and a website. It does two jobs:

- **Points out tokens worth a closer look.** It reads the tokens in the traffic Burp scans and reports warning signs, ranked by severity.
- **Sets up two classic forgery tests.** A right-click puts a modified token into Repeater, Burp's tool for editing and resending a request. Nothing goes out until you press Send.

A warning sign is a reason to test. Only the server's response can show whether there is a real hole.

## Only test what you're allowed to

Run this only against systems you have written permission to test.

## What you need

- **Burp Suite.** The warnings need Professional, because they come through its passive scanner, which reads traffic without sending any. The right-click helpers work in any edition.
- **The Jython 2.7 standalone JAR**, from [jython.org](https://www.jython.org/download). It lets Burp run Python extensions.

There are no other packages to install. The extension uses Burp's older Extender API.

## Install

1. Download `jwt_sentinel.py`, or clone this repo.
2. In Burp, open Settings → Extensions → Python environment and select the Jython JAR.
3. Go to Extensions → Add, set the extension type to **Python**, and select `jwt_sentinel.py`.

The extension appears as `JWT Sentinel`, and its output starts with `[JWT Sentinel] loaded`.

## Use it

**To find weak tokens (Professional):** browse the site through Burp, then look for issues named `JWT weakness (JWT Sentinel)`. Each issue covers one token. It includes the token as it appeared in the traffic and everything found in it, and takes the severity of the worst finding. Confidence is always `Tentative`.

**To test a token (any edition):** right-click a request that contains one and choose a JWT Sentinel item. Each opens a copy of the request in a new Repeater tab.

| Menu item | What it changes | What you do next |
|---|---|---|
| `JWT Sentinel: forge alg:none -> Repeater` | The header says no signature is needed, and the signature is removed | Send it and see whether the server still accepts it |
| `JWT Sentinel: stage RS->HS confusion -> Repeater` | The header says `HS256`, and the signature becomes `SIGN_WITH_PUBKEY_HMAC` | Replace that placeholder with a real signature, then send it |

The second test checks whether a server can be tricked into using its public key, which anyone may have, as if it were a shared secret. To sign the token, compute HMAC-SHA256 over `header.payload` with the server's public key as the secret, and base64url-encode the result. The extension doesn't fetch the key or sign for you.

Both helpers keep the payload as it was and build a new header with only `alg` and `typ`, so fields such as `kid` and `jku` are dropped. The new tabs are named `JWT alg:none` and `JWT RS->HS shell`.

## Checks

These are all the warning signs it looks for. The names in code style are fields inside the token.

| Finding | What triggers it | Severity |
|---------|------------------|----------|
| `alg:none` | Header `alg` is `none`, in any mix of upper and lower case. The server may accept the token without checking a signature. | High |
| `jku` / `x5u` header | Either field is present. Each gives a web address for the signing key. A server that doesn't check the address could be pointed at an attacker's key. | High |
| `jwk` / `x5c` header | Either field is present. The token carries its own key material. A server that trusts it could accept a token signed with an attacker's key. | High |
| Token past `exp` | The expiry time has passed, but the token is still in traffic. Test whether the server accepts it. | Medium |
| Sensitive-looking claim | A payload field name, including one in a nested object, contains `password`, `pwd`, `secret`, `ssn`, `credit`, `card`, `api_key`, `apikey`, `private` or `pin`. The payload is encoded, which hides nothing. | Medium |
| `kid` header | The field is present. It names the key to use, so test that lookup for path traversal, SQL injection and command injection. | Low |
| `x5t` header | The field is present. It picks a key by certificate fingerprint, so test whether a different key can be substituted. | Low |
| No `exp` claim | The payload has no expiry time, or it is null. The token may never expire. | Low |
| HMAC algorithm | Header `alg` starts with `HS`, such as HS256. One shared secret signs and checks the token, so a weak secret might be guessed offline. If the server also accepts RS algorithms, test for algorithm confusion. | Information |
| Asymmetric algorithm | Header `alg` starts with `RS` or `ES`. Test for RS→HS confusion, using the server's public key as the HMAC secret. | Information |

## What it can miss or get wrong

- **It never proves a flaw.** It doesn't verify signatures, crack secrets or run active scans.
- **Field names can fool it.** The sensitive-claim check matches parts of words, so `shipping` is flagged because it contains `pin`. It looks only at names, not values.
- **Expiry depends on your computer's clock.** The `nbf` (not before) and `iat` (issued at) times aren't checked.
- **It finds only standard, readable tokens.** That means three parts joined by dots, starting with `eyJ`. Encrypted tokens (JWE) and tokens split across fields are missed.
- **Some algorithms get no note.** `PS256` and `EdDSA`, for example, have no algorithm finding. The other checks still run.
- **The helpers use one token.** They take the first token in the request, or in the first request if you selected several, and replace only its first appearance. They don't read responses.
- **Repeats are merged only when identical.** When Burp compares two issues, matching details count as a duplicate.

Issues contain the full token, which may still work as a login. Take care when sharing a report.

## Working on it

The extension is one file, `jwt_sentinel.py`, with no build step. The tests cover finding tokens and the checks above. They run offline, without Burp:

```bash
python3 -m unittest
```

## Writeup

[The Wristband Says Trust Me: Spotting Bad JWTs in Burp](https://michaelhixon.com/posts/the-wristband-says-trust-me/) tells the longer story and explains how to go from a warning to a test.

## License

[MIT](LICENSE)

More projects: [michaelhixon.com/making](https://michaelhixon.com/making/)
