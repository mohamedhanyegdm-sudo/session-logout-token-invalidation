# Session token still valid after logout

Notes on a common session management bug: the user clicks "Log out", the browser forgets the token, but the server still accepts it.

I found this while testing a production web application. The program's name and details are withheld under its disclosure rules, so this repo only covers the generic technical issue, how I tested it, and how to fix it. Only test apps you own, local labs, or systems you have written permission to test.

**TL;DR:** logout has to invalidate the session on the server. If a token captured before logout still returns `200` afterwards, whoever holds a copy keeps access. Fix it with server-side revocation and short-lived access tokens.

## Contents

- [What the bug is](#what-the-bug-is)
- [Flow](#flow)
- [Impact](#impact)
- [Severity](#severity)
- [Testing it](#testing-it)
- [The script](#the-script)
- [Fixing it](#fixing-it)
- [References](#references)

## What the bug is

After login the server hands the client a session token: a cookie, or a JWT sent as a bearer token. On logout, the app should make that token useless.

Plenty of apps only delete the token on the client side. The server never records that the session ended, so a copied token keeps working until it expires.

- CWE-613: Insufficient Session Expiration
- OWASP ASVS, Session Management: sessions must be terminated server-side on logout
- OWASP Top 10 (2021): A07 Identification and Authentication Failures

## Flow

![Session token still accepted after logout](docs/1-flow.png)

## Impact

- A token stolen earlier stays usable after the victim logs out, so logging out does not cut an attacker off.
- On shared computers, tokens left in browser storage, proxy history or saved requests can be reused.
- It makes other bugs worse. An XSS that steals a token does more damage when the token never dies.

## Severity

The attacker needs a valid token first, so on its own this is rarely high severity. How bad it gets depends on a few things:

| Factor | Lowers severity | Raises severity |
|---|---|---|
| Token lifetime | Minutes | Days, or no expiry |
| What the token can reach | Limited data | Admin, payments, personal data |
| Other protections | Re-auth or MFA for sensitive actions | None |
| Other bugs | No known way to get a token | XSS or token leakage exists |

Typical rating is Low to Medium (CVSS roughly 3 to 5). Many bug bounty programs rate it Low or Informational, and some list it as out of scope, so read the policy first. If you report it, describe a realistic attack path instead of arguing it is critical.

## Testing it

You need a browser with DevTools, or a proxy such as Burp Suite or OWASP ZAP, and curl.

1. Log in to your test app.
2. Find a request that needs authentication and copy the cookie or `Authorization` header.
3. Check that it works. It should return `200` with your data.
4. Log out with the normal logout button.
5. Replay the same request with the old token.

```bash
curl -i https://your-test-app.local/api/profile \
  -H "Authorization: Bearer <OLD_TOKEN>"
```

`401` or `403` means the token was invalidated. `200` with data means it is still valid after logout.

Also worth checking: does the logout button call the server at all, does a password change kill old tokens, and how long does the token live.

JWTs are a classic cause of this bug. They are stateless, so the server accepts any token with a valid signature and a future expiry unless you add a server-side check.

## The script

`check_logout.py` sends one request with a token you give it and prints the status code. Standard library only, Python 3.

```bash
# local test app
python3 check_logout.py --url http://localhost:3000 --token "<TOKEN>" --path /api/me

# an app you own, not on localhost
python3 check_logout.py --url https://my-app.example --token "<TOKEN>" \
  --path /api/me --i-own-this
```

Run it once before logging out and once after. It refuses non-local hosts unless you pass `--i-own-this`, and it never sends more than one request per run. No scanning, no brute force.

## Fixing it

- **Server-side sessions:** delete or flag the session on logout and check it on every request.
- **JWTs:** keep a denylist of revoked token IDs (`jti`) until they expire, or store a per-user token version and reject older ones.
- **Short access tokens** (5 to 15 minutes) plus refresh tokens you can revoke.
- **Revoke on events:** password change, "log out everywhere", account lock.
- **Cookie flags:** `HttpOnly`, `Secure`, `SameSite`, and clear the cookie on logout. Useful, but not a substitute for invalidating the session on the server.

Minimal logic:

```
on logout:
    revoke(token.jti)          # keep until the token would have expired

on every request:
    if is_revoked(token.jti):
        return 401
```

Add a test that logs in, logs out, replays the old token and expects `401`.

## References

- OWASP Session Management Cheat Sheet
- OWASP ASVS, Session Management chapter
- CWE-613: Insufficient Session Expiration

## License

MIT. See [LICENSE](LICENSE).
