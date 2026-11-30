#!/usr/bin/env python3
"""
Check whether a session token still works after logout.

ONLY use on apps you own, a local lab (OWASP Juice Shop, DVWA), or
systems you have written permission to test.

Usage (Juice Shop, running locally on port 3000):
  1. Log in through the browser. Copy the token (DevTools > Application >
     Local Storage > "token", or the "token" cookie).
  2. python3 check_logout.py --url http://localhost:3000 --token "<TOKEN>"
     -> expect HTTP 200 (token works while logged in)
  3. Click "Logout" in the browser.
  4. Run the exact same command again.
     -> HTTP 401/403 = token invalidated (good)
     -> HTTP 200     = token still valid after logout (the flaw)
"""
import argparse
import sys
import urllib.error
import urllib.request
from urllib.parse import urlparse

LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1"}


def main():
    p = argparse.ArgumentParser(description="Replay a token against a protected endpoint.")
    p.add_argument("--url", required=True, help="Base URL, e.g. http://localhost:3000")
    p.add_argument("--token", required=True, help="Session token / JWT copied before logout")
    p.add_argument("--path", default="/rest/user/authentication-details",
                   help="An endpoint that requires login (default works on Juice Shop)")
    p.add_argument("--i-own-this", action="store_true",
                   help="Required for any non-local host: confirms you are authorized to test it")
    a = p.parse_args()

    host = urlparse(a.url).hostname
    if host not in LOCAL_HOSTS and not a.i_own_this:
        sys.exit("Refusing: host is not local. Add --i-own-this only if you own it or have written permission.")

    req = urllib.request.Request(a.url.rstrip("/") + a.path,
                                 headers={"Authorization": "Bearer " + a.token})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            code = r.status
    except urllib.error.HTTPError as e:
        code = e.code
    except urllib.error.URLError as e:
        sys.exit(f"Connection failed: {e.reason}")

    print(f"HTTP {code}")
    if code == 200:
        print("Token accepted. If you already logged out, the session was NOT invalidated server-side.")
    elif code in (401, 403):
        print("Token rejected. Good if you already logged out.")
    else:
        print("Unexpected status. Check --path and the token.")


if __name__ == "__main__":
    main()
