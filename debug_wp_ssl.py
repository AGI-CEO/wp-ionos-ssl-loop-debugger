#!/usr/bin/env python3
"""
WordPress IONOS / Cloudflare SSL & Redirect Loop Debugger (Zero-Dependency)
Checks all 4 canonical URL permutations (http/https x apex/www) + /wp-login.php,
detects Cloudflare Flexible vs HTTPS origin redirect loops, and inspects TLS SANs.

Usage:
  python3 debug_wp_ssl.py example.com
"""
import argparse, json, socket, ssl, urllib.error, urllib.request

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def probe(url: str) -> dict:
    opener = urllib.request.build_opener(NoRedirect)
    req = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "WPSSLDebugger/1.0"})
    try:
        resp = opener.open(req, timeout=10)
        return {
            "url": url,
            "status": resp.status,
            "location": resp.headers.get("Location", ""),
            "server": resp.headers.get("Server", ""),
            "xRedirectBy": resp.headers.get("X-Redirect-By", ""),
            "cfRay": bool(resp.headers.get("CF-RAY")),
        }
    except urllib.error.HTTPError as e:
        return {
            "url": url,
            "status": e.code,
            "location": e.headers.get("Location", ""),
            "server": e.headers.get("Server", ""),
            "xRedirectBy": e.headers.get("X-Redirect-By", ""),
            "cfRay": bool(e.headers.get("CF-RAY")),
        }
    except Exception as e:
        return {"url": url, "status": 0, "error": f"{type(e).__name__}: {e}"}

def inspect_tls(host: str) -> dict:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
                return {"host": host, "valid": True, "notAfter": cert.get("notAfter"), "sans": sans[:10]}
    except Exception as e:
        return {"host": host, "valid": False, "error": f"{type(e).__name__}: {e}"}

def main():
    p = argparse.ArgumentParser(description="Debug WordPress SSL & redirect loops")
    p.add_argument("domain", help="Apex domain without protocol, e.g. example.com")
    args = p.parse_args()
    domain = args.domain.replace("https://", "").replace("http://", "").strip("/").removeprefix("www.")

    urls = [
        f"http://{domain}/",
        f"https://{domain}/",
        f"http://www.{domain}/",
        f"https://www.{domain}/",
        f"https://www.{domain}/wp-login.php",
    ]
    probes = [probe(u) for u in urls]
    warnings = []
    for pr in probes:
        loc = pr.get("location", "")
        if pr.get("status") in (301, 302, 307, 308) and loc.rstrip("/") == pr["url"].rstrip("/"):
            warnings.append(f"SELF_REDIRECT_LOOP on {pr['url']} (likely Cloudflare Flexible SSL fighting HTTPS origin)")
    result = {
        "domain": domain,
        "tlsApex": inspect_tls(domain),
        "tlsWww": inspect_tls(f"www.{domain}"),
        "probes": probes,
        "warnings": warnings,
    }
    print(json.dumps(result, indent=2))

if __name__ == "__main__":
    main()
