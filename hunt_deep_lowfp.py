# hunt_deep_lowfp.py
# Assumption: sorona.xyz is in-scope on Bugcrowd. Verify the program page before running.
import argparse, json, re, socket, ssl, time, hashlib
import urllib.request, urllib.error, urllib.parse
from pathlib import Path

INTERESTING_PATHS = ["/.well-known/security.txt", "/openapi.json", "/swagger.json", "/api/openapi.json", "/.env", "/.git/config"]
SECRET_RULES = [
    (r'AKIA[0-9A-Z]{16}', "AWS access key id"),
    (r'ghp_[A-Za-z0-9_]{30,255}', "GitHub token"),
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', "private key block"),
]

def fetch(url, extra_headers=None, timeout=6):
    headers = {"User-Agent": "LowFP-Recon/2.0 (authorized Bugcrowd testing)"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            return r.status, dict(r.headers), r.read(300_000).decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        try:
            body = e.read(50_000).decode("utf-8", "ignore")
        except Exception:
            body = ""
        return e.code, dict(e.headers or {}), body
    except Exception:
        return None, {}, ""

def h12(text):
    return hashlib.sha256(text.encode("utf-8", "ignore")).hexdigest()[:12]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("domain")
    p.add_argument("--i-have-authorization", action="store_true", required=True, help="Confirm target is in-scope on Bugcrowd")
    p.add_argument("--max-hosts", type=int, default=20)
    args = p.parse_args()

    domain = args.domain.strip().lower().lstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise SystemExit("Invalid domain")

    subs = {domain, f"www.{domain}"}
    status, _, ct_body = fetch(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=15)
    if status == 200:
        try:
            for row in json.loads(ct_body):
                for name in row.get("name_value", "").splitlines():
                    clean = name.strip().lower().lstrip("*.").strip(".")
                    if clean.endswith(domain):
                        subs.add(clean)
        except Exception:
            pass

    findings, live = [], []
    for host in sorted(subs)[:args.max_hosts]:
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            continue
        status, headers, body = fetch(f"https://{host}/", timeout=5)
        time.sleep(0.3)
        if not status:
            continue
        home_hash = h12(body)
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else ""
        live.append({"host": host, "ip": ip, "status": status, "title": title, "server": headers.get("Server", "")})

        for path in INTERESTING_PATHS:
            s, hd, bd = fetch(f"https://{host}{path}", timeout=4)
            time.sleep(0.25)
            if s != 200 or not bd or h12(bd) == home_hash:
                continue
            ctype = hd.get("Content-Type", "").lower()
            if path in ("/.env", "/.git/config") and "html" in ctype:
                continue
            if path.endswith(".json"):
                try:
                    parsed = json.loads(bd)
                except Exception:
                    continue
                if not any(k in parsed for k in ("openapi", "swagger", "paths")):
                    continue
                findings.append(f"[medium] openapi-spec {host}{path} paths={len(parsed.get('paths', {}))} - verify manually")
            else:
                findings.append(f"[medium] exposed-path {host}{path} CT={ctype} - verify manually, not SPA fallback")

        js_urls = []
        for src in re.findall(r'src=["\']([^"\']+\.js[^"\']*)["\']', body)[:10]:
            js_urls.append(urllib.parse.urljoin(f"https://{host}/", src))
        for js_url in list(dict.fromkeys(js_urls))[:5]:
            js_s, _, js = fetch(js_url, timeout=5)
            time.sleep(0.3)
            if js_s != 200 or not js:
                continue
            for ep in sorted(set(re.findall(r'["\'](/api/[^"\'\s<>]{0,120})["\']', js)))[:20]:
                findings.append(f"[low] js-api-endpoint {host}{ep} - test authz with your own test accounts")
            for pat, label in SECRET_RULES:
                for m in re.finditer(pat, js):
                    ctx = js[max(0, m.start() - 80):m.end() + 40].lower()
                    if any(w in ctx for w in ("example", "placeholder", "your_", "xxxx", "todo")):
                        continue
                    findings.append(f"[medium] possible-secret {label} in {js_url}: {m.group(0)[:6]}*** - verify manually")

        if host in (domain, f"www.{domain}"):
            _, cors_headers, _ = fetch(f"https://{host}/", {"Origin": "https://evil.example"}, timeout=5)
            if cors_headers.get("Access-Control-Allow-Origin") == "https://evil.example" and cors_headers.get("Access-Control-Allow-Credentials") == "true":
                findings.append(f"[medium] cors-reflection-with-credentials {host} - verify impact manually")

    out = Path("bounty_deep")
    out.mkdir(exist_ok=True)
    lines = [
        f"# Report: {domain}", "",
        f"Live hosts checked: {len(live)}",
        f"Candidates: {len(findings)} (verify manually, not confirmed bugs)", "",
        "## Live hosts",
        *[f"- {x['status']} https://{x['host']} {x['title']}" for x in live], "",
        "## Candidates",
        *[f"- {x}" for x in findings], "",
        "## Manual gate",
        "Replay in Burp twice. For IDOR, use only Account A/B that you own. Screenshot PoC before submitting.",
    ]
    (out / "report.md").write_text("\n".join(lines))
    (out / "candidates.json").write_text(json.dumps({"live": live, "findings": findings}, indent=2))
    print(f"Wrote {out}/report.md live={len(live)} candidates={len(findings)}")

if __name__ == "__main__":
    main()
