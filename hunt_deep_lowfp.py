# hunt_deep_lowfp.py
# Assumption: sorona.xyz is in-scope on Bugcrowd - verify the program page before running.
import argparse, json, re, socket, ssl, time, hashlib
import urllib.request, urllib.error, urllib.parse
from pathlib import Path

INTERESTING_PATHS = ["/.well-known/security.txt", "/openapi.json", "/swagger.json", "/api/openapi.json", "/api/docs", "/.env", "/.git/config"]
SECRET_RULES = [
    (r'AKIA[0-9A-Z]{16}', "AWS access key id"),
    (r'ghp_[A-Za-z0-9_]{30,255}', "GitHub token"),
    (r'-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----', "private key block"),
]
ZERO_ADDR = "0x" + "0" * 40

def fetch(url, extra_headers=None, timeout=6, limit=800_000, method="GET", data=None):
    headers = {"User-Agent": "LowFP-Recon/3.0 (authorized Bugcrowd testing)", "Accept": "*/*"}
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, headers=headers, method=method, data=data)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl.create_default_context()) as r:
            return r.status, dict(r.headers), r.read(limit).decode("utf-8", "ignore")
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

def crt_subs(domain, debug):
    subs = {domain, f"www.{domain}"}
    for attempt in (1, 2):
        s, _, b = fetch(f"https://crt.sh/?q=%25.{domain}&output=json", timeout=20, limit=3_000_000)
        debug.append(f"crt.sh attempt {attempt}: status={s} bytes={len(b)}")
        if s == 200 and b:
            try:
                for row in json.loads(b):
                    for name in row.get("name_value", "").splitlines():
                        n = name.strip().lower().lstrip("*.").strip(".")
                        if n.endswith(domain):
                            subs.add(n)
                if len(subs) > 2:
                    break
            except Exception as e:
                debug.append(f"crt.sh parse failed: {e}")
        time.sleep(1)
    debug.append(f"Subdomains from CT + apex/www: {len(subs)}")
    return subs

def wayback_urls(domain, debug):
    q = urllib.parse.quote(domain)
    url = f"https://web.archive.org/cdx/search/cdx?url={q}/*&output=json&fl=original&filter=statuscode:200&collapse=urlkey&limit=5000"
    s, _, b = fetch(url, timeout=25, limit=3_000_000)
    debug.append(f"Wayback CDX: status={s} bytes={len(b)}")
    urls = []
    if s == 200:
        try:
            rows = json.loads(b)
            urls = [r[0] for r in rows[1:] if r and r[0].startswith("http")]
        except Exception as e:
            debug.append(f"Wayback parse failed: {e}")
    debug.append(f"Wayback historic URLs: {len(urls)}")
    return urls

def extract_js_urls(body, base):
    found = []
    for m in re.findall(r"(?:src|href)\s*=\s*[\"']([^\"']+)[\"']", body, re.I):
        if m.split("?")[0].lower().endswith(".js"):
            found.append(urllib.parse.urljoin(base, m))
    for m in re.findall(r"[\"'](/[^\"'\s<>]+\.js[^\"'\s<>]*)[\"']", body):
        found.append(urllib.parse.urljoin(base, m))
    return list(dict.fromkeys(found))

def extract_endpoints(js):
    eps = set()
    eps.update(re.findall(r"[\"'`][^\"'`\s<>]{0,30}(/api/[^\"'`\s<>]{0,120})[\"'`]", js))
    eps.update(re.findall(r"https?://[A-Za-z0-9._\-]+(/api/[^\"'`\s<>]{0,120})", js))
    eps.update(re.findall(r"[\"'`][^\"'`\s<>]{0,30}(/v[0-9]+/[^\"'`\s<>]{0,120})[\"'`]", js))
    clean = set()
    for e in eps:
        e = e.split("${")[0].rstrip("`\"'")
        if len(e) > 2:
            clean.add(e)
    return clean

def main():
    p = argparse.ArgumentParser()
    p.add_argument("domain")
    p.add_argument("--i-have-authorization", action="store_true", required=True, help="Confirm target is in-scope on Bugcrowd")
    p.add_argument("--max-hosts", type=int, default=20)
    p.add_argument("--test-graphql", action="store_true", help="Only if program allows: minimal introspection check")
    args = p.parse_args()

    domain = args.domain.strip().lower().lstrip(".")
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise SystemExit("Invalid domain")

    debug, findings, info, live = [], [], [], []
    counters = {"hosts_resolved": 0, "hosts_live": 0, "js_attempted": 0, "js_fetched": 0, "js_bytes": 0, "endpoints_found": 0}

    subs = crt_subs(domain, debug)
    hist_urls = wayback_urls(domain, debug)

    hist_api, hist_js_by_host, hist_graphql = set(), {}, set()
    for u in hist_urls:
        parsed = urllib.parse.urlparse(u)
        if parsed.path.startswith("/api/"):
            hist_api.add(parsed.path.split("?")[0])
        if "graphql" in u.lower():
            hist_graphql.add(u.split("?")[0])
        if parsed.path.lower().endswith(".js"):
            hist_js_by_host.setdefault(parsed.netloc, set()).add(u.split("?")[0])

    ordered = [h for h in (domain, f"www.{domain}", f"api.{domain}", f"app.{domain}") if h in subs]
    ordered += sorted(subs - set(ordered))

    for host in ordered[:args.max_hosts]:
        try:
            ip = socket.gethostbyname(host)
        except Exception:
            continue
        counters["hosts_resolved"] += 1
        base = f"https://{host}"
        status, headers, body = fetch(base + "/", timeout=5)
        time.sleep(0.25)
        if not status:
            continue
        counters["hosts_live"] += 1
        home_hash = h12(body)
        title_m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        title = re.sub(r"\s+", " ", title_m.group(1)).strip()[:120] if title_m else ""
        live.append({"host": host, "ip": ip, "status": status, "title": title, "server": headers.get("Server", "")})

        # robots.txt / sitemap.xml - info only
        s, hd, bd = fetch(base + "/robots.txt", timeout=5, limit=200_000)
        if s == 200 and "html" not in hd.get("Content-Type", "").lower() and h12(bd) != home_hash:
            for path in re.findall(r"(?im)^\s*Disallow:\s*(/\S*)", bd)[:50]:
                info.append(f"robots disallow {host}{path} (info only, test only if in-scope)")
        s, hd, bd = fetch(base + "/sitemap.xml", timeout=5, limit=500_000)
        if s == 200 and "<loc>" in bd:
            locs = re.findall(r"<loc>([^<]+)</loc>", bd)
            info.append(f"sitemap {host}: {len(locs)} URLs (first: {locs[0] if locs else ''})")

        # Exposed paths with SPA-fallback guard (body hash != homepage)
        for path in INTERESTING_PATHS:
            s, hd, bd = fetch(base + path, timeout=4)
            time.sleep(0.2)
            if s != 200 or not bd or h12(bd) == home_hash:
                continue
            ctype = hd.get("Content-Type", "").lower()
            if path in ("/.env", "/.git/config", "/.well-known/security.txt") and "html" in ctype:
                continue
            if path.endswith(".json"):
                try:
                    parsed = json.loads(bd)
                except Exception:
                    continue
                if isinstance(parsed, dict) and any(k in parsed for k in ("openapi", "swagger", "paths")):
                    findings.append(f"[medium] openapi-spec {host}{path} paths={len(parsed.get('paths', {}))} - verify manually")
                continue
            findings.append(f"[medium] exposed-path-candidate {host}{path} CT={ctype} len={len(bd)} - verify manually, check not SPA")

        # JS mining - increased size limit, absolute + template-literal endpoints
        js_urls = extract_js_urls(body, base)
        js_urls += sorted(hist_js_by_host.get(host, []))[:5]
        contracts = set()
        for js_url in list(dict.fromkeys(js_urls))[:12]:
            counters["js_attempted"] += 1
            js_s, _, js = fetch(js_url, timeout=6, limit=2_000_000)
            time.sleep(0.25)
            if js_s != 200 or not js or h12(js) == home_hash:
                continue
            if js.lstrip().lower().startswith("<!doctype") or js.lstrip().lower().startswith("<html"):
                debug.append(f"JS returned HTML (possible Cloudflare/SPA block): {js_url}")
                continue
            counters["js_fetched"] += 1
            counters["js_bytes"] += len(js)
            eps = extract_endpoints(js)
            counters["endpoints_found"] += len(eps)
            for ep in sorted(eps)[:60]:
                findings.append(f"[low] js-api-endpoint {host}{ep} - map in Burp, test authz only with your own accounts")
            for g in sorted(set(re.findall(r"[\"'`]([^\"'`\s<>]*graphql[^\"'`\s<>]*)[\"'`]", js, re.I)))[:10]:
                findings.append(f"[low] graphql-candidate {host}: {g} - introspection alone usually informational")
            contracts.update(m.group(0) for m in re.finditer(r"\b0x[a-fA-F0-9]{40}\b", js) if m.group(0).lower() != ZERO_ADDR)
            for pat, label in SECRET_RULES:
                for m in re.finditer(pat, js):
                    ctx = js[max(0, m.start() - 80):m.end() + 40].lower()
                    if any(w in ctx for w in ("example", "placeholder", "your_", "xxxx", "todo")):
                        continue
                    findings.append(f"[medium] possible-secret {label} in {js_url}: {m.group(0)[:6]}*** - verify manually")
        if contracts:
            info.append(f"{host}: {len(contracts)} EVM address strings in JS (info only, not a bug)")

        for gurl in [u for u in hist_graphql if urllib.parse.urlparse(u).netloc == host][:3]:
            if args.test_graphql:
                payload = json.dumps({"query": "{__schema{queryType{name}}}"}).encode()
                gs, _, gb = fetch(gurl, {"Content-Type": "application/json"}, method="POST", data=payload, timeout=5)
                time.sleep(0.3)
                if gs == 200 and "__schema" in gb:
                    findings.append(f"[medium] graphql-introspection-enabled {gurl} - confirm sensitive fields exposed without auth")
            else:
                info.append(f"GraphQL candidate (not tested): {gurl}")

        if host in (domain, f"www.{domain}"):
            _, cors_h, _ = fetch(base + "/", {"Origin": "https://evil.example"}, timeout=5)
            if cors_h.get("Access-Control-Allow-Origin") == "https://evil.example" and cors_h.get("Access-Control-Allow-Credentials") == "true":
                findings.append(f"[medium] cors-reflection-with-credentials {host} - verify impact manually with your own test account")

    findings = list(dict.fromkeys(findings))
    out = Path("bounty_deep")
    out.mkdir(exist_ok=True)
    lines = [
        f"# Report: {domain}", "",
        f"Live hosts checked: {len(live)}",
        f"Candidates: {len(findings)} (verify manually, not confirmed bugs)", "",
        "## Diagnostics (coverage proof)", *[f"- {d}" for d in debug],
        *[f"- {k}: {v}" for k, v in counters.items()], "",
        "## Live hosts", *[f"- {x['status']} https://{x['host']} {x['title']}" for x in live], "",
        "## Candidates", *[f"- {x}" for x in findings], "",
        "## Info only", *[f"- {x}" for x in info[:200]], "",
        "## Historic /api paths (Wayback, passive)", *[f"- {x}" for x in sorted(hist_api)[:150]], "",
        "## Manual gate",
        "Replay in Burp twice. For IDOR, use only Account A/B that you own. Screenshot PoC before submitting.",
    ]
    (out / "report.md").write_text("\n".join(lines))
    (out / "candidates.json").write_text(json.dumps({"live": live, "findings": findings, "diagnostics": counters}, indent=2))
    print(f"Wrote {out}/report.md live={len(live)} candidates={len(findings)} js_fetched={counters['js_fetched']} endpoints={counters['endpoints_found']}")

if __name__ == "__main__":
    main()
