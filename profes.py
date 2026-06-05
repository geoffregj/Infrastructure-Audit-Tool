"""
Infrastructure Audit Tool  v4.0
─────────────────────────────────────────────────────────────────────────────
Modules
  1. DNS resolution
  2. ASN / Geolocation
  3. HTTP header analysis  (GET baseline)
  4. HTTP method probing   (OPTIONS + TRACE)
  5. TLS certificate thumbprint analysis
  6. TTL variance tracking
  7. Port scan + banner grabbing  (mirage-immune)
  8. Detection Flags engine       (observe, never guess)

Key design principle (v4):
  The tool NEVER issues a binary "Exposed vs Protected" verdict.
  It collects discrete, verifiable observations and reports them as
  Detection Flags.  Ambiguous signals (low TTL variance, consistent
  headers, standard ASN) are reported as NEUTRAL observations, not as
  evidence of exposure.  Only *positive* detections drive flags.

  This prevents "hallucinations" such as:
    - Misreading Google's gws / ESF as an exposed single-origin server
    - Treating TTL-optimised Anycast PoPs as a single static host
    - Averaging inconsistent mirage responses into a wrong verdict

Usage:  python p.py <domain>
"""

import re
import platform
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


# ─────────────────────────────────────────────────────────────────────────────
# KNOWN INFRASTRUCTURE SIGNATURES
#
# These are *positive* identifications: when a server header, ASN, cert issuer,
# or banner matches an entry here, we know *exactly* what infrastructure we are
# looking at and can report it precisely instead of guessing.
# ─────────────────────────────────────────────────────────────────────────────

# Server header value  →  (operator,  infrastructure_type,  cdn_flag)
_KNOWN_SERVER_SIGNATURES = {
    # ── Google ────────────────────────────────────────────────────────────────
    "gws":          ("Google",          "Google Web Server (Anycast front-end)",    True),
    "esf":          ("Google",          "Google ESF (Edge Serving Framework)",      True),
    "sffe":         ("Google",          "Google SFFE (serving infra)",              True),
    "gse":          ("Google",          "Google App Engine",                        True),
    "guws":         ("Google",          "Google Unified Web Server",                True),
    # ── Amazon / AWS ──────────────────────────────────────────────────────────
    "awselb":       ("Amazon",          "AWS Elastic Load Balancer",                True),
    "amazons3":     ("Amazon",          "Amazon S3 (object storage CDN)",           True),
    "cloudfront":   ("Amazon",          "AWS CloudFront CDN",                       True),
    # ── Cloudflare ────────────────────────────────────────────────────────────
    "cloudflare":   ("Cloudflare",      "Cloudflare Reverse Proxy / CDN",           True),
    # ── Akamai ────────────────────────────────────────────────────────────────
    "akamaighost":  ("Akamai",          "Akamai Edge CDN",                          True),
    "ats":          ("Akamai",          "Apache Traffic Server (Akamai)",           True),
    # ── Fastly ────────────────────────────────────────────────────────────────
    "fastly":       ("Fastly",          "Fastly CDN Edge",                          True),
    # ── Varnish / generic cache ───────────────────────────────────────────────
    "varnish":      ("Varnish",         "Varnish Cache (reverse proxy)",            True),
    # ── Imperva / Incapsula ───────────────────────────────────────────────────
    "incapsula":    ("Imperva",         "Imperva/Incapsula WAF/CDN",                True),
    # ── Microsoft ─────────────────────────────────────────────────────────────
    "microsoft-iis":("Microsoft",       "Microsoft IIS (direct Windows server)",    False),
    # ── Common direct-origin servers ─────────────────────────────────────────
    "apache":       ("Apache",          "Apache httpd (likely direct origin)",      False),
    "nginx":        ("nginx",           "nginx (likely direct origin)",             False),
    "lighttpd":     ("lighttpd",        "lighttpd (direct origin)",                 False),
    "openresty":    ("OpenResty",       "OpenResty / nginx+Lua",                    False),
    "caddy":        ("Caddy",           "Caddy Server (direct origin)",             False),
    "litespeed":    ("LiteSpeed",       "LiteSpeed Web Server",                     False),
}

# ASN org keywords  →  (operator, cdn_flag)
_KNOWN_ASN_SIGNATURES = {
    "google":       ("Google LLC",        True),
    "cloudflare":   ("Cloudflare Inc",    True),
    "amazon":       ("Amazon / AWS",      True),
    "fastly":       ("Fastly",            True),
    "akamai":       ("Akamai",            True),
    "incapsula":    ("Imperva/Incapsula", True),
    "imperva":      ("Imperva",           True),
    "zenlayer":     ("Zenlayer",          True),
    "microsoft":    ("Microsoft Azure",   True),
    "cdn77":        ("CDN77",             True),
    "stackpath":    ("StackPath CDN",     True),
    "sucuri":       ("Sucuri",            True),
}

# TLS cert issuer keywords  →  (operator, cdn_flag)
_KNOWN_TLS_ISSUERS = {
    "cloudflare":               ("Cloudflare",       True),
    "cloudflare inc":           ("Cloudflare",       True),
    "incapsula":                ("Imperva/Incapsula",True),
    "imperva":                  ("Imperva",          True),
    "sucuri":                   ("Sucuri",           True),
    "fastly":                   ("Fastly",           True),
    "akamai":                   ("Akamai",           True),
    "amazon":                   ("AWS/CloudFront",   True),
    "zscaler":                  ("Zscaler",          True),
    "google trust services":    ("Google",           True),
    "gts":                      ("Google",           True),
}


def _match_server_sig(server_header):
    """
    Returns (operator, description, is_cdn) if the Server header matches a
    known signature, otherwise (None, None, None).
    Matching is case-insensitive and checks whether the key appears anywhere
    in the header value (handles 'gws', 'Apache/2.4.51', etc.)
    """
    if not server_header or server_header == "None":
        return None, None, None
    low = server_header.lower()
    for key, (op, desc, cdn) in _KNOWN_SERVER_SIGNATURES.items():
        if key in low:
            return op, desc, cdn
    return None, None, None


def _match_asn_sig(org_str, isp_str):
    combined = (str(org_str or "") + " " + str(isp_str or "")).lower()
    for key, (op, cdn) in _KNOWN_ASN_SIGNATURES.items():
        if key in combined:
            return op, cdn
    return None, False


def _match_tls_sig(issuer_org, issuer_cn):
    combined = (str(issuer_org or "") + " " + str(issuer_cn or "")).lower()
    for key, (op, cdn) in _KNOWN_TLS_ISSUERS.items():
        if key in combined:
            return op, cdn
    return None, False


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 1 – DNS
# ─────────────────────────────────────────────────────────────────────────────

def get_dns_records(domain):
    print(f"[*] Resolving DNS A records for: {domain}")
    try:
        info = socket.getaddrinfo(domain, 80, proto=socket.IPPROTO_TCP)
        return list(set(item[4][0] for item in info))
    except Exception as e:
        print(f"[-] DNS resolution failed: {e}")
        return []


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 2 – ASN / GEOLOCATION
# ─────────────────────────────────────────────────────────────────────────────

def check_ip_asn(ip):
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if r.status_code == 200:
            d = r.json()
            if d.get("status") == "success":
                return {"isp": d.get("isp"), "org": d.get("org"), "as": d.get("as")}
    except Exception as e:
        print(f"[-] ASN lookup failed for {ip}: {e}")
    return None


def get_ip_geolocation(ip):
    try:
        r = requests.get(
            f"http://ip-api.com/json/{ip}?fields=status,country,countryCode", timeout=3)
        if r.status_code == 200:
            d = r.json()
            if d.get("status") == "success":
                return f"{d.get('country')} ({d.get('countryCode')})"
    except Exception:
        pass
    return "Unknown Location"


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 3 – HTTP HEADER ANALYSIS  (GET baseline)
# ─────────────────────────────────────────────────────────────────────────────

_LEAK_HEADERS = [
    "x-proxy-cache", "x-cache", "via", "x-varnish",
    "x-forwarded-for", "x-real-ip", "x-origin-server",
    "x-backend-server", "x-cache-hits", "x-served-by",
]

_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AssetAudit/4.0"


def check_http_headers(domain):
    """
    Returns: (server_header, status_code, leak_headers_found, all_headers,
               backport_mitigated, definite_cdn_headers)
    definite_cdn_headers: list of headers that *prove* CDN presence
                          regardless of Server value
    """
    url = f"https://{domain}" if not domain.startswith(("http://", "https://")) else domain
    print(f"[*] HTTP GET: {url}")

    server_header      = "None"
    status_code        = None
    leak_hdrs_found    = {}
    all_headers        = {}
    backport_mitigated = False
    definite_cdn_hdrs  = []

    try:
        resp = requests.get(url, headers={"User-Agent": _UA},
                            timeout=6, allow_redirects=True, verify=False)
        all_headers   = dict(resp.headers)
        server_header = resp.headers.get("Server", "None") or "None"
        status_code   = resp.status_code
        print(f"    [+] Server: '{server_header}'  Status: {status_code}")

        # These headers *prove* CDN/proxy presence – no ambiguity possible
        if "cf-ray"              in resp.headers:
            definite_cdn_hdrs.append(("CF-Ray",            "Cloudflare"))
        if "x-amz-cf-id"         in resp.headers:
            definite_cdn_hdrs.append(("X-Amz-Cf-Id",       "AWS CloudFront"))
        if "x-fastly-request-id" in resp.headers:
            definite_cdn_hdrs.append(("X-Fastly-Request-Id","Fastly"))
        if "x-sucuri-id"         in resp.headers:
            definite_cdn_hdrs.append(("X-Sucuri-Id",        "Sucuri"))
        if "x-cdn"               in resp.headers:
            definite_cdn_hdrs.append(("X-CDN",              resp.headers["x-cdn"]))

        for lh in _LEAK_HEADERS:
            if lh in resp.headers:
                leak_hdrs_found[lh] = resp.headers[lh]
                print(f"    [~] Routing header → {lh}: {resp.headers[lh][:80]}")

        for os_sig in ["ubuntu", "debian", "centos", "redhat", "rhel"]:
            if os_sig in server_header.lower():
                backport_mitigated = True
                print(f"    [i] OS backporting signature: {os_sig.capitalize()}")

    except Exception as e:
        print(f"    [-] GET failed: {e}")

    return (server_header, status_code, leak_hdrs_found,
            all_headers, backport_mitigated, definite_cdn_hdrs)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 4 – HTTP METHOD PROBING  (OPTIONS + TRACE)
# ─────────────────────────────────────────────────────────────────────────────

def probe_http_methods(domain):
    """
    Returns dict: options_server, trace_server, via_headers,
                  allow_header, method_divergence, raw_findings
    """
    url = f"https://{domain}" if not domain.startswith(("http://", "https://")) else domain
    print(f"[*] HTTP method probing (OPTIONS / TRACE): {url}")

    result = {
        "options_server":    None,
        "trace_server":      None,
        "via_headers":       [],
        "allow_header":      None,
        "method_divergence": False,
        "raw_findings":      [],
    }

    # ── OPTIONS ──────────────────────────────────────────────────────────────
    try:
        r = requests.options(url, headers={"User-Agent": _UA},
                             timeout=6, verify=False, allow_redirects=False)
        opt_srv = r.headers.get("Server", "None") or "None"
        result["options_server"] = opt_srv
        result["allow_header"]   = (r.headers.get("Allow") or
                                    r.headers.get("Access-Control-Allow-Methods"))
        print(f"    [OPTIONS] {r.status_code}  Server='{opt_srv}'")
        if result["allow_header"]:
            print(f"    [OPTIONS] Allow: {result['allow_header']}")
        if "via" in r.headers:
            v = r.headers["via"]
            result["via_headers"].append(f"OPTIONS Via: {v}")
            print(f"    [OPTIONS] Via: {v}")
        for lh in _LEAK_HEADERS:
            if lh in r.headers:
                result["raw_findings"].append(f"OPTIONS leaks '{lh}': {r.headers[lh][:60]}")
    except Exception as e:
        print(f"    [-] OPTIONS failed: {e}")

    # ── TRACE ─────────────────────────────────────────────────────────────────
    try:
        r = requests.request("TRACE", url, headers={"User-Agent": _UA},
                             timeout=6, verify=False, allow_redirects=False)
        trace_srv = r.headers.get("Server", "None") or "None"
        result["trace_server"] = trace_srv
        print(f"    [TRACE]   {r.status_code}  Server='{trace_srv}'")
        if "via" in r.headers:
            v = r.headers["via"]
            result["via_headers"].append(f"TRACE Via: {v}")
            print(f"    [TRACE] Via: {v}")
        if r.status_code == 200:
            result["raw_findings"].append("TRACE method ALLOWED – Cross-Site Tracing (XST) risk")
    except Exception as e:
        print(f"    [-] TRACE failed: {e}")

    # ── Divergence ────────────────────────────────────────────────────────────
    opt   = result["options_server"]
    trace = result["trace_server"]
    if opt and trace and opt != "None" and trace != "None" and opt != trace:
        result["method_divergence"] = True
        result["raw_findings"].append(
            f"Server header divergence: OPTIONS='{opt}' vs TRACE='{trace}'")
        print(f"    [!] Server header DIVERGENCE – proxy edge likely")

    return result


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 5 – TLS CERTIFICATE ANALYSIS
# ─────────────────────────────────────────────────────────────────────────────

def analyze_tls_certificate(domain, port=443, timeout=5):
    """
    Returns dict: issuer_org, issuer_cn, subject_cn, san_list,
                  not_after, identified_operator, is_cdn_cert,
                  is_domain_match, wildcard_count, findings
    """
    result = {
        "issuer_org":          None,
        "issuer_cn":           None,
        "subject_cn":          None,
        "san_list":            [],
        "not_after":           None,
        "identified_operator": None,
        "is_cdn_cert":         False,
        "is_domain_match":     False,
        "wildcard_count":      0,
        "findings":            [],
    }
    print(f"[*] TLS certificate: {domain}:{port}")
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode    = ssl.CERT_NONE
    try:
        with socket.create_connection((domain, port), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=domain) as tls:
                cert = tls.getpeercert()
                subj = dict(x[0] for x in cert.get("subject", []))
                iss  = dict(x[0] for x in cert.get("issuer",  []))
                result["subject_cn"] = subj.get("commonName")
                result["issuer_org"] = iss.get("organizationName", "")
                result["issuer_cn"]  = iss.get("commonName", "")
                result["san_list"]   = [
                    v for (t, v) in cert.get("subjectAltName", []) if t == "DNS"
                ]
                fmt = "%b %d %H:%M:%S %Y %Z"
                if cert.get("notAfter"):
                    result["not_after"] = datetime.strptime(
                        cert["notAfter"], fmt).replace(tzinfo=timezone.utc)

                print(f"    [+] Subject CN : {result['subject_cn']}")
                print(f"    [+] Issuer Org : {result['issuer_org']}")
                print(f"    [+] Issuer CN  : {result['issuer_cn']}")
                if result["san_list"]:
                    preview = ", ".join(result["san_list"][:4])
                    extra   = (f" … (+{len(result['san_list'])-4} more)"
                               if len(result["san_list"]) > 4 else "")
                    print(f"    [+] SANs       : {preview}{extra}")
                if result["not_after"]:
                    days = (result["not_after"] - datetime.now(timezone.utc)).days
                    print(f"    [+] Expires    : "
                          f"{result['not_after'].strftime('%Y-%m-%d')} ({days}d)")

                # Identify issuer
                op, is_cdn = _match_tls_sig(result["issuer_org"], result["issuer_cn"])
                if op:
                    result["identified_operator"] = op
                    result["is_cdn_cert"]          = is_cdn
                    result["findings"].append(
                        f"Cert issued by identified operator: {op} (CDN={is_cdn})")
                    print(f"    [+] Identified issuer: {op}")

                # Domain match
                clean = domain.lstrip("*.")
                for san in result["san_list"]:
                    if san.lstrip("*.") == clean or clean.endswith("." + san.lstrip("*.")):
                        result["is_domain_match"] = True
                        break
                if result["subject_cn"] and result["subject_cn"].lstrip("*.") == clean:
                    result["is_domain_match"] = True

                # Wildcard count
                result["wildcard_count"] = sum(
                    1 for s in result["san_list"] if s.startswith("*.")
                )
                if result["wildcard_count"] > 3:
                    result["findings"].append(
                        f"{result['wildcard_count']} wildcard SANs – shared CDN certificate pattern")

    except ssl.SSLError as e:
        print(f"    [-] TLS error: {e}")
        result["findings"].append(f"TLS error: {e}")
    except Exception as e:
        print(f"    [-] TLS connection failed: {e}")
        result["findings"].append(f"Connection failed: {e}")
    return result


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 6 – TTL VARIANCE
# ─────────────────────────────────────────────────────────────────────────────

def _ping_ttl(ip, count=3):
    if platform.system().lower() == "windows":
        cmd = ["ping", "-n", str(count), ip]
    else:
        cmd = ["ping", "-c", str(count), "-W", "2", ip]
    try:
        out = subprocess.check_output(cmd, stderr=subprocess.DEVNULL,
                                      timeout=10).decode("utf-8", errors="replace")
    except Exception:
        return None
    matches = re.findall(r"[Tt][Tt][Ll][=\s](\d+)", out)
    if not matches:
        return None
    ttls = sorted(int(m) for m in matches)
    return ttls[len(ttls) // 2]


def _origin_ttl_class(t):
    for start in (64, 128, 255):
        if t <= start:
            return start
    return 255


def analyze_ttl_variance(ips):
    """
    Reports TTL observations without drawing exposure conclusions.
    Low variance alone is NOT treated as evidence of single-origin –
    Google and other hyperscalers optimise their Anycast to appear stable.

    Returns: ttl_map, variance_score, origin_classes, is_high_variance, findings
    """
    print(f"[*] TTL variance ({len(ips)} IP(s))...")
    ttl_map = {}
    for ip in ips:
        ttl = _ping_ttl(ip)
        if ttl is not None:
            ttl_map[ip] = ttl
            print(f"    [{ip}]  TTL={ttl}  (origin class: {_origin_ttl_class(ttl)})")
        else:
            print(f"    [{ip}]  ICMP filtered / unreachable")

    findings        = []
    is_high_variance = False
    variance_score  = 0
    origin_classes  = set()

    if len(ttl_map) >= 2:
        vals           = list(ttl_map.values())
        variance_score = max(vals) - min(vals)
        origin_classes = set(_origin_ttl_class(t) for t in vals)

        if variance_score > 20 or len(origin_classes) > 1:
            is_high_variance = True
            findings.append(
                f"High TTL variance ({variance_score}) / multiple OS classes "
                f"{origin_classes} – consistent with Anycast / CDN multi-PoP")
        elif variance_score > 5:
            findings.append(
                f"Moderate TTL variance ({variance_score}) – "
                "possibly load-balanced cluster (inconclusive alone)")
        else:
            # Low variance is *not* evidence of direct exposure.
            # Hyperscalers (Google, Cloudflare) frequently show stable TTLs.
            findings.append(
                f"Low TTL variance ({variance_score}) – "
                "stable routing observed.  NOTE: this is NEUTRAL; "
                "hyperscale CDNs also show stable TTLs.")
    elif len(ttl_map) == 1:
        findings.append("Single IP responded to ICMP – variance inconclusive")
    else:
        findings.append("No ICMP responses – TTL analysis unavailable")

    return {
        "ttl_map":         ttl_map,
        "variance_score":  variance_score,
        "origin_classes":  origin_classes,
        "is_high_variance": is_high_variance,
        "findings":        findings,
    }


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 7 – PORT SCAN + BANNER GRABBING
# ─────────────────────────────────────────────────────────────────────────────

_PROBES = {
    80:    b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    443:   b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    8080:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    8443:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    8888:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    9000:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    9090:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    9200:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    10000: b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    7001:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    4848:  b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n",
    6379:  b"PING\r\n",
    27017: (
        b"\x41\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xdd\x07\x00\x00"
        b"\x00\x00\x00\x00\x00\x13\x00\x00\x00\x01ismaster\x00"
        b"\x00\x00\x00\x00\x00\x00\xf0\x3f\x00"
    ),
}

_PASSIVE_PORTS = {
    21, 22, 23, 25, 53, 110, 135, 139, 143, 445,
    1433, 1521, 2082, 2083, 2222, 3000, 3306, 3389, 5432, 5900,
}

_ADMIN_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 135: "MS-RPC", 139: "NetBIOS",
    143: "IMAP", 443: "HTTPS", 445: "SMB", 1433: "MSSQL",
    1521: "Oracle DB", 2082: "cPanel (HTTP)", 2083: "cPanel (HTTPS)",
    2222: "Alt-SSH", 3000: "Dev/Grafana", 3306: "MySQL",
    3389: "RDP", 4848: "GlassFish", 5432: "PostgreSQL",
    5900: "VNC", 6379: "Redis", 7001: "WebLogic",
    8080: "HTTP-Alt/Tomcat", 8443: "HTTPS-Alt",
    8888: "Jupyter", 9000: "PHP-FPM/SonarQube",
    9090: "Cockpit/Prometheus", 9200: "Elasticsearch",
    10000: "Webmin", 27017: "MongoDB",
}


def grab_banner(ip, port, ct=2.0, bt=2.0, maxb=256):
    res = {"status": "closed", "banner": None}
    sock = None
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(ct)
        sock.connect((ip, port))
        sock.settimeout(bt)
        if port in _PASSIVE_PORTS:
            data = sock.recv(maxb)
        else:
            sock.sendall(_PROBES.get(port, b"GET / HTTP/1.0\r\nHost: probe\r\n\r\n"))
            data = sock.recv(maxb)
        if data:
            res["status"] = "open"
            res["banner"] = data.decode("utf-8", errors="replace").strip()[:120]
        else:
            res["status"] = "mirage"
    except socket.timeout:
        res["status"] = "mirage" if sock else "closed"
    except (ConnectionRefusedError, OSError):
        res["status"] = "closed"
    finally:
        if sock:
            try: sock.close()
            except Exception: pass
    return res


def scan_ports(ip, max_workers=50):
    def probe(port):
        r = grab_banner(ip, port)
        return port, _ADMIN_PORTS[port], r
    entries = []
    with ThreadPoolExecutor(max_workers=max_workers) as ex:
        for future in as_completed({ex.submit(probe, p): p for p in _ADMIN_PORTS}):
            port, label, r = future.result()
            if r["status"] in ("open", "mirage"):
                entries.append({
                    "port":   port,
                    "label":  label,
                    "banner": r["banner"],
                    "mirage": r["status"] == "mirage",
                })
    entries.sort(key=lambda x: x["port"])
    return entries


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 8 – DETECTION FLAGS ENGINE
#
# Core design: every flag is a POSITIVE DETECTION of something that was
# actually observed.  We never set a flag because a signal was *absent*.
#
# Flag categories:
#   CDN_PRESENCE   – at least one layer of CDN/proxy definitively detected
#   ORIGIN_SIGNATURE – the origin server software was positively identified
#   MIRAGE_RESPONSE  – middlebox absorption of TCP connections observed
#   ROUTING          – Anycast or load-balanced routing detected
#   CERT_IDENTITY    – TLS cert ties infrastructure to a known operator
#   LEAK             – proxy forwarding / cache headers observed
#   PORT_EXPOSURE    – high-risk admin ports confirmed reachable
#   SECURITY_RISK    – TRACE allowed, XST, backport caveat, etc.
# ─────────────────────────────────────────────────────────────────────────────

class Flag:
    """A single detection flag."""
    __slots__ = ("category", "status", "label", "detail")

    # status values
    DETECTED  = "DETECTED"
    ACTIVE    = "ACTIVE"
    OBSERVED  = "OBSERVED"
    CONFIRMED = "CONFIRMED"
    WARNING   = "WARNING"
    NEUTRAL   = "NEUTRAL"

    def __init__(self, category, status, label, detail=""):
        self.category = category
        self.status   = status
        self.label    = label
        self.detail   = detail

    def __repr__(self):
        return f"Flag({self.category}, {self.status}, {self.label})"


def build_detection_flags(
    domain,
    asn_list,
    server_header,
    definite_cdn_hdrs,
    leak_hdrs,
    all_hdrs,
    method_res,
    tls_res,
    ttl_res,
    port_scan,       # {ip: [entries]}
):
    """
    Assembles all Detection Flags from collected observations.
    Returns list[Flag].
    """
    flags = []

    # ── CDN / Proxy presence ─────────────────────────────────────────────────

    # 1. Definitive CDN headers (CF-Ray, X-Amz-Cf-Id, etc.)
    for hdr_name, provider in definite_cdn_hdrs:
        flags.append(Flag(
            "CDN_PRESENCE", Flag.CONFIRMED,
            f"CDN Presence: {provider}",
            f"Response header '{hdr_name}' is exclusively issued by {provider}",
        ))

    # 2. ASN-level identification
    for info in asn_list:
        if not info:
            continue
        op, is_cdn = _match_asn_sig(info.get("org"), info.get("isp"))
        if op and is_cdn:
            flags.append(Flag(
                "CDN_PRESENCE", Flag.DETECTED,
                f"CDN ASN: {op}",
                f"IP routes through {op} network  "
                f"(AS={info.get('as')}  Org={info.get('org')})",
            ))

    # 3. TLS certificate issuer
    if tls_res.get("is_cdn_cert") and tls_res.get("identified_operator"):
        op = tls_res["identified_operator"]
        flags.append(Flag(
            "CERT_IDENTITY", Flag.CONFIRMED,
            f"TLS Cert Issuer: {op}",
            f"Certificate issued by {op}  "
            f"(Issuer Org='{tls_res.get('issuer_org')}'  "
            f"CN='{tls_res.get('issuer_cn')}')",
        ))
    elif tls_res.get("identified_operator"):
        # Identified but not a CDN cert (e.g. Google Trust Services for a real Google property)
        op = tls_res["identified_operator"]
        flags.append(Flag(
            "CERT_IDENTITY", Flag.OBSERVED,
            f"TLS Cert Issuer: {op}",
            f"Certificate issued by {op} – consistent with direct {op} infrastructure",
        ))

    # 4. TLS cert wildcard SAN count
    if tls_res.get("wildcard_count", 0) > 3:
        flags.append(Flag(
            "CERT_IDENTITY", Flag.OBSERVED,
            "Shared CDN Certificate Pattern",
            f"{tls_res['wildcard_count']} wildcard SANs on one certificate – "
            "typical of CDN shared-cert issuance",
        ))

    # ── Origin server signature ───────────────────────────────────────────────

    # 5. Server header – looked up in known-signatures table
    op, desc, is_cdn = _match_server_sig(server_header)
    if op:
        status = Flag.DETECTED if is_cdn else Flag.OBSERVED
        flags.append(Flag(
            "ORIGIN_SIGNATURE", status,
            f"Origin Signature: {op}",
            f"Server header '{server_header}' identified as: {desc}",
        ))
    elif server_header and server_header != "None":
        # Unknown server header – report as-is without inferring exposure
        flags.append(Flag(
            "ORIGIN_SIGNATURE", Flag.OBSERVED,
            "Origin Signature: Unknown",
            f"Server header '{server_header}' does not match any known signature",
        ))

    # 6. Method divergence – different Server values per HTTP method
    if method_res.get("method_divergence"):
        opt   = method_res.get("options_server", "?")
        trace = method_res.get("trace_server", "?")
        flags.append(Flag(
            "ORIGIN_SIGNATURE", Flag.DETECTED,
            "Server Header Divergence",
            f"Different Server headers per HTTP method: "
            f"OPTIONS='{opt}'  TRACE='{trace}' – proxy edge failing to normalise",
        ))

    # ── Mirage response ───────────────────────────────────────────────────────

    # 7. TCP mirages from port scan
    total_mirages = sum(
        1 for entries in port_scan.values()
        for e in entries if e.get("mirage")
    )
    if total_mirages > 0:
        level = Flag.ACTIVE if total_mirages > 5 else Flag.OBSERVED
        flags.append(Flag(
            "MIRAGE_RESPONSE", level,
            f"Mirage Response: {'High' if total_mirages > 5 else 'Low'} "
            f"({total_mirages} port(s))",
            f"{total_mirages} TCP port(s) accepted connection but sent no banner – "
            "middlebox absorbing connections before they reach origin",
        ))

    # ── Routing ───────────────────────────────────────────────────────────────

    # 8. Via headers (forwarding path)
    if method_res.get("via_headers"):
        flags.append(Flag(
            "ROUTING", Flag.OBSERVED,
            "Via Forwarding Headers",
            "Via: " + "; ".join(method_res["via_headers"][:3]),
        ))

    # 9. Anycast / high TTL variance (only flag when positively detected)
    if ttl_res.get("is_high_variance"):
        flags.append(Flag(
            "ROUTING", Flag.DETECTED,
            "Anycast / Multi-PoP Routing",
            f"TTL variance={ttl_res['variance_score']}  "
            f"Origin TTL classes: {ttl_res.get('origin_classes')} – "
            "consistent with CDN Anycast routing",
        ))

    # ── Proxy-leak / cache headers ────────────────────────────────────────────

    HIGH_LEAK = {"x-proxy-cache", "x-cache", "via", "x-varnish", "x-served-by"}
    for hdr, val in leak_hdrs.items():
        level = Flag.OBSERVED if hdr in HIGH_LEAK else Flag.NEUTRAL
        flags.append(Flag(
            "LEAK", level,
            f"Routing/Cache Header: {hdr}",
            f"{hdr}: {val[:80]}",
        ))

    # ── Port exposure ─────────────────────────────────────────────────────────

    HIGH_RISK = {23, 3389, 5900, 6379, 9200, 27017, 7001, 4848}
    for ip, entries in port_scan.items():
        for e in entries:
            if not e.get("mirage"):
                level = Flag.WARNING if e["port"] in HIGH_RISK else Flag.OBSERVED
                banner_detail = (f"  Banner: {e['banner'].splitlines()[0][:60]}"
                                 if e["banner"] else "")
                flags.append(Flag(
                    "PORT_EXPOSURE", level,
                    f"Port Open: {e['port']}/tcp ({e['label']})",
                    f"{ip}:{e['port']} confirmed open{banner_detail}",
                ))

    # ── Security risks ────────────────────────────────────────────────────────

    for finding in method_res.get("raw_findings", []):
        if "TRACE method ALLOWED" in finding:
            flags.append(Flag(
                "SECURITY_RISK", Flag.WARNING,
                "TRACE Method Allowed (XST Risk)",
                "HTTP TRACE is enabled – Cross-Site Tracing attack surface present",
            ))

    return flags


def _derive_conclusion(flags):
    """
    Derives a plain-language conclusion from the flag set.
    Uses only POSITIVE detections – never absence-of-signal reasoning.
    """
    cdn_flags  = [f for f in flags if f.category == "CDN_PRESENCE"
                                   and f.status in (Flag.DETECTED, Flag.CONFIRMED)]
    cert_flags = [f for f in flags if f.category == "CERT_IDENTITY"
                                   and f.status == Flag.CONFIRMED]
    origin_sig = [f for f in flags if f.category == "ORIGIN_SIGNATURE"]
    mirage_f   = [f for f in flags if f.category == "MIRAGE_RESPONSE"
                                   and f.status == Flag.ACTIVE]
    routing_f  = [f for f in flags if f.category == "ROUTING"
                                   and f.status == Flag.DETECTED]

    parts = []

    # CDN / proxy layers
    if cdn_flags or cert_flags:
        operators = []
        for f in cdn_flags + cert_flags:
            # Extract operator name after the colon
            _, _, op = f.label.partition(": ")
            if op and op not in operators:
                operators.append(op)
        op_str = " / ".join(operators) if operators else "a known CDN or proxy layer"
        parts.append(
            f"Infrastructure is confirmed to be fronted by {op_str}."
        )

    # Origin server identity
    if origin_sig:
        known = [f for f in origin_sig if "Unknown" not in f.label]
        if known:
            _, _, op = known[0].label.partition(": ")
            parts.append(f"Origin server signature identified as {op}.")

    # Routing
    if routing_f:
        parts.append(
            "Anycast or multi-PoP routing detected, consistent with "
            "hyperscale CDN infrastructure."
        )
    elif mirage_f:
        parts.append(
            "Active middlebox absorption of connections observed, "
            "indicating distributed edge infrastructure."
        )

    # Default when nothing positive was detected
    if not parts:
        parts.append(
            "No CDN, proxy, or known-infrastructure signatures were "
            "positively detected.  This does not confirm direct exposure – "
            "absence of evidence is not evidence of absence."
        )

    return " ".join(parts)


# ─────────────────────────────────────────────────────────────────────────────
# SECTION 9 – AUDIT RUNNER
# ─────────────────────────────────────────────────────────────────────────────

W = 68

def run_audit(domain):
    print("═" * W)
    print(f"  INFRASTRUCTURE AUDIT v4  ·  {domain}")
    print("═" * W)

    # 1 · DNS
    ips = get_dns_records(domain)
    if not ips:
        print("[-] Aborting: could not resolve domain.")
        return
    print(f"[+] Resolved {len(ips)} IP(s): {', '.join(ips)}")
    print("─" * W)

    # 2 · ASN / Geo
    print("[*] ASN & Geolocation...")
    asn_list = []
    for ip in ips:
        info = check_ip_asn(ip)
        loc  = get_ip_geolocation(ip)
        asn_list.append(info)
        if info:
            print(f"    [{ip}]  {info.get('as','')}  |  "
                  f"{info.get('org','')}  |  {loc}")
        else:
            print(f"    [{ip}]  (no ASN data)  |  {loc}")
    print("─" * W)

    # 3 · HTTP GET
    srv_hdr, status_code, leak_hdrs, all_hdrs, backport_ok, def_cdn_hdrs = \
        check_http_headers(domain)
    print("─" * W)

    # 4 · HTTP method probing
    method_res = probe_http_methods(domain)
    print("─" * W)

    # 5 · TLS certificate
    tls_res = analyze_tls_certificate(domain)
    print("─" * W)

    # 6 · TTL variance
    ttl_res = analyze_ttl_variance(ips)
    print("─" * W)

    # 7 · Port scan
    print("[*] Port scan with banner grabbing...")
    HIGH_RISK  = {23, 3389, 5900, 6379, 9200, 27017, 7001, 4848}
    all_open   = {}
    all_mirage = {}

    for ip in ips:
        print(f"    [→] {ip}")
        results   = scan_ports(ip)
        real_open = [r for r in results if not r.get("mirage")]
        mirages   = [r for r in results if r.get("mirage")]
        all_open[ip]   = real_open
        all_mirage[ip] = mirages

        if real_open:
            for e in real_open:
                risk = " [HIGH RISK]" if e["port"] in HIGH_RISK else ""
                print(f"        [OPEN] {e['port']:>5}/tcp  {e['label']}{risk}")
                if e["banner"]:
                    print(f"               ↳ {e['banner'].splitlines()[0][:68]}")
        else:
            print("        [✔] No monitored ports confirmed open")

        if mirages:
            print(f"        [~] Mirages ({len(mirages)}): " +
                  ", ".join(str(e["port"]) for e in mirages[:10]))

    print("─" * W)

    # 8 · Build detection flags
    flags = build_detection_flags(
        domain, asn_list, srv_hdr, def_cdn_hdrs, leak_hdrs, all_hdrs,
        method_res, tls_res, ttl_res, all_open,
    )

    # ── Print Detection Flags ─────────────────────────────────────────────────
    print("\n[!] DETECTION FLAGS")
    print()

    # Group by category for clean output
    CATEGORY_ORDER = [
        "CDN_PRESENCE", "CERT_IDENTITY", "ORIGIN_SIGNATURE",
        "ROUTING", "MIRAGE_RESPONSE", "LEAK",
        "PORT_EXPOSURE", "SECURITY_RISK",
    ]
    CATEGORY_LABELS = {
        "CDN_PRESENCE":     "CDN / Proxy Presence",
        "CERT_IDENTITY":    "TLS Certificate Identity",
        "ORIGIN_SIGNATURE": "Origin Server Signature",
        "ROUTING":          "Routing Behaviour",
        "MIRAGE_RESPONSE":  "Mirage Response",
        "LEAK":             "Routing / Cache Headers",
        "PORT_EXPOSURE":    "Port Exposure",
        "SECURITY_RISK":    "Security Risks",
    }

    # Status → symbol
    STATUS_SYM = {
        Flag.CONFIRMED: "✔",
        Flag.DETECTED:  "!",
        Flag.ACTIVE:    "!",
        Flag.OBSERVED:  "~",
        Flag.WARNING:   "⚠",
        Flag.NEUTRAL:   "·",
    }

    any_flags = False
    for cat in CATEGORY_ORDER:
        cat_flags = [f for f in flags if f.category == cat]
        if not cat_flags:
            continue
        any_flags = True
        print(f"  ┌─ {CATEGORY_LABELS[cat]}")
        for f in cat_flags:
            sym = STATUS_SYM.get(f.status, "·")
            print(f"  │  [{sym}] {f.label}")
            if f.detail:
                # Wrap detail at ~62 chars
                words  = f.detail.split()
                line   = "  │       "
                for w in words:
                    if len(line) + len(w) + 1 > 72:
                        print(line)
                        line = "  │       " + w
                    else:
                        line = (line + " " + w) if line.strip() else "  │       " + w
                if line.strip():
                    print(line)
        print("  │")

    if not any_flags:
        print("  No positive detections recorded.")
        print()

    # ── TTL Observations (always shown, never used to imply exposure) ─────────
    print("  ┌─ TTL Observations (informational)")
    for obs in ttl_res.get("findings", []):
        print(f"  │  [·] {obs[:72]}")
    print("  │")

    # ── Conclusion ────────────────────────────────────────────────────────────
    conclusion = _derive_conclusion(flags)
    print("  ┌─ Conclusion")
    words  = conclusion.split()
    line   = "  │  "
    for w in words:
        if len(line) + len(w) + 1 > 72:
            print(line)
            line = "  │  " + w
        else:
            line = (line + " " + w) if line.strip() else "  │  " + w
    if line.strip():
        print(line)
    print()

    # ── Backporting caveat ────────────────────────────────────────────────────
    if backport_ok and srv_hdr != "None":
        print(f"  [i] OS backporting note: Server header '{srv_hdr}' may show an")
        print(f"      older version string but the OS receives backported security patches.")
        print()

    # ── Technical findings passthrough ────────────────────────────────────────
    extras = (tls_res.get("findings", []) +
              method_res.get("raw_findings", []))
    if extras:
        print("  ┌─ Additional Technical Findings")
        for f in extras:
            print(f"  │  [i] {f[:70]}")
        print()

    print("═" * W)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python p.py <domain>")
        sys.exit(1)

    target = (sys.argv[1]
              .replace("http://", "")
              .replace("https://", "")
              .split("/")[0])
    run_audit(target)
