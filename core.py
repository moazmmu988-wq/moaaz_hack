# -*- coding: utf-8 -*-
"""core — الأدوات المشتركة لكل الموديولات."""
import sys, os, re, time, random, string, socket, threading, datetime, subprocess, shutil
import urllib.request, urllib.parse, urllib.error, http.cookiejar
from html.parser import HTMLParser

DELAY = float(os.environ.get("KK_DELAY", "0.03"))
TIMEOUT = 8
UA = "Mozilla/5.0 (X11; Linux x86_64) moaaz_hack/2.0"

FINDINGS = []
BASE = ""
HOST = ""
HPORT = 0
PARAMS = {}
FORMS = []
SECN = [0]
LOGLINES = []

SPEEDS = {1: 0.12, 2: 0.035, 3: 0.01}
SPEED = [2]
SCOPE = {"on": False, "hosts": [], "program": "", "hunter": "", "blocked": 0}

JAR = http.cookiejar.CookieJar()
OPENER = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(JAR))

R = G = Y = B = M = C = D = BD = GREY = ""


def typeln(cmd):
    sys.stdout.write("$ ")
    sys.stdout.flush()
    for ch in cmd:
        sys.stdout.write(ch)
        sys.stdout.flush()
        time.sleep(DELAY * random.uniform(0.55, 1.5))
    sys.stdout.write("\n")
    sys.stdout.flush()
    time.sleep(0.25)


def say(msg, col=G, indent=""):
    print(indent + str(msg), flush=True)


def head(title):
    SECN[0] += 1
    print("", flush=True)
    say("┌" + "─" * 60)
    say("│ %d) %s" % (SECN[0], title), BD)
    say("└" + "─" * 60)
    time.sleep(0.3)


def hit(title, sev, url, evidence, cat):
    key = (title, urllib.parse.urlsplit(url).path)
    for f in FINDINGS:
        if (f["title"], urllib.parse.urlsplit(f["url"]).path) == key:
            return
    FINDINGS.append(dict(title=title, sev=sev, url=url, evidence=evidence, cat=cat))
    say("  ✔ " + title)
    if evidence:
        say("    " + str(evidence)[:180].replace("\n", " "), GREY)


def miss(msg):
    say("  ✘ " + msg, GREY)


def ok(msg):
    say("  · " + msg)


def have(t):
    """is an external tool installed?"""
    return shutil.which(t) is not None


def run_tool(cmd, timeout=240, maxlines=300):
    """run an external tool, return its output lines."""
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        out = (p.stdout or "") + "\n" + (p.stderr or "")
    except Exception as e:
        return ["[error] %s: %s" % (type(e).__name__, e)]
    return out.splitlines()[:maxlines]


def set_speed(level):
    level = 3 if level >= 3 else (1 if level <= 1 else 2)
    SPEED[0] = level
    globals()["DELAY"] = SPEEDS[level]
    return level


def set_identity(hunter):
    """put the researcher's bug bounty handle in every request."""
    global UA
    if hunter:
        UA = "moaaz_hack/4.0 (bug-bounty researcher: %s)" % hunter
    return UA


def in_scope(url):
    if not SCOPE["on"]:
        return True
    h = (urllib.parse.urlsplit(url).hostname or "").lower()
    if not h:
        return True
    for s in SCOPE["hosts"]:
        s = s.lower().strip().lstrip("*.")
        if not s:
            continue
        if h == s or h.endswith("." + s):
            return True
    SCOPE["blocked"] += 1
    return False


def reset():
    FINDINGS.clear()
    PARAMS.clear()
    FORMS.clear()
    SECN[0] = 0
    SCOPE["blocked"] = 0


def open_url(url):
    """type the url at the chosen speed, then open it in the browser."""
    typeln(url)
    for cmd in (["termux-open-url", url],
                ["am", "start", "-a", "android.intent.action.VIEW", "-d", url],
                ["xdg-open", url]):
        if not shutil.which(cmd[0]):
            continue
        try:
            if subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              timeout=10).returncode == 0:
                return True
        except Exception:
            continue
    return False


def randstr(n=8):
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def txt(b):
    return b.decode("utf-8", "ignore") if b else ""


def fetch(url, method="GET", data=None, timeout=TIMEOUT, extra=None, raw=False):
    if not raw and not in_scope(url):
        return None, {}, b"", "out-of-scope"
    h = {"User-Agent": UA, "Accept": "*/*"}
    if SCOPE["hunter"]:
        h["X-Researcher"] = SCOPE["hunter"]
    if extra:
        h.update(extra)
    body = None
    if data is not None:
        body = urllib.parse.urlencode(data).encode()
        h["Content-Type"] = "application/x-www-form-urlencoded"
    try:
        r = urllib.request.Request(url, data=body, headers=h, method=method)
        resp = OPENER.open(r, timeout=timeout)
        code, raw, b, final = resp.getcode(), resp.headers, resp.read(), resp.geturl()
    except urllib.error.HTTPError as e:
        code, raw, b, final = e.code, e.headers, e.read(), url
    except Exception as e:
        return None, {}, b"", "%s: %s" % (type(e).__name__, e)
    hd = {}
    for k, v in raw.items():
        hd[k] = (hd[k] + "\n" + v) if k in hd else v
    return code, hd, b, final




class Parser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []
        self.forms = []

    def handle_starttag(self, tag, attrs):
        d = {}
        for k, v in attrs:
            d[k.lower()] = v
        if tag == "a" and d.get("href"):
            self.links.append(d["href"])
        elif tag == "form":
            self.forms.append({"action": d.get("action") or "",
                               "method": (d.get("method") or "get").lower(),
                               "fields": [], "source": ""})
        elif tag in ("input", "textarea", "select") and self.forms and d.get("name"):
            self.forms[-1]["fields"].append(
                (d["name"], (d.get("type") or tag).lower(), d.get("value") or ""))


def submit(form, over):
    data = {}
    for name, typ, val in form["fields"]:
        data[name] = over.get(name, val if val else "test")
    if form["method"] == "post":
        return fetch(form["action_full"], "POST", data)
    u = form["action_full"]
    sep = "&" if urllib.parse.urlsplit(u).query else "?"
    return fetch(u + sep + urllib.parse.urlencode(data))


def crawl(limit=20):
    seen = set()
    queue = [BASE + "/"]
    while queue and len(seen) < limit:
        u = queue.pop(0)
        if u in seen:
            continue
        seen.add(u)
        c, h, b, final = fetch(u)
        if c is None:
            continue
        p = Parser()
        try:
            p.feed(txt(b))
        except Exception:
            pass
        for f in p.forms:
            f["action_full"] = urllib.parse.urljoin(u, f["action"] or u)
            f["source"] = u
            if f["fields"]:
                FORMS.append(f)
        for href in p.links:
            full = urllib.parse.urljoin(u, href)
            sp = urllib.parse.urlsplit(full)
            if sp.hostname and sp.hostname != HOST:
                continue
            qs = urllib.parse.parse_qs(sp.query)
            for k, vals in qs.items():
                PARAMS.setdefault(k, [])
                if (full, vals[0]) not in PARAMS[k]:
                    PARAMS[k].append((full, vals[0]))
            clean = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, "", ""))
            if re.search(r"\.(jpg|jpeg|png|gif|css|js|ico|svg|woff2?|pdf)$", clean, re.I):
                continue
            if clean not in seen:
                queue.append(full if sp.query else clean)
    return seen


def set_target(url):
    global BASE, HOST, HPORT
    if not re.match(r"^https?://", url):
        url = "http://" + url
    BASE = url.rstrip("/")
    sp = urllib.parse.urlsplit(BASE)
    HOST = sp.hostname or ""
    HPORT = sp.port or (443 if sp.scheme == "https" else 80)
    return BASE


CATS = [("ports", "البورتات"), ("headers", "هيدرز الحماية"), ("paths", "المسارات"),
        ("tpl", "قوالب الفحص"), ("sqli", "حقن SQL"), ("xss", "XSS"),
        ("lfi", "قراءة الملفات"), ("idor", "التلاعب في الروابط"), ("cmdinj", "حقن أوامر"),
        ("redirect", "Open Redirect"), ("ssrf", "SSRF"), ("cors", "CORS"), ("csrf", "CSRF"),
        ("nosql", "NoSQL"), ("jwt", "JWT"), ("host", "Host Header"), ("upload", "رفع الملفات"),
        ("auth", "الجلسات والباسوردات"), ("methods", "أوامر HTTP"), ("subs", "تحت الدومينات"),
        ("tls", "التشفير"), ("waf", "WAF")]

SEV_AR = {"high": "عالي", "medium": "متوسط", "low": "منخفض"}


def show_report(target=None, start=None):
    target = target or BASE
    start = start or datetime.datetime.now()
    print("", flush=True)
    say("╔" + "═" * 60, BD)
    say("║              التقرير النهائي", BD)
    say("╚" + "═" * 60, BD)
    say("  الهدف: %s" % target)
    say("  الوقت: %s" % start.strftime("%Y-%m-%d %H:%M"))
    if not FINDINGS:
        say("  مفيش حاجة اتأكدت. ده مش معناه إن الموقع سليم.")
        return None
    hi = sum(1 for f in FINDINGS if f["sev"] == "high")
    me = sum(1 for f in FINDINGS if f["sev"] == "medium")
    lo = sum(1 for f in FINDINGS if f["sev"] == "low")
    say("  النتائج: %d  (عالي %d / متوسط %d / منخفض %d)" % (len(FINDINGS), hi, me, lo))
    n = 0
    for cid, label in CATS:
        grp = [f for f in FINDINGS if f["cat"] == cid]
        if not grp:
            continue
        n += 1
        print("", flush=True)
        say("  ── %d. %s ──" % (n, label), BD)
        for f in grp:
            say("     [%s] %s" % (SEV_AR.get(f["sev"], f["sev"]), f["title"]))
            say("        %s" % f["url"], GREY)
            if f["evidence"]:
                say("        %s" % str(f["evidence"])[:160], GREY)
    path = write_html(target, start)
    if path:
        say("", D)
        say("  تقرير HTML: " + path, BD)
    return path


def write_html(target, start):
    import html as H
    cats = [c for c in CATS if any(f["cat"] == c[0] for f in FINDINGS)]
    rows = []
    for cid, label in cats:
        grp = [f for f in FINDINGS if f["cat"] == cid]
        rows.append('<section><h2>%s <span class="n">%d</span></h2>' % (H.escape(label), len(grp)))
        for f in grp:
            rows.append('<div class="f %s"><div class="t">%s</div>' % (f["sev"], H.escape(f["title"])))
            rows.append('<div class="u">%s</div>' % H.escape(f["url"]))
            if f["evidence"]:
                rows.append('<div class="e">%s</div>' % H.escape(str(f["evidence"])))
            rows.append('</div>')
        rows.append('</section>')
    hi = sum(1 for f in FINDINGS if f["sev"] == "high")
    me = sum(1 for f in FINDINGS if f["sev"] == "medium")
    lo = sum(1 for f in FINDINGS if f["sev"] == "low")
    body = """<!DOCTYPE html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>تقرير فحص %s</title>
<style>
:root{color-scheme:dark}
body{margin:0;padding:18px;background:#0d1117;color:#e6edf3;
 font-family:system-ui,-apple-system,"Segoe UI",Tahoma,sans-serif;line-height:1.7}
h1{font-size:22px;margin:0 0 4px}
.meta{color:#8b949e;font-size:13px;margin-bottom:16px}
.cards{display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 22px}
.card{flex:1;min-width:96px;background:#161b22;border:1px solid #30363d;border-radius:10px;padding:10px 12px;text-align:center}
.card b{display:block;font-size:24px}
.card span{font-size:12px;color:#8b949e}
.h b{color:#f85149}.m b{color:#d29922}.l b{color:#58a6ff}
h2{font-size:16px;margin:22px 0 8px;padding-bottom:6px;border-bottom:1px solid #30363d}
h2 .n{color:#8b949e;font-size:13px;font-weight:400}
.f{background:#161b22;border:1px solid #30363d;border-right:4px solid #30363d;
 border-radius:8px;padding:10px 12px;margin:8px 0}
.f.high{border-right-color:#f85149}.f.medium{border-right-color:#d29922}.f.low{border-right-color:#58a6ff}
.t{font-weight:600;margin-bottom:4px}
.u{font-family:ui-monospace,monospace;font-size:12px;color:#7ee787;word-break:break-all;direction:ltr;text-align:left}
.e{font-size:13px;color:#8b949e;margin-top:6px}
footer{margin-top:28px;color:#6e7681;font-size:12px;text-align:center}
</style></head><body>
<h1>تقرير فحص</h1>
<div class="meta"><span dir="ltr">%s</span><br>%s &nbsp;·&nbsp; %d ثانية%s</div>
<div class="cards">
<div class="card h"><b>%d</b><span>عالي</span></div>
<div class="card m"><b>%d</b><span>متوسط</span></div>
<div class="card l"><b>%d</b><span>منخفض</span></div>
<div class="card"><b>%d</b><span>الإجمالي</span></div>
</div>
%s
<footer>اتعملت على سايت مملوك لصاحبه · moaaz_hack</footer>
</body></html>""" % (H.escape(target), H.escape(target),
                     start.strftime("%Y-%m-%d %H:%M"),
                     max(1, int((datetime.datetime.now() - start).total_seconds())),
                     ("<br>" + SCOPE["program"] + (" · " + SCOPE["hunter"] if SCOPE["hunter"] else ""))
                     if SCOPE["program"] else "",
                     hi, me, lo, len(FINDINGS), "\n".join(rows))
    home = os.path.expanduser("~")
    for cand in ("/sdcard/Download/moaaz_report.html",
                 os.path.join(home, "moaaz_hack", "moaaz_report.html"),
                 os.path.join(os.getcwd(), "moaaz_report.html"),
                 "/tmp/moaaz_report.html"):
        try:
            with open(cand, "w", encoding="utf-8") as fh:
                fh.write(body)
            return cand
        except Exception:
            continue
    return None
