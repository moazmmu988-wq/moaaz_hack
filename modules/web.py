# -*- coding: utf-8 -*-
import core as K
import os, re, urllib.parse, socket, ssl

DIRS = ["admin","login","register","profile","notes","note","search","page","api","api/users",
        "uploads","files","pages","backup","backups","db","config","test","dev","debug","console",
        "dashboard","panel","private","secret","old","tmp","logs","data","includes","vendor",
        "install","setup","phpmyadmin","server-status","actuator","swagger.json","api-docs",".git"]

def _headers():
    K.head("هيدرز الحماية")
    K.typeln("checking security headers ...")
    c, h, b, _ = K.fetch(K.BASE + "/")
    low = {k.lower(): v for k, v in h.items()}
    want = [("X-Frame-Options",), ("Content-Security-Policy",),
            ("X-Content-Type-Options",), ("Strict-Transport-Security",)]
    missing = [w[0] for w in want if w[0].lower() not in low]
    if missing:
        for m in missing: K.say("  ناقص: " + m)
        K.hit("هيدرز حماية ناقصة: " + ", ".join(missing), "low", K.BASE + "/",
              "السيرفر مش بيبعتها", "headers")
    else:
        K.miss("كل الهيدرز موجودة")

def _dirs():
    K.head("المسارات المخفية")
    if K.have("ffuf"):
        wl = "/usr/share/wordlists/dirb/common.txt"
        if not os.path.exists(wl):
            wl = "/tmp/kk_dirs.txt"
            with open(wl, "w") as fh:
                fh.write("\n".join(DIRS) + "\n")
        K.typeln("ffuf -u %s/FUZZ -w %s ..." % (K.BASE, wl))
        out = K.run_tool(["ffuf", "-u", K.BASE + "/FUZZ", "-w", wl,
                          "-mc", "200,204,301,302,401,403", "-s", "-t", "40"], timeout=600)
        n = 0
        for l in out:
            u = l.strip()
            if not u.startswith("http"):
                continue
            path = urllib.parse.urlsplit(u).path
            sev = "high" if re.search(r"\.git|backup|\.sql|\.env|config|db|admin|console|debug|private|secret", path) else "low"
            K.say("  ✔ " + u)
            K.hit("مسار موجود: " + path, sev, u, "ffuf", "paths")
            n += 1
        if not n:
            K.miss("ffuf ملقاش مسارات")
        return
    K.typeln("probing %d paths ..." % len(DIRS))
    c0, _, b0, _ = K.fetch(K.BASE + "/" + K.randstr(14))
    blen = len(b0) if b0 else 0
    hits = []
    for d in DIRS:
        c, h, b, _ = K.fetch(K.BASE + "/" + d)
        if c is None or c == 404: continue
        if c == c0 and abs(len(b) - blen) < 40: continue
        hits.append((d, c))
    for d, c in hits:
        sev = "high" if re.search(r"\.git|backup|\.sql|\.env|config|db|admin|console|debug|private|secret", d) and c == 200 else "low"
        K.say("  /%-16s %s" % (d, c))
        K.hit("مسار موجود: /" + d, sev, K.BASE + "/" + d, "HTTP %s" % c, "paths")
    if not hits: K.miss("مفيش مسارات مخفية")

def _robots():
    K.head("robots.txt")
    K.typeln("checking robots.txt ...")
    c, h, b, _ = K.fetch(K.BASE + "/robots.txt")
    if c == 200 and "user-agent" in K.txt(b).lower():
        K.say(K.txt(b)[:300])
        K.hit("robots.txt موجود", "low", K.BASE + "/robots.txt", K.txt(b)[:100], "paths")
    else:
        K.miss("مفيش robots.txt")

def _crawl():
    K.head("زحف وجمع المداخل")
    K.typeln("crawling pages and collecting links ...")
    seen = K.crawl()
    for u in list(seen)[:20]: K.say("  " + u)
    for f in K.FORMS:
        K.say("  form %s %s → %s" % (f["method"].upper(), f["action_full"],
              ", ".join(n for n, t, v in f["fields"])))
    if not K.FORMS: K.miss("مفيش فورمات")
    K.typeln("guessing url parameters ...")
    for p in list(seen):
        sp = urllib.parse.urlsplit(p)
        if sp.query: continue
        c0, _, b0, _ = K.fetch(p)
        if c0 is None: continue
        blen = len(b0) if b0 else 0
        for name in ("id","q","s","search","name","file","page","path","doc","url","user","uid","view"):
            val = "1" if name in ("id","uid","user") else "zz" + K.randstr(5) + ".txt"
            u = p + "?" + urllib.parse.urlencode({name: val})
            c, h, b, _ = K.fetch(u)
            if c is None: continue
            if c != c0 or abs(len(b) - blen) > 30:
                K.PARAMS.setdefault(name, [])
                if (u, val) not in K.PARAMS[name]:
                    K.PARAMS[name].append((u, val))
                K.say("  بارامتر: %-10s على %s" % (name, sp.path or "/"))

def _methods():
    K.head("أوامر HTTP")
    K.typeln("testing http methods ...")
    for m in ("OPTIONS","TRACE","PUT","DELETE","PATCH"):
        c, h, b, _ = K.fetch(K.BASE + "/", m)
        if c is None:
            K.say("  %-8s blocked" % m); continue
        K.say("  %-8s %s" % (m, c))
        if m in ("PUT","DELETE") and c in (200,201,204):
            K.hit("أمر %s مقبول" % m, "high", K.BASE + "/", "HTTP %s" % c, "methods")
        if m == "TRACE" and c == 200 and "TRACE" in K.txt(b):
            K.hit("TRACE مفعّل", "low", K.BASE + "/", "السيرفر بيرد", "methods")

def _cors():
    K.head("CORS")
    K.typeln("testing cors ...")
    c, h, b, _ = K.fetch(K.BASE + "/", extra={"Origin": "https://evil.example"})
    acao = h.get("Access-Control-Allow-Origin") or h.get("access-control-allow-origin") or ""
    acac = (h.get("Access-Control-Allow-Credentials") or "").lower()
    if acao.strip() in ("*", "https://evil.example"):
        K.hit("CORS مفتوح لأي أصل (%s)" % acao.strip(), "high" if acac == "true" else "medium",
              K.BASE + "/", "الرد بيسمح لأي دومين", "cors")
    else:
        K.miss("CORS مش مفتوح")

def _host():
    K.head("Host Header")
    K.typeln("testing host header ...")
    c, h, b, _ = K.fetch(K.BASE + "/", extra={"Host": "evil.example"})
    if c is not None and "evil.example" in K.txt(b):
        K.hit("Host Header Injection", "medium", K.BASE + "/", "الدومين ظهر في الصفحة", "host")
    else:
        K.miss("مفيش انعكاس")

def _tls():
    K.head("التشفير")
    sp = urllib.parse.urlsplit(K.BASE)
    if sp.scheme != "https":
        K.hit("الموقع على HTTP من غير تشفير", "medium", K.BASE,
              "أي حد على الشبكة يقدر يقرا الترافيك", "tls")
        return
    K.typeln("checking the certificate ...")
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((K.HOST, K.HPORT), timeout=8) as s:
            with ctx.wrap_socket(s, server_hostname=K.HOST) as ss:
                cert = ss.getpeercert()
        K.say("  صالح لحد %s" % cert.get("notAfter"))
    except Exception as e:
        K.hit("شهادة TLS فيها مشكلة", "medium", K.BASE, str(e)[:120], "tls")

def _waf():
    K.head("WAF")
    K.typeln("looking for a waf ...")
    signs = ["cloudflare","akamai","sucuri","incapsula","mod_security","wordfence","blocked","access denied"]
    for pay in ("/?q=%3Cscript%3Ealert(1)%3C/script%3E", "/?q=../../etc/passwd", "/?q=' OR 1=1--"):
        c, h, b, _ = K.fetch(K.BASE + pay)
        if c is None: continue
        t = (K.txt(b) + str(h)).lower()
        for s in signs:
            if s in t:
                K.hit("WAF موجود: " + s, "low", K.BASE, "السيرفر بيرد بصفحة حجب", "waf")
                return
    K.miss("مفيش WAF ظاهر")

def run():
    _headers(); _dirs(); _robots(); _crawl(); _methods(); _cors(); _host(); _tls(); _waf()
