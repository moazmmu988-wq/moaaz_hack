# -*- coding: utf-8 -*-
"""checks - our own template engine. no nuclei, no wordlist files."""
import core as K
from . import templates as T
import re, urllib.parse

def _is_html(b):
    t = K.txt(b)[:800].lower()
    return "<html" in t or "<!doctype" in t or "<head" in t

def _paths():
    K.head("قوالب الفحص — %d قالب" % T.count())
    K.typeln("running %d path templates ..." % len(T.PATHS))
    c0, _, b0, _ = K.fetch(K.BASE + "/" + K.randstr(12) + ".html", timeout=6)
    bstat = c0 if c0 else 404
    blen = len(b0) if b0 else 0
    seen = set(f["url"] for f in K.FINDINGS)
    n = 0
    for path, oks, sig, sev, name in T.PATHS:
        url = K.BASE + path
        if url in seen: continue
        c, h, b, _ = K.fetch(url, timeout=6)
        if c is None or c not in oks: continue
        body = K.txt(b)
        low = body.lower()
        if c in (401, 403):
            K.say("  /%-30s %s (محمي)" % (path, c))
            K.hit(name + " — الملف موجود بس محمي", "low", url, "HTTP %s" % c, "tpl")
            n += 1
            continue
        if sig:
            if sig.lower() not in low: continue
        else:
            if _is_html(b): continue
            if c == bstat and abs(len(b) - blen) < 25: continue
        K.say("  ✔ %-30s %s" % (path, c))
        K.hit(name, sev, url, "HTTP %s — %d بايت" % (c, len(b)), "tpl")
        seen.add(url); n += 1
    if not n: K.miss("مفيش ملف أو مسار مكشوف")

def _probes():
    K.head("بصمات الردود")
    K.typeln("sending %d payload templates ..." % sum(len(v) for v in T.PAYLOADS.values()))
    seen = set(f["url"] for f in K.FINDINGS)
    n = 0
    for fam, items in T.PAYLOADS.items():
        for k, vals in K.PARAMS.items():
            for full, val in vals[:1]:
                sp = urllib.parse.urlsplit(full)
                if not sp.query: continue
                for pl, sig, sev, name in items:
                    qs = urllib.parse.parse_qs(sp.query)
                    qs[k] = [str(pl)]
                    u = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path,
                                                 urllib.parse.urlencode(qs, doseq=True), ""))
                    if u in seen: continue
                    c, h, b, final = K.fetch(u, timeout=7)
                    if c is None: continue
                    body = K.txt(b)
                    if fam == "redirect":
                        ok = bool(final) and urllib.parse.urlsplit(final).hostname == "example.com"
                    elif fam == "xss":
                        ok = pl in body and ("<" in pl or "\"" in pl)
                    else:
                        ok = bool(sig) and sig.lower() in body.lower()
                    if ok:
                        K.say("  ✔ %s [%s]" % (name, sp.path))
                        K.hit("%s في %s (خانة %s)" % (name, sp.path, k), sev, u,
                              sig or pl, fam)
                        seen.add(u); n += 1
    if not n: K.miss("مفيش بصمة اتطابقت")

def _nuclei():
    K.head("nuclei")
    K.typeln("nuclei -u %s ..." % K.BASE)
    out = K.run_tool(["nuclei", "-u", K.BASE, "-severity", "critical,high,medium",
                      "-silent", "-nc", "-timeout", "8"], timeout=900, maxlines=400)
    n = 0
    for l in out:
        m = re.match(r"\[([^\]]+)\]\s*\[([^\]]*)\]\s*\[([^\]]+)\]\s*(\S+)", l.strip())
        if not m:
            continue
        tid, proto, sev, url = m.groups()
        s2 = sev.lower()
        sev2 = "high" if s2 in ("critical", "high") else ("medium" if s2 == "medium" else "low")
        K.say("  ✔ %s [%s]" % (tid, sev))
        K.hit("nuclei: " + tid, sev2, url, "قالب %s (%s)" % (tid, proto), "tpl")
        n += 1
    if not n:
        K.miss("nuclei ملقاش حاجة")


def run():
    if K.have("nuclei"):
        _nuclei()
    if not K.PARAMS and not K.FORMS:
        K.crawl()
    _probes()
    _paths()
