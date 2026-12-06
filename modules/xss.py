# -*- coding: utf-8 -*-
import core as K
import re, urllib.parse

def _reflected(forms):
    K.head("XSS منعكس")
    K.typeln("sending xss payloads ...")
    mark = "kx" + K.randstr(6); pay = "<" + mark + ">"
    n = 0
    for f in forms:
        for name, typ, val in f["fields"]:
            if typ in ("submit","button","file","checkbox","radio"): continue
            c, h, b, _ = K.submit(f, {name: pay})
            if c is not None and pay in K.txt(b):
                K.say("  ✔ انعكس في %s [%s]" % (f["source"], name))
                K.hit("XSS منعكس في %s (خانة %s)" % (urllib.parse.urlsplit(f["source"]).path, name),
                      "high", f["action_full"], "الـ payload رجع زي ما هو", "xss")
                n += 1
    for k, vals in K.PARAMS.items():
        for full, v in vals[:2]:
            sp = urllib.parse.urlsplit(full)
            qs = urllib.parse.parse_qs(sp.query); qs[k] = [pay]
            u = urllib.parse.urlunsplit((sp.scheme, sp.netloc, sp.path, urllib.parse.urlencode(qs, doseq=True), ""))
            c, h, b, _ = K.fetch(u)
            if c is not None and pay in K.txt(b):
                K.say("  ✔ انعكس في %s [%s]" % (sp.path, k))
                K.hit("XSS منعكس في %s (خانة %s)" % (sp.path, k), "high", u, "رجع زي ما هو", "xss")
                n += 1
    if not n: K.miss("مفيش انعكاس")
    return n

def _dalfox():
    url = None
    for k, vals in K.PARAMS.items():
        if vals:
            url = vals[0][0]
            break
    if not url:
        return
    K.head("dalfox")
    K.typeln("dalfox url %s ..." % url)
    out = K.run_tool(["dalfox", "url", url, "--silence", "--no-spinner",
                      "--timeout", "10"], timeout=420, maxlines=200)
    for l in out:
        if "POC" in l or "Vulnerable" in l or "[V]" in l:
            K.hit("dalfox: XSS مؤكد", "high", url, l.strip()[:150], "xss")
            return
    K.miss("dalfox ملقاش")


def _csrf(forms):
    K.head("CSRF")
    K.typeln("looking for csrf tokens in forms ...")
    n = 0
    for f in forms:
        if f["method"].lower() != "post": continue
        names = [x for x, t, v in f["fields"]]
        if not any("csrf" in x.lower() or "token" in x.lower() for x in names):
            K.say("  فورم من غير توكن: %s" % f["action_full"])
            K.hit("فورم POST من غير توكن CSRF", "medium", f["action_full"],
                  "مفيش خانة توكن في الفورم", "csrf")
            n += 1
    if not n: K.miss("مفيش فورمات ناقصة توكن")

def run():
    forms = K.FORMS or (K.crawl() and K.FORMS)
    _reflected(forms)
    if K.have("dalfox"):
        _dalfox()
    _csrf(forms)
