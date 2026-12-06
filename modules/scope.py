# -*- coding: utf-8 -*-
"""scope - reads the program's allowed scope, saves it, and enforces it."""
import core as K
import os, re, json, urllib.parse

PATH = os.path.join(os.path.expanduser("~"), "moaaz_hack", "scope.json")

SKIP = ("hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com", "synack.com",
        "twitter.com", "x.com", "facebook.com", "linkedin.com", "youtube.com",
        "google.com", "gstatic.com", "cloudflare.com", "w3.org", "schema.org",
        "github.com", "example.com", "gravatar.com", "jsdelivr.net", "cdnjs.com")

DOMRE = re.compile(r"\b((?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.I)

def _ask(p):
    try:
        return input(p).strip()
    except (EOFError, KeyboardInterrupt):
        print("")
        return ""

def load():
    try:
        with open(PATH, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}

def save(d):
    try:
        os.makedirs(os.path.dirname(PATH), exist_ok=True)
        with open(PATH, "w", encoding="utf-8") as f:
            json.dump(d, f, indent=1, ensure_ascii=False)
    except Exception:
        pass

def _section(text):
    """keep only the part of the page that talks about what is in scope."""
    t = re.sub(r"<[^>]+>", " ", text)
    t = re.sub(r"\s+", " ", t)
    low = t.lower()
    start = 0
    for m in ("in scope", "assets in scope", "in-scope", "scope of work", "targets"):
        i = low.find(m)
        if i >= 0:
            start = i
            break
    end = len(t)
    for m in ("out of scope", "out-of-scope", "not in scope", "excluded"):
        j = low.find(m, start + 6)
        if j > start:
            end = j
            break
    seg = t[start:end]
    return seg if len(seg) > 40 else t


def _extract(text):
    t = _section(text)
    out, seen = [], set()
    for m in DOMRE.finditer(t):
        d = m.group(1).lower()
        if d in SKIP or any(d.endswith("." + s) for s in SKIP):
            continue
        if d in seen:
            continue
        seen.add(d)
        out.append(d)
    return out

def read_via_browser(url):
    """read the page the user is already logged into, straight off the screen."""
    from . import browser as B
    if not B.available():
        return ""
    K.say("  بقرا الصفحة من متصفحك ...", K.GREY)
    try:
        return B.read(url, wait=8, scrolls=2)
    except Exception:
        return ""


def fetch_scope(prog):
    url = prog if prog.startswith("http") else "https://" + prog
    c, h, b, _ = K.fetch(url, raw=True, timeout=20)
    if c is None:
        return [], url
    return _extract(K.txt(b)), url

def wizard(default_target=""):
    """ask hunter + program + target, read the scope, enforce it."""
    old = load()
    print("")
    K.say("── SCAN SETUP " + "─" * 46, K.BD)

    dflt = (" [%s]" % old["hunter"]) if old.get("hunter") else ""
    hunter = _ask("  name/handle on the bug bounty site%s: " % dflt) or old.get("hunter", "")
    dflt = (" [%s]" % old["program"]) if old.get("program") else ""
    prog = _ask("  program url or name%s: " % dflt) or old.get("program", "")

    hosts = []
    if prog:
        K.typeln("reading the program scope ...")
        found, page = fetch_scope(prog)
        if found:
            K.say("  %d نطاق ظاهر في الصفحة:" % len(found))
            for d in found[:20]:
                K.say("    " + d)
            if len(found) > 20:
                K.say("    ... و %d كمان" % (len(found) - 20))
            ans = _ask("  أستخدم القائمة دي كاسكوب؟ [Y/n]: ").lower()
            if ans in ("", "y", "yes", "ايوة", "ايوه"):
                hosts = found
        else:
            K.miss("مقدرتش أقرا الاسكوب من الصفحة (ممكن تكون محتاجة تسجيل دخول)")
            text = read_via_browser(page)
            found = _extract(text) if text else []
            if found:
                K.say("  قريتها من الشاشة: %d نطاق" % len(found))
                for d in found[:20]:
                    K.say("    " + d)
                ans = _ask("  أستخدم القائمة دي؟ [Y/n]: ").lower()
                if ans in ("", "y", "yes", "ايوة", "ايوه"):
                    hosts = found
            else:
                K.say("  بفتحلك الصفحة في المتصفح، سجّل دخول وشوف الاسكوب:", K.GREY)
                K.open_url(page)

    if not hosts:
        s = _ask("  اكتب/الصق النطاقات المسموحة (بفاصلة، فاضي = الهدف بس): ")
        hosts = [x.strip() for x in re.split(r"[,\s]+", s) if x.strip()]

    target = default_target or _ask("  الهدف (دومين أو ip:port): ")
    if not target:
        K.miss("مفيش هدف")
        return False

    host = urllib.parse.urlsplit(target if "//" in target else "http://" + target).hostname or target
    if not hosts:
        hosts = [host]

    K.set_target(target)
    K.SCOPE.update(on=True, hosts=hosts, program=prog, hunter=hunter, blocked=0)

    if not K.in_scope(K.BASE):
        K.say("")
        K.say("  ⚠ %s مش جوه الاسكوب المسموح!" % host, K.BD)
        K.say("  الاسكوب: " + ", ".join(hosts[:12]), K.GREY)
        K.say("  الفحص اتوقف. غيّر الهدف أو عدّل الاسكوب.")
        K.SCOPE["on"] = False
        return False

    K.set_identity(hunter)
    save(dict(hunter=hunter, program=prog, hosts=hosts))
    K.say("")
    K.say("  الهدف: %s" % K.BASE, K.BD)
    K.say("  الاسكوب: %d نطاق · هانتر: %s" % (len(hosts), hunter or "-"), K.GREY)
    if hunter:
        K.say("  اسمك داخل في كل request: %s" % K.UA, K.GREY)
    K.say("  افحص بس اللي تملكه أو معاك تصريح بيه.", K.GREY)
    return True

def run():
    wizard()
