# -*- coding: utf-8 -*-
import core as K
import re, base64, socket

CREDS = [("admin","admin"),("admin","password"),("admin","admin123"),("admin","123456"),
         ("admin","admin1234"),("root","root"),("root","toor"),("test","test"),
         ("user","user"),("guest","guest"),("administrator","administrator")]

UN = {"u","user","username","usr","uname","login","email","name","account"}
PW = {"pw","pwd","pass","password","passwd","p","secret"}

def _creds(forms):
    K.head("باسوردات افتراضية")
    K.typeln("trying default passwords ...")
    n = 0
    for f in forms:
        names = [x for x, t, v in f["fields"]]
        un = [x for x in names if x.lower() in UN or re.search(r"user|email|login|name", x, re.I)]
        pw = [x for x in names if x.lower() in PW or re.search(r"pass|pwd", x, re.I)]
        if not un or not pw: continue
        if re.search(r"register|signup|sign-up|create", f["action_full"], re.I): continue
        c0, h0, b0, _ = K.submit(f, {})
        base = K.txt(b0)
        for u_, p_ in CREDS:
            c, h, b, _ = K.submit(f, {un[0]: u_, pw[0]: p_})
            if c is None: continue
            t = K.txt(b)
            win = False
            if re.search(r"logout|dashboard|welcome|signed in", t, re.I) and not re.search(r"logout|dashboard|welcome", base, re.I):
                win = True
            if c in (301,302) and c0 not in (301,302):
                win = True
            if win:
                K.say("  ✔ دخول بـ %s / %s" % (u_, p_))
                K.hit("باسورد افتراضي شغال: %s / %s" % (u_, p_), "high", f["action_full"],
                      "الصفحة بقت صفحة داخل", "auth")
                n += 1; break
    if not n: K.miss("مفيش باسورد افتراضي")

def _b64(s):
    s += "=" * (-len(s) % 4)
    try:
        return base64.urlsafe_b64decode(s).decode("utf-8", "replace")
    except Exception:
        return ""

def _jwt():
    K.head("JWT")
    K.typeln("looking at session tokens ...")
    c, h, b, _ = K.fetch(K.BASE + "/")
    sc = h.get("Set-Cookie") or h.get("set-cookie") or ""
    n = 0
    for part in sc.split("\n"):
        m = re.search(r"([^=;]+)=([A-Za-z0-9_\-\.]{20,})", part)
        if not m: continue
        tok = m.group(2)
        if tok.count(".") != 2: continue
        hdr = _b64(tok.split(".")[0])
        if "alg" not in hdr: continue
        K.say("  توكن JWT في " + m.group(1))
        K.say("    " + hdr[:120])
        K.say("    " + _b64(tok.split(".")[1])[:160])
        if '"alg":"none"' in hdr.replace(" ", "") or '"alg": "none"' in hdr:
            K.hit("JWT بخوارزمية none", "high", K.BASE + "/", "التوكن مش موقّع", "jwt")
        else:
            K.hit("JWT مستخدم — راجع التوقيع", "low", K.BASE + "/", hdr[:100], "jwt")
        n += 1
    if not n: K.miss("مفيش JWT")

def _cookies():
    K.head("أعلام الكوكيز")
    K.typeln("reading cookie flags ...")
    c, h, b, _ = K.fetch(K.BASE + "/")
    sc = h.get("Set-Cookie") or h.get("set-cookie") or ""
    if not sc:
        K.miss("مفيش كوكي على الصفحة الرئيسية"); return
    for line in sc.split("\n"):
        bad = [f for f in ("HttpOnly","Secure","SameSite") if f.lower() not in line.lower()]
        K.say("  " + line.split(";")[0][:70])
        if bad:
            K.say("    ناقص: " + ", ".join(bad))
            K.hit("كوكي ضعيف: " + line.split("=")[0], "low", K.BASE + "/",
                  "ناقص " + ", ".join(bad), "auth")

SUBS = ["www","mail","api","dev","test","staging","admin","portal","app","blog","shop",
        "secure","vpn","git","gitlab","jenkins","ci","db","sql","backup","old","new",
        "beta","demo","support","status","monitor","ftp","smtp","ns1","ns2"]

def _subs():
    K.head("تحت الدومينات")
    if re.match(r"^[\d\.]+$", K.HOST or ""):
        K.miss("الهدف IP مش دومين"); return
    K.typeln("resolving common subdomains ...")
    root = K.HOST.split(".")
    dom = ".".join(root[-2:]) if len(root) > 2 else K.HOST
    n = 0
    for s in SUBS:
        fq = s + "." + dom
        try:
            ip = socket.gethostbyname(fq)
        except Exception:
            continue
        K.say("  %-30s %s" % (fq, ip))
        K.hit("تحت دومين شغّال: " + fq, "low", "http://" + fq, "بيتحل على " + ip, "subs")
        n += 1
    if not n: K.miss("مفيش تحت دومينات ظاهرة")

def run():
    forms = K.FORMS or (K.crawl() and K.FORMS)
    _creds(forms); _jwt(); _cookies(); _subs()
