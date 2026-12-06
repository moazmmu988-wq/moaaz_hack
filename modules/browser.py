# -*- coding: utf-8 -*-
"""browser - open a page on the phone and read / tap it using root + uiautomator.

needs: root (su) and the system uiautomator. no adb, no app.
"""
import core as K
import os, re, time, shutil, subprocess
import xml.etree.ElementTree as ET

DUMP_PATH = "/sdcard/kk_ui.xml"

def _su(cmd, timeout=30):
    exe = "su" if shutil.which("su") else "sh"
    try:
        p = subprocess.run([exe, "-c", cmd], capture_output=True, text=True, timeout=timeout)
        return (p.stdout or "") + (p.stderr or "")
    except Exception:
        return ""

def available():
    if not (shutil.which("su") or shutil.which("uiautomator")):
        return False
    return bool(_su("which uiautomator || which cmd", timeout=15).strip())

def open_url(url):
    _su('am start -a android.intent.action.VIEW -d "%s"' % url, timeout=30)
    return True

def dump(path=DUMP_PATH):
    for cmd in ("uiautomator dump %s" % path, "cmd uiautomator dump %s" % path):
        _su(cmd, timeout=30)
        xml = _su("cat %s" % path, timeout=20)
        if "<hierarchy" in xml:
            return xml
    return ""

def nodes(xml):
    out = []
    if not xml:
        return out
    try:
        root = ET.fromstring(xml)
    except Exception:
        return out
    for n in root.iter("node"):
        t = (n.get("text") or "") + " " + (n.get("content-desc") or "")
        t = t.strip()
        m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds") or "")
        if not m:
            continue
        x1, y1, x2, y2 = (int(g) for g in m.groups())
        out.append((t, x1, y1, x2, y2))
    return out

def page_text(xml):
    seen, parts = set(), []
    for t, x1, y1, x2, y2 in nodes(xml):
        if not t or t in seen:
            continue
        seen.add(t)
        parts.append(t)
    return " ".join(parts)

def tap(x, y):
    _su("input tap %d %d" % (int(x), int(y)), timeout=20)

def tap_text(xml, needle):
    needle = needle.lower()
    for t, x1, y1, x2, y2 in nodes(xml):
        if needle in t.lower():
            tap((x1 + x2) // 2, (y1 + y2) // 2)
            return t
    return None

def read(url, wait=7, scrolls=0):
    """open a url in the phone browser and return the text that is on screen."""
    open_url(url)
    time.sleep(wait)
    xml = dump()
    text = page_text(xml)
    for _ in range(scrolls):
        _su("input swipe 540 1600 540 600 300", timeout=20)
        time.sleep(2)
        xml = dump()
        text += " " + page_text(xml)
    return text

def run():
    K.head("المتصفح — افتح صفحة واقرا اللي فيها")
    if not available():
        K.miss("محتاج روت و uiautomator")
        K.say("  جرب: su -c uiautomator dump /sdcard/x.xml", K.GREY)
        return
    url = ""
    try:
        url = input("  url: ").strip()
    except (EOFError, KeyboardInterrupt):
        return
    if not url:
        return
    K.typeln("opening %s ..." % url)
    text = read(url, wait=7, scrolls=1)
    if not text.strip():
        K.miss("مفيش نص على الشاشة — يمكن المتصفح مش بيدي الشجرة للـ uiautomator")
        return
    K.say("  %d حرف من الشاشة:" % len(text))
    K.say("  " + text[:1500], K.GREY)
