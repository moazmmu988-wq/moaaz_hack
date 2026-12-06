#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""moaaz_hack - modular web toolkit. scan only what you own or are allowed to."""
import os, sys, time, glob, datetime

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import core as K
from modules import ports, web, sqli, xss, files, idor, auth, checks, scope, lab, browser

BANNER = r"""
                ______________
              .'              '.
             /   .----------.   \
            |   /            \   |
            |  |   .-.  .-.   |  |
            |  |  ( @ )( @ )  |  |
            |  |   '-'  '-'   |  |
            |   \     __     /   |
             \   '---'  '---'    /
              '.              .'
            ____)              (____
           /    |              |    \
          |     |              |     |
          |     |              |     |
           \____|              |____/
                |______________|

     M  O  A  A  Z     H  A  C  K
     modular web toolkit  -  v4.0
"""

ALL = [ports, web, sqli, xss, files, idor, auth, checks]

MENU = [
    ("1",  "full scan - everything below, in order",           ALL),
    ("2",  "ports - nmap if installed, else our own scanner",  [ports]),
    ("3",  "web - headers, dirs, robots, crawl, methods, cors", [web]),
    ("4",  "sql injection - error based + column count",       [sqli]),
    ("5",  "xss - reflection test + csrf check",               [xss]),
    ("6",  "files - lfi, upload forms, backup files",          [files]),
    ("7",  "idor, open redirect, ssrf, command injection",     [idor]),
    ("8",  "sessions - passwords, jwt, cookies, subdomains",   [auth]),
    ("9",  "templates - nuclei if installed + our own set",    [checks]),
    ("10", "lab - start a local vulnerable site and open it",  [lab]),
    ("14", "browser - open a url and read the screen (root)",   [browser]),
]

def show_menu():
    print("")
    print("  " + "-" * 62)
    for num, label, _ in MENU:
        print("   [%-2s] %s" % (num, label))
    print("   [11] open the report again")
    print("   [12] change target")
    print("   [13] typing speed  (now: %d)" % K.SPEED[0])
    print("   [0 ] exit")
    print("  " + "-" * 62)

def ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print("")
        return "0"

def clean_old_reports():
    for pat in ("/sdcard/Download/moaaz_report.html",
                os.path.join(os.path.expanduser("~"), "moaaz_hack", "moaaz_report*.html"),
                os.path.join(os.getcwd(), "moaaz_report*.html"),
                "/tmp/moaaz_report*.html"):
        for f in glob.glob(pat):
            try:
                os.remove(f)
            except Exception:
                pass

def run_list(mods, start):
    K.reset()
    clean_old_reports()
    for m in mods:
        try:
            m.run()
        except KeyboardInterrupt:
            print("")
            K.say("  skipped.")
            break
        except Exception as e:
            K.say("  module %s failed: %s" % (m.__name__.split(".")[-1], e))
    path = K.show_report(K.BASE, start)
    if path:
        K.say("")
        K.say("  opening the report ...")
        if not K.open_url("file://" + path):
            K.say("  افتحه من هنا: file://" + path, K.BD)

def main():
    print(BANNER)
    args = [a for a in sys.argv[1:] if not a.startswith("-")]
    target = args[0] if args else ""

    ready = [False]

    while True:
        show_menu()
        ch = ask("\n  choose: ")
        if ch in ("0", "q", "exit"):
            print("  bye.")
            return
        if ch == "11":
            K.show_report(K.BASE, datetime.datetime.now())
            continue
        if ch == "12":
            ready[0] = scope.wizard()
            continue
        if ch == "13":
            lvl = ask("  speed 1 slow / 2 normal / 3 fast: ")
            try:
                K.set_speed(int(lvl))
            except Exception:
                pass
            K.say("  speed = %d" % K.SPEED[0])
            continue
        pick = [m for num, label, m in MENU if num == ch]
        if not pick:
            print("  no such option")
            continue
        if ch == "10":
            lab.run()
            continue
        if not ready[0]:
            if not scope.wizard(target):
                t = ask("\n  هدف تاني؟ (Enter للتجربة من جديد، 0 للخروج): ")
                if t == "0":
                    return
                if not scope.wizard(t):
                    continue
            ready[0] = True
            target = ""
        start = datetime.datetime.now()
        run_list(pick[0], start)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n  bye.")
