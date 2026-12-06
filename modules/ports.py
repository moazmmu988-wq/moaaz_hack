# -*- coding: utf-8 -*-
"""ports - our own threaded port scanner. no nmap."""
import core as K
import socket, threading

SERVICES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    111: "rpcbind", 135: "msrpc", 139: "netbios", 143: "imap", 443: "https", 445: "smb",
    993: "imaps", 995: "pop3s", 1433: "mssql", 1521: "oracle", 2049: "nfs", 2375: "docker",
    3000: "node", 3306: "mysql", 3389: "rdp", 5000: "flask", 5432: "postgres", 5900: "vnc",
    6379: "redis", 8000: "http-alt", 8008: "http-alt", 8080: "http-proxy", 8081: "http-alt",
    8443: "https-alt", 8888: "http-alt", 9000: "php-fpm", 9090: "prometheus", 9200: "elastic",
    11211: "memcached", 27017: "mongodb", 50000: "sap",
}
RISKY = {21,23,2375,3306,5432,6379,9200,11211,27017,5900,445,1433,1521,2049}

PORTS = [21,22,23,25,53,80,81,110,111,135,139,143,443,445,465,587,631,873,993,995,
         1025,1080,1433,1521,2049,2082,2083,2181,2222,2375,2376,3000,3128,3260,3306,
         3389,4444,4848,5000,5060,5432,5555,5601,5672,5900,5984,6000,6379,6443,7001,
         7002,7070,7443,8000,8008,8009,8010,8042,8069,8080,8081,8088,8090,8161,8180,
         8443,8500,8888,8983,9000,9001,9042,9090,9091,9200,9300,9443,9999,10000,
         11211,15672,27017,27018,28017,50000,50070,61616]

def _one(port, found, lock):
    s = socket.socket()
    s.settimeout(0.6)
    try:
        if s.connect_ex((K.HOST, port)) != 0:
            return
    except Exception:
        return
    finally:
        pass
    banner = ""
    try:
        s.settimeout(1.2)
        if port in (80, 8080, 8000, 8008, 8081, 8888, 3000, 5000, 9000, 9090, 8443, 443):
            s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
        else:
            s.sendall(b"\r\n")
        banner = s.recv(200).decode("utf-8", "replace").split("\n")[0].strip()[:80]
    except Exception:
        pass
    finally:
        s.close()
    with lock:
        found.append((port, banner))

def _nmap():
    K.typeln("nmap -Pn -T4 --top-ports 300 %s ..." % K.HOST)
    out = K.run_tool(["nmap", "-Pn", "-T4", "--top-ports", "300", "-oG", "-", K.HOST],
                     timeout=900, maxlines=400)
    found = []
    for l in out:
        for m in re.finditer(r"(\d+)/open/tcp//([^/]*)", l):
            found.append((int(m.group(1)), m.group(2)))
        m2 = re.match(r"(\d+)/tcp\s+open\s+(\S*)", l.strip())
        if m2:
            found.append((int(m2.group(1)), m2.group(2)))
    return sorted(set(found))


def run():
    K.head("البورتات")
    if K.have("nmap"):
        found = _nmap()
        if found:
            for port, svc in found:
                K.say("  %-6d %s" % (port, svc or SERVICES.get(port, "?")))
                sev = "high" if port in RISKY else "low"
                K.hit("بورت مفتوح: %d (%s)" % (port, svc or "?"), sev,
                      "%s:%d" % (K.HOST, port), "nmap", "ports")
            return
        K.miss("nmap ملقاش بورت مفتوح، بجرب بنفسي")
    K.typeln("scanning %d ports on %s ..." % (len(PORTS), K.HOST))
    found = []
    lock = threading.Lock()
    for i in range(0, len(PORTS), 60):
        ths = [threading.Thread(target=_one, args=(p, found, lock)) for p in PORTS[i:i+60]]
        for t in ths: t.start()
        for t in ths: t.join()
    found.sort()
    if not found:
        K.miss("مفيش بورت مفتوح")
        return
    for port, banner in found:
        svc = SERVICES.get(port, "?")
        K.say("  %-6d %-12s %s" % (port, svc, banner[:60]))
        sev = "high" if port in RISKY else "low"
        K.hit("بورت مفتوح: %d (%s)" % (port, svc), sev, "%s:%d" % (K.HOST, port),
              banner or "مفتوح", "ports")
