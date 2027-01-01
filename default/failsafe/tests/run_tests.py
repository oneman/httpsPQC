#!/usr/bin/env python3
# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
"""
End-to-end tests for wwChttpd, wwCphphttpd, wwCurl and wwCproxy.

usage: run_tests.py --openssl OPENSSL [--suffix=-asan] [--php PHP_CGI] [--pqc DIR]

Run from `make test`.  Needs python3 and an OpenSSL >= 3.5 command-line tool.
PHP checks run only with --php.  If PQChttpd and PQCurl have been built in the
top directory (or --pqc DIR), they are checked against wwCurl and wwChttpd too.
"""
import argparse
import hashlib
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOP = os.path.dirname(os.path.dirname(ROOT))
sys.path.insert(0, os.path.join(ROOT, "wwCproxy"))
sys.dont_write_bytecode = True
import tlsparse  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--openssl", required=True)
ap.add_argument("--suffix", default="")
ap.add_argument("--php")
ap.add_argument("--pqc", default=TOP)
A = ap.parse_args()
OPENSSL = shutil.which(A.openssl) or A.openssl
HTTPD = os.path.join(ROOT, "wwChttpd" + A.suffix)
PHPD = os.path.join(ROOT, "wwCphphttpd" + A.suffix)
CURL = os.path.join(ROOT, "wwCurl" + A.suffix)
T = tempfile.mkdtemp(prefix="wwC-test-")
WWW = os.path.join(T, "www")
PKI = os.path.join(T, "pki")
results = []
procs = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, "" if ok else "  -- " + str(detail)[-600:]), flush=True)


def run(*cmd, **kw):
    kw.setdefault("timeout", 40)
    return subprocess.run(cmd, capture_output=True, **kw)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def spawn(cmd, port, log, cwd=WWW):
    f = open(os.path.join(T, log), "wb")
    p = subprocess.Popen(cmd, cwd=cwd, stdout=f, stderr=f, stdin=subprocess.DEVNULL)
    p.log = f.name
    procs.append(p)
    for _ in range(100):
        if p.poll() is not None:
            break
        try:
            socket.create_connection(("127.0.0.1", port), 1).close()
            return p
        except OSError:
            time.sleep(0.05)
    raise SystemExit("%s did not start: %s" % (cmd[0], open(f.name).read()))


def pair(kind):
    return ["-c", "%s/%s-cert.pem" % (PKI, kind), "-k", "%s/%s-key.pem" % (PKI, kind)]


def server(*opts, prog=HTTPD, log="server.log", certs=("ec", "rsa", "pq")):
    port = free_port()
    args = [x for c in certs for x in pair(c)]
    p = spawn([prog, "-b", "127.0.0.1", "-p", str(port)] + args + list(opts), port, log)
    p.port = port
    return p


def curl(url, *opts, ca="ca.pem"):
    return run(CURL, "-C", os.path.join(PKI, ca), "-m", "8", *opts, url)


def s_client(port, *opts):
    """(connected?, output of one GET) with openssl s_client"""
    r = run(OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % port, "-servername", "localhost",
            "-CAfile", PKI + "/ca.pem", "-verify_return_error", "-ign_eof", *opts,
            input=b"GET /hello.txt HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    out = (r.stdout + r.stderr).decode("latin-1")
    return b"hello, whatever works" in r.stdout, out


def raw(port, data, tls=None, wait=8):
    s = socket.create_connection(("127.0.0.1", port), wait)
    if tls:
        s = tls.wrap_socket(s, server_hostname="localhost")
    s.sendall(data)
    out = b""
    try:
        while True:
            b = s.recv(65536)
            if not b:
                break
            out += b
    except ConnectionResetError:
        return out, "reset"
    except socket.timeout:
        return out, "timeout"
    finally:
        s.close()
    return out, "eof"


def setup():
    os.makedirs(WWW + "/sub")
    os.makedirs(PKI)
    open(WWW + "/hello.txt", "w").write("hello, whatever works\n")
    open(WWW + "/index.html", "w").write("<h1>index</h1>\n")
    open(WWW + "/.secret", "w").write("dot\n")
    open(T + "/outside.txt", "w").write("outside\n")
    os.symlink("../outside.txt", WWW + "/escape.txt")
    open(WWW + "/big.bin", "wb").write(random.Random(1).randbytes(12_000_000))
    r = run(ROOT + "/wwCcert.sh", "localhost", cwd=PKI, env=dict(os.environ, OPENSSL=OPENSSL))
    check("wwCcert.sh: makes a CA and RSA and ECDSA certificates that verify", r.returncode == 0, r.stderr)
    check("wwCcert.sh: private keys are mode 600",
          all(os.stat("%s/%s" % (PKI, k)).st_mode & 0o77 == 0 for k in ("ca.key", "ec-key.pem", "rsa-key.pem")))
    # an ML-DSA-87 certificate from the same CA, and one from a CA nobody trusts
    open(T + "/ext", "w").write("subjectAltName=DNS:localhost,IP:127.0.0.1\n")
    run(OPENSSL, "genpkey", "-algorithm", "ML-DSA-87", "-out", PKI + "/pq-key.pem")
    run(OPENSSL, "req", "-new", "-key", PKI + "/pq-key.pem", "-subj", "/CN=localhost", "-out", T + "/pq.csr")
    r = run(OPENSSL, "x509", "-req", "-in", T + "/pq.csr", "-CA", PKI + "/ca.pem", "-CAkey", PKI + "/ca.key",
            "-days", "30", "-extfile", T + "/ext", "-out", PKI + "/pq-cert.pem")
    assert r.returncode == 0, r.stderr
    for name, args in (("self", ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"]),
                       ("other", ["-newkey", "rsa:2048"])):
        host = "localhost" if name == "self" else "other.example"
        r = run(OPENSSL, "req", "-x509", "-nodes", *args, "-subj", "/CN=" + host, "-days", "30",
                "-addext", "subjectAltName=DNS:" + host, "-keyout", "%s/%s-key.pem" % (PKI, name),
                "-out", "%s/%s-cert.pem" % (PKI, name))
        assert r.returncode == 0, r.stderr


# --------------------------------------------------------------------------

def test_server_crypto():
    s = server(log="crypto.log")
    for g in ("X25519MLKEM768", "SecP256r1MLKEM768", "MLKEM1024", "MLKEM768", "X25519", "X448", "P-256",
              "P-384", "P-521", "ffdhe2048"):
        ok, out = s_client(s.port, "-tls1_3", "-groups", g)
        check("server: TLS 1.3 with %s" % g, ok, out)
    for c in ("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256", "TLS_AES_256_GCM_SHA384"):
        ok, out = s_client(s.port, "-tls1_3", "-ciphersuites", c)
        check("server: TLS 1.3 with %s" % c, ok and c in out, out)
    for a in ("ecdsa_secp256r1_sha256", "rsa_pss_rsae_sha256", "mldsa87:rsa_pkcs1_sha256"):
        ok, out = s_client(s.port, "-tls1_3", "-sigalgs", a)
        check("server: picks the certificate for a client that only does %s" % a, ok, out)
    for c in ("ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-CHACHA20-POLY1305",
              "DHE-RSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-SHA", "AES128-GCM-SHA256", "AES256-SHA"):
        ok, out = s_client(s.port, "-tls1_2", "-cipher", c)
        check("server: TLS 1.2 with %s" % c, ok and c in out, out)
    for c in ("aNULL:@SECLEVEL=0", "eNULL:@SECLEVEL=0"):
        ok, out = s_client(s.port, "-tls1_2", "-cipher", c)
        check("server: refuses %s" % c, not ok, out)
    for v in ("-tls1_1", "-tls1"):
        ok, out = s_client(s.port, v, "-cipher", "ALL:@SECLEVEL=0")
        check("server: refuses %s without -O" % v, not ok, out)
    ok, out = s_client(s.port, "-tls1_3", "-alpn", "h2")
    check("server: refuses a client that only speaks h2", not ok, out)
    log = open(s.log).read()
    check("server: logs what was negotiated",
          "TLSv1.3 TLS_AES_256_GCM_SHA384 X25519MLKEM768" in log and "TLSv1.2 AES256-SHA none none" in log, log)
    o = server("-O", log="old.log")
    for v in ("-tls1_1", "-tls1"):
        for c in ("ECDHE-RSA-AES128-SHA", "ECDHE-ECDSA-AES128-SHA", "AES128-SHA", "DHE-RSA-AES128-SHA"):
            ok, out = s_client(o.port, v, "-cipher", c + ":@SECLEVEL=0")
            check("server: -O allows %s with %s" % (v, c), ok, out)
    for v, c in (("-tls1_2", "aNULL:@SECLEVEL=0"), ("-tls1", "eNULL:@SECLEVEL=0")):
        ok, out = s_client(o.port, v, "-cipher", c)
        check("server: -O still refuses %s" % c, not ok, out)
    ok, out = s_client(o.port)
    check("server: -O still gives a modern client TLS 1.3 and a hybrid", ok and "TLSv1.3" in out
          and "X25519MLKEM768" in out, out)


def test_clear():
    s = server(log="clear.log")
    get = b"GET /%s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
    out, end = raw(s.port, get % b"hello.txt")
    check("clear: GET on the TLS port", out.startswith(b"HTTP/1.1 200") and out.endswith(b"works\n")
          and end == "eof", (out, end))
    check("clear: Server header", b"\r\nServer: wwChttpd/1.27 (Copyright 2027 Richards American Defense Company, "
          b"CAGE Code 9MY38)\r\n" in out, out)
    out, _ = raw(s.port, b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n" + get % b"index.html")
    check("clear: pipelining and keep-alive", out.count(b"HTTP/1.1 200") == 2, out)
    for path, st in ((b"escape.txt", (403, 404)), (b"../outside.txt", (400,)), (b"%2e%2e/outside.txt", (400,)),
                     (b".secret", (404,)), (b"nope", (404,))):
        out, _ = raw(s.port, get % path)
        check("clear: %s is %s" % (path.decode(), "/".join(map(str, st))),
              out[9:12].isdigit() and int(out[9:12]) in st and b"outside\n" not in out, out)
    out, _ = raw(s.port, b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello")
    check("clear: a request body is 413", out.startswith(b"HTTP/1.1 413"), out)
    want = hashlib.sha256(open(WWW + "/big.bin", "rb").read()).hexdigest()
    for scheme in ("http", "https"):
        r = curl("%s://localhost:%d/big.bin" % (scheme, s.port))
        check("%s: 12 MB download is intact" % scheme, r.returncode == 0
              and hashlib.sha256(r.stdout).hexdigest() == want, r.stderr)
    fails = []

    def one(i):
        r = curl("%s://localhost:%d/hello.txt" % ("http" if i % 2 else "https", s.port))
        if r.stdout != b"hello, whatever works\n":
            fails.append(r.stderr)
    th = [threading.Thread(target=one, args=(i,)) for i in range(40)]
    [t.start() for t in th]
    [t.join() for t in th]
    check("clear and crypto: 40 parallel clients, half of each", not fails, fails)
    idle = socket.create_connection(("127.0.0.1", s.port))
    idle.settimeout(20)
    t0 = time.time()
    try:
        b = idle.recv(1)
    except OSError as e:
        b = e
    check("a client that never says a word is dropped after about 10 s", b == b"" or isinstance(b, OSError)
          and 5 < time.time() - t0 < 19, (b, time.time() - t0))
    check("clear: no connection process crashed", "died from signal" not in open(s.log).read(), open(s.log).read())


def test_modes():
    s = server("-S", log="tlsonly.log")
    out, _ = raw(s.port, b"GET /hello.txt HTTP/1.1\r\nHost: x\r\n\r\n")
    check("-S: clear HTTP gets no content", b"200" not in out and b"works" not in out, out)
    check("-S: TLS works", curl("https://localhost:%d/hello.txt" % s.port).returncode == 0)
    s = server(certs=(), log="nocert.log")
    check("no certificate: clear HTTP works",
          curl("http://localhost:%d/hello.txt" % s.port).stdout == b"hello, whatever works\n")
    r = curl("https://localhost:%d/hello.txt" % s.port)
    check("no certificate: TLS fails cleanly", r.returncode == 2, r.stderr)
    for name, args in (("-c without -k", pair("ec")[:2]), ("-S without a certificate", ["-S"]),
                       ("two certificates with the same key type", pair("rsa") + pair("other")),
                       ("a key that doesn't match", ["-c", PKI + "/ec-cert.pem", "-k", PKI + "/self-key.pem"])):
        r = run(HTTPD, "-p", str(free_port()), *args, cwd=WWW)
        check("server refuses to start: " + name, r.returncode in (1, 2), (r.returncode, r.stderr))


def test_client():
    s = server(log="client.log")
    u = "//localhost:%d" % s.port
    r = curl("https:" + u + "/hello.txt", "-v")
    check("client: https, hybrid key exchange with wwChttpd", r.returncode == 0 and
          b"TLSv1.3" in r.stderr and b"X25519MLKEM768" in r.stderr, r.stderr)
    r = curl("http:" + u + "/hello.txt", "-v")
    check("client: http, and -v says it isn't protected", r.returncode == 0 and b"no TLS" in r.stderr, r.stderr)
    r = run(CURL, "-C", PKI + "/ca.pem", "-v", "http:" + u + "/hello.txt", "https:" + u + "/hello.txt",
            "https:" + u + "/hello.txt")
    check("client: never reuses a clear connection for an https URL on the same port",
          r.returncode == 0 and r.stderr.count(b"connected to") == 2 and r.stderr.count(b"reusing") == 1, r.stderr)
    r = curl("http:" + u + "/sub", "-L", "-f")
    check("client: follows the server's relative redirect over http", r.returncode == 4 and b"403" in r.stderr, r.stderr)
    r = curl("https:" + u + "/", ca="other-cert.pem")
    check("client: refuses an untrusted CA", r.returncode == 2 and b"verif" in r.stderr and not r.stdout, r.stderr)

    def peer(cert, *opts):
        port = free_port()
        spawn([OPENSSL, "s_server", "-accept", "127.0.0.1:%d" % port, "-www", "-cert", "%s/%s-cert.pem" % (PKI, cert),
               "-key", "%s/%s-key.pem" % (PKI, cert), *opts], port, "s_server-%d.log" % port)
        return "https://localhost:%d/" % port
    old = "ALL:@SECLEVEL=0"
    for name, url, opts, ok in (
            ("TLS 1.2, ECDHE", peer("rsa", "-tls1_2"), (), True),
            ("TLS 1.2, RSA key transport", peer("rsa", "-tls1_2", "-cipher", "AES128-SHA"), (), True),
            ("TLS 1.2, DHE", peer("rsa", "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"), (), True),
            ("TLS 1.3, P-384", peer("ec", "-tls1_3", "-groups", "P-384"), (), True),
            ("TLS 1.3, ML-KEM-1024 and ML-DSA-87", peer("pq", "-tls1_3", "-groups", "MLKEM1024"), (), True),
            ("TLS 1.1 without -O", peer("rsa", "-tls1_1", "-cipher", old), (), False),
            ("TLS 1.1 with -O", peer("rsa", "-tls1_1", "-cipher", old), ("-O",), True),
            ("TLS 1.0 with -O", peer("ec", "-tls1", "-cipher", old), ("-O",), True),
            ("an anonymous server, -O", peer("rsa", "-tls1_2", "-cipher", "aNULL:@SECLEVEL=0"), ("-O",), False),
            ("an unencrypted suite, -O", peer("rsa", "-tls1_2", "-cipher", "eNULL:@SECLEVEL=0"), ("-O",), False),
            ("another host's certificate", peer("other"), (), False),
            ("another host's certificate, -O", peer("other"), ("-O",), False)):
        r = curl(url, *opts, ca="other-cert.pem" if "another" in name else "ca.pem")
        check("client: %s %s" % ("accepts" if ok else "refuses", name),
              (r.returncode == 0 and b"s_server" in r.stdout) if ok else (r.returncode == 2 and not r.stdout),
              (r.returncode, r.stderr))
    r = curl(peer("self"), ca="self-cert.pem")
    check("client: accepts a self-signed certificate given as the trust anchor", r.returncode == 0, r.stderr)

    # redirects between the schemes, truncation: canned responses
    def canned(resp, tls=None, reset=False):
        ls = socket.create_server(("127.0.0.1", 0))

        def serve():
            c, _ = ls.accept()
            try:
                if tls:
                    c = tls.wrap_socket(c, server_side=True)
                c.recv(65536)
                c.sendall(resp)
                if reset:
                    time.sleep(0.3)
                    c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, b"\1\0\0\0\0\0\0\0")
            except OSError:
                pass
            c.close()
            ls.close()
        threading.Thread(target=serve, daemon=True).start()
        return "//localhost:%d/" % ls.getsockname()[1]
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(PKI + "/ec-cert.pem", PKI + "/ec-key.pem")
    loc = "HTTP/1.1 302 x\r\nLocation: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    r = curl("http:" + canned((loc % ("https:" + u + "/hello.txt")).encode()), "-L")
    check("client: follows a redirect from http to https", r.stdout == b"hello, whatever works\n", r.stderr)
    r = curl("http:" + canned((loc % ("http:" + u + "/hello.txt")).encode()), "-L")
    check("client: follows a redirect from http to http", r.stdout == b"hello, whatever works\n", r.stderr)
    r = curl("http:" + canned((loc % (u + "/hello.txt")).encode()), "-L", "-v")
    check("client: a //host redirect keeps the scheme", r.stdout == b"hello, whatever works\n"
          and b"redirect to http://" in r.stderr, r.stderr)
    r = curl("https:" + canned((loc % ("http:" + u + "/hello.txt")).encode(), ctx), "-L")
    check("client: refuses a redirect from https to http", r.returncode == 3 and not r.stdout, r.stderr)
    r = curl("http:" + canned((loc % "file:///etc/passwd").encode()), "-L")
    check("client: refuses a redirect to file:", r.returncode == 3 and not r.stdout, r.stderr)
    r = curl("http:" + canned(b"HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort"))
    check("client: a clear response short of its Content-Length is an error", r.returncode == 3, r.stderr)
    r = curl("http:" + canned(b"HTTP/1.1 200 OK\r\n\r\nall of it"))
    check("client: a clear close-delimited response", r.returncode == 0 and r.stdout == b"all of it", r.stderr)
    r = curl("http:" + canned(b"HTTP/1.1 200 OK\r\n\r\npart", reset=True))
    check("client: a reset in a clear response is an error", r.returncode != 0, r.stderr)


def test_pqc():
    """The fallback programs and the PQC ones understand each other."""
    pqs, pqc = A.pqc + "/PQChttpd", A.pqc + "/PQCurl"
    if not (os.path.exists(pqs) and os.path.exists(pqc)):
        print("SKIP  PQChttpd and PQCurl cross-checks  -- not built in " + A.pqc)
        return
    d = T + "/pqpki"
    os.mkdir(d)
    r = run(TOP + "/mkcert.sh", "localhost", cwd=d, env=dict(os.environ, OPENSSL=OPENSSL))
    assert r.returncode == 0, r.stderr
    port = free_port()
    spawn([pqs, "-b", "127.0.0.1", "-p", str(port), "-c", d + "/cert.pem", "-k", d + "/key.pem"], port, "pqs.log")
    r = curl("https://localhost:%d/hello.txt" % port, "-v", ca="../pqpki/ca.pem")
    check("wwCurl can fetch from PQChttpd", r.returncode == 0 and b"MLKEM1024" in r.stderr, r.stderr)
    port = free_port()
    spawn([HTTPD, "-b", "127.0.0.1", "-p", str(port), "-c", d + "/cert.pem", "-k", d + "/key.pem"] + pair("rsa"),
          port, "wws.log")
    r = run(pqc, "-C", d + "/ca.pem", "https://localhost:%d/hello.txt" % port)
    check("PQCurl can fetch from wwChttpd when it has a CNSA 2.0 certificate", r.returncode == 0, r.stderr)
    r = run(pqc, "-C", PKI + "/ca.pem", "https://localhost:%d/hello.txt" % server(log="a.log", certs=("rsa",)).port)
    check("PQCurl still refuses wwChttpd with a classical certificate", r.returncode == 2 and not r.stdout, r.stderr)


def test_proxy():
    s = server("-O", log="behind.log")
    lp = free_port()
    trace = T + "/trace.jsonl"
    p = spawn([sys.executable, ROOT + "/wwCproxy/wwCproxy.py", "-l", "127.0.0.1:%d" % lp, "-u",
               "127.0.0.1:%d" % s.port, "--no-ui", "--trace", trace], lp, "proxy.log")
    time.sleep(0.5)

    def events(fn):
        """The record events of the one connection fn makes."""
        n = len(open(trace).readlines())
        fn()
        for _ in range(60):
            time.sleep(0.1)
            ev = [json.loads(x) for x in open(trace).readlines()[n:] if x.endswith("\n")]
            if any(e["type"] == "conn_close" for e in ev):
                break
        return [e for e in ev if e["type"] == "record"]
    u = "localhost:%d/hello.txt" % lp
    cases = (("TLS 1.3", lambda: curl("https://" + u), ["ClientHello", "ServerHello", "Encrypted handshake (server)"]),
             ("TLS 1.2 ECDHE", lambda: s_client(lp, "-tls1_2", "-cipher", "ECDHE-RSA-AES128-GCM-SHA256"),
              ["ClientHello", "ServerHello", "Certificate", "ServerKeyExchange", "ServerHelloDone", "ClientKeyExchange",
               "ChangeCipherSpec", "Encrypted Finished (client)", "Encrypted Finished (server)",
               "Encrypted application data"]),
             ("TLS 1.2 DHE", lambda: s_client(lp, "-tls1_2", "-cipher", "DHE-RSA-AES128-GCM-SHA256"),
              ["ServerKeyExchange", "Encrypted application data"]),
             ("TLS 1.2 RSA", lambda: s_client(lp, "-tls1_2", "-cipher", "AES128-SHA"),
              ["ClientKeyExchange", "Encrypted application data"]),
             ("TLS 1.0", lambda: s_client(lp, "-tls1", "-cipher", "ECDHE-RSA-AES128-SHA:@SECLEVEL=0"),
              ["Certificate", "ServerKeyExchange", "Encrypted Finished (server)", "Encrypted application data"]),
             ("clear HTTP", lambda: curl("http://" + u),
              ["Clear HTTP request: GET /hello.txt HTTP/1.1", "Clear HTTP response: HTTP/1.1 200 OK"]))
    seen = {}
    for name, fn, want in cases:
        ev = seen[name] = events(fn)
        titles = " | ".join(e["title"] for e in ev)
        bad = [e["title"] for e in ev if e["kind"] == "notice" or any(f[0] == "Parse error" for f in e["fields"])]
        check("proxy: explains %s" % name, all(w in titles for w in want) and not bad, (titles, bad))

    def weak(name):
        return {c["label"] for e in seen[name] if e["dir"] == "s2c" for c in e["checks"] if not c["ok"]}
    check("proxy: nothing weak about TLS 1.3 or TLS 1.2 ECDHE", not weak("TLS 1.3") and not weak("TLS 1.2 ECDHE"),
          (weak("TLS 1.3"), weak("TLS 1.2 ECDHE")))
    check("proxy: flags RSA key transport", "Forward secrecy" in weak("TLS 1.2 RSA"), weak("TLS 1.2 RSA"))
    check("proxy: flags TLS 1.0", "TLS 1.2 or newer" in weak("TLS 1.0"), weak("TLS 1.0"))
    check("proxy: flags clear HTTP", "Encrypted" in weak("clear HTTP"), weak("clear HTTP"))

    def quantum(name):
        return [f[1] for e in seen[name] if e["dir"] == "s2c" for f in e["fields"]
                if f[0] == "Quantum-safe key exchange"]
    check("proxy: says the hybrid is quantum-safe", quantum("TLS 1.3") == ["yes"], quantum("TLS 1.3"))
    r = curl("http://localhost:%d/big.bin" % lp)
    check("proxy: relays a 12 MB clear download intact", r.stdout == open(WWW + "/big.bin", "rb").read(), r.stderr)
    check("proxy: no internal errors", "Traceback" not in open(p.log).read() and "Parser error" not in open(trace).read())

    # the parser never raises, whatever the bytes and however they are cut up
    rnd = random.Random(7)
    hello = bytes.fromhex("160303003a020000360303") + bytes(32) + bytes.fromhex("00c02f00000e000b00020100ff010001000017") \
        + bytes(1) + b"\x0c\x00\x00\x09\x03\x00\x1d\x01\x00\x04\x01\x00\x00"
    err = None
    for i in range(4000):
        c = tlsparse.Connection(1)
        if i % 2:
            c.version, c.suite = rnd.choice((0x0301, 0x0303)), rnd.choice((0xC02F, 0x009E, 0x002F))
        for _ in range(4):
            b = bytearray(rnd.choice((hello, b"GET / HTTP/1.1\r\n\r\n", bytes([rnd.choice((11, 12, 16, 2))]), b"HTTP/1.1 200 OK")))
            if len(b) == 1:
                body = rnd.randbytes(rnd.randrange(40))
                hs = bytes(b) + len(body).to_bytes(3, "big") + body
                b = bytearray(b"\x16\x03\x03" + len(hs).to_bytes(2, "big") + hs)
            for _ in range(rnd.randrange(3)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            cut = rnd.randrange(len(b) + 1)
            d = rnd.choice(("c2s", "s2c"))
            try:
                for part in (bytes(b[:cut]), bytes(b[cut:])):
                    json.dumps(c.feed(d, part))
            except Exception as e:
                err = "%s: %s for %s" % (type(e).__name__, e, bytes(b).hex())
    check("proxy: 4,000 mangled connections don't upset the parser", err is None, err)


def test_php():
    if not A.php:
        print("SKIP  wwCphphttpd  -- no --php")
        return
    open(WWW + "/env.php", "w").write("<?php foreach (['HTTPS','REQUEST_SCHEME','SSL_PROTOCOL','SSL_CIPHER',"
                                      "'SSL_KEY_EXCHANGE','SSL_SERVER_SIGNATURE'] as $k) "
                                      "echo $k, '=', $_SERVER[$k] ?? '-', \"\\n\";")
    open(WWW + "/post.php", "w").write("<?php echo strlen(file_get_contents('php://input')), ' ', $_SERVER['REQUEST_METHOD'];")
    open(WWW + "/die.php", "w").write("<?php echo str_repeat('x', 100000); flush(); posix_kill(getmypid(), 9);"
                                      if run(A.php, "-m").stdout.find(b"posix") >= 0 else
                                      "<?php header('Content-Length: 200000'); echo str_repeat('x', 100000);")
    s = server("-P", A.php, "-O", prog=PHPD, log="php.log")
    r = curl("http://localhost:%d/env.php" % s.port)
    check("php: in the clear there is no HTTPS or SSL_*", r.stdout.split() ==
          b"HTTPS=- REQUEST_SCHEME=http SSL_PROTOCOL=- SSL_CIPHER=- SSL_KEY_EXCHANGE=- SSL_SERVER_SIGNATURE=-".split(),
          (r.stdout, r.stderr))
    r = curl("https://localhost:%d/env.php" % s.port)
    check("php: over TLS scripts see what was negotiated", b"HTTPS=on" in r.stdout and b"TLSv1.3" in r.stdout
          and b"X25519MLKEM768" in r.stdout, r.stdout)
    r = run(OPENSSL, "s_client", "-connect", "127.0.0.1:%d" % s.port, "-tls1_2", "-cipher", "AES128-SHA", "-ign_eof",
            "-quiet", input=b"GET /env.php HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check("php: the same with TLS 1.2", b"SSL_PROTOCOL=TLSv1.2" in r.stdout and b"SSL_CIPHER=AES128-SHA" in r.stdout
          and b"SSL_KEY_EXCHANGE=none" in r.stdout, r.stdout)
    body = b"z" * 300000
    out, _ = raw(s.port, b"POST /post.php HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: %d\r\n\r\n"
                 % len(body) + body)
    check("php: a 300 KB POST in the clear", b"300000 POST" in out, out)
    out, end = raw(s.port, b"GET /die.php HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check("php: a script that dies mid-response resets a clear connection", end == "reset", (out[:200], len(out), end))
    out, _ = raw(s.port, b"GET /hello.txt HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
    check("php: static files in the clear", out.endswith(b"works\n"), out)
    check("php: no connection process crashed", "connection process" not in open(s.log).read(), open(s.log).read())


try:
    setup()
    for t in (test_server_crypto, test_clear, test_modes, test_client, test_pqc, test_proxy, test_php):
        t()
finally:
    for p in procs:
        p.terminate()
    for p in procs:
        p.wait(10)
    if all(results):
        shutil.rmtree(T)
    else:
        print("logs kept in " + T)
bad = results.count(False)
print("\n%d passed, %d failed" % (len(results) - bad, bad))
sys.exit(1 if bad else 0)
