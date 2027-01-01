#!/usr/bin/env python3
# Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
# SPDX-License-Identifier: Apache-2.0
"""
Interoperability tests: real handshakes between PQChttpd / PQCurl and TLS stacks
that are not OpenSSL. Both directions, where the peer has a client and a server.

A peer is tested only if its option is given; all of them are optional:
  --go GO               go >= 1.27 (tests/interop/go is built with it)
  --rustls BIN          built from tests/interop/rustls (cargo build)
  --boringssl BIN       BoringSSL's `bssl` tool
  --aws-lc BIN          AWS-LC's `bssl` tool
  --wolfssl DIR         wolfSSL source tree, configured with
                        --enable-mldsa --enable-mlkem --enable-tls-mlkem-standalone
                        and built
  --chrome BIN          Chrome or Chromium >= 150, with
  --chrome-policy-dir DIR   the managed policy directory that BIN reads, for
                        example /etc/opt/chrome/policies/managed. A policy file
                        is written there for the test and then removed.

usage: tests/run_interop_tests.py --client ./PQCurl --server ./PQChttpd \\
           --openssl /path/to/openssl [peers...]
"""
import argparse
import base64
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
MARK = "PQChttpd interop page"
SUITE = "TLSv1.3 TLS_AES_256_GCM_SHA384 MLKEM1024 ML-DSA-87"

# Failures that are the peer's bug, not ours. They are reported as KNOWN and
# don't fail the run. An entry that starts to pass is reported too, so that it
# can be deleted.
KNOWN = [
    # Go 1.27.4 stopped listing ML-DSA in signature_algorithms_cert, so an
    # OpenSSL server has no certificate it may send. https://go.dev/issue/84037
    ("go client", r"go1\.27\.([4-9]|\d\d)\b"),
]

results = []      # (name, "PASS" | "FAIL" | "KNOWN")
A = None
TMP = None


def check(name, ok, version="", detail=""):
    known = any(name == n and re.search(rx, version) for n, rx in KNOWN)
    state = "PASS" if ok else "KNOWN" if known else "FAIL"
    results.append((name, state))
    note = "  -- fixed? remove it from KNOWN" if ok and known else ""
    print("%-6s%s%s%s" % (state, name, "  (%s)" % version if version else "", note))
    if not ok:
        print("      " + str(detail).strip()[-1500:].replace("\n", "\n      "))
    sys.stdout.flush()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def run(cmd, timeout=30, **kw):
    """Run a peer; return (exit status, stdout, stderr) and never raise on a timeout."""
    try:
        r = subprocess.run(cmd, capture_output=True, timeout=timeout, **kw)
        return r.returncode, r.stdout.decode(errors="replace"), r.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired as e:
        return -1, (e.stdout or b"").decode(errors="replace"), \
            (e.stderr or b"").decode(errors="replace") + "\ntimed out"


class Server:
    """A server process on a free port. It is ready once the port is taken."""
    def __init__(self, name, make_cmd, cwd=None):
        self.port = free_port()
        self.log = os.path.join(TMP, "%s-%d.log" % (name, self.port))
        with open(self.log, "wb") as f:
            self.p = subprocess.Popen(make_cmd(self.port), cwd=cwd, stdin=subprocess.DEVNULL,
                                      stdout=f, stderr=f)
        # Look for the listener in /proc rather than connecting: wolfSSL's
        # example server answers one connection only.
        want = ":%04X" % self.port
        deadline = time.time() + 10
        while time.time() < deadline and self.p.poll() is None:
            for table in ("/proc/net/tcp", "/proc/net/tcp6"):
                if os.path.exists(table):
                    with open(table) as f:
                        rows = [line.split() for line in f][1:]
                    if any(r[1].endswith(want) and r[3] == "0A" for r in rows):
                        return
            time.sleep(0.05)

    def text(self):
        with open(self.log, errors="replace") as f:
            return f.read()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.p.terminate()
        try:
            self.p.wait(5)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()


# --------------------------------------------------------------------------
# The two directions
# --------------------------------------------------------------------------

def PQChttpd(pki):
    cmd = [A.server, "-c", pki + "/cert.pem", "-k", pki + "/key.pem", "-b", "127.0.0.1"]
    if os.geteuid() == 0:
        cmd += ["-u", "nobody"]
    return Server("PQChttpd", lambda port: cmd + ["-p", str(port)], cwd=os.path.join(TMP, "www"))


def peer_client(name, pki, make_cmd, version="", stdin=None, **kw):
    """The peer fetches / from PQChttpd. PQChttpd's own log says what was negotiated."""
    with PQChttpd(pki) as s:
        rc, out, err = run(make_cmd(s.port), input=stdin, **kw)
        log = s.text()
    ok = MARK in out and SUITE in log and '"GET / HTTP/1.1" 200' in log
    check(name + " client", ok, version, "exit %d\n%s\n%s\nPQChttpd: %s" % (rc, out[-400:], err[-400:], log))


def peer_server(name, pki, make_cmd, version="", close_notify=True, cwd=None):
    """PQCurl fetches / from the peer."""
    with Server(name.replace(" ", "-"), make_cmd, cwd=cwd) as s:
        rc, out, err = run([A.client, "-v", "-m", "10", "-C", pki + "/ca.pem",
                            "https://localhost:%d/" % s.port])
        log = s.text()
    # The bssl tools end a body of undeclared length without a close_notify,
    # which PQCurl must report as a possible truncation (exit 3).
    want = 0 if close_notify else 3
    ok = rc == want and SUITE in err and "all ML-DSA-87; name localhost matches" in err \
        and re.search(r"^< HTTP/1\.[01] 200", err, re.M)
    check(name + " server", ok, version, "exit %d (want %d)\n%s\npeer: %s" % (rc, want, err, log[-400:]))


# --------------------------------------------------------------------------
# Peers
# --------------------------------------------------------------------------

GET = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"


def go_tests(pki):
    version = run([A.go, "env", "GOVERSION"])[1].strip()
    src = os.path.join(TMP, "go")
    shutil.copytree(os.path.join(HERE, "interop", "go"), src)
    # crypto/tls picks some defaults by the version in go.mod, so name the
    # toolchain's own version there.
    with open(os.path.join(src, "go.mod"), "w") as f:
        f.write("module peer\n\ngo %s\n" % re.match(r"go(\d+\.\d+)", version).group(1))
    rc, _, err = run([A.go, "build", "-o", "peer", "."], cwd=src, timeout=300,
                     env=dict(os.environ, GOTOOLCHAIN="local"))
    if rc != 0:
        return check("go build", False, version, err)
    peer = os.path.join(src, "peer")
    peer_client("go", pki, lambda port: [peer, "client", pki + "/ca.pem", "https://localhost:%d/" % port],
                version)
    peer_server("go", pki, lambda port: [peer, "server", pki + "/cert.pem", pki + "/key.pem",
                                         "127.0.0.1:%d" % port], version)


def rustls_tests(pki):
    peer_client("rustls", pki, lambda port: [A.rustls, "client", pki + "/ca.pem", str(port)])
    peer_server("rustls", pki, lambda port: [A.rustls, "server", pki + "/cert.pem", pki + "/key.pem",
                                             str(port)])


def bssl_tests(name, tool, prefix, pki):
    # `client` doesn't offer ML-DSA by itself. It stops at the end of stdin, so
    # keep stdin open until the answer is in.
    def client(port):
        return ["sh", "-c", '{ cat; sleep 2; } | "$0" "$@"', tool, prefix + "client",
                "-connect", "127.0.0.1:%d" % port, "-server-name", "localhost",
                "-curves", "MLKEM1024", "-sigalgs", "mldsa87", "-root-certs", pki + "/ca.pem"]
    peer_client(name, pki, client, stdin=GET)
    peer_server(name, pki, lambda port: [
        tool, prefix + "server", "-accept", str(port), "-cert", pki + "/cert.pem",
        "-key", pki + "/key.pem", "-curves", "MLKEM1024", "-www", "-loop"], close_notify=False)


def wolfssl_tests(pki):
    d = os.path.abspath(A.wolfssl)
    # The example client asks for /index.html with HTTP/1.0, hence no peer_client().
    with PQChttpd(pki) as s:
        rc, out, err = run([d + "/examples/client/client", "-h", "localhost", "-p", str(s.port),
                            "-v", "4", "--pqc", "ML_KEM_1024", "-A", pki + "/ca.pem", "-m", "-g"], cwd=d)
        log = s.text()
    check("wolfssl client", rc == 0 and "HTTP/1.1 200 OK" in out and SUITE in log, "",
          "exit %d\n%s\n%s\nPQChttpd: %s" % (rc, out, err, log))
    peer_server("wolfssl", pki, lambda port: [
        d + "/examples/server/server", "-p", str(port), "-v", "4", "--pqc", "ML_KEM_1024",
        "-c", pki + "/cert.pem", "-k", pki + "/key.pem", "-d", "-g"], cwd=d)


def chrome_tests(pki):
    version = run([A.chrome, "--version"])[1].strip().splitlines()[-1]
    policy = os.path.join(A.chrome_policy_dir, "PQChttpd-interop-test.json")
    with open(pki + "/ca.pem") as f:
        ca = base64.b64encode(ssl.PEM_cert_to_DER_cert(f.read())).decode()

    def visit(port):
        cmd = [A.chrome, "--headless=new", "--disable-gpu", "--no-first-run",
               "--user-data-dir=" + tempfile.mkdtemp(dir=TMP), "--dump-dom"]
        if os.geteuid() == 0:
            cmd.append("--no-sandbox")
        return cmd + ["https://localhost:%d/" % port]

    os.makedirs(A.chrome_policy_dir, exist_ok=True)
    try:
        # The policies as the README gives them.
        rules = {"PreferSlowKexAlgorithms": "cnsa2", "PreferSlowCiphers": "cnsa", "CACertificates": [ca]}
        with open(policy, "w") as f:
            json.dump(rules, f)
        os.chmod(policy, 0o644)
        peer_client("chrome", pki, visit, version, timeout=60)

        # Control: the page above must have depended on trusting our CA.
        del rules["CACertificates"]
        with open(policy, "w") as f:
            json.dump(rules, f)
        with PQChttpd(pki) as s:
            _, out, err = run(visit(s.port), timeout=60)
            log = s.text()
        check("chrome refuses an unknown CA", MARK not in out and "certificate unknown" in log, version,
              out[-400:] + err[-400:] + log)
    finally:
        if os.path.exists(policy):
            os.unlink(policy)


def main():
    global A, TMP
    ap = argparse.ArgumentParser()
    ap.add_argument("--client", required=True)
    ap.add_argument("--server", required=True)
    ap.add_argument("--openssl", required=True)
    for peer in ("go", "rustls", "boringssl", "aws-lc", "wolfssl", "chrome", "chrome-policy-dir"):
        ap.add_argument("--" + peer)
    A = ap.parse_args()
    if bool(A.chrome) != bool(A.chrome_policy_dir):
        ap.error("--chrome and --chrome-policy-dir go together")
    if not (A.go or A.rustls or A.boringssl or A.aws_lc or A.wolfssl or A.chrome):
        ap.error("name at least one peer")
    A.client, A.server = os.path.abspath(A.client), os.path.abspath(A.server)
    TMP = tempfile.mkdtemp(prefix="PQC-interop-")
    os.chmod(TMP, 0o755)
    try:
        pki, www = os.path.join(TMP, "pki"), os.path.join(TMP, "www")
        os.mkdir(pki)
        os.mkdir(www, 0o755)
        subprocess.run([os.path.join(ROOT, "mkcert.sh"), "localhost"], cwd=pki, check=True,
                       env=dict(os.environ, OPENSSL=A.openssl), capture_output=True)
        with open(os.path.join(www, "index.html"), "w") as f:
            f.write("<!doctype html><title>t</title><p>%s</p>\n" % MARK)
        os.chmod(f.name, 0o644)
        # Our OpenSSL is for mkcert.sh only; peers must use their own libraries.
        os.environ.pop("LD_LIBRARY_PATH", None)

        if A.go:
            go_tests(pki)
        if A.rustls:
            rustls_tests(pki)
        if A.boringssl:
            bssl_tests("boringssl", A.boringssl, "", pki)
        if A.aws_lc:
            bssl_tests("aws-lc", A.aws_lc, "s_", pki)
        if A.wolfssl:
            wolfssl_tests(pki)
        if A.chrome:
            chrome_tests(pki)
    finally:
        shutil.rmtree(TMP, ignore_errors=True)
    n = {s: sum(1 for _, r in results if r == s) for s in ("PASS", "FAIL", "KNOWN")}
    print("\n%(PASS)d passed, %(FAIL)d failed, %(KNOWN)d known peer failures" % n)
    sys.exit(1 if n["FAIL"] else 0)


if __name__ == "__main__":
    main()
