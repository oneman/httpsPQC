#!/usr/bin/env python3
# Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
# SPDX-License-Identifier: Apache-2.0
"""
End-to-end tests for what PQCphphttpd adds to PQChttpd: running PHP.

The rest of PQCphphttpd is PQChttpd, so --common runs PQChttpd's own suite
(tests/run_tests.py) against it instead.

usage: tests/run_php_tests.py --server ./PQCphphttpd --openssl /path/to/openssl
           [--client ./PQCurl] [--php /usr/bin/php-cgi] [--common [--quick]]
"""
import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run_tests as rt
from run_tests import CNSA, check, hdr, status

SERVER_HEADER = ("PQCphphttpd/1.0 (Copyright 2026 Richards American Defense Company, "
                 "Commercial and Government Entity (CAGE) Code 9MY38)")
H = b"Host: localhost\r\n"
CL = b"Connection: close\r\n"
servers = []

PAGES = {
    # The page this server was written to show, as it was asked for.
    "info.php": "<? phpinfo(); ?>\n",
    "long.php": "<?php echo 'long tag'; ?>",
    "echo.php": "<?= 6 * 7 ?>",
    "sub/index.php": "<?php echo 'sub index ', basename(__DIR__), ' ', getcwd() === __DIR__ ? 'cwd ok' : 'cwd wrong';",
    "both/index.php": "<?php echo 'php index';",
    "both/index.html": "html index",
    "server.php": "<?php header('Content-Type: application/json'); echo json_encode($_SERVER);",
    "get.php": "<?php echo json_encode($_GET);",
    "post.php": "<?php echo json_encode(['post' => $_POST, 'get' => $_GET, 'method' => $_SERVER['REQUEST_METHOD'],"
                " 'files' => array_map(fn($f) => [$f['name'], $f['error'], $f['error'] ? '' :"
                " hash_file('sha256', $f['tmp_name'])], $_FILES)]);",
    "input.php": "<?php $b = file_get_contents('php://input'); echo $_SERVER['REQUEST_METHOD'], ' ', strlen($b), ' ', hash('sha256', $b);",
    "early.php": "<?php echo str_repeat('x', 300000);",      # never looks at its body
    "cookies.php": "<?php setcookie('a', '1'); setcookie('b', '2'); echo json_encode($_COOKIE);",
    "redirect.php": "<?php header('Location: /long.php');",
    "404.php": "<?php http_response_code(404); echo 'custom not found';",
    "teapot.php": "<?php header('HTTP/1.1 418 Short And Stout'); echo 'tea';",
    "204.php": "<?php http_response_code(204);",
    "304.php": "<?php http_response_code(304);",
    "length.php": "<?php header('Content-Length: 5'); echo 'hello';",
    "short.php": "<?php header('Content-Length: 50'); echo 'hello';",
    "over.php": "<?php header('Content-Length: 5'); echo \"helloHTTP/1.1 200 OK\\r\\n\\r\\n\";",
    "ours.php": "<?php header('Server: fake'); header('Connection: upgrade'); header('Transfer-Encoding: gzip');"
                " header('Date: never'); header('Keep-Alive: 5'); header('X-Mine: yes'); echo 'x';",
    "empty.php": "",
    "big.php": "<?php for ($i = 0; $i < 320; $i++) echo str_repeat(chr(65 + $i % 26), 65536);",
    "stream.php": "<?php echo 'first'; @ob_flush(); flush(); sleep(3); echo 'second';",
    "hang.php": "<?php file_put_contents('/tmp/PQCphp-pid-' . $_GET['id'], getmypid()); sleep(60);",
    "tick.php": "<?php file_put_contents('/tmp/PQCphp-pid-' . $_GET['id'], getmypid());"
                " for ($i = 0; $i < 300; $i++) { echo 'tick'; @ob_flush(); flush(); usleep(100000); }",
    "hangbody.php": "<?php echo str_repeat('y', 5000); @ob_flush(); flush(); sleep(60);",
    "die.php": "<?php echo str_repeat('z', 5000); @ob_flush(); flush(); posix_kill(getmypid(), 9);",
    "dieearly.php": "<?php posix_kill(getmypid(), 9);",
    "fatal.php": "<?php ini_set('display_errors', '0'); undefined_function();",
    "syntax.php": "<?php this is not php",
    "log.php": "<?php file_put_contents('php://stderr', \"line one\\n2026-01-01T00:00:00Z [1] forged \\x1b[31m\\nno newline\"); echo 'ok';",
    "background.php": "<?php exec('sleep 8 > /dev/null 2>&1 &'); shell_exec('(sleep 8 &) >&2');"
                      " echo 'done';",
    "whoami.php": "<?php echo json_encode(['uid' => posix_getuid(), 'euid' => posix_geteuid(), 'groups' => posix_getgroups()]);",
    "steal.php": "<?php $p = posix_getppid(); $o = []; foreach (['mem', 'environ', 'maps', 'fd/3'] as $f)"
                 " $o[$f] = @fopen(\"/proc/$p/$f\", 'r') !== false; $o['key'] = @file_get_contents($_GET['key']) !== false;"
                 " $o['fds'] = []; foreach (scandir('/proc/self/fd') as $f) if (ctype_digit($f)) $o['fds'][$f] ="
                 " @readlink(\"/proc/self/fd/$f\"); echo json_encode($o, JSON_FORCE_OBJECT);",
    "UPPER.PHP": "<?php echo 'upper';",
    "a b&c.php": "<?php echo $_SERVER['SCRIPT_NAME'];",
    ".hidden.php": "<?php echo 'SECRETSRC';",
    "noread.php": "<?php echo 'SECRETSRC';",
    "static.txt": "plain\n",
}
# Names that hold source but are not run: never send them.
SOURCES = ["x.php~", "x.php.bak", "x.php.orig", "x.PHP.save", "x.phtml", "x.phar", "x.phps", "x.inc",
           "x.php5", "#x.php#", "x.php.", "x.pHp.swp"]


class PhpClient(rt.Client):
    """Also reads chunked responses, and says how the connection ended."""
    def http(self, data, head=False, **kw):
        out, buf, n = [], self.raw(data, **kw), 0
        while buf:
            i = buf.find(b"\r\n\r\n")
            if i < 0:
                out.append({"status": None, "headers": {}, "body": buf, "complete": False})
                break
            lines = buf[:i].decode("latin-1").split("\r\n")
            hdrs = {}
            for line in lines[1:]:
                k, _, v = line.partition(":")
                hdrs.setdefault(k.strip().lower(), []).append(v.strip())
            st, buf = int(lines[0].split()[1]), buf[i + 4:]
            is_head = head[n] if isinstance(head, list) else head
            body, complete = b"", True
            if is_head or st < 200 or st in (204, 304):
                pass
            elif "transfer-encoding" in hdrs:
                complete = False
                while True:
                    m = re.match(rb"([0-9a-f]+)\r\n", buf)
                    if not m:
                        break
                    size, buf = int(m[1], 16), buf[m.end():]
                    if size == 0:
                        complete = buf[:2] == b"\r\n"
                        buf = buf[2:]
                        break
                    if buf[size:size + 2] != b"\r\n":
                        body += buf
                        buf = b""
                        break
                    body += buf[:size]
                    buf = buf[size + 2:]
            elif "content-length" in hdrs:
                want = int(hdrs["content-length"][0])
                body, buf = buf[:want], buf[want:]
                complete = len(body) == want
            else:
                body, buf = buf, b""
            r = {"status": st, "headers": hdrs, "body": body, "line": lines[0], "complete": complete}
            out.append(r)
            if st >= 200:
                rt_responses.append((st, hdrs.get("server")))
                n += 1
        return out

    def get(self, path, extra=b"", method=b"GET", body=None, ver=b"HTTP/1.1", **kw):
        if body is not None:
            extra += b"Content-Length: %d\r\n" % len(body)
        return self.http(method + b" " + path + b" " + ver + b"\r\n" + H + extra + CL + b"\r\n" + (body or b""),
                         head=method == b"HEAD", **kw)


rt_responses = []


def body(rs, i=0):
    return rs[i]["body"] if len(rs) > i else None


def js(rs, i=0):
    try:
        return json.loads(rs[i]["body"])
    except (IndexError, ValueError):
        return {}


def start(args, opts, www, extra=(), php=True, wait=True, key="key.pem"):
    s = rt.Server(args, opts, www, os.path.join(opts.good, "cert.pem"), os.path.join(opts.good, key),
                  (["-P", args.php] if php else []) + list(extra))
    servers.append(s)
    if wait and not s.wait_ready():
        print(s.logtext())
        sys.exit("server did not start")
    return s, PhpClient(args.openssl, os.path.join(opts.good, "ca.pem"), s.port)


def write_tree(root, files):
    for name, data in files.items():
        p = os.path.join(root, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(data if isinstance(data, bytes) else data.encode())
    for dp, _, fns in os.walk(root):
        os.chmod(dp, 0o755)
        for fn in fns:
            os.chmod(os.path.join(dp, fn), 0o644)


def page_tests(args, opts, c, www):
    rs = c.get(b"/info.php")
    b = body(rs) or b""
    check("php: <? phpinfo(); ?> shows the page", status(rs) == 200 and b"<title>PHP " in b and
          b"phpinfo()" in b and b"</html>" in b and rs[0]["complete"], b[:200])
    check("php: phpinfo() shows the post-quantum connection",
          all(re.search(k + rb"'\]</td><td class=\"v\">" + v, b) for k, v in
              [(b"SSL_PROTOCOL", b"TLSv1.3"), (b"SSL_CIPHER", b"TLS_AES_256_GCM_SHA384"),
               (b"SSL_KEY_EXCHANGE", b"ML-KEM-1024"), (b"SSL_SERVER_SIGNATURE", b"ML-DSA-87")]))
    check("php: chunked, text/html, nosniff", hdr(rs, "transfer-encoding") == "chunked" and
          hdr(rs, "content-type").lower() == "text/html; charset=utf-8" and hdr(rs, "content-length") is None and
          hdr(rs, "x-content-type-options") == "nosniff")
    if args.client:
        r = subprocess.run([args.client, "-C", os.path.join(opts.good, "ca.pem"),
                            "https://localhost:%d/info.php" % c.port], capture_output=True, timeout=30)
        check("php: PQCurl fetches the phpinfo() page", r.returncode == 0 and b"<title>PHP " in r.stdout and
              r.stdout.rstrip().endswith(b"</html>"), r.stderr)
    for path, want, name in [
        (b"/long.php", b"long tag", "<?php"), (b"/echo.php", b"42", "<?="),
        (b"/sub/", b"sub index sub cwd ok", "index.php, __DIR__ and working directory"),
        (b"/both/", b"php index", "index.php comes before index.html"),
        (b"/both/index.html", b"html index", "index.html still there by name"),
        (b"/UPPER.PHP", b"upper", "extension in capitals is run, not sent"),
        (b"/a%20b%26c.php", b"/a b&c.php", "decoded SCRIPT_NAME"),
        (b"/link.php", b"long tag", "symlink to a script"),
        (b"/link.txt", b"long tag", "symlink with another extension runs too"),
        (b"/linkdir/index.php", b"sub index sub cwd ok", "script behind a directory symlink"),
        (b"/empty.php", b"", "empty script"),
        (b"/static.txt", b"plain\n", "static file"),
    ]:
        rs = c.get(path)
        check("php: %s" % name, status(rs) == 200 and body(rs) == want and rs[0]["complete"], repr(rs)[:300])
    for path, want, name in [
        (b"/nope.php", 404, "missing script"), (b"/long.php/", 404, "script with a trailing slash"),
        (b"/long.php/extra", 404, "no PATH_INFO"), (b"/.hidden.php", 404, "dotfile"),
        (b"/noread.php", 403, "unreadable script"), (b"/out.php", 404, "symlink out of the root"),
        (b"/dir.php/", 403, "directory named like a script"), (b"/static.txt/x.php", 404, "script below a file"),
        (b"/long.php%00.txt", 400, "NUL"), (b"/long.php%2f", 400, "encoded slash"),
    ]:
        rs = c.get(path)
        check("php: %s -> %d" % (name, want), status(rs) == want and b"SECRET" not in body(rs), repr(rs)[:300])
    leaked = [n for n in SOURCES if (lambda r: status(r) != 403 or b"SECRET" in body(r))(
        c.get(b"/src/" + n.replace("#", "%23").encode()))]
    check("php: %d names that would leak source -> 403" % len(SOURCES), not leaked, repr(leaked))
    rs = c.get(b"/src/x.php.txt")
    check("php: x.php.txt is meant to be read", status(rs) == 200 and b"SECRET" in body(rs))


def env_tests(c):
    e = js(c.get(b"/server.php?a=1&b=%20x", b"X-Test: one\r\nx-test: two\r\nCookie: a=1\r\nCookie: b=2\r\n"
                 b"Proxy: http://evil/\r\nX_Test: spoof\r\nX.Y: z\r\nContent-Length: 0\r\nAccept:\r\n"))
    want = {"QUERY_STRING": "a=1&b=%20x", "REQUEST_URI": "/server.php?a=1&b=%20x", "SCRIPT_NAME": "/server.php",
            "PHP_SELF": "/server.php", "REQUEST_METHOD": "GET", "SERVER_PROTOCOL": "HTTP/1.1", "HTTPS": "on",
            "GATEWAY_INTERFACE": "CGI/1.1", "SERVER_NAME": "localhost", "SERVER_PORT": str(c.port),
            "REMOTE_ADDR": "127.0.0.1", "SERVER_ADDR": "127.0.0.1", "HTTP_X_TEST": "one, two",
            "HTTP_COOKIE": "a=1; b=2", "HTTP_ACCEPT": "", "SERVER_SOFTWARE": "PQCphphttpd/1.0"}
    check("env: CGI variables", all(e.get(k) == v for k, v in want.items()),
          repr({k: e.get(k) for k in want if e.get(k) != want[k]}))
    check("env: no HTTP_PROXY (httpoxy), no names with punctuation, no lengths",
          e and not [k for k in e if k in ("HTTP_PROXY", "HTTP_X.Y", "HTTP_CONTENT_LENGTH", "CONTENT_LENGTH", "CONTENT_TYPE")])
    check("env: nothing of the server's own environment", e and not [k for k in e if "PQCTEST" in k or k.startswith("LD_")],
          repr(sorted(e)))
    e = js(c.http(b"GET https://user.example:99/server.php?q HTTP/1.1\r\nHost: [::1]:8443\r\n" + CL + b"\r\n"))
    check("env: absolute-form target, IPv6 Host", e.get("REQUEST_URI") == "/server.php?q" and
          e.get("SERVER_NAME") == "[::1]" and e.get("HTTP_HOST") == "[::1]:8443", repr(e))
    e = js(c.http(b"GET /server.php HTTP/1.0\r\n\r\n"))
    check("env: HTTP/1.0 without Host", e.get("SERVER_PROTOCOL") == "HTTP/1.0" and e.get("SERVER_NAME") == "localhost" and
          "HTTP_HOST" not in e)
    e = js(c.get(b"/server.php", b"".join(b"X-%d: %s\r\n" % (i, b"v" * 130) for i in range(95))))
    check("env: 95 long fields all arrive", all(e.get("HTTP_X_%d" % i) == "v" * 130 for i in range(95)))
    e = js(c.get(b"/server.php?" + b"q" * 7900))
    check("env: 7900-byte query", e.get("QUERY_STRING") == "q" * 7900)
    # php-cgi drops our options for such a query, which would send "<?" pages as source.
    for q in (b"-s", b"-n", b"%2ds", b"+-s", b"%20%0a-dallow_url_include%3d1", b"%AD", b"--", b"-d+short_open_tag%3D0"):
        rs = c.get(b"/info.php?" + q)
        check("env: query ?%s does not become an option" % q.decode(), status(rs) == 200 and
              b"<title>PHP " in body(rs) and b"phpinfo(); ?" not in body(rs), body(rs)[:100])
    a, b = c.get(b"/get.php?-s"), c.get(b"/get.php?-a=b&c[]=1&c[]=2")
    check("env: $_GET is right for those queries", js(a) == {"-s": ""} and js(b) == {"-a": "b", "c": ["1", "2"]},
          repr((body(a), body(b))))


def request_body_tests(c):
    form = b"Content-Type: application/x-www-form-urlencoded\r\n"
    rs = c.get(b"/post.php?g=1", form, b"POST", b"name=Ryan&x[]=1&x[]=%26")
    check("body: form POST", js(rs) == {"post": {"name": "Ryan", "x": ["1", "&"]}, "get": {"g": "1"}, "method": "POST",
                                        "files": []}, repr(rs)[:300])
    blob = os.urandom(1024 * 1024)
    mp = (b'--B\r\nContent-Disposition: form-data; name="f"; filename="a.bin"\r\n\r\n' + blob + b"\r\n--B--\r\n")
    rs = c.get(b"/post.php", b"Content-Type: multipart/form-data; boundary=B\r\n", b"POST", mp)
    check("body: 1 MB file upload arrives intact", js(rs).get("files") == {"f": ["a.bin", 0, hashlib.sha256(blob).hexdigest()]},
          repr(rs)[:300])
    raw = os.urandom(200000)
    for m in (b"POST", b"PUT", b"PATCH", b"DELETE", b"GET"):
        rs = c.get(b"/input.php", b"Content-Type: application/octet-stream\r\n", m, raw)
        check("body: %s body via php://input" % m.decode(), body(rs) == b"%s 200000 %s" % (m, hashlib.sha256(raw).hexdigest().encode()),
              repr(rs)[:200])
    big = b"b" * (8 << 20)
    rs = c.get(b"/input.php", b"Content-Type: x/y\r\n", b"PUT", big)
    check("body: exactly 8 MB accepted", (body(rs) or b"").startswith(b"PUT 8388608 "), repr(rs)[:200])
    rs = c.get(b"/input.php", b"", b"POST", b"") + c.get(b"/input.php", b"", b"POST")
    check("body: POST with an empty body, and with no Content-Length", [body([r])[:7] for r in rs] == [b"POST 0 "] * 2, repr(rs))
    rs = c.get(b"/early.php", b"Content-Type: x/y\r\n", b"POST", raw * 5)
    check("body: script that ignores 1 MB of body does not deadlock", body(rs) == b"x" * 300000)

    # Framing: exactly the announced bytes are the body, and the rest is the next request.
    req = b"POST /input.php HTTP/1.1\r\n" + H + b"Content-Length: 5\r\n\r\nhello"
    last = b"GET /static.txt HTTP/1.1\r\n" + H + CL + b"\r\n"
    rs = c.http(req + req + last)
    check("body: pipelined POST, POST, GET", [body([r])[:7] for r in rs] == [b"POST 5 ", b"POST 5 ", b"plain\n"], repr(rs)[:400])
    inner = b"GET /long.php HTTP/1.1\r\n" + H + b"\r\n"
    rs = c.http(b"POST /input.php HTTP/1.1\r\n" + H + b"Content-Length: %d\r\n\r\n" % len(inner) + inner + last)
    check("body: a request inside a body is not a request", len(rs) == 2 and body(rs, 1) == b"plain\n", repr(rs)[:400])
    for path, m, want, name in [
        (b"/static.txt", b"POST", 405, "POST to a static file"), (b"/static.txt", b"GET", 413, "GET with a body, static file"),
        (b"/nope.php", b"POST", 404, "POST to a missing script"), (b"/src/x.inc", b"POST", 403, "POST to a refused name"),
        (b"/sub", b"POST", 308, "POST to a directory without slash"), (b"/long.php", b"TRACE", 405, "TRACE"),
        (b"/long.php", b"BREW", 501, "unknown method"),
    ]:
        rs = c.http(m + b" " + path + b" HTTP/1.1\r\n" + H + b"Content-Length: %d\r\n\r\n" % len(inner) + inner)
        check("body: %s -> %d, unread body closes the connection" % (name, want),
              len(rs) == 1 and status(rs) == want and hdr(rs, "connection") == "close", repr(rs)[:300])
    rs = c.http(b"POST /input.php HTTP/1.1\r\n" + H + b"Content-Length: 8388609\r\n\r\n")
    check("body: over 8 MB -> 413 without reading it", len(rs) == 1 and status(rs) == 413 and hdr(rs, "connection") == "close")
    rs = c.http(b"POST /input.php HTTP/1.1\r\n" + H + b"Transfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n0\r\n\r\n" + inner)
    check("body: Transfer-Encoding with Content-Length -> 501 and close", len(rs) == 1 and status(rs) == 501)
    rs = c.http(b"POST /input.php HTTP/1.1\r\n" + H + b"Content-Length: 5\r\nContent-Length: 6\r\n\r\nhello!")
    check("body: conflicting Content-Length -> 400", len(rs) == 1 and status(rs) == 400)
    rs = c.http(b"POST /input.php HTTP/1.1\r\n" + H + b"Content-Length: 10\r\n\r\nhello")
    check("body: cut-off body never reaches the script", not [r for r in rs if r["status"] == 200], repr(rs)[:300])
    # A client that waits for 100 Continue must get it before it sends the body.
    p = subprocess.Popen([c.openssl, "s_client", "-connect", "127.0.0.1:%d" % c.port, "-CAfile", c.ca, "-quiet",
                          "-nocommands"] + CNSA, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    p.stdin.write(b"POST /input.php HTTP/1.1\r\n" + H + b"Expect: 100-continue\r\nContent-Length: 5\r\n" + CL + b"\r\n")
    p.stdin.flush()
    first = os.read(p.stdout.fileno(), 4096)
    out = p.communicate(b"hello", 20)[0]
    check("body: Expect: 100-continue", first == b"HTTP/1.1 100 Continue\r\n\r\n" and b"200 OK" in out and b"POST 5 " in out,
          repr((first, out[:200])))
    rs = c.http(b"POST /static.txt HTTP/1.1\r\n" + H + b"Expect: 100-continue\r\nContent-Length: 5\r\n\r\n")
    check("body: no 100 when the body is not wanted", [r["status"] for r in rs] == [405])


def response_tests(c):
    rs = c.get(b"/cookies.php", b"Cookie: x=1\r\nCookie: y=2\r\n")
    check("response: two Set-Cookie fields, both cookies read", len(rs[0]["headers"].get("set-cookie", [])) == 2 and
          js(rs) == {"x": "1", "y": "2"}, repr(rs)[:300])
    rs = c.get(b"/redirect.php")
    check("response: Location -> 302", status(rs) == 302 and hdr(rs, "location") == "/long.php")
    rs = c.get(b"/404.php")
    check("response: the script's 404 with its own page", rs[0]["line"] == "HTTP/1.1 404 Not Found" and body(rs) == b"custom not found")
    rs = c.get(b"/teapot.php")
    check("response: the script's reason phrase", rs[0]["line"] == "HTTP/1.1 418 Short And Stout" and body(rs) == b"tea", repr(rs))
    for n in (b"204", b"304"):
        rs = c.http(b"GET /" + n + b".php HTTP/1.1\r\n" + H + b"\r\nGET /static.txt HTTP/1.1\r\n" + H + CL + b"\r\n")
        check("response: %s has no body or framing" % n.decode(), [r["status"] for r in rs] == [int(n), 200] and
              not {"content-length", "transfer-encoding"} & set(rs[0]["headers"]), repr(rs)[:300])
    rs = c.get(b"/length.php")
    check("response: the script's Content-Length", hdr(rs, "content-length") == "5" and "transfer-encoding" not in rs[0]["headers"]
          and body(rs) == b"hello")
    rs = c.http(b"GET /over.php HTTP/1.1\r\n" + H + b"\r\nGET /static.txt HTTP/1.1\r\n" + H + CL + b"\r\n")
    check("response: bytes past Content-Length are dropped", [body([r]) for r in rs] == [b"hello", b"plain\n"], repr(rs)[:300])
    rs = c.http(b"GET /short.php HTTP/1.1\r\n" + H + b"\r\nGET /static.txt HTTP/1.1\r\n" + H + CL + b"\r\n")
    check("response: short of Content-Length -> connection cut", len(rs) == 1 and not rs[0]["complete"], repr(rs)[:300])
    rs = c.get(b"/ours.php")
    h = rs[0]["headers"]
    check("response: connection fields and Server stay ours", h.get("server") == [SERVER_HEADER] and h.get("connection") == ["close"]
          and h.get("transfer-encoding") == ["chunked"] and "keep-alive" not in h and len(h["date"]) == 1 and h["date"] != ["never"]
          and h.get("x-mine") == ["yes"], repr(h))
    rs = c.get(b"/length.php", method=b"HEAD")
    rs2 = c.http(b"HEAD /long.php HTTP/1.1\r\n" + H + b"\r\nGET /static.txt HTTP/1.1\r\n" + H + CL + b"\r\n", head=[True, False])
    check("response: HEAD has no body", status(rs) == 200 and hdr(rs, "content-length") == "5" and len(rs) == 1 and
          [r["status"] for r in rs2] == [200, 200] and body(rs2, 1) == b"plain\n", repr((rs, rs2))[:400])
    rs = c.http(b"GET /long.php HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /long.php HTTP/1.0\r\n\r\n")
    check("response: HTTP/1.0 is not chunked; the close ends it", len(rs) == 1 and hdr(rs, "transfer-encoding") is None and
          hdr(rs, "connection") == "close" and body(rs) == b"long tag", repr(rs)[:300])
    rs = c.http(b"GET /length.php HTTP/1.0\r\nConnection: keep-alive\r\n\r\nGET /length.php HTTP/1.0\r\n\r\n")
    check("response: HTTP/1.0 keep-alive when the length is known", [body([r]) for r in rs] == [b"hello"] * 2)
    want = b"".join(bytes([65 + i % 26]) * 65536 for i in range(320))
    check("response: 20 MB of output intact", body(c.get(b"/big.php", timeout=60)) == want)
    for path, m, want, allow in [(b"/long.php", b"OPTIONS", 204, "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
                                 (b"/sub/", b"OPTIONS", 204, "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS"),
                                 (b"/static.txt", b"OPTIONS", 204, "GET, HEAD, OPTIONS")]:
        rs = c.get(path, method=m)
        check("response: OPTIONS %s" % path.decode(), status(rs) == want and hdr(rs, "allow") == allow, repr(rs))
    rs = c.get(b"/fatal.php")
    check("response: fatal PHP error -> 500", status(rs) == 500 and b"undefined_function" not in body(rs), repr(rs)[:300])
    check("response: syntax error -> 500", status(c.get(b"/syntax.php")) == 500)
    rs = c.http(b"".join(b"GET /echo.php HTTP/1.1\r\n" + H + b"\r\n" for _ in range(20)) +
                b"GET /echo.php HTTP/1.1\r\n" + H + CL + b"\r\n")
    check("response: 21 scripts over one connection", [body([r]) for r in rs] == [b"42"] * 21)
    with concurrent.futures.ThreadPoolExecutor(40) as ex:
        got = list(ex.map(lambda i: js(c.get(b"/get.php?i=%d" % i)).get("i"), range(80)))
    check("response: 80 scripts, 40 at a time, none mixed up", got == [str(i) for i in range(80)], repr(got))


def alive(pid):
    try:
        with open("/proc/%d/stat" % pid) as f:
            return f.read().rsplit(")", 1)[1].split()[0] != "Z"
    except OSError:
        return False


def wait_for(cond, secs):
    end = time.time() + secs
    while time.time() < end:
        if cond():
            return True
        time.sleep(0.1)
    return False


def hang_pid(tag):
    path = "/tmp/PQCphp-pid-" + tag
    wait_for(lambda: os.path.exists(path) and os.path.getsize(path) > 0, 10)
    with open(path) as f:
        pid = int(f.read())
    os.unlink(path)
    return pid


def process_tests(args, opts, www):
    s, c = start(args, opts, www, ["-t", "2"])
    tag = "%d-" % os.getpid()

    def silent():
        t = time.time()
        rs = c.get(b"/hang.php?id=" + tag.encode() + b"a")
        dt, pid = time.time() - t, hang_pid(tag + "a")
        check("process: silent script -> 504 and killed", status(rs) == 504 and 1.5 < dt < 8 and not alive(pid), "%r %.1f" % (rs, dt))

    def partial():
        rs = c.get(b"/hangbody.php")
        check("process: timeout after output started -> cut, not completed",
              status(rs) == 200 and len(body(rs)) == 5000 and not rs[0]["complete"], repr(rs)[-200:])

    def background():
        t = time.time()
        rs = c.get(b"/background.php")
        check("process: background children do not hold up the response", body(rs) == b"done" and rs[0]["complete"] and
              time.time() - t < 6, "%r %.1f" % (rs, time.time() - t))

    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        for f in [ex.submit(silent), ex.submit(partial), ex.submit(background)]:
            f.result()

    s, c = start(args, opts, www)

    def tls(path):
        p = subprocess.Popen([c.openssl, "s_client", "-connect", "127.0.0.1:%d" % c.port, "-CAfile", c.ca, "-quiet",
                              "-nocommands"] + CNSA, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        p.stdin.write(b"GET " + path + b" HTTP/1.1\r\n" + H + CL + b"\r\n")
        p.stdin.flush()
        return p

    p = tls(b"/stream.php")
    t, got = time.time(), b""
    while b"first" not in got:
        d = os.read(p.stdout.fileno(), 4096)
        if not d:
            break
        got += d
    dt = time.time() - t
    rest = p.communicate(timeout=20)[0]
    check("process: output is sent as the script flushes it", b"first" in got and b"second" not in got and dt < 2.5 and
          rest.endswith(b"6\r\nsecond\r\n0\r\n\r\n"), "%r %.1f %r" % (got[-50:], dt, rest))

    p = tls(b"/tick.php?id=" + tag.encode() + b"b")
    pid = hang_pid(tag + "b")
    running = alive(pid)
    p.kill()
    p.communicate()
    check("process: script is stopped when its client vanishes", running and wait_for(lambda: not alive(pid), 5) and
          wait_for(lambda: "client went away" in s.logtext(), 2), s.logtext()[-300:])

    p = tls(b"/hang.php?id=" + tag.encode() + b"c")
    pid = hang_pid(tag + "c")
    with open("/proc/%d/stat" % pid) as f:
        parent = int(f.read().rsplit(")", 1)[1].split()[1])
    os.kill(parent, signal.SIGKILL)
    check("process: script dies with its connection process", wait_for(lambda: not alive(pid), 5))
    p.kill()
    p.communicate()

    rs = c.get(b"/die.php")
    check("process: script killed midway -> cut, not completed", status(rs) == 200 and not rs[0]["complete"], repr(rs)[-200:])
    check("process: script killed before output -> 502", status(c.get(b"/dieearly.php")) == 502)
    c.get(b"/log.php")
    time.sleep(0.2)
    log = s.logtext()
    check("process: stderr goes to the log, escaped, a line each", re.search(r"php: line one\n", log) and
          re.search(r"php: 2026-01-01T00:00:00Z \[1\] forged \\x1b\[31m\n", log) and re.search(r"php: no newline\n", log) and
          "\x1b" not in log and not re.search(r"^2026-01-01", log, re.M), log[-500:])
    o = js(c.get(b"/steal.php?key=" + os.path.join(opts.good, "key.pem").encode()))
    check("process: script cannot open the server's memory", o and not (o["mem"] or o["maps"] or o["environ"] or o["fd/3"]), repr(o))
    fds = {k: v for k, v in o.get("fds", {}).items() if v and int(k) > 2}
    check("process: script inherits no socket", o and not [v for v in fds.values() if v.startswith("socket:")], repr(fds))
    if os.geteuid() == 0:
        check("process: root-only key cannot be read by a script", o.get("key") is False, repr(o))
        w = js(c.get(b"/whoami.php"))
        check("process: script runs unprivileged", w and w["uid"] != 0 and w["euid"] != 0 and 0 not in w["groups"], repr(w))


def mock_tests(args, opts):
    """A stand-in php-cgi that prints the script file as is: any CGI output we like."""
    fake = os.path.join(opts.tmp, "fake-cgi")
    with open(fake, "w") as f:
        f.write('#!/bin/sh\n[ "$1" = -n ] && { echo "PHP 0 (cgi-fcgi)"; exit; }\nexec cat "$SCRIPT_FILENAME"\n')
    os.chmod(fake, 0o755)
    ct = b"Content-Type: text/plain\r\n"
    good = {
        "lf": (b"Content-Type: text/plain\nX: y\n\nbody", 200, b"body"),
        "nofields": (b"\r\nbody", 200, b"body"),
        "status": (b"Status: 299\r\n" + ct + b"\r\nb", 299, b"b"),
        "location": (b"Location: /x\r\n\r\n", 302, b""),
        "utf8": (ct + "X: é\r\n\r\n".encode() + b"b", 200, b"b"),
        "bigfields": (ct + b"".join(b"X-%d: %s\r\n" % (i, b"v" * 1000) for i in range(60)) + b"\r\nb", 200, b"b"),
        "crlfbody": (ct + b"\r\n\r\n\r\nb", 200, b"\r\n\r\nb"),
    }
    bad = {
        "nothing": b"", "nohead": b"just text", "unfinished": ct, "badline": ct + b"nonsense\r\n\r\nb",
        "fold": ct + b" folded\r\n\r\nb", "space": b"Content-Type : x\r\n\r\nb", "barecr": ct + b"X: a\rb: c\r\n\r\nb",
        "nul": ct + b"X: a\0b\r\n\r\nb", "status1": b"Status: 101 Switching\r\n\r\n", "status2": b"Status: 20\r\n\r\n",
        "status3": b"Status: 2000\r\n\r\n", "status4": b"Status: 600 x\r\n\r\n", "twostatus": b"Status: 200\r\nStatus: 404\r\n\r\n",
        "badlength": b"Content-Length: -1\r\n\r\nb", "twolengths": b"Content-Length: 1\r\nContent-Length: 1\r\n\r\nb",
        "hugelength": b"Content-Length: 99999999999999999999\r\n\r\nb", "twotypes": ct + ct + b"\r\nb",
        "toobig": ct + b"X: " + b"v" * 70000 + b"\r\n\r\nb",
    }
    root = os.path.join(opts.tmp, "mock")
    os.mkdir(root)
    write_tree(root, dict({k + ".php": v[0] for k, v in good.items()}, **{k + ".php": v for k, v in bad.items()}))
    s = rt.Server(args, opts, root, os.path.join(opts.good, "cert.pem"), os.path.join(opts.good, "key.pem"), ["-P", fake])
    servers.append(s)
    check("cgi: server starts with a stand-in php-cgi", s.wait_ready(), s.logtext()[-300:])
    c = PhpClient(args.openssl, os.path.join(opts.good, "ca.pem"), s.port)
    for name, (_, st, b) in good.items():
        rs = c.get(b"/" + name.encode() + b".php")
        check("cgi: %s -> %d" % (name, st), status(rs) == st and body(rs) == b and rs[0]["complete"], repr(rs)[:300])
    follow = b"GET /lf.php HTTP/1.1\r\n" + H + CL + b"\r\n"
    for name in bad:
        rs = c.http(b"GET /" + name.encode() + b".php HTTP/1.1\r\n" + H + b"\r\n" + follow)
        check("cgi: %s -> 502, connection still good" % name, [r["status"] for r in rs] == [502, 200] and
              body(rs) == b"502 Bad Gateway\n", repr(rs)[:300])


def option_tests(args, opts, www):
    s, c = start(args, opts, www, ["-m", "1"])
    rs = c.get(b"/input.php", b"", b"POST", b"x" * (1 << 20))
    rs2 = c.http(b"POST /input.php HTTP/1.1\r\n" + H + b"Content-Length: 1048577\r\n\r\n")
    check("options: -m 1", status(rs) == 200 and status(rs2) == 413)
    if os.access("/usr/bin/php-cgi", os.X_OK) or os.access("/usr/local/bin/php-cgi", os.X_OK):
        s, c = start(args, opts, www, php=False)
        check("options: finds php-cgi by itself", body(c.get(b"/echo.php")) == b"42")
    for php, msg in [("/bin/true", "not a working php-cgi"), ("/nonexistent", "not a working php-cgi"),
                     ("php-cgi", "absolute path"), (shutil.which("php"), "not a working php-cgi")]:
        if php is None:
            continue
        s = rt.Server(args, opts, www, os.path.join(opts.good, "cert.pem"), os.path.join(opts.good, "key.pem"), ["-P", php])
        servers.append(s)
        try:
            rc = s.proc.wait(15)
        except subprocess.TimeoutExpired:
            rc = None
        check("options: refuses -P %s" % php, rc == 1 and msg in s.logtext(), s.logtext()[-300:])
    shutil.copy(os.path.join(opts.good, "key.pem"), os.path.join(opts.good, "open.pem"))
    os.chmod(os.path.join(opts.good, "open.pem"), 0o644)
    s, _ = start(args, opts, www, key="open.pem")
    check("options: warns when scripts can read the key", "scripts run as this user and can read" in s.logtext())
    if os.geteuid() == 0:
        s, _ = start(args, opts, www)
        check("options: no such warning for a root-only key", "scripts run as" not in s.logtext())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True)
    ap.add_argument("--openssl", required=True)
    ap.add_argument("--client", help="PQCurl, to fetch the phpinfo() page with it too")
    ap.add_argument("--php", default="/usr/bin/php-cgi")
    ap.add_argument("--common", action="store_true", help="run tests/run_tests.py against this server")
    ap.add_argument("--quick", action="store_true", help="with --common: skip the ~60 s timeout tests")
    args = ap.parse_args()
    if args.common:
        rt.SERVER_HEADER = SERVER_HEADER
        sys.argv = [sys.argv[0], "--server", args.server, "--openssl", args.openssl] + ["--quick"] * args.quick
        rt.main()
        return
    args.server = os.path.abspath(args.server)
    args.client = args.client and os.path.abspath(args.client)
    os.environ["PQCTEST_SECRET"] = "x"

    class O:
        pass
    opts = O()
    opts.tmp = tempfile.mkdtemp(prefix="PQCphphttpd-test-")
    os.chmod(opts.tmp, 0o755)
    try:
        opts.good, _ = rt.make_pkis(opts, args.openssl)
        www = os.path.join(opts.tmp, "www")
        write_tree(www, dict(PAGES, **{"src/" + n: "<?php /* SECRETSRC */" for n in SOURCES + ["x.php.txt"]}))
        write_tree(opts.tmp, {"outside.php": "<?php echo 'SECRET outside';"})
        os.chmod(os.path.join(opts.good, "key.pem"), 0o600)
        os.mkdir(os.path.join(www, "dir.php"))
        os.chmod(os.path.join(www, "dir.php"), 0o755)
        os.chmod(os.path.join(www, "noread.php"), 0)
        for link, to in [("link.php", "long.php"), ("link.txt", "long.php"), ("linkdir", "sub"), ("out.php", "../outside.php")]:
            os.symlink(to, os.path.join(www, link))
        _, c = start(args, opts, www)
        page_tests(args, opts, c, www)
        env_tests(c)
        request_body_tests(c)
        response_tests(c)
        process_tests(args, opts, www)
        mock_tests(args, opts)
        option_tests(args, opts, www)
        wrong = [r for r in rt_responses if r[1] != [SERVER_HEADER]]
        check("server: every one of %d responses has the Server header" % len(rt_responses), rt_responses and not wrong, repr(wrong[:2]))
        time.sleep(0.3)
        logs = "".join(s.logtext() for s in servers)
        died = [l for l in logs.splitlines() if re.search("connection process .* died from signal", l) and "signal 9" not in l]
        check("server: no connection process crashed", not died and "Sanitizer" not in logs and "runtime error" not in logs, repr(died[:3]))
    finally:
        for s in servers:
            s.stop()
        shutil.rmtree(opts.tmp, ignore_errors=True)
    failed = [n for n, ok in rt.results if not ok]
    print("\n%d passed, %d failed" % (len(rt.results) - len(failed), len(failed)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
