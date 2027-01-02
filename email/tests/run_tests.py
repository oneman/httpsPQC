#!/usr/bin/env python3
# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests for mailbag and unbag.  usage: run_tests.py MAILBAG UNBAG [mailbag|unbag|both]"""
import base64
import glob
import os
import random
import re
import signal
import smtplib
import socket
import subprocess
import sys
import tempfile
import time
from email.message import EmailMessage

MAILBAG, UNBAG = (os.path.abspath(p) for p in sys.argv[1:3])
results = []


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, "" if ok else "  -- %r" % (detail,)), flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, *args):
        self.dir = tempfile.mkdtemp(dir=TMP)
        self.port = free_port()
        self.log = open(os.path.join(TMP, "log-%d" % self.port), "w+b")
        self.p = subprocess.Popen([MAILBAG, "-b", "127.0.0.1", "-p", str(self.port), *args, self.dir],
                                  stdout=self.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port)).close()
                break
            except OSError:
                time.sleep(0.05)

    def files(self):
        return sorted(glob.glob(self.dir + "/*.eml"), key=os.path.getmtime)

    def hidden(self):
        return [f for f in os.listdir(self.dir) if f.startswith(".")]

    def text(self):
        with open(self.log.name, "rb") as f:
            return f.read()

    def stop(self):
        self.p.send_signal(signal.SIGTERM)
        return self.p.wait(10)


class Raw:
    """Sends bytes, reads replies."""
    def __init__(self, srv, greet=True):
        self.s = socket.create_connection(("127.0.0.1", srv.port), timeout=10)
        self.s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.f = self.s.makefile("rb")
        self.banner = self.reply()
        if greet:
            self.cmd(b"EHLO test.example")

    def reply(self):
        while True:
            line = self.f.readline()
            if line[3:4] != b"-":
                return line.decode("latin-1")

    def cmd(self, b):
        self.s.sendall(b + b"\r\n")
        return self.reply()

    def start(self, sender=b"a@b.example", to=b"me@ours.example"):
        self.cmd(b"MAIL FROM:<" + sender + b">")
        self.cmd(b"RCPT TO:<" + to + b">")
        return self.cmd(b"DATA")

    def close(self):
        self.f.close()
        self.s.close()


def split_stored(path):
    """Our lines, and the message as it was sent."""
    with open(path, "rb") as f:
        data = f.read()
    m = re.match(rb"Return-Path: <.*>\r\n(?:Delivered-To: .*\r\n)+Received: .*\r\n\t.*\r\n", data)
    return (m.group(0), data[m.end():]) if m else (b"", data)


def test_mailbag():
    s = Server("-d", "ours.example", "-d", "other.example", "-m", "1")
    c = Raw(s, greet=False)
    check("banner names the server", c.banner.startswith("220 mail.ours.example "), c.banner)
    check("MAIL before HELO", c.cmd(b"MAIL FROM:<a@b>").startswith("503"))
    check("HELO", c.cmd(b"HELO x").startswith("250"))
    check("RCPT before MAIL", c.cmd(b"RCPT TO:<a@ours.example>").startswith("503"))
    check("DATA before RCPT", c.cmd(b"DATA").startswith("503"))
    check("commands in any case", c.cmd(b"mail from:<a@b.example> BODY=8BITMIME").startswith("250"))
    check("second MAIL", c.cmd(b"MAIL FROM:<a@b.example>").startswith("503"))
    check("no relaying", c.cmd(b"RCPT TO:<x@elsewhere.example>").startswith("550"))
    check("no relaying by %", c.cmd(b"RCPT TO:<x%elsewhere.example@nope.example>").startswith("550"))
    check("a domain that only ends like ours", c.cmd(b"RCPT TO:<x@notours.example>").startswith("550"))
    check("domain in any case", c.cmd(b"RCPT TO:<x@OURS.example>").startswith("250"))
    check("bare postmaster", c.cmd(b"RCPT TO:<postmaster>").startswith("250"))
    check("space after the colon", c.cmd(b"RCPT TO: <y@other.example>").startswith("250"))
    check("RSET forgets", c.cmd(b"RSET").startswith("250") and c.cmd(b"DATA").startswith("503"))
    check("unknown command", c.cmd(b"STARTTLS").startswith("500"))
    check("control bytes", c.cmd(b"MAIL FROM:<a\x1b[31m@b>").startswith("500"))
    check("QUIT", c.cmd(b"QUIT").startswith("221") and c.f.read() == b"")
    c.close()

    body = (b"Subject: dots\r\n\r\n.\r\n..\r\n.hidden\r\nbare\nlf\n.\nstill here\r\r\n\xff\x00 bytes\r\n"
            + b"x" * 200000 + b"\r\n\r\n")
    c = Raw(s)
    check("DATA", c.start().startswith("354"))
    stuffed = re.sub(rb"(^|(?<=\r\n))\.", b"..", body)
    r = c.cmd(stuffed + b".")
    f = s.files()
    check("stored", r.startswith("250") and len(f) == 1, (r, f))
    top, got = split_stored(f[0])
    check("message kept byte for byte, bare LF . LF inside", got == body, (len(got), len(body)))
    check("envelope on top", top.startswith(b"Return-Path: <a@b.example>\r\nDelivered-To: me@ours.example\r\n"
                                            b"Received: from test.example ([127.0.0.1])"), top)
    check("readable by the owner only", os.stat(f[0]).st_mode & 0o777 == 0o600)
    check("reply names the file", os.path.basename(f[0]) in r, r)

    # One byte at a time, then a second message on the same connection, pipelined.
    c.start()
    for ch in b"Subject: slow\r\n\r\n..a\r\n.\r\n":
        c.s.sendall(bytes([ch]))
    check("a byte at a time", c.reply().startswith("250") and split_stored(s.files()[-1])[1]
          == b"Subject: slow\r\n\r\n.a\r\n")
    c.s.sendall(b"MAIL FROM:<>\r\nRCPT TO:<me@ours.example>\r\nDATA\r\n")
    got = [c.reply()[:3] for _ in range(3)]
    c.s.sendall(b"hi\r\n.\r\nNOOP\r\nQUIT\r\n")
    got += [c.reply()[:3] for _ in range(3)]
    check("pipelining, and the empty sender", got == ["250", "250", "354", "250", "250", "221"], got)
    c.close()
    c = Raw(s)
    c.s.sendall(b"NOOP\r\n" * 5000)
    check("5000 commands at once", all(c.reply().startswith("250") for _ in range(5000)))
    c.start()
    check("empty message", c.cmd(b".").startswith("250"))
    n = len(s.files())

    c.start()
    r = c.cmd(b"x" * 1500000 + b"\r\n.")
    check("too big", r.startswith("552") and len(s.files()) == n, r)
    check("usable after that", c.cmd(b"NOOP").startswith("250"))
    check("announced as too big", c.cmd(b"MAIL FROM:<a@b.example> SIZE=99999999").startswith("552"))
    check("line too long", c.cmd(b"NOOP " + b"x" * 100000).startswith("500"))
    check("and then back in step", c.cmd(b"NOOP").startswith("250"))
    c.start()
    try:
        for _ in range(100):
            c.s.sendall(b"y" * 100000)
        gone = c.f.read() == b""
    except OSError:
        gone = True
    check("hangs up on a flood", gone)
    c.close()

    c = Raw(s)
    c.start()
    c.s.sendall(b"half a mess")
    time.sleep(0.2)
    check("unfinished mail is hidden", len(s.hidden()) == 1 and len(s.files()) == n, s.hidden())
    c.close()
    time.sleep(0.3)
    check("and thrown away when the sender leaves", s.hidden() == [] and len(s.files()) == n, s.hidden())

    c = Raw(s)
    got = [c.cmd(b"GET / HTTP/1.1")[:3] for _ in range(20)]
    check("gives up after 20 errors", got == ["500"] * 19 + ["421"] and c.f.read() == b"", got)
    c.close()
    c = Raw(s)
    c.cmd(b"MAIL FROM:<a@b.example>")
    got = [c.cmd(b"RCPT TO:<u%d@ours.example>" % i)[:3] for i in range(101)]
    check("100 recipients, not 101", got == ["250"] * 100 + ["452"], got[-2:])
    c.close()

    time.sleep(0.2)
    many = [Raw(s) for _ in range(20)]
    with socket.create_connection(("127.0.0.1", s.port), timeout=5) as x:
        check("21st connection from one address", x.recv(100).startswith(b"421"))
    for x in many:
        x.close()
    time.sleep(0.2)

    rnd = random.Random(1)
    words = [b"MAIL FROM:", b"RCPT TO:", b"DATA\r\n", b"<", b">", b"a@ours.example", b"\r\n", b".\r\n", b"\r", b"\n",
             b"EHLO x\r\n", b"RSET\r\n", b"\"", b"\\", b" ", b"SIZE=", b"\0", b"\xc2\x9b", b"." * 9, b"z" * 3000]
    for _ in range(300):
        try:
            with socket.create_connection(("127.0.0.1", s.port), timeout=5) as x:
                x.sendall(b"".join(rnd.choice(words) for _ in range(rnd.randrange(60))))
        except OSError:
            pass
    time.sleep(0.3)
    check("alive after noise", s.p.poll() is None and Raw(s).banner.startswith("220"), s.text()[-800:])
    check("no escape codes in the log", not re.search(rb"[\x00-\x09\x0b-\x1f\x7f]|\xc2[\x80-\x9f]", s.text()))
    c = Raw(s)
    c.start()
    c.s.sendall(b"half")
    time.sleep(0.2)
    check("stops cleanly", s.stop() == 0 and s.hidden() == [], (s.hidden(), s.text()[-800:]))
    c.close()

    s = Server()
    with smtplib.SMTP("127.0.0.1", s.port, "test.example", timeout=10) as c:
        c.sendmail("a@b.example", ["any@where.example"], b"Subject: x\r\n\r\nhi\r\n")
    check("without -d, mail for anyone", len(s.files()) == 1)
    os.chmod(s.dir, 0o500)
    if os.geteuid() != 0:
        c = Raw(s)
        r = c.start()
        check("cannot write: try again later", r.startswith("451"), r)
        c.close()
    os.chmod(s.dir, 0o700)
    s.stop()
    p = subprocess.run([MAILBAG, "-p", "0"], capture_output=True)
    check("bad port", p.returncode == 1 and b"bad port" in p.stderr)
    p = subprocess.run([MAILBAG, "-b", "127.0.0.1", "-p", str(free_port()), TMP + "/none"], capture_output=True)
    check("no such directory", p.returncode == 1, p.stderr)


count = 0


def unbag(data, name=None):
    """Returns {file name: bytes}."""
    global count
    count += 1
    path = os.path.join(TMP, name or "m%d.eml" % count)
    with open(path, "wb") as f:
        f.write(data)
    p = subprocess.run([UNBAG, path], capture_output=True, timeout=60)
    d = path[:-4]
    if p.returncode != 0 or not os.path.isdir(d):
        return {"error": p.stderr}
    return {n: open(os.path.join(d, n), "rb").read() for n in os.listdir(d)}


def body(text):
    return (b"\n" + text).split(b"\n\n", 1)[1]


def test_unbag():
    png = bytes(random.Random(2).randrange(256) for _ in range(5000))
    m = EmailMessage()
    m["From"] = "Jos\u00e9 \u00d1and\u00fa <jose@b.example>"
    m["To"] = "me@ours.example"
    m["Subject"] = "Gr\u00fc\u00dfe \u2014 " + "\u65e5\u672c\u8a9e " * 20
    m.set_content("Hello \u20ac\n=three=\n" + "long " * 60 + "\n")
    m.add_alternative("<p>Hello <b>\u20ac</b></p>", subtype="html")
    m.add_attachment(png, maintype="image", subtype="png", filename="pic.png")
    m.add_attachment(b"%PDF", maintype="application", subtype="pdf", filename="\u8acb\u6c42\u66f8 " * 12 + ".pdf")
    m.add_attachment(b"two", maintype="image", subtype="png", filename="pic.png")
    for eol in "\n", "\r\n":
        got = unbag(m.as_bytes(policy=m.policy.clone(linesep=eol)))
        t = got.get("message.txt", b"").decode()
        k = "LF" if eol == "\n" else "CRLF"
        check(k + ": headers", "From: Jos\u00e9 \u00d1and\u00fa <jose@b.example>\n" in t and
              "Subject: Gr\u00fc\u00dfe \u2014 \u65e5\u672c\u8a9e \u65e5" in t, t[:300])
        check(k + ": text", "\n\nHello \u20ac\n=three=\n" + "long " * 60 + "\n" in t, t)
        check(k + ": html", got.get("body.html", b"").decode("utf-8-sig").strip() == "<p>Hello <b>\u20ac</b></p>", got.keys())
        check(k + ": attachments", got.get("pic.png") == png and got.get("pic-2.png") == b"two" and
              got.get("\u8acb\u6c42\u66f8 " * 12 + ".pdf") == b"%PDF" and len(got) == 5, got.keys())
        check(k + ": list of files", "pic-2.png, 3 bytes, image/png" in t, t[-300:])

    def att(disp, ctype="application/octet-stream", data=b"DATA"):
        g = unbag(b"Content-Type: " + ctype.encode() + b"\nContent-Disposition: " + disp.encode("utf-8") + b"\n\n" + data)
        g.pop("message.txt", None)
        return list(g)
    for disp, want in (
            ('attachment; filename="../../etc/passwd"', "passwd"),
            ('attachment; filename="C:\\\\dir\\\\a.doc"', "a.doc"),
            ('attachment; filename=".bashrc"', "_bashrc"),
            ('attachment; filename="-rf"', "_rf"),
            ('attachment; filename=".."', "part-1.bin"),
            ('attachment; filename="a/"', "part-1.bin"),
            ('attachment; filename=""', "part-1.bin"),
            ('attachment', "part-1.bin"),
            ('attachment; filename="message.txt"', "message-2.txt"),
            ('attachment; filename="Body.HTML"', "Body-2.HTML"),
            ('attachment; filename="a;b=c.txt"; size=4', "a;b=c.txt"),
            ('attachment; filename=plain name.txt', "plain name.txt"),
            ('attachment; filename="=?utf-8?B?w6kudHh0?="', "\u00e9.txt"),
            ("attachment; filename*=iso-8859-1'en'%E9%2Ftmp%2Fx.txt", "x.txt"),
            ("attachment; filename=no.txt; filename*=utf-8''%e2%82%ac.txt", "\u20ac.txt"),
            ("attachment; filename*1*=%82%ac; filename*0*=utf-8''%e2; filename*2=\".txt\"", "\u20ac.txt"),
            ('attachment; filename="x\u202efdp.exe"', "xfdp.exe"),
            ('attachment; filename="%s.pdf"' % ("\u00e9" * 300), "\u00e9" * 88 + ".pdf"),
            ('attachment; filename="%2e%2e%2fx"', "%2e%2e%2fx")):
        got = att(disp)
        check("name " + disp[:60], got == [want], got)

    for name, head, raw, want in (
            ("latin-1", "text/plain; charset=iso-8859-1", b"caf\xe9 \x93q\x94", "caf\u00e9 \u201cq\u201d\n"),
            ("koi8-r", 'text/plain; charset="koi8-r"', "\u043f\u0440\u0438".encode("koi8-r"), "\u043f\u0440\u0438\n"),
            ("iso-2022-jp", "text/plain; charset=ISO-2022-JP", "\u65e5\u672c".encode("iso2022_jp"), "\u65e5\u672c\n"),
            ("big enough to need two rounds", "text/plain; charset=windows-1251",
             ("\u0436" * 9000).encode("cp1251"), "\u0436" * 9000 + "\n"),
            ("unknown charset", "text/plain; charset=x-made-up//TRANSLIT", b"caf\xe9", "caf\u00e9\n"),
            ("no charset, utf-8", "text/plain", "\u20ac".encode(), "\u20ac\n"),
            ("wrong utf-8", "text/plain; charset=utf-8", b"a\xffb\xc3", "a\ufffdb\ufffd\n"),
            ("terminal codes", "text/plain", b"a\x1b[2Jb\xc2\x9bc\x07", "a?[2Jb?c?\n"),
            ("no type", "nonsense", b"hi", "hi\n"),
            ("html only", "text/html",
             b"<html><head><title>t</title><style>p{}</style></head><body><p>One&nbsp;&amp; two<br>three &#8364;"
             b"&#x41; <!-- no --><script>x<y</script></p><ul><li>a<li>b</ul>1 < 2 &bogus; <unfinished",
             "One & two\nthree \u20acA\n- a\n- b\n1 < 2 &bogus;\n")):
        got = unbag(b"Content-Type: " + head.encode() + b"\n\n" + raw)
        t = body(got.get("message.txt", b"\n\n")).decode()
        check("text " + name, t == want, t[:200])

    def text(data):
        return unbag(data).get("message.txt", b"?").decode("utf-8", "replace")
    check("encoded words: halves of a character joined, spaces between dropped",
          "Subject: a \u20acb c\n" in text(b"Subject: a =?utf-8?B?4oI=?=\r\n =?UTF-8?Q?=ACb?= c\r\n\r\n"))
    check("encoded words: two charsets", "Subject: \u00e9\u0436!\n" in
          text(b"Subject: =?iso-8859-1?q?=E9?= =?koi8-r?Q?=D6?=!\n\n"))
    check("encoded words: underscores, broken ones left alone", "Subject: a b =?utf-8?X?c?= =?x\n" in
          text(b"Subject: =?utf-8?q?a_b?= =?utf-8?X?c?= =?x\n\n"))
    check("encoded words: no line breaks get in", "Subject: a  Bcc: x\n" in
          text(b"Subject: =?utf-8?q?a_=0D=0ABcc:_x?=\n\n"), )
    check("a header name isn't found in the text", text(b"From: a\n\nSubject: no\n") == "From: a\n\nSubject: no\n")
    check("quoted-printable", body(text(b"Content-Transfer-Encoding: Quoted-Printable\n\na=3Db=\r\nc= \nd=zz =").encode())
          == b"a=bcd=zz \n")

    inner = b"Subject: inner\n\nin there\n"
    got = unbag(b"Content-Type: multipart/mixed; boundary=\"b b\"\n\npreamble\n--b b\n\nfirst\n\n--b b  \n"
                b"Content-Type: message/rfc822\n\n" + inner + b"\n--b bb\nnot one\n--b b\nContent-Type: text/calendar\n\nCAL")
    check("forwarded mail, near-boundaries, and no end", got.get("part-1.eml") == inner + b"\n--b bb\nnot one" and
          got.get("part-2.ics") == b"CAL" and b"first\n" in got["message.txt"] and b"preamble" not in got["message.txt"], got)
    check("boundary that never comes: shown as it is",
          "stuff" in text(b"Content-Type: multipart/mixed; boundary=zz\n\nstuff\n"))
    check("empty file", list(unbag(b"")) == ["message.txt"])
    deep = b"".join(b"Content-Type: multipart/mixed; boundary=%d\n\n--%d\n" % (i, i) for i in range(5000)) + b"\nhi"
    check("5000 multiparts deep", "message.txt" in unbag(deep))
    wide = b"Content-Type: multipart/mixed; boundary=x\n\n" + b"--x\nContent-Type: a/b; name=f\n\n\n" * 3000
    got = unbag(wide)
    check("3000 attachments of one name", len(got) == 1001 and b"too many" in got["message.txt"], len(got))

    p = os.path.join(TMP, "again.eml")
    unbag(b"\n\none", "again.eml")
    r = subprocess.run([UNBAG, p], capture_output=True)
    check("a second run skips it", r.returncode == 0 and b"already" in r.stdout)
    r = subprocess.run([UNBAG, p + "x"], capture_output=True)
    check("no such file", r.returncode == 1 and not os.path.exists(p + "x.d"))
    os.mkdir(TMP + "/out")
    r = subprocess.run([UNBAG, "-o", TMP + "/out", p], capture_output=True)
    check("-o", os.path.exists(TMP + "/out/again/message.txt"), r.stderr)

    # Mangle real mail at random: nothing may crash, or land outside.
    rnd = random.Random(3)
    seeds = [m.as_bytes(), wide[:400], b"Content-Disposition: attachment; filename*0*=utf-8''%e2; filename*1=\"../x\"\n"
             b"Subject: =?utf-8?B?4oI=?= =?koi8-r?q?=D6_?=\n\n\xff", b"Content-Type: text/html\n\n<p>&#8364;<style>a</style><!-- -->&amp;<li>"]
    bits = [b"\n", b"\r\n", b"--", b"=", b"=?", b"?=", b"\"", b";", b"\\", b"'", b"%", b"*0*=", b"../", b"<", b"&#", b"\0", b"\xe2", b"\n\n"]
    os.mkdir(TMP + "/fuzz")
    os.mkdir(TMP + "/fuzz/out")
    bad = None
    for r in range(60):
        names = []
        for i in range(50):
            d = bytearray(rnd.choice(seeds))
            for _ in range(rnd.randrange(1, 12)):
                at = rnd.randrange(len(d) + 1)
                if rnd.random() < 0.6:
                    d[at:at + rnd.randrange(4)] = rnd.choice(bits)
                else:
                    del d[at:at + rnd.randrange(60)]
            names.append("%s/fuzz/%d-%d.eml" % (TMP, r, i))
            with open(names[-1], "wb") as f:
                f.write(d)
        p = subprocess.run([UNBAG, "-o", TMP + "/fuzz/out", *names], capture_output=True, timeout=120)
        if p.returncode != 0 and bad is None:
            bad = p.stderr[-1500:]
    check("3000 mangled mails", bad is None, bad)
    out = os.listdir(TMP + "/fuzz/out")
    check("each in its own directory", len(out) == 3000 and len(os.listdir(TMP + "/fuzz")) == 3001, len(out))


def test_both():
    s = Server("-d", "ours.example")
    data = os.urandom(3 << 20)
    m = EmailMessage()
    m["From"] = "a@b.example"
    m["Subject"] = "both"
    m.set_content(".\n..dots\n")
    m.add_attachment(data, maintype="application", subtype="zip", filename="big.zip")
    with smtplib.SMTP("127.0.0.1", s.port, "test.example", timeout=30) as c:
        c.send_message(m, "a@b.example", ["me@ours.example"])
    f = s.files()[0]
    r = subprocess.run([UNBAG, f], capture_output=True)
    d = f[:-4]
    check("sent, stored, unbagged: 3 MB attachment intact",
          r.returncode == 0 and open(d + "/big.zip", "rb").read() == data, r.stderr)
    check("and its text", b"\n\n.\n..dots\n" in open(d + "/message.txt", "rb").read())
    s.stop()


with tempfile.TemporaryDirectory() as TMP:
    for name, test in ("mailbag", test_mailbag), ("unbag", test_unbag), ("both", test_both):
        if sys.argv[3:] in ([], [name]):
            test()
print("%d/%d passed" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
