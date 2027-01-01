#!/usr/bin/env python3
# Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
# SPDX-License-Identifier: Apache-2.0
"""End-to-end tests for nsa.  usage: run_tests.py PATH_TO_NSA"""
import ipaddress
import os
import random
import socket
import struct
import subprocess
import sys
import tempfile
import time

NSA = os.path.abspath(sys.argv[1])
TY = {"A": 1, "NS": 2, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28, "HTTPS": 65, "ANY": 255, "CAA": 257}
results = []
LONG = "k=rsa; p=" + "A1b2" * 120                 # 489 bytes: two strings
CONF = """\
rawdod.com 1.1.1.1 ::1
site-verification=SDFSDF#3f
v=spf1 include:_spf.example.org ~all
_acme-challenge.rawdod.com
gfj9Xq-Rg85nM_token
www.rawdod.com 2.2.2.2
six.rawdod.com 2001:db8::6
mail.rawdod.com 9.9.9.9
a.deep.rawdod.com
deep text

# a comment
/* another */
RadCompany.US.
\t68.10.153.28
2600:8805:3e00:50::b2b   3.3.3.3
"rawdod.com is a friend"
big.radcompany.us
%s
only6.example 2001:db8::1
text.example
just text
sub.text.example 4.4.4.4
huge.example 5.5.5.5
%s
""" % (LONG, "\n".join("%d %s" % (i, "x" * 200) for i in range(8)))


def check(name, ok, detail=""):
    results.append(bool(ok))
    print("%s  %s%s" % ("PASS" if ok else "FAIL", name, "" if ok else "  -- %s" % (detail,)), flush=True)


def wname(s):
    return b"".join(bytes([len(x)]) + x.encode() for x in s.rstrip(".").split(".") if x) + b"\0"


def query(name, t, cls=1, edns=None, qid=0x1234, flags=0x0100, ver=0):
    q = struct.pack("!6H", qid, flags, 1, 0, 0, edns is not None) + wname(name) + struct.pack("!2H", TY.get(t, t), cls)
    return q + (b"\0" + struct.pack("!HHBBHH", 41, edns, 0, ver, 0, 0) if edns is not None else b"")


def rname(b, i):
    out, end = [], None
    for _ in range(128):
        if b[i] >= 0xC0:
            end = end or i + 2
            i = (b[i] & 0x3F) << 8 | b[i + 1]
        elif b[i] == 0:
            return ".".join(out), end or i + 1
        else:
            out.append(b[i + 1:i + 1 + b[i]].decode())
            i += 1 + b[i]
    raise ValueError("name loop")


class R:
    """A decoded reply; decoding anything malformed raises."""
    def __init__(self, b):
        self.raw = b
        self.id, self.flags, qd, *counts = struct.unpack("!6H", b[:12])
        self.rcode, self.aa, self.tc = self.flags & 15, bool(self.flags & 0x400), bool(self.flags & 0x200)
        i, self.q, self.sec, self.opt = 12, None, [], None
        for _ in range(qd):
            n, i = rname(b, i)
            self.q = (n,) + struct.unpack("!2H", b[i:i + 4])
            i += 4
        for c in counts:
            rrs = []
            for _ in range(c):
                n, i = rname(b, i)
                t, cl, ttl, ln = struct.unpack("!HHIH", b[i:i + 10])
                i += 10
                d, e = b[i:i + ln], i + ln
                assert len(d) == ln
                if t == 41:
                    self.opt = (cl, ttl)
                elif t in (1, 28):
                    d = str(ipaddress.ip_address(d))
                elif t == 2:
                    d, x = rname(b, i)
                    assert x == e
                elif t == 15:
                    h, x = rname(b, i + 2)
                    d = (struct.unpack("!H", d[:2])[0], h)
                    assert x == e
                elif t == 6:
                    m, x = rname(b, i)
                    r, x = rname(b, x)
                    d = (m, r) + struct.unpack("!5I", b[x:e])
                elif t == 16:
                    s, x = [], 0
                    while x < ln:
                        s.append(d[x + 1:x + 1 + d[x]])
                        x += 1 + d[x]
                    d = b"".join(s).decode()
                i = e
                if t != 41:
                    rrs.append((n, {v: k for k, v in TY.items()}[t], d))
            self.sec.append(rrs)
        assert i == len(b), "trailing bytes"
        self.an, self.au, self.ad = self.sec

    def data(self):
        return sorted(str(d) for _, _, d in self.an)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ask_raw(pkt, wait=3.0, host="127.0.0.1"):
    with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(wait)
        s.connect((host, PORT))             # so only replies from that address count
        s.send(pkt)
        try:
            return s.recv(65535)
        except socket.timeout:
            return None


def ask(name, t, **kw):
    return R(ask_raw(query(name, t, **kw)))


tmp = tempfile.TemporaryDirectory(prefix="nsa-test-")
conf = tmp.name + "/nsa.conf"
open(conf, "w").write(CONF)
PORT = free_port()
log = open(tmp.name + "/log", "wb")
srv = subprocess.Popen([NSA, "-p", str(PORT), conf], stdout=log, stderr=log)
for _ in range(100):
    try:
        if ask_raw(query("rawdod.com", "A"), 0.2):
            break
    except OSError:
        time.sleep(0.05)

# configured records and the fallback to the domain's addresses
for name, t, want in (
        ("rawdod.com", "A", ["1.1.1.1"]), ("rawdod.com", "AAAA", ["::1"]),
        ("radcompany.us", "A", ["3.3.3.3", "68.10.153.28"]), ("radcompany.us", "AAAA", ["2600:8805:3e00:50::b2b"]),
        ("www.rawdod.com", "A", ["2.2.2.2"]), ("www.rawdod.com", "AAAA", ["::1"]),
        ("six.rawdod.com", "A", ["1.1.1.1"]), ("six.rawdod.com", "AAAA", ["2001:db8::6"]),
        ("nope.rawdod.com", "A", ["1.1.1.1"]), ("x.y.www.rawdod.com", "A", ["1.1.1.1"]),
        ("_acme-challenge.rawdod.com", "A", ["1.1.1.1"]), ("nsa.rawdod.com", "AAAA", ["::1"]),
        ("_acme-challenge.rawdod.com", "TXT", ["gfj9Xq-Rg85nM_token"]), ("a.deep.rawdod.com", "TXT", ["deep text"]),
        ("rawdod.com", "TXT", ["site-verification=SDFSDF#3f", "v=spf1 include:_spf.example.org ~all"]),
        ("radcompany.us", "TXT", ["rawdod.com is a friend"]), ("big.radcompany.us", "TXT", [LONG]),
        ("rawdod.com", "ANY", ["1.1.1.1"])):
    r = ask(name, t, edns=1232)
    check("%s %s" % (name, t), r.rcode == 0 and r.aa and not r.tc and r.data() == want
          and all(n == name for n, _, _ in r.an), (r.rcode, r.an))

# generated records
r = ask("rawdod.com", "NS")
check("NS is nsa.DOMAIN with the domain's addresses", r.an == [("rawdod.com", "NS", "nsa.rawdod.com")]
      and r.ad == [("nsa.rawdod.com", "A", "1.1.1.1"), ("nsa.rawdod.com", "AAAA", "::1")], r.sec)
r = ask("radcompany.us", "MX")
check("MX is mail.DOMAIN with the domain's addresses", r.an == [("radcompany.us", "MX", (10, "mail.radcompany.us"))]
      and len(r.ad) == 3 and {n for n, _, _ in r.ad} == {"mail.radcompany.us"}, r.sec)
r = ask("rawdod.com", "MX")
check("MX uses mail.DOMAIN's own address if it is configured", r.ad[0][2] == "9.9.9.9" and r.ad[1][2] == "::1", r.ad)
r = ask("rawdod.com", "SOA")
soa = r.an[0][2]
check("SOA is nsa.DOMAIN and root.DOMAIN", soa[:2] == ("nsa.rawdod.com", "root.rawdod.com"), soa)
check("SOA serial is the config's date", str(soa[2])[:8] == time.strftime("%Y%m%d", time.gmtime(os.stat(conf).st_mtime)), soa)

# nothing to say
for name, t in (("nope.rawdod.com", "TXT"), ("www.rawdod.com", "NS"), ("www.rawdod.com", "MX"), ("www.rawdod.com", "SOA"),
                ("rawdod.com", "HTTPS"), ("rawdod.com", "CAA"), ("only6.example", "A"), ("text.example", "A"),
                ("text.example", "NS"), ("text.example", "MX")):
    r = ask(name, t)
    check("%s %s is empty, with the SOA" % (name, t), r.rcode == 0 and r.aa and not r.an and len(r.au) == 1
          and r.au[0][1] == "SOA", (r.rcode, r.sec))
r = ask("nope.text.example", "A")
check("a name below a domain without addresses is NXDOMAIN", r.rcode == 3 and len(r.au) == 1, r.rcode)
for name, kw in (("example.org", {}), ("com", {}), ("", {}), ("xrawdod.com", {}), ("rawdod.com", {"cls": 3}),
                 ("rawdod.com", {"cls": 255})):
    r = ask(name, "A", **kw)
    check("%s %s is REFUSED" % (name or ".", kw or ""), r.rcode == 5 and not r.aa and not any(r.sec), r.rcode)

# protocol
r = ask("RaWdOd.CoM", "A")
check("case is ignored, and kept in the reply", r.data() == ["1.1.1.1"] and r.q[0] == "RaWdOd.CoM", r.q)
r = ask("rawdod.com", "A", qid=0xBEEF, flags=0)
check("the id comes back; RD only if it was set; never RA", r.id == 0xBEEF and r.flags == 0x8400
      and ask("rawdod.com", "A").flags == 0x8500, hex(r.flags))
r = ask("rawdod.com", "A", edns=4096)
check("EDNS is answered, offering 1232", r.opt == (1232, 0), r.opt)
check("no EDNS in reply to none", ask("rawdod.com", "A").opt is None)
r = ask("rawdod.com", "A", edns=1232, ver=1)
check("EDNS version 1 is BADVERS", r.opt and r.opt[1] >> 24 == 1 and r.rcode == 0 and not r.an, r.opt)
for e, lim in ((None, 512), (100, 512), (900, 900), (65535, 1232)):
    r = ask("huge.example", "TXT", edns=e)
    check("a reply too big for %s is cut at %d with TC" % ("EDNS %s" % e if e else "no EDNS", lim),
          r.tc and len(r.raw) <= lim and lim - len(r.raw) < 230 and r.an, len(r.raw))
q = query("rawdod.com", "A")
r = R(ask_raw(q[:2] + b"\x20\x00" + q[4:]))
check("another opcode is NOTIMP", r.rcode == 4 and r.flags >> 11 & 15 == 4, hex(r.flags))
for name, p in (("no question", q[:4] + b"\0\0" + q[6:12]), ("two questions", q[:4] + b"\0\2" + q[6:]),
                ("a cut-off name", q[:16]), ("no type", q[:-4]), ("a compressed question", q[:12] + b"\xc0\x0c" + q[-4:]),
                ("a record that isn't there", q[:11] + b"\1" + q[12:]),
                ("a name over 255 bytes", q[:12] + (b"\x3f" + b"a" * 63) * 4 + b"\0" + q[-4:])):
    b = ask_raw(p)
    check("%s is FORMERR" % name, b and R(b).rcode == 1, b)
n253 = ".".join(["a" * 49] * 4 + ["b" * 42, "rawdod.com"])
check("the longest possible name works", ask(n253, "A").data() == ["1.1.1.1"] and len(wname(n253)) == 255, len(wname(n253)))
for name, p in (("a response", q[:2] + b"\x80\0" + q[4:]), ("11 bytes", q[:11]), ("an empty packet", b"")):
    check("%s gets no reply" % name, ask_raw(p, 0.4) is None)
check("IPv6", R(ask_raw(q, host="::1")).data() == ["1.1.1.1"])
check("replies come from the address that was asked", ask_raw(q, 1, host="127.0.0.9") is not None)

# hostile packets: it stays up, and every reply still decodes
rnd = random.Random(53)
bad = None
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(1)
    s.connect(("127.0.0.1", PORT))
    for i in range(6000):
        p = bytearray(query(rnd.choice(["rawdod.com", "a.b.huge.example", "x.y"]), rnd.choice(list(TY)),
                            edns=rnd.choice([None, 1232])))
        for _ in range(rnd.randrange(5)):
            p[rnd.randrange(len(p))] = rnd.choice([0, 0xC0, 0xFF, 12, rnd.randrange(256)])
        if i % 4 == 0:
            p = p[:rnd.randrange(len(p))] + rnd.randbytes(rnd.randrange(60))
        p[2:3] = bytes([p[2] & 0x7F]) if len(p) > 2 else b""
        s.send(p)
        if len(p) >= 12:
            try:
                b = s.recv(65535)
                if b[:2] != p[:2]:
                    bad = "wrong id"
                h = R.__new__(R)
                try:
                    h.__init__(b)
                except (UnicodeDecodeError, KeyError):
                    pass                    # odd bytes in an echoed name
            except Exception as e:
                bad = "%s %r for %s" % (type(e).__name__, e, p.hex())
                break
check("6,000 mangled packets", bad is None and srv.poll() is None and ask("rawdod.com", "A").an, bad)

srv.terminate()
check("stops cleanly", srv.wait(5) == 0, srv.returncode)
out = open(tmp.name + "/log", "rb").read()
text = out.decode("ascii", "replace")
check("the drawing is pure ASCII, without control characters", all(c == 10 or 32 <= c < 127 for c in out))
boxed = [x for x in text.splitlines() if x and x[0] in "|+"]
check("every box line is 78 wide", boxed and all(len(x) == 78 for x in boxed), [x for x in boxed if len(x) != 78][:3])
check("requests and replies are drawn", "QUESTION    rawdod.com. IN A " in text and "ANSWER      rawdod.com. 300 IN A 1.1.1.1" in text
      and "MX 10 mail.radcompany.us." in text and '"site-verification=SDFSDF#3f"' in text and "REFUSED" in text)

# configuration errors
for name, c, why in (
        ("text before a domain", "hello\n", "before the first domain"), ("an address before a domain", "1.1.1.1\n", "before the first"),
        ("a bad address after a name", "a.com 1.1.1.300\n", "only addresses"), ("a bad address alone", "a.com\n1.1.1.300\n", "bad address"),
        ("a bad IPv6 address", "a.com\n2001:db8:::1\n", "bad address"), ("address and text mixed", "a.com\n1.1.1.1 hi\n", "bad address"),
        ("a wildcard", "a.com 1.1.1.1\n*.a.com 1.1.1.1\n", "bad name"), ("an underscore name with an address", "_x.a.com 1.1.1.1\n", "hyphens"),
        ("a control character", "a.com\nhi\x07\n", "control"), ("an empty file", "\n", "no domains")):
    open(tmp.name + "/bad", "w").write(c)
    r = subprocess.run([NSA, "-t", tmp.name + "/bad"], capture_output=True, text=True)
    check("config: %s is an error" % name, r.returncode == 1 and why in r.stderr, r.stderr)
open(tmp.name + "/spf", "w").write("a.com 1.1.1.1\n_acme-challenge.a.com\r\nv=spf1 ~all\r\n")
r = subprocess.run([NSA, "-t", tmp.name + "/spf"], capture_output=True, text=True)
check("config: warns about SPF under an underscore name; CRLF is fine", r.returncode == 0 and "SPF" in r.stderr
      and '"v=spf1 ~all"' in r.stdout, r)
bad = results.count(False)
print("\n%d passed, %d failed" % (len(results) - bad, bad))
if bad:
    print(text[-1500:])
sys.exit(1 if bad else 0)
