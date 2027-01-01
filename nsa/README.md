# nsa: Name Server ASCII

A small authoritative DNS server for Linux that draws every packet it gets, and
every reply, in ASCII. Clear-text UDP, port 53, one C file, no libraries.

```
+--[ #1 <- 192.0.2.7 port 58071, 28 bytes, 2027-01-01 18:23:16Z ]------------+
| id 1234   query   QUERY rd                                                 |
| question 1   answer 0   authority 0   additional 0                         |
| QUESTION    example.com. IN A                                              |
| 0000  12 34 01 00 00 01 00 00  00 00 00 00 07 65 78 61   .4...........exa  |
| 0010  6d 70 6c 65 03 63 6f 6d  00 00 01 00 01            mple.com.....     |
+----------------------------------------------------------------------------+
```

```sh
make
./nsa -t example.conf                       # check a config, show what it makes
./nsa -p 5353 example.conf                  # try it without root
sudo ./nsa -u nobody /etc/nsa.conf          # for real
sudo ./nsa -u nobody -b 203.0.113.5 /etc/nsa.conf
```

Name an address with `-b` if something else, such as systemd-resolved, already
has port 53 on this machine. `-q` prints one line per question instead of the
drawing. Restart it to read a changed config.

## Config

```
example.com 192.0.2.1 2001:db8::1
site-verification=SDFSDF#3f
v=spf1 mx ~all
_acme-challenge.example.com
gfj9Xq-Rg85nM_this-is-an-acme-token
```

- A line that starts with a **name** makes it the current one. A name has at
  least one dot.
- **Addresses** go after the name, or on the lines below it.
- Any other line is **one TXT record** of the current name.
- `"Quotes"` around a whole line make it text whatever it looks like. Lines
  starting with `#`, and `/* ... */` lines, are comments.
- What looks like a mistyped address or name is an error, not a TXT record.

**Order matters:** text belongs to the name above it, so put a domain's SPF line
before its `_acme-challenge` name, not after.

## Answers

| question | answer |
|---|---|
| A, AAAA | the name's own, or else its domain's, for any subdomain, configured or not |
| TXT | the name's own |
| NS of a domain | `nsa.DOMAIN`, with its addresses |
| MX of a domain | `10 mail.DOMAIN`, with its addresses |
| SOA of a domain | `nsa.DOMAIN root.DOMAIN`; the serial is the date of the config file |
| anything else in a domain | empty, with the SOA |
| other domains or classes | REFUSED |

A domain is a configured name with no configured name above it. Subdomains have
no NS, MX or SOA of their own. `nsa.` and `mail.` can have their own addresses
if you configure them.

At the registrar, register `nsa.DOMAIN` with this server's address (a "glue" or
"host" record) and use it as the name server. Many registrars ask for two name
servers.

## Limits

- **UDP only.** Replies are at most 1232 bytes, or 512 for clients without EDNS.
  Longer ones are cut and marked, and the client can't retry over TCP as it
  normally would. In practice that only concerns a lot of TXT at one name;
  startup warns about it.
- No DNSSEC, zone transfers, CNAME or recursion, and no rate limiting.

## Tests

`make test` runs the suite against a normal and an ASan/UBSan build.
