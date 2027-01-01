/* Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * nsa - Name Server ASCII (or Name Server Activity): a small authoritative DNS
 *       server for Linux that draws every packet it sees in ASCII.
 *
 *   transport    clear-text UDP only, port 53
 *   class        IN only
 *   configured   A, AAAA, TXT
 *   generated    NS  -> nsa.DOMAIN     MX -> mail.DOMAIN
 *                SOA -> nsa.DOMAIN, root.DOMAIN
 *   fallback     an A or AAAA question for any name below a domain that has no
 *                such record of its own gets the domain's addresses
 *
 * A "domain" is a configured name with no other configured name above it;
 * everything below it is a subdomain in the same zone.  Questions about other
 * domains are REFUSED: this is not a resolver.
 *
 * Requires: Linux.  See README.md.
 */
#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <grp.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define NSA_VERSION     "1.27"

#define TTL_DATA        300         /* A, AAAA, TXT and negative answers       */
#define TTL_INFRA       3600        /* NS, MX, SOA                             */
#define SOA_REFRESH     7200
#define SOA_RETRY       3600
#define SOA_EXPIRE      1209600
#define MX_PREF         10

#define UDP_PLAIN       512         /* most a client without EDNS takes        */
#define UDP_EDNS        1232        /* most we send: never fragments           */
#define NAME_MAX_WIRE   255
#define LINE_MAX_CONF   4096
#define MAX_SOCKS       8

enum { T_A = 1, T_NS = 2, T_CNAME = 5, T_SOA = 6, T_PTR = 12, T_MX = 15, T_TXT = 16,
       T_AAAA = 28, T_OPT = 41, T_ANY = 255 };
enum { C_IN = 1 };
enum { R_NOERROR = 0, R_FORMERR = 1, R_NXDOMAIN = 3, R_NOTIMP = 4, R_REFUSED = 5,
       R_BADVERS = 16 };

/* ------------------------------------------------------------------------ */
/* Names and records                                                         */
/* ------------------------------------------------------------------------ */

/* Lower case, wire format: length-prefixed labels and the final zero. */
struct name {
    size_t len;
    uint8_t w[NAME_MAX_WIRE];
};

struct txt {
    char *s;
    size_t len;
};

struct node {
    struct name name;
    size_t apex;                    /* index of the domain it belongs to       */
    struct in_addr *a;
    struct in6_addr *aaaa;
    struct txt *txt;
    size_t na, naaaa, ntxt;
};

static struct node *g_node;
static size_t g_nnode;
static uint32_t g_serial = 2027010100;
static bool g_quiet;
static volatile sig_atomic_t g_stop;

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...)
{
    va_list ap;

    fflush(stdout);
    fputs("nsa: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

/* Room for one more element in an array of n. */
static void *grow(void *p, size_t n, size_t size)
{
    p = reallocarray(p, n + 1, size);
    if (p == NULL)
        die("out of memory");
    return p;
}

static uint8_t lower(uint8_t c)
{
    return c >= 'A' && c <= 'Z' ? (uint8_t)(c + 32) : c;
}

static bool is_digit(char c) { return c >= '0' && c <= '9'; }
static bool is_alpha(char c) { return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'); }

/* Is a equal to b (*off = 0) or below it (*off = where b starts in a)? */
static bool within(const struct name *a, const struct name *b, size_t *off)
{
    size_t i = 0;

    while (a->len - i >= b->len) {
        if (a->len - i == b->len && memcmp(a->w + i, b->w, b->len) == 0) {
            *off = i;
            return true;
        }
        if (a->w[i] == 0)
            break;
        i += 1u + a->w[i];
    }
    return false;
}

static const struct node *find(const struct name *n)
{
    size_t i;

    for (i = 0; i < g_nnode; i++)
        if (g_node[i].name.len == n->len && memcmp(g_node[i].name.w, n->w, n->len) == 0)
            return &g_node[i];
    return NULL;
}

/* Printable form of a wire name without compression. */
static void name_text(const struct name *n, char *out, size_t sz)
{
    size_t i = 0, o = 0, k;

    while (n->w[i] != 0) {
        for (k = 1; k <= n->w[i] && o + 2 < sz; k++)
            out[o++] = (char)n->w[i + k];
        if (o + 2 < sz)
            out[o++] = '.';
        i += 1u + n->w[i];
    }
    out[o] = '\0';
}

/* ------------------------------------------------------------------------ */
/* Configuration                                                             */
/* ------------------------------------------------------------------------ */

/* A name has two labels or more, of letters, digits, '-' and '_', and its last
 * label has a letter (so an address never is one).  A single word is not a name:
 * ACME tokens, for example, are text. */
static bool parse_name(const char *s, size_t n, struct name *out)
{
    size_t i, start = 0, labels = 0;
    bool letter = false;

    if (n > 0 && s[n - 1] == '.')
        n--;
    if (n == 0 || n > NAME_MAX_WIRE - 2)
        return false;
    out->len = 0;
    for (i = 0; i <= n; i++) {
        if (i == n || s[i] == '.') {
            if (i == start || i - start > 63)
                return false;
            out->w[start] = (uint8_t)(i - start);
            start = i + 1;
            labels++;
            if (i < n)
                letter = false;
            continue;
        }
        if (!is_alpha(s[i]) && !is_digit(s[i]) && s[i] != '-' && s[i] != '_')
            return false;
        letter = letter || is_alpha(s[i]);
        out->w[i + 1] = lower((uint8_t)s[i]);
    }
    out->w[n + 1] = 0;
    out->len = n + 2;
    return labels >= 2 && letter;
}

/* Only letters, digits and inner hyphens: what a name with an address needs. */
static bool is_hostname(const struct name *n)
{
    size_t i, k;

    for (i = 0; n->w[i] != 0; i += 1u + n->w[i]) {
        if (n->w[i + 1] == '-' || n->w[i + n->w[i]] == '-')
            return false;
        for (k = 1; k <= n->w[i]; k++)
            if (n->w[i + k] == '_')
                return false;
    }
    return true;
}

static int parse_addr(const char *s, size_t n, struct in_addr *a, struct in6_addr *aaaa)
{
    char buf[INET6_ADDRSTRLEN];

    if (n >= sizeof buf)
        return 0;
    memcpy(buf, s, n);
    buf[n] = '\0';
    if (inet_pton(AF_INET, buf, a) == 1)
        return 4;
    return inet_pton(AF_INET6, buf, aaaa) == 1 ? 6 : 0;
}

static bool is_blank(char c) { return c == ' ' || c == '\t'; }

/* The next word of a line; false at its end. */
static bool word(const char **p, const char **s, size_t *n)
{
    while (is_blank(**p))
        (*p)++;
    *s = *p;
    while (**p != '\0' && !is_blank(**p))
        (*p)++;
    *n = (size_t)(*p - *s);
    return *n > 0;
}

/* Made of nothing but what addresses are made of, so probably a mistyped one. */
static bool looks_like_addr(const char *s, size_t n)
{
    size_t i, dots = 0, colons = 0;
    bool hex = false;

    for (i = 0; i < n; i++) {
        if (s[i] == '.')
            dots++;
        else if (s[i] == ':')
            colons++;
        else if (is_alpha(s[i]) && lower((uint8_t)s[i]) <= 'f')
            hex = true;
        else if (!is_digit(s[i]))
            return false;
    }
    return colons >= 2 || (dots >= 1 && !hex);
}

static size_t node_for(const struct name *n)
{
    size_t i;

    for (i = 0; i < g_nnode; i++)
        if (g_node[i].name.len == n->len && memcmp(g_node[i].name.w, n->w, n->len) == 0)
            return i;
    g_node = grow(g_node, g_nnode, sizeof *g_node);
    memset(&g_node[g_nnode], 0, sizeof *g_node);
    g_node[g_nnode].name = *n;
    return g_nnode++;
}

static void add_txt(struct node *nd, const char *s, size_t n)
{
    struct txt *t;

    nd->txt = grow(nd->txt, nd->ntxt, sizeof *nd->txt);
    t = &nd->txt[nd->ntxt++];
    t->s = malloc(n + 1);
    if (t->s == NULL)
        die("out of memory");
    memcpy(t->s, s, n);
    t->s[n] = '\0';
    t->len = n;
}

/* One line; NULL if it is fine, else what is wrong.  *cur is the node that
 * lines without a name add to. */
static const char *conf_line(char *line, ssize_t *cur)
{
    const char *p, *s, *all;
    struct name nm;
    struct in_addr a;
    struct in6_addr aaaa;
    size_t n, len, i, addrs = 0, others = 0;
    bool named;

    while (is_blank(*line))
        line++;
    len = strlen(line);
    while (len > 0 && (is_blank(line[len - 1]) || line[len - 1] == '\r'))
        line[--len] = '\0';
    if (len == 0 || line[0] == '#' ||
        (len >= 4 && memcmp(line, "/*", 2) == 0 && memcmp(line + len - 2, "*/", 2) == 0))
        return NULL;
    for (i = 0; i < len; i++)
        if (((unsigned char)line[i] < 0x20 && line[i] != '\t') || line[i] == 0x7f)
            return "control character";

    if (len >= 2 && line[0] == '"' && line[len - 1] == '"') {       /* always text */
        if (*cur < 0)
            return "text before the first domain";
        add_txt(&g_node[*cur], line + 1, len - 2);
        return NULL;
    }

    p = line;
    (void)word(&p, &s, &n);
    named = parse_name(s, n, &nm);
    all = named ? p : line;
    for (p = all; word(&p, &s, &n);) {
        if (parse_addr(s, n, &a, &aaaa) != 0)
            addrs++;
        else
            others++;
    }
    if (named && others > 0)
        return "after a name only addresses can follow (put text that starts with a name in \"quotes\")";
    if (!named && others > 0) {                                     /* text */
        p = line;
        (void)word(&p, &s, &n);
        if (parse_addr(s, n, &a, &aaaa) != 0 || looks_like_addr(s, n))
            return "bad address (put text that starts with one in \"quotes\")";
        if (addrs > 0 && others == 1)
            return "bad name before an address (put text that ends with one in \"quotes\")";
        if (*cur < 0)
            return "text before the first domain";
        add_txt(&g_node[*cur], line, len);
        return NULL;
    }
    if (named)
        *cur = (ssize_t)node_for(&nm);
    if (*cur < 0)
        return "address before the first domain";
    if (addrs > 0 && !is_hostname(&g_node[*cur].name))
        return "a name with an address can only have letters, digits and inner hyphens";
    for (p = all; word(&p, &s, &n);) {
        struct node *nd = &g_node[*cur];

        if (parse_addr(s, n, &a, &aaaa) == 4) {
            nd->a = grow(nd->a, nd->na, sizeof *nd->a);
            nd->a[nd->na++] = a;
        } else {
            nd->aaaa = grow(nd->aaaa, nd->naaaa, sizeof *nd->aaaa);
            nd->aaaa[nd->naaaa++] = aaaa;
        }
    }
    return NULL;
}

/* A node's domain is the topmost configured name it is equal to or below. */
static void link_nodes(void)
{
    size_t i, k, off;

    for (i = 0; i < g_nnode; i++) {
        g_node[i].apex = i;
        for (k = 0; k < g_nnode; k++)
            if (within(&g_node[i].name, &g_node[k].name, &off) &&
                g_node[k].name.len < g_node[g_node[i].apex].name.len)
                g_node[i].apex = k;
    }
}

static void load_config(const char *path)
{
    static char line[LINE_MAX_CONF + 2];
    FILE *f = fopen(path, "r");
    ssize_t cur = -1;
    unsigned long no = 0, bad = 0;
    struct stat st;
    struct tm tm;
    size_t i;

    if (f == NULL)
        die("cannot open %s: %s", path, strerror(errno));
    while (fgets(line, sizeof line, f) != NULL) {
        size_t n = strlen(line);
        const char *why;

        no++;
        if (n > 0 && line[n - 1] == '\n')
            line[n - 1] = '\0';
        else if (!feof(f))
            die("%s:%lu: line too long, or a NUL byte", path, no);
        why = conf_line(line, &cur);
        if (why != NULL) {
            fprintf(stderr, "nsa: %s:%lu: %s\n", path, no, why);
            bad++;
        }
    }
    if (ferror(f))
        die("cannot read %s: %s", path, strerror(errno));
    /* YYYYMMDDnn from when the file last changed; nn counts quarter hours. */
    if (fstat(fileno(f), &st) == 0 && gmtime_r(&st.st_mtime, &tm) != NULL)
        g_serial = (uint32_t)((tm.tm_year + 1900) * 1000000 + (tm.tm_mon + 1) * 10000 +
                              tm.tm_mday * 100 + (tm.tm_hour * 60 + tm.tm_min) / 15);
    fclose(f);
    if (bad > 0)
        die("%lu bad line%s in %s", bad, bad == 1 ? "" : "s", path);
    if (g_nnode == 0)
        die("no domains in %s", path);
    link_nodes();

    for (i = 0; i < g_nnode; i++) {
        const struct node *nd = &g_node[i];
        char nm[NAME_MAX_WIRE + 1];
        size_t size = 12 + nd->name.len + 4 + 11, k;    /* header, question, OPT */

        name_text(&nd->name, nm, sizeof nm);
        for (k = 0; k < nd->ntxt; k++) {
            if (nd->name.w[1] == '_' && strncmp(nd->txt[k].s, "v=spf1", 6) == 0)
                fprintf(stderr, "nsa: warning: the SPF text \"%s\" belongs to %s, where no mail server "
                        "looks; move it up, above that name\n", nd->txt[k].s, nm);
            size += 12 + nd->txt[k].len + nd->txt[k].len / 255 + 1;
        }
        if (size > UDP_EDNS)
            fprintf(stderr, "nsa: warning: the text of %s needs %zu bytes; over UDP only %d fit, "
                    "so it will be cut short\n", nm, size, UDP_EDNS);
        if (nd->apex == i && nd->na + nd->naaaa == 0)
            fprintf(stderr, "nsa: warning: %s has no address, so no NS or MX either\n", nm);
    }
}

/* ------------------------------------------------------------------------ */
/* ASCII art                                                                 */
/* ------------------------------------------------------------------------ */

#define BOX     76                  /* columns inside the box                  */

/* One box line; what doesn't fit goes on, indented. */
static void row(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void row(const char *fmt, ...)
{
    char buf[6600];
    const char *p = buf;
    size_t left;
    int ind = 0;
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    left = strlen(buf);
    do {
        int room = BOX - 2 - ind, n = left > (size_t)room ? room : (int)left;

        printf("| %*s%-*.*s |\n", ind, "", room, n, p);
        p += n;
        left -= (size_t)n;
        ind = 8;
    } while (left > 0);
}

static void rule(const char *title)
{
    int i, n = title != NULL ? printf("+--[ %s ]", title) : printf("+");

    for (i = n; i < BOX + 1; i++)
        putchar('-');
    puts("+");
}

static void hexdump(const uint8_t *b, size_t n)
{
    size_t i, k;

    for (i = 0; i < n; i += 16) {
        char hex[52], asc[17];
        size_t o = 0;

        for (k = 0; k < 16; k++) {
            if (i + k < n)
                o += (size_t)snprintf(hex + o, sizeof hex - o, "%s%02x ", k == 8 ? " " : "", b[i + k]);
            asc[k] = '\0';
            if (i + k < n)
                asc[k] = b[i + k] >= 0x20 && b[i + k] < 0x7f ? (char)b[i + k] : '.';
        }
        asc[16] = '\0';
        row("%04zx  %-49s  %s", i, hex, asc);
    }
}

/* Bytes from the network, with everything but printable ASCII escaped. */
static size_t escape(char *out, size_t sz, size_t o, const uint8_t *b, size_t n, const char *special,
                     bool spaces)
{
    size_t i;

    for (i = 0; i < n && o + 5 < sz; i++) {
        if (b[i] < 0x20 || b[i] >= 0x7f || (b[i] == ' ' && !spaces))
            o += (size_t)snprintf(out + o, sz - o, "\\%03u", b[i]);
        else {
            if (strchr(special, b[i]) != NULL)
                out[o++] = '\\';
            out[o++] = (char)b[i];
        }
    }
    out[o] = '\0';
    return o;
}

/* Read a possibly compressed name at *pos for display. */
static bool show_name(const uint8_t *b, size_t n, size_t *pos, char *out, size_t sz)
{
    size_t i = *pos, o = 0;
    bool jumped = false;
    int hops = 0;

    out[0] = '\0';
    for (;;) {
        if (i >= n)
            return false;
        if (b[i] >= 0xc0) {
            if (i + 1 >= n || ++hops > 32)
                return false;
            if (!jumped)
                *pos = i + 2;
            jumped = true;
            i = (size_t)(b[i] & 0x3f) << 8 | b[i + 1];
            continue;
        }
        if (b[i] > 63 || i + 1 + b[i] > n)
            return false;
        if (b[i] == 0) {
            if (!jumped)
                *pos = i + 1;
            if (o == 0)
                snprintf(out, sz, ".");
            return true;
        }
        o = escape(out, sz, o, b + i + 1, b[i], ".\\\"", false);
        if (o + 2 < sz) {
            out[o++] = '.';
            out[o] = '\0';
        }
        i += 1u + b[i];
    }
}

static const char *type_text(unsigned t, char buf[16])
{
    static const struct { unsigned t; const char *s; } known[] = {
        { T_A, "A" }, { T_NS, "NS" }, { T_CNAME, "CNAME" }, { T_SOA, "SOA" }, { T_PTR, "PTR" },
        { 13, "HINFO" }, { T_MX, "MX" }, { T_TXT, "TXT" }, { T_AAAA, "AAAA" }, { 33, "SRV" },
        { 35, "NAPTR" }, { T_OPT, "OPT" }, { 43, "DS" }, { 46, "RRSIG" }, { 48, "DNSKEY" },
        { 52, "TLSA" }, { 64, "SVCB" }, { 65, "HTTPS" }, { 251, "IXFR" }, { 252, "AXFR" },
        { T_ANY, "ANY" }, { 257, "CAA" } };
    size_t i;

    for (i = 0; i < sizeof known / sizeof known[0]; i++)
        if (known[i].t == t)
            return known[i].s;
    snprintf(buf, 16, "TYPE%u", t);
    return buf;
}

static const char *class_text(unsigned c, char buf[16])
{
    if (c == 1 || c == 3 || c == 4 || c == 255)
        return c == 1 ? "IN" : c == 3 ? "CH" : c == 4 ? "HS" : "ANY";
    snprintf(buf, 16, "CLASS%u", c);
    return buf;
}

static const char *rcode_text(unsigned r)
{
    static const char *const s[] = { "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED" };

    return r < sizeof s / sizeof s[0] ? s[r] : r == R_BADVERS ? "BADVERS" : "RCODE?";
}

static unsigned get16(const uint8_t *b) { return (unsigned)b[0] << 8 | b[1]; }
static uint32_t get32(const uint8_t *b) { return (uint32_t)get16(b) << 16 | get16(b + 2); }

static void show_rdata(const uint8_t *b, size_t n, unsigned type, size_t pos, size_t len, char *out, size_t sz)
{
    char nm[1100], nm2[1100];
    size_t end = pos + len, o = 0, p = pos;

    out[0] = '\0';
    if (type == T_A && len == 4) {
        inet_ntop(AF_INET, b + pos, out, (socklen_t)sz);
    } else if (type == T_AAAA && len == 16) {
        inet_ntop(AF_INET6, b + pos, out, (socklen_t)sz);
    } else if ((type == T_NS || type == T_CNAME || type == T_PTR) && show_name(b, n, &p, nm, sizeof nm)) {
        snprintf(out, sz, "%s", nm);
    } else if (type == T_MX && len > 2 && (p = pos + 2, show_name(b, n, &p, nm, sizeof nm))) {
        snprintf(out, sz, "%u %s", get16(b + pos), nm);
    } else if (type == T_SOA && show_name(b, n, &p, nm, sizeof nm) && show_name(b, n, &p, nm2, sizeof nm2) &&
               p + 20 <= n) {
        snprintf(out, sz, "%s %s %u %u %u %u %u", nm, nm2, get32(b + p), get32(b + p + 4),
                 get32(b + p + 8), get32(b + p + 12), get32(b + p + 16));
    } else if (type == T_TXT) {
        while (p < end && p + 1 + b[p] <= end && o + 8 < sz) {
            out[o++] = '"';
            o = escape(out, sz - 2, o, b + p + 1, b[p], "\\\"", true);
            out[o++] = '"';
            out[o++] = ' ';
            out[o] = '\0';
            p += 1u + b[p];
        }
    } else {
        snprintf(out, sz, "(%zu bytes)", len);
    }
}

/* Draw a packet.  It may be anything at all: nothing in it is trusted. */
static void draw(const char *title, const uint8_t *b, size_t n, bool dump)
{
    static const char *const sect[] = { "ANSWER", "AUTHORITY", "ADDITIONAL" };
    char nm[1100], rd[5200], tb[16], cb[16];
    unsigned fl, left[4], s, i, op;
    size_t pos = 12;

    rule(title);
    if (n < 12) {
        row("not DNS: %zu bytes, a header is 12", n);
        hexdump(b, n);
        rule(NULL);
        return;
    }
    fl = get16(b + 2);
    op = fl >> 11 & 15;
    for (i = 0; i < 4; i++)
        left[i] = get16(b + 4 + 2 * i);
    row("id %04x   %s   %s%s%s%s%s%s%s%s%s", get16(b), fl & 0x8000 ? "response" : "query",
        op == 0 ? "QUERY" : op == 4 ? "NOTIFY" : op == 5 ? "UPDATE" : "OPCODE?",
        fl & 0x0400 ? " aa" : "", fl & 0x0200 ? " tc" : "", fl & 0x0100 ? " rd" : "",
        fl & 0x0080 ? " ra" : "", fl & 0x0020 ? " ad" : "", fl & 0x0010 ? " cd" : "",
        fl & 0x8000 ? "   " : "", fl & 0x8000 ? rcode_text(fl & 15) : "");
    row("question %u   answer %u   authority %u   additional %u", left[0], left[1], left[2], left[3]);
    for (i = 0; i < left[0]; i++) {
        if (!show_name(b, n, &pos, nm, sizeof nm) || pos + 4 > n)
            goto bad;
        row("QUESTION    %s %s %s", nm, class_text(get16(b + pos + 2), cb), type_text(get16(b + pos), tb));
        pos += 4;
    }
    for (s = 0; s < 3; s++) {
        for (i = 0; i < left[s + 1]; i++) {
            unsigned type, class, rdlen;
            uint32_t ttl;

            if (!show_name(b, n, &pos, nm, sizeof nm) || pos + 10 > n)
                goto bad;
            type = get16(b + pos);
            class = get16(b + pos + 2);
            ttl = get32(b + pos + 4);
            rdlen = get16(b + pos + 8);
            pos += 10;
            if (rdlen > n - pos)
                goto bad;
            if (type == T_OPT) {
                row("%-10s  EDNS%u  udp %u%s%s%s", sect[s], ttl >> 16 & 255, class,
                    ttl & 0x8000 ? "  do" : "", ttl >> 24 ? "  " : "",
                    ttl >> 24 ? rcode_text((ttl >> 24) << 4 | (fl & 15)) : "");
            } else {
                show_rdata(b, n, type, pos, rdlen, rd, sizeof rd);
                row("%-10s  %s %u %s %s %s", sect[s], nm, ttl, class_text(class, cb), type_text(type, tb), rd);
            }
            pos += rdlen;
        }
    }
    if (pos < n)
        row("and %zu more bytes", n - pos);
    if (0) {
bad:
        row("!! the packet ends, or goes wrong, here");
    }
    if (dump)
        hexdump(b, n);
    rule(NULL);
}

/* ------------------------------------------------------------------------ */
/* Answering                                                                 */
/* ------------------------------------------------------------------------ */

struct query {
    struct name q;                  /* lower case, for comparing               */
    size_t qend;                    /* end of the question section             */
    unsigned type, class;
    bool edns;
    unsigned ednsver;
    size_t limit;
};

struct reply {
    uint8_t *b;
    size_t n, max;
    unsigned count[3];
    bool full;
};

/* Step over a name; false if it is broken. */
static bool skip_name(const uint8_t *b, size_t n, size_t *pos)
{
    while (*pos < n) {
        uint8_t l = b[*pos];

        if (l >= 0xc0) {
            *pos += 2;
            return *pos <= n;
        }
        if (l > 63)
            return false;
        *pos += 1u + l;
        if (l == 0)
            return true;
    }
    return false;
}

/* A request with one question; returns an rcode. */
static int parse_query(const uint8_t *b, size_t n, struct query *q)
{
    size_t pos = 12, i;
    unsigned rrs, r;

    memset(q, 0, sizeof *q);
    q->limit = UDP_PLAIN;
    if ((b[2] >> 3 & 15) != 0)
        return R_NOTIMP;
    if (get16(b + 4) != 1)
        return R_FORMERR;
    for (;;) {                              /* nothing to compress against yet */
        uint8_t l;

        if (pos >= n || b[pos] > 63)
            return R_FORMERR;
        l = b[pos];
        if (q->q.len + 1u + l > NAME_MAX_WIRE || pos + 1 + l > n)
            return R_FORMERR;
        q->q.w[q->q.len++] = l;
        for (i = 1; i <= l; i++)
            q->q.w[q->q.len++] = lower(b[pos + i]);
        pos += 1u + l;
        if (l == 0)
            break;
    }
    if (pos + 4 > n)
        return R_FORMERR;
    q->type = get16(b + pos);
    q->class = get16(b + pos + 2);
    pos += 4;
    q->qend = pos;

    rrs = get16(b + 6) + get16(b + 8) + get16(b + 10);
    for (r = 0; r < rrs; r++) {
        size_t at = pos, rdlen;

        if (!skip_name(b, n, &pos) || pos + 10 > n)
            return R_FORMERR;
        rdlen = get16(b + pos + 8);
        if (rdlen > n - pos - 10)
            return R_FORMERR;
        if (get16(b + pos) == T_OPT) {
            if (q->edns || b[at] != 0)
                return R_FORMERR;
            q->edns = true;
            q->ednsver = b[pos + 5];
            q->limit = get16(b + pos + 2);
            if (q->limit < UDP_PLAIN)
                q->limit = UDP_PLAIN;
            if (q->limit > UDP_EDNS)
                q->limit = UDP_EDNS;
        }
        pos += 10 + rdlen;
    }
    return q->edns && q->ednsver != 0 ? R_BADVERS : R_NOERROR;
}

static void put(struct reply *r, const void *p, size_t n)
{
    if (r->full || n > r->max - r->n) {
        r->full = true;
        return;
    }
    memcpy(r->b + r->n, p, n);
    r->n += n;
}

static void put16(struct reply *r, unsigned v)
{
    uint8_t b[2] = { (uint8_t)(v >> 8), (uint8_t)v };

    put(r, b, 2);
}

static void put32(struct reply *r, uint32_t v)
{
    put16(r, v >> 16);
    put16(r, v & 0xffff);
}

/* Every name we send is the question's name, its domain (the end of that), or
 * a label in front of its domain.  So names are a pointer and maybe a label. */
static void put_name(struct reply *r, const char *label, size_t off)
{
    if (label != NULL) {
        uint8_t l = (uint8_t)strlen(label);

        put(r, &l, 1);
        put(r, label, l);
    }
    put16(r, 0xc000u | (unsigned)(12 + off));
}

/* Start a record; returns where its length goes. */
static size_t rr_begin(struct reply *r, const char *label, size_t off, unsigned type, uint32_t ttl)
{
    size_t at;

    put_name(r, label, off);
    put16(r, type);
    put16(r, C_IN);
    put32(r, ttl);
    at = r->n;
    put16(r, 0);
    return at;
}

/* Finish it, or take it back if it didn't fit. */
static bool rr_end(struct reply *r, size_t start, size_t at, int section)
{
    size_t len;

    if (r->full) {
        r->n = start;
        return false;
    }
    len = r->n - at - 2;
    r->b[at] = (uint8_t)(len >> 8);
    r->b[at + 1] = (uint8_t)len;
    r->count[section]++;
    return true;
}

static bool put_soa(struct reply *r, size_t apex, int section, uint32_t ttl)
{
    size_t start = r->n, at = rr_begin(r, NULL, apex, T_SOA, ttl);

    put_name(r, "nsa", apex);
    put_name(r, "root", apex);
    put32(r, g_serial);
    put32(r, SOA_REFRESH);
    put32(r, SOA_RETRY);
    put32(r, SOA_EXPIRE);
    put32(r, TTL_DATA);
    return rr_end(r, start, at, section);
}

/* The addresses of a name: its own, or else the domain's. */
static void put_addrs(struct reply *r, const struct node *nd, const struct node *dom, unsigned type,
                      const char *label, size_t off, int section)
{
    size_t i, n;

    if (nd == NULL || (type == T_A ? nd->na : nd->naaaa) == 0)
        nd = dom;
    n = type == T_A ? nd->na : nd->naaaa;
    for (i = 0; i < n; i++) {
        size_t start = r->n, at = rr_begin(r, label, off, type, TTL_DATA);

        if (type == T_A)
            put(r, &nd->a[i], 4);
        else
            put(r, &nd->aaaa[i], 16);
        if (!rr_end(r, start, at, section))
            return;
    }
}

static void put_txts(struct reply *r, const struct node *nd)
{
    size_t i;

    for (i = 0; nd != NULL && i < nd->ntxt; i++) {
        const struct txt *t = &nd->txt[i];
        size_t start = r->n, at = rr_begin(r, NULL, 0, T_TXT, TTL_DATA), o = 0;

        do {                                /* strings of at most 255 bytes */
            uint8_t l = (uint8_t)(t->len - o > 255 ? 255 : t->len - o);

            put(r, &l, 1);
            put(r, t->s + o, l);
            o += l;
        } while (o < t->len);
        if (!rr_end(r, start, at, 0))
            return;
    }
}

/* NS or MX: LABEL.domain, and its addresses as additional data. */
static void put_host(struct reply *r, const struct node *dom, size_t apex, unsigned type, const char *label)
{
    size_t start = r->n, at = rr_begin(r, NULL, apex, type, TTL_INFRA), l = strlen(label);
    struct name host;
    const struct node *nd = NULL;

    if (type == T_MX)
        put16(r, MX_PREF);
    put_name(r, label, apex);
    if (!rr_end(r, start, at, 0))
        return;
    if (dom->name.len + 1 + l <= NAME_MAX_WIRE) {
        host.w[0] = (uint8_t)l;
        memcpy(host.w + 1, label, l);
        memcpy(host.w + 1 + l, dom->name.w, dom->name.len);
        host.len = dom->name.len + 1 + l;
        nd = find(&host);
    }
    put_addrs(r, nd, dom, T_A, label, apex, 2);
    put_addrs(r, nd, dom, T_AAAA, label, apex, 2);
    r->full = false;                        /* missing extras are no truncation */
}

/* Is there anything at or below this name? */
static bool exists(const struct name *q)
{
    size_t i, off;

    for (i = 0; i < g_nnode; i++)
        if (within(&g_node[i].name, q, &off))
            return true;
    return false;
}

/* The reply to packet b, in out (UDP_EDNS bytes); 0 for no reply. */
static size_t answer(const uint8_t *b, size_t n, uint8_t *out)
{
    const struct node *nd, *dom = NULL;
    struct query q;
    struct reply r;
    size_t apex = 0, i;
    unsigned flags;
    int rc;

    if (n < 12 || (b[2] & 0x80) != 0)       /* never answer a response */
        return 0;
    rc = parse_query(b, n, &q);
    memset(&r, 0, sizeof r);
    r.b = out;
    r.max = q.limit - (q.edns ? 11 : 0);
    r.n = 12;
    memset(out, 0, 12);
    if (q.qend > 0)
        put(&r, b + 12, q.qend - 12);       /* as asked, upper case and all */
    flags = 0x8000u | (get16(b + 2) & 0x7900u);     /* QR; opcode and RD copied */

    if (rc == R_NOERROR) {
        for (i = 0; i < g_nnode && dom == NULL; i++)
            if (g_node[i].apex == i && within(&q.q, &g_node[i].name, &apex))
                dom = &g_node[i];
        if (dom == NULL || q.class != C_IN)
            rc = R_REFUSED;
    }
    if (rc == R_NOERROR) {
        bool addrs = dom->na + dom->naaaa > 0;

        flags |= 0x0400;                    /* AA */
        nd = find(&q.q);
        switch (q.type) {
        case T_A:
        case T_AAAA:
            put_addrs(&r, nd, dom, q.type, NULL, 0, 0);
            break;
        case T_TXT:
            put_txts(&r, nd);
            break;
        case T_NS:
            if (apex == 0 && addrs)
                put_host(&r, dom, apex, T_NS, "nsa");
            break;
        case T_MX:
            if (apex == 0 && addrs)
                put_host(&r, dom, apex, T_MX, "mail");
            break;
        case T_SOA:
            if (apex == 0)
                (void)put_soa(&r, apex, 0, TTL_INFRA);
            break;
        case T_ANY:                         /* one kind is enough (RFC 8482) */
            put_addrs(&r, nd, dom, T_A, NULL, 0, 0);
            if (r.count[0] == 0)
                put_addrs(&r, nd, dom, T_AAAA, NULL, 0, 0);
            if (r.count[0] == 0)
                put_txts(&r, nd);
            break;
        default:
            break;
        }
        if (r.full) {
            flags |= 0x0200;                /* TC */
            r.full = false;
        } else if (r.count[0] == 0) {       /* nothing: say so, with the SOA */
            if (!addrs && !exists(&q.q))
                rc = R_NXDOMAIN;
            (void)put_soa(&r, apex, 1, TTL_DATA);
        }
    }
    if (q.edns) {
        uint8_t opt[11] = { 0, 0, T_OPT, UDP_EDNS >> 8, UDP_EDNS & 255, (uint8_t)(rc >> 4) };

        r.max += 11;
        r.full = false;
        put(&r, opt, sizeof opt);
        r.count[2]++;
    }
    flags |= (unsigned)rc & 15;
    out[0] = b[0];
    out[1] = b[1];
    out[2] = (uint8_t)(flags >> 8);
    out[3] = (uint8_t)flags;
    out[5] = q.qend > 0;
    for (i = 0; i < 3; i++) {
        out[6 + 2 * i] = (uint8_t)(r.count[i] >> 8);
        out[7 + 2 * i] = (uint8_t)r.count[i];
    }
    return r.n;
}

/* ------------------------------------------------------------------------ */
/* Sockets and startup                                                       */
/* ------------------------------------------------------------------------ */

/* Returns a socket, or -1 with errno. */
static int listen_on(const char *addr, const char *port)
{
    struct addrinfo hints, *ai;
    int fd, one = 1, zero = 0, rc, e;

    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_DGRAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE;
    rc = getaddrinfo(addr, port, &hints, &ai);
    if (rc != 0)
        die("bad address %s port %s: %s", addr, port, gai_strerror(rc));
    fd = socket(ai->ai_family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        /* A host with several addresses must reply from the one that was asked. */
        if (ai->ai_family == AF_INET6) {
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_RECVPKTINFO, &one, sizeof one);
        } else {
            (void)setsockopt(fd, IPPROTO_IP, IP_PKTINFO, &one, sizeof one);
        }
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) != 0) {
            e = errno;
            close(fd);
            errno = e;
            fd = -1;
        }
    }
    e = errno;
    freeaddrinfo(ai);
    errno = e;
    return fd;
}

static void serve_one(int fd)
{
    static uint8_t in[65536], out[UDP_EDNS];
    static unsigned long count;
    union { char b[CMSG_SPACE(sizeof(struct in6_pktinfo))]; struct cmsghdr h; } ctl;
    struct sockaddr_storage ss;
    struct iovec iov = { in, sizeof in };
    struct msghdr m;
    struct cmsghdr *cm;
    char host[NI_MAXHOST], serv[NI_MAXSERV], when[32], title[NI_MAXHOST + 128];
    const char *h = host;
    struct tm tm;
    time_t now = time(NULL);
    ssize_t n, sent = 0;
    size_t len;

    memset(&m, 0, sizeof m);
    memset(&ctl, 0, sizeof ctl);
    m.msg_name = &ss;
    m.msg_namelen = sizeof ss;
    m.msg_iov = &iov;
    m.msg_iovlen = 1;
    m.msg_control = ctl.b;
    m.msg_controllen = sizeof ctl.b;
    n = recvmsg(fd, &m, MSG_DONTWAIT);
    if (n < 0)
        return;
    len = answer(in, (size_t)n, out);
    if (len > 0) {
        /* The kernel takes the same record back to choose the source address. */
        for (cm = CMSG_FIRSTHDR(&m); cm != NULL; cm = CMSG_NXTHDR(&m, cm)) {
            if (cm->cmsg_level == IPPROTO_IPV6 && cm->cmsg_type == IPV6_PKTINFO) {
                struct in6_pktinfo pi;

                memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                if (!IN6_IS_ADDR_LINKLOCAL(&pi.ipi6_addr))
                    pi.ipi6_ifindex = 0;
                memcpy(CMSG_DATA(cm), &pi, sizeof pi);
            } else if (cm->cmsg_level == IPPROTO_IP && cm->cmsg_type == IP_PKTINFO) {
                struct in_pktinfo pi;

                memcpy(&pi, CMSG_DATA(cm), sizeof pi);
                pi.ipi_ifindex = 0;
                memcpy(CMSG_DATA(cm), &pi, sizeof pi);
            }
        }
        iov.iov_base = out;
        iov.iov_len = len;
        m.msg_flags = 0;
        sent = sendmsg(fd, &m, MSG_DONTWAIT);
        iov.iov_base = in;
    }

    count++;
    if (getnameinfo((struct sockaddr *)&ss, m.msg_namelen, host, sizeof host, serv, sizeof serv,
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0) {
        snprintf(host, sizeof host, "?");
        snprintf(serv, sizeof serv, "?");
    }
    if (strncmp(h, "::ffff:", 7) == 0 && strchr(h, '.') != NULL)
        h += 7;
    if (gmtime_r(&now, &tm) == NULL || strftime(when, sizeof when, "%Y-%m-%d %H:%M:%SZ", &tm) == 0)
        when[0] = '\0';
    if (g_quiet) {
        char nm[1100] = "?", tb[16];
        size_t pos = 12;
        bool ok = n >= 16 && get16(in + 4) == 1 && show_name(in, (size_t)n, &pos, nm, sizeof nm) &&
                  pos + 2 <= (size_t)n;

        printf("%s %s %s %s %s %u\n", when, h, nm, ok ? type_text(get16(in + pos), tb) : "?",
               len > 0 ? rcode_text(out[3] & 15) : "ignored", len > 0 ? get16(out + 6) : 0);
    } else {
        snprintf(title, sizeof title, "#%lu <- %s port %s, %zd bytes, %s", count, h, serv, n, when);
        draw(title, in, (size_t)n, true);
        if (len > 0) {
            snprintf(title, sizeof title, "#%lu -> %s port %s, %zu bytes", count, h, serv, len);
            draw(title, out, len, false);
        } else {
            puts("   (no reply)");
        }
        putchar('\n');
    }
    if (len > 0 && sent < 0)
        printf("cannot send to %s: %s\n", h, strerror(errno));
    fflush(stdout);
}

static void show_config(void)
{
    size_t i, k;

    for (i = 0; i < g_nnode; i++) {
        const struct node *nd = &g_node[i];
        char nm[NAME_MAX_WIRE + 1], ip[INET6_ADDRSTRLEN], rd[5200];

        name_text(&nd->name, nm, sizeof nm);
        rule(nm);
        if (nd->apex != i) {
            char up[NAME_MAX_WIRE + 1];

            name_text(&g_node[nd->apex].name, up, sizeof up);
            row("below %s", up);
        }
        for (k = 0; k < nd->na; k++)
            row("A     %s", inet_ntop(AF_INET, &nd->a[k], ip, sizeof ip));
        for (k = 0; k < nd->naaaa; k++)
            row("AAAA  %s", inet_ntop(AF_INET6, &nd->aaaa[k], ip, sizeof ip));
        for (k = 0; k < nd->ntxt; k++) {
            (void)escape(rd, sizeof rd, 0, (const uint8_t *)nd->txt[k].s, nd->txt[k].len, "\\\"", true);
            row("TXT   \"%s\"", rd);
        }
        if (nd->apex == i) {
            if (nd->na + nd->naaaa > 0) {
                row("NS    nsa.%s", nm);
                row("MX    %d mail.%s", MX_PREF, nm);
            }
            row("SOA   nsa.%s root.%s %u", nm, nm, g_serial);
        }
        rule(NULL);
    }
}

static void drop_privileges(const struct passwd *pw)
{
    if (setgroups(0, NULL) != 0 || setgid(pw->pw_gid) != 0 || setuid(pw->pw_uid) != 0)
        die("cannot become %s: %s", pw->pw_name, strerror(errno));
    if (setuid(0) == 0 || seteuid(0) == 0)
        die("privilege drop is reversible; refusing to continue");
}

static void on_term(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void usage(FILE *f)
{
    fputs("usage: nsa [options] CONFIG\n"
          "Name Server ASCII " NSA_VERSION ": answers DNS questions over UDP for the domains in\n"
          "CONFIG, and draws every packet.\n\n"
          "  -b ADDR   address to bind, repeatable (default: all, IPv6 and IPv4)\n"
          "  -p PORT   port (default 53)\n"
          "  -u USER   drop to USER after binding (required when started as root)\n"
          "  -q        one line per question instead of the drawing\n"
          "  -t        check CONFIG, show what it makes, and exit\n"
          "  -h        this help\n", f);
}

int main(int argc, char **argv)
{
    const char *addr[MAX_SOCKS], *port = "53", *user = NULL;
    const struct passwd *pw = NULL;
    struct pollfd pfd[MAX_SOCKS];
    struct sigaction sa;
    nfds_t ns = 0, i;
    size_t k, doms = 0;
    bool test = false;
    int opt;

    while ((opt = getopt(argc, argv, "b:p:u:qth")) != -1) {
        switch (opt) {
        case 'b':
            if (ns == MAX_SOCKS)
                die("at most %d addresses", MAX_SOCKS);
            addr[ns++] = optarg;
            break;
        case 'p': {
            char *end;
            long v = strtol(optarg, &end, 10);

            if (!is_digit(optarg[0]) || *end != '\0' || v < 1 || v > 65535)
                die("bad port %s", optarg);
            port = optarg;
            break;
        }
        case 'u': user = optarg; break;
        case 'q': g_quiet = true; break;
        case 't': test = true; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind + 1 != argc) {
        usage(stderr);
        return 2;
    }
    load_config(argv[optind]);
    if (test) {
        show_config();
        return 0;
    }
    if (user != NULL) {
        if (geteuid() != 0)
            die("-u needs root");
        pw = getpwnam(user);
        if (pw == NULL || pw->pw_uid == 0)
            die("-u needs an existing unprivileged user, not %s", user);
    } else if (geteuid() == 0) {
        die("refusing to run as root; name a user with -u");
    }

    if (ns == 0) {
        addr[0] = "::";
        pfd[0].fd = listen_on("::", port);
        if (pfd[0].fd < 0 && errno != EADDRINUSE && errno != EACCES) {      /* no IPv6 */
            addr[0] = "0.0.0.0";
            pfd[0].fd = -1;
        }
        ns = 1;
        if (pfd[0].fd >= 0)
            goto bound;
    }
    for (i = 0; i < ns; i++) {
        pfd[i].fd = listen_on(addr[i], port);
        if (pfd[i].fd < 0)
            die("cannot bind %s port %s: %s%s", addr[i], port, strerror(errno),
                errno == EACCES ? " (start as root with -u USER)" :
                errno == EADDRINUSE ? " (systemd-resolved, perhaps? name your public address with -b)" : "");
    }
bound:
    if (pw != NULL)
        drop_privileges(pw);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    for (k = 0; k < g_nnode; k++)
        doms += g_node[k].apex == k;
    for (i = 0; i < ns; i++) {
        pfd[i].events = POLLIN;
        printf("nsa %s: %s port %s, %zu domain%s\n", NSA_VERSION, addr[i], port, doms, doms == 1 ? "" : "s");
    }
    fflush(stdout);
    while (!g_stop) {
        if (poll(pfd, ns, 1000) < 0) {
            if (errno == EINTR)
                continue;
            die("poll: %s", strerror(errno));
        }
        for (i = 0; i < ns; i++)
            if (pfd[i].revents != 0)
                serve_one(pfd[i].fd);
    }
    for (i = 0; i < ns; i++)
        close(pfd[i].fd);
    for (k = 0; k < g_nnode; k++) {
        while (g_node[k].ntxt > 0)
            free(g_node[k].txt[--g_node[k].ntxt].s);
        free(g_node[k].txt);
        free(g_node[k].a);
        free(g_node[k].aaaa);
    }
    free(g_node);
    return 0;
}
