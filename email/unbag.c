/* Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * unbag - demangles mail files, such as the ones mailbag writes.
 *
 * MAIL.eml becomes a directory MAIL with
 *
 *   message.txt   who, when, what about, the text, and a list of the files
 *   body.html     the HTML version, if there is one
 *   ...           every attachment, decoded, under a safe form of its own name
 *
 * It undoes: folded headers, encoded words (RFC 2047), long and foreign
 * parameters (RFC 2231), multipart (RFC 2046), base64, quoted-printable, and
 * any character set iconv knows.  All text comes out as UTF-8.  Mail that is
 * broken is read as well as it can be, never refused.
 *
 * Requires: Linux, glibc.  See README.md.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <iconv.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

#define UNBAG_VERSION   "1.27"

#define MAX_DEPTH       20          /* multiparts in multiparts                */
#define MAX_FILES       1000        /* per message                             */
#define MAX_NAME        180         /* bytes of a file name                    */
#define MAX_SEGMENTS    100         /* pieces of one RFC 2231 parameter        */

/* ------------------------------------------------------------------------ */
/* Small things                                                              */
/* ------------------------------------------------------------------------ */

struct buf {
    char *s;                        /* always ends in a zero once used         */
    size_t n, cap;
};

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...)
{
    va_list ap;

    fputs("unbag: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static void add(struct buf *b, const char *s, size_t n)
{
    if (b->cap - b->n < n + 1) {
        size_t cap = b->cap * 2 + n + 64;
        char *p = realloc(b->s, cap);

        if (p == NULL)
            die("out of memory");
        b->s = p;
        b->cap = cap;
    }
    if (n > 0)
        memcpy(b->s + b->n, s, n);
    b->n += n;
    b->s[b->n] = '\0';
}

static void addc(struct buf *b, char c) { add(b, &c, 1); }
static void adds(struct buf *b, const char *s) { add(b, s, strlen(s)); }

static void drop(struct buf *b)
{
    free(b->s);
    memset(b, 0, sizeof *b);
}

static bool is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static void lowercase(struct buf *b)
{
    size_t i;

    for (i = 0; i < b->n; i++)
        if (b->s[i] >= 'A' && b->s[i] <= 'Z')
            b->s[i] = (char)(b->s[i] + 32);
}

/* ------------------------------------------------------------------------ */
/* Character sets                                                            */
/* ------------------------------------------------------------------------ */

/* Length of the UTF-8 character at s, or 0 if there isn't a valid one. */
static size_t utf8_len(const char *str, size_t n, uint32_t *cp)
{
    static const uint32_t least[] = { 0, 0, 0x80, 0x800, 0x10000 };
    const uint8_t *s = (const uint8_t *)str;
    size_t len, i;
    uint32_t v;

    if (n == 0)
        return 0;
    if (s[0] < 0x80) {
        *cp = s[0];
        return 1;
    }
    len = s[0] >= 0xF0 && s[0] < 0xF8 ? 4 : s[0] >= 0xE0 && s[0] < 0xF0 ? 3 : s[0] >= 0xC0 && s[0] < 0xE0 ? 2 : 0;
    if (len == 0 || len > n)
        return 0;
    v = s[0] & (0xFFu >> (len + 1));
    for (i = 1; i < len; i++) {
        if ((s[i] & 0xC0) != 0x80)
            return 0;
        v = v << 6 | (s[i] & 0x3Fu);
    }
    if (v < least[len] || v > 0x10FFFF || (v >= 0xD800 && v < 0xE000))
        return 0;
    *cp = v;
    return len;
}

static bool is_utf8(const char *s, size_t n)
{
    size_t i = 0, k;
    uint32_t cp;

    while (i < n) {
        k = utf8_len(s + i, n - i, &cp);
        if (k == 0)
            return false;
        i += k;
    }
    return true;
}

/* Adds text as clean UTF-8: no control characters that could drive a terminal,
 * nothing that reverses the direction of the text around it (used to make
 * "exe.fdp" look like "pdf.exe"), and LF line ends. */
static void add_clean(struct buf *b, const char *s, size_t n, bool one_line)
{
    size_t i = 0, k;
    uint32_t cp = 0;

    while (i < n) {
        k = utf8_len(s + i, n - i, &cp);
        if (k == 0) {
            adds(b, "\xEF\xBF\xBD");
            i++;
            continue;
        }
        if (cp == '\r') {
            if (i + 1 >= n || s[i + 1] != '\n')
                addc(b, one_line ? ' ' : '\n');
        } else if (cp == '\n' || cp == '\t') {
            addc(b, one_line ? ' ' : (char)cp);
        } else if (cp < 32 || (cp >= 127 && cp < 160)) {
            addc(b, '?');
        } else if ((cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069) ||
                   cp == 0x200E || cp == 0x200F || cp == 0xFEFF) {
            ;
        } else {
            add(b, s + i, k);
        }
        i += k;
    }
}

/* Converts to UTF-8, whatever the label says or doesn't. */
static void to_utf8(struct buf *out, const char *charset, const char *s, size_t n)
{
    char cs[64];
    char *in;
    size_t i, left = n;
    iconv_t cd;

    for (i = 0; charset[i] != '\0' && i + 1 < sizeof cs; i++) {
        char c = charset[i];

        /* Only names: glibc reads '/' and ',' as options. */
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '-' || c == '_' || c == '.' || c == ':'))
            break;
        cs[i] = c;
    }
    cs[i] = '\0';
    if (strcasecmp(cs, "utf-8") == 0 || strcasecmp(cs, "utf8") == 0) {
        add(out, s, n);                     /* add_clean() marks what is invalid */
        return;
    }
    /* What is labelled Latin-1 is really Windows-1252, as in browsers. */
    if (strcasecmp(cs, "iso-8859-1") == 0 || strcasecmp(cs, "latin1") == 0)
        strcpy(cs, "WINDOWS-1252");
    cd = (iconv_t)-1;
    if (cs[0] != '\0' && strcasecmp(cs, "us-ascii") != 0 && strcasecmp(cs, "ascii") != 0)
        cd = iconv_open("UTF-8", cs);
    if (cd == (iconv_t)-1) {
        if (is_utf8(s, n)) {
            add(out, s, n);
            return;
        }
        cd = iconv_open("UTF-8", "WINDOWS-1252");
        if (cd == (iconv_t)-1) {
            add(out, s, n);
            return;
        }
    }
    in = malloc(n + 1);                     /* iconv wants it writable */
    if (in == NULL)
        die("out of memory");
    memcpy(in, s, n);
    for (char *p = in; left > 0;) {
        char tmp[4096], *o = tmp;
        size_t room = sizeof tmp, rc = iconv(cd, &p, &left, &o, &room);
        int e = errno;

        add(out, tmp, sizeof tmp - room);
        if (rc == (size_t)-1 && e != E2BIG) {
            adds(out, "\xEF\xBF\xBD");
            if (e != EILSEQ)
                break;
            p++;
            left--;
        }
    }
    {
        char tmp[64], *o = tmp;
        size_t room = sizeof tmp;

        if (iconv(cd, NULL, NULL, &o, &room) != (size_t)-1)
            add(out, tmp, sizeof tmp - room);
    }
    iconv_close(cd);
    free(in);
    add(out, "", 0);
}

/* ------------------------------------------------------------------------ */
/* Transfer encodings                                                        */
/* ------------------------------------------------------------------------ */

static void un_base64(struct buf *out, const char *s, size_t n)
{
    uint32_t v = 0;
    unsigned bits = 0;
    size_t i;

    for (i = 0; i < n; i++) {
        char c = s[i];
        uint32_t d;

        if (c >= 'A' && c <= 'Z') d = (uint32_t)(c - 'A');
        else if (c >= 'a' && c <= 'z') d = (uint32_t)(c - 'a' + 26);
        else if (c >= '0' && c <= '9') d = (uint32_t)(c - '0' + 52);
        else if (c == '+') d = 62;
        else if (c == '/') d = 63;
        else {
            if (c == '=')                   /* the next piece starts afresh */
                bits = 0;
            continue;
        }
        v = (v << 6 | d) & 0xFFFFFF;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            addc(out, (char)(uint8_t)(v >> bits));
        }
    }
    add(out, "", 0);
}

/* In a header, '_' is a space (RFC 2047). */
static void un_qp(struct buf *out, const char *s, size_t n, bool header)
{
    size_t i = 0, k;

    while (i < n) {
        if (s[i] == '=' && i + 2 < n && hexval(s[i + 1]) >= 0 && hexval(s[i + 2]) >= 0) {
            addc(out, (char)(uint8_t)(hexval(s[i + 1]) << 4 | hexval(s[i + 2])));
            i += 3;
            continue;
        }
        if (s[i] == '=' && !header) {       /* soft line break */
            for (k = i + 1; k < n && (s[k] == ' ' || s[k] == '\t' || s[k] == '\r'); k++)
                ;
            if (k == n || s[k] == '\n') {
                i = k + (k < n);
                continue;
            }
        }
        addc(out, header && s[i] == '_' ? ' ' : s[i]);
        i++;
    }
    add(out, "", 0);
}

/* ------------------------------------------------------------------------ */
/* Headers                                                                   */
/* ------------------------------------------------------------------------ */

/* Finds the blank line: returns the length of the headers, *body is after it. */
static size_t split(const char *s, size_t n, size_t *body)
{
    size_t i = 0;

    while (i < n) {
        const char *nl;

        if (s[i] == '\n' || (s[i] == '\r' && i + 1 < n && s[i + 1] == '\n')) {
            *body = i + (s[i] == '\n' ? 1 : 2);
            return i;
        }
        nl = memchr(s + i, '\n', n - i);
        if (nl == NULL)
            break;
        i = (size_t)(nl - s) + 1;
    }
    *body = n;
    return n;
}

/* The first header of that name, unfolded.  Empty if there is none. */
static void header(struct buf *out, const char *s, size_t n, const char *name)
{
    size_t i = 0, k = strlen(name), end;

    out->n = 0;
    add(out, "", 0);
    while (i < n) {
        const char *nl = memchr(s + i, '\n', n - i);

        end = nl == NULL ? n : (size_t)(nl - s) + 1;
        if (end - i > k && strncasecmp(s + i, name, k) == 0) {
            size_t c = i + k;

            while (c < end && (s[c] == ' ' || s[c] == '\t'))
                c++;
            if (c < end && s[c] == ':') {
                c++;
                while (end < n && (s[end] == ' ' || s[end] == '\t')) {
                    nl = memchr(s + end, '\n', n - end);
                    end = nl == NULL ? n : (size_t)(nl - s) + 1;
                }
                while (c < end && is_space(s[c]))
                    c++;
                while (end > c && is_space(s[end - 1]))
                    end--;
                for (; c < end; c++)
                    if (s[c] != '\r' && s[c] != '\n')
                        addc(out, s[c]);
                return;
            }
        }
        i = end;
    }
}

/* "=?charset?B?...?=" at s: returns its length, or 0. */
static size_t word(const char *s, size_t n, char *cs, size_t cssz, struct buf *raw)
{
    const char *q1, *q2, *e;
    size_t k;

    if (n < 8 || s[0] != '=' || s[1] != '?')
        return 0;
    q1 = memchr(s + 2, '?', n - 2);
    if (q1 == NULL || (size_t)(q1 - s) + 4 > n || q1[2] != '?')
        return 0;
    q2 = q1 + 3;
    e = memmem(q2, n - (size_t)(q2 - s), "?=", 2);
    if (e == NULL)
        return 0;
    k = (size_t)(q1 - (s + 2));
    if (k >= cssz)
        return 0;
    memcpy(cs, s + 2, k);
    cs[k] = '\0';
    cs[strcspn(cs, "*")] = '\0';            /* RFC 2231 language */
    if (q1[1] == 'B' || q1[1] == 'b')
        un_base64(raw, q2, (size_t)(e - q2));
    else if (q1[1] == 'Q' || q1[1] == 'q')
        un_qp(raw, q2, (size_t)(e - q2), true);
    else
        return 0;
    return (size_t)(e - s) + 2;
}

/* A header value as one line of clean UTF-8. */
static void decode_words(struct buf *out, const char *s, size_t n)
{
    struct buf text = { 0 }, raw = { 0 };
    char cs[64], last[64] = "";
    size_t i = 0, k, plain = 0;

    /* Pieces in the same charset are joined before they are converted, since
     * some senders cut characters in half. */
    while (i < n) {
        size_t had = raw.n;

        k = s[i] == '=' ? word(s + i, n - i, cs, sizeof cs, &raw) : 0;
        if (k == 0) {
            i++;
            continue;
        }
        if (plain < i || (had > 0 && strcasecmp(cs, last) != 0)) {
            size_t w = plain;

            while (w < i && is_space(s[w]))
                w++;
            if (had > 0 && w == i && strcasecmp(cs, last) == 0) {
                ;                           /* only space between two: drop it */
            } else {
                to_utf8(&text, last, had > 0 ? raw.s : "", had);
                if (w < i || plain == 0)
                    to_utf8(&text, "", s + plain, i - plain);
                memmove(raw.s, raw.s + had, raw.n - had);
                raw.n -= had;
            }
        }
        strcpy(last, cs);
        i += k;
        plain = i;
    }
    if (raw.n > 0)
        to_utf8(&text, last, raw.s, raw.n);
    to_utf8(&text, "", s + plain, n - plain);
    add_clean(out, text.s, text.n, true);
    add(out, "", 0);
    drop(&text);
    drop(&raw);
}

/* Steps over one "; name=value".  Returns false at the end. */
static bool next_param(const char **ps, struct buf *name, struct buf *val)
{
    const char *s = *ps;

    name->n = val->n = 0;
    add(name, "", 0);
    add(val, "", 0);
    while (*s != '\0' && *s != ';') {       /* to the end of what came before */
        if (*s == '"')
            for (s++; *s != '\0' && *s != '"'; s++)
                if (*s == '\\' && s[1] != '\0')
                    s++;
        if (*s != '\0')
            s++;
    }
    while (*s == ';' || is_space(*s))
        s++;
    if (*s == '\0')
        return false;
    for (; *s != '\0' && *s != '=' && *s != ';'; s++)
        if (!is_space(*s))
            addc(name, *s);
    if (*s == '=') {
        s++;
        while (is_space(*s))
            s++;
        if (*s == '"') {
            for (s++; *s != '\0' && *s != '"'; s++) {
                if (*s == '\\' && (s[1] == '"' || s[1] == '\\'))
                    s++;
                addc(val, *s);
            }
            if (*s == '"')
                s++;
        } else {
            while (*s != '\0' && *s != ';')
                addc(val, *s++);
            while (val->n > 0 && is_space(val->s[val->n - 1]))
                val->s[--val->n] = '\0';
        }
    }
    *ps = s;
    return true;
}

static void un_percent(struct buf *out, const char *s)
{
    for (; *s != '\0'; s++) {
        if (*s == '%' && hexval(s[1]) >= 0 && hexval(s[2]) >= 0) {
            addc(out, (char)(uint8_t)(hexval(s[1]) << 4 | hexval(s[2])));
            s += 2;
        } else {
            addc(out, *s);
        }
    }
}

/* A parameter of a Content- header, as clean UTF-8: name=, name*= or name*0=... */
static void param(struct buf *out, const char *value, const char *want)
{
    struct buf name = { 0 }, val = { 0 }, plain = { 0 }, raw = { 0 };
    char cs[64] = "", key[64];
    const char *s;
    size_t wl = strlen(want);
    bool ext = false, found = false;
    unsigned i;

    out->n = 0;
    add(out, "", 0);
    for (s = value; next_param(&s, &name, &val);)
        if (strcasecmp(name.s, want) == 0 && plain.n == 0)
            add(&plain, val.s, val.n);
    /* i == 0 looks for name*, then the pieces name*0, name*1... follow */
    for (i = 0; i <= MAX_SEGMENTS; i++) {
        bool got = false;

        if (i == 0)
            snprintf(key, sizeof key, "%s*", want);
        else
            snprintf(key, sizeof key, "%s*%u", want, i - 1);
        for (s = value; !got && next_param(&s, &name, &val);) {
            size_t kl = strlen(key);
            const char *v = val.s;

            if (name.n < wl || strncasecmp(name.s, key, kl) != 0)
                continue;
            if (name.s[kl] != '\0' && strcmp(name.s + kl, "*") != 0)
                continue;
            got = true;
            if (i == 0 || name.s[kl] == '*') {
                if (i <= 1) {               /* charset'language'text */
                    const char *a = strchr(v, '\''), *b = a == NULL ? NULL : strchr(a + 1, '\'');

                    if (b != NULL) {
                        snprintf(cs, sizeof cs, "%.*s", (int)(a - v < 63 ? a - v : 63), v);
                        v = b + 1;
                    }
                }
                ext = true;
                un_percent(&raw, v);
            } else {
                adds(&raw, v);
            }
        }
        found = found || got;
        if ((i == 0 && got) || (i > 0 && !got))
            break;
    }
    if (found) {
        struct buf u = { 0 };

        to_utf8(&u, ext ? cs : "", raw.s == NULL ? "" : raw.s, raw.n);
        add_clean(out, u.s, u.n, true);
        drop(&u);
    } else if (plain.n > 0) {
        decode_words(out, plain.s, plain.n);    /* against the rules, and common */
    }
    drop(&name);
    drop(&val);
    drop(&plain);
    drop(&raw);
}

/* ------------------------------------------------------------------------ */
/* HTML to text, roughly                                                     */
/* ------------------------------------------------------------------------ */

static bool tag_is(const char *s, size_t n, const char *names)
{
    size_t k = 0;

    while (k < n && ((s[k] >= 'a' && s[k] <= 'z') || (s[k] >= 'A' && s[k] <= 'Z') || (s[k] >= '0' && s[k] <= '9')))
        k++;
    while (k > 0 && *names != '\0') {
        size_t w = strcspn(names, " ");

        if (w == k && strncasecmp(s, names, k) == 0)
            return true;
        names += w + (names[w] == ' ');
    }
    return false;
}

static void add_cp(struct buf *b, uint32_t v)
{
    if (v == 0 || v > 0x10FFFF || (v >= 0xD800 && v < 0xE000))
        v = 0xFFFD;
    if (v < 0x80) {
        addc(b, (char)v);
    } else if (v < 0x800) {
        addc(b, (char)(uint8_t)(0xC0 | v >> 6));
        addc(b, (char)(uint8_t)(0x80 | (v & 63)));
    } else if (v < 0x10000) {
        addc(b, (char)(uint8_t)(0xE0 | v >> 12));
        addc(b, (char)(uint8_t)(0x80 | (v >> 6 & 63)));
        addc(b, (char)(uint8_t)(0x80 | (v & 63)));
    } else {
        addc(b, (char)(uint8_t)(0xF0 | v >> 18));
        addc(b, (char)(uint8_t)(0x80 | (v >> 12 & 63)));
        addc(b, (char)(uint8_t)(0x80 | (v >> 6 & 63)));
        addc(b, (char)(uint8_t)(0x80 | (v & 63)));
    }
}

static size_t entity(struct buf *out, const char *s, size_t n)
{
    static const struct { const char *name, *text; } known[] = {
        { "amp;", "&" }, { "lt;", "<" }, { "gt;", ">" }, { "quot;", "\"" }, { "apos;", "'" },
        { "nbsp;", " " }, { "copy;", "\u00A9" }, { "reg;", "\u00AE" }, { "ndash;", "\u2013" },
        { "mdash;", "\u2014" }, { "lsquo;", "\u2018" }, { "rsquo;", "\u2019" }, { "ldquo;", "\u201C" },
        { "rdquo;", "\u201D" }, { "bull;", "\u2022" }, { "hellip;", "\u2026" }, { "euro;", "\u20AC" },
        { "zwnj;", "" }, { "shy;", "" },
    };
    size_t i;

    for (i = 0; i < sizeof known / sizeof known[0]; i++) {
        size_t k = strlen(known[i].name);

        if (n > k && memcmp(s + 1, known[i].name, k) == 0) {
            adds(out, known[i].text);
            return k + 1;
        }
    }
    if (n > 3 && s[1] == '#') {
        bool hex = s[2] == 'x' || s[2] == 'X';
        size_t first = hex ? 3 : 2;
        uint32_t v = 0;

        for (i = first; i < n && i < first + 8; i++) {
            int d = hexval(s[i]);

            if (d < 0 || (!hex && d > 9))
                break;
            v = v * (hex ? 16u : 10u) + (uint32_t)d;
        }
        if (i > first && i < n && s[i] == ';') {
            add_cp(out, v);
            return i + 1;
        }
    }
    addc(out, '&');
    return 1;
}

static void html_text(struct buf *out, const char *s, size_t n)
{
    size_t i = 0;
    unsigned nls = 2;                       /* line ends just written */
    bool gap = false;

    while (i < n) {
        if (s[i] == '<') {
            const char *e;
            bool close = i + 1 < n && s[i + 1] == '/';
            size_t t = i + 1 + close;

            if (n - i >= 4 && memcmp(s + i, "<!--", 4) == 0) {
                e = memmem(s + i + 4, n - i - 4, "-->", 3);
                i = e == NULL ? n : (size_t)(e - s) + 3;
                continue;
            }
            if (t >= n || !((s[t] | 32) >= 'a' && (s[t] | 32) <= 'z') ) {
                if (t < n && (s[t] == '!' || s[t] == '?' || close)) {
                    e = memchr(s + i, '>', n - i);
                    i = e == NULL ? n : (size_t)(e - s) + 1;
                    continue;
                }
                goto text;
            }
            if (!close && tag_is(s + t, n - t, "style script title")) {
                const char *what = (s[t] | 32) == 't' ? "</title" : (s[t + 1] | 32) == 't' ? "</style" : "</script";

                for (i = t; i < n && !(s[i] == '<' && n - i >= strlen(what) &&
                                       strncasecmp(s + i, what, strlen(what)) == 0); i++)
                    ;
                continue;
            }
            if (tag_is(s + t, n - t, "br") ||
                tag_is(s + t, n - t, "p div tr li h1 h2 h3 h4 h5 h6 table ul ol blockquote pre hr")) {
                unsigned most = tag_is(s + t, n - t, "br p h1 h2 h3 h4 h5 h6 table blockquote") ? 2 : 1;

                if (nls < most) {
                    addc(out, '\n');
                    nls++;
                }
                gap = false;
                if (!close && tag_is(s + t, n - t, "li")) {
                    adds(out, "- ");
                    nls = 0;
                }
            } else if (tag_is(s + t, n - t, "td th")) {
                gap = nls == 0;
            }
            e = memchr(s + i, '>', n - i);
            i = e == NULL ? n : (size_t)(e - s) + 1;
            continue;
        }
        if (is_space(s[i])) {
            gap = nls == 0;
            i++;
            continue;
        }
text:
        if (gap)
            addc(out, ' ');
        gap = false;
        nls = 0;
        if (s[i] == '&')
            i += entity(out, s + i, n - i);
        else
            addc(out, s[i++]);
    }
    if (nls == 0)
        addc(out, '\n');
}

/* ------------------------------------------------------------------------ */
/* One message                                                               */
/* ------------------------------------------------------------------------ */

struct mail {
    int dir;
    struct buf text, html, list;
    bool has_text;
    unsigned nfiles, nparts;
    bool failed;
};

static bool write_all(int fd, const char *s, size_t n)
{
    while (n > 0) {
        ssize_t k = write(fd, s, n);

        if (k < 0) {
            if (errno == EINTR)
                continue;
            return false;
        }
        s += k;
        n -= (size_t)k;
    }
    return true;
}

static void save_as(struct mail *m, const char *name, const char *s, size_t n)
{
    int fd = openat(m->dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    bool ok = fd >= 0 && write_all(fd, s, n);

    if (fd >= 0 && close(fd) != 0)
        ok = false;
    if (!ok) {
        fprintf(stderr, "unbag: cannot write %s: %s\n", name, strerror(errno));
        m->failed = true;
    }
}

/* A name that is only a name: no directories, not hidden, not an option. */
static void safe_name(struct buf *out, const struct buf *name)
{
    size_t i, start = 0, n;
    char ext[16] = "";
    const char *dot;

    out->n = 0;
    add(out, "", 0);
    for (i = 0; i < name->n; i++)
        if (name->s[i] == '/' || name->s[i] == '\\')
            start = i + 1;
    for (i = start; i < name->n; i++) {
        char c = name->s[i];

        addc(out, strchr(":*?\"<>|", c) != NULL ? '_' : c);
    }
    while (out->n > 0 && (out->s[out->n - 1] == ' ' || out->s[out->n - 1] == '.'))
        out->s[--out->n] = '\0';
    for (i = 0; out->s[i] == ' '; i++)
        ;
    memmove(out->s, out->s + i, out->n - i + 1);
    out->n -= i;
    if (out->n > 0 && (out->s[0] == '.' || out->s[0] == '-'))
        out->s[0] = '_';
    if (out->n > MAX_NAME) {                /* keep the extension */
        dot = strrchr(out->s, '.');
        if (dot != NULL && strlen(dot) < sizeof ext)
            strcpy(ext, dot);
        n = MAX_NAME - strlen(ext);
        while (n > 0 && ((unsigned char)out->s[n] & 0xC0) == 0x80)
            n--;
        out->n = n;
        adds(out, ext);
    }
}

static const char *extension(const char *type)
{
    static const char *const known[][2] = {
        { "image/jpeg", ".jpg" }, { "image/png", ".png" }, { "image/gif", ".gif" },
        { "image/webp", ".webp" }, { "image/svg+xml", ".svg" }, { "application/pdf", ".pdf" },
        { "application/zip", ".zip" }, { "application/gzip", ".gz" }, { "application/json", ".json" },
        { "text/calendar", ".ics" }, { "text/csv", ".csv" }, { "text/plain", ".txt" },
        { "text/html", ".html" }, { "text/vcard", ".vcf" }, { "text/x-amp-html", ".html" },
        { "message/rfc822", ".eml" }, { "application/pgp-signature", ".asc" },
        { "application/pkcs7-signature", ".p7s" }, { "message/delivery-status", ".txt" },
        { "text/rfc822-headers", ".txt" },
    };
    size_t i;

    for (i = 0; i < sizeof known / sizeof known[0]; i++)
        if (strcmp(type, known[i][0]) == 0)
            return known[i][1];
    return ".bin";
}

static void save_file(struct mail *m, const struct buf *name, const char *type, const struct buf *data)
{
    struct buf safe = { 0 }, try = { 0 };
    char num[32];
    unsigned i;

    if (m->nfiles++ >= MAX_FILES) {
        if (m->nfiles == MAX_FILES + 1)
            adds(&m->list, "(and more: too many to save)\n");
        return;
    }
    safe_name(&safe, name);
    if (safe.n == 0) {
        snprintf(num, sizeof num, "part-%u", m->nfiles);
        adds(&safe, num);
        adds(&safe, extension(type));
    }
    for (i = 1;; i++) {                     /* a second a.pdf becomes a-2.pdf */
        const char *dot = strrchr(safe.s, '.');
        size_t stem = dot == NULL || dot == safe.s ? safe.n : (size_t)(dot - safe.s);
        struct stat st;

        try.n = 0;
        add(&try, safe.s, stem);
        if (i > 1) {
            snprintf(num, sizeof num, "-%u", i);
            adds(&try, num);
        }
        adds(&try, safe.s + stem);
        if (strcasecmp(try.s, "message.txt") != 0 && strcasecmp(try.s, "body.html") != 0 &&
            fstatat(m->dir, try.s, &st, AT_SYMLINK_NOFOLLOW) != 0)
            break;
    }
    save_as(m, try.s, data->s, data->n);
    adds(&m->list, "  ");
    add(&m->list, try.s, try.n);
    snprintf(num, sizeof num, ", %zu bytes, ", data->n);
    adds(&m->list, num);
    add_clean(&m->list, type, strlen(type), true);
    addc(&m->list, '\n');
    drop(&safe);
    drop(&try);
}

static void part(struct mail *m, const char *s, size_t n, unsigned depth, const char *deftype);

/* Returns false if the boundary never shows up. */
static bool multipart(struct mail *m, const char *s, size_t n, const char *boundary, unsigned depth,
                      const char *deftype)
{
    size_t i = 0, bl = strlen(boundary), start = 0;
    bool in = false;

    while (i < n) {
        const char *nl = memchr(s + i, '\n', n - i);
        size_t end = nl == NULL ? n : (size_t)(nl - s) + 1;

        if (end - i >= bl + 2 && s[i] == '-' && s[i + 1] == '-' && memcmp(s + i + 2, boundary, bl) == 0) {
            size_t k = i + 2 + bl;
            bool last = end - k >= 2 && s[k] == '-' && s[k + 1] == '-';

            if (last)
                k += 2;
            while (k < end && is_space(s[k]))
                k++;
            if (k == end) {
                if (in) {
                    size_t e = i;           /* the line end before it isn't content */

                    if (e > start && s[e - 1] == '\n')
                        e--;
                    if (e > start && s[e - 1] == '\r')
                        e--;
                    part(m, s + start, e - start, depth + 1, deftype);
                }
                in = true;
                start = end;
                if (last)
                    return true;
            }
        }
        i = end;
    }
    if (in && start < n)                    /* cut short: take what there is */
        part(m, s + start, n - start, depth + 1, deftype);
    return in;
}

static void part(struct mail *m, const char *s, size_t n, unsigned depth, const char *deftype)
{
    struct buf ctype = { 0 }, disp = { 0 }, enc = { 0 }, name = { 0 }, type = { 0 }, val = { 0 }, data = { 0 };
    size_t body, hl = split(s, n, &body);
    bool attached;

    if (m->nparts++ > MAX_FILES * 4)
        return;
    header(&ctype, s, hl, "Content-Type");
    header(&disp, s, hl, "Content-Disposition");
    header(&enc, s, hl, "Content-Transfer-Encoding");
    add(&type, ctype.s, strcspn(ctype.s, "; \t"));
    if (strchr(type.s, '/') == NULL) {
        type.n = 0;
        adds(&type, deftype);
    }
    lowercase(&type);
    s += body;
    n -= body;

    if (strncmp(type.s, "multipart/", 10) == 0 && depth < MAX_DEPTH) {
        /* Boundaries are bytes, and must match exactly: no decoding. */
        struct buf pn = { 0 }, pv = { 0 };
        const char *p = ctype.s;
        bool done = false;

        while (!done && next_param(&p, &pn, &pv))
            if (strcasecmp(pn.s, "boundary") == 0 && pv.n > 0) {
                done = multipart(m, s, n, pv.s, depth,
                                 strcmp(type.s, "multipart/digest") == 0 ? "message/rfc822" : "text/plain");
                break;
            }
        drop(&pn);
        drop(&pv);
        if (done)
            goto out;
        type.n = 0;
        adds(&type, "text/plain");          /* show it as it is */
    }

    param(&name, disp.s, "filename");
    if (name.n == 0)
        param(&name, ctype.s, "name");
    enc.s[strcspn(enc.s, "; \t")] = '\0';
    if (strcasecmp(enc.s, "base64") == 0)
        un_base64(&data, s, n);
    else if (strcasecmp(enc.s, "quoted-printable") == 0)
        un_qp(&data, s, n, false);
    else
        add(&data, s, n);

    attached = name.n > 0 || strncasecmp(disp.s, "attachment", 10) == 0;
    if (!attached && strcmp(type.s, "text/plain") == 0) {
        struct buf u = { 0 };

        param(&val, ctype.s, "charset");
        to_utf8(&u, val.s, data.s, data.n);
        if (m->has_text)
            addc(&m->text, '\n');
        add_clean(&m->text, u.s, u.n, false);
        if (m->text.n > 0 && m->text.s[m->text.n - 1] != '\n')
            addc(&m->text, '\n');
        m->has_text = true;
        drop(&u);
    } else if (!attached && strcmp(type.s, "text/html") == 0 && m->html.n == 0) {
        param(&val, ctype.s, "charset");
        to_utf8(&m->html, val.s, data.s, data.n);
    } else {
        save_file(m, &name, type.s, &data);
    }
out:
    drop(&ctype);
    drop(&disp);
    drop(&enc);
    drop(&name);
    drop(&type);
    drop(&val);
    drop(&data);
}

static bool only_space(const struct buf *b)
{
    size_t i;

    for (i = 0; i < b->n; i++)
        if (!is_space(b->s[i]))
            return false;
    return true;
}

static void unbag(struct mail *m, const char *s, size_t n)
{
    static const char *const show[] = { "From", "To", "Cc", "Reply-To", "Date", "Subject" };
    struct buf out = { 0 }, h = { 0 }, raw = { 0 };
    size_t body, hl, i;

    hl = split(s, n, &body);
    part(m, s, n, 0, "text/plain");

    for (i = 0; i < sizeof show / sizeof show[0]; i++) {
        header(&raw, s, hl, show[i]);
        if (raw.n == 0)
            continue;
        h.n = 0;
        decode_words(&h, raw.s, raw.n);
        adds(&out, show[i]);
        adds(&out, ": ");
        add(&out, h.s, h.n);
        addc(&out, '\n');
    }
    addc(&out, '\n');
    if (!only_space(&m->text)) {
        add(&out, m->text.s, m->text.n);
    } else if (m->html.n > 0) {
        struct buf t = { 0 };

        html_text(&t, m->html.s, m->html.n);
        add_clean(&out, t.s, t.n, false);
        drop(&t);
    }
    if (m->html.n > 0) {
        /* The mark at the start makes a browser read it as UTF-8, whatever the
         * page itself still claims. */
        h.n = 0;
        adds(&h, "\xEF\xBB\xBF");
        add(&h, m->html.s, m->html.n);
        save_as(m, "body.html", h.s, h.n);
    }
    if (m->list.n > 0) {
        adds(&out, "\n--\nFiles:\n");
        add(&out, m->list.s, m->list.n);
    }
    save_as(m, "message.txt", out.s, out.n);
    drop(&out);
    drop(&h);
    drop(&raw);
}

/* ------------------------------------------------------------------------ */
/* Files                                                                     */
/* ------------------------------------------------------------------------ */

static bool read_file(const char *path, struct buf *b)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    char tmp[65536];
    ssize_t k;

    if (fd < 0)
        return false;
    while ((k = read(fd, tmp, sizeof tmp)) > 0)
        add(b, tmp, (size_t)k);
    close(fd);
    add(b, "", 0);
    return k == 0;
}

/* Returns false if something went wrong. */
static bool do_file(const char *path, const char *outdir)
{
    struct buf in = { 0 }, dest = { 0 }, tmp = { 0 };
    struct mail m;
    struct stat st;
    const char *slash = strrchr(path, '/'), *base = slash == NULL ? path : slash + 1;
    size_t bl = strlen(base);
    bool ok = false;

    memset(&m, 0, sizeof m);
    if (outdir != NULL)
        adds(&dest, outdir);
    else if (slash != NULL)
        add(&dest, path, (size_t)(slash - path));
    else
        adds(&dest, ".");
    addc(&dest, '/');
    add(&tmp, dest.s, dest.n);
    adds(&tmp, ".unbag-XXXXXX");
    if (bl > 4 && strcasecmp(base + bl - 4, ".eml") == 0) {
        add(&dest, base, bl - 4);
    } else {
        adds(&dest, base);
        adds(&dest, ".d");
    }

    if (lstat(dest.s, &st) == 0) {
        printf("%s: already there\n", dest.s);
        ok = true;
        goto out;
    }
    if (!read_file(path, &in)) {
        fprintf(stderr, "unbag: cannot read %s: %s\n", path, strerror(errno));
        goto out;
    }
    /* Made under another name, so a directory that has its name is complete. */
    if (mkdtemp(tmp.s) == NULL || (m.dir = open(tmp.s, O_RDONLY | O_DIRECTORY | O_CLOEXEC)) < 0) {
        fprintf(stderr, "unbag: cannot make %s: %s\n", tmp.s, strerror(errno));
        goto out;
    }
    unbag(&m, in.s, in.n);
    close(m.dir);
    if (m.failed) {
        fprintf(stderr, "unbag: %s: unfinished, left in %s\n", path, tmp.s);
    } else if (rename(tmp.s, dest.s) != 0) {
        fprintf(stderr, "unbag: cannot rename %s to %s: %s\n", tmp.s, dest.s, strerror(errno));
    } else {
        printf("%s: %u file%s\n", dest.s, m.nfiles, m.nfiles == 1 ? "" : "s");
        ok = true;
    }
out:
    drop(&in);
    drop(&dest);
    drop(&tmp);
    drop(&m.text);
    drop(&m.html);
    drop(&m.list);
    return ok;
}

static void usage(FILE *f)
{
    fputs("usage: unbag [-o DIR] MAIL.eml...\n"
          "unbag " UNBAG_VERSION ": takes each mail apart into a directory MAIL: message.txt, body.html\n"
          "and the attachments.  A mail whose directory exists is skipped.\n\n"
          "  -o DIR    make the directories in DIR (default: next to each mail)\n"
          "  -h        this help\n", f);
}

int main(int argc, char **argv)
{
    const char *outdir = NULL;
    int opt, i;
    bool ok = true;

    while ((opt = getopt(argc, argv, "o:h")) != -1) {
        switch (opt) {
        case 'o': outdir = optarg; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind == argc) {
        usage(stderr);
        return 2;
    }
    umask(077);
    for (i = optind; i < argc; i++)
        if (!do_file(argv[i], outdir))
            ok = false;
    return ok ? 0 : 1;
}
