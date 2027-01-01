/* Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * wwChttpd - static-file HTTP/1.1 server for Linux that speaks whatever works,
 * clear or crypto.  Derived from PQChttpd.c, without its post-quantum-only policy.
 *
 *   one port         the first byte of a connection decides: TLS, or HTTP in
 *                    the clear (-S turns the clear off)
 *   protocol         TLS 1.2 and 1.3; with -O also TLS 1.0 and 1.1
 *   key exchange     hybrid and pure ML-KEM, X25519, X448, NIST curves, DH, RSA
 *   authentication   any key OpenSSL can use: RSA, ECDSA, EdDSA, ML-DSA; give
 *                    -c and -k once per key type to serve several
 *   also             never anonymous or unencrypted cipher suites, no 0-RTT,
 *                    no resumption, no renegotiation
 *
 * This is the fallback.  Classical key exchange can be recorded now and broken
 * by a quantum computer later, and clear HTTP can be read and changed by anyone
 * on the path.  Nothing here is CNSA 2.0.
 *
 * Serves the current working directory.  Every path is resolved with
 * openat2(2) + RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS, so neither "..",
 * absolute symlinks nor relative symlinks can escape the served directory.
 *
 * Requires: Linux >= 5.6, OpenSSL >= 3.5.  See README.md.
 */
#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/openat2.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/opensslv.h>
#include <openssl/provider.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "OpenSSL 3.5 or newer is required (ML-KEM and ML-DSA in TLS 1.3)"
#endif
#ifndef SYS_openat2
#error "openat2(2) is not available in these kernel headers (Linux >= 5.6 needed)"
#endif

/* ------------------------------------------------------------------------ */
/* Policy and limits                                                         */
/* ------------------------------------------------------------------------ */

#define SERVER_NAME         "wwChttpd"
#define SERVER_VERSION      "1.27"
/* Free text in Server must be an RFC 9110 comment, hence the parentheses. */
#define SERVER_HDR          "Server: " SERVER_NAME "/" SERVER_VERSION \
                            " (Copyright 2027 Richards American Defense Company, " \
                            "CAGE Code 9MY38)\r\n"

/* Whatever works, strongest first.  "?" skips what this OpenSSL lacks. */
#define WWC_GROUPS          "?X25519MLKEM768:?SecP256r1MLKEM768:?SecP384r1MLKEM1024:" \
                            "?MLKEM1024:?MLKEM768:?X25519:?P-256:?X448:?P-384:?P-521:" \
                            "?ffdhe2048:?ffdhe3072:?ffdhe4096:?MLKEM512"
#define WWC_CIPHERSUITES    "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:" \
                            "TLS_AES_128_GCM_SHA256"
/* TLS 1.2 and lower.  Never anonymous, never unencrypted. */
#define WWC_CIPHERS         "DEFAULT:!aNULL:!eNULL:!PSK:!SRP:@SECLEVEL=1"
#define WWC_CIPHERS_OLD     "ALL:!aNULL:!eNULL:!PSK:!SRP:@SECLEVEL=0"     /* -O */

#define HEAD_MAX            16384   /* request-line + header section, bytes   */
#define TARGET_MAX          8000    /* request-target, bytes                   */
#define MAX_FIELDS          100     /* header field lines per request          */
#define HANDSHAKE_SECS      10      /* hard cap for the TLS handshake          */
#define REQUEST_SECS        30      /* hard cap to receive one request head    */
#define IO_IDLE_SECS        15      /* socket read/write inactivity timeout    */
#define LINGER_SECS         2       /* lingering close (RFC 9112 section 9.6)  */
#define MAX_REQS_PER_CONN   1000
#define LISTING_MAX_ENTRIES 5000
#define OUTBUF_SIZE         65536
#define DEFAULT_PORT        "8880"
#define MAX_CERTS           8       /* -c/-k pairs: one per key type            */
#define DEFAULT_MAX_CHILD   64

#define ALLOW_HDR           "Allow: GET, HEAD, OPTIONS\r\n"

/* ------------------------------------------------------------------------ */
/* Global state                                                              */
/* ------------------------------------------------------------------------ */

static struct {
    const char *cert[MAX_CERTS];
    const char *key[MAX_CERTS];
    int ncert;
    int nkey;
    const char *bind;
    const char *port;
    const char *user;
    long max_children;
    bool listing;
    bool allow_dot;
    bool fips;
    bool old;                   /* -O: TLS 1.0, 1.1 and SHA-1 too         */
    bool tls_only;              /* -S: no HTTP in the clear               */
} g_cfg = { .port = DEFAULT_PORT, .max_children = DEFAULT_MAX_CHILD };

static int g_rootfd = -1;                  /* O_PATH handle on the CWD      */
static volatile sig_atomic_t g_stop = 0;

enum method { M_GET, M_HEAD, M_OPTIONS, M_KNOWN_OTHER, M_UNKNOWN };

struct request {
    const char *method;
    size_t method_len;
    enum method m;
    const char *target;
    size_t target_len;
    int minor;                  /* HTTP/1.minor; 1.x with x > 1 is 1   */
    int host_count;
    bool conn_close;
    bool conn_keep_alive;
    bool has_te;
    bool cl_invalid;
    int cl_count;
    unsigned long long cl;
    bool has_ims;
    time_t ims;
    bool has_inm;
    bool inm_star;
};

struct target {
    char rel[PATH_MAX];         /* "." or "a/b/c": decoded, normalised    */
    const char *query;          /* raw "?..." or NULL                     */
    size_t query_len;
    bool trailing_slash;
    bool asterisk;
};

struct conn {
    SSL *ssl;                   /* NULL: HTTP in the clear                */
    int fd;
    bool ssl_dead;              /* cut off: no close_notify, or a reset   */
    char peer[NI_MAXHOST + NI_MAXSERV + 4];
    int status;                 /* last response status (for the log)     */
    unsigned long long bytes;   /* last response body bytes (for the log) */
    size_t inlen;
    char in[HEAD_MAX];
    size_t outlen;
    char out[OUTBUF_SIZE];
};

/* ------------------------------------------------------------------------ */
/* Logging                                                                   */
/* ------------------------------------------------------------------------ */

static void logmsg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logmsg(const char *fmt, ...)
{
    char line[1536];
    struct timespec ts;
    struct tm tm;
    va_list ap;
    int n, m;
    size_t off;

    clock_gettime(CLOCK_REALTIME, &ts);
    if (gmtime_r(&ts.tv_sec, &tm) == NULL)
        memset(&tm, 0, sizeof tm);
    n = snprintf(line, sizeof line, "%04d-%02d-%02dT%02d:%02d:%02dZ [%ld] ",
                 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                 tm.tm_hour, tm.tm_min, tm.tm_sec, (long)getpid());
    if (n < 0 || (size_t)n >= sizeof line)
        return;
    off = (size_t)n;
    va_start(ap, fmt);
    m = vsnprintf(line + off, sizeof line - off, fmt, ap);
    va_end(ap);
    if (m < 0)
        return;
    off += (size_t)m;
    if (off > sizeof line - 2)
        off = sizeof line - 2;
    line[off++] = '\n';
    /* One write(2) per line so concurrent children do not interleave. */
    if (write(STDERR_FILENO, line, off) < 0) {
        /* nothing sensible to do */
    }
}

static void log_ssl_errors(void)
{
    unsigned long e;
    char buf[256];

    while ((e = ERR_get_error()) != 0) {
        ERR_error_string_n(e, buf, sizeof buf);
        logmsg("  openssl: %s", buf);
    }
}

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;

    va_start(ap, fmt);
    vsnprintf(buf, sizeof buf, fmt, ap);
    va_end(ap);
    logmsg("fatal: %s", buf);
    log_ssl_errors();
    exit(1);
}

/* Escape a request string for the log: printable ASCII except '"' and '\'. */
static void log_escape(const char *s, size_t n, char *out, size_t outsz)
{
    static const char hex[] = "0123456789abcdef";
    size_t o = 0, i;
    const size_t limit = 200;

    for (i = 0; i < n && i < limit; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 0x20 && c < 0x7f && c != '"' && c != '\\') {
            if (o + 1 >= outsz)
                break;
            out[o++] = (char)c;
        } else {
            if (o + 4 >= outsz)
                break;
            out[o++] = '\\';
            out[o++] = 'x';
            out[o++] = hex[c >> 4];
            out[o++] = hex[c & 15];
        }
    }
    if (i < n && o + 3 < outsz) {
        out[o++] = '.';
        out[o++] = '.';
        out[o++] = '.';
    }
    out[o] = '\0';
}

/* ------------------------------------------------------------------------ */
/* Small ASCII helpers (locale independent)                                  */
/* ------------------------------------------------------------------------ */

static bool is_digit(unsigned char c) { return c >= '0' && c <= '9'; }

static bool is_alnum(unsigned char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* RFC 9110 tchar */
static bool is_tchar(unsigned char c)
{
    return is_alnum(c) || (c != 0 && strchr("!#$%&'*+-.^_`|~", c) != NULL);
}

static bool is_unreserved(unsigned char c)
{
    return is_alnum(c) || c == '-' || c == '.' || c == '_' || c == '~';
}

static unsigned char to_lower(unsigned char c)
{
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

/* Case-insensitive compare of a[0..alen) with the NUL-terminated b. */
static bool ieq(const char *a, size_t alen, const char *b)
{
    size_t i;

    if (strlen(b) != alen)
        return false;
    for (i = 0; i < alen; i++)
        if (to_lower((unsigned char)a[i]) != to_lower((unsigned char)b[i]))
            return false;
    return true;
}

static int hexval(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

/* ------------------------------------------------------------------------ */
/* HTTP dates                                                                */
/* ------------------------------------------------------------------------ */

static void http_date(time_t t, char *out, size_t outsz)
{
    static const char *const wday[] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" };
    static const char *const mon[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun",
                                       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
    struct tm tm;

    if (gmtime_r(&t, &tm) == NULL || tm.tm_wday < 0 || tm.tm_wday > 6 ||
        tm.tm_mon < 0 || tm.tm_mon > 11) {
        snprintf(out, outsz, "Thu, 01 Jan 1970 00:00:00 GMT");
        return;
    }
    snprintf(out, outsz, "%s, %02d %s %04d %02d:%02d:%02d GMT",
             wday[tm.tm_wday], tm.tm_mday, mon[tm.tm_mon], tm.tm_year + 1900,
             tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* Accepts the three HTTP-date forms (RFC 9110 section 5.6.7). */
static bool parse_http_date(const char *v, size_t n, time_t *out)
{
    static const char *const fmts[] = {
        "%a, %d %b %Y %H:%M:%S GMT",  /* IMF-fixdate */
        "%A, %d-%b-%y %H:%M:%S GMT",  /* obsolete RFC 850 */
        "%a %b %e %H:%M:%S %Y",       /* ANSI C asctime() */
    };
    char tmp[64];
    size_t i;

    if (n == 0 || n >= sizeof tmp)
        return false;
    memcpy(tmp, v, n);
    tmp[n] = '\0';
    for (i = 0; i < sizeof fmts / sizeof fmts[0]; i++) {
        struct tm tm;
        const char *end;
        time_t t;

        memset(&tm, 0, sizeof tm);
        end = strptime(tmp, fmts[i], &tm);
        if (end == NULL || *end != '\0')
            continue;
        t = timegm(&tm);
        if (t == (time_t)-1)
            return false;
        *out = t;
        return true;
    }
    return false;
}

/* ------------------------------------------------------------------------ */
/* Request parsing (RFC 9112).  Pure functions: no I/O, no globals.          */
/* ------------------------------------------------------------------------ */

/* Offset just past the empty line that ends the header section, or 0. */
static size_t find_head_end(const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        size_t j;

        if (b[i] != '\n')
            continue;
        j = i + 1;
        if (j < n && b[j] == '\r')
            j++;
        if (j < n && b[j] == '\n')
            return j + 1;
    }
    return 0;
}

static enum method classify_method(const char *m, size_t n)
{
    /* Methods are case-sensitive (RFC 9110 section 9.1). */
    static const char *const other[] = { "POST", "PUT", "DELETE", "CONNECT",
                                         "TRACE", "PATCH" };
    size_t i;

    if (n == 3 && memcmp(m, "GET", 3) == 0)
        return M_GET;
    if (n == 4 && memcmp(m, "HEAD", 4) == 0)
        return M_HEAD;
    if (n == 7 && memcmp(m, "OPTIONS", 7) == 0)
        return M_OPTIONS;
    for (i = 0; i < sizeof other / sizeof other[0]; i++)
        if (strlen(other[i]) == n && memcmp(m, other[i], n) == 0)
            return M_KNOWN_OTHER;
    return M_UNKNOWN;
}

/* Host = uri-host [ ":" port ] (RFC 9110 section 7.2), loosely. */
static bool valid_host(const char *v, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)v[i];
        if (is_unreserved(c) || (c != 0 && strchr("!$&'()*+,;=:[]%", c) != NULL))
            continue;
        return false;
    }
    return true;
}

static void parse_connection(const char *v, size_t n, struct request *rq)
{
    size_t i = 0;

    while (i < n) {
        size_t s, e;

        while (i < n && (v[i] == ' ' || v[i] == '\t' || v[i] == ','))
            i++;
        s = i;
        while (i < n && v[i] != ',')
            i++;
        e = i;
        while (e > s && (v[e - 1] == ' ' || v[e - 1] == '\t'))
            e--;
        if (ieq(v + s, e - s, "close"))
            rq->conn_close = true;
        else if (ieq(v + s, e - s, "keep-alive"))
            rq->conn_keep_alive = true;
    }
}

/*
 * Parse a complete request head buf[0..len) (ending in an empty line).
 * Returns 0 if the request is well-formed and carries no body, otherwise
 * the HTTP status to answer with (after which the connection is closed).
 */
static int parse_request(const char *buf, size_t len, struct request *rq)
{
    const char *eol, *sp1, *sp2, *rest, *ver;
    size_t llen, restlen, verlen, pos, i;
    int nfields = 0;
    bool ended = false;

    memset(rq, 0, sizeof *rq);
    rq->m = M_GET;

    /* No NUL anywhere; CR only as part of CRLF (RFC 9112 section 2.2). */
    for (i = 0; i < len; i++) {
        if (buf[i] == '\0')
            return 400;
        if (buf[i] == '\r' && (i + 1 >= len || buf[i + 1] != '\n'))
            return 400;
    }

    /* request-line = method SP request-target SP HTTP-version */
    eol = memchr(buf, '\n', len);
    if (eol == NULL)
        return 400;
    llen = (size_t)(eol - buf);
    pos = llen + 1;
    if (llen > 0 && buf[llen - 1] == '\r')
        llen--;

    sp1 = memchr(buf, ' ', llen);
    if (sp1 == NULL || sp1 == buf)
        return 400;
    rq->method = buf;
    rq->method_len = (size_t)(sp1 - buf);
    for (i = 0; i < rq->method_len; i++)
        if (!is_tchar((unsigned char)buf[i]))
            return 400;
    rq->m = classify_method(rq->method, rq->method_len);

    rest = sp1 + 1;
    restlen = llen - rq->method_len - 1;
    sp2 = memchr(rest, ' ', restlen);
    if (sp2 == NULL || sp2 == rest)
        return 400;
    rq->target = rest;
    rq->target_len = (size_t)(sp2 - rest);
    ver = sp2 + 1;
    verlen = restlen - rq->target_len - 1;

    if (verlen != 8 || memcmp(ver, "HTTP/", 5) != 0 ||
        !is_digit((unsigned char)ver[5]) || ver[6] != '.' ||
        !is_digit((unsigned char)ver[7]))
        return 400;
    if (ver[5] != '1')
        return 505;
    rq->minor = ver[7] - '0';
    if (rq->minor > 1)
        rq->minor = 1;

    if (rq->target_len > TARGET_MAX)
        return 414;
    for (i = 0; i < rq->target_len; i++) {
        unsigned char c = (unsigned char)rq->target[i];
        if (c <= 0x20 || c >= 0x7f || c == '#')
            return 400;
    }

    /* field-line = field-name ":" OWS field-value OWS */
    while (pos < len) {
        const char *l = buf + pos, *e, *colon, *v;
        size_t ll, nlen, vlen;

        e = memchr(l, '\n', len - pos);
        if (e == NULL)
            return 400;
        ll = (size_t)(e - l);
        pos += ll + 1;
        if (ll > 0 && l[ll - 1] == '\r')
            ll--;
        if (ll == 0) {
            ended = true;
            break;
        }
        if (++nfields > MAX_FIELDS)
            return 431;
        if (l[0] == ' ' || l[0] == '\t')
            return 400;                     /* obs-fold */
        colon = memchr(l, ':', ll);
        if (colon == NULL || colon == l)
            return 400;
        nlen = (size_t)(colon - l);
        for (i = 0; i < nlen; i++)
            if (!is_tchar((unsigned char)l[i]))
                return 400;                 /* includes whitespace before ':' */
        v = colon + 1;
        vlen = ll - nlen - 1;
        while (vlen > 0 && (v[0] == ' ' || v[0] == '\t')) {
            v++;
            vlen--;
        }
        while (vlen > 0 && (v[vlen - 1] == ' ' || v[vlen - 1] == '\t'))
            vlen--;
        for (i = 0; i < vlen; i++) {
            unsigned char c = (unsigned char)v[i];
            if ((c < 0x20 && c != '\t') || c == 0x7f)
                return 400;
        }

        if (ieq(l, nlen, "host")) {
            rq->host_count++;
            if (!valid_host(v, vlen))
                return 400;
        } else if (ieq(l, nlen, "content-length")) {
            unsigned long long n = 0;
            bool bad = (vlen == 0 || vlen > 18);
            for (i = 0; !bad && i < vlen; i++) {
                if (!is_digit((unsigned char)v[i]))
                    bad = true;
                else
                    n = n * 10 + (unsigned long long)(v[i] - '0');
            }
            if (bad || (rq->cl_count > 0 && n != rq->cl))
                rq->cl_invalid = true;
            rq->cl = n;
            rq->cl_count++;
        } else if (ieq(l, nlen, "transfer-encoding")) {
            rq->has_te = true;
        } else if (ieq(l, nlen, "connection")) {
            parse_connection(v, vlen, rq);
        } else if (ieq(l, nlen, "if-modified-since")) {
            time_t t;
            if (parse_http_date(v, vlen, &t)) {
                rq->has_ims = true;
                rq->ims = t;
            }
        } else if (ieq(l, nlen, "if-none-match")) {
            rq->has_inm = true;
            if (vlen == 1 && v[0] == '*')
                rq->inm_star = true;
        }
    }
    if (!ended || pos != len)
        return 400;

    /* Message framing (RFC 9112 section 6).  This server takes no bodies. */
    if (rq->cl_invalid)
        return 400;
    if (rq->has_te)
        return 501;
    if (rq->cl > 0)
        return 413;
    /* RFC 9112 section 3.2 */
    if (rq->host_count > 1)
        return 400;
    if (rq->minor >= 1 && rq->host_count == 0)
        return 400;
    return 0;
}

/*
 * Turn a request-target into a normalised relative path beneath the root.
 * Accepts origin-form, absolute-form and asterisk-form.  Rejects encoded
 * '/', NUL and control bytes, "." and ".." segments, and (unless allowed)
 * any segment starting with '.'.  Returns 0 or an HTTP status.
 */
static int resolve_target(const char *t, size_t tlen, bool allow_dot, struct target *out)
{
    const char *p = t, *q;
    size_t plen = tlen, path_len, i, dl = 0, rlen = 0;
    char dec[PATH_MAX];

    out->rel[0] = '\0';
    out->query = NULL;
    out->query_len = 0;
    out->trailing_slash = false;
    out->asterisk = false;

    if (tlen == 0)
        return 400;
    /* parse_request() already enforces this; repeat it so this function is
     * safe on any input (visible ASCII only, no fragment). */
    for (i = 0; i < tlen; i++) {
        unsigned char c = (unsigned char)t[i];
        if (c <= 0x20 || c >= 0x7f || c == '#')
            return 400;
    }
    if (tlen == 1 && t[0] == '*') {
        out->asterisk = true;
        return 0;
    }
    if (t[0] != '/') {
        size_t skip;

        if (tlen >= 7 && ieq(t, 7, "http://"))
            skip = 7;
        else if (tlen >= 8 && ieq(t, 8, "https://"))
            skip = 8;
        else
            return 400;
        i = skip;
        while (i < tlen && t[i] != '/' && t[i] != '?')
            i++;
        if (i == skip)
            return 400;                     /* empty authority */
        p = t + i;
        plen = tlen - i;
    }

    q = plen > 0 ? memchr(p, '?', plen) : NULL;
    path_len = q != NULL ? (size_t)(q - p) : plen;
    if (q != NULL) {
        out->query = q;
        out->query_len = plen - path_len;
    }

    /* Percent-decode the path. */
    for (i = 0; i < path_len; i++) {
        unsigned char c = (unsigned char)p[i];

        if (c == '%') {
            int hi, lo;

            if (path_len - i < 3)
                return 400;
            hi = hexval((unsigned char)p[i + 1]);
            lo = hexval((unsigned char)p[i + 2]);
            if (hi < 0 || lo < 0)
                return 400;
            c = (unsigned char)(hi * 16 + lo);
            i += 2;
            if (c == '/' || c < 0x20 || c == 0x7f)
                return 400;                 /* encoded '/', NUL, controls */
        }
        if (dl + 1 >= sizeof dec)
            return 414;
        dec[dl++] = (char)c;
    }
    if (dl == 0)
        dec[dl++] = '/';                    /* absolute-form without path */
    dec[dl] = '\0';
    if (dec[0] != '/')
        return 400;
    out->trailing_slash = dec[dl - 1] == '/';

    /* Split into segments, dropping empty ones ("//"). */
    i = 0;
    while (i < dl) {
        size_t s, seglen;
        const char *seg;

        while (i < dl && dec[i] == '/')
            i++;
        s = i;
        while (i < dl && dec[i] != '/')
            i++;
        seglen = i - s;
        if (seglen == 0)
            break;
        seg = dec + s;
        if ((seglen == 1 && seg[0] == '.') ||
            (seglen == 2 && seg[0] == '.' && seg[1] == '.'))
            return 400;
        if (seg[0] == '.' && !allow_dot)
            return 404;
        if (seglen > NAME_MAX)
            return 404;
        if (rlen + (rlen ? 1 : 0) + seglen + 1 > sizeof out->rel)
            return 414;
        if (rlen)
            out->rel[rlen++] = '/';
        memcpy(out->rel + rlen, seg, seglen);
        rlen += seglen;
    }
    if (rlen == 0)
        out->rel[rlen++] = '.';
    out->rel[rlen] = '\0';
    return 0;
}

/* ------------------------------------------------------------------------ */
/* Filesystem access confined to the served directory                        */
/* ------------------------------------------------------------------------ */

static int openat2_beneath(const char *path, uint64_t flags)
{
    struct open_how how;
    int tries;

    memset(&how, 0, sizeof how);
    how.flags = flags;
    how.resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS;
    for (tries = 0;; tries++) {
        long fd = syscall(SYS_openat2, g_rootfd, path, &how, sizeof how);
        if (fd >= 0)
            return (int)fd;
        /* EAGAIN: RESOLVE_BENEATH detected a concurrent rename; retry. */
        if ((errno == EAGAIN || errno == EINTR) && tries < 8)
            continue;
        return -1;
    }
}

static int errno_status(int e)
{
    switch (e) {
    case ENOENT: case ENOTDIR: case ELOOP: case EXDEV:
    case ENAMETOOLONG: case ENXIO: case ENODEV:
        return 404;                         /* EXDEV/ELOOP: escape attempt */
    case EACCES: case EPERM:
        return 403;
    default:
        logmsg("filesystem error: %s", strerror(e));
        return 500;
    }
}

/* Stat rel through an O_PATH handle (opens nothing for reading). */
static int lookup(const char *rel, struct stat *st)
{
    int fd, r, e;

    fd = openat2_beneath(rel, O_PATH | O_CLOEXEC);
    if (fd < 0)
        return errno_status(errno);
    r = fstat(fd, st);
    e = errno;
    close(fd);
    return r < 0 ? errno_status(e) : 0;
}

/* Open rel for reading; it must still be the regular file lookup() saw. */
static int open_regular(const char *rel, const struct stat *expect, int *fdout, struct stat *st)
{
    int fd = openat2_beneath(rel, O_RDONLY | O_CLOEXEC | O_NOCTTY | O_NONBLOCK);

    if (fd < 0)
        return errno_status(errno);
    if (fstat(fd, st) < 0 || !S_ISREG(st->st_mode) ||
        st->st_dev != expect->st_dev || st->st_ino != expect->st_ino) {
        close(fd);
        return 404;
    }
    *fdout = fd;
    return 0;
}

static const char *mime_type(const char *path)
{
    static const struct { const char *ext, *type; } types[] = {
        { "html", "text/html; charset=utf-8" },  { "htm", "text/html; charset=utf-8" },
        { "xhtml", "application/xhtml+xml" },
        { "css", "text/css; charset=utf-8" },    { "js", "text/javascript; charset=utf-8" },
        { "mjs", "text/javascript; charset=utf-8" },
        { "json", "application/json" },          { "jsonld", "application/ld+json" },
        { "webmanifest", "application/manifest+json" },
        { "txt", "text/plain; charset=utf-8" },
        { "md", "text/markdown; charset=utf-8" }, { "csv", "text/csv; charset=utf-8" },
        { "xml", "application/xml" },            { "svg", "image/svg+xml" },
        { "png", "image/png" },                  { "jpg", "image/jpeg" },
        { "jpeg", "image/jpeg" },                { "gif", "image/gif" },
        { "apng", "image/apng" },                { "bmp", "image/bmp" },
        { "webp", "image/webp" },                { "avif", "image/avif" },
        { "ico", "image/vnd.microsoft.icon" },   { "pdf", "application/pdf" },
        { "wasm", "application/wasm" },          { "mp4", "video/mp4" },
        { "webm", "video/webm" },                { "ogv", "video/ogg" },
        { "mp3", "audio/mpeg" },                 { "m4a", "audio/mp4" },
        { "ogg", "audio/ogg" },                  { "opus", "audio/ogg" },
        { "wav", "audio/wav" },
        { "woff", "font/woff" },                 { "woff2", "font/woff2" },
        { "ttf", "font/ttf" },                   { "otf", "font/otf" },
        { "zip", "application/zip" },            { "gz", "application/gzip" },
        { "tar", "application/x-tar" },
    };
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    const char *dot = strrchr(base, '.');
    size_t i;

    if (dot == NULL || dot == base)
        return "application/octet-stream";
    for (i = 0; i < sizeof types / sizeof types[0]; i++)
        if (strcasecmp(dot + 1, types[i].ext) == 0)
            return types[i].type;
    return "application/octet-stream";
}

/* ------------------------------------------------------------------------ */
/* Response output                                                           */
/* ------------------------------------------------------------------------ */

static const char *reason(int status)
{
    switch (status) {
    case 200: return "OK";
    case 204: return "No Content";
    case 301: return "Moved Permanently";
    case 304: return "Not Modified";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    case 505: return "HTTP Version Not Supported";
    default:  return "Internal Server Error";
    }
}

/* ------------------------------------------------------------------------ */
/* Connection I/O: TLS, or the bare socket when c->ssl is NULL               */
/* ------------------------------------------------------------------------ */

/* On <= 0, *err says why as an SSL_ERROR_ code, for clear connections too. */
static int conn_read(struct conn *c, void *b, int n, int *err)
{
    ssize_t r;

    *err = SSL_ERROR_NONE;
    if (c->ssl != NULL) {
        r = SSL_read(c->ssl, b, n);
        if (r <= 0)
            *err = SSL_get_error(c->ssl, (int)r);
        ERR_clear_error();
        return (int)r;
    }
    do
        r = recv(c->fd, b, (size_t)n, 0);
    while (r < 0 && errno == EINTR);
    if (r == 0)
        *err = SSL_ERROR_ZERO_RETURN;
    else if (r < 0)
        *err = errno == EAGAIN || errno == EWOULDBLOCK ? SSL_ERROR_WANT_READ : SSL_ERROR_SYSCALL;
    return (int)r;
}

static int conn_write(struct conn *c, const void *b, int n)
{
    ssize_t r;

    if (c->ssl != NULL)
        return SSL_write(c->ssl, b, n);
    do
        r = send(c->fd, b, (size_t)n, MSG_NOSIGNAL);
    while (r < 0 && errno == EINTR);
    return (int)r;
}

/* What was negotiated, for the log and for scripts. */
static const char *tls_group(SSL *ssl)
{
    const char *g = SSL_get0_group_name(ssl);

    return g != NULL ? g : "none";          /* RSA key transport, or custom DH */
}

static const char *tls_signature(SSL *ssl)
{
    int nid = NID_undef;

    /* RSA key transport signs nothing, but OpenSSL names a signature anyway. */
    if (SSL_CIPHER_get_kx_nid(SSL_get_current_cipher(ssl)) == NID_kx_rsa)
        return "none";
    if (SSL_get_signature_type_nid(ssl, &nid) != 1 || nid == NID_undef)
        return "none";
    return OBJ_nid2sn(nid);
}

static bool out_flush(struct conn *c)
{
    size_t off = 0;

    while (off < c->outlen) {
        int n = conn_write(c, c->out + off, (int)(c->outlen - off));
        if (n <= 0) {
            c->ssl_dead = true;
            c->outlen = 0;
            ERR_clear_error();
            return false;
        }
        off += (size_t)n;
    }
    c->outlen = 0;
    return true;
}

static bool out_write(struct conn *c, const void *p, size_t n)
{
    const char *s = p;

    while (n > 0) {
        size_t room = sizeof c->out - c->outlen, k;

        if (room == 0) {
            if (!out_flush(c))
                return false;
            continue;
        }
        k = n < room ? n : room;
        memcpy(c->out + c->outlen, s, k);
        c->outlen += k;
        s += k;
        n -= k;
    }
    return true;
}

static bool out_printf(struct conn *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static bool out_printf(struct conn *c, const char *fmt, ...)
{
    char tmp[512];
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(tmp, sizeof tmp, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n >= sizeof tmp)
        return false;
    return out_write(c, tmp, (size_t)n);
}

/* clen < 0: no Content-Length (204, 304). */
static bool send_head(struct conn *c, int status, const char *extra, const char *ctype,
                      long long clen, const time_t *lastmod, bool keep, int minor)
{
    char date[64];
    bool ok;

    c->status = status;
    http_date(time(NULL), date, sizeof date);
    ok = out_printf(c, "HTTP/1.1 %d %s\r\nDate: %s\r\n" SERVER_HDR,
                    status, reason(status), date);
    if (ok && ctype != NULL)
        ok = out_printf(c, "Content-Type: %s\r\nX-Content-Type-Options: nosniff\r\n", ctype);
    if (ok && clen >= 0)
        ok = out_printf(c, "Content-Length: %lld\r\n", clen);
    if (ok && lastmod != NULL) {
        http_date(*lastmod, date, sizeof date);
        ok = out_printf(c, "Last-Modified: %s\r\n", date);
    }
    if (ok && extra != NULL)
        ok = out_write(c, extra, strlen(extra));
    if (ok && !keep)
        ok = out_printf(c, "Connection: close\r\n");
    else if (ok && minor == 0)
        ok = out_printf(c, "Connection: keep-alive\r\n");
    if (ok)
        ok = out_write(c, "\r\n", 2);
    return ok;
}

static bool send_simple(struct conn *c, const struct request *rq, int status,
                        const char *extra, bool keep)
{
    bool nobody = status == 204 || status == 304;
    char body[96];
    int bl = snprintf(body, sizeof body, "%d %s\n", status, reason(status));

    if (bl < 0 || (size_t)bl >= sizeof body)
        bl = 0;
    if (!send_head(c, status, extra, nobody ? NULL : "text/plain; charset=utf-8",
                   nobody ? -1 : (long long)bl, NULL, keep, rq->minor))
        return false;
    if (!nobody && rq->m != M_HEAD) {
        if (!out_write(c, body, (size_t)bl))
            return false;
        c->bytes = (unsigned long long)bl;
    }
    return out_flush(c);
}

static bool send_redirect(struct conn *c, const struct request *rq,
                          const struct target *tg, bool keep)
{
    static const char hex[] = "0123456789ABCDEF";
    /* Built from the normalised path, never the raw one: a raw "//host"
     * would turn into a protocol-relative open redirect. */
    static char hdr[sizeof tg->rel * 3 + TARGET_MAX + 32];
    size_t n = 0, i;
    const char *rel = tg->rel;

    memcpy(hdr, "Location: /", 11);
    n = 11;
    if (strcmp(rel, ".") != 0) {
        for (i = 0; rel[i] != '\0'; i++) {
            unsigned char ch = (unsigned char)rel[i];
            if (n + 3 >= sizeof hdr)
                return send_simple(c, rq, 414, NULL, keep);
            if (ch == '/' || is_unreserved(ch)) {
                hdr[n++] = (char)ch;
            } else {
                hdr[n++] = '%';
                hdr[n++] = hex[ch >> 4];
                hdr[n++] = hex[ch & 15];
            }
        }
        hdr[n++] = '/';
    }
    if (n + tg->query_len + 3 >= sizeof hdr)
        return send_simple(c, rq, 414, NULL, keep);
    if (tg->query_len > 0) {
        memcpy(hdr + n, tg->query, tg->query_len);
        n += tg->query_len;
    }
    hdr[n++] = '\r';
    hdr[n++] = '\n';
    hdr[n] = '\0';
    return send_simple(c, rq, 301, hdr, keep);
}

static bool not_modified(const struct request *rq, time_t lastmod)
{
    if (rq->m != M_GET && rq->m != M_HEAD)
        return false;
    if (rq->has_inm)                        /* RFC 9110 13.2.2: INM wins */
        return rq->inm_star;                /* no ETags: only "*" matches */
    if (rq->has_ims && rq->ims <= time(NULL))
        return lastmod <= rq->ims;
    return false;
}

static bool send_file(struct conn *c, const struct request *rq, int fd,
                      const struct stat *st, const char *ctype, bool keep)
{
    time_t now = time(NULL);
    time_t lm = st->st_mtime < now ? st->st_mtime : now;
    off_t remaining = st->st_size;

    if (not_modified(rq, lm)) {
        if (!send_head(c, 304, NULL, NULL, -1, &lm, keep, rq->minor))
            return false;
        return out_flush(c);
    }
    if (!send_head(c, 200, NULL, ctype, (long long)st->st_size, &lm, keep, rq->minor))
        return false;
    if (rq->m == M_HEAD)
        return out_flush(c);

    while (remaining > 0) {
        size_t room = sizeof c->out - c->outlen, want;
        ssize_t n;

        if (room == 0) {
            if (!out_flush(c))
                return false;
            continue;
        }
        want = (off_t)room < remaining ? room : (size_t)remaining;
        n = read(fd, c->out + c->outlen, want);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            logmsg("read error: %s", strerror(errno));
            return false;                   /* abort: body would be short */
        }
        if (n == 0) {
            logmsg("file shrank while being sent; aborting connection");
            return false;
        }
        c->outlen += (size_t)n;
        c->bytes += (unsigned long long)n;
        remaining -= n;
    }
    return out_flush(c);
}

static bool send_regular(struct conn *c, const struct request *rq, const char *rel,
                         const struct stat *expect, bool keep)
{
    struct stat st;
    int fd = -1, s;
    bool ok;

    s = open_regular(rel, expect, &fd, &st);
    if (s != 0)
        return send_simple(c, rq, s, NULL, keep);
    ok = send_file(c, rq, fd, &st, mime_type(rel), keep);
    close(fd);
    return ok;
}

/* ------------------------------------------------------------------------ */
/* Directory listing (only with -l)                                          */
/* ------------------------------------------------------------------------ */

struct sbuf {
    char *p;
    size_t len, cap;
    bool oom;
};

static void sb_add(struct sbuf *b, const char *s, size_t n)
{
    if (b->oom)
        return;
    if (n > SIZE_MAX / 2 - b->len) {
        b->oom = true;
        return;
    }
    if (b->len + n > b->cap) {
        size_t nc = b->cap ? b->cap : 4096;
        char *np;

        while (nc < b->len + n)
            nc *= 2;
        np = realloc(b->p, nc);
        if (np == NULL) {
            b->oom = true;
            return;
        }
        b->p = np;
        b->cap = nc;
    }
    memcpy(b->p + b->len, s, n);
    b->len += n;
}

static void sb_str(struct sbuf *b, const char *s) { sb_add(b, s, strlen(s)); }

static void sb_html(struct sbuf *b, const char *s)
{
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        switch (c) {
        case '&':  sb_str(b, "&amp;");  break;
        case '<':  sb_str(b, "&lt;");   break;
        case '>':  sb_str(b, "&gt;");   break;
        case '"':  sb_str(b, "&quot;"); break;
        case '\'': sb_str(b, "&#39;");  break;
        default:
            if (c < 0x20 || c == 0x7f)
                sb_add(b, "?", 1);
            else
                sb_add(b, s, 1);
        }
    }
}

static void sb_url(struct sbuf *b, const char *s, size_t n)
{
    static const char hex[] = "0123456789ABCDEF";
    size_t i;

    for (i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (is_unreserved(c)) {
            sb_add(b, (const char *)&s[i], 1);
        } else {
            char e[3] = { '%', hex[c >> 4], hex[c & 15] };
            sb_add(b, e, 3);
        }
    }
}

static int cmp_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

static bool send_listing(struct conn *c, const struct request *rq, const char *rel, bool keep)
{
    char **names = NULL;
    size_t n = 0, cap = 0, i;
    bool truncated = false, ok, failed = false;
    struct sbuf b = { NULL, 0, 0, false };
    struct dirent *de;
    DIR *d;
    int dfd;

    dfd = openat2_beneath(rel, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd < 0)
        return send_simple(c, rq, errno_status(errno), NULL, keep);
    d = fdopendir(dfd);
    if (d == NULL) {
        close(dfd);
        return send_simple(c, rq, 500, NULL, keep);
    }
    while ((de = readdir(d)) != NULL) {
        const char *nm = de->d_name;
        size_t L;
        bool isdir;
        char *e;

        if (nm[0] == '.' && (!g_cfg.allow_dot || nm[1] == '\0' ||
                             (nm[1] == '.' && nm[2] == '\0')))
            continue;
        if (n == LISTING_MAX_ENTRIES) {
            truncated = true;
            break;
        }
        isdir = de->d_type == DT_DIR;
        if (de->d_type == DT_UNKNOWN) {
            struct stat s;
            if (fstatat(dirfd(d), nm, &s, AT_SYMLINK_NOFOLLOW) == 0)
                isdir = S_ISDIR(s.st_mode);
        }
        if (n == cap) {
            size_t nc = cap ? cap * 2 : 64;
            char **nn = realloc(names, nc * sizeof *names);
            if (nn == NULL) {
                failed = true;
                break;
            }
            names = nn;
            cap = nc;
        }
        L = strlen(nm);
        e = malloc(L + 2);
        if (e == NULL) {
            failed = true;
            break;
        }
        memcpy(e, nm, L);
        e[L] = isdir ? '/' : '\0';
        e[L + 1] = '\0';
        names[n++] = e;
    }
    closedir(d);

    if (!failed) {
        if (n > 1)                          /* qsort(NULL, 0, ...) is UB */
            qsort(names, n, sizeof *names, cmp_names);
        sb_str(&b, "<!DOCTYPE html>\n<html><head><meta charset=\"utf-8\">"
                   "<title>Index of /");
        if (strcmp(rel, ".") != 0) {
            sb_html(&b, rel);
            sb_str(&b, "/");
        }
        sb_str(&b, "</title></head><body><h1>Index of /");
        if (strcmp(rel, ".") != 0) {
            sb_html(&b, rel);
            sb_str(&b, "/");
        }
        sb_str(&b, "</h1><ul>\n");
        if (strcmp(rel, ".") != 0)
            sb_str(&b, "<li><a href=\"../\">../</a></li>\n");
        for (i = 0; i < n; i++) {
            size_t L = strlen(names[i]);
            bool isdir = L > 0 && names[i][L - 1] == '/';

            sb_str(&b, "<li><a href=\"");
            sb_url(&b, names[i], isdir ? L - 1 : L);
            if (isdir)
                sb_str(&b, "/");
            sb_str(&b, "\">");
            sb_html(&b, names[i]);
            sb_str(&b, "</a></li>\n");
        }
        sb_str(&b, "</ul>");
        if (truncated)
            sb_str(&b, "<p>(listing truncated)</p>");
        sb_str(&b, "</body></html>\n");
        failed = b.oom;
    }
    for (i = 0; i < n; i++)
        free(names[i]);
    free(names);

    if (failed) {
        free(b.p);
        return send_simple(c, rq, 500, NULL, keep);
    }
    ok = send_head(c, 200, "Content-Security-Policy: default-src 'none'\r\n",
                   "text/html; charset=utf-8", (long long)b.len, NULL, keep, rq->minor);
    if (ok && rq->m != M_HEAD) {
        ok = out_write(c, b.p, b.len);
        c->bytes = b.len;
    }
    if (ok)
        ok = out_flush(c);
    free(b.p);
    return ok;
}

/* ------------------------------------------------------------------------ */
/* Request dispatch                                                          */
/* ------------------------------------------------------------------------ */

static bool serve_target(struct conn *c, const struct request *rq,
                         const struct target *tg, bool keep)
{
    struct stat st;
    int s = lookup(tg->rel, &st);

    if (s != 0)
        return send_simple(c, rq, s, NULL, keep);
    if (S_ISREG(st.st_mode)) {
        if (tg->trailing_slash)
            return send_simple(c, rq, 404, NULL, keep);
        return send_regular(c, rq, tg->rel, &st, keep);
    }
    if (S_ISDIR(st.st_mode)) {
        char idx[sizeof tg->rel + sizeof "/index.html"];
        int n;

        if (!tg->trailing_slash)
            return send_redirect(c, rq, tg, keep);
        if (strcmp(tg->rel, ".") == 0)
            n = snprintf(idx, sizeof idx, "index.html");
        else
            n = snprintf(idx, sizeof idx, "%s/index.html", tg->rel);
        if (n > 0 && (size_t)n < sizeof idx) {
            struct stat ist;
            int is = lookup(idx, &ist);

            if (is == 0 && S_ISREG(ist.st_mode))
                return send_regular(c, rq, idx, &ist, keep);
            if (is == 403 || is == 500)
                return send_simple(c, rq, is, NULL, keep);
        }
        if (g_cfg.listing)
            return send_listing(c, rq, tg->rel, keep);
        return send_simple(c, rq, 403, NULL, keep);
    }
    return send_simple(c, rq, 403, NULL, keep);   /* FIFO, socket, device */
}

static void log_request(const struct conn *c, const struct request *rq)
{
    char m[64], t[1024];

    if (rq->method != NULL)
        log_escape(rq->method, rq->method_len, m, sizeof m);
    else
        snprintf(m, sizeof m, "-");
    if (rq->target != NULL)
        log_escape(rq->target, rq->target_len, t, sizeof t);
    else
        snprintf(t, sizeof t, "-");
    logmsg("%s \"%s %s HTTP/1.%d\" %d %llu", c->peer, m, t, rq->minor,
           c->status, c->bytes);
}

/* Returns true to keep the connection open for another request. */
static bool handle_request(struct conn *c, const struct request *rq, bool force_close)
{
    static struct target tg;
    bool keep, ok;
    int s;

    keep = !force_close &&
           (rq->minor >= 1 ? !rq->conn_close : (rq->conn_keep_alive && !rq->conn_close));
    c->status = 0;
    c->bytes = 0;

    switch (rq->m) {
    case M_UNKNOWN:
        ok = send_simple(c, rq, 501, NULL, keep);
        break;
    case M_KNOWN_OTHER:
        ok = send_simple(c, rq, 405, ALLOW_HDR, keep);
        break;
    case M_OPTIONS:
        s = resolve_target(rq->target, rq->target_len, g_cfg.allow_dot, &tg);
        ok = send_simple(c, rq, s ? s : 204, s ? NULL : ALLOW_HDR, keep);
        break;
    case M_GET:
    case M_HEAD:
    default:
        s = resolve_target(rq->target, rq->target_len, g_cfg.allow_dot, &tg);
        if (s == 0 && tg.asterisk)
            s = 400;
        if (s != 0)
            ok = send_simple(c, rq, s, NULL, keep);
        else
            ok = serve_target(c, rq, &tg, keep);
        break;
    }
    log_request(c, rq);
    return ok && keep;
}

/*
 * Make c->in[0..*hlen) a complete request head.
 * Returns 1 when one is ready, 0 to close quietly, or an HTTP status
 * (408/414/431) to send before closing.
 */
static int read_head(struct conn *c, size_t *hlen)
{
    for (;;) {
        size_t skip = 0, end;
        int n, err;

        /* Ignore empty lines before the request-line (RFC 9112 2.2). */
        while (skip < c->inlen) {
            if (c->in[skip] == '\n')
                skip++;
            else if (c->in[skip] == '\r' && skip + 1 < c->inlen && c->in[skip + 1] == '\n')
                skip += 2;
            else
                break;
        }
        if (skip > 0) {
            memmove(c->in, c->in + skip, c->inlen - skip);
            c->inlen -= skip;
        }

        end = find_head_end(c->in, c->inlen);
        if (end > 0) {
            *hlen = end;
            return 1;
        }
        if (c->inlen == sizeof c->in)
            return memchr(c->in, '\n', c->inlen) != NULL ? 431 : 414;

        n = conn_read(c, c->in + c->inlen, (int)(sizeof c->in - c->inlen), &err);
        if (n <= 0) {
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE)
                return c->inlen > 0 ? 408 : 0;   /* SO_RCVTIMEO expired */
            if (err != SSL_ERROR_ZERO_RETURN)
                c->ssl_dead = true;
            return 0;
        }
        c->inlen += (size_t)n;
    }
}

static void serve_connection(struct conn *c)
{
    int nreq;

    for (nreq = 0; nreq < MAX_REQS_PER_CONN; nreq++) {
        struct request rq;
        size_t hlen = 0;
        int r, st;
        bool keep;

        alarm(REQUEST_SECS);
        r = read_head(c, &hlen);
        alarm(0);
        if (r == 0)
            return;
        if (r != 1) {
            memset(&rq, 0, sizeof rq);
            rq.m = M_GET;
            rq.minor = 1;
            c->bytes = 0;
            (void)send_simple(c, &rq, r, NULL, false);
            log_request(c, &rq);
            return;
        }
        st = parse_request(c->in, hlen, &rq);
        if (st != 0) {
            c->bytes = 0;
            (void)send_simple(c, &rq, st, NULL, false);
            log_request(c, &rq);
            return;
        }
        keep = handle_request(c, &rq, nreq == MAX_REQS_PER_CONN - 1);
        memmove(c->in, c->in + hlen, c->inlen - hlen);
        c->inlen -= hlen;
        if (!keep)
            return;
    }
}

/* ------------------------------------------------------------------------ */
/* TLS                                                                       */
/* ------------------------------------------------------------------------ */

/* Only http/1.1 is offered; a client that offers ALPN without it gets
 * no_application_protocol (RFC 7301 section 3.2). */
static int alpn_cb(SSL *s, const unsigned char **out, unsigned char *outlen,
                   const unsigned char *in, unsigned int inlen, void *arg)
{
    unsigned int i = 0;

    (void)s;
    (void)arg;
    while (i < inlen) {
        unsigned int l = in[i];

        if (l == 0 || l > inlen - i - 1)
            return SSL_TLSEXT_ERR_ALERT_FATAL;
        if (l == 8 && memcmp(in + i + 1, "http/1.1", 8) == 0) {
            *out = in + i + 1;
            *outlen = 8;
            return SSL_TLSEXT_ERR_OK;
        }
        i += 1 + l;
    }
    return SSL_TLSEXT_ERR_ALERT_FATAL;
}

/* Load one -c/-k pair.  OpenSSL keeps one certificate per key type and picks
 * the one a client can verify. */
static void load_cert(SSL_CTX *ctx, int i)
{
    static const char *seen[MAX_CERTS];
    struct stat kst;
    X509 *leaf;
    int k;

    if (SSL_CTX_use_certificate_chain_file(ctx, g_cfg.cert[i]) != 1)
        die("cannot load certificate chain %s", g_cfg.cert[i]);
    if (SSL_CTX_use_PrivateKey_file(ctx, g_cfg.key[i], SSL_FILETYPE_PEM) != 1)
        die("cannot load private key %s", g_cfg.key[i]);
    if (SSL_CTX_check_private_key(ctx) != 1)
        die("private key %s does not match certificate %s", g_cfg.key[i], g_cfg.cert[i]);
    leaf = SSL_CTX_get0_certificate(ctx);
    if (leaf == NULL || SSL_CTX_get0_privatekey(ctx) == NULL)
        die("no certificate/key loaded");
    seen[i] = EVP_PKEY_get0_type_name(SSL_CTX_get0_privatekey(ctx));
    for (k = 0; k < i; k++)
        if (strcmp(seen[k], seen[i]) == 0)
            die("%s and %s both have %s keys; give one certificate per key type",
                g_cfg.cert[k], g_cfg.cert[i], seen[i]);
    logmsg("certificate %s: %s key, signed with %s", g_cfg.cert[i], seen[i],
           OBJ_nid2sn(X509_get_signature_nid(leaf)));
    if (ASN1_TIME_cmp_time_t(X509_get0_notAfter(leaf), time(NULL)) == -1)
        logmsg("warning: server certificate %s has expired", g_cfg.cert[i]);
    if (ASN1_TIME_cmp_time_t(X509_get0_notBefore(leaf), time(NULL)) == 1)
        logmsg("warning: server certificate %s is not yet valid", g_cfg.cert[i]);
    if (stat(g_cfg.key[i], &kst) == 0 && (kst.st_mode & 077) != 0)
        logmsg("warning: private key %s is accessible by group/others (chmod 600)", g_cfg.key[i]);
}

static SSL_CTX *make_ctx(void)
{
    SSL_CTX *ctx;
    int i;

    ctx = SSL_CTX_new(TLS_server_method());
    if (ctx == NULL)
        die("SSL_CTX_new failed");
    if (SSL_CTX_set_min_proto_version(ctx, g_cfg.old ? TLS1_VERSION : TLS1_2_VERSION) != 1 ||
        SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION) != 1)
        die("cannot set the TLS versions");
    if (SSL_CTX_set_ciphersuites(ctx, WWC_CIPHERSUITES) != 1 ||
        SSL_CTX_set_cipher_list(ctx, g_cfg.old ? WWC_CIPHERS_OLD : WWC_CIPHERS) != 1)
        die("cannot set the cipher suites");
    if (SSL_CTX_set1_groups_list(ctx, WWC_GROUPS) != 1)
        die("cannot set the key exchange groups");
    (void)SSL_CTX_set_dh_auto(ctx, 1);          /* for DHE below TLS 1.3 */

    SSL_CTX_set_options(ctx, SSL_OP_NO_TICKET | SSL_OP_NO_RENEGOTIATION |
                             SSL_OP_CIPHER_SERVER_PREFERENCE);
    SSL_CTX_clear_options(ctx, SSL_OP_ALLOW_NO_DHE_KEX);
    if (SSL_CTX_set_num_tickets(ctx, 0) != 1)
        die("cannot disable session tickets");
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_OFF);
    if (SSL_CTX_set_max_early_data(ctx, 0) != 1 ||
        SSL_CTX_set_recv_max_early_data(ctx, 0) != 1)
        die("cannot disable 0-RTT early data");
    SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_alpn_select_cb(ctx, alpn_cb, NULL);

    for (i = 0; i < g_cfg.ncert; i++)
        load_cert(ctx, i);
    return ctx;
}

/* Does this connection start with TLS?  0x16 is a handshake record; no HTTP
 * method starts with it.  Nothing is consumed.  -1: nothing came. */
static int starts_with_tls(int fd)
{
    unsigned char b;
    ssize_t n;

    do
        n = recv(fd, &b, 1, MSG_PEEK);
    while (n < 0 && errno == EINTR);
    return n == 1 ? b == 0x16 : -1;
}

/* ------------------------------------------------------------------------ */
/* Per-connection child                                                      */
/* ------------------------------------------------------------------------ */

static struct conn g_conn;

static void linger_close(int fd)
{
    struct timeval tv = { LINGER_SECS, 0 };
    char junk[4096];
    size_t total = 0;

    alarm(LINGER_SECS + 1);
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)shutdown(fd, SHUT_WR);
    while (total < 65536) {
        ssize_t n = read(fd, junk, sizeof junk);
        if (n <= 0)
            break;
        total += (size_t)n;
    }
}

static void child_main(SSL_CTX *ctx, int fd, const struct sockaddr_storage *ss, socklen_t sl)
{
    struct conn *c = &g_conn;
    struct timeval tv = { IO_IDLE_SECS, 0 };
    char host[NI_MAXHOST], serv[NI_MAXSERV];
    const unsigned char *alpn = NULL;
    unsigned int alpnlen = 0;
    int one = 1, tls;

    c->fd = fd;
    if (getnameinfo((const struct sockaddr *)ss, sl, host, sizeof host, serv, sizeof serv,
                    NI_NUMERICHOST | NI_NUMERICSERV) == 0)
        snprintf(c->peer, sizeof c->peer, ss->ss_family == AF_INET6 ? "[%s]:%s" : "%s:%s",
                 host, serv);
    else
        snprintf(c->peer, sizeof c->peer, "?");

    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);

    alarm(HANDSHAKE_SECS);
    tls = g_cfg.tls_only ? 1 : starts_with_tls(fd);
    if (tls < 0) {
        logmsg("%s connection closed or timed out before a request", c->peer);
        goto done;
    }
    if (tls == 0) {
        alarm(0);
        logmsg("%s clear HTTP, no TLS", c->peer);
        serve_connection(c);
        goto done;
    }
    if (ctx == NULL) {
        logmsg("%s wants TLS, but there is no certificate (-c, -k)", c->peer);
        goto done;
    }
    c->ssl = SSL_new(ctx);
    if (c->ssl == NULL || SSL_set_fd(c->ssl, fd) != 1) {
        logmsg("%s SSL_new failed", c->peer);
        log_ssl_errors();
        _exit(1);
    }

    if (SSL_accept(c->ssl) != 1) {
        unsigned long e = ERR_peek_last_error();
        char buf[256];

        if (e != 0)
            ERR_error_string_n(e, buf, sizeof buf);
        else
            snprintf(buf, sizeof buf, "connection closed or timed out");
        logmsg("%s TLS handshake failed: %s", c->peer, buf);
        ERR_clear_error();
        c->ssl_dead = true;
        goto done;
    }
    alarm(0);

    SSL_get0_alpn_selected(c->ssl, &alpn, &alpnlen);
    logmsg("%s %s %s %s %s alpn=%s", c->peer, SSL_get_version(c->ssl),
           SSL_get_cipher_name(c->ssl), tls_group(c->ssl), tls_signature(c->ssl),
           alpnlen ? "http/1.1" : "none");

    serve_connection(c);

done:
    if (c->ssl == NULL) {
        if (c->ssl_dead) {                  /* cut off: a reset, not a clean end */
            struct linger lg = { 1, 0 };

            (void)setsockopt(fd, SOL_SOCKET, SO_LINGER, &lg, sizeof lg);
            close(fd);
            return;
        }
        linger_close(fd);
        close(fd);
        return;
    }
    if (!c->ssl_dead) {
        alarm(LINGER_SECS + 1);
        (void)SSL_shutdown(c->ssl);         /* send close_notify */
    }
    ERR_clear_error();
    linger_close(fd);
    SSL_free(c->ssl);
    close(fd);
}

/* ------------------------------------------------------------------------ */
/* Startup                                                                   */
/* ------------------------------------------------------------------------ */

static void usage(const char *argv0)
{
    fprintf(stderr,
        "usage: %s [-c CERT.pem -k KEY.pem]... [options]\n"
        "Serves the current directory over HTTP/1.1, with TLS or in the clear on\n"
        "the same port.  Without -c and -k there is only clear.\n\n"
        "  -c FILE   certificate chain (PEM); leaf first.  Repeat -c and -k\n"
        "            to serve one certificate per key type (RSA, EC, ML-DSA-87...)\n"
        "  -k FILE   private key (PEM) of the -c with the same position\n"
        "  -S        TLS only: refuse HTTP in the clear\n"
        "  -O        old crypto too: TLS 1.0, TLS 1.1, SHA-1, short keys.  Broken; only\n"
        "            for clients that can do nothing better\n"
        "  -p PORT   port to listen on (default %s)\n"
        "  -b ADDR   address to bind (default: \"::\" dual-stack, else 0.0.0.0)\n"
        "  -u USER   drop to USER after binding (required when started as root)\n"
        "  -n NUM    maximum concurrent connections (default %d)\n"
        "  -l        generate directory listings when no index.html exists\n"
        "  -d        serve dotfiles (names beginning with '.'); default: 404\n"
        "  -F        require the OpenSSL FIPS provider for all cryptography\n"
        "  -h        this help\n",
        argv0, DEFAULT_PORT, DEFAULT_MAX_CHILD);
}

static void on_term(int sig) { (void)sig; g_stop = 1; }
static void on_chld(int sig) { (void)sig; }

static int listen_on(const char *addr, int *err)
{
    struct addrinfo hints, *res = NULL, *ai;
    int fd = -1, rc;

    memset(&hints, 0, sizeof hints);
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_PASSIVE | AI_NUMERICSERV;
    rc = getaddrinfo(addr, g_cfg.port, &hints, &res);
    if (rc != 0)
        die("cannot resolve bind address %s: %s", addr, gai_strerror(rc));
    *err = 0;
    for (ai = res; ai != NULL; ai = ai->ai_next) {
        int one = 1, zero = 0;

        fd = socket(ai->ai_family, ai->ai_socktype | SOCK_CLOEXEC | SOCK_NONBLOCK,
                    ai->ai_protocol);
        if (fd < 0) {
            *err = errno;
            continue;
        }
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (ai->ai_family == AF_INET6)
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof zero);
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) == 0 && listen(fd, 128) == 0)
            break;
        *err = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

/* Explicit -b: that address only.  Default: dual-stack "::", or "0.0.0.0"
 * on hosts where IPv6 is disabled. */
static int make_listener(void)
{
    int fd, err;

    if (g_cfg.bind != NULL) {
        fd = listen_on(g_cfg.bind, &err);
        if (fd < 0)
            die("cannot listen on %s port %s: %s", g_cfg.bind, g_cfg.port, strerror(err));
        return fd;
    }
    fd = listen_on("::", &err);
    if (fd >= 0) {
        g_cfg.bind = "::";
        return fd;
    }
    if (err != EAFNOSUPPORT && err != EADDRNOTAVAIL && err != EPROTONOSUPPORT)
        die("cannot listen on :: port %s: %s", g_cfg.port, strerror(err));
    fd = listen_on("0.0.0.0", &err);
    if (fd < 0)
        die("cannot listen on 0.0.0.0 port %s: %s", g_cfg.port, strerror(err));
    g_cfg.bind = "0.0.0.0";
    return fd;
}

static void drop_privileges(uid_t uid, gid_t gid)
{
    if (setgroups(0, NULL) != 0)
        die("setgroups: %s", strerror(errno));
    if (setgid(gid) != 0)
        die("setgid: %s", strerror(errno));
    if (setuid(uid) != 0)
        die("setuid: %s", strerror(errno));
    if (setuid(0) == 0 || seteuid(0) == 0)
        die("privilege drop is reversible; refusing to continue");
    if (getuid() != uid || geteuid() != uid || getgid() != gid || getegid() != gid)
        die("privilege drop did not take effect");
}

static void enable_fips(void)
{
    if (!OSSL_PROVIDER_available(NULL, "fips") && OSSL_PROVIDER_load(NULL, "fips") == NULL)
        die("cannot load the OpenSSL FIPS provider (is fipsmodule.cnf installed and "
            "included from OPENSSL_CONF?)");
    if (!OSSL_PROVIDER_available(NULL, "base") && OSSL_PROVIDER_load(NULL, "base") == NULL)
        die("cannot load the OpenSSL base provider");
    if (EVP_default_properties_enable_fips(NULL, 1) != 1)
        die("cannot enable FIPS-only algorithm fetching");
}

static bool parse_port(const char *s)
{
    long v = 0;
    size_t i, n = strlen(s);

    if (n == 0 || n > 5)
        return false;
    for (i = 0; i < n; i++) {
        if (!is_digit((unsigned char)s[i]))
            return false;
        v = v * 10 + (s[i] - '0');
    }
    return v >= 1 && v <= 65535;
}

#ifndef WWCHTTPD_NO_MAIN
int main(int argc, char **argv)
{
    struct sigaction sa;
    struct rlimit rl = { 0, 0 };
    sigset_t block, old;
    uid_t run_uid = 0;
    gid_t run_gid = 0;
    char cwd[PATH_MAX];
    SSL_CTX *ctx;
    long nchildren = 0;
    int opt, lfd, fd;

    while ((opt = getopt(argc, argv, "c:k:p:b:u:n:ldFSOh")) != -1) {
        switch (opt) {
        case 'c':
        case 'k':
            if ((opt == 'c' ? g_cfg.ncert : g_cfg.nkey) == MAX_CERTS) {
                fprintf(stderr, "at most %d certificates\n", MAX_CERTS);
                return 2;
            }
            if (opt == 'c')
                g_cfg.cert[g_cfg.ncert++] = optarg;
            else
                g_cfg.key[g_cfg.nkey++] = optarg;
            break;
        case 'S': g_cfg.tls_only = true; break;
        case 'O': g_cfg.old = true; break;
        case 'p': g_cfg.port = optarg; break;
        case 'b': g_cfg.bind = optarg; break;
        case 'u': g_cfg.user = optarg; break;
        case 'n': {
            char *end;
            errno = 0;
            g_cfg.max_children = strtol(optarg, &end, 10);
            if (errno != 0 || *end != '\0' || g_cfg.max_children < 1 ||
                g_cfg.max_children > 4096) {
                fprintf(stderr, "-n must be between 1 and 4096\n");
                return 2;
            }
            break;
        }
        case 'l': g_cfg.listing = true; break;
        case 'd': g_cfg.allow_dot = true; break;
        case 'F': g_cfg.fips = true; break;
        case 'h': usage(argv[0]); return 0;
        default: usage(argv[0]); return 2;
        }
    }
    if (optind != argc) {
        usage(argv[0]);
        return 2;
    }
    if (g_cfg.ncert != g_cfg.nkey) {
        fprintf(stderr, "every -c needs a -k, in the same order\n");
        return 2;
    }
    if (g_cfg.tls_only && g_cfg.ncert == 0) {
        fprintf(stderr, "-S needs a certificate (-c, -k)\n");
        return 2;
    }
    if (!parse_port(g_cfg.port)) {
        fprintf(stderr, "invalid port: %s\n", g_cfg.port);
        return 2;
    }

    /* No core dumps or ptrace by other processes of this user: the
     * process holds the private key. */
    (void)setrlimit(RLIMIT_CORE, &rl);
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);
    signal(SIGPIPE, SIG_IGN);

    if (g_cfg.user != NULL) {
        struct passwd *pw;

        if (geteuid() != 0)
            die("-u requires starting as root");
        pw = getpwnam(g_cfg.user);
        if (pw == NULL)
            die("unknown user %s", g_cfg.user);
        if (pw->pw_uid == 0)
            die("-u must name an unprivileged user");
        run_uid = pw->pw_uid;
        run_gid = pw->pw_gid;
    } else if (geteuid() == 0 || getuid() == 0) {
        die("refusing to run as root; pass -u USER to drop privileges after binding");
    }

    g_rootfd = open(".", O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (g_rootfd < 0)
        die("cannot open current directory: %s", strerror(errno));
    fd = openat2_beneath(".", O_PATH | O_CLOEXEC);
    if (fd < 0)
        die(errno == ENOSYS ? "kernel lacks openat2(2); Linux >= 5.6 is required"
                            : "openat2 probe failed: %s", strerror(errno));
    close(fd);
    if (getcwd(cwd, sizeof cwd) == NULL)
        snprintf(cwd, sizeof cwd, ".");

    if (OPENSSL_init_ssl(OPENSSL_INIT_LOAD_CONFIG, NULL) != 1)
        die("OpenSSL initialisation failed");
    if (OpenSSL_version_num() < 0x30500000L)
        die("runtime OpenSSL is %s; 3.5 or newer is required", OpenSSL_version(OPENSSL_VERSION));
    if (g_cfg.fips)
        enable_fips();

    ctx = g_cfg.ncert > 0 ? make_ctx() : NULL;
    lfd = make_listener();

    if (g_cfg.user != NULL)
        drop_privileges(run_uid, run_gid);
    (void)prctl(PR_SET_DUMPABLE, 0, 0, 0, 0);   /* reset by credential change */
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("PR_SET_NO_NEW_PRIVS: %s", strerror(errno));

    memset(&sa, 0, sizeof sa);
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = on_term;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sa.sa_handler = on_chld;                    /* no SA_RESTART: wakes poll() */
    sa.sa_flags = SA_NOCLDSTOP;
    sigaction(SIGCHLD, &sa, NULL);

    sigemptyset(&block);
    sigaddset(&block, SIGINT);
    sigaddset(&block, SIGTERM);
    sigaddset(&block, SIGCHLD);

    logmsg("%s listening on %s port %s, serving %s", SERVER_NAME, g_cfg.bind, g_cfg.port, cwd);
    logmsg("%s%s; %s%s",
           ctx == NULL ? "clear HTTP only, no certificate" :
           g_cfg.old ? "TLS 1.0 to 1.3, old crypto allowed (-O)" : "TLS 1.2 and 1.3",
           ctx == NULL ? "" : g_cfg.tls_only ? ", no clear HTTP" : ", and clear HTTP on the same port",
           OpenSSL_version(OPENSSL_VERSION), g_cfg.fips ? ", FIPS provider" : "");

    while (!g_stop) {
        struct pollfd pfd = { lfd, POLLIN, 0 };
        struct sockaddr_storage ss;
        socklen_t sl = sizeof ss;
        pid_t pid;
        int status, r, cfd;

        while ((pid = waitpid(-1, &status, WNOHANG)) > 0) {
            nchildren--;
            if (WIFSIGNALED(status) && WTERMSIG(status) != SIGALRM &&
                WTERMSIG(status) != SIGTERM && WTERMSIG(status) != SIGINT)
                logmsg("connection process %ld died from signal %d", (long)pid, WTERMSIG(status));
        }
        r = poll(&pfd, nchildren < g_cfg.max_children ? 1 : 0, 1000);
        if (r < 0) {
            if (errno == EINTR)
                continue;
            die("poll: %s", strerror(errno));
        }
        if (r == 0 || !(pfd.revents & POLLIN))
            continue;
        memset(&ss, 0, sizeof ss);
        cfd = accept4(lfd, (struct sockaddr *)&ss, &sl, SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM) {
                logmsg("accept: %s", strerror(errno));
                (void)poll(NULL, 0, 100);
            }
            continue;
        }

        sigprocmask(SIG_BLOCK, &block, &old);
        pid = fork();
        if (pid == 0) {
            signal(SIGINT, SIG_DFL);
            signal(SIGTERM, SIG_DFL);
            signal(SIGCHLD, SIG_DFL);
            signal(SIGALRM, SIG_DFL);
            sigprocmask(SIG_SETMASK, &old, NULL);
            close(lfd);
            child_main(ctx, cfd, &ss, sl);
            _exit(0);
        }
        sigprocmask(SIG_SETMASK, &old, NULL);
        if (pid < 0) {
            logmsg("fork: %s", strerror(errno));
            (void)poll(NULL, 0, 100);
        } else {
            nchildren++;
        }
        close(cfd);
    }

    logmsg("shutting down; %ld connection(s) still finishing", nchildren);
    close(lfd);
    SSL_CTX_free(ctx);
    return 0;
}
#endif /* WWCHTTPD_NO_MAIN */
