/* Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * wwCphphttpd - an HTTP/1.1 server with PHP for Linux that speaks whatever works,
 * clear or crypto.  Derived from PQCphphttpd.c, without its post-quantum-only policy.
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
 * Runs .php files with php-cgi (CGI/1.1, RFC 3875), one process per request.
 *
 * Serves the current working directory.  Every path is resolved with
 * openat2(2) + RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS, so neither "..",
 * absolute symlinks nor relative symlinks can escape the served directory.
 *
 * Requires: Linux >= 5.6, OpenSSL >= 3.5, php-cgi.  See README.md.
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
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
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

#define SERVER_NAME         "wwCphphttpd"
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

#define PHP_IDLE_SECS       60      /* default -t: script silence before we kill it */
#define BODY_SECS           300     /* hard cap to receive one request body    */
#define BODY_MB             8       /* default -m; PHP's own post_max_size default */
#define CGI_HEAD_MAX        65536   /* header section of a script's response   */

#define ALLOW_HDR           "Allow: GET, HEAD, OPTIONS\r\n"
#define ALLOW_PHP_HDR       "Allow: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\n"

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
    const char *php;
    long max_children;
    long php_idle;              /* seconds */
    long body_mb;
    bool listing;
    bool allow_dot;
    bool fips;
    bool old;                   /* -O: TLS 1.0, 1.1 and SHA-1 too         */
    bool tls_only;              /* -S: no HTTP in the clear               */
} g_cfg = { .port = DEFAULT_PORT, .max_children = DEFAULT_MAX_CHILD,
            .php_idle = PHP_IDLE_SECS, .body_mb = BODY_MB };

static int g_rootfd = -1;                  /* O_PATH handle on the CWD      */
static char g_docroot[PATH_MAX];           /* its absolute path             */
static volatile sig_atomic_t g_stop = 0;

/* M_SCRIPT: POST, PUT, PATCH, DELETE.  Only scripts take those. */
enum method { M_GET, M_HEAD, M_OPTIONS, M_SCRIPT, M_KNOWN_OTHER, M_UNKNOWN };

struct request {
    const char *method;
    size_t method_len;
    enum method m;
    const char *target;
    size_t target_len;
    int minor;                  /* HTTP/1.minor; 1.x with x > 1 is 1   */
    int host_count;
    const char *host;
    size_t host_len;
    bool expect_continue;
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
    size_t headlen;             /* request head at the start of in[]      */
    size_t bodybuf;             /* body bytes after it that were consumed */
    bool body_done;             /* the request's body has been read       */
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
    static const char *const script[] = { "POST", "PUT", "PATCH", "DELETE" };
    static const char *const other[] = { "CONNECT", "TRACE" };
    size_t i;

    if (n == 3 && memcmp(m, "GET", 3) == 0)
        return M_GET;
    if (n == 4 && memcmp(m, "HEAD", 4) == 0)
        return M_HEAD;
    if (n == 7 && memcmp(m, "OPTIONS", 7) == 0)
        return M_OPTIONS;
    for (i = 0; i < sizeof script / sizeof script[0]; i++)
        if (strlen(script[i]) == n && memcmp(m, script[i], n) == 0)
            return M_SCRIPT;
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
 * Returns 0 if the request is well-formed, otherwise the HTTP status to
 * answer with (after which the connection is closed).  A body, if any, is
 * rq->cl bytes long and follows the head.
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
            rq->host = v;
            rq->host_len = vlen;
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
        } else if (ieq(l, nlen, "expect")) {
            rq->expect_continue = ieq(v, vlen, "100-continue");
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

    /* Message framing (RFC 9112 section 6).  Bodies need a Content-Length;
     * chunked requests are refused, and a request with both never gets here. */
    if (rq->cl_invalid)
        return 400;
    if (rq->has_te)
        return 501;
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
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 408: return "Request Timeout";
    case 413: return "Content Too Large";
    case 414: return "URI Too Long";
    case 431: return "Request Header Fields Too Large";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 504: return "Gateway Timeout";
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
    /* 308 keeps the method; clients turn a POST that gets 301 into a GET. */
    return send_simple(c, rq, rq->m == M_SCRIPT ? 308 : 301, hdr, keep);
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
/* PHP                                                                       */
/* ------------------------------------------------------------------------ */

enum php_kind { PHP_NO, PHP_RUN, PHP_REFUSE };

/* What to do with a file of this name.  PHP_REFUSE is for names that hold PHP
 * source but that we don't run: sending those would publish the source. */
static enum php_kind php_kind(const char *path)
{
    static const char *const source[] = { "phtml", "phar", "phps", "pht", "inc", "php3",
                                          "php4", "php5", "php7", "php8" };
    const char *slash = strrchr(path, '/');
    const char *base = slash ? slash + 1 : path;
    const char *dot = strrchr(base, '.');
    size_t i;

    if (dot == NULL)
        return PHP_NO;
    if (strcasecmp(dot, ".php") == 0)
        return PHP_RUN;
    for (i = 0; i < sizeof source / sizeof source[0]; i++)
        if (strcasecmp(dot + 1, source[i]) == 0)
            return PHP_REFUSE;
    /* Editor and backup copies: x.php~, x.php.bak, x.php.orig ...  A name with
     * a known type, such as x.php.txt, is taken to be meant for reading. */
    if (strcasestr(base, ".php") != NULL &&
        strcmp(mime_type(path), "application/octet-stream") == 0)
        return PHP_REFUSE;
    return PHP_NO;
}

/* The absolute path of rel with symlinks resolved, as confined by openat2.
 * PHP opens the script by this name, so no link is followed a second time. */
static int script_path(const char *rel, const struct stat *expect, char *out, size_t outsz)
{
    char link[64];
    struct stat st;
    ssize_t n;
    int fd = openat2_beneath(rel, O_PATH | O_CLOEXEC);

    if (fd < 0)
        return errno_status(errno);
    snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    n = readlink(link, out, outsz);
    close(fd);
    if (n <= 0 || (size_t)n >= outsz) {
        logmsg("cannot resolve a path through /proc: %s", n < 0 ? strerror(errno) : "too long");
        return 500;
    }
    out[n] = '\0';
    /* Not true if the file was replaced, moved or deleted meanwhile. */
    if (lstat(out, &st) < 0)
        return errno_status(errno);
    if (st.st_dev != expect->st_dev || st.st_ino != expect->st_ino)
        return 404;
    return 0;
}

/* The environment of a CGI process: "NAME=value" strings. */
struct cgi_env {
    char buf[96 * 1024];
    size_t len;
    char *v[MAX_FIELDS + 40];
    size_t n;
    bool full;
};

static void env_open(struct cgi_env *e, const char *name)
{
    size_t l = strlen(name);

    if (e->n + 1 >= sizeof e->v / sizeof e->v[0] || l + 2 > sizeof e->buf - e->len) {
        e->full = true;
        return;
    }
    e->v[e->n++] = e->buf + e->len;
    memcpy(e->buf + e->len, name, l);
    e->len += l;
    e->buf[e->len++] = '=';
    e->buf[e->len] = '\0';
}

/* Append to the value of the last variable; e->len stays at its NUL. */
static void env_more(struct cgi_env *e, const char *s, size_t n)
{
    if (e->full || n + 1 > sizeof e->buf - e->len) {
        e->full = true;
        return;
    }
    memcpy(e->buf + e->len, s, n);
    e->len += n;
    e->buf[e->len] = '\0';
}

static void env_addn(struct cgi_env *e, const char *name, const char *s, size_t n)
{
    env_open(e, name);
    env_more(e, s, n);
    if (e->len + 1 < sizeof e->buf)
        e->len++;                           /* step over the NUL */
    else
        e->full = true;
}

static void env_add(struct cgi_env *e, const char *name, const char *s)
{
    env_addn(e, name, s, strlen(s));
}

/* Next field line of a head that parse_request() accepted; false at the end. */
static bool next_field(const char **pos, const char *end, const char **name, size_t *nlen,
                       const char **val, size_t *vlen)
{
    const char *l = *pos, *eol, *colon;

    if (l >= end || (eol = memchr(l, '\n', (size_t)(end - l))) == NULL)
        return false;
    *pos = eol + 1;
    if (eol > l && eol[-1] == '\r')
        eol--;
    if (eol == l || (colon = memchr(l, ':', (size_t)(eol - l))) == NULL)
        return false;
    *name = l;
    *nlen = (size_t)(colon - l);
    l = colon + 1;
    while (l < eol && (*l == ' ' || *l == '\t'))
        l++;
    while (eol > l && (eol[-1] == ' ' || eol[-1] == '\t'))
        eol--;
    *val = l;
    *vlen = (size_t)(eol - l);
    return true;
}

static bool same_name(const char *a, size_t al, const char *b, size_t bl)
{
    return al == bl && strncasecmp(a, b, al) == 0;
}

/* Header fields become HTTP_NAME variables (RFC 3875 section 4.1.18). */
static void env_fields(struct cgi_env *e, const char *head, size_t len)
{
    const char *end = head + len, *pos, *first, *n, *v;
    size_t nl, vl, i;

    first = memchr(head, '\n', len);        /* skip the request-line */
    if (first == NULL)
        return;
    pos = ++first;
    while (next_field(&pos, end, &n, &nl, &v, &vl)) {
        const char *p = first, *n2, *v2;
        size_t nl2, vl2;
        char var[256] = "HTTP_";
        bool usable = nl <= sizeof var - 6, seen = false, cookie = ieq(n, nl, "cookie");

        /* A name with '_' (or other punctuation) could pass for one with '-'
         * once both are turned into a variable, so it is dropped. "Proxy" would
         * become HTTP_PROXY, which programs take as configuration (httpoxy). */
        for (i = 0; usable && i < nl; i++)
            usable = is_alnum((unsigned char)n[i]) || n[i] == '-';
        if (!usable || ieq(n, nl, "proxy"))
            continue;
        if (ieq(n, nl, "content-length"))   /* set from the parsed value */
            continue;
        /* Lines with the same name are one list; build it at the first. */
        while (!seen && next_field(&p, end, &n2, &nl2, &v2, &vl2) && n2 != n)
            seen = same_name(n, nl, n2, nl2);
        if (seen)
            continue;
        if (ieq(n, nl, "content-type")) {
            env_addn(e, "CONTENT_TYPE", v, vl);
            continue;
        }
        for (i = 0; i < nl; i++) {
            char ch = n[i];
            var[5 + i] = ch == '-' ? '_' : (ch >= 'a' && ch <= 'z') ? (char)(ch - 'a' + 'A') : ch;
        }
        var[5 + nl] = '\0';
        env_open(e, var);
        env_more(e, v, vl);
        p = pos;
        while (next_field(&p, end, &n2, &nl2, &v2, &vl2)) {
            if (!same_name(n, nl, n2, nl2))
                continue;
            env_more(e, cookie ? "; " : ", ", 2);
            env_more(e, v2, vl2);
        }
        if (e->len + 1 < sizeof e->buf)
            e->len++;
        else
            e->full = true;
    }
}

/*
 * php-cgi ignores its command line, and so our -d options, when the query
 * string has no '=' and starts with '-' once decoded (its defence against
 * servers that pass the query as arguments, CVE-2012-1823).  That would let
 * any client turn short tags off and read the source of "<?" pages.
 */
static bool query_disables_options(const char *q, size_t n)
{
    size_t i = 0;

    if (memchr(q, '=', n) != NULL)
        return false;
    while (i < n) {
        int c = (unsigned char)q[i], hi, lo;

        i++;
        if (c == '+') {
            c = ' ';
        } else if (c == '%' && n - i >= 2 && (hi = hexval((unsigned char)q[i])) >= 0 &&
                   (lo = hexval((unsigned char)q[i + 1])) >= 0) {
            c = hi * 16 + lo;
            i += 2;
        }
        if (c == 0)
            return false;
        if (c > ' ')
            return c == '-';
    }
    return false;
}

static void env_addr(struct cgi_env *e, const char *addr, const char *port, int fd, bool peer)
{
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    char h[NI_MAXHOST], s[NI_MAXSERV];
    const char *p = h;

    if ((peer ? getpeername(fd, (struct sockaddr *)&ss, &sl)
              : getsockname(fd, (struct sockaddr *)&ss, &sl)) != 0 ||
        getnameinfo((struct sockaddr *)&ss, sl, h, sizeof h, s, sizeof s,
                    NI_NUMERICHOST | NI_NUMERICSERV) != 0)
        return;
    if (strncmp(h, "::ffff:", 7) == 0 && strchr(h, '.') != NULL)
        p = h + 7;                          /* IPv4 on the dual-stack socket */
    env_add(e, addr, p);
    env_add(e, port, s);
}

static bool build_env(struct cgi_env *e, const struct conn *c, const struct request *rq,
                      const struct target *tg, const char *rel, const char *path)
{
    const char *t = rq->target, *tend = rq->target + rq->target_len;
    const char *q = tg->query_len > 0 ? tg->query + 1 : "";
    size_t qn = tg->query_len > 0 ? tg->query_len - 1 : 0, hn = rq->host_len, i;
    char num[32];

    e->len = 0;
    e->n = 0;
    e->full = false;

    env_add(e, "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
    env_add(e, "GATEWAY_INTERFACE", "CGI/1.1");
    env_add(e, "REDIRECT_STATUS", "200");   /* php-cgi refuses to run without it */
    env_add(e, "SERVER_SOFTWARE", SERVER_NAME "/" SERVER_VERSION);
    env_add(e, "SERVER_PROTOCOL", rq->minor >= 1 ? "HTTP/1.1" : "HTTP/1.0");
    env_addn(e, "REQUEST_METHOD", rq->method, rq->method_len);
    env_add(e, "REQUEST_SCHEME", c->ssl != NULL ? "https" : "http");
    if (c->ssl != NULL)
        env_add(e, "HTTPS", "on");
    env_add(e, "DOCUMENT_ROOT", g_docroot);
    env_add(e, "SCRIPT_FILENAME", path);
    env_open(e, "SCRIPT_NAME");
    env_more(e, "/", 1);
    env_more(e, rel, strlen(rel));
    if (e->len + 1 < sizeof e->buf)
        e->len++;

    /* REQUEST_URI: the raw path and query, without scheme and authority. */
    if (*t != '/') {
        t = memchr(t, ':', rq->target_len);
        t = t != NULL && tend - t >= 3 ? t + 3 : tend;
        while (t < tend && *t != '/' && *t != '?')
            t++;
    }
    env_open(e, "REQUEST_URI");
    if (t == tend || *t != '/')
        env_more(e, "/", 1);
    env_more(e, t, (size_t)(tend - t));
    if (e->len + 1 < sizeof e->buf)
        e->len++;

    /* An empty first parameter changes nothing in $_GET. */
    env_open(e, "QUERY_STRING");
    if (query_disables_options(q, qn))
        env_more(e, "&", 1);
    env_more(e, q, qn);
    if (e->len + 1 < sizeof e->buf)
        e->len++;

    /* The host the client asked for, without a port. */
    if (hn > 0) {
        for (i = hn; i > 0 && is_digit((unsigned char)rq->host[i - 1]); i--)
            ;
        if (i > 0 && rq->host[i - 1] == ':' &&
            (rq->host[0] != '[' || (i > 1 && rq->host[i - 2] == ']')))
            hn = i - 1;
    }
    if (hn > 0)
        env_addn(e, "SERVER_NAME", rq->host, hn);
    else
        env_add(e, "SERVER_NAME", "localhost");
    env_addr(e, "SERVER_ADDR", "SERVER_PORT", c->fd, false);
    env_addr(e, "REMOTE_ADDR", "REMOTE_PORT", c->fd, true);

    /* The first two as in Apache's mod_ssl.  Absent when in the clear. */
    if (c->ssl != NULL) {
        env_add(e, "SSL_PROTOCOL", SSL_get_version(c->ssl));
        env_add(e, "SSL_CIPHER", SSL_get_cipher_name(c->ssl));
        env_add(e, "SSL_KEY_EXCHANGE", tls_group(c->ssl));
        env_add(e, "SSL_SERVER_SIGNATURE", tls_signature(c->ssl));
    }

    if (rq->cl > 0) {
        snprintf(num, sizeof num, "%llu", rq->cl);
        env_add(e, "CONTENT_LENGTH", num);
    }
    env_fields(e, c->in, c->headlen);
    e->v[e->n] = NULL;
    return !e->full;
}

/* The header section of a script's response (RFC 3875 section 6). */
struct cgi_head {
    int status;
    char reason[64];
    char ctype[256];
    long long clen;                         /* -1: not given */
    char fields[CGI_HEAD_MAX];              /* the rest, ready to send */
    size_t flen;
};

static size_t cgi_head_end(const char *b, size_t n)
{
    if (n >= 1 && b[0] == '\n')
        return 1;                           /* no fields at all */
    if (n >= 2 && b[0] == '\r' && b[1] == '\n')
        return 2;
    return find_head_end(b, n);
}

/* Parse b[0..len), which cgi_head_end() delimited.  Pure function.  False if
 * the script's output is not something we can turn into a response. */
static bool parse_cgi_head(const char *b, size_t len, struct cgi_head *h)
{
    /* Connection-level fields and those this server sends itself. */
    static const char *const ours[] = {
        "connection", "keep-alive", "proxy-connection", "transfer-encoding", "te",
        "trailer", "upgrade", "server", "date", "x-content-type-options",
    };
    size_t pos = 0, i;
    bool location = false;

    h->status = 0;
    h->reason[0] = '\0';
    h->ctype[0] = '\0';
    h->clen = -1;
    h->flen = 0;

    while (pos < len) {
        const char *l = b + pos, *e = memchr(l, '\n', len - pos), *colon, *v;
        size_t ll, nl, vl;
        bool skip = false;

        if (e == NULL)
            return false;
        ll = (size_t)(e - l);
        pos += ll + 1;
        if (ll > 0 && l[ll - 1] == '\r')
            ll--;
        if (ll == 0)
            break;
        colon = memchr(l, ':', ll);
        if (colon == NULL || colon == l)
            return false;
        nl = (size_t)(colon - l);
        for (i = 0; i < nl; i++)
            if (!is_tchar((unsigned char)l[i]))
                return false;               /* also catches folded lines */
        v = colon + 1;
        vl = ll - nl - 1;
        while (vl > 0 && (*v == ' ' || *v == '\t')) {
            v++;
            vl--;
        }
        while (vl > 0 && (v[vl - 1] == ' ' || v[vl - 1] == '\t'))
            vl--;
        for (i = 0; i < vl; i++)
            if (((unsigned char)v[i] < 0x20 && v[i] != '\t') || v[i] == 0x7f)
                return false;

        if (ieq(l, nl, "status")) {
            if (h->status != 0 || vl < 3 || !is_digit((unsigned char)v[0]) ||
                !is_digit((unsigned char)v[1]) || !is_digit((unsigned char)v[2]) ||
                (vl > 3 && v[3] != ' '))
                return false;
            h->status = (v[0] - '0') * 100 + (v[1] - '0') * 10 + (v[2] - '0');
            if (h->status < 200 || h->status > 599)
                return false;
            if (vl > 4)
                snprintf(h->reason, sizeof h->reason, "%.*s", (int)(vl - 4 < 60 ? vl - 4 : 60), v + 4);
            continue;
        }
        if (ieq(l, nl, "content-length")) {
            if (h->clen >= 0 || vl == 0 || vl > 18)
                return false;
            h->clen = 0;
            for (i = 0; i < vl; i++) {
                if (!is_digit((unsigned char)v[i]))
                    return false;
                h->clen = h->clen * 10 + (v[i] - '0');
            }
            continue;
        }
        if (ieq(l, nl, "content-type")) {
            if (h->ctype[0] != '\0' || vl >= sizeof h->ctype)
                return false;
            memcpy(h->ctype, v, vl);
            h->ctype[vl] = '\0';
            continue;
        }
        if (ieq(l, nl, "location"))
            location = true;
        for (i = 0; i < sizeof ours / sizeof ours[0]; i++)
            if (ieq(l, nl, ours[i]))
                skip = true;
        if (skip)
            continue;
        if (nl + vl + 4 > sizeof h->fields - h->flen)
            return false;
        memcpy(h->fields + h->flen, l, nl);
        h->flen += nl;
        memcpy(h->fields + h->flen, ": ", 2);
        h->flen += 2;
        memcpy(h->fields + h->flen, v, vl);
        h->flen += vl;
        memcpy(h->fields + h->flen, "\r\n", 2);
        h->flen += 2;
    }
    if (h->status == 0) {
        h->status = location ? 302 : 200;
        snprintf(h->reason, sizeof h->reason, "%s", location ? "Found" : "OK");
    }
    return true;
}

/* How the body of a script's response is delimited. */
enum framing { FR_NONE, FR_LENGTH, FR_CHUNKED, FR_CLOSE };

struct php_run {
    struct conn *c;
    const struct request *rq;
    pid_t pid;
    bool keep;
    bool sent;                              /* response head is on its way */
    enum framing fr;
    long long left;                         /* FR_LENGTH: bytes still owed */
    size_t hlen;                            /* bytes in head[] */
    char head[CGI_HEAD_MAX];
    size_t elen;                            /* bytes in err[] */
    char err[200];
    struct cgi_head h;
};

/* Pass body bytes on.  False: the client is gone. */
static bool php_body(struct php_run *r, const char *p, size_t n)
{
    struct conn *c = r->c;

    if (r->fr == FR_LENGTH && (long long)n > r->left)
        n = (size_t)r->left;                /* more than it announced */
    if (n == 0 || r->fr == FR_NONE)
        return true;
    if (r->fr == FR_CHUNKED && !out_printf(c, "%zx\r\n", n))
        return false;
    if (!out_write(c, p, n))
        return false;
    if (r->fr == FR_CHUNKED && !out_write(c, "\r\n", 2))
        return false;
    if (r->fr == FR_LENGTH)
        r->left -= (long long)n;
    c->bytes += n;
    return true;
}

static bool php_send_head(struct php_run *r)
{
    struct conn *c = r->c;
    struct cgi_head *h = &r->h;
    char date[64];
    bool nobody = h->status == 204 || h->status == 304;
    bool ok;

    if (nobody || r->rq->m == M_HEAD)
        r->fr = FR_NONE;
    else if (h->clen >= 0)
        r->fr = FR_LENGTH;
    else
        r->fr = r->rq->minor >= 1 ? FR_CHUNKED : FR_CLOSE;
    r->left = h->clen;
    if (r->fr == FR_CLOSE)
        r->keep = false;
    r->sent = true;
    c->status = h->status;

    http_date(time(NULL), date, sizeof date);
    ok = out_printf(c, "HTTP/1.1 %d %s\r\nDate: %s\r\n" SERVER_HDR,
                    h->status, h->reason, date);
    if (ok && h->ctype[0] != '\0' && !nobody)
        ok = out_printf(c, "Content-Type: %s\r\nX-Content-Type-Options: nosniff\r\n", h->ctype);
    if (ok && h->clen >= 0 && !nobody)
        ok = out_printf(c, "Content-Length: %lld\r\n", h->clen);
    if (ok && r->fr == FR_CHUNKED)
        ok = out_printf(c, "Transfer-Encoding: chunked\r\n");
    if (ok)
        ok = out_write(c, h->fields, h->flen);
    if (ok && !r->keep)
        ok = out_printf(c, "Connection: close\r\n");
    else if (ok && r->rq->minor == 0)
        ok = out_printf(c, "Connection: keep-alive\r\n");
    return ok && out_write(c, "\r\n", 2);
}

/* Take n bytes the script wrote.  Returns 0, an HTTP status to answer with
 * instead (nothing was sent yet), or -1 if the client is gone. */
static int php_output(struct php_run *r, const char *p, size_t n)
{
    while (!r->sent && n > 0) {
        size_t k = sizeof r->head - r->hlen, end;

        if (k == 0) {
            logmsg("%s php: header section over %d bytes", r->c->peer, CGI_HEAD_MAX);
            return 502;
        }
        if (k > n)
            k = n;
        memcpy(r->head + r->hlen, p, k);
        r->hlen += k;
        p += k;
        n -= k;
        end = cgi_head_end(r->head, r->hlen);
        if (end == 0)
            continue;
        if (!parse_cgi_head(r->head, end, &r->h)) {
            logmsg("%s php: malformed header section", r->c->peer);
            return 502;
        }
        if (!php_send_head(r) || !php_body(r, r->head + end, r->hlen - end))
            return -1;
    }
    return php_body(r, p, n) ? 0 : -1;
}

/* The script's stderr goes to the log, escaped, line by line. */
static void php_stderr(struct php_run *r, const char *p, size_t n, bool end)
{
    char esc[sizeof r->err * 4 + 4];
    size_t i;

    for (i = 0; i < n || (end && i == n); i++) {
        bool nl = i == n || p[i] == '\n';

        if (!nl)
            r->err[r->elen++] = p[i];
        if (r->elen > 0 && (nl || r->elen == sizeof r->err)) {
            log_escape(r->err, r->elen, esc, sizeof esc);
            logmsg("%s php: %s", r->c->peer, esc);
            r->elen = 0;
        }
    }
}

static long long mono_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/* Relay the script's output until it exits.  Returns as php_output(). */
static int php_relay(struct php_run *r, int out, int err, int pidfd)
{
    struct conn *c = r->c;
    char buf[16384];
    long long deadline = mono_ms() + g_cfg.php_idle * 1000;
    int left[2] = { INT_MAX, INT_MAX };     /* bytes to read once it has exited */
    int fds[2] = { out, err }, s, i;
    bool exited = false;

    for (;;) {
        struct pollfd p[4] = { { fds[0], POLLIN, 0 }, { fds[1], POLLIN, 0 },
                               { exited ? -1 : pidfd, POLLIN, 0 }, { c->fd, 0, 0 } };
        long long now = mono_ms();
        int n, wait = deadline > now ? (int)(deadline - now) : 0;

        if (exited && (fds[0] < 0 || left[0] == 0) && (fds[1] < 0 || left[1] == 0))
            return 0;
        /* Send what we have before waiting for more. */
        n = poll(p, 4, c->outlen > 0 && r->sent ? 0 : wait);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            logmsg("poll: %s", strerror(errno));
            return r->sent ? -1 : 500;
        }
        if (n == 0) {
            if (c->outlen > 0 && r->sent) {
                if (!out_flush(c))
                    return -1;
                continue;
            }
            logmsg("%s php: killed after %ld s without output", c->peer, g_cfg.php_idle);
            return r->sent ? -1 : 504;
        }
        /* Only a reset or a close of both directions.  A client may close its
         * sending side and still wait; if it is in fact gone, the next output
         * brings the reset, and a silent script is bounded by -t. */
        if (p[3].revents & (POLLHUP | POLLERR)) {
            logmsg("%s client went away; stopping its script", c->peer);
            return -1;
        }
        if (p[2].revents != 0) {
            /* It has exited, so all it wrote is in the pipes.  Read that much
             * and no more: a background process may hold them open. */
            exited = true;
            for (i = 0; i < 2; i++)
                if (fds[i] >= 0 && ioctl(fds[i], FIONREAD, &left[i]) != 0)
                    left[i] = 0;
            continue;
        }
        for (i = 0; i < 2; i++) {
            size_t want = sizeof buf;
            ssize_t k;

            if (fds[i] < 0 || p[i].revents == 0 || left[i] == 0)
                continue;
            if (left[i] < (int)want)
                want = (size_t)left[i];
            k = read(fds[i], buf, want);
            if (k < 0 && errno == EINTR)
                continue;
            if (k <= 0) {
                fds[i] = -1;
                continue;
            }
            if (exited)
                left[i] -= (int)k;
            deadline = mono_ms() + g_cfg.php_idle * 1000;
            if (i == 1) {
                php_stderr(r, buf, (size_t)k, false);
                continue;
            }
            s = php_output(r, buf, (size_t)k);
            if (s != 0)
                return s;
        }
    }
}

/* Runs in the forked process; never returns. */
static void exec_php(char *const argv[], char *const envp[], int in, int out, int err, pid_t parent)
{
    static const int sigs[] = { SIGPIPE, SIGALRM, SIGINT, SIGTERM, SIGCHLD, SIGHUP, SIGQUIT };
    sigset_t none;
    size_t i;

    (void)setpgid(0, 0);
    /* Die with the connection process, however that ends. */
    if (prctl(PR_SET_PDEATHSIG, SIGKILL, 0, 0, 0) != 0 || getppid() != parent)
        _exit(126);
    for (i = 0; i < sizeof sigs / sizeof sigs[0]; i++)
        signal(sigs[i], SIG_DFL);
    sigemptyset(&none);
    sigprocmask(SIG_SETMASK, &none, NULL);
    if (dup2(in, 0) < 0 || dup2(out, 1) < 0 || dup2(err, 2) < 0)
        _exit(126);
#ifdef SYS_close_range
    (void)syscall(SYS_close_range, 3U, ~0U, 0U);    /* all are CLOEXEC anyway */
#endif
    execve(argv[0], argv, envp);
    _exit(127);
}

/* Read the request body into an unlinked in-memory file for the script's stdin.
 * PHP may write before it has read everything; with a file neither side can
 * block the other.  Returns 0, an HTTP status, or -1 if the client is gone. */
static int read_body(struct conn *c, const struct request *rq, int *fdout)
{
    unsigned long long left = rq->cl;
    size_t have = c->inlen - c->headlen;
    char buf[16384];
    const char *p = c->in + c->headlen;
    int fd, s = 0;

    fd = memfd_create("request-body", MFD_CLOEXEC);
    if (fd < 0) {
        logmsg("memfd_create: %s", strerror(errno));
        return 500;
    }
    if (have > left)
        have = (size_t)left;                /* the rest is the next request */
    c->bodybuf = have;
    if (have == 0 && rq->expect_continue && rq->minor >= 1)
        if (!out_printf(c, "HTTP/1.1 100 Continue\r\n\r\n") || !out_flush(c))
            s = -1;
    alarm(BODY_SECS);
    while (s == 0) {
        size_t off = 0;
        int n, err;

        while (off < have) {
            ssize_t w = write(fd, p + off, have - off);
            if (w < 0 && errno == EINTR)
                continue;
            if (w <= 0) {
                logmsg("storing a request body: %s", strerror(errno));
                s = 500;
                break;
            }
            off += (size_t)w;
        }
        left -= have;
        if (s != 0 || left == 0)
            break;
        n = conn_read(c, buf, (int)(left < sizeof buf ? left : sizeof buf), &err);
        if (n <= 0) {
            if (err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE) {
                s = 408;                    /* SO_RCVTIMEO expired */
            } else {
                if (err != SSL_ERROR_ZERO_RETURN)
                    c->ssl_dead = true;
                s = -1;
            }
            break;
        }
        p = buf;
        have = (size_t)n;
    }
    alarm(0);
    if (s == 0 && lseek(fd, 0, SEEK_SET) != 0)
        s = 500;
    if (s != 0) {
        close(fd);
        return s;
    }
    c->body_done = true;
    *fdout = fd;
    return 0;
}

/*
 * Run the script at path (rel within the root) and relay its response.
 * keep: whether an answer sent before the body is read may keep the connection.
 * php_keep: the same afterwards.
 */
static bool run_php(struct conn *c, const struct request *rq, const struct target *tg,
                    const char *rel, const char *path, bool keep, bool php_keep)
{
    static struct cgi_env env;
    static struct php_run run;
    /* These are options because short tags are off in distributions' php.ini.
     * See query_disables_options(). */
    static char opt[] = "-d", tags[] = "short_open_tag=1";
    char *argv[4];
    char php[PATH_MAX];
    struct php_run *r = &run;
    int in = -1, out[2] = { -1, -1 }, err[2] = { -1, -1 }, pidfd = -1, s, st = 0;
    pid_t self = getpid();
    bool ok;

    memset(r, 0, offsetof(struct php_run, head));
    r->elen = 0;
    r->c = c;
    r->rq = rq;
    r->keep = php_keep;

    if (rq->cl > (unsigned long long)g_cfg.body_mb << 20)
        return send_simple(c, rq, 413, NULL, keep);
    if (access(path, R_OK) != 0)
        return send_simple(c, rq, errno_status(errno), NULL, keep);
    if (!build_env(&env, c, rq, tg, rel, path)) {
        logmsg("%s request does not fit in a CGI environment", c->peer);
        return send_simple(c, rq, 431, NULL, keep);
    }
    if (rq->cl > 0) {
        s = read_body(c, rq, &in);
        if (s < 0)
            return false;
        if (s > 0)
            return send_simple(c, rq, s, NULL, false);
    } else if ((in = open("/dev/null", O_RDONLY | O_CLOEXEC)) < 0) {
        return send_simple(c, rq, 500, NULL, php_keep);
    }

    snprintf(php, sizeof php, "%s", g_cfg.php);
    argv[0] = php;
    argv[1] = opt;
    argv[2] = tags;
    argv[3] = NULL;
    r->pid = -1;
    if (pipe2(out, O_CLOEXEC) == 0 && pipe2(err, O_CLOEXEC) == 0)
        r->pid = fork();
    if (r->pid == 0)
        exec_php(argv, env.v, in, out[1], err[1], self);
    if (r->pid > 0) {
        (void)setpgid(r->pid, r->pid);      /* both sides, so neither races */
        pidfd = (int)syscall(SYS_pidfd_open, r->pid, 0U);
    }
    if (r->pid < 0 || pidfd < 0)
        logmsg("cannot start php: %s", strerror(errno));
    close(in);
    if (out[1] >= 0)
        close(out[1]);
    if (err[1] >= 0)
        close(err[1]);

    s = pidfd < 0 ? 500 : php_relay(r, out[0], err[0], pidfd);
    if (r->pid > 0) {
        if (s != 0)
            (void)kill(-r->pid, SIGKILL);
        while (waitpid(r->pid, &st, 0) < 0 && errno == EINTR)
            ;
    }
    if (pidfd >= 0)
        close(pidfd);
    if (out[0] >= 0)
        close(out[0]);
    if (err[0] >= 0)
        close(err[0]);
    php_stderr(r, NULL, 0, true);

    if (s == 0 && WIFSIGNALED(st)) {
        logmsg("%s php: died from signal %d", c->peer, WTERMSIG(st));
        s = r->sent ? -1 : 502;
    } else if (s == 0 && !r->sent) {
        logmsg("%s php: exit status %d without a response", c->peer, WEXITSTATUS(st));
        s = 502;
    } else if (s == 0 && r->fr == FR_LENGTH && r->left > 0) {
        logmsg("%s php: response is %lld bytes short of its Content-Length", c->peer, r->left);
        s = -1;
    }
    if (s > 0)
        return send_simple(c, rq, s, NULL, php_keep);
    if (s < 0) {
        /* Cut off: no last chunk, and no close_notify (or, in the clear, a
         * reset), so that the client can tell this from a complete response. */
        if (!c->ssl_dead)
            (void)out_flush(c);
        c->ssl_dead = true;
        return false;
    }
    ok = r->fr != FR_CHUNKED || out_write(c, "0\r\n\r\n", 5);
    return ok && out_flush(c) && r->keep;
}

/* Settle on a php-cgi and make sure that is what it is.  The command-line php
 * would ignore SCRIPT_FILENAME and run the request body as a script. */
static void find_php(void)
{
    static const char *const usual[] = { "/usr/bin/php-cgi", "/usr/local/bin/php-cgi" };
    static char o1[] = "-n", o2[] = "-v", path[] = "PATH=/usr/bin:/bin";
    char *argv[] = { NULL, o1, o2, NULL }, *envp[] = { path, NULL };
    char name[PATH_MAX], buf[512], esc[256];
    size_t len = 0, i;
    int p[2], in, st = 0;
    long long deadline = mono_ms() + 10000;
    pid_t pid, self = getpid();

    for (i = 0; g_cfg.php == NULL && i < sizeof usual / sizeof usual[0]; i++)
        if (access(usual[i], X_OK) == 0)
            g_cfg.php = usual[i];
    if (g_cfg.php == NULL)
        die("no php-cgi in /usr/bin or /usr/local/bin; install it (Debian and Ubuntu: "
            "apt install php-cgi) or name it with -P");
    if (snprintf(name, sizeof name, "%s", g_cfg.php) >= (int)sizeof name || name[0] != '/')
        die("-P must be an absolute path");
    argv[0] = name;

    in = open("/dev/null", O_RDWR | O_CLOEXEC);
    if (in < 0 || pipe2(p, O_CLOEXEC) != 0)
        die("cannot run %s: %s", name, strerror(errno));
    pid = fork();
    if (pid < 0)
        die("fork: %s", strerror(errno));
    if (pid == 0)
        exec_php(argv, envp, in, p[1], in, self);
    close(in);
    close(p[1]);
    while (len < sizeof buf - 1) {
        struct pollfd pfd = { p[0], POLLIN, 0 };
        long long now = mono_ms();
        ssize_t n;

        if (poll(&pfd, 1, deadline > now ? (int)(deadline - now) : 0) <= 0)
            break;
        n = read(p[0], buf + len, sizeof buf - 1 - len);
        if (n <= 0)
            break;
        len += (size_t)n;
    }
    buf[len] = '\0';
    close(p[0]);
    (void)kill(pid, SIGKILL);               /* it has said what we need */
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR)
        ;
    if (strncmp(buf, "PHP ", 4) != 0 || strstr(buf, "(cgi-fcgi)") == NULL)
        die("%s is not a working php-cgi (\"%s -v\" must say cgi-fcgi)", name, name);
    log_escape(buf, strcspn(buf, "(\n"), esc, sizeof esc);
    logmsg("running .php files with %s: %s", name, esc);
}

/* ------------------------------------------------------------------------ */
/* Request dispatch                                                          */
/* ------------------------------------------------------------------------ */

/* Serve the regular file rel, which lookup() saw as *st: run it or send it. */
static bool serve_file(struct conn *c, const struct request *rq, const struct target *tg,
                       const char *rel, const struct stat *st, bool keep, bool php_keep)
{
    char path[PATH_MAX];
    enum php_kind kind;
    int s = script_path(rel, st, path, sizeof path);

    if (s != 0)
        return send_simple(c, rq, s, NULL, keep);
    /* Check the name asked for and the name behind any symlink, so that a
     * link such as readme.txt -> index.php cannot hand out the source. */
    kind = php_kind(rel);
    if (kind == PHP_NO)
        kind = php_kind(path);
    if (kind == PHP_REFUSE)
        return send_simple(c, rq, 403, NULL, keep);
    if (kind == PHP_RUN) {
        if (rq->m == M_OPTIONS)
            return send_simple(c, rq, 204, ALLOW_PHP_HDR, keep);
        return run_php(c, rq, tg, rel, path, keep, php_keep);
    }
    if (rq->m == M_OPTIONS)
        return send_simple(c, rq, 204, ALLOW_HDR, keep);
    if (rq->m != M_GET && rq->m != M_HEAD)
        return send_simple(c, rq, 405, ALLOW_HDR, keep);
    if (rq->cl > 0)
        return send_simple(c, rq, 413, NULL, keep);
    return send_regular(c, rq, rel, st, keep);
}

/* keep: may the connection stay open if the request body is never read.
 * php_keep: the same once run_php() has read it. */
static bool serve_target(struct conn *c, const struct request *rq,
                         const struct target *tg, bool keep, bool php_keep)
{
    static const char *const indexes[] = { "index.php", "index.html" };
    struct stat st;
    size_t i;
    int s = lookup(tg->rel, &st);

    if (s != 0)
        return send_simple(c, rq, s, NULL, keep);
    if (S_ISREG(st.st_mode)) {
        if (tg->trailing_slash)
            return send_simple(c, rq, 404, NULL, keep);
        return serve_file(c, rq, tg, tg->rel, &st, keep, php_keep);
    }
    if (S_ISDIR(st.st_mode)) {
        if (!tg->trailing_slash && rq->m != M_OPTIONS)
            return send_redirect(c, rq, tg, keep);
        for (i = 0; i < sizeof indexes / sizeof indexes[0]; i++) {
            char idx[sizeof tg->rel + sizeof "/index.html"];
            struct stat ist;
            int n, is;

            if (strcmp(tg->rel, ".") == 0)
                n = snprintf(idx, sizeof idx, "%s", indexes[i]);
            else
                n = snprintf(idx, sizeof idx, "%s/%s", tg->rel, indexes[i]);
            if (n <= 0 || (size_t)n >= sizeof idx)
                continue;
            is = lookup(idx, &ist);
            if (is == 0 && S_ISREG(ist.st_mode))
                return serve_file(c, rq, tg, idx, &ist, keep, php_keep);
            if (is == 403 || is == 500)
                return send_simple(c, rq, is, NULL, keep);
        }
        if (rq->m == M_OPTIONS)
            return send_simple(c, rq, 204, ALLOW_HDR, keep);
        if (rq->m != M_GET && rq->m != M_HEAD)
            return send_simple(c, rq, 405, ALLOW_HDR, keep);
        if (rq->cl > 0)
            return send_simple(c, rq, 413, NULL, keep);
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
    bool want, keep, ok;
    int s;

    want = !force_close &&
           (rq->minor >= 1 ? !rq->conn_close : (rq->conn_keep_alive && !rq->conn_close));
    /* A body nobody reads must not be taken for the next request. */
    keep = want && rq->cl == 0;
    c->body_done = rq->cl == 0;
    c->status = 0;
    c->bytes = 0;

    switch (rq->m) {
    case M_UNKNOWN:
        ok = send_simple(c, rq, 501, NULL, keep);
        break;
    case M_KNOWN_OTHER:
        ok = send_simple(c, rq, 405, ALLOW_HDR, keep);
        break;
    case M_GET:
    case M_HEAD:
    case M_OPTIONS:
    case M_SCRIPT:
    default:
        s = resolve_target(rq->target, rq->target_len, g_cfg.allow_dot, &tg);
        if (s == 0 && tg.asterisk && rq->m != M_OPTIONS)
            s = 400;
        if (s != 0)
            ok = send_simple(c, rq, s, NULL, keep);
        else if (tg.asterisk)
            ok = send_simple(c, rq, 204, ALLOW_PHP_HDR, keep);
        else
            ok = serve_target(c, rq, &tg, keep, want);
        break;
    }
    log_request(c, rq);
    return ok && want && c->body_done;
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
        c->headlen = hlen;
        c->bodybuf = 0;
        keep = handle_request(c, &rq, nreq == MAX_REQS_PER_CONN - 1);
        hlen += c->bodybuf;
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
        "Serves the current directory, and runs its .php files, over HTTP/1.1, with\n"
        "TLS or in the clear on the same port.  Without -c and -k there is only clear.\n\n"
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
        "  -P FILE   php-cgi to run scripts with (default: /usr/bin/php-cgi or\n"
        "            /usr/local/bin/php-cgi)\n"
        "  -t SECS   kill a script after this long without output (default %d)\n"
        "  -m MB     largest request body for a script (default %d); PHP has its own\n"
        "            limits, post_max_size and upload_max_filesize\n"
        "  -l        generate directory listings when no index.php or index.html exists\n"
        "  -d        serve dotfiles (names beginning with '.'); default: 404\n"
        "  -F        require the OpenSSL FIPS provider for all cryptography\n"
        "  -h        this help\n",
        argv0, DEFAULT_PORT, DEFAULT_MAX_CHILD, PHP_IDLE_SECS, BODY_MB);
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

static bool parse_num(const char *s, long lo, long hi, long *out)
{
    char *end;

    errno = 0;
    *out = strtol(s, &end, 10);
    return errno == 0 && end != s && *end == '\0' && *out >= lo && *out <= hi;
}

#ifndef WWCPHPHTTPD_NO_MAIN
int main(int argc, char **argv)
{
    struct sigaction sa;
    struct rlimit rl = { 0, 0 };
    sigset_t block, old;
    uid_t run_uid = 0;
    gid_t run_gid = 0;
    SSL_CTX *ctx;
    long nchildren = 0;
    int opt, lfd, fd, i;

    while ((opt = getopt(argc, argv, "c:k:p:b:u:n:P:t:m:ldFSOh")) != -1) {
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
        case 'P': g_cfg.php = optarg; break;
        case 'n':
            if (!parse_num(optarg, 1, 4096, &g_cfg.max_children)) {
                fprintf(stderr, "-n must be between 1 and 4096\n");
                return 2;
            }
            break;
        case 't':
            if (!parse_num(optarg, 1, 86400, &g_cfg.php_idle)) {
                fprintf(stderr, "-t must be between 1 and 86400\n");
                return 2;
            }
            break;
        case 'm':
            if (!parse_num(optarg, 0, 2048, &g_cfg.body_mb)) {
                fprintf(stderr, "-m must be between 0 and 2048\n");
                return 2;
            }
            break;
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

    /* Scripts get pipes on 0, 1 and 2; make sure nothing of ours is there. */
    do {
        fd = open("/dev/null", O_RDWR);
    } while (fd >= 0 && fd <= 2);
    if (fd < 0)
        die("cannot open /dev/null: %s", strerror(errno));
    close(fd);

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
    if (getcwd(g_docroot, sizeof g_docroot) == NULL)
        die("cannot name the current directory: %s", strerror(errno));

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
    find_php();
    for (i = 0; i < g_cfg.nkey; i++)
        if (access(g_cfg.key[i], R_OK) == 0)
            logmsg("warning: scripts run as this user and can read the private key %s; "
                   "start as root with -u and keep the key root-only", g_cfg.key[i]);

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

    logmsg("%s listening on %s port %s, serving %s", SERVER_NAME, g_cfg.bind, g_cfg.port, g_docroot);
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
#endif /* WWCPHPHTTPD_NO_MAIN */
