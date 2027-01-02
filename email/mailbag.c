/* Copyright 2027 Richards American Defense Company, CAGE Code 9MY38
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * mailbag - a small receive-only mail server for Linux: whatever comes in on
 *           TCP port 25 is put in a directory, one file per message.
 *
 *   transport    clear-text SMTP (RFC 5321), no STARTTLS
 *   stores       the message byte for byte, below a few lines that say who it
 *                was from and for, and where it came from
 *   never        sends, relays, forwards or bounces anything
 *
 * It doesn't look inside messages.  unbag.c does that, later, as another
 * program.  A message is on the disk before the sender is told "250".
 *
 * Requires: Linux.  See README.md.
 */
#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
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
#include <strings.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAILBAG_VERSION "1.27"

#define MAX_SOCKS       8
#define MAX_DOMAINS     64
#define MAX_CONNS       128
#define MAX_PER_ADDR    20
#define MAX_RCPT        100         /* the least RFC 5321 allows               */
#define MAX_ERRORS      20
#define LINE_MAX_SMTP   2048
#define PATH_MAX_SMTP   320         /* 64 + @ + 255                            */
#define IN_SIZE         32768
#define OUT_SIZE        4096
#define REPLY_MAX       1024
#define IDLE_SECS       300
#define TOTAL_SECS      3600

/* Where we are in a message.  Only CR LF . CR LF ends one: taking a bare LF for
 * a line end there is how "SMTP smuggling" works. */
enum dstate { D_BOL, D_DOT, D_DOT_CR, D_MID, D_MID_CR };

struct conn {
    int fd;
    time_t start, last;
    char ip[NI_MAXHOST];
    char helo[256];
    bool esmtp, closing, skipping;
    unsigned errors;

    bool have_from;
    char from[PATH_MAX_SMTP + 1];
    char *rcpt[MAX_RCPT];
    size_t nrcpt;

    bool data, over, failed;
    enum dstate ds;
    FILE *f;
    char part[80], base[64];
    uint64_t size;

    size_t inlen, outlen;
    char in[IN_SIZE], out[OUT_SIZE];
};

static struct conn *g_conn[MAX_CONNS];
static size_t g_nconn;
static const char *g_domain[MAX_DOMAINS];
static size_t g_ndomain;
static char g_host[256];
static uint64_t g_max = 50u << 20;
static int g_dir = -1;
static volatile sig_atomic_t g_stop;

static void die(const char *fmt, ...) __attribute__((format(printf, 1, 2), noreturn));
static void die(const char *fmt, ...)
{
    va_list ap;

    fflush(stdout);
    fputs("mailbag: ", stderr);
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(1);
}

static struct tm utc(void)
{
    time_t now = time(NULL);
    struct tm tm;

    memset(&tm, 0, sizeof tm);
    (void)gmtime_r(&now, &tm);
    return tm;
}

/* One line per event.  Commands with control bytes are refused before anything
 * from them is kept, so what is printed here can't drive a terminal. */
static void say(const struct conn *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void say(const struct conn *c, const char *fmt, ...)
{
    struct tm tm = utc();
    char when[32] = "";
    va_list ap;

    (void)strftime(when, sizeof when, "%Y-%m-%d %H:%M:%SZ", &tm);
    printf("%s %s ", when, c->ip);
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    putchar('\n');
    fflush(stdout);
}

static void reply(struct conn *c, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void reply(struct conn *c, const char *fmt, ...)
{
    size_t room = sizeof c->out - c->outlen;
    va_list ap;
    int n;

    va_start(ap, fmt);
    n = vsnprintf(c->out + c->outlen, room, fmt, ap);
    va_end(ap);
    if (n < 0 || (size_t)n + 2 > room) {    /* process() leaves REPLY_MAX free */
        c->closing = true;
        return;
    }
    c->outlen += (size_t)n;
    c->out[c->outlen++] = '\r';
    c->out[c->outlen++] = '\n';
}

/* ------------------------------------------------------------------------ */
/* The file                                                                  */
/* ------------------------------------------------------------------------ */

/* Forget the message: sender, recipients, and the file if it isn't finished. */
static void reset(struct conn *c)
{
    if (c->f != NULL) {
        (void)fclose(c->f);
        c->f = NULL;
        (void)unlinkat(g_dir, c->part, 0);
    }
    while (c->nrcpt > 0)
        free(c->rcpt[--c->nrcpt]);
    c->have_from = false;
    c->data = false;
}

static bool open_mail(struct conn *c)
{
    static unsigned long seq;
    struct tm tm = utc();
    char day[32] = "", date[64] = "";
    size_t i;
    int fd;

    (void)strftime(day, sizeof day, "%Y%m%d-%H%M%S", &tm);
    snprintf(c->base, sizeof c->base, "%s-%ld-%lu", day, (long)getpid(), ++seq);
    snprintf(c->part, sizeof c->part, ".%s.part", c->base);
    fd = openat(g_dir, c->part, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0)
        return false;
    c->f = fdopen(fd, "w");
    if (c->f == NULL) {
        close(fd);
        (void)unlinkat(g_dir, c->part, 0);
        return false;
    }
    (void)strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S +0000", &tm);
    fprintf(c->f, "Return-Path: <%s>\r\n", c->from);
    for (i = 0; i < c->nrcpt; i++)
        fprintf(c->f, "Delivered-To: %s\r\n", c->rcpt[i]);
    fprintf(c->f, "Received: from %s ([%s])\r\n\tby %s (mailbag) with %s; %s\r\n",
            c->helo, c->ip, g_host, c->esmtp ? "ESMTP" : "SMTP", date);
    return true;
}

/* Only a complete message that is on the disk gets its .eml name. */
static bool keep_mail(struct conn *c, char *name, size_t sz)
{
    bool ok = fflush(c->f) == 0 && !ferror(c->f) && fsync(fileno(c->f)) == 0;
    unsigned i;

    if (fclose(c->f) != 0)
        ok = false;
    c->f = NULL;
    for (i = 0; ok && i < 100; i++) {
        if (i == 0)
            snprintf(name, sz, "%s.eml", c->base);
        else
            snprintf(name, sz, "%s-%u.eml", c->base, i);
        if (linkat(g_dir, c->part, g_dir, name, 0) == 0)
            break;
        if (errno != EEXIST)
            ok = false;
    }
    if (i == 100)
        ok = false;
    (void)unlinkat(g_dir, c->part, 0);
    if (ok && fsync(g_dir) != 0) {
        (void)unlinkat(g_dir, name, 0);     /* the sender will try again */
        ok = false;
    }
    return ok;
}

static void end_data(struct conn *c)
{
    char name[96] = "";
    size_t i;

    if (c->over) {
        say(c, "refused <%s>: over %llu bytes", c->from, (unsigned long long)g_max);
        reply(c, "552 message too big, the limit is %llu bytes", (unsigned long long)g_max);
    } else if (c->failed || !keep_mail(c, name, sizeof name)) {
        say(c, "CANNOT STORE mail from <%s>: %s", c->from, strerror(errno));
        reply(c, "451 cannot store it now, try again later");
    } else {
        for (i = 0; i < c->nrcpt; i++)
            say(c, "%s <%s> -> <%s> %llu bytes", name, c->from, c->rcpt[i], (unsigned long long)c->size);
        reply(c, "250 in the bag, %s", name);
    }
    reset(c);
}

static void put(struct conn *c, char ch)
{
    c->size++;
    if (c->size > g_max)
        c->over = true;
    if (!c->over && !c->failed && putc_unlocked((unsigned char)ch, c->f) == EOF)
        c->failed = true;
}

/* Takes message bytes up to the end of the message; returns how many. */
static size_t feed(struct conn *c, const char *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        char ch = b[i];

        switch (c->ds) {
        case D_BOL:
            if (ch == '.') {                /* the sender's extra dot, or the end */
                c->ds = D_DOT;
                continue;
            }
            break;
        case D_DOT:
            if (ch == '\r') {
                c->ds = D_DOT_CR;
                continue;
            }
            break;
        case D_DOT_CR:
            if (ch == '\n') {
                end_data(c);
                return i + 1;
            }
            put(c, '\r');
            break;
        case D_MID_CR:
            if (ch == '\n') {
                put(c, ch);
                c->ds = D_BOL;
                continue;
            }
            break;
        case D_MID:
        default:
            break;
        }
        put(c, ch);
        c->ds = ch == '\r' ? D_MID_CR : D_MID;
    }
    if (c->size / 4 > g_max) {              /* it was told the size: enough */
        say(c, "hung up on <%s>: far too big", c->from);
        c->closing = true;
    }
    return n;
}

/* ------------------------------------------------------------------------ */
/* Commands                                                                  */
/* ------------------------------------------------------------------------ */

static void bad(struct conn *c, const char *text)
{
    if (++c->errors >= MAX_ERRORS) {
        reply(c, "421 too many errors, goodbye");
        c->closing = true;
    } else {
        reply(c, "%s", text);
    }
}

/* "<user@host> PARAMS": the address goes to out; returns PARAMS, or NULL. */
static const char *parse_path(const char *s, char *out, size_t sz)
{
    bool angle, quoted = false;
    size_t n = 0;

    while (*s == ' ')
        s++;
    angle = *s == '<';
    if (angle)
        s++;
    for (; *s != '\0'; s++) {
        if (!quoted && (angle ? *s == '>' : *s == ' '))
            break;
        if (!quoted && (*s == ' ' || *s == '<'))
            return NULL;
        if (*s == '"')
            quoted = !quoted;
        if (n + 1 >= sz)
            return NULL;
        out[n++] = *s;
        if (*s == '\\' && s[1] != '\0') {
            if (n + 1 >= sz)
                return NULL;
            out[n++] = *++s;
        }
    }
    out[n] = '\0';
    if (quoted || (angle && *s != '>') || (!angle && n == 0))
        return NULL;
    if (angle)
        s++;
    return *s == '\0' || *s == ' ' ? s : NULL;
}

static bool ours(const char *addr)
{
    const char *at = strrchr(addr, '@');
    size_t i;

    if (g_ndomain == 0)
        return true;
    if (at == NULL)
        return strcasecmp(addr, "postmaster") == 0;
    for (i = 0; i < g_ndomain; i++)
        if (strcasecmp(at + 1, g_domain[i]) == 0)
            return true;
    return false;
}

static void do_mail(struct conn *c, const char *arg)
{
    char addr[PATH_MAX_SMTP + 1];
    const char *p;

    if (c->helo[0] == '\0') {
        bad(c, "503 say HELO first");
        return;
    }
    if (c->have_from) {
        bad(c, "503 one sender at a time");
        return;
    }
    p = parse_path(arg, addr, sizeof addr);
    if (p == NULL) {
        bad(c, "501 bad address");
        return;
    }
    while (*p != '\0') {
        while (*p == ' ')
            p++;
        if (strncasecmp(p, "SIZE=", 5) == 0 && strtoull(p + 5, NULL, 10) > g_max) {
            say(c, "refused <%s>: says it is %llu bytes", addr, strtoull(p + 5, NULL, 10));
            reply(c, "552 message too big, the limit is %llu bytes", (unsigned long long)g_max);
            return;
        }
        while (*p != '\0' && *p != ' ')
            p++;
    }
    memcpy(c->from, addr, sizeof addr);
    c->have_from = true;
    reply(c, "250 ok");
}

static void do_rcpt(struct conn *c, const char *arg)
{
    char addr[PATH_MAX_SMTP + 1];

    if (!c->have_from) {
        bad(c, "503 say MAIL first");
        return;
    }
    if (parse_path(arg, addr, sizeof addr) == NULL || addr[0] == '\0') {
        bad(c, "501 bad address");
        return;
    }
    if (!ours(addr)) {
        say(c, "refused <%s> -> <%s>: not our domain", c->from, addr);
        bad(c, "550 no such mailbox here, and this server doesn't relay");
        return;
    }
    if (c->nrcpt == MAX_RCPT) {
        reply(c, "452 too many recipients");
        return;
    }
    c->rcpt[c->nrcpt] = strdup(addr);
    if (c->rcpt[c->nrcpt] == NULL) {
        reply(c, "451 out of memory, try again later");
        return;
    }
    c->nrcpt++;
    reply(c, "250 ok");
}

static void do_data(struct conn *c)
{
    struct statvfs vs;

    if (c->nrcpt == 0) {
        bad(c, "503 say RCPT first");
        return;
    }
    if (fstatvfs(g_dir, &vs) == 0 && (uint64_t)vs.f_bavail * vs.f_frsize / 2 < g_max) {
        say(c, "DISK NEARLY FULL: put off mail from <%s>", c->from);
        reply(c, "452 no room now, try again later");
        return;
    }
    if (!open_mail(c)) {
        say(c, "CANNOT STORE mail from <%s>: %s", c->from, strerror(errno));
        reply(c, "451 cannot store it now, try again later");
        return;
    }
    c->data = true;
    c->over = c->failed = false;
    c->size = 0;
    c->ds = D_BOL;
    reply(c, "354 go ahead, end with a line that is just a dot");
}

/* Does the line start with this command?  Then *arg is what follows. */
static bool is_cmd(const char *line, const char *cmd, const char **arg)
{
    size_t n = strlen(cmd);

    if (strncasecmp(line, cmd, n) != 0)
        return false;
    if (cmd[n - 1] != ':' && line[n] != '\0' && line[n] != ' ')
        return false;
    line += n;
    while (*line == ' ')
        line++;
    *arg = line;
    return true;
}

static void command(struct conn *c, char *line, size_t n)
{
    const char *arg;
    size_t i;

    while (n > 0 && (line[n - 1] == '\r' || line[n - 1] == ' '))
        n--;
    line[n] = '\0';
    for (i = 0; i < n; i++)
        if ((unsigned char)line[i] < 32 || line[i] == 127 ||
            ((unsigned char)line[i] == 0xC2 && ((unsigned char)line[i + 1] & 0xE0) == 0x80)) {
            bad(c, "500 that is not a command");
            return;
        }

    if (is_cmd(line, "EHLO", &arg) || is_cmd(line, "HELO", &arg)) {
        size_t len = strcspn(arg, " ");

        if (len == 0 || len >= sizeof c->helo) {
            bad(c, "501 and your name is?");
            return;
        }
        reset(c);
        memcpy(c->helo, arg, len);
        c->helo[len] = '\0';
        c->esmtp = line[0] == 'E' || line[0] == 'e';
        if (c->esmtp)
            reply(c, "250-%s\r\n250-PIPELINING\r\n250-8BITMIME\r\n250-SMTPUTF8\r\n250 SIZE %llu",
                  g_host, (unsigned long long)g_max);
        else
            reply(c, "250 %s", g_host);
    } else if (is_cmd(line, "MAIL FROM:", &arg)) {
        do_mail(c, arg);
    } else if (is_cmd(line, "RCPT TO:", &arg)) {
        do_rcpt(c, arg);
    } else if (is_cmd(line, "DATA", &arg)) {
        do_data(c);
    } else if (is_cmd(line, "RSET", &arg)) {
        reset(c);
        reply(c, "250 ok");
    } else if (is_cmd(line, "NOOP", &arg)) {
        reply(c, "250 ok");
    } else if (is_cmd(line, "VRFY", &arg)) {
        reply(c, "252 send it and see");
    } else if (is_cmd(line, "QUIT", &arg)) {
        reply(c, "221 goodbye");
        c->closing = true;
    } else {
        bad(c, "500 I don't know that one");
    }
}

/* Work through what has arrived, while there is room for the replies. */
static void process(struct conn *c)
{
    size_t pos = 0;

    while (pos < c->inlen && !c->closing && sizeof c->out - c->outlen >= REPLY_MAX) {
        char *b = c->in + pos, *nl;
        size_t left = c->inlen - pos, n;

        if (c->data) {
            pos += feed(c, b, left);
            continue;
        }
        nl = memchr(b, '\n', left);
        if (nl == NULL) {
            if (left < LINE_MAX_SMTP)
                break;
            c->skipping = true;             /* the rest of it isn't a command */
            pos = c->inlen;
            break;
        }
        n = (size_t)(nl - b);
        pos += n + 1;
        if (c->skipping || n >= LINE_MAX_SMTP) {
            c->skipping = false;
            bad(c, "500 line too long");
        } else {
            command(c, b, n);
        }
    }
    memmove(c->in, c->in + pos, c->inlen - pos);
    c->inlen -= pos;
}

/* ------------------------------------------------------------------------ */
/* Connections                                                               */
/* ------------------------------------------------------------------------ */

static void hang_up(size_t i)
{
    struct conn *c = g_conn[i];

    if (c->data)
        say(c, "dropped an unfinished mail from <%s>", c->from);
    reset(c);
    close(c->fd);
    free(c);
    g_conn[i] = g_conn[--g_nconn];
}

static void welcome(int lfd)
{
    static const char busy[] = "421 too busy, try again later\r\n";
    struct sockaddr_storage ss;
    socklen_t sl = sizeof ss;
    char host[NI_MAXHOST] = "?";
    const char *h = host;
    struct conn *c;
    size_t i, same = 0;
    int fd = accept4(lfd, (struct sockaddr *)&ss, &sl, SOCK_NONBLOCK | SOCK_CLOEXEC);

    if (fd < 0)
        return;
    (void)getnameinfo((struct sockaddr *)&ss, sl, host, sizeof host, NULL, 0, NI_NUMERICHOST);
    if (strncmp(h, "::ffff:", 7) == 0 && strchr(h, '.') != NULL)
        h += 7;
    for (i = 0; i < g_nconn; i++)
        same += strcmp(g_conn[i]->ip, h) == 0;
    c = g_nconn < MAX_CONNS && same < MAX_PER_ADDR ? calloc(1, sizeof *c) : NULL;
    if (c == NULL) {
        (void)!send(fd, busy, sizeof busy - 1, MSG_NOSIGNAL);
        close(fd);
        return;
    }
    c->fd = fd;
    c->start = c->last = time(NULL);
    snprintf(c->ip, sizeof c->ip, "%s", h);
    reply(c, "220 %s ESMTP mailbag", g_host);
    g_conn[g_nconn++] = c;
}

/* Returns false when the connection is over. */
static bool serve(struct conn *c, short ev)
{
    ssize_t n;

    if ((ev & (POLLIN | POLLHUP | POLLERR)) != 0 && c->inlen < sizeof c->in && !c->closing) {
        n = recv(c->fd, c->in + c->inlen, sizeof c->in - c->inlen, 0);
        if (n == 0 || (n < 0 && errno != EAGAIN && errno != EINTR))
            return false;
        if (n > 0) {
            c->inlen += (size_t)n;
            c->last = time(NULL);
        }
    }
    process(c);
    if (c->outlen > 0) {
        n = send(c->fd, c->out, c->outlen, MSG_NOSIGNAL);
        if (n < 0 && errno != EAGAIN && errno != EINTR)
            return false;
        if (n > 0) {
            c->outlen -= (size_t)n;
            memmove(c->out, c->out + n, c->outlen);
            process(c);                     /* there may be room to go on now */
        }
    }
    return !c->closing || c->outlen > 0;
}

/* Returns a socket, or -1 with errno. */
static int listen_on(const char *addr, const char *port)
{
    struct addrinfo hints, *ai;
    int fd, one = 1, v6only, rc, e;

    memset(&hints, 0, sizeof hints);
    hints.ai_socktype = SOCK_STREAM;
    hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE;
    rc = getaddrinfo(addr, port, &hints, &ai);
    if (rc != 0)
        die("bad address %s port %s: %s", addr, port, gai_strerror(rc));
    fd = socket(ai->ai_family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd >= 0) {
        v6only = 0;
        (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        if (ai->ai_family == AF_INET6)
            (void)setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof v6only);
        if (bind(fd, ai->ai_addr, ai->ai_addrlen) != 0 || listen(fd, 64) != 0) {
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

static long number(const char *s, long max, const char *what)
{
    char *end;
    long v = strtol(s, &end, 10);

    if (s[0] < '0' || s[0] > '9' || *end != '\0' || v < 1 || v > max)
        die("bad %s %s", what, s);
    return v;
}

static void usage(FILE *f)
{
    fputs("usage: mailbag [options] [DIR]\n"
          "mailbag " MAILBAG_VERSION ": takes mail on TCP port 25 and puts each message in a file in\n"
          "DIR (default: the current directory).  It never sends any.\n\n"
          "  -d DOMAIN only take mail for DOMAIN, repeatable (default: take everything)\n"
          "  -n NAME   this server's name (default: mail.DOMAIN, or the host name)\n"
          "  -b ADDR   address to bind, repeatable (default: all, IPv6 and IPv4)\n"
          "  -p PORT   port (default 25)\n"
          "  -u USER   drop to USER after binding (required when started as root)\n"
          "  -m MB     biggest message to take (default 50)\n"
          "  -h        this help\n", f);
}

int main(int argc, char **argv)
{
    const char *addr[MAX_SOCKS], *port = "25", *user = NULL, *name = NULL, *dir = ".";
    const struct passwd *pw = NULL;
    struct pollfd pfd[MAX_SOCKS + MAX_CONNS];
    struct sigaction sa;
    size_t ns = 0, i;
    const char *p;
    int opt, n;

    while ((opt = getopt(argc, argv, "d:n:b:p:u:m:h")) != -1) {
        switch (opt) {
        case 'd':
            if (g_ndomain == MAX_DOMAINS)
                die("at most %d domains", MAX_DOMAINS);
            if (optarg[0] == '\0' || strchr(optarg, '@') != NULL)
                die("bad domain %s", optarg);
            g_domain[g_ndomain++] = optarg;
            break;
        case 'n': name = optarg; break;
        case 'b':
            if (ns == MAX_SOCKS)
                die("at most %d addresses", MAX_SOCKS);
            addr[ns++] = optarg;
            break;
        case 'p': (void)number(optarg, 65535, "port"); port = optarg; break;
        case 'u': user = optarg; break;
        case 'm': g_max = (uint64_t)number(optarg, 4096, "size") << 20; break;
        case 'h': usage(stdout); return 0;
        default: usage(stderr); return 2;
        }
    }
    if (optind + 1 < argc) {
        usage(stderr);
        return 2;
    }
    if (optind < argc)
        dir = argv[optind];
    if (name != NULL)
        n = snprintf(g_host, sizeof g_host, "%s", name);
    else if (g_ndomain > 0)
        n = snprintf(g_host, sizeof g_host, "mail.%s", g_domain[0]);
    else
        n = gethostname(g_host, sizeof g_host - 1) == 0 ? 1 : -1;
    if (n < 0 || (size_t)n >= sizeof g_host || g_host[0] == '\0')
        die("bad server name; give one with -n");
    for (p = g_host; *p != '\0'; p++)
        if (*p <= ' ' || *p > '~')
            die("bad server name; give one with -n");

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
        if (pfd[0].fd < 0 && errno != EADDRINUSE && errno != EACCES)        /* no IPv6 */
            addr[0] = "0.0.0.0";
        ns = 1;
        if (pfd[0].fd >= 0)
            goto bound;
    }
    for (i = 0; i < ns; i++) {
        pfd[i].fd = listen_on(addr[i], port);
        if (pfd[i].fd < 0)
            die("cannot bind %s port %s: %s%s", addr[i], port, strerror(errno),
                errno == EACCES ? " (start as root with -u USER)" :
                errno == EADDRINUSE ? " (another mail server, perhaps?)" : "");
    }
bound:
    if (pw != NULL)
        drop_privileges(pw);
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
        die("PR_SET_NO_NEW_PRIVS: %s", strerror(errno));
    umask(077);
    /* After the drop: it has to work for the user we now are. */
    g_dir = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (g_dir < 0 || faccessat(g_dir, ".", W_OK | X_OK, AT_EACCESS) != 0)
        die("cannot write in %s: %s", dir, strerror(errno));
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    for (i = 0; i < ns; i++)
        printf("mailbag %s: %s, %s port %s, mail for %s%s into %s\n", MAILBAG_VERSION, g_host, addr[i], port,
               g_ndomain > 0 ? g_domain[0] : "anyone", g_ndomain > 1 ? " and others" : "", dir);
    fflush(stdout);

    while (!g_stop) {
        size_t nc = g_nconn;
        time_t now;

        for (i = 0; i < ns; i++)
            pfd[i].events = POLLIN;
        for (i = 0; i < nc; i++) {
            const struct conn *c = g_conn[i];

            pfd[ns + i].fd = c->fd;
            pfd[ns + i].events = (short)(c->outlen > 0 ? POLLOUT : POLLIN);
        }
        if (poll(pfd, (nfds_t)(ns + nc), 1000) < 0) {
            if (errno == EINTR)
                continue;
            die("poll: %s", strerror(errno));
        }
        now = time(NULL);
        for (i = nc; i-- > 0;) {            /* downwards: hang_up() moves the last one */
            struct conn *c = g_conn[i];

            if (now - c->last > IDLE_SECS || now - c->start > TOTAL_SECS) {
                (void)!send(c->fd, "421 timeout\r\n", 13, MSG_NOSIGNAL);
                hang_up(i);
            } else if (pfd[ns + i].revents != 0 && !serve(c, pfd[ns + i].revents)) {
                hang_up(i);
            }
        }
        for (i = 0; i < ns; i++)
            if (pfd[i].revents != 0)
                welcome(pfd[i].fd);
    }
    while (g_nconn > 0)
        hang_up(g_nconn - 1);
    for (i = 0; i < ns; i++)
        close(pfd[i].fd);
    close(g_dir);
    return 0;
}
