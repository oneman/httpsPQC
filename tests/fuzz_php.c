/* Copyright 2026 Richards American Defense Company, Commercial and Government Entity (CAGE) Code 9MY38
 * SPDX-License-Identifier: Apache-2.0 */
/*
 * libFuzzer harness for the parts of PQCphphttpd that PQChttpd doesn't have:
 * turning a request into a CGI environment, and a script's header section
 * into a response.
 *
 *   clang -g -O1 -fsanitize=fuzzer,address,undefined -DPQCPHPHTTPD_NO_MAIN \
 *         -I$OPENSSL/include tests/fuzz_php.c -L$OPENSSL/lib -lssl -lcrypto
 *
 * Besides memory safety it asserts that every environment string is a
 * well-formed NAME=value with a name that is allowed and appears once, that
 * php-cgi will not drop our options over the query string, and that a script
 * cannot smuggle a line break or a connection-level field into the response.
 */
#include "../PQCphphttpd.c"

#define MUST(x) do { if (!(x)) __builtin_trap(); } while (0)

/* The test php-cgi makes (sapi/cgi/cgi_main.c, PHP 8.3), written its way. */
static bool php_skips_options(const char *q)
{
    char d[TARGET_MAX + 2], *p = d;

    if (strchr(q, '=') != NULL)
        return false;
    for (; *q != '\0'; q++) {
        if (*q == '+')
            *p++ = ' ';
        else if (*q == '%' && hexval((unsigned char)q[1]) >= 0 && hexval((unsigned char)q[2]) >= 0) {
            *p++ = (char)(hexval((unsigned char)q[1]) * 16 + hexval((unsigned char)q[2]));
            q += 2;
        } else
            *p++ = *q;
    }
    *p = '\0';
    for (p = d; *p != '\0' && (unsigned char)*p <= ' '; p++)
        ;
    return *p == '-';
}

static void check_env(const struct cgi_env *e)
{
    size_t i, j;

    MUST(e->v[e->n] == NULL);
    for (i = 0; i < e->n; i++) {
        const char *s = e->v[i], *eq = strchr(s, '=');

        MUST(eq != NULL && eq > s);
        for (j = 0; s + j < eq; j++)
            MUST((s[j] >= 'A' && s[j] <= 'Z') || is_digit((unsigned char)s[j]) || s[j] == '_');
        MUST(strncmp(s, "HTTP_PROXY=", 11) != 0);
        MUST(strchr(s, '\n') == NULL && strchr(s, '\r') == NULL);
        if (strncmp(s, "QUERY_STRING=", 13) == 0)
            MUST(!php_skips_options(eq + 1));
        if (strncmp(s, "REQUEST_URI=", 12) == 0)
            MUST(eq[1] == '/');
        /* CONTENT_TYPE may repeat only if the client sent it differently cased */
        for (j = 0; j < i; j++)
            MUST(strncmp(s, e->v[j], (size_t)(eq - s) + 1) != 0);
    }
}

static void check_response(const char *d, size_t size)
{
    static struct cgi_head h;
    size_t end = cgi_head_end(d, size), i, s;

    MUST(end <= size);
    if (end == 0 || !parse_cgi_head(d, end, &h))
        return;
    MUST(h.status >= 200 && h.status <= 599 && h.clen >= -1);
    MUST(strpbrk(h.reason, "\r\n") == NULL && strpbrk(h.ctype, "\r\n") == NULL);
    MUST(h.flen <= sizeof h.fields);
    for (s = 0, i = 0; i < h.flen; i++) {
        MUST(h.fields[i] != '\0');
        if (h.fields[i] == '\r') {
            const char *l = h.fields + s;

            MUST(i + 1 < h.flen && h.fields[i + 1] == '\n');
            MUST(i > s && is_tchar((unsigned char)l[0]) && memchr(l, ':', i - s) != NULL);
            MUST(strncasecmp(l, "transfer-encoding:", 18) != 0 && strncasecmp(l, "content-length:", 15) != 0 &&
                 strncasecmp(l, "connection:", 11) != 0 && strncasecmp(l, "server:", 7) != 0);
            s = i + 2;
            i++;
        } else {
            MUST(h.fields[i] != '\n');
        }
    }
    MUST(s == h.flen);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    static struct cgi_env env;
    static struct target tg;
    static struct conn c;
    struct request rq;
    size_t end;

    check_response((const char *)data, size);

    if (size > sizeof c.in)
        return 0;
    memcpy(c.in, data, size);
    end = find_head_end(c.in, size);
    if (end == 0 || parse_request(c.in, end, &rq) != 0 ||
        resolve_target(rq.target, rq.target_len, false, &tg) != 0 || tg.asterisk)
        return 0;
    c.fd = -1;
    c.headlen = end;
    memcpy(g_docroot, "/srv", 5);
    (void)php_kind(tg.rel);
    if (build_env(&env, &c, &rq, &tg, tg.rel, "/srv/x.php"))
        check_env(&env);
    return 0;
}
