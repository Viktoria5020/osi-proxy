// utils.c — время, сокеты, парсинг CLI-размеров, HTTP-запросов/ответов и генерация ошибок

#include "proxy.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

int64_t now_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

int set_nonblocking(int fd) {
    if (fd < 0) {
        return -1;
    }
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    if ((flags & O_NONBLOCK) != 0) {
        return 0;
    }
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
        return -1;
    }
    return 0;
}

int parse_size_arg(const char *str, size_t *out) {
    if (!str || !out || !*str || !isdigit((unsigned char)str[0])) {
        return -1;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(str, &end, 10);
    if (errno != 0 || end == str) {
        return -1;
    }

    unsigned long long mult = 1;
    if (*end != '\0') {
        char c = (char)toupper((unsigned char)*end);
        if (c == 'K') {
            mult = 1024ULL;
            end++;
        } else if (c == 'M') {
            mult = 1024ULL * 1024ULL;
            end++;
        } else if (c == 'G') {
            mult = 1024ULL * 1024ULL * 1024ULL;
            end++;
        } else if (c == 'B') {
            mult = 1ULL;
            end++;
        } else {
            return -1;
        }

        if (*end != '\0') {
            if (toupper((unsigned char)*end) == 'B' && end[1] == '\0' && mult > 1ULL) {
                end++;
            } else {
                return -1;
            }
        }
    }

    if (val > SIZE_MAX / mult) {
        return -1;
    }
    *out = (size_t)(val * mult);
    return 0;
}

unsigned int hash_url(const char *s) {
    if (!s) {
        return 0;
    }
    unsigned int h = 2166136261u;
    while (*s) {
        h ^= (unsigned char)*s++;
        h *= 16777619u;
    }
    return h % HASH_SIZE;
}

static const char *http_reason(int code) {
    switch (code) {
        case 400: return "Bad Request";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        case 502: return "Bad Gateway";
        case 503: return "Service Unavailable";
        case 504: return "Gateway Timeout";
        default:  return "Error";
    }
}

int make_error_response(int code, const char *detail, char *buf, size_t buf_sz) {
    if (!buf || buf_sz == 0) {
        return -1;
    }
    const char *reason = http_reason(code);
    char body[512];
    int body_len = snprintf(body, sizeof(body), "%d %s: %s\n",
                            code, reason, (detail && *detail) ? detail : reason);
    if (body_len < 0) {
        return -1;
    }
    if ((size_t)body_len >= sizeof(body)) {
        body_len = (int)sizeof(body) - 1;
        body[body_len] = '\0';
    }

    int total = snprintf(buf, buf_sz,
                         "HTTP/1.0 %d %s\r\n"
                         "Content-Type: text/plain; charset=utf-8\r\n"
                         "Content-Length: %d\r\n"
                         "Connection: close\r\n\r\n%s",
                         code, reason, body_len, body);
    if (total < 0 || (size_t)total >= buf_sz) {
        return -1;
    }
    return total;
}

void send_error_immediate(int fd, int code, const char *detail) {
    if (fd < 0) {
        return;
    }
    char buf[1024];
    int len = make_error_response(code, detail, buf, sizeof(buf));
    if (len <= 0) {
        return;
    }
    size_t sent = 0;
    size_t total = (size_t)len;
    while (sent < total) {
        ssize_t r = send(fd, buf + sent, total - sent, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (r > 0) {
            sent += (size_t)r;
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else {
            break;
        }
    }
}

static int is_valid_token_char(unsigned char c) {
    if (isalnum(c)) return 1;
    switch (c) {
        case '!': case '#': case '$': case '%': case '&': case '\'':
        case '*': case '+': case '-': case '.': case '^': case '_':
        case '`': case '|': case '~':
            return 1;
        default:
            return 0;
    }
}

// Допускает HTAB (0x09), SP (0x20), видимые ASCII (0x21..0x7E) и obs-text (0x80..0xFF);
// отклоняет NUL, одиночные CR/LF, прочие управляющие символы и DEL (0x7F).
static int is_valid_header_value(const char *val, size_t len) {
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)val[i];
        if ((c < 0x20 && c != '\t') || c == 0x7F) {
            return 0;
        }
    }
    return 1;
}

static int is_hop_by_hop_header(const char *name, size_t name_len) {
    return (name_len == 10 && strncasecmp(name, "Connection", 10) == 0) ||
           (name_len == 10 && strncasecmp(name, "Keep-Alive", 10) == 0) ||
           (name_len == 16 && strncasecmp(name, "Proxy-Connection", 16) == 0);
}

static int parse_content_length_value(const char *val, size_t val_len,
                                      int *has_cl, size_t *cl_out) {
    if (val_len == 0) {
        return -1;
    }
    size_t cl = 0;
    for (size_t i = 0; i < val_len; i++) {
        if (!isdigit((unsigned char)val[i])) {
            return -1;
        }
        size_t d = (size_t)(val[i] - '0');
        if (cl > (SIZE_MAX - d) / 10) {
            return -1;
        }
        cl = cl * 10 + d;
    }
    if (*has_cl && *cl_out != cl) {
        return -1; // конфликтующие дублирующиеся заголовки Content-Length
    }
    *has_cl = 1;
    *cl_out = cl;
    return 0;
}

static int parse_port_str(const char *pstr, size_t plen, char *port, size_t port_sz) {
    if (plen == 0 || plen >= port_sz) {
        return -1;
    }
    unsigned long pnum = 0;
    for (size_t i = 0; i < plen; i++) {
        if (!isdigit((unsigned char)pstr[i])) {
            return -1;
        }
        pnum = pnum * 10 + (unsigned long)(pstr[i] - '0');
        if (pnum > 65535) {
            return -1;
        }
    }
    if (pnum == 0) {
        return -1;
    }
    int n = snprintf(port, port_sz, "%lu", pnum);
    if (n < 0 || (size_t)n >= port_sz) {
        return -1;
    }
    return 0;
}

static int parse_host_port(const char *hp, size_t len,  char *host, size_t host_sz, char *port, size_t port_sz) {
    if (!hp || len == 0 || host_sz == 0 || port_sz == 0) {
        return -1;
    }

    if (hp[0] == '[') {
        const char *rb = memchr(hp + 1, ']', len - 1);
        if (!rb || rb == hp + 1) {
            return -1;
        }
        size_t hl = (size_t)(rb - (hp + 1));
        if (hl >= host_sz) {
            return -1;
        }
        for (size_t i = 0; i < hl; i++) {
            unsigned char c = (unsigned char)hp[1 + i];
            if (!isxdigit(c) && c != ':' && c != '.') {
                return -1;
            }
            host[i] = (char)tolower(c);
        }
        host[hl] = '\0';

        struct in6_addr addr6;
        if (inet_pton(AF_INET6, host, &addr6) != 1) {
            return -1;
        }

        size_t after = (size_t)(rb - hp) + 1;
        if (after == len) {
            int n = snprintf(port, port_sz, "80");
            return (n > 0 && (size_t)n < port_sz) ? 0 : -1;
        }
        if (hp[after] != ':') {
            return -1;
        }
        return parse_port_str(hp + after + 1, len - after - 1, port, port_sz);
    }

    const char *colon = memchr(hp, ':', len);
    size_t hl = colon ? (size_t)(colon - hp) : len;
    if (hl == 0 || hl >= host_sz) {
        return -1;
    }
    for (size_t i = 0; i < hl; i++) {
        unsigned char c = (unsigned char)hp[i];
        if (c <= 32 || c >= 127 || c == '/' || c == '?' || c == '#' ||
            c == '@' || c == '\\' || c == '[' || c == ']') {
            return -1;
        }
        host[i] = (char)tolower(c);
    }
    host[hl] = '\0';

    if (colon) {
        return parse_port_str(colon + 1, len - hl - 1, port, port_sz);
    }
    int n = snprintf(port, port_sz, "80");
    return (n > 0 && (size_t)n < port_sz) ? 0 : -1;
}

int parse_http_request(const char *raw, size_t raw_len, parsed_request_t *out, int *err_code_out) {
    if (!raw || !out || !err_code_out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    *err_code_out = 400;

    // Отклоняем встроенные нулевые байты до строковых операций
    if (raw_len == 0 || memchr(raw, '\0', raw_len) != NULL) {
        return -1;
    }

    const char *line_end = memmem(raw, raw_len, "\r\n", 2);
    if (!line_end) {
        return -1;
    }

    // Стартовая строка: METHOD SP TARGET SP VERSION (ровно 2 пробела)
    size_t sline_len = (size_t)(line_end - raw);
    const char *sp1 = memchr(raw, ' ', sline_len);
    if (!sp1 || sp1 == raw) {
        return -1;
    }
    const char *sp2 = memchr(sp1 + 1, ' ', (size_t)(line_end - (sp1 + 1)));
    if (!sp2 || sp2 == sp1 + 1) {
        return -1;
    }
    if (memchr(sp2 + 1, ' ', (size_t)(line_end - (sp2 + 1))) != NULL) {
        return -1;
    }

    size_t mlen = (size_t)(sp1 - raw);
    size_t tlen = (size_t)(sp2 - (sp1 + 1));
    size_t vlen = (size_t)(line_end - (sp2 + 1));

    if (mlen == 0 || mlen >= sizeof(out->method) || tlen == 0 || tlen >= sizeof(out->path)) {
        return -1;
    }
    for (size_t i = 0; i < mlen; i++) {
        if (!is_valid_token_char((unsigned char)raw[i])) {
            return -1;
        }
    }
    memcpy(out->method, raw, mlen);
    out->method[mlen] = '\0';

    // Проверка версии HTTP
    if (!(vlen == 8 && (memcmp(sp2 + 1, "HTTP/1.0", 8) == 0 || memcmp(sp2 + 1, "HTTP/1.1", 8) == 0))) {
        return -1;
    }

    // Проверка и разбор заголовков
    char host_hdr[300] = {0};
    int has_host = 0;
    const char *p = line_end + 2;
    const char *end = raw + raw_len;
    int found_end = 0;

    while (p < end) {
        const char *nl = memmem(p, (size_t)(end - p), "\r\n", 2);
        if (!nl) {
            return -1;
        }
        if (nl == p) {
            found_end = 1;
            break; // конец заголовков
        }
        const char *colon = memchr(p, ':', (size_t)(nl - p));
        if (!colon || colon == p) {
            return -1; // битый заголовок
        }
        for (const char *c = p; c < colon; c++) {
            if (!is_valid_token_char((unsigned char)*c)) {
                return -1; // пробел или недопустимый символ в имени заголовка
            }
        }
        const char *raw_val = colon + 1;
        size_t raw_val_len = (size_t)(nl - raw_val);
        if (!is_valid_header_value(raw_val, raw_val_len)) {
            return -1; // недопустимый символ в значении заголовка
        }

        size_t name_len = (size_t)(colon - p);
        const char *val = raw_val;
        while (val < nl && (*val == ' ' || *val == '\t')) {
            val++;
        }
        const char *val_end = nl;
        while (val_end > val && (val_end[-1] == ' ' || val_end[-1] == '\t')) {
            val_end--;
        }
        size_t val_len = (size_t)(val_end - val);

        if (name_len == 4 && strncasecmp(p, "Host", 4) == 0) {
            if (has_host || val_len == 0 || val_len >= sizeof(host_hdr)) {
                return -1;
            }
            char tmp_host[sizeof(out->host)];
            char tmp_port[sizeof(out->port)];
            if (parse_host_port(val, val_len, tmp_host, sizeof(tmp_host), tmp_port, sizeof(tmp_port)) < 0) {
                return -1;
            }
            memcpy(host_hdr, val, val_len);
            host_hdr[val_len] = '\0';
            has_host = 1;
        } else if (name_len == 14 && strncasecmp(p, "Content-Length", 14) == 0) {
            size_t cl = out->content_length;
            if (parse_content_length_value(val, val_len, &out->has_content_length, &cl) < 0) {
                return -1;
            }
            if (cl > MAX_REQ_BODY_SIZE) {
                return -1;
            }
            out->content_length = cl;
        } else if (name_len == 17 && strncasecmp(p, "Transfer-Encoding", 17) == 0) {
            // Прокси работает по HTTP/1.0 и не декодирует chunked-тела запросов
            return -1;
        } else if (name_len == 12 && strncasecmp(p, "Content-Type", 12) == 0) {
            size_t copy_len = MIN(val_len, sizeof(out->content_type) - 1);
            memcpy(out->content_type, val, copy_len);
            out->content_type[copy_len] = '\0';
        }

        p = nl + 2;
    }

    if (!found_end) {
        return -1;
    }

    // Поддерживаемые методы: GET, HEAD, POST, PUT, DELETE
    if (strcmp(out->method, "GET") != 0 &&
        strcmp(out->method, "HEAD") != 0 &&
        strcmp(out->method, "POST") != 0 &&
        strcmp(out->method, "PUT") != 0 &&
        strcmp(out->method, "DELETE") != 0) {
        *err_code_out = 501;
        return -1;
    }

    // Разбор target (absolute-URI или origin-form + Host)
    const char *target = sp1 + 1;
    for (size_t i = 0; i < tlen; i++) {
        unsigned char c = (unsigned char)target[i];
        if (c <= 32 || c >= 127) {
            return -1;
        }
    }

    if (tlen >= 7 && strncasecmp(target, "http://", 7) == 0) {
        const char *authority = target + 7;
        size_t rem = tlen - 7;
        const char *delim = NULL;
        for (size_t i = 0; i < rem; i++) {
            if (authority[i] == '/' || authority[i] == '?' || authority[i] == '#') {
                delim = authority + i;
                break;
            }
        }
        size_t auth_len = delim ? (size_t)(delim - authority) : rem;
        if (parse_host_port(authority, auth_len, out->host, sizeof(out->host),
                            out->port, sizeof(out->port)) < 0) {
            return -1;
        }
        if (delim) {
            if (*delim == '#') {
                return -1;
            }
            size_t plen = rem - auth_len;
            if (*delim == '?') {
                if (plen + 1 >= sizeof(out->path)) {
                    return -1;
                }
                out->path[0] = '/';
                memcpy(out->path + 1, delim, plen);
                out->path[plen + 1] = '\0';
            } else {
                if (plen >= sizeof(out->path)) {
                    return -1;
                }
                memcpy(out->path, delim, plen);
                out->path[plen] = '\0';
            }
        } else {
            snprintf(out->path, sizeof(out->path), "/");
        }
    } else if (target[0] == '/') {
        if (!has_host) {
            return -1;
        }
        if (parse_host_port(host_hdr, strlen(host_hdr), out->host, sizeof(out->host),
                            out->port, sizeof(out->port)) < 0) {
            return -1;
        }
        memcpy(out->path, target, tlen);
        out->path[tlen] = '\0';
    } else {
        return -1;
    }

    // Канонический ключ кэша (включает query string; порт 80 опускается; IPv6 в скобках)
    int is_ipv6 = (strchr(out->host, ':') != NULL);
    int n;
    if (strcmp(out->port, "80") == 0) {
        n = snprintf(out->canonical_url, sizeof(out->canonical_url),
                     is_ipv6 ? "http://[%s]%s" : "http://%s%s",
                     out->host, out->path);
    } else {
        n = snprintf(out->canonical_url, sizeof(out->canonical_url),
                     is_ipv6 ? "http://[%s]:%s%s" : "http://%s:%s%s",
                     out->host, out->port, out->path);
    }
    if (n < 0 || (size_t)n >= sizeof(out->canonical_url)) {
        return -1;
    }

    return 0;
}

// Возврат:
//  -1 — некорректный HTTP-ответ (или неподдерживаемый 101 / Transfer-Encoding -> 502)
//   0 — валидный финальный ответ (200..599), out->normalized_headers выделен через malloc
//   1 — валидный промежуточный ответ (100, 102, 103 и др. 1xx кроме 101), пропустить без аллокации
int parse_upstream_response(const char *raw, size_t raw_len, parsed_response_t *out) {
    if (!raw || !out) {
        return -1;
    }
    memset(out, 0, sizeof(*out));

    // Отклоняем встроенные нулевые байты до строковых операций
    if (raw_len == 0 || memchr(raw, '\0', raw_len) != NULL) {
        return -1;
    }

    const char *line_end = memmem(raw, raw_len, "\r\n", 2);
    if (!line_end) {
        return -1;
    }

    size_t slen = (size_t)(line_end - raw);
    if (slen < 12) {
        return -1;
    }
    if (memcmp(raw, "HTTP/1.0 ", 9) != 0 && memcmp(raw, "HTTP/1.1 ", 9) != 0) {
        return -1;
    }
    if (!isdigit((unsigned char)raw[9]) ||
        !isdigit((unsigned char)raw[10]) ||
        !isdigit((unsigned char)raw[11])) {
        return -1;
    }
    if (slen > 12 && raw[12] != ' ') {
        return -1;
    }

    int status = (raw[9] - '0') * 100 + (raw[10] - '0') * 10 + (raw[11] - '0');
    if (status < 100 || status > 599 || status == 101) {
        return -1; // 101 Switching Protocols прокси не поддерживает
    }
    out->status = status;

    const char *reason_part = (slen > 12) ? (raw + 12) : " ";
    size_t reason_len = (slen > 12) ? (slen - 12) : 1;
    if (!is_valid_header_value(reason_part, reason_len)) {
        return -1;
    }

    // Первый проход: полная валидация всех заголовков и расчёт точного размера буфера
    const char *hdr_start = line_end + 2;
    const char *p = hdr_start;
    const char *end = raw + raw_len;
    int found_end = 0;
    int has_te = 0;

    static const char tail[] = "Connection: close\r\n\r\n";
    size_t tail_len = sizeof(tail) - 1;
    size_t exact_len = 14 + reason_len;

    while (p < end) {
        const char *nl = memmem(p, (size_t)(end - p), "\r\n", 2);
        if (!nl) {
            return -1;
        }
        if (nl == p) {
            found_end = 1;
            break;
        }
        const char *colon = memchr(p, ':', (size_t)(nl - p));
        if (!colon || colon == p) {
            return -1;
        }
        for (const char *c = p; c < colon; c++) {
            if (!is_valid_token_char((unsigned char)*c)) {
                return -1;
            }
        }
        const char *raw_val = colon + 1;
        size_t raw_val_len = (size_t)(nl - raw_val);
        if (!is_valid_header_value(raw_val, raw_val_len)) {
            return -1;
        }

        size_t name_len = (size_t)(colon - p);
        const char *val = raw_val;
        while (val < nl && (*val == ' ' || *val == '\t')) {
            val++;
        }
        const char *val_end = nl;
        while (val_end > val && (val_end[-1] == ' ' || val_end[-1] == '\t')) {
            val_end--;
        }
        size_t val_len = (size_t)(val_end - val);

        if (is_hop_by_hop_header(p, name_len)) {
            p = nl + 2;
            continue;
        }

        if (name_len == 14 && strncasecmp(p, "Content-Length", 14) == 0) {
            if (parse_content_length_value(val, val_len, &out->has_content_length, &out->content_length) < 0) {
                return -1;
            }
        } else if (name_len == 17 && strncasecmp(p, "Transfer-Encoding", 17) == 0) {
            if (!(val_len == 8 && strncasecmp(val, "identity", 8) == 0)) {
                return -1; // chunked и прочие transfer-codings не поддерживаются
            }
            has_te = 1;
        }

        size_t hdr_line_len = (size_t)(nl - p) + 2;
        if (hdr_line_len > SIZE_MAX - exact_len) {
            return -1;
        }
        exact_len += hdr_line_len;
        p = nl + 2;
    }

    if (!found_end) {
        return -1;
    }
    if (has_te && out->has_content_length) {
        return -1;
    }

    if (status >= 100 && status <= 199) {
        if (out->has_content_length && out->content_length > 0) {
            return -1;
        }
        out->has_content_length = 0;
        out->content_length = 0;
        out->normalized_headers = NULL;
        out->normalized_headers_len = 0;
        return 1;
    }

    if (tail_len > SIZE_MAX - exact_len || exact_len + tail_len == SIZE_MAX) {
        return -1;
    }
    size_t total_len = exact_len + tail_len;
    char *norm = malloc(total_len + 1);
    if (!norm) {
        return -1;
    }

    // Второй проход: сборка нормализованных заголовков с точным размером аллокации
    int sl_written = snprintf(norm, total_len + 1, "HTTP/1.0 %03d", status);
    if (sl_written != 12) {
        free(norm);
        return -1;
    }
    size_t pos = 12;
    memcpy(norm + pos, reason_part, reason_len);
    pos += reason_len;
    norm[pos++] = '\r';
    norm[pos++] = '\n';

    p = hdr_start;
    while (p < end) {
        const char *nl = memmem(p, (size_t)(end - p), "\r\n", 2);
        if (!nl || nl == p) {
            break;
        }
        const char *colon = memchr(p, ':', (size_t)(nl - p));
        size_t name_len = (size_t)(colon - p);
        if (is_hop_by_hop_header(p, name_len)) {
            p = nl + 2;
            continue;
        }
        size_t hdr_line_len = (size_t)(nl - p) + 2;
        memcpy(norm + pos, p, hdr_line_len);
        pos += hdr_line_len;
        p = nl + 2;
    }

    memcpy(norm + pos, tail, tail_len);
    pos += tail_len;
    norm[pos] = '\0';

    out->normalized_headers = norm;
    out->normalized_headers_len = pos;
    return 0;
}
