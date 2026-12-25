// upstream.c — пул серверных потоков с мультиплексированием poll(), неблокирующим I/O,
// неблокирующим DNS-резолвом с таймаутом 10с, буфером заголовков до 64 КБ,
// поиском конца заголовков через memmem() и пропуском промежуточных 1xx-ответов

#include "proxy.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

typedef enum {
    UP_RESOLVING = 0,
    UP_CONNECTING,
    UP_SEND_REQ,
    UP_READ_HDR,
    UP_READ_BODY
} up_state_t;

typedef struct dns_request dns_request_t;

typedef struct upstream_conn {
    int fd;
    up_state_t state;
    cache_entry_t *entry;
    dns_request_t *dns_req;
    int64_t last_activity_ms;
    int paused;

    char *req_buf;
    size_t req_len;
    size_t req_sent;

    char *hdr_buf;
    size_t hdr_cap;
    size_t hdr_len;

    struct upstream_conn *prev;
    struct upstream_conn *next;
} upstream_conn_t;

typedef struct up_job {
    cache_entry_t *entry;
    struct up_job *next;
} up_job_t;

typedef struct {
    int id;
    pthread_t thread;
    int wake_pipe[2];
    pthread_mutex_t q_mutex;
    up_job_t *q_head;
    up_job_t *q_tail;
    upstream_conn_t *conns;
    int conn_count;
} upstream_worker_t;

static upstream_worker_t *g_up_workers = NULL;
static int g_up_num_workers = 0;
static _Atomic unsigned int g_up_rr = 0;

// ===================== Non-blocking DNS resolution =====================

struct dns_request {
    pthread_mutex_t mutex;
    int worker_id;
    int done;
    int abandoned;
    struct addrinfo *addr;
    int error_code;
    char error_msg[256];
    char host[256];
    char port[16];
};

static pthread_mutex_t g_dns_shutdown_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  g_dns_shutdown_cond  = PTHREAD_COND_INITIALIZER;
static int g_dns_inflight = 0;

static void dns_track_start(void) {
    pthread_mutex_lock(&g_dns_shutdown_mutex);
    g_dns_inflight++;
    pthread_mutex_unlock(&g_dns_shutdown_mutex);
}

static void dns_track_end(void) {
    pthread_mutex_lock(&g_dns_shutdown_mutex);
    g_dns_inflight--;
    if (g_dns_inflight == 0) {
        pthread_cond_broadcast(&g_dns_shutdown_cond);
    }
    pthread_mutex_unlock(&g_dns_shutdown_mutex);
}

static void dns_request_destroy(dns_request_t *req) {
    if (!req) {
        return;
    }
    if (req->addr) {
        freeaddrinfo(req->addr);
    }
    pthread_mutex_destroy(&req->mutex);
    free(req);
}

static void dns_request_release(dns_request_t *req) {
    if (!req) {
        return;
    }
    int caller_owns = 0;
    pthread_mutex_lock(&req->mutex);
    if (req->done) {
        caller_owns = 1;
    } else {
        req->abandoned = 1;
    }
    pthread_mutex_unlock(&req->mutex);
    if (caller_owns) {
        dns_request_destroy(req);
    }
}

// Выполняется в отдельном detach-потоке. Блокирующий getaddrinfo() — здесь,
// а не в upstream-воркере. По завершении либо заполняет результат и будит
// воркер через wake_pipe, либо сам освобождает req, если воркер уже отказался.
static void *dns_lookup_thread(void *arg) {
    dns_request_t *req = (dns_request_t *)arg;

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *addr = NULL;
    int rc = getaddrinfo(req->host, req->port, &hints, &addr);

    pthread_mutex_lock(&req->mutex);
    if (req->abandoned) {
        pthread_mutex_unlock(&req->mutex);
        if (addr) {
            freeaddrinfo(addr);
        }
        pthread_mutex_destroy(&req->mutex);
        free(req);
        dns_track_end();
        return NULL;
    }
    req->done = 1;
    req->addr = addr;
    req->error_code = rc;
    if (rc != 0) {
        snprintf(req->error_msg, sizeof(req->error_msg), "%s", gai_strerror(rc));
    }
    // Будим воркер под req->mutex: пока он держится, воркер не заберёт req и не завершится.
    upstream_pool_wake_worker(req->worker_id);
    pthread_mutex_unlock(&req->mutex);

    dns_track_end();
    return NULL;
}

static dns_request_t *start_dns_resolve(const char *host, const char *port,
                                        int worker_id,
                                        char *err_msg, size_t err_msg_sz) {
    if (err_msg_sz > 0) {
        err_msg[0] = '\0';
    }

    dns_request_t *req = calloc(1, sizeof(*req));
    if (!req) {
        snprintf(err_msg, err_msg_sz, "Out of memory");
        return NULL;
    }
    if (pthread_mutex_init(&req->mutex, NULL) != 0) {
        free(req);
        snprintf(err_msg, err_msg_sz, "pthread_mutex_init failed");
        return NULL;
    }

    req->worker_id = worker_id;
    snprintf(req->host, sizeof(req->host), "%s", host);
    snprintf(req->port, sizeof(req->port), "%s", port);

    dns_track_start();

    pthread_t thr;
    if (pthread_create(&thr, NULL, dns_lookup_thread, req) != 0) {
        dns_track_end();
        pthread_mutex_destroy(&req->mutex);
        free(req);
        snprintf(err_msg, err_msg_sz, "Failed to create DNS resolver thread");
        return NULL;
    }
    pthread_detach(thr);
    return req;
}

// Ожидание завершения in-flight DNS-резолвов при shutdown (best-effort).
static void wait_dns_idle(int timeout_ms) {
    struct timespec deadline;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec  += timeout_ms / 1000;
    deadline.tv_nsec += (long)(timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec  += 1;
        deadline.tv_nsec -= 1000000000L;
    }

    pthread_mutex_lock(&g_dns_shutdown_mutex);
    while (g_dns_inflight > 0) {
        int wr = pthread_cond_timedwait(&g_dns_shutdown_cond,
                                        &g_dns_shutdown_mutex, &deadline);
        if (wr == ETIMEDOUT) {
            break;
        }
    }
    pthread_mutex_unlock(&g_dns_shutdown_mutex);
}

// ===================== worker internals =====================

static void up_conn_destroy(upstream_worker_t *w, upstream_conn_t *u) {
    if (u->prev) {
        u->prev->next = u->next;
    } else if (w->conns == u) {
        w->conns = u->next;
    }
    if (u->next) {
        u->next->prev = u->prev;
    }
    w->conn_count--;

    if (u->dns_req) {
        dns_request_release(u->dns_req);
        u->dns_req = NULL;
    }
    if (u->fd >= 0) {
        close(u->fd);
    }
    free(u->req_buf);
    free(u->hdr_buf);
    cache_fetch_finish(u->entry);
    free(u);
}

static char *build_upstream_request(cache_entry_t *e, size_t *out_len) {
    char host_hdr[300];
    if (strcmp(e->port, "80") == 0) {
        snprintf(host_hdr, sizeof(host_hdr), "%s", e->host);
    } else {
        snprintf(host_hdr, sizeof(host_hdr), "%s:%s", e->host, e->port);
    }

    size_t hdr_est = strlen(e->method) + strlen(e->path) + strlen(host_hdr) + 512;
    if (e->req_content_type) {
        hdr_est += strlen(e->req_content_type);
    }
    size_t total_cap = hdr_est + e->req_body_len;
    char *buf = malloc(total_cap);
    if (!buf) {
        return NULL;
    }

    int pos = snprintf(buf, hdr_est,
                       "%s %s HTTP/1.0\r\n"
                       "Host: %s\r\n"
                       "User-Agent: CacheProxy/1.0\r\n"
                       "Connection: close\r\n",
                       e->method, e->path, host_hdr);
    if (pos < 0) {
        free(buf);
        return NULL;
    }

    if (e->req_content_type) {
        int n = snprintf(buf + pos, hdr_est - (size_t)pos,
                         "Content-Type: %s\r\n", e->req_content_type);
        if (n < 0) {
            free(buf);
            return NULL;
        }
        pos += n;
    }

    if (e->req_body_len > 0 ||
        strcmp(e->method, "POST") == 0 ||
        strcmp(e->method, "PUT") == 0) {
        int n = snprintf(buf + pos, hdr_est - (size_t)pos,
                         "Content-Length: %zu\r\n", e->req_body_len);
        if (n < 0) {
            free(buf);
            return NULL;
        }
        pos += n;
    }

    memcpy(buf + pos, "\r\n", 2);
    pos += 2;

    if (e->req_body_len > 0 && e->req_body) {
        memcpy(buf + pos, e->req_body, e->req_body_len);
        pos += (int)e->req_body_len;
    }

    *out_len = (size_t)pos;
    return buf;
}

static int start_upstream_connect(upstream_conn_t *u, struct addrinfo *res) {
    cache_entry_t *e = u->entry;
    int fd = -1;
    int connected_now = 0;
    int last_err = 0;

    for (struct addrinfo *ai = res; ai; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            last_err = errno;
            continue;
        }
        if (set_nonblocking(fd) < 0) {
            last_err = errno;
            close(fd);
            fd = -1;
            continue;
        }
        int rc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (rc == 0) {
            connected_now = 1;
            break;
        }
        if (errno == EINPROGRESS) {
            connected_now = 0;
            break;
        }
        last_err = errno;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);

    if (fd < 0) {
        log_msg(LOG_ERROR, "Upstream connect failed (url=%s): %s", e->url, strerror(last_err));
        cache_set_error(e, 502, "Failed to connect to upstream server");
        return -1;
    }

    size_t req_len = 0;
    char *req_buf = build_upstream_request(e, &req_len);
    if (!req_buf) {
        log_msg(LOG_ERROR, "Out of memory building upstream request (fd=%d, url=%s)", fd, e->url);
        close(fd);
        cache_set_error(e, 500, "Internal memory allocation error");
        return -1;
    }

    char *hdr_buf = malloc(8192);
    if (!hdr_buf) {
        log_msg(LOG_ERROR, "Out of memory allocating header buffer (fd=%d, url=%s)", fd, e->url);
        free(req_buf);
        close(fd);
        cache_set_error(e, 500, "Internal memory allocation error");
        return -1;
    }

    u->fd = fd;
    u->state = connected_now ? UP_SEND_REQ : UP_CONNECTING;
    u->last_activity_ms = now_monotonic_ms();
    u->req_buf = req_buf;
    u->req_len = req_len;
    u->req_sent = 0;
    u->hdr_cap = 8192;
    u->hdr_buf = hdr_buf;
    u->hdr_len = 0;
    return 0;
}

static void start_upstream_job(upstream_worker_t *w, cache_entry_t *e) {
    if (atomic_load(&g_shutdown)) {
        cache_set_error(e, 503, "Proxy shutting down");
        cache_fetch_finish(e);
        return;
    }
    if (cache_should_abort_upstream(e)) {
        cache_fetch_finish(e);
        return;
    }

    cache_set_upstream_worker(e, w->id);

    char dns_err_msg[256] = {0};
    dns_request_t *req = start_dns_resolve(e->host, e->port, w->id,
                                           dns_err_msg, sizeof(dns_err_msg));
    if (!req) {
        log_msg(LOG_ERROR, "DNS start failed (fd=-, url=%s): %s", e->url, dns_err_msg);
        cache_set_error(e, 500, dns_err_msg[0] ? dns_err_msg : "Failed to start DNS resolution");
        cache_fetch_finish(e);
        return;
    }

    upstream_conn_t *u = calloc(1, sizeof(*u));
    if (!u) {
        log_msg(LOG_ERROR, "Out of memory allocating upstream_conn (url=%s)", e->url);
        dns_request_release(req);
        cache_set_error(e, 500, "Internal memory allocation error");
        cache_fetch_finish(e);
        return;
    }

    u->fd = -1;
    u->entry = e;
    u->state = UP_RESOLVING;
    u->dns_req = req;
    u->last_activity_ms = now_monotonic_ms();

    u->next = w->conns;
    if (w->conns) {
        w->conns->prev = u;
    }
    w->conns = u;
    w->conn_count++;
}

static void handle_upstream_io(upstream_worker_t *w, upstream_conn_t *u, short revents) {
    int64_t now = now_monotonic_ms();

    if (u->state == UP_CONNECTING) {
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        if (getsockopt(u->fd, SOL_SOCKET, SO_ERROR, &so_err, &len) < 0 || so_err != 0) {
            log_msg(LOG_ERROR, "Upstream TCP connect error (fd=%d, url=%s): %s",
                    u->fd, u->entry->url, strerror(so_err ? so_err : errno));
            cache_set_error(u->entry, 502, "Upstream connection refused or failed");
            up_conn_destroy(w, u);
            return;
        }
        u->state = UP_SEND_REQ;
        u->last_activity_ms = now;
    }

    if (u->state == UP_SEND_REQ) {
        while (u->req_sent < u->req_len) {
            ssize_t n = send(u->fd, u->req_buf + u->req_sent,
                             u->req_len - u->req_sent, MSG_NOSIGNAL);
            if (n > 0) {
                u->req_sent += (size_t)n;
                u->last_activity_ms = now;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                log_msg(LOG_ERROR, "Upstream write error (fd=%d, url=%s): %s",
                        u->fd, u->entry->url, strerror(errno));
                cache_set_error(u->entry, 502, "Failed to send request to upstream");
                up_conn_destroy(w, u);
                return;
            }
        }
        free(u->req_buf);
        u->req_buf = NULL;
        u->state = UP_READ_HDR;
        return;
    }

    if (u->state == UP_READ_HDR) {
        const size_t max_hdr_cap = (size_t)MAX_RESP_HEADER_SIZE + 1;
        for (;;) {
            if (u->hdr_len + 1 >= u->hdr_cap) {
                if (u->hdr_cap >= max_hdr_cap) {
                    log_msg(LOG_ERROR, "Upstream response headers too large (fd=%d, url=%s)",
                            u->fd, u->entry->url);
                    cache_set_error(u->entry, 502, "Upstream response headers too large");
                    up_conn_destroy(w, u);
                    return;
                }
                size_t new_cap = MIN(u->hdr_cap * 2, max_hdr_cap);
                char *tmp = realloc(u->hdr_buf, new_cap);
                if (!tmp) {
                    cache_set_error(u->entry, 500, "Out of memory");
                    up_conn_destroy(w, u);
                    return;
                }
                u->hdr_buf = tmp;
                u->hdr_cap = new_cap;
            }

            size_t prev_len = u->hdr_len;
            ssize_t n = recv(u->fd, u->hdr_buf + u->hdr_len, u->hdr_cap - u->hdr_len - 1, 0);
            if (n > 0) {
                u->hdr_len += (size_t)n;
                u->hdr_buf[u->hdr_len] = '\0';
                u->last_activity_ms = now;

                // Обрабатываем все полные блоки заголовков в буфере.
                // 1xx (100 Continue, 103 Early Hints и т.п.) — пропускаем и
                // пытаемся разобрать следующий; финальный (pr == 0) — принимаем.
                int headers_done = 0;
                size_t scan_from = (prev_len >= 3) ? (prev_len - 3) : 0;
                while (!headers_done) {
                    char *hdr_end = memmem(u->hdr_buf + scan_from,
                                           u->hdr_len - scan_from,
                                           "\r\n\r\n", 4);
                    if (!hdr_end) {
                        break; // неполные заголовки — ждём ещё данных
                    }
                    size_t pure_hdr_len = (size_t)(hdr_end - u->hdr_buf) + 4;
                    parsed_response_t presp;
                    int pr = parse_upstream_response(u->hdr_buf, pure_hdr_len, &presp);
                    if (pr < 0) {
                        log_msg(LOG_ERROR, "Invalid HTTP response from upstream (fd=%d, url=%s)",
                                u->fd, u->entry->url);
                        cache_set_error(u->entry, 502, "Invalid HTTP response from upstream");
                        up_conn_destroy(w, u);
                        return;
                    }
                    if (pr == 1) {
                        log_msg(LOG_DEBUG,
                                "Skipping intermediate 1xx response (status=%d, fd=%d, url=%s)",
                                presp.status, u->fd, u->entry->url);
                        size_t rem = u->hdr_len - pure_hdr_len;
                        if (rem > 0) {
                            memmove(u->hdr_buf, u->hdr_buf + pure_hdr_len, rem);
                        }
                        u->hdr_len = rem;
                        u->hdr_buf[u->hdr_len] = '\0';
                        scan_from = 0; // буфер сдвинут — следующий блок ищем с начала
                        continue; // возможно, в буфере уже есть следующий блок
                    }

                    // Финальный ответ (pr == 0)
                    cache_set_headers(u->entry, &presp);

                    size_t extra = u->hdr_len - pure_hdr_len;
                    if (extra > 0 && strcmp(u->entry->method, "HEAD") != 0) {
                        if (presp.has_content_length && extra > presp.content_length) {
                            extra = presp.content_length;
                        }
                        if (cache_append_data(u->entry,
                                              (const uint8_t *)(u->hdr_buf + pure_hdr_len),
                                              extra) < 0) {
                            cache_set_error(u->entry, 500, "Out of memory");
                            up_conn_destroy(w, u);
                            return;
                        }
                    }

                    free(u->hdr_buf);
                    u->hdr_buf = NULL;

                    if (strcmp(u->entry->method, "HEAD") == 0 ||
                        (presp.has_content_length && extra >= presp.content_length)) {
                        cache_mark_complete(u->entry);
                        up_conn_destroy(w, u);
                        return;
                    }
                    u->state = UP_READ_BODY;
                    headers_done = 1;
                }

                if (headers_done) {
                    break; // выходим из recv-цикла и переходим к чтению тела
                }
                // иначе — продолжаем recv (нужно ещё данных для заголовков)
            } else if (n == 0) {
                log_msg(LOG_ERROR, "Upstream closed connection before headers (fd=%d, url=%s)",
                        u->fd, u->entry->url);
                cache_set_error(u->entry, 502, "Upstream closed connection prematurely");
                up_conn_destroy(w, u);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                if (errno == EINTR) {
                    continue;
                }
                log_msg(LOG_ERROR, "Upstream header read error (fd=%d, url=%s): %s",
                        u->fd, u->entry->url, strerror(errno));
                cache_set_error(u->entry, 502, "Upstream read error");
                up_conn_destroy(w, u);
                return;
            }
        }
    }

    if (u->state == UP_READ_BODY) {
        if (cache_should_pause_upstream(u->entry)) {
            u->paused = 1;
            return;
        }
        uint8_t buf[CACHE_CHUNK_SIZE];
        for (;;) {
            if (cache_should_pause_upstream(u->entry)) {
                u->paused = 1;
                return;
            }
            size_t want = sizeof(buf);
            if (u->entry->has_content_length) {
                size_t rem = (u->entry->expected_length > u->entry->total_bytes)
                                 ? (u->entry->expected_length - u->entry->total_bytes)
                                 : 0;
                if (rem == 0) {
                    cache_mark_complete(u->entry);
                    up_conn_destroy(w, u);
                    return;
                }
                want = MIN(want, rem);
            }

            ssize_t n = recv(u->fd, buf, want, 0);
            if (n > 0) {
                u->last_activity_ms = now;
                if (cache_append_data(u->entry, buf, (size_t)n) < 0) {
                    log_msg(LOG_ERROR, "Out of memory buffering body (fd=%d, url=%s)",
                            u->fd, u->entry->url);
                    cache_set_error(u->entry, 500, "Out of memory");
                    up_conn_destroy(w, u);
                    return;
                }
                if (u->entry->has_content_length &&
                    u->entry->total_bytes >= u->entry->expected_length) {
                    cache_mark_complete(u->entry);
                    up_conn_destroy(w, u);
                    return;
                }
            } else if (n == 0) {
                if (u->entry->has_content_length &&
                    u->entry->total_bytes < u->entry->expected_length) {
                    log_msg(LOG_ERROR, "Upstream truncated body (%zu/%zu, fd=%d, url=%s)",
                            u->entry->total_bytes, u->entry->expected_length,
                            u->fd, u->entry->url);
                    cache_set_error(u->entry, 502, "Upstream closed connection prematurely");
                } else {
                    cache_mark_complete(u->entry);
                }
                up_conn_destroy(w, u);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                if (errno == EINTR) {
                    continue;
                }
                log_msg(LOG_ERROR, "Upstream body read error (fd=%d, url=%s): %s",
                        u->fd, u->entry->url, strerror(errno));
                cache_set_error(u->entry, 502, "Upstream read error");
                up_conn_destroy(w, u);
                return;
            }
        }
    }

    if (revents & POLLERR) {
        log_msg(LOG_ERROR, "Upstream socket POLLERR (fd=%d, url=%s)", u->fd, u->entry->url);
        cache_set_error(u->entry, 502, "Upstream socket error");
        up_conn_destroy(w, u);
    }
}

static void drain_pipe(int fd) {
    char tmp[64];
    while (read(fd, tmp, sizeof(tmp)) > 0) {
    }
}

static void *upstream_worker_fn(void *arg) {
    upstream_worker_t *w = (upstream_worker_t *)arg;
    struct pollfd *pfds = NULL;
    upstream_conn_t **ptrs = NULL;
    size_t pcap = 0;

    while (!atomic_load(&g_shutdown)) {
        for (;;) {
            pthread_mutex_lock(&w->q_mutex);
            up_job_t *job = w->q_head;
            if (job) {
                w->q_head = job->next;
                if (!w->q_head) {
                    w->q_tail = NULL;
                }
            }
            pthread_mutex_unlock(&w->q_mutex);

            if (!job) {
                break;
            }
            cache_entry_t *e = job->entry;
            free(job);
            start_upstream_job(w, e);
        }

        if (atomic_load(&g_shutdown)) {
            break;
        }

        int64_t now = now_monotonic_ms();
        size_t need = (size_t)w->conn_count + 1;
        if (need > pcap) {
            size_t new_cap = need < 32 ? 32 : need * 2;
            struct pollfd *np = realloc(pfds, new_cap * sizeof(*pfds));
            upstream_conn_t **nc = realloc(ptrs, new_cap * sizeof(*ptrs));
            if (!np || !nc) {
                if (np) pfds = np;
                if (nc) ptrs = nc;
                break;
            }
            pfds = np;
            ptrs = nc;
            pcap = new_cap;
        }

        pfds[0].fd = w->wake_pipe[0];
        pfds[0].events = POLLIN;
        pfds[0].revents = 0;
        ptrs[0] = NULL;
        nfds_t nfds = 1;
        int timeout_ms = -1;

        upstream_conn_t *u = w->conns;
        while (u) {
            upstream_conn_t *next = u->next;

            if (cache_should_abort_upstream(u->entry)) {
                log_msg(LOG_DEBUG, "Aborting uncached upstream without readers (fd=%d, url=%s)",
                        u->fd, u->entry->url);
                up_conn_destroy(w, u);
                u = next;
                continue;
            }

            if (u->state == UP_RESOLVING) {
                int done = 0;
                int ge = 0;
                struct addrinfo *addr = NULL;
                char err_msg[256] = {0};

                pthread_mutex_lock(&u->dns_req->mutex);
                if (u->dns_req->done) {
                    done = 1;
                    ge = u->dns_req->error_code;
                    addr = u->dns_req->addr;
                    u->dns_req->addr = NULL;
                    if (ge != 0) {
                        memcpy(err_msg, u->dns_req->error_msg, sizeof(err_msg));
                        err_msg[sizeof(err_msg) - 1] = '\0';
                    }
                }
                pthread_mutex_unlock(&u->dns_req->mutex);

                if (done) {
                    dns_request_destroy(u->dns_req);
                    u->dns_req = NULL;
                    if (ge != 0) {
                        log_msg(LOG_ERROR, "DNS resolution failed (fd=-, url=%s): %s",
                                u->entry->url, err_msg);
                        cache_set_error(u->entry, 502, "Failed to resolve upstream hostname");
                        up_conn_destroy(w, u);
                        u = next;
                        continue;
                    }
                    if (start_upstream_connect(u, addr) < 0) {
                        up_conn_destroy(w, u);
                        u = next;
                        continue;
                    }
                    now = now_monotonic_ms();
                    // u->state стал UP_CONNECTING или UP_SEND_REQ — попадает в poll() ниже
                } else {
                    int64_t elapsed = now - u->last_activity_ms;
                    if (elapsed >= UPSTREAM_TIMEOUT_MS) {
                        log_msg(LOG_ERROR, "DNS timeout after 10s (fd=-, url=%s)", u->entry->url);
                        cache_set_error(u->entry, 504, "DNS resolution timed out");
                        up_conn_destroy(w, u);
                        u = next;
                        continue;
                    }
                    int rem = (int)(UPSTREAM_TIMEOUT_MS - elapsed);
                    if (rem < 1) rem = 1;
                    if (timeout_ms < 0 || rem < timeout_ms) {
                        timeout_ms = rem;
                    }
                    u = next;
                    continue;
                }
            }

            if (u->state == UP_READ_BODY) {
                int should_pause = cache_should_pause_upstream(u->entry);
                if (should_pause) {
                    u->paused = 1;
                    u = next;
                    continue;
                } else if (u->paused) {
                    u->paused = 0;
                    u->last_activity_ms = now;
                }
            }

            int64_t elapsed = now - u->last_activity_ms;
            if (elapsed >= UPSTREAM_TIMEOUT_MS) {
                log_msg(LOG_ERROR, "Upstream timeout after 10s (fd=%d, url=%s)",
                        u->fd, u->entry->url);
                cache_set_error(u->entry, 504, "Upstream server timed out");
                up_conn_destroy(w, u);
                u = next;
                continue;
            }

            int rem = (int)(UPSTREAM_TIMEOUT_MS - elapsed);
            if (timeout_ms < 0 || rem < timeout_ms) {
                timeout_ms = rem;
            }

            pfds[nfds].fd = u->fd;
            pfds[nfds].events = (u->state == UP_CONNECTING || u->state == UP_SEND_REQ)
                                    ? POLLOUT
                                    : POLLIN;
            pfds[nfds].revents = 0;
            ptrs[nfds] = u;
            nfds++;

            u = next;
        }

        int rc = poll(pfds, nfds, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_ERROR, "Upstream worker %d poll() error: %s", w->id, strerror(errno));
            break;
        }

        if (pfds[0].revents & POLLIN) {
            drain_pipe(w->wake_pipe[0]);
        }

        for (nfds_t i = 1; i < nfds; i++) {
            if (pfds[i].revents != 0) {
                handle_upstream_io(w, ptrs[i], pfds[i].revents);
            }
        }
    }

    while (w->conns) {
        upstream_conn_t *u = w->conns;
        cache_set_error(u->entry, 503, "Proxy shutting down");
        up_conn_destroy(w, u);
    }

    pthread_mutex_lock(&w->q_mutex);
    while (w->q_head) {
        up_job_t *job = w->q_head;
        w->q_head = job->next;
        cache_set_error(job->entry, 503, "Proxy shutting down");
        cache_fetch_finish(job->entry);
        free(job);
    }
    w->q_tail = NULL;
    pthread_mutex_unlock(&w->q_mutex);

    free(pfds);
    free(ptrs);
    return NULL;
}

int upstream_pool_init(int num_workers) {
    g_up_num_workers = num_workers > 0 ? num_workers : 4;
    g_up_workers = calloc((size_t)g_up_num_workers, sizeof(upstream_worker_t));
    if (!g_up_workers) {
        return -1;
    }

    for (int i = 0; i < g_up_num_workers; i++) {
        g_up_workers[i].id = i;
        pthread_mutex_init(&g_up_workers[i].q_mutex, NULL);
        if (pipe(g_up_workers[i].wake_pipe) < 0) {
            return -1;
        }
        set_nonblocking(g_up_workers[i].wake_pipe[0]);
        set_nonblocking(g_up_workers[i].wake_pipe[1]);
        if (pthread_create(&g_up_workers[i].thread, NULL,
                           upstream_worker_fn, &g_up_workers[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

int upstream_pool_submit(cache_entry_t *e) {
    up_job_t *job = malloc(sizeof(*job));
    if (!job) {
        return -1;
    }
    job->entry = e;
    job->next = NULL;

    unsigned int idx = atomic_fetch_add(&g_up_rr, 1) % (unsigned int)g_up_num_workers;
    upstream_worker_t *w = &g_up_workers[idx];

    pthread_mutex_lock(&w->q_mutex);
    if (w->q_tail) {
        w->q_tail->next = job;
    } else {
        w->q_head = job;
    }
    w->q_tail = job;
    pthread_mutex_unlock(&w->q_mutex);

    upstream_pool_wake_worker((int)idx);
    return 0;
}

void upstream_pool_wake_worker(int worker_id) {
    if (!g_up_workers || worker_id < 0 || worker_id >= g_up_num_workers) {
        return;
    }
    char c = 1;
    ssize_t r = write(g_up_workers[worker_id].wake_pipe[1], &c, 1);
    (void)r;
}

void upstream_pool_initiate_shutdown(void) {
    for (int i = 0; i < g_up_num_workers; i++) {
        upstream_pool_wake_worker(i);
    }
}

void upstream_pool_join(void) {
    for (int i = 0; i < g_up_num_workers; i++) {
        pthread_join(g_up_workers[i].thread, NULL);
    }
}

void upstream_pool_destroy(void) {
    // Даём завершиться in-flight DNS-резолвам, чтобы не терять память.
    wait_dns_idle(3000);

    if (!g_up_workers) {
        return;
    }
    for (int i = 0; i < g_up_num_workers; i++) {
        close(g_up_workers[i].wake_pipe[0]);
        close(g_up_workers[i].wake_pipe[1]);
        pthread_mutex_destroy(&g_up_workers[i].q_mutex);
    }
    free(g_up_workers);
    g_up_workers = NULL;
    g_up_num_workers = 0;
}

