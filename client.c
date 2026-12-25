//w client.c — пул клиентских потоков с ограниченной очередью и мультиплексированием poll()

#include "proxy.h"
#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

typedef enum {
    CS_READ_REQ_HDR = 0,
    CS_READ_REQ_BODY,
    CS_WAIT_HEADERS,
    CS_SEND_RESP_HDR,
    CS_STREAM_BODY,
    CS_SEND_ERROR
} client_state_t;

typedef struct client_session {
    int fd;
    client_state_t state;
    int64_t last_activity_ms;

    // Буфер чтения заголовков запроса (макс. 16 КБ)
    char req_buf[MAX_REQ_HEADER_SIZE + 1];
    size_t req_len;

    parsed_request_t parsed;
    uint8_t *req_body;
    size_t req_body_len;
    size_t req_body_read;

    // Кэш и стриминг ответа
    cache_entry_t *entry;
    cache_reader_t reader;

    char *resp_hdr;
    size_t resp_hdr_len;
    size_t resp_hdr_sent;

    uint8_t send_buf[CACHE_CHUNK_SIZE];
    size_t send_len;
    size_t send_pos;

    struct client_session *prev;
    struct client_session *next;
} client_session_t;

typedef struct {
    int id;
    pthread_t thread;
    int wake_pipe[2];
    client_session_t *sessions;
    int session_count;
} client_worker_t;

// Общая ограниченная очередь ожидающих клиентских соединений (backlog)
static pthread_mutex_t g_pending_mutex = PTHREAD_MUTEX_INITIALIZER;
static int g_pending_fds[PENDING_QUEUE_MAX];
static int g_pending_head = 0;
static int g_pending_tail = 0;
static int g_pending_count = 0;

static client_worker_t *g_workers = NULL;
static int g_num_workers = 0;
static _Atomic unsigned int g_client_rr = 0;

static void session_destroy(client_worker_t *w, client_session_t *s) {
    if (s->prev) {
        s->prev->next = s->next;
    } else if (w->sessions == s) {
        w->sessions = s->next;
    }
    if (s->next) {
        s->next->prev = s->prev;
    }
    w->session_count--;

    if (s->entry) {
        cache_release(s->entry, &s->reader);
        s->entry = NULL;
    }
    free(s->req_body);
    free(s->resp_hdr);
    if (s->fd >= 0) {
        close(s->fd);
    }
    free(s);
}

static int session_wants_pollout(const client_session_t *s) {
    return s->state == CS_SEND_RESP_HDR ||
           s->state == CS_SEND_ERROR ||
           (s->state == CS_STREAM_BODY && s->send_pos < s->send_len);
}

static void session_fail(client_session_t *s, int code, const char *detail) {
    log_msg(code >= 500 ? LOG_ERROR : LOG_WARN,
            "Client error %d (fd=%d, url=%s): %s",
            code, s->fd,
            s->parsed.canonical_url[0] ? s->parsed.canonical_url : "<unparsed>",
            detail ? detail : "");

    if (s->entry) {
        cache_release(s->entry, &s->reader);
        s->entry = NULL;
    }
    int n = make_error_response(code, detail, (char *)s->send_buf, sizeof(s->send_buf));
    if (n <= 0) {
        s->send_len = 0;
        s->send_pos = 0;
    } else {
        s->send_len = (size_t)n;
        s->send_pos = 0;
    }
    s->state = CS_SEND_ERROR;
    s->last_activity_ms = now_monotonic_ms();
}

static int flush_send_buf(client_session_t *s) {
    while (s->send_pos < s->send_len) {
        ssize_t n = send(s->fd, s->send_buf + s->send_pos,
                         s->send_len - s->send_pos, MSG_NOSIGNAL);
        if (n > 0) {
            s->send_pos += (size_t)n;
            s->last_activity_ms = now_monotonic_ms();
        } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            return 0; // ждём POLLOUT
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1; // клиент разорвал соединение
        }
    }
    s->send_len = 0;
    s->send_pos = 0;
    return 1; // всё отправлено
}

static void advance_from_cache(client_worker_t *w, client_session_t *s) {
    if (s->state == CS_WAIT_HEADERS) {
        int ready = 0;
        int err_code = 0;
        char err_detail[256] = {0};
        char *hdr_copy = NULL;
        size_t hdr_len = 0;

        if (cache_check_headers(s->entry, &ready, &err_code, err_detail, sizeof(err_detail),
                                &hdr_copy, &hdr_len) < 0) {
            session_fail(s, err_code, err_detail);
            if (flush_send_buf(s) != 0) {
                session_destroy(w, s);
            }
            return;
        }
        if (!ready) {
            return;
        }

        s->resp_hdr = hdr_copy;
        s->resp_hdr_len = hdr_len;
        s->resp_hdr_sent = 0;
        s->state = CS_SEND_RESP_HDR;
        s->last_activity_ms = now_monotonic_ms();
    }

    if (s->state == CS_SEND_RESP_HDR) {
        while (s->resp_hdr_sent < s->resp_hdr_len) {
            ssize_t n = send(s->fd, s->resp_hdr + s->resp_hdr_sent,
                             s->resp_hdr_len - s->resp_hdr_sent, MSG_NOSIGNAL);
            if (n > 0) {
                s->resp_hdr_sent += (size_t)n;
                s->last_activity_ms = now_monotonic_ms();
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                log_msg(LOG_DEBUG, "Client disconnected during response headers (fd=%d, url=%s)",
                        s->fd, s->parsed.canonical_url);
                session_destroy(w, s);
                return;
            }
        }
        free(s->resp_hdr);
        s->resp_hdr = NULL;
        s->state = CS_STREAM_BODY;
    }

    if (s->state == CS_STREAM_BODY) {
        for (;;) {
            if (s->send_pos < s->send_len) {
                int fl = flush_send_buf(s);
                if (fl < 0) {
                    log_msg(LOG_DEBUG, "Client disconnected during body stream (fd=%d, url=%s)",
                            s->fd, s->parsed.canonical_url);
                    session_destroy(w, s);
                    return;
                }
                if (fl == 0) {
                    return; // ждём POLLOUT
                }
            }

            int eof = 0;
            int err = 0;
            size_t got = cache_read_data(s->entry, &s->reader,
                                         s->send_buf, sizeof(s->send_buf), &eof, &err);
            if (got > 0) {
                s->send_len = got;
                s->send_pos = 0;
                s->last_activity_ms = now_monotonic_ms();
                continue;
            }
            if (eof || err) {
                session_destroy(w, s);
                return;
            }
            return; // ждём новых данных от upstream (через wake_pipe)
        }
    }
}

static void start_cache_or_fetch(client_worker_t *w, client_session_t *s) {
    if (strcmp(s->parsed.method, "GET") == 0) {
        int created = 0;
        s->entry = cache_get_or_create_get(&s->parsed, &s->reader, w->id, &created);
        if (!s->entry) {
            session_fail(s, 500, "Failed to allocate cache entry");
            if (flush_send_buf(s) != 0) {
                session_destroy(w, s);
            }
            return;
        }
        log_msg(LOG_LOG, "GET %s (fd=%d) -> %s",
                s->parsed.canonical_url, s->fd, created ? "CACHE MISS" : "CACHE HIT");

        if (created) {
            if (upstream_pool_submit(s->entry) < 0) {
                cache_set_error(s->entry, 500, "Failed to schedule upstream fetch");
                cache_fetch_finish(s->entry);
            }
        }
    } else {
        uint8_t *body_transfer = s->req_body;
        s->req_body = NULL; // владение передаётся в cache_entry
        s->entry = cache_create_passthrough(&s->parsed, body_transfer, s->req_body_len,
                                            &s->reader, w->id);
        if (!s->entry) {
            free(body_transfer);
            session_fail(s, 500, "Failed to allocate passthrough entry");
            if (flush_send_buf(s) != 0) {
                session_destroy(w, s);
            }
            return;
        }
        log_msg(LOG_LOG, "%s %s (fd=%d) -> PASSTHROUGH",
                s->parsed.method, s->parsed.canonical_url, s->fd);

        if (upstream_pool_submit(s->entry) < 0) {
            cache_set_error(s->entry, 500, "Failed to schedule upstream request");
            cache_fetch_finish(s->entry);
        }
    }

    s->state = CS_WAIT_HEADERS;
    advance_from_cache(w, s);
}

static void handle_client_io(client_worker_t *w, client_session_t *s, short revents) {
    if (s->state == CS_SEND_ERROR) {
        if (flush_send_buf(s) != 0) {
            session_destroy(w, s);
        }
        return;
    }

    if (s->state == CS_SEND_RESP_HDR || s->state == CS_STREAM_BODY) {
        advance_from_cache(w, s);
        return;
    }

    if (s->state == CS_READ_REQ_HDR) {
        for (;;) {
            size_t space = MAX_REQ_HEADER_SIZE - s->req_len;
            if (space == 0) {
                session_fail(s, 400, "Request headers exceed 16 KB limit");
                if (flush_send_buf(s) != 0) {
                    session_destroy(w, s);
                }
                return;
            }
            size_t prev_len = s->req_len;
            ssize_t n = recv(s->fd, s->req_buf + s->req_len, space, 0);
            if (n > 0) {
                s->req_len += (size_t)n;
                s->req_buf[s->req_len] = '\0';
                s->last_activity_ms = now_monotonic_ms();

                size_t scan_from = (prev_len >= 3) ? (prev_len - 3) : 0;
                char *hdr_end = memmem(s->req_buf + scan_from,
                                       s->req_len - scan_from,
                                       "\r\n\r\n", 4);

                if (hdr_end) {
                    size_t pure_hdr_len = (size_t)(hdr_end - s->req_buf) + 4;
                    int err_code = 400;
                    if (parse_http_request(s->req_buf, pure_hdr_len, &s->parsed, &err_code) < 0) {
                        session_fail(s, err_code,
                                     err_code == 501 ? "HTTP method not implemented"
                                                     : "Malformed HTTP request");
                        if (flush_send_buf(s) != 0) {
                            session_destroy(w, s);
                        }
                        return;
                    }

                    size_t extra = s->req_len - pure_hdr_len;
                    if (s->parsed.has_content_length && s->parsed.content_length > 0 &&
                        strcmp(s->parsed.method, "GET") != 0 &&
                        strcmp(s->parsed.method, "HEAD") != 0) {
                        s->req_body_len = s->parsed.content_length;
                        s->req_body = malloc(s->req_body_len);
                        if (!s->req_body) {
                            session_fail(s, 500, "Out of memory allocating request body");
                            if (flush_send_buf(s) != 0) {
                                session_destroy(w, s);
                            }
                            return;
                        }
                        size_t copy = MIN(extra, s->req_body_len);
                        if (copy > 0) {
                            memcpy(s->req_body, s->req_buf + pure_hdr_len, copy);
                            s->req_body_read = copy;
                        }
                        if (s->req_body_read >= s->req_body_len) {
                            start_cache_or_fetch(w, s);
                            return;
                        }
                        s->state = CS_READ_REQ_BODY;
                        break;
                    } else {
                        start_cache_or_fetch(w, s);
                        return;
                    }
                }
            } else if (n == 0) {
                session_destroy(w, s);
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                if (errno == EINTR) {
                    continue;
                }
                session_destroy(w, s);
                return;
            }
        }
    }

    if (s->state == CS_READ_REQ_BODY) {
        while (s->req_body_read < s->req_body_len) {
            ssize_t n = recv(s->fd, s->req_body + s->req_body_read,
                             s->req_body_len - s->req_body_read, 0);
            if (n > 0) {
                s->req_body_read += (size_t)n;
                s->last_activity_ms = now_monotonic_ms();
            } else if (n == 0) {
                session_fail(s, 400, "Incomplete request body");
                if (flush_send_buf(s) != 0) {
                    session_destroy(w, s);
                }
                return;
            } else {
                if (errno == EAGAIN || errno == EWOULDBLOCK) {
                    return;
                }
                if (errno == EINTR) {
                    continue;
                }
                session_destroy(w, s);
                return;
            }
        }
        start_cache_or_fetch(w, s);
        return;
    }

    if (revents & POLLERR) {
        session_destroy(w, s);
    }
}

static int dequeue_pending_fd(void) {
    int fd = -1;
    pthread_mutex_lock(&g_pending_mutex);
    if (g_pending_count > 0) {
        fd = g_pending_fds[g_pending_head];
        g_pending_head = (g_pending_head + 1) % PENDING_QUEUE_MAX;
        g_pending_count--;
    }
    pthread_mutex_unlock(&g_pending_mutex);
    return fd;
}

static void accept_pending_sessions(client_worker_t *w) {
    // Берём по одной-несколько задач, чтобы нагрузка равномерно распределялась по пулу
    int batch = 64;
    while (batch-- > 0) {
        int cfd = dequeue_pending_fd();
        if (cfd < 0) {
            break;
        }
        if (set_nonblocking(cfd) < 0) {
            log_msg(LOG_ERROR, "Failed to set client fd=%d non-blocking", cfd);
            send_error_immediate(cfd, 500, "Internal socket configuration error");
            close(cfd);
            continue;
        }
        client_session_t *s = calloc(1, sizeof(*s));
        if (!s) {
            log_msg(LOG_ERROR, "Out of memory allocating client session (fd=%d)", cfd);
            send_error_immediate(cfd, 500, "Out of memory");
            close(cfd);
            continue;
        }
        s->fd = cfd;
        s->state = CS_READ_REQ_HDR;
        s->last_activity_ms = now_monotonic_ms();
        s->next = w->sessions;
        if (w->sessions) {
            w->sessions->prev = s;
        }
        w->sessions = s;
        w->session_count++;
    }

    // Если в очереди ещё остались соединения — будим следующий воркер
    pthread_mutex_lock(&g_pending_mutex);
    int more = g_pending_count;
    pthread_mutex_unlock(&g_pending_mutex);
    if (more > 0 && g_num_workers > 1) {
        client_pool_wake_worker((w->id + 1) % g_num_workers);
    }
}

static void drain_pipe(int fd) {
    char tmp[64];
    while (read(fd, tmp, sizeof(tmp)) > 0) {
    }
}

static void *client_worker_fn(void *arg) {
    client_worker_t *w = (client_worker_t *)arg;
    struct pollfd *pfds = NULL;
    client_session_t **ptrs = NULL;
    size_t pcap = 0;

    while (!atomic_load(&g_shutdown)) {
        accept_pending_sessions(w);

        // Проверяем все сессии, ожидающие данных из кэша, и таймаут чтения запроса
        int64_t now = now_monotonic_ms();
        client_session_t *s = w->sessions;
        while (s) {
            client_session_t *next = s->next;
            if (s->state == CS_WAIT_HEADERS ||
                (s->state == CS_STREAM_BODY && s->send_pos == s->send_len)) {
                advance_from_cache(w, s);
            } else if ((s->state == CS_READ_REQ_HDR || s->state == CS_READ_REQ_BODY) &&
                       (now - s->last_activity_ms) >= CLIENT_IDLE_TIMEOUT_MS) {
                log_msg(LOG_WARN, "Client request read timeout (fd=%d)", s->fd);
                session_destroy(w, s);
            } else if (session_wants_pollout(s) &&
                       (now - s->last_activity_ms) >= CLIENT_IDLE_TIMEOUT_MS) {
                log_msg(LOG_WARN, "Client response write timeout (fd=%d, url=%s)",
                        s->fd,
                        s->parsed.canonical_url[0] ? s->parsed.canonical_url : "<unparsed>");
                session_destroy(w, s);
            }
            s = next;
        }

        if (atomic_load(&g_shutdown)) {
            break;
        }

        size_t need = (size_t)w->session_count + 1;
        if (need > pcap) {
            size_t new_cap = need < 32 ? 32 : need * 2;
            struct pollfd *np = realloc(pfds, new_cap * sizeof(*pfds));
            client_session_t **nc = realloc(ptrs, new_cap * sizeof(*ptrs));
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

        now = now_monotonic_ms();
        for (s = w->sessions; s; s = s->next) {
            short ev = 0;
            if (s->state == CS_READ_REQ_HDR || s->state == CS_READ_REQ_BODY) {
                ev = POLLIN;
            } else if (session_wants_pollout(s)) {
                ev = POLLOUT;
            }
            if (ev != 0) {
                int64_t rem64 = (int64_t)CLIENT_IDLE_TIMEOUT_MS - (now - s->last_activity_ms);
                if (rem64 < 1) rem64 = 1;
                if (rem64 > CLIENT_IDLE_TIMEOUT_MS) rem64 = CLIENT_IDLE_TIMEOUT_MS;
                int rem = (int)rem64;
                if (timeout_ms < 0 || rem < timeout_ms) {
                    timeout_ms = rem;
                }
                pfds[nfds].fd = s->fd;
                pfds[nfds].events = ev;
                pfds[nfds].revents = 0;
                ptrs[nfds] = s;
                nfds++;
            }
        }

        int rc = poll(pfds, nfds, timeout_ms);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_ERROR, "Client worker %d poll() error: %s", w->id, strerror(errno));
            break;
        }

        if (pfds[0].revents & POLLIN) {
            drain_pipe(w->wake_pipe[0]);
        }

        for (nfds_t i = 1; i < nfds; i++) {
            if (pfds[i].revents != 0) {
                handle_client_io(w, ptrs[i], pfds[i].revents);
            }
        }
    }

    // Graceful shutdown: закрываем все активные клиентские сессии
    while (w->sessions) {
        session_destroy(w, w->sessions);
    }

    free(pfds);
    free(ptrs);
    return NULL;
}

int client_pool_init(int num_workers) {
    g_num_workers = num_workers > 0 ? num_workers : DEFAULT_CLIENT_THREADS;
    g_workers = calloc((size_t)g_num_workers, sizeof(client_worker_t));
    if (!g_workers) {
        return -1;
    }

    for (int i = 0; i < g_num_workers; i++) {
        g_workers[i].id = i;
        if (pipe(g_workers[i].wake_pipe) < 0) {
            return -1;
        }
        set_nonblocking(g_workers[i].wake_pipe[0]);
        set_nonblocking(g_workers[i].wake_pipe[1]);
        if (pthread_create(&g_workers[i].thread, NULL, client_worker_fn, &g_workers[i]) != 0) {
            return -1;
        }
    }
    return 0;
}

int client_pool_submit(int cfd) {
    pthread_mutex_lock(&g_pending_mutex);
    if (g_pending_count >= PENDING_QUEUE_MAX) {
        pthread_mutex_unlock(&g_pending_mutex);
        return -1; // переполнение очереди -> 503
    }
    g_pending_fds[g_pending_tail] = cfd;
    g_pending_tail = (g_pending_tail + 1) % PENDING_QUEUE_MAX;
    g_pending_count++;
    pthread_mutex_unlock(&g_pending_mutex);

    unsigned int idx = atomic_fetch_add(&g_client_rr, 1) % (unsigned int)g_num_workers;
    client_pool_wake_worker((int)idx);
    return 0;
}

void client_pool_wake_worker(int worker_id) {
    if (!g_workers || worker_id < 0 || worker_id >= g_num_workers) {
        return;
    }
    char c = 1;
    ssize_t r = write(g_workers[worker_id].wake_pipe[1], &c, 1);
    (void)r;
}

void client_pool_initiate_shutdown(void) {
    // Закрываем сокеты, ещё не разобранные из pending-очереди
    pthread_mutex_lock(&g_pending_mutex);
    while (g_pending_count > 0) {
        int fd = g_pending_fds[g_pending_head];
        g_pending_head = (g_pending_head + 1) % PENDING_QUEUE_MAX;
        g_pending_count--;
        close(fd);
    }
    pthread_mutex_unlock(&g_pending_mutex);

    for (int i = 0; i < g_num_workers; i++) {
        client_pool_wake_worker(i);
    }
}

void client_pool_join(void) {
    for (int i = 0; i < g_num_workers; i++) {
        pthread_join(g_workers[i].thread, NULL);
    }
}

void client_pool_destroy(void) {
    if (!g_workers) {
        return;
    }
    for (int i = 0; i < g_num_workers; i++) {
        close(g_workers[i].wake_pipe[0]);
        close(g_workers[i].wake_pipe[1]);
    }
    free(g_workers);
    g_workers = NULL;
    g_num_workers = 0;
    pthread_mutex_destroy(&g_pending_mutex);
}
