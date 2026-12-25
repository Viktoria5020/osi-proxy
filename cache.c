// cache.c — кэш в RAM (чанки по 64 КБ), хэш-таблица, LRU, TTL, стриминг, учёт метаданных/заголовков и фоновый GC

#include "proxy.h"
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WAKE_STACK_CAP 64

static pthread_mutex_t g_cache_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_gc_cond;
static int g_gc_cond_inited = 0;
static pthread_t g_gc_thread;
static int g_gc_started = 0;

static cache_entry_t *g_hash[HASH_SIZE];
static cache_entry_t *g_lru_head = NULL;
static cache_entry_t *g_lru_tail = NULL;

static size_t g_cache_used = 0;
static size_t g_cache_current_limit = 0;
static int g_gc_needed = 0;
static int g_gc_stop = 0;

static void lru_remove_locked(cache_entry_t *e) {
    if (e->lru_prev) {
        e->lru_prev->lru_next = e->lru_next;
    } else if (g_lru_head == e) {
        g_lru_head = e->lru_next;
    }
    if (e->lru_next) {
        e->lru_next->lru_prev = e->lru_prev;
    } else if (g_lru_tail == e) {
        g_lru_tail = e->lru_prev;
    }
    e->lru_prev = NULL;
    e->lru_next = NULL;
}

static void lru_add_head_locked(cache_entry_t *e) {
    e->lru_prev = NULL;
    e->lru_next = g_lru_head;
    if (g_lru_head) {
        g_lru_head->lru_prev = e;
    }
    g_lru_head = e;
    if (!g_lru_tail) {
        g_lru_tail = e;
    }
}

static void lru_touch_locked(cache_entry_t *e) {
    if (!e->in_cache || e == g_lru_head) {
        return;
    }
    lru_remove_locked(e);
    lru_add_head_locked(e);
}

static void hash_remove_locked(cache_entry_t *e) {
    unsigned int h = hash_url(e->url);
    cache_entry_t **pp = &g_hash[h];
    while (*pp) {
        if (*pp == e) {
            *pp = e->hnext;
            e->hnext = NULL;
            return;
        }
        pp = &(*pp)->hnext;
    }
}

static void detach_from_cache_locked(cache_entry_t *e) {
    if (!e->in_cache) {
        return;
    }
    hash_remove_locked(e);
    lru_remove_locked(e);
    e->in_cache = 0;
    if (e->accounted > 0) {
        g_cache_used = (g_cache_used >= e->accounted) ? (g_cache_used - e->accounted) : 0;
        e->accounted = 0;
    }
}

static void wake_gc_if_over_limit_locked(void) {
    if (g_gc_started && g_cache_used > g_cache_current_limit) {
        g_gc_needed = 1;
        pthread_cond_signal(&g_gc_cond);
    }
}

static size_t entry_meta_bytes(const cache_entry_t *e) {
    size_t sz = sizeof(*e);
    if (e->url) sz += strlen(e->url) + 1;
    if (e->host) sz += strlen(e->host) + 1;
    if (e->port) sz += strlen(e->port) + 1;
    if (e->path) sz += strlen(e->path) + 1;
    if (e->req_content_type) sz += strlen(e->req_content_type) + 1;
    if (e->worker_subs && g_config.max_client_threads > 0) {
        sz += (size_t)g_config.max_client_threads * sizeof(int);
    }
    return sz;
}

static void entry_free(cache_entry_t *e) {
    if (!e) {
        return;
    }
    cache_chunk_t *c = e->chunks_head;
    while (c) {
        cache_chunk_t *next = c->next;
        free(c);
        c = next;
    }
    free(e->url);
    free(e->host);
    free(e->port);
    free(e->path);
    free(e->req_content_type);
    free(e->req_body);
    free(e->resp_headers);
    free(e->worker_subs);
    free(e);
}

static size_t min_reader_offset_locked(cache_entry_t *e) {
    if (!e->readers) {
        return e->total_bytes;
    }
    size_t min_off = e->readers->offset;
    for (cache_reader_t *r = e->readers->next; r; r = r->next) {
        if (r->offset < min_off) {
            min_off = r->offset;
        }
    }
    return min_off;
}

// Для некэшируемых записей удаляем уже прочитанные всеми клиентами чанки
static void trim_uncacheable_locked(cache_entry_t *e) {
    if (e->cacheable) {
        return;
    }
    size_t min_off = min_reader_offset_locked(e);
    while (e->chunks_head) {
        cache_chunk_t *c = e->chunks_head;
        if (c->start_offset + c->len <= min_off) {
            e->chunks_head = c->next;
            if (!e->chunks_head) {
                e->chunks_tail = NULL;
            }
            for (cache_reader_t *r = e->readers; r; r = r->next) {
                if (r->cur_chunk == c) {
                    r->cur_chunk = e->chunks_head;
                }
            }
            free(c);
        } else {
            break;
        }
    }
}

static int *prepare_wake_buf(int nworkers, int stack_buf[WAKE_STACK_CAP], int *heap_used) {
    *heap_used = 0;
    if (nworkers <= 0) {
        return NULL;
    }
    if (nworkers <= WAKE_STACK_CAP) {
        memset(stack_buf, 0, (size_t)nworkers * sizeof(int));
        return stack_buf;
    }
    int *heap = calloc((size_t)nworkers, sizeof(int));
    if (heap) {
        *heap_used = 1;
        return heap;
    }
    return NULL;
}

static void collect_workers_to_wake_locked(cache_entry_t *e, int *wake_flags, int nworkers) {
    if (!wake_flags) {
        return;
    }
    for (int i = 0; i < nworkers; i++) {
        wake_flags[i] = (e->worker_subs && e->worker_subs[i] > 0) ? 1 : 0;
    }
}

// При OOM на выделении wake_flags (wake_flags == NULL) будим все воркеры, чтобы ни один клиент не остался бесконечно ждать в poll().
static void notify_workers(const int *wake_flags, int nworkers) {
    for (int i = 0; i < nworkers; i++) {
        if (!wake_flags || wake_flags[i]) {
            client_pool_wake_worker(i);
        }
    }
}

static void attach_reader_locked(cache_entry_t *e, cache_reader_t *r, int worker_id) {
    r->offset = 0;
    r->cur_chunk = e->chunks_head;
    r->worker_id = worker_id;
    r->prev = NULL;
    r->next = e->readers;
    if (e->readers) {
        e->readers->prev = r;
    }
    e->readers = r;
    e->refcount++;
    if (worker_id >= 0 && worker_id < g_config.max_client_threads) {
        e->worker_subs[worker_id]++;
    }
}

static void detach_reader_locked(cache_entry_t *e, cache_reader_t *r) {
    if (r->prev) {
        r->prev->next = r->next;
    } else if (e->readers == r) {
        e->readers = r->next;
    }
    if (r->next) {
        r->next->prev = r->prev;
    }
    r->prev = NULL;
    r->next = NULL;
    r->cur_chunk = NULL;
    e->refcount--;
    if (r->worker_id >= 0 && r->worker_id < g_config.max_client_threads &&
        e->worker_subs[r->worker_id] > 0) {
        e->worker_subs[r->worker_id]--;
    }
}

static cache_entry_t *alloc_entry_base(const parsed_request_t *req) {
    cache_entry_t *e = calloc(1, sizeof(*e));
    if (!e) {
        return NULL;
    }
    e->url = strdup(req->canonical_url);
    e->host = strdup(req->host);
    e->port = strdup(req->port);
    e->path = strdup(req->path);
    e->worker_subs = calloc((size_t)g_config.max_client_threads, sizeof(int));
    if (!e->url || !e->host || !e->port || !e->path || !e->worker_subs) {
        entry_free(e);
        return NULL;
    }
    if (req->content_type[0] != '\0') {
        e->req_content_type = strdup(req->content_type);
        if (!e->req_content_type) {
            entry_free(e);
            return NULL;
        }
    }
    snprintf(e->method, sizeof(e->method), "%s", req->method);
    e->upstream_worker_id = -1;
    e->state = ENTRY_FETCHING;
    return e;
}

// Фоновый поток GC и динамического расширения сегментов кэша
static void *gc_thread_fn(void *arg) {
    (void)arg;
    log_msg(LOG_DEBUG, "Cache GC thread started (initial=%zu, max=%zu, ttl=%ds)",
            g_config.cache_initial_size, g_config.cache_max_size, g_config.cache_ttl);

    pthread_mutex_lock(&g_cache_mutex);

    while (!g_gc_stop) {
        int64_t now_ms = now_monotonic_ms();
        int64_t ttl_ms = (int64_t)g_config.cache_ttl * 1000LL;
        cache_entry_t *to_free_list = NULL;

        // 1. Инвалидация просроченных записей по TTL
        cache_entry_t *cur = g_lru_tail;
        while (cur) {
            cache_entry_t *prev = cur->lru_prev;
            if (cur->state == ENTRY_READY && (now_ms - cur->completed_ms) >= ttl_ms) {
                log_msg(LOG_DEBUG, "GC: TTL expired for %s (refcount=%d)", cur->url, cur->refcount);
                detach_from_cache_locked(cur);
                if (cur->refcount == 0 && cur->fetch_ref == 0) {
                    cur->hnext = to_free_list;
                    to_free_list = cur;
                }
            }
            cur = prev;
        }

        // 2. Динамическое расширение лимита сегментами, если не достигнут cache_max_size
        if (g_cache_used > g_cache_current_limit && g_cache_current_limit < g_config.cache_max_size) {
            size_t step = g_config.cache_initial_size > 0 ? g_config.cache_initial_size : 65536;
            while (g_cache_used > g_cache_current_limit &&
                   g_cache_current_limit < g_config.cache_max_size) {
                if (g_config.cache_max_size - g_cache_current_limit <= step) {
                    g_cache_current_limit = g_config.cache_max_size;
                } else {
                    g_cache_current_limit += step;
                }
            }
            log_msg(LOG_NOTICE, "GC: expanded cache limit to %zu bytes (used=%zu, max=%zu)",
                    g_cache_current_limit, g_cache_used, g_config.cache_max_size);
        }

        // 3. Вытеснение LRU, если объём всё ещё превышает текущий лимит
        if (g_cache_used > g_cache_current_limit) {
            cur = g_lru_tail;
            while (cur && g_cache_used > g_cache_current_limit) {
                cache_entry_t *prev = cur->lru_prev;
                if (cur->refcount == 0 && cur->fetch_ref == 0 && cur->state == ENTRY_READY) {
                    log_msg(LOG_DEBUG, "GC: LRU evicting %s (%zu bytes)", cur->url, cur->accounted);
                    detach_from_cache_locked(cur);
                    cur->hnext = to_free_list;
                    to_free_list = cur;
                }
                cur = prev;
            }
        }

        // Освобождаем память вне мьютекса
        if (to_free_list) {
            pthread_mutex_unlock(&g_cache_mutex);
            while (to_free_list) {
                cache_entry_t *next = to_free_list->hnext;
                to_free_list->hnext = NULL;
                entry_free(to_free_list);
                to_free_list = next;
            }
            pthread_mutex_lock(&g_cache_mutex);
            continue;
        }

        if (g_gc_stop) {
            break;
        }
        if (g_gc_needed) {
            g_gc_needed = 0;
            continue;
        }

        // Вычисляем ближайший дедлайн TTL среди готовых записей
        int64_t next_expire_ms = -1;
        for (cur = g_lru_head; cur; cur = cur->lru_next) {
            if (cur->state == ENTRY_READY) {
                int64_t exp = cur->completed_ms + ttl_ms;
                if (next_expire_ms < 0 || exp < next_expire_ms) {
                    next_expire_ms = exp;
                }
            }
        }

        int wrc = 0;
        if (next_expire_ms < 0) {
            wrc = pthread_cond_wait(&g_gc_cond, &g_cache_mutex);
        } else {
            struct timespec ts;
            ts.tv_sec = (time_t)(next_expire_ms / 1000LL);
            ts.tv_nsec = (long)((next_expire_ms % 1000LL) * 1000000LL);
            wrc = pthread_cond_timedwait(&g_gc_cond, &g_cache_mutex, &ts);
        }
        if (wrc != 0 && wrc != ETIMEDOUT) {
            log_msg(LOG_ERROR, "Cache GC cond wait error: %s", strerror(wrc));
            break;
        }
    }

    pthread_mutex_unlock(&g_cache_mutex);
    log_msg(LOG_DEBUG, "Cache GC thread exiting");
    return NULL;
}

int cache_init(void) {
    g_cache_current_limit = g_config.cache_initial_size;
    if (g_cache_current_limit > g_config.cache_max_size) {
        g_cache_current_limit = g_config.cache_max_size;
    }
    g_cache_used = 0;
    g_gc_needed = 0;
    g_gc_stop = 0;
    g_gc_cond_inited = 0;
    g_gc_started = 0;

    pthread_condattr_t attr;
    int rc = pthread_condattr_init(&attr);
    if (rc != 0) {
        log_msg(LOG_ERROR, "pthread_condattr_init failed: %s", strerror(rc));
        return -1;
    }
    rc = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);
    if (rc != 0) {
        log_msg(LOG_ERROR, "pthread_condattr_setclock failed: %s", strerror(rc));
        pthread_condattr_destroy(&attr);
        return -1;
    }
    rc = pthread_cond_init(&g_gc_cond, &attr);
    pthread_condattr_destroy(&attr);
    if (rc != 0) {
        log_msg(LOG_ERROR, "pthread_cond_init failed: %s", strerror(rc));
        return -1;
    }
    g_gc_cond_inited = 1;

    rc = pthread_create(&g_gc_thread, NULL, gc_thread_fn, NULL);
    if (rc != 0) {
        log_msg(LOG_ERROR, "pthread_create (GC) failed: %s", strerror(rc));
        pthread_cond_destroy(&g_gc_cond);
        g_gc_cond_inited = 0;
        return -1;
    }
    g_gc_started = 1;
    return 0;
}

void cache_stop_gc(void) {
    if (!g_gc_started) {
        return;
    }
    pthread_mutex_lock(&g_cache_mutex);
    g_gc_stop = 1;
    pthread_cond_signal(&g_gc_cond);
    pthread_mutex_unlock(&g_cache_mutex);

    int rc = pthread_join(g_gc_thread, NULL);
    if (rc != 0) {
        log_msg(LOG_ERROR, "pthread_join (GC) failed: %s", strerror(rc));
    }
    g_gc_started = 0;
}

void cache_destroy(void) {
    pthread_mutex_lock(&g_cache_mutex);
    cache_entry_t *e = g_lru_head;
    while (e) {
        cache_entry_t *next = e->lru_next;
        detach_from_cache_locked(e);
        entry_free(e);
        e = next;
    }
    memset(g_hash, 0, sizeof(g_hash));
    g_lru_head = g_lru_tail = NULL;
    g_cache_used = 0;
    g_cache_current_limit = 0;
    pthread_mutex_unlock(&g_cache_mutex);

    if (g_gc_cond_inited) {
        pthread_cond_destroy(&g_gc_cond);
        g_gc_cond_inited = 0;
    }
    pthread_mutex_destroy(&g_cache_mutex);
}

cache_entry_t *cache_get_or_create_get(const parsed_request_t *req, cache_reader_t *reader, int worker_id, int *created_out) {
    *created_out = 0;
    cache_entry_t *expired_to_free = NULL;
    int64_t now_ms = now_monotonic_ms();
    int64_t ttl_ms = (int64_t)g_config.cache_ttl * 1000LL;

    pthread_mutex_lock(&g_cache_mutex);

    unsigned int h = hash_url(req->canonical_url);
    for (cache_entry_t *e = g_hash[h]; e; e = e->hnext) {
        if (e->in_cache && e->state != ENTRY_ERROR && strcmp(e->url, req->canonical_url) == 0) {
            if (e->state == ENTRY_READY && (now_ms - e->completed_ms) >= ttl_ms) {
                log_msg(LOG_DEBUG, "Cache TTL expired on lookup: %s", e->url);
                detach_from_cache_locked(e);
                if (e->refcount == 0 && e->fetch_ref == 0) {
                    expired_to_free = e;
                }
                break;
            }
            lru_touch_locked(e);
            attach_reader_locked(e, reader, worker_id);
            pthread_mutex_unlock(&g_cache_mutex);
            return e;
        }
    }

    cache_entry_t *ne = alloc_entry_base(req);
    if (!ne) {
        pthread_mutex_unlock(&g_cache_mutex);
        if (expired_to_free) {
            entry_free(expired_to_free);
        }
        return NULL;
    }

    ne->fetch_ref = 1;
    size_t meta_sz = entry_meta_bytes(ne);
    if (g_config.cache_max_size > 0 && meta_sz <= g_config.cache_max_size) {
        ne->cacheable = 1;
        ne->in_cache = 1;
        ne->accounted = meta_sz;
        g_cache_used += meta_sz;
        ne->hnext = g_hash[h];
        g_hash[h] = ne;
        lru_add_head_locked(ne);
        wake_gc_if_over_limit_locked();
    } else {
        ne->cacheable = 0;
        ne->in_cache = 0;
    }
    attach_reader_locked(ne, reader, worker_id);

    pthread_mutex_unlock(&g_cache_mutex);

    if (expired_to_free) {
        entry_free(expired_to_free);
    }
    *created_out = 1;
    return ne;
}

cache_entry_t *cache_create_passthrough(const parsed_request_t *req, uint8_t *req_body,  size_t req_body_len, cache_reader_t *reader, int worker_id) {
    cache_entry_t *e = alloc_entry_base(req);
    if (!e) {
        return NULL;
    }
    e->req_body = req_body;
    e->req_body_len = req_body_len;
    e->cacheable = 0;
    e->in_cache = 0;
    e->fetch_ref = 1;

    pthread_mutex_lock(&g_cache_mutex);
    attach_reader_locked(e, reader, worker_id);
    pthread_mutex_unlock(&g_cache_mutex);

    return e;
}

void cache_release(cache_entry_t *e, cache_reader_t *reader) {
    if (!e) {
        return;
    }
    int do_free = 0;
    int wake_up_worker = -1;

    pthread_mutex_lock(&g_cache_mutex);
    detach_reader_locked(e, reader);
    if (!e->cacheable) {
        trim_uncacheable_locked(e);
        if (e->fetch_ref > 0 && e->upstream_worker_id >= 0 &&
            (e->upstream_paused || e->refcount == 0)) {
            wake_up_worker = e->upstream_worker_id;
        }
    } else if (e->in_cache && e->state == ENTRY_READY &&
               e->refcount == 0 && e->fetch_ref == 0) {
        wake_gc_if_over_limit_locked();
    }
    if (e->refcount == 0 && e->fetch_ref == 0 && !e->in_cache) {
        do_free = 1;
    }
    pthread_mutex_unlock(&g_cache_mutex);

    if (wake_up_worker >= 0) {
        upstream_pool_wake_worker(wake_up_worker);
    }
    if (do_free) {
        entry_free(e);
    }
}

int cache_check_headers(cache_entry_t *e, int *ready_out, int *err_code_out, char *err_detail_out, size_t err_detail_sz, char **headers_copy_out, size_t *headers_len_out) {
    *ready_out = 0;
    *err_code_out = 0;
    *headers_copy_out = NULL;
    *headers_len_out = 0;

    pthread_mutex_lock(&g_cache_mutex);
    if (e->headers_ready && e->resp_headers) {
        char *copy = malloc(e->resp_headers_len);
        if (!copy) {
            pthread_mutex_unlock(&g_cache_mutex);
            *err_code_out = 500;
            if (err_detail_out && err_detail_sz > 0) {
                snprintf(err_detail_out, err_detail_sz, "Out of memory");
            }
            return -1;
        }
        memcpy(copy, e->resp_headers, e->resp_headers_len);
        *headers_copy_out = copy;
        *headers_len_out = e->resp_headers_len;
        *ready_out = 1;
        pthread_mutex_unlock(&g_cache_mutex);
        return 0;
    }
    if (e->state == ENTRY_ERROR) {
        *err_code_out = e->error_code ? e->error_code : 502;
        if (err_detail_out && err_detail_sz > 0) {
            snprintf(err_detail_out, err_detail_sz, "%s", e->error_detail);
        }
        pthread_mutex_unlock(&g_cache_mutex);
        return -1;
    }
    pthread_mutex_unlock(&g_cache_mutex);
    return 0;
}

#define READ_SLICE_CAP 32

typedef struct {
    const uint8_t *src;
    size_t len;
} cache_slice_t;

static size_t collect_read_slices_locked(cache_entry_t *e, cache_reader_t *reader, size_t max_len, cache_slice_t slices[READ_SLICE_CAP],
                                         size_t *n_slices_out, cache_chunk_t **last_chunk_out, int *finished_last_out) {
    cache_chunk_t *c = reader->cur_chunk;
    if (!c || c->start_offset > reader->offset) {
        c = e->chunks_head;
    }
    while (c && c->start_offset + c->len <= reader->offset) {
        c = c->next;
    }

    size_t off = reader->offset;
    size_t total = 0;
    size_t ns = 0;
    cache_chunk_t *last = NULL;
    int finished_last = 0;

    while (c && total < max_len && ns < READ_SLICE_CAP) {
        size_t in_chunk = off - c->start_offset;
        size_t avail = c->len - in_chunk;
        size_t take = MIN(avail, max_len - total);
        slices[ns].src = c->data + in_chunk;
        slices[ns].len = take;
        ns++;
        total += take;
        off += take;
        last = c;
        finished_last = (in_chunk + take == c->len);
        c = c->next;
    }

    *n_slices_out = ns;
    *last_chunk_out = last;
    *finished_last_out = finished_last;
    return total;
}

size_t cache_read_data(cache_entry_t *e, cache_reader_t *reader, uint8_t *out, size_t max_len, int *eof_out, int *err_out) {
    *eof_out = 0;
    *err_out = 0;
    if (max_len == 0) {
        return 0;
    }

    cache_slice_t slices[READ_SLICE_CAP];
    size_t n_slices = 0;
    cache_chunk_t *last_chunk = NULL;
    int finished_last = 0;
    size_t total = 0;

    pthread_mutex_lock(&g_cache_mutex);
    if (reader->offset < e->total_bytes) {
        total = collect_read_slices_locked(e, reader, max_len, slices,
                                           &n_slices, &last_chunk, &finished_last);
    } else {
        if (e->state == ENTRY_ERROR) {
            *err_out = 1;
            *eof_out = 1;
        } else if (e->complete || e->state == ENTRY_READY) {
            *eof_out = 1;
        }
        pthread_mutex_unlock(&g_cache_mutex);
        return 0;
    }
    pthread_mutex_unlock(&g_cache_mutex);

    if (total == 0) {
        return 0;
    }

    // Копируем вне g_cache_mutex: пока reader->offset не сдвинут и refcount > 0,
    // ни trim_uncacheable_locked(), ни entry_free() не могут освободить эти чанки.
    size_t copied = 0;
    for (size_t i = 0; i < n_slices; i++) {
        memcpy(out + copied, slices[i].src, slices[i].len);
        copied += slices[i].len;
    }

    int wake_up_worker = -1;
    pthread_mutex_lock(&g_cache_mutex);
    reader->offset += copied;
    if (last_chunk) {
        reader->cur_chunk = finished_last ? last_chunk->next : last_chunk;
    }
    if (!e->cacheable) {
        trim_uncacheable_locked(e);
        if (e->upstream_paused && e->upstream_worker_id >= 0) {
            size_t min_off = min_reader_offset_locked(e);
            if (e->total_bytes - min_off < UNCACHEABLE_WINDOW_BYTES / 2) {
                wake_up_worker = e->upstream_worker_id;
            }
        }
    }
    pthread_mutex_unlock(&g_cache_mutex);

    if (wake_up_worker >= 0) {
        upstream_pool_wake_worker(wake_up_worker);
    }
    return copied;
}

void cache_set_upstream_worker(cache_entry_t *e, int up_worker_id) {
    pthread_mutex_lock(&g_cache_mutex);
    e->upstream_worker_id = up_worker_id;
    pthread_mutex_unlock(&g_cache_mutex);
}

void cache_set_headers(cache_entry_t *e, const parsed_response_t *resp) {
    int nworkers = g_config.max_client_threads;
    int stack_wake[WAKE_STACK_CAP];
    int heap_used = 0;
    int *wake = prepare_wake_buf(nworkers, stack_wake, &heap_used);

    pthread_mutex_lock(&g_cache_mutex);
    e->http_status = resp->status;
    e->has_content_length = resp->has_content_length;
    e->expected_length = resp->content_length;
    if (e->resp_headers && e->resp_headers != resp->normalized_headers) {
        free(e->resp_headers);
    }
    e->resp_headers = resp->normalized_headers;
    e->resp_headers_len = resp->normalized_headers_len;
    e->headers_ready = 1;

    // Кэшируем только HTTP 200 GET и только если метаданные + заголовки + тело (с мин. оверхедом чанков) <= cache_max_size
    if (e->cacheable && e->in_cache) {
        size_t hdr_sz = resp->normalized_headers ? (resp->normalized_headers_len + 1) : 0;
        int reject = 0;

        if (resp->status != 200 ||
            e->accounted > g_config.cache_max_size ||
            hdr_sz > g_config.cache_max_size - e->accounted) {
            reject = 1;
        } else if (resp->has_content_length) {
            size_t avail = g_config.cache_max_size - e->accounted - hdr_sz;
            if (resp->content_length > avail) {
                reject = 1;
            } else if (resp->content_length > 0) {
                size_t rem_after_body = avail - resp->content_length;
                size_t min_chunks = (resp->content_length / CACHE_CHUNK_SIZE) +
                                    (resp->content_length % CACHE_CHUNK_SIZE != 0 ? 1 : 0);
                if (min_chunks > rem_after_body / sizeof(cache_chunk_t)) {
                    reject = 1;
                }
            }
        }

        if (reject) {
            log_msg(LOG_DEBUG, "Bypassing cache for %s (status=%d, has_cl=%d, cl=%zu, hdr=%zu)",
                    e->url, resp->status, resp->has_content_length, resp->content_length, hdr_sz);
            e->cacheable = 0;
            detach_from_cache_locked(e);
        } else {
            e->accounted += hdr_sz;
            g_cache_used += hdr_sz;
            wake_gc_if_over_limit_locked();
        }
    }

    collect_workers_to_wake_locked(e, wake, nworkers);
    pthread_mutex_unlock(&g_cache_mutex);

    notify_workers(wake, nworkers);
    if (heap_used) {
        free(wake);
    }
}

int cache_append_data(cache_entry_t *e, const uint8_t *data, size_t len) {
    if (len == 0) {
        return 0;
    }

    cache_chunk_t *chunk = malloc(sizeof(cache_chunk_t) + len);
    if (!chunk) {
        return -1;
    }
    memcpy(chunk->data, data, len);
    chunk->len = len;
    chunk->next = NULL;

    int nworkers = g_config.max_client_threads;
    int stack_wake[WAKE_STACK_CAP];
    int heap_used = 0;
    int *wake = prepare_wake_buf(nworkers, stack_wake, &heap_used);

    pthread_mutex_lock(&g_cache_mutex);

    chunk->start_offset = e->total_bytes;
    if (e->chunks_tail) {
        e->chunks_tail->next = chunk;
    } else {
        e->chunks_head = chunk;
    }
    e->chunks_tail = chunk;
    e->total_bytes += len;

    if (e->cacheable && e->in_cache) {
        size_t add = (len > SIZE_MAX - sizeof(cache_chunk_t))
                         ? SIZE_MAX
                         : (sizeof(cache_chunk_t) + len);
        if (e->accounted > g_config.cache_max_size ||
            add > g_config.cache_max_size - e->accounted) {
            log_msg(LOG_DEBUG, "Resource exceeded cache_max_size mid-stream, switching to passthrough: %s",
                    e->url);
            e->cacheable = 0;
            detach_from_cache_locked(e);
            trim_uncacheable_locked(e);
        } else {
            e->accounted += add;
            g_cache_used += add;
            wake_gc_if_over_limit_locked();
        }
    } else if (!e->cacheable && e->refcount == 0) {
        trim_uncacheable_locked(e);
    }

    collect_workers_to_wake_locked(e, wake, nworkers);
    pthread_mutex_unlock(&g_cache_mutex);

    notify_workers(wake, nworkers);
    if (heap_used) {
        free(wake);
    }
    return 0;
}

void cache_mark_complete(cache_entry_t *e) {
    int nworkers = g_config.max_client_threads;
    int stack_wake[WAKE_STACK_CAP];
    int heap_used = 0;
    int *wake = prepare_wake_buf(nworkers, stack_wake, &heap_used);

    pthread_mutex_lock(&g_cache_mutex);
    if (e->state != ENTRY_ERROR) {
        e->complete = 1;
        e->state = ENTRY_READY;
        e->completed_ms = now_monotonic_ms();
        if (e->in_cache && g_gc_started) {
            // Уведомляем GC о появлении новой готовой записи с TTL (и при необходимости LRU)
            if (g_cache_used > g_cache_current_limit) {
                g_gc_needed = 1;
            }
            pthread_cond_signal(&g_gc_cond);
        }
    }
    collect_workers_to_wake_locked(e, wake, nworkers);
    pthread_mutex_unlock(&g_cache_mutex);

    notify_workers(wake, nworkers);
    if (heap_used) {
        free(wake);
    }
}

void cache_set_error(cache_entry_t *e, int code, const char *detail) {
    int nworkers = g_config.max_client_threads;
    int stack_wake[WAKE_STACK_CAP];
    int heap_used = 0;
    int *wake = prepare_wake_buf(nworkers, stack_wake, &heap_used);

    pthread_mutex_lock(&g_cache_mutex);
    if (e->state != ENTRY_READY) {
        e->state = ENTRY_ERROR;
        e->error_code = code;
        snprintf(e->error_detail, sizeof(e->error_detail), "%s", detail ? detail : "Error");
        e->complete = 0;
        e->cacheable = 0;
        detach_from_cache_locked(e);
        if (e->refcount == 0) {
            trim_uncacheable_locked(e);
        }
    }
    collect_workers_to_wake_locked(e, wake, nworkers);
    pthread_mutex_unlock(&g_cache_mutex);

    notify_workers(wake, nworkers);
    if (heap_used) {
        free(wake);
    }
}

void cache_fetch_finish(cache_entry_t *e) {
    int do_free = 0;

    pthread_mutex_lock(&g_cache_mutex);
    e->fetch_ref = 0;
    e->upstream_worker_id = -1;
    if (e->in_cache && e->state == ENTRY_READY && e->refcount == 0) {
        wake_gc_if_over_limit_locked();
    }
    if (e->refcount == 0 && !e->in_cache) {
        do_free = 1;
    }
    pthread_mutex_unlock(&g_cache_mutex);

    if (do_free) {
        entry_free(e);
    }
}

int cache_should_abort_upstream(cache_entry_t *e) {
    pthread_mutex_lock(&g_cache_mutex);
    int abort_it = (!e->cacheable && e->refcount == 0);
    pthread_mutex_unlock(&g_cache_mutex);
    return abort_it;
}

int cache_should_pause_upstream(cache_entry_t *e) {
    pthread_mutex_lock(&g_cache_mutex);
    int pause_it = 0;
    if (!e->cacheable && e->refcount > 0) {
        size_t min_off = min_reader_offset_locked(e);
        if (e->total_bytes - min_off >= UNCACHEABLE_WINDOW_BYTES) {
            pause_it = 1;
        }
    }
    e->upstream_paused = pause_it;
    pthread_mutex_unlock(&g_cache_mutex);
    return pause_it;
}
