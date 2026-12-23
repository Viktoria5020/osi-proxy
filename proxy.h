// proxy.h — общие типы, конфигурация, константы и прототипы всех модулей

#ifndef PROXY_H
#define PROXY_H

#define _GNU_SOURCE

#include <pthread.h>
#include <stdatomic.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <time.h>

#define DEFAULT_PORT               8080
#define DEFAULT_CLIENT_THREADS     4
#define DEFAULT_CACHE_INITIAL_SIZE (1ULL * 1024ULL * 1024ULL)
#define DEFAULT_CACHE_MAX_SIZE     (10ULL * 1024ULL * 1024ULL)
#define DEFAULT_CACHE_TTL          5

#define HASH_SIZE                  1024
#define PENDING_QUEUE_MAX          1024
#define MAX_REQ_HEADER_SIZE        16384  // 16 КБ по требованиям (превышение -> 400)
#define MAX_RESP_HEADER_SIZE       65536
#define MAX_REQ_BODY_SIZE          (16ULL * 1024ULL * 1024ULL)
#define CACHE_CHUNK_SIZE           65536
#define UNCACHEABLE_WINDOW_BYTES   (512ULL * 1024ULL)
#define UPSTREAM_TIMEOUT_MS        10000  // 10 секунд по требованиям (-> 504)
#define CLIENT_IDLE_TIMEOUT_MS     30000

#define MIN(a, b) ((a) < (b) ? (a) : (b))

typedef struct {
    int port;
    int max_client_threads;
    size_t cache_initial_size;
    size_t cache_max_size;
    int cache_ttl;
} proxy_config_t;

extern proxy_config_t g_config;
extern _Atomic int g_shutdown;

// logger.c
typedef enum {
    LOG_ERROR = 0,
    LOG_WARN,
    LOG_NOTICE,
    LOG_LOG,
    LOG_DEBUG
} log_level_t;

void log_init(log_level_t min_level);
void log_destroy(void);
void log_msg(log_level_t level, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

// utils.c
typedef struct {
    char method[16];
    char host[256];
    char port[16];
    char path[4096];
    char canonical_url[4608];
    char content_type[256];
    size_t content_length;
    int has_content_length;
} parsed_request_t;

typedef struct {
    int status;
    int has_content_length;
    size_t content_length;
    char *normalized_headers;
    size_t normalized_headers_len;
} parsed_response_t;

int64_t now_monotonic_ms(void);
int set_nonblocking(int fd);
int parse_size_arg(const char *str, size_t *out);
unsigned int hash_url(const char *s);
int make_error_response(int code, const char *detail, char *buf, size_t buf_sz);
void send_error_immediate(int fd, int code, const char *detail);
int parse_http_request(const char *raw, size_t raw_len, parsed_request_t *out, int *err_code_out);
int parse_upstream_response(const char *raw, size_t raw_len, parsed_response_t *out);

// cache.c
typedef enum {
    ENTRY_FETCHING = 0,
    ENTRY_READY,
    ENTRY_ERROR
} entry_state_t;

typedef struct cache_chunk {
    size_t start_offset;
    size_t len;
    struct cache_chunk *next;
    uint8_t data[];
} cache_chunk_t;

typedef struct cache_reader {
    size_t offset;
    cache_chunk_t *cur_chunk;
    int worker_id;
    struct cache_reader *prev;
    struct cache_reader *next;
} cache_reader_t;

typedef struct cache_entry {
    char *url;
    char method[16];
    char *host;
    char *port;
    char *path;
    char *req_content_type;
    uint8_t *req_body;
    size_t req_body_len;

    entry_state_t state;
    int error_code;
    char error_detail[256];

    int cacheable;
    int in_cache;
    int headers_ready;
    int complete;

    int http_status;
    char *resp_headers;
    size_t resp_headers_len;
    int has_content_length;
    size_t expected_length;

    cache_chunk_t *chunks_head;
    cache_chunk_t *chunks_tail;
    size_t total_bytes;
    size_t accounted;

    int refcount;
    int fetch_ref;
    int upstream_worker_id;
    int upstream_paused;

    cache_reader_t *readers;
    int *worker_subs;

    int64_t completed_ms;

    struct cache_entry *hnext;
    struct cache_entry *lru_prev;
    struct cache_entry *lru_next;
} cache_entry_t;

int cache_init(void);
void cache_stop_gc(void);
void cache_destroy(void);

cache_entry_t *cache_get_or_create_get(const parsed_request_t *req, cache_reader_t *reader, int worker_id, int *created_out);
cache_entry_t *cache_create_passthrough(const parsed_request_t *req, uint8_t *req_body, size_t req_body_len, cache_reader_t *reader, int worker_id);
void cache_release(cache_entry_t *e, cache_reader_t *reader);

int cache_check_headers(cache_entry_t *e, int *ready_out, int *err_code_out, char *err_detail_out, size_t err_detail_sz, char **headers_copy_out, size_t *headers_len_out);
size_t cache_read_data(cache_entry_t *e, cache_reader_t *reader, uint8_t *out, size_t max_len, int *eof_out, int *err_out);

void cache_set_upstream_worker(cache_entry_t *e, int up_worker_id);
void cache_set_headers(cache_entry_t *e, const parsed_response_t *resp);
int cache_append_data(cache_entry_t *e, const uint8_t *data, size_t len);
void cache_mark_complete(cache_entry_t *e);
void cache_set_error(cache_entry_t *e, int code, const char *detail);
void cache_fetch_finish(cache_entry_t *e);
int cache_should_abort_upstream(cache_entry_t *e);
int cache_should_pause_upstream(cache_entry_t *e);

// upstream.c
int upstream_pool_init(int num_workers);
int upstream_pool_submit(cache_entry_t *e);
void upstream_pool_wake_worker(int worker_id);
void upstream_pool_initiate_shutdown(void);
void upstream_pool_join(void);
void upstream_pool_destroy(void);

// client.c
int client_pool_init(int num_workers);
int client_pool_submit(int cfd);
void client_pool_wake_worker(int worker_id);
void client_pool_initiate_shutdown(void);
void client_pool_join(void);
void client_pool_destroy(void);

#endif
