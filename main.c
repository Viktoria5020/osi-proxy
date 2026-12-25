// main.c — парсинг CLI флагов, обработка SIGINT/SIGTERM (self-pipe), accept-цикл и graceful shutdown

#include "proxy.h"
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

proxy_config_t g_config = {
    .port = DEFAULT_PORT,
    .max_client_threads = DEFAULT_CLIENT_THREADS,
    .cache_initial_size = DEFAULT_CACHE_INITIAL_SIZE,
    .cache_max_size = DEFAULT_CACHE_MAX_SIZE,
    .cache_ttl = DEFAULT_CACHE_TTL
};

_Atomic int g_shutdown = 0;

static int g_sig_pipe[2] = {-1, -1};
static volatile sig_atomic_t g_sig_write_fd = -1;

static void handle_signal(int sig) {
    (void)sig;
    int fd = (int)g_sig_write_fd;
    if (fd >= 0) {
        int saved = errno;
        char c = 1;
        ssize_t r = write(fd, &c, 1);
        (void)r;
        errno = saved;
    }
}

static void print_help(const char *prog) {
    printf("Usage: %s [OPTIONS]\n\n"
           "Multithreaded HTTP/1.0 caching proxy server.\n\n"
           "Options:\n"
           "  -p, --port <PORT>                  Listening port (default: %d)\n"
           "  -t, --max-client-threads <N>       Client worker thread pool size (default: %d)\n"
           "  -i, --cache-initial-size <SIZE>    Initial cache size, supports K/M/G (default: 1M)\n"
           "  -m, --cache-max-size <SIZE>        Maximum cache size, supports K/M/G (default: 10M)\n"
           "  -l, --cache-ttl <SECONDS>          Cache entry TTL in seconds (default: %d)\n"
           "  -h, --help                         Show this help message and exit\n",
           prog, DEFAULT_PORT, DEFAULT_CLIENT_THREADS, DEFAULT_CACHE_TTL);
}

static int parse_cli(int argc, char **argv) {
    static const struct option long_opts[] = {
        {"port",               required_argument, NULL, 'p'},
        {"max-client-threads", required_argument, NULL, 't'},
        {"cache-initial-size", required_argument, NULL, 'i'},
        {"cache-max-size",     required_argument, NULL, 'm'},
        {"cache-ttl",          required_argument, NULL, 'l'},
        {"help",               no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    int opt;
    int initial_size_set = 0;
    while ((opt = getopt_long(argc, argv, "p:t:i:m:l:h", long_opts, NULL)) != -1) {
        switch (opt) {
            case 'p': {
                char *end = NULL;
                long v = strtol(optarg, &end, 10);
                if (!end || *end != '\0' || v < 1 || v > 65535) {
                    fprintf(stderr, "Invalid port: %s\n", optarg);
                    return -1;
                }
                g_config.port = (int)v;
                break;
            }
            case 't': {
                char *end = NULL;
                long v = strtol(optarg, &end, 10);
                if (!end || *end != '\0' || v < 1 || v > 1024) {
                    fprintf(stderr, "Invalid max-client-threads: %s\n", optarg);
                    return -1;
                }
                g_config.max_client_threads = (int)v;
                break;
            }
            case 'i': {
                if (parse_size_arg(optarg, &g_config.cache_initial_size) < 0) {
                    fprintf(stderr, "Invalid cache-initial-size: %s\n", optarg);
                    return -1;
                }
                initial_size_set = 1;
                break;
            }
            case 'm': {
                if (parse_size_arg(optarg, &g_config.cache_max_size) < 0) {
                    fprintf(stderr, "Invalid cache-max-size: %s\n", optarg);
                    return -1;
                }
                break;
            }
            case 'l': {
                char *end = NULL;
                long v = strtol(optarg, &end, 10);
                if (!end || *end != '\0' || v < 0 || v > 86400) {
                    fprintf(stderr, "Invalid cache-ttl: %s\n", optarg);
                    return -1;
                }
                g_config.cache_ttl = (int)v;
                break;
            }
            case 'h':
                print_help(argv[0]);
                exit(0);
            default:
                print_help(argv[0]);
                return -1;
        }
    }

    if (g_config.cache_initial_size > g_config.cache_max_size) {
        if (!initial_size_set) {
            g_config.cache_initial_size = g_config.cache_max_size;
        } else {
            fprintf(stderr, "Error: --cache-initial-size (%zu) cannot exceed --cache-max-size (%zu)\n",
                    g_config.cache_initial_size, g_config.cache_max_size);
            return -1;
        }
    }

    return 0;
}

int main(int argc, char **argv) {
    if (parse_cli(argc, argv) < 0) {
        return 1;
    }

    log_init(LOG_LOG);

    // Игнорируем SIGPIPE, настраиваем self-pipe для SIGINT и SIGTERM
    signal(SIGPIPE, SIG_IGN);
    if (pipe(g_sig_pipe) < 0) {
        log_msg(LOG_ERROR, "Failed to create signal pipe: %s", strerror(errno));
        log_destroy();
        return 1;
    }
    set_nonblocking(g_sig_pipe[0]);
    set_nonblocking(g_sig_pipe[1]);
    g_sig_write_fd = g_sig_pipe[1];

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    int lfd = socket(AF_INET, SOCK_STREAM, 0);
    if (lfd < 0) {
        log_msg(LOG_ERROR, "socket() failed: %s", strerror(errno));
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        log_destroy();
        return 1;
    }

    int yes = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    set_nonblocking(lfd);

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons((uint16_t)g_config.port);

    if (bind(lfd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        log_msg(LOG_ERROR, "bind() on port %d failed: %s", g_config.port, strerror(errno));
        close(lfd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        log_destroy();
        return 1;
    }

    if (listen(lfd, PENDING_QUEUE_MAX) < 0) {
        log_msg(LOG_ERROR, "listen() failed: %s", strerror(errno));
        close(lfd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        log_destroy();
        return 1;
    }

    if (cache_init() < 0 ||
        upstream_pool_init(g_config.max_client_threads) < 0 ||
        client_pool_init(g_config.max_client_threads) < 0) {
        log_msg(LOG_ERROR, "Failed to initialize proxy subsystems");
        atomic_store(&g_shutdown, 1);
        client_pool_initiate_shutdown();
        upstream_pool_initiate_shutdown();
        client_pool_join();
        upstream_pool_join();
        cache_stop_gc();
        cache_destroy();
        client_pool_destroy();
        upstream_pool_destroy();
        close(lfd);
        close(g_sig_pipe[0]);
        close(g_sig_pipe[1]);
        log_destroy();
        return 1;
    }

    log_msg(LOG_NOTICE,
            "HTTP/1.0 caching proxy listening on port %d (threads=%d, cache=%zu/%zu, ttl=%ds)",
            g_config.port, g_config.max_client_threads,
            g_config.cache_initial_size, g_config.cache_max_size, g_config.cache_ttl);

    struct pollfd pfds[2];
    pfds[0].fd = g_sig_pipe[0];
    pfds[0].events = POLLIN;
    pfds[1].fd = lfd;
    pfds[1].events = POLLIN;

    for (;;) {
        int rc = poll(pfds, 2, -1);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            log_msg(LOG_ERROR, "Main poll() error: %s", strerror(errno));
            break;
        }

        if (pfds[0].revents & POLLIN) {
            char tmp[16];
            while (read(g_sig_pipe[0], tmp, sizeof(tmp)) > 0) {
            }
            log_msg(LOG_NOTICE, "Received shutdown signal");
            break;
        }

        if (pfds[1].revents & POLLIN) {
            for (;;) {
                int cfd = accept(lfd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    log_msg(LOG_WARN, "accept() error: %s", strerror(errno));
                    break;
                }

                if (client_pool_submit(cfd) < 0) {
                    log_msg(LOG_WARN, "Pending queue overflow, sending 503 (fd=%d)", cfd);
                    send_error_immediate(cfd, 503, "Proxy queue is full, please retry later");
                    close(cfd);
                }
            }
        }
    }

    // Этапы graceful shutdown
    atomic_store(&g_shutdown, 1);
    close(lfd);

    client_pool_initiate_shutdown();
    upstream_pool_initiate_shutdown();

    client_pool_join();
    upstream_pool_join();
    log_msg(LOG_NOTICE, "All connections closed");

    cache_stop_gc();
    log_msg(LOG_NOTICE, "All threads have finished");

    cache_destroy();
    client_pool_destroy();
    upstream_pool_destroy();

    g_sig_write_fd = -1;
    close(g_sig_pipe[0]);
    close(g_sig_pipe[1]);

    log_msg(LOG_NOTICE, "Proxy finished");
    log_destroy();
    return 0;
}


