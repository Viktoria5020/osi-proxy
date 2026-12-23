// logger.c — потокобезопасный модуль логирования (ERROR, WARN, NOTICE, LOG, DEBUG)

#include "proxy.h"
#include <stdarg.h>
#include <stdio.h>
#include <time.h>

static pthread_mutex_t g_log_mutex = PTHREAD_MUTEX_INITIALIZER;
static log_level_t g_min_level = LOG_LOG;

static const char *level_to_str(log_level_t level) {
    switch (level) {
        case LOG_ERROR: return "ERROR";
        case LOG_WARN: return "WARN";
        case LOG_NOTICE: return "NOTICE";
        case LOG_LOG: return "LOG";
        case LOG_DEBUG: return "DEBUG";
        default: return "LOG";
    }
}

void log_init(log_level_t min_level) {
    pthread_mutex_lock(&g_log_mutex);
    g_min_level = min_level;
    pthread_mutex_unlock(&g_log_mutex);
}

void log_destroy(void) {
    pthread_mutex_destroy(&g_log_mutex);
}

void log_msg(log_level_t level, const char *fmt, ...) {
    pthread_mutex_lock(&g_log_mutex);
    if (level > g_min_level) {
        pthread_mutex_unlock(&g_log_mutex);
        return;
    }

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    struct tm tm_now;
    localtime_r(&ts.tv_sec, &tm_now);

    char tbuf[32];
    snprintf(tbuf, sizeof(tbuf), "%02d:%02d:%02d.%03ld",
             tm_now.tm_hour, tm_now.tm_min, tm_now.tm_sec, ts.tv_nsec / 1000000L);

    fprintf(stdout, "[%s] [%-6s] ", tbuf, level_to_str(level));
    va_list ap;
    va_start(ap, fmt);
    vfprintf(stdout, fmt, ap);
    va_end(ap);
    fputc('\n', stdout);
    fflush(stdout);

    pthread_mutex_unlock(&g_log_mutex);
}
