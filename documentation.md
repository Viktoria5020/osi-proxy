# Многопоточный кэширующий HTTP-прокси 

Сборка: `make` (бинарник `proxy`), `make debug` (для Valgrind), `make tsan` (для ThreadSanitizer); везде `-std=gnu11 -Wall -Wextra -Werror -pthread`.
Запуск: `./proxy (все флаги: `--help`).
Сторонних библиотек нет — только стандартная библиотека C и POSIX (`pthread`, `poll`, сокеты).

## 1. Модули

| Файл | Назначение |
|---|---|
| `proxy.h` | Константы, `proxy_config_t`, типы кэша и прототипы функций |
| `main.c` | CLI (`getopt_long`), `SIGINT`/`SIGTERM` через self-pipe, `accept`-цикл (`poll`), graceful shutdown |
| `client.c` | Клиентский пул (`poll`), очередь `PENDING_QUEUE_MAX` (1024), конечный автомат сессии и стриминг |
| `upstream.c` | Серверный пул (`poll`), неблокирующий I/O, DNS с таймаутом 10 с, окно и отмена passthrough |
| `cache.c` | Кэш в RAM (чанки 64 КБ), хэш-таблица, LRU, учёт памяти, фоновый GC (TTL, рост, вытеснение) |
| `utils.c` | Время, `O_NONBLOCK`, парсинг `K/M/G`, хэш FNV-1a, парсеры HTTP-запросов/ответов, ответы-ошибки |
| `logger.c` | Потокобезопасный логгер (`ERROR`, `WARN`, `NOTICE`, `LOG`, `DEBUG`) в `stdout` |
| `Makefile` | Цели сборки: `all`, `debug`, `tsan`, `clean` |

## 2. Общая схема

```mermaid
flowchart LR
    C[Клиенты] -->|TCP :8080| M[main.c: accept + g_sig_pipe]
    M -->|очередь 1024 / иначе 503| CP[client.c: пул poll]
    CP -->|GET / passthrough| K[cache.c: хэш + LRU + чанки 64 КБ]
    K -->|MISS / passthrough| UP[upstream.c: пул poll + DNS 10с]
    UP -->|HTTP/1.0| S[Серверы]
    UP -->|данные + wake_pipe| K
    K -->|стриминг сразу| CP
    GC[GC-поток: TTL, рост, LRU] --- K
```

Оба пула используют `poll()` со списками активных соединений и числом потоков `--max-client-threads`, поэтому прокси обслуживает больше сессий, чем потоков в пуле.

## 3. Жизненный цикл GET

```mermaid
sequenceDiagram
    participant C as Клиент
    participant CP as client.c
    participant K as cache.c
    participant UP as upstream.c
    participant S as Сервер
    C->>CP: GET URL
    CP->>K: cache_get_or_create_get
    alt MISS или TTL истёк
        CP->>UP: upstream_pool_submit
        UP->>S: DNS → connect → GET HTTP/1.0
        S-->>UP: статус + заголовки (1xx пропуск)
        UP->>K: cache_set_headers (+wake_pipe)
    end
    K-->>CP: заголовки
    CP-->>C: заголовки (после ответа сервера)
    loop тело
        S-->>UP: байты
        UP->>K: cache_append_data (+wake_pipe)
        K-->>CP: байты сразу по поступлении
        CP-->>C: байты
    end
    UP->>K: cache_mark_complete (старт TTL)
```

* Один запрос на URL: параллельные `GET`-клиенты подключаются к одной записи `cache_entry_t` со своими курсорами `cache_reader_t` и получают данные с первых байт.
* Сброс одного клиента не прерывает загрузку для остальных; уход последнего читателя некэшируемой записи закрывает upstream-соединение.

## 4. Кэш

* **Ключ:** `canonical_url` вида `http://host[:port]/path?query` (хост в нижнем регистре, порт `80` опускается, IPv6 в `[...]`). **Query string входит в ключ.**
* **Политика:** кэшируются только ответы `200` на `GET` (текстовые и бинарные, с сохранением `Content-Type` и остальных заголовков); остальные статусы (в т.ч. `3xx` с `Location`) и `HEAD`/`POST`/`PUT`/`DELETE` идут в passthrough.
* **Учёт памяти:** чанки по 64 КБ; считаются метаданные записи, заголовки ответа и чанки вместе с `sizeof(cache_chunk_t)`.
* **TTL:** `--cache-ttl` (по умолчанию 5 с) по `CLOCK_MONOTONIC` от `cache_mark_complete`.
* **Рост и LRU (поток GC):** старт с `--cache-initial-size` (1 МБ), расширение до `--cache-max-size` (10 МБ), затем вытеснение LRU только готовых записей (`ENTRY_READY`) с `refcount == 0` и `fetch_ref == 0`.
* **Большие ресурсы (`> --cache-max-size`):** перевод в `cacheable = 0` с удалением из хэш-таблицы и LRU; прочитанные всеми чанки удаляются, действует окно backpressure `512 КБ`.

## 5. Потоки и синхронизация

* Без `sleep` и холостых циклов: ожидание через `poll()` и `pthread_cond_wait`/`pthread_cond_timedwait`.
* `g_cache_mutex` — хэш-таблица, LRU, лимиты, поля записей и читатели; `entry_free` и запись в `wake_pipe` выполняются вне мьютекса.
* `g_gc_cond` (`CLOCK_MONOTONIC`) — будит GC к ближайшему TTL, при превышении лимита, завершении записи или остановке.
* `g_pending_mutex` и `w->q_mutex` — очереди входящих клиентских fd и задач upstream; мьютексы подсистем не вкладываются друг в друга.
* `wake_pipe[2]` — выход воркеров из `poll()` при новых задачах, данных, backpressure и остановке.
* `dns_request_t::mutex/cond` и `g_dns_shutdown_mutex/cond` — ожидание `getaddrinfo()` (в detach-потоке, до 10 с) и завершение DNS-потоков при выходе (`wait_dns_idle(3000)`).
* `g_log_mutex` — листовой мьютекс записи в `stdout`.
* `g_sig_pipe[2]` и `_Atomic g_shutdown` — доставка `SIGINT`/`SIGTERM`.

## 6. Протокол и ошибки

* Запросы `HTTP/1.0` и `HTTP/1.1` (`GET`, `HEAD`, `POST`, `PUT`, `DELETE`); к серверу отправляется `HTTP/1.0` с `Connection: close`.
* `400` — синтаксическая ошибка, заголовки > 16 КБ, запрещённые символы/`\0`, нет/дубликат `Host`, `Transfer-Encoding` в запросе, тело > 16 МБ или неполное.
* `501` — неподдерживаемый метод.
* `500` — ошибки выделения памяти, настройки сокета, постановки задачи или создания DNS-потока.
* `502` — ошибка DNS, отказ/обрыв соединения, невалидный ответ, заголовки ответа > 64 КБ, статус `101` или `Transfer-Encoding`.
* `503` — переполнение очереди (`1024`) или остановка прокси.
* `504` — таймаут 10 с на DNS, `connect()`, запись или чтение от сервера.
* Ответы-ошибки — валидный `HTTP/1.0` (`text/plain; charset=utf-8`); все сбои логируются (`ERROR`/`WARN`) с `fd` и URL.

## 7. Завершение работы

* По `SIGINT`/`SIGTERM` обработчик пишет байт в `g_sig_pipe[1]` (`SIGPIPE` игнорируется).
* Порядок: закрытие `lfd` и `g_shutdown = 1` → очистка очереди и пробуждение воркеров → `pthread_join` → `cache_stop_gc()` → `wait_dns_idle(3000)` → освобождение ресурсов.
* Этапы в логе: `Received shutdown signal` → `All connections closed` → `All threads have finished` → `Proxy finished`.

## 8. Тестирование

* **Функциональные тесты:** `os-proxy-tests` на релизной сборке (`make`).
* **Память (Valgrind Memcheck):** `make debug` и запуск `valgrind --leak-check=full --show-leak-kinds=all --track-origins=yes ./proxy` (0 ошибок, `definitely lost: 0`, `indirectly lost: 0`).
* **Потокобезопасность (ThreadSanitizer):** `make tsan` (`-fsanitize=thread -g -O1`) под параллельной нагрузкой и остановкой (0 data race и deadlock).
