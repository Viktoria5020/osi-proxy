CC      := gcc
CFLAGS  := -std=gnu11 -Wall -Wextra -Werror -pthread -O2
LDFLAGS := -pthread

SRCS    := main.c logger.c utils.c cache.c upstream.c client.c
OBJS    := $(SRCS:.c=.o)
TARGET  := proxy

.PHONY: all clean debug tsan

all: $(TARGET)

$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

%.o: %.c proxy.h
	$(CC) $(CFLAGS) -c $< -o $@

debug: CFLAGS := -std=gnu11 -Wall -Wextra -Werror -pthread -g -O0
debug: clean $(TARGET)

tsan: CFLAGS := -std=gnu11 -Wall -Wextra -Werror -pthread -fsanitize=thread -g -O1
tsan: LDFLAGS := -pthread -fsanitize=thread
tsan: clean $(TARGET)

clean:
	rm -f $(OBJS) $(TARGET)
