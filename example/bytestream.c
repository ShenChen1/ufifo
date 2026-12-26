#include "ufifo.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum { FIFO_SIZE = 32, READ_BATCH = 6, FIRST_GROUP = 10, NEXT_VALUE = 20 };

static const unsigned char expected_result[FIFO_SIZE] = {
    3,  4,  5,  6,  7,  8,  9,  0,  1,  20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42,
};

static int check_stream(ufifo_t *fifo)
{
    unsigned char batch[READ_BATCH];
    size_t checked = 0;
    ssize_t n;
    while ((n = ufifo_get(fifo, batch, sizeof(batch))) > 0) {
        if ((size_t)n > sizeof(expected_result) - checked || memcmp(batch, expected_result + checked, (size_t)n))
            return -EIO;
        checked += (size_t)n;
    }
    if (n != -EAGAIN)
        return n < 0 ? (int)n : -EIO;
    return checked == sizeof(expected_result) ? 0 : -EIO;
}

static int fill_stream(ufifo_t *fifo)
{
    unsigned char rest[FIFO_SIZE - (FIRST_GROUP - 1)];
    unsigned char next;
    for (size_t i = 0; i < sizeof(rest); i++)
        rest[i] = (unsigned char)(NEXT_VALUE + i);
    if (ufifo_put(fifo, rest, sizeof(rest)) != sizeof(rest))
        return -EIO;
    if (ufifo_put(fifo, rest, 1) != -EAGAIN)
        return -EIO;
    if (ufifo_peek(fifo, &next, 1) != 1 || next != expected_result[0])
        return -EIO;
    printf("queue len: %zd, first byte: %u\n", ufifo_len(fifo), (unsigned)next);
    return check_stream(fifo);
}

static int exchange_values(ufifo_t *fifo)
{
    char greeting[] = "hello";
    char text[sizeof(greeting)] = { 0 };
    unsigned char values[FIRST_GROUP] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 };
    unsigned char pair[2];
    const size_t len = sizeof(greeting) - 1;

    if (ufifo_put(fifo, greeting, len) != (ssize_t)len)
        return -EIO;
    if (ufifo_put(fifo, values, sizeof(values)) != sizeof(values))
        return -EIO;
    if (ufifo_get(fifo, text, len) != (ssize_t)len || strcmp(text, greeting))
        return -EIO;
    printf("buf: %s\n", text);

    if (ufifo_get(fifo, pair, sizeof(pair)) != sizeof(pair))
        return -EIO;
    if (ufifo_put(fifo, pair, sizeof(pair)) != sizeof(pair))
        return -EIO;
    if (ufifo_skip(fifo) != 1)
        return -EIO;
    return fill_stream(fifo);
}

int main(void)
{
    ufifo_init_t init = { .opt = UFIFO_OPT_ALLOC };
    init.alloc.size = FIFO_SIZE;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.max_users = 1;
    ufifo_t *fifo = NULL;
    int ret = ufifo_open("bytestream", &init, &fifo);
    if (ret < 0) {
        fprintf(stderr, "ufifo_open: %s\n", strerror(-ret));
        return EXIT_FAILURE;
    }

    ret = exchange_values(fifo);
    const int cleanup = ufifo_destroy(fifo);
    if (ret < 0 || cleanup < 0) {
        fprintf(stderr, "byte stream test failed (transfer %d, destroy %d)\n", ret, cleanup);
        return EXIT_FAILURE;
    }
    puts("test passed");
    return EXIT_SUCCESS;
}
