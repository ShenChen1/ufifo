#include "ufifo_internal.h"
#include <stdio.h>
#include <stdlib.h>

/* Stop exactly before publishing the new slot. Only this test compiles
 * the registration unit with an instrumented active store. */
static ufifo_t *writer;
static int rounds;

static void advance_writer(void)
{
    char bytes[] = "abcd";
    for (unsigned i = 0; i < 2; ++i) {
        if (ufifo_put(writer, bytes, sizeof(bytes) - 1) != sizeof(bytes) - 1)
            return;
        ++rounds;
    }
}

#undef ufifo_atomic_store_release
#define ufifo_atomic_store_release(p, value)                   \
    do {                                                       \
        if (_Generic((p), bool *: 1, default: 0) && (value))   \
            advance_writer();                                  \
        __atomic_store_n((p), (value), __ATOMIC_RELEASE);      \
    } while (0)
#include "../../src/ufifo_init.c"

static bool reject_control_lock;

int __real_pthread_mutex_lock(pthread_mutex_t *mutex);
int __wrap_pthread_mutex_lock(pthread_mutex_t *mutex)
{
    if (reject_control_lock && mutex == &writer->ctrl->ctrl_mutex)
        return ENOTRECOVERABLE;
    return __real_pthread_mutex_lock(mutex);
}

static bool verify_reset(ufifo_t *reader)
{
    if (writer->lock_type == UFIFO_LOCK_NONE)
        return true;
    char byte = 'a';
    if (ufifo_put(writer, &byte, 1) != 1)
        return false;
    reject_control_lock = true;
    const int result = ufifo_reset(writer);
    reject_control_lock = false;
    if (result != -ENOTRECOVERABLE || errno != ENOTRECOVERABLE || ufifo_len(reader) != 1) {
        fprintf(stderr, "lock=%d reset=%d expected=%d\n", writer->lock_type, result, -ENOTRECOVERABLE);
        return false;
    }
    return ufifo_reset(writer) == 0 && ufifo_len(reader) == 0;
}

static bool verify_reader(ufifo_t *reader)
{
    char payload[] = "wxyz";
    char output[sizeof(payload) - 1];
    const ssize_t length = ufifo_len(reader);
    if (length != 0 || rounds != 2) {
        fprintf(stderr, "lock=%d rounds=%d unread=%zd\n", writer->lock_type, rounds, length);
        return false;
    }
    return ufifo_put(writer, payload, sizeof(output)) == sizeof(output)
           && ufifo_put(writer, payload, 1) == -EAGAIN
           && ufifo_get(reader, output, sizeof(output)) == sizeof(output)
           && memcmp(payload, output, sizeof(output)) == 0;
}

static bool check_mode(ufifo_lock_e lock)
{
    char name[UFIFO_NAME_MAX + 1];
    snprintf(name, sizeof(name), "/ufifo_reg_%ld_%d", (long)getpid(), lock);
    ufifo_init_t init = { .opt = UFIFO_OPT_ALLOC,
                          .role = UFIFO_ROLE_PRODUCER,
                          .alloc = { .size = 4, .max_users = 1, .data_mode = UFIFO_DATA_SHARED, .lock = lock } };
    if (ufifo_open(name, &init, &writer))
        return false;
    rounds = 0;
    init.opt = UFIFO_OPT_ATTACH;
    init.role = UFIFO_ROLE_CONSUMER;
    ufifo_t *reader = NULL;
    bool ok = ufifo_open(name, &init, &reader) == 0 && verify_reader(reader);
    if (reader && !verify_reset(reader))
        ok = false;
    if (reader && ufifo_close(reader))
        ok = false;
    return ufifo_destroy(writer) == 0 && ok;
}

int main(void)
{
    bool ok = true;
    for (ufifo_lock_e lock = UFIFO_LOCK_NONE; lock < UFIFO_LOCK_MAX; ++lock)
        if (!check_mode(lock))
            ok = false;
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
