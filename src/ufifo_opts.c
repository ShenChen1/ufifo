#include "ufifo_internal.h"
#include "ufifo_predicate.h"
#include <errno.h>
#include <stdbool.h>
#include <sys/types.h>

#include "utils.h"

typedef enum {
    UFIFO_OP_PUT,
    UFIFO_OP_GET,
    UFIFO_OP_PEEK,
} ufifo_operation_e;

typedef struct {
    ufifo_wait_type_e type;
    long millisec;
} ufifo_wait_options_t;

static const ufifo_wait_options_t nonblocking = { .type = UFIFO_WAIT_NONE };
static const ufifo_wait_options_t blocking = { .type = UFIFO_WAIT_BLOCK };

static inline ufifo_wait_options_t timed_wait(long millisec)
{
    return (ufifo_wait_options_t){ .type = UFIFO_WAIT_TIMED, .millisec = millisec };
}

static int __ufifo_prepare_deadline(ufifo_wait_type_e wait_type,
                                    long millisec,
                                    struct timespec *storage,
                                    const struct timespec **deadline)
{
    *deadline = NULL;
    if (wait_type != UFIFO_WAIT_TIMED)
        return 0;
    if (millisec < 0)
        millisec = 0;
    if (clock_gettime(CLOCK_MONOTONIC, storage) < 0)
        return -errno;
    storage->tv_sec += millisec / 1000;
    storage->tv_nsec += (millisec % 1000) * 1000000L;
    if (storage->tv_nsec >= 1000000000L) {
        storage->tv_sec++;
        storage->tv_nsec -= 1000000000L;
    }
    *deadline = storage;
    return 0;
}

static inline __attribute__((always_inline)) int
__ufifo_begin_data_operation(ufifo_t *handle, ufifo_wait_options_t wait,
                             struct timespec *storage, const struct timespec **deadline)
{
    int ret = __ufifo_prepare_deadline(wait.type, wait.millisec, storage, deadline);
    if (ret == 0)
        ret = __ufifo_data_lock_until(handle, *deadline);
    if (ret < 0)
        errno = -ret;
    return ret;
}

static size_t __ufifo_peek_tag(ufifo_t *handle, size_t offset)
{
    size_t ret = 0;

    if (handle->hook.rectag) {
        offset &= handle->kfifo.mask;
        ret = handle->hook.rectag(handle->shm_mem + offset, handle->kfifo.mask - offset + 1, handle->shm_mem);
    }

    return ret;
}

static size_t __ufifo_read_hook(ufifo_t *handle, size_t out, void *buf, size_t limit)
{
    const size_t offset = handle->kfifo.mask & out;
    const size_t tail = handle->kfifo.mask - offset + 1;
    const size_t available = ufifo_atomic_load_acquire(handle->kfifo.in) - out;
    const size_t count = handle->hook.recget(handle->shm_mem + offset, tail, handle->shm_mem, buf);
    if (count > limit || count > available || (handle->hook.recsize && count != limit))
        return 0;
    return count;
}

static inline ssize_t
__ufifo_finish_data_operation(ufifo_t *handle, const ufifo_wait_result_t *result, ssize_t ret)
{
    if (!result->data_lock_held)
        return ret;
    const int unlock_ret = __ufifo_data_unlock(handle);
    if (ret >= 0 && unlock_ret < 0) {
        errno = -unlock_ret;
        return unlock_ret;
    }
    return ret;
}

static inline int __ufifo_prepare_write_space(ufifo_t *handle,
                                              size_t size,
                                              ufifo_wait_type_e wait_type,
                                              const struct timespec *deadline,
                                              ufifo_wait_result_t *result)
{
    if (wait_type == UFIFO_WAIT_NONE) {
        if (__ufifo_tx_available_fast(handle) >= size)
            return 0;
        if (!__ufifo_is_shared(handle)) {
            errno = EAGAIN;
            return -EAGAIN;
        }
    }
    return __ufifo_wait_for_space(handle, size, wait_type, deadline, result);
}

static inline ssize_t __ufifo_publish_data(ufifo_t *handle, void *buf, size_t size)
{
    if (unlikely(handle->hook.recput)) {
        const size_t in = ufifo_atomic_load_relaxed(handle->kfifo.in);
        const size_t offset = handle->kfifo.mask & in;
        const size_t tail = handle->kfifo.mask - offset + 1;
        if (handle->hook.recput(handle->shm_mem + offset, tail, handle->shm_mem, buf) != size) {
            errno = EIO;
            return -EIO;
        }
        ufifo_atomic_store_release(handle->kfifo.in, in + size);
    } else {
        size = kfifo_in(&handle->kfifo, handle->shm_mem, buf, size);
    }
    __ufifo_notify_readers(handle);
    return (ssize_t)size;
}

static inline int __ufifo_prepare_read(ufifo_t *handle, ufifo_wait_type_e type,
                                       const struct timespec *deadline, ufifo_wait_result_t *result)
{
    if (type != UFIFO_WAIT_NONE)
        return __ufifo_wait_for_data(handle, deadline, result);

    result->length = __ufifo_rx_data_len_fast(handle);
    if (result->length != 0)
        return 0;
    errno = EAGAIN;
    return -EAGAIN;
}

static inline ssize_t
__ufifo_copy_data(ufifo_t *handle, void *buf, size_t size, size_t ready, bool consume)
{
    if (unlikely(handle->hook.recsize)) {
        if (size < ready) {
            errno = ENOBUFS;
            return -ENOBUFS;
        }
        size = ready;
    }
    if (!consume && !handle->hook.recget)
        return (ssize_t)kfifo_out_peek(&handle->kfifo, handle->shm_mem, buf, size);

    const size_t out = ufifo_atomic_load_relaxed(handle->kfifo.out);
    if (unlikely(handle->hook.recget)) {
        size = __ufifo_read_hook(handle, out, buf, size);
        if (size == 0) {
            errno = EIO;
            return -EIO;
        }
        if (!consume)
            return (ssize_t)size;
        ufifo_atomic_store_release(handle->kfifo.out, out + size);
    } else {
        size = kfifo_out(&handle->kfifo, handle->shm_mem, buf, size);
    }
    __ufifo_notify_after_consume(handle, out);
    return (ssize_t)size;
}

static inline __attribute__((always_inline)) ssize_t
__ufifo_transfer(ufifo_t *handle, void *buf, size_t size, ufifo_operation_e op, ufifo_wait_options_t wait)
{
    const bool writing = op == UFIFO_OP_PUT;
    ssize_t ret = writing ? __ufifo_validate_writer(handle) : __ufifo_validate_reader(handle);
    if (ret < 0)
        return ret;
    if (writing && unlikely(size > handle->kfifo.mask + 1)) {
        errno = EMSGSIZE;
        return -EMSGSIZE;
    }

    struct timespec storage;
    const struct timespec *deadline;
    ret = __ufifo_begin_data_operation(handle, wait, &storage, &deadline);
    if (ret < 0)
        return ret;

    ufifo_wait_result_t result = { .data_lock_held = true };
    if (writing) {
        ret = __ufifo_prepare_write_space(handle, size, wait.type, deadline, &result);
        if (ret == 0)
            ret = __ufifo_publish_data(handle, buf, size);
    } else {
        ret = __ufifo_prepare_read(handle, wait.type, deadline, &result);
        if (ret == 0)
            ret = __ufifo_copy_data(handle, buf, size, result.length, op == UFIFO_OP_GET);
    }
    return __ufifo_finish_data_operation(handle, &result, ret);
}

ssize_t ufifo_put(ufifo_t *handle, void *buf, size_t size)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_PUT, nonblocking);
}

ssize_t ufifo_put_block(ufifo_t *handle, void *buf, size_t size)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_PUT, blocking);
}

ssize_t ufifo_put_timeout(ufifo_t *handle, void *buf, size_t size, long millisec)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_PUT, timed_wait(millisec));
}

ssize_t ufifo_get(ufifo_t *handle, void *buf, size_t size)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_GET, nonblocking);
}

ssize_t ufifo_get_block(ufifo_t *handle, void *buf, size_t size)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_GET, blocking);
}

ssize_t ufifo_get_timeout(ufifo_t *handle, void *buf, size_t size, long millisec)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_GET, timed_wait(millisec));
}

ssize_t ufifo_peek(ufifo_t *handle, void *buf, size_t size)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_PEEK, nonblocking);
}

ssize_t ufifo_peek_block(ufifo_t *handle, void *buf, size_t size)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_PEEK, blocking);
}

ssize_t ufifo_peek_timeout(ufifo_t *handle, void *buf, size_t size, long millisec)
{
    return __ufifo_transfer(handle, buf, size, UFIFO_OP_PEEK, timed_wait(millisec));
}

static bool __ufifo_find_tag(ufifo_t *handle, uint32_t tag, bool newest, size_t *position)
{
    const size_t in = ufifo_atomic_load_acquire(handle->kfifo.in);
    size_t pos = *position;
    bool found = false;
    while (pos != in) {
        const size_t len = __ufifo_rx_data_len_at(handle, pos, in);
        if (len == 0)
            break;
        if (__ufifo_peek_tag(handle, pos) == tag) {
            *position = pos;
            found = true;
            if (!newest)
                break;
        }
        pos += len;
    }
    if (!found)
        *position = pos;
    return found;
}

static int __ufifo_seek_tag(ufifo_t *handle, uint32_t tag, bool newest)
{
    int ret = __ufifo_validate_reader(handle);
    if (ret < 0)
        return ret;
    ret = __ufifo_data_lock(handle);
    if (ret < 0) {
        errno = -ret;
        return ret;
    }

    const size_t out = ufifo_atomic_load_relaxed(handle->kfifo.out);
    size_t position = out;
    const bool found = __ufifo_find_tag(handle, tag, newest, &position);
    ufifo_atomic_store_release(handle->kfifo.out, position);
    __ufifo_notify_after_consume(handle, out);
    ret = __ufifo_data_unlock(handle);
    if (ret == 0 && !found)
        ret = -ESPIPE;
    if (ret < 0)
        errno = -ret;
    return ret;
}

int ufifo_oldest(ufifo_t *handle, uint32_t tag)
{
    return __ufifo_seek_tag(handle, tag, false);
}

int ufifo_newest(ufifo_t *handle, uint32_t tag)
{
    return __ufifo_seek_tag(handle, tag, true);
}
