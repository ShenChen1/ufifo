#include "ufifo_internal.h"
#include "ufifo_predicate.h"

#include <errno.h>
#include <limits.h>

#include "utils.h"

static ssize_t __ufifo_length_result(size_t length)
{
    return length > SSIZE_MAX ? -EOVERFLOW : (ssize_t)length;
}

static ssize_t __ufifo_finish_length(ufifo_t *handle, ssize_t length)
{
    const int ret = __ufifo_data_unlock(handle);
    if (length >= 0 && ret < 0)
        length = ret;
    if (length < 0)
        errno = (int)-length;
    return length;
}

ssize_t ufifo_size(ufifo_t *handle)
{
    int ret = __ufifo_validate_handle(handle);
    return ret < 0 ? ret : (ssize_t)(handle->kfifo.mask + 1);
}

void __ufifo_reset_data_locked(ufifo_t *handle)
{
    ufifo_atomic_store_release(handle->kfifo.in, 0);
    ufifo_atomic_store_release(handle->kfifo.out, 0);
    if (__ufifo_is_shared(handle)) {
        for (size_t i = 0; i < handle->ctrl->max_users; i++) {
            if (ufifo_atomic_load_acquire(&handle->ctrl->users[i].active))
                ufifo_atomic_store_release(&handle->ctrl->users[i].out, 0);
        }
        ufifo_atomic_store_release(&handle->ctrl->cached_min_out, 0);
    }
}

int ufifo_reset(ufifo_t *handle)
{
    int ret = __ufifo_validate_handle(handle);
    if (ret < 0)
        return ret;

    ret = __ufifo_data_lock(handle);
    if (ret < 0) {
        errno = -ret;
        return ret;
    }
    ret = __ufifo_reset_cursors(handle);
    if (ret == 0)
        __ufifo_notify_writers(handle);
    const int unlock_ret = __ufifo_data_unlock(handle);
    if (ret == 0)
        ret = unlock_ret;
    if (ret < 0)
        errno = -ret;
    return ret;
}

ssize_t ufifo_len(ufifo_t *handle)
{
    int ret = __ufifo_validate_handle(handle);
    if (ret < 0)
        return ret;

    ret = __ufifo_data_lock(handle);
    if (ret < 0) {
        errno = -ret;
        return ret;
    }
    const size_t len = ufifo_atomic_load_relaxed(handle->kfifo.in) - ufifo_atomic_load_relaxed(handle->kfifo.out);
    return __ufifo_finish_length(handle, __ufifo_length_result(len));
}

static ssize_t __ufifo_next_length(ufifo_t *handle, bool consume)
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
    const size_t in = ufifo_atomic_load_acquire(handle->kfifo.in);
    const ssize_t len = __ufifo_length_result(__ufifo_rx_data_len_at(handle, out, in));
    if (consume && len >= 0) {
        ufifo_atomic_store_release(handle->kfifo.out, out + (size_t)len);
        __ufifo_notify_after_consume(handle, out);
    }
    return __ufifo_finish_length(handle, len);
}

ssize_t ufifo_skip(ufifo_t *handle)
{
    return __ufifo_next_length(handle, true);
}

ssize_t ufifo_peek_len(ufifo_t *handle)
{
    return __ufifo_next_length(handle, false);
}
