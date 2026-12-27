#ifndef UFIFO_SCENARIO_HPP
#define UFIFO_SCENARIO_HPP

#include "ufifo.h"

#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>

namespace stability {

constexpr long kMaxSeconds = 86400;

inline long ParseSeconds(const char *value)
{
    if (std::strspn(value, "0123456789") != std::strlen(value))
        return 0;
    const long seconds = std::strtol(value, nullptr, 10);
    return seconds >= 1 && seconds <= kMaxSeconds ? seconds : 0;
}

inline bool ReportError(const char *operation, int result)
{
    dprintf(STDERR_FILENO, "pid=%ld operation=%s result=%d\n", static_cast<long>(getpid()), operation, result);
    return false;
}

inline bool ConfigureSignals(void (*cancel)(int))
{
    // An inherited SIG_IGN for SIGCHLD discards the exit status needed by waitpid.
    if (std::signal(SIGCHLD, SIG_DFL) == SIG_ERR || std::signal(SIGTERM, cancel) == SIG_ERR
        || std::signal(SIGINT, cancel) == SIG_ERR)
        return ReportError("signal", errno);
    return true;
}

template <typename Exercise> bool WithRing(const char *prefix, const ufifo_init_t &init, Exercise exercise)
{
    unsigned long long nonce;
    if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce))
        return ReportError("random", errno);
    char name[UFIFO_NAME_MAX + 1];
    const int n =
        std::snprintf(name, sizeof(name), "/ufifo_%s_%ld_%016llx", prefix, static_cast<long>(getpid()), nonce);
    if (n < 0 || static_cast<size_t>(n) >= sizeof(name))
        return ReportError("name", -ENAMETOOLONG);
    ufifo_t *owner;
    const int rc = ufifo_open(name, &init, &owner);
    if (rc)
        return ReportError("create", rc);
    const auto capacity = ufifo_size(owner);
    const bool ok =
        capacity == static_cast<ssize_t>(init.alloc.size) ? exercise(owner, name) : ReportError("capacity", -ERANGE);
    const int destroyed = ufifo_destroy(owner);
    if (destroyed) {
        ufifo_close(owner);
        return ReportError("destroy", destroyed);
    }
    const int fd = shm_open(name, O_RDONLY, 0);
    if (fd >= 0)
        close(fd);
    if (fd >= 0 || errno != ENOENT)
        return ReportError("unlink", fd >= 0 ? -EEXIST : -errno);
    return ok;
}

} // namespace stability

#endif
