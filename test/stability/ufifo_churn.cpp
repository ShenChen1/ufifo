#include "ufifo_test_runtime.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <thread>
#include <unistd.h>

extern "C" {
#include "ufifo_internal.h"
}

namespace {

using Message = std::array<uint64_t, 3>;
constexpr size_t kRingBytes = 512;
constexpr size_t kCapacity = kRingBytes / sizeof(Message);
constexpr size_t kReaders = 2;
static_assert(kRingBytes % sizeof(Message) != 0, "messages must cross the ring boundary");
constexpr long kTimeoutMs = std::chrono::milliseconds(TEST_PROCESS_TIMEOUT).count();
constexpr long kMaxSeconds = 86400;
constexpr unsigned kStopInterval = 64;
constexpr auto kReportPeriod = std::chrono::minutes(1);
constexpr char kReady = 'R';
volatile sig_atomic_t interrupted;

void Cancel(int signal)
{
    interrupted = signal;
}

bool Fail(const char *operation, long result, size_t position = 0)
{
    dprintf(STDERR_FILENO,
            "pid=%ld operation=%s result=%ld position=%zu\n",
            static_cast<long>(getpid()),
            operation,
            result,
            position);
    return false;
}

Message Payload(size_t position, bool last = false)
{
    const uint64_t value = position;
    return { value, ~value, last ? ~value : value };
}

bool Publish(ufifo_t *writer, TestPipe &stop)
{
    for (uint64_t seq = 0;; ++seq) {
        bool last = false;
        if (seq % kStopInterval == 0) {
            char unused;
            const int status = stop.ReadByteUntil(TestDeadline(std::chrono::milliseconds::zero()), &unused);
            if (status != -ETIMEDOUT && status != -EPIPE)
                return Fail("stop", status);
            last = status == -EPIPE;
        }
        const size_t position = seq * sizeof(Message);
        auto message = Payload(position, last);
        const auto n = ufifo_put_timeout(writer, message.data(), sizeof(message), kTimeoutMs);
        if (n != sizeof(message))
            return Fail("put", n, position);
        if (last)
            return true;
    }
}

bool Follow(ufifo_t *reader, TestPipe &ready)
{
    const int rc = ready.WriteByte(kReady);
    if (rc)
        return Fail("ready", rc);
    for (size_t position = 0;; position += sizeof(Message)) {
        Message message;
        const auto n = ufifo_get_timeout(reader, message.data(), sizeof(message), kTimeoutMs);
        if (n != sizeof(message))
            return Fail("resident-get", n, position);
        if (message == Payload(position, true))
            return ufifo_len(reader) == 0 || Fail("trailing", -EIO, position);
        if (message != Payload(position))
            return Fail("resident-payload", -EIO, position);
    }
}

ChildProcess Start(const char *name, ufifo_role_e role, TestPipe &pipe)
{
    const int created = TestPipe::Create(&pipe);
    if (created) {
        Fail("pipe", created);
        return ChildProcess();
    }
    const pid_t pid = fork();
    if (pid < 0) {
        Fail("fork", errno);
        return ChildProcess();
    }
    const bool writer = role == UFIFO_ROLE_PRODUCER;
    // The resident sends READY to the parent. The writer waits for EOF from the parent.
    const bool sends = pid == 0 ? !writer : writer;
    if (sends)
        pipe.CloseRead();
    else
        pipe.CloseWrite();
    if (pid != 0)
        return ChildProcess(pid);
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ATTACH;
    init.role = role;
    ufifo_t *fifo;
    const int rc = ufifo_open(name, &init, &fifo);
    if (rc) {
        Fail("worker-open", rc);
        _exit(EXIT_FAILURE);
    }
    const bool ok = writer ? Publish(fifo, pipe) : Follow(fifo, pipe);
    const int closed = ufifo_close(fifo);
    if (closed)
        Fail("worker-close", closed);
    _exit(ok && !closed ? EXIT_SUCCESS : EXIT_FAILURE);
}

bool Finish(ChildProcess &child)
{
    int status;
    const int rc = child.WaitUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &status);
    if (rc)
        return Fail("wait", rc);
    return status == 0 || Fail("worker-exit", status);
}

size_t Published(ufifo_t *fifo)
{
    return ufifo_atomic_load_acquire(fifo->kfifo.in);
}

template <typename Predicate> bool WaitUntil(const char *operation, Predicate ready)
{
    TestDeadline deadline(TEST_PROCESS_TIMEOUT);
    while (!ready()) {
        if (deadline.Expired() || interrupted)
            return Fail(operation, -ETIMEDOUT);
        std::this_thread::yield();
    }
    return true;
}

bool CheckWindow(ufifo_t *reader, size_t before)
{
    size_t position = ufifo_atomic_load_acquire(reader->kfifo.out);
    const size_t after = Published(reader);
    // Unsigned differences allow a cursor wrap during registration.
    if (position - before > after - before || (position - before) % sizeof(Message))
        return Fail("registration", -ERANGE, position);

    Message message;
    for (size_t i = 0; i <= kCapacity; ++i) {
        const auto n = ufifo_get_timeout(reader, message.data(), sizeof(message), kTimeoutMs);
        if (n != sizeof(message))
            return Fail("dynamic-get", n, position);
        if (message != Payload(position))
            return Fail("dynamic-payload", -EIO, position);
        position += sizeof(message);
    }
    const auto n = ufifo_peek_timeout(reader, message.data(), sizeof(message), kTimeoutMs);
    if (n != sizeof(message))
        return Fail("dynamic-peek", n, position);
    if (message != Payload(position))
        return Fail("peek-payload", -EIO, position);
    if (ufifo_atomic_load_acquire(reader->kfifo.out) != position)
        return Fail("peek-consumed", -EIO, position);
    return true;
}

bool WaitForBackpressure(ufifo_t *reader)
{
    const size_t position = ufifo_atomic_load_acquire(reader->kfifo.out);
    return WaitUntil("backpressure", [&] {
        return Published(reader) - position == kCapacity * sizeof(Message)
               && (ufifo_atomic_load_acquire(__ufifo_tx_wait_word(reader)) & UFIFO_WAIT_ARMED);
    });
}

bool RejectExtraReader(const char *name, const ufifo_init_t &init)
{
    ufifo_t *extra = nullptr;
    const int rc = ufifo_open(name, &init, &extra);
    if (rc == -ENOSPC && !extra)
        return true;
    if (!rc)
        ufifo_close(extra);
    return Fail("reader-limit", rc);
}

bool Visit(ufifo_t *owner, const char *name, bool pressure)
{
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ATTACH;
    init.role = UFIFO_ROLE_CONSUMER;
    ufifo_t *reader;
    const size_t before = Published(owner);
    const int rc = ufifo_open(name, &init, &reader);
    if (rc)
        return Fail("dynamic-open", rc, before);
    bool ok = CheckWindow(reader, before);
    if (ok && pressure)
        ok = RejectExtraReader(name, init) && WaitForBackpressure(reader);
    const size_t leaving = Published(owner);
    const int closed = ufifo_close(reader);
    if (closed)
        return Fail("dynamic-close", closed, leaving);
    if (!ok || !pressure)
        return ok;
    return WaitUntil("resume", [&] { return Published(owner) - leaving >= kRingBytes; });
}

bool Rejoin(ufifo_t *owner, const char *name, long seconds)
{
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    const auto deadline = start + std::chrono::seconds(seconds);
    auto next = start + kReportPeriod;
    uint64_t pairs = 0;
    while (!interrupted) {
        if (!Visit(owner, name, false) || !Visit(owner, name, true))
            return false;
        ++pairs;
        const auto now = Clock::now();
        if (now >= next || now >= deadline) {
            const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - start);
            std::printf("elapsed_ms=%ld pairs=%llu published_bytes=%zu\n",
                        static_cast<long>(elapsed.count()),
                        static_cast<unsigned long long>(pairs),
                        Published(owner));
            std::fflush(stdout);
            next += kReportPeriod;
        }
        if (now >= deadline)
            return true;
    }
    return false;
}

bool Exercise(ufifo_t *owner, const char *name, long seconds)
{
    TestPipe ready;
    auto resident = Start(name, UFIFO_ROLE_CONSUMER, ready);
    if (!resident.Valid())
        return false;
    char byte;
    const int rc = ready.ReadByteUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &byte);
    if (rc || byte != kReady)
        return Fail("resident-start", rc);
    TestPipe stop;
    auto writer = Start(name, UFIFO_ROLE_PRODUCER, stop);
    if (!writer.Valid() || !WaitUntil("initial-write", [&] { return Published(owner) >= kRingBytes; }))
        return false;
    if (!Rejoin(owner, name, seconds))
        return false;
    stop.CloseWrite();
    return Finish(writer) && Finish(resident);
}

bool Run(long seconds)
{
    unsigned long long nonce;
    if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce))
        return Fail("random", errno);
    char name[UFIFO_NAME_MAX + 1];
    std::snprintf(name, sizeof(name), "/ufifo_churn_%ld_%016llx", static_cast<long>(getpid()), nonce);
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.role = UFIFO_ROLE_PRODUCER;
    init.alloc.size = kRingBytes;
    init.alloc.max_users = kReaders;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.lock = UFIFO_LOCK_NONE;
    ufifo_t *owner;
    const int rc = ufifo_open(name, &init, &owner);
    if (rc)
        return Fail("create", rc);
    const bool ok = Exercise(owner, name, seconds);
    const int destroyed = ufifo_destroy(owner);
    if (destroyed) {
        ufifo_close(owner);
        return Fail("destroy", destroyed);
    }
    const int fd = shm_open(name, O_RDONLY, 0);
    if (fd >= 0)
        close(fd);
    if (fd >= 0 || errno != ENOENT)
        return Fail("unlink", fd >= 0 ? -EEXIST : -errno);
    return ok && !interrupted;
}

} // namespace

int main(int argc, char **argv)
{
    const long seconds =
        argc == 2 && std::strspn(argv[1], "0123456789") == std::strlen(argv[1]) ? std::strtol(argv[1], nullptr, 10) : 0;
    if (seconds < 1 || seconds > kMaxSeconds) {
        std::fprintf(stderr, "usage: ufifo_churn <1-%ld>\n", kMaxSeconds);
        return EXIT_FAILURE;
    }
    if (std::signal(SIGTERM, Cancel) == SIG_ERR || std::signal(SIGINT, Cancel) == SIG_ERR)
        return EXIT_FAILURE;
    const bool ok = Run(seconds);
    std::printf("mode=churn result=%s\n", ok ? "passed" : "failed");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
