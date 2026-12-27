#include "ufifo_test_runtime.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <random>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/wait.h>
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
constexpr size_t kMinLead = 2;
static_assert(kCapacity > kMinLead, "the resident needs a backlog after the retry");
static_assert(kRingBytes % sizeof(Message) != 0, "messages must cross the ring boundary");
constexpr long kTimeoutMs = std::chrono::milliseconds(TEST_PROCESS_TIMEOUT).count();
constexpr long kMaxSeconds = 86400;
constexpr unsigned kStopInterval = 64;
constexpr auto kReportPeriod = std::chrono::minutes(1);
constexpr auto kDeathPairPeriod = std::chrono::milliseconds(250);
constexpr unsigned kSeed = 20261227;
constexpr char kReady = 'R';
constexpr char kDrainedPrefix = 'D';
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

pid_t ForkWithPipe(TestPipe &pipe)
{
    const int created = TestPipe::Create(&pipe);
    if (created) {
        Fail("pipe", created);
        return -1;
    }
    const pid_t pid = fork();
    if (pid < 0)
        Fail("fork", errno);
    return pid;
}

ChildProcess Start(const char *name, ufifo_role_e role, TestPipe &pipe)
{
    const pid_t pid = ForkWithPipe(pipe);
    if (pid < 0)
        return ChildProcess();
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

ufifo_init_t ReaderOptions()
{
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ATTACH;
    init.role = UFIFO_ROLE_CONSUMER;
    return init;
}

bool Visit(ufifo_t *owner, const char *name, bool pressure)
{
    const auto init = ReaderOptions();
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

template <typename Pair> bool Repeat(ufifo_t *owner, long seconds, Pair run_pair)
{
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    const auto deadline = start + std::chrono::seconds(seconds);
    auto next = start + kReportPeriod;
    uint64_t pairs = 0;
    while (!interrupted) {
        if (!run_pair())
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

bool ExpectByte(TestPipe &pipe, char expected, const char *operation)
{
    char byte;
    const int rc = pipe.ReadByteUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &byte);
    if (rc)
        return Fail(operation, rc);
    return byte == expected || Fail(operation, -EPROTO);
}

bool Exercise(ufifo_t *owner, const char *name, long seconds)
{
    TestPipe ready;
    auto resident = Start(name, UFIFO_ROLE_CONSUMER, ready);
    if (!resident.Valid() || !ExpectByte(ready, kReady, "resident-start"))
        return false;
    TestPipe stop;
    auto writer = Start(name, UFIFO_ROLE_PRODUCER, stop);
    if (!writer.Valid() || !WaitUntil("initial-write", [&] { return Published(owner) >= kRingBytes; }))
        return false;
    if (!Repeat(owner, seconds, [&] { return Visit(owner, name, false) && Visit(owner, name, true); }))
        return false;
    stop.CloseWrite();
    return Finish(writer) && Finish(resident);
}

struct Stream {
    ufifo_t *handle;
    size_t position;

    bool Write(size_t count)
    {
        for (size_t i = 0; i < count; ++i) {
            auto message = Payload(position);
            const auto n = ufifo_put(handle, message.data(), sizeof(message));
            if (n != sizeof(message))
                return Fail("put", n, position);
            position += sizeof(message);
        }
        return true;
    }

    bool Read(size_t count)
    {
        for (size_t i = 0; i < count; ++i) {
            Message message;
            const auto n = ufifo_get_timeout(handle, message.data(), sizeof(message), kTimeoutMs);
            if (n != sizeof(message))
                return Fail("get", n, position);
            if (message != Payload(position))
                return Fail("payload", -EIO, position);
            position += sizeof(message);
        }
        return true;
    }

    bool ExpectFull() const
    {
        auto message = Payload(position);
        errno = 0;
        const auto n = ufifo_put(handle, message.data(), sizeof(message));
        if (n != -EAGAIN || errno != EAGAIN)
            return Fail("expected-full", n, position);
        return Published(handle) == position || Fail("full-position", -ERANGE, position);
    }

    bool ExpectEmpty() const
    {
        Message message;
        errno = 0;
        const auto n = ufifo_get(handle, message.data(), sizeof(message));
        return (n == -EAGAIN && errno == EAGAIN) || Fail("expected-empty", n, position);
    }

    bool Drain(size_t count)
    {
        return Read(count) && ExpectEmpty();
    }
};

[[noreturn]] void SlowReader(const char *name, TestPipe &pipe, pid_t parent, size_t start, size_t count)
{
    pipe.CloseRead();
    if (prctl(PR_SET_PDEATHSIG, SIGKILL)) {
        Fail("parent-death-signal", errno);
        _exit(EXIT_FAILURE);
    }
    if (getppid() != parent)
        _exit(EXIT_FAILURE);
    const auto init = ReaderOptions();
    Stream reader{ nullptr, start };
    const int rc = ufifo_open(name, &init, &reader.handle);
    if (rc) {
        Fail("slow-open", rc, start);
        _exit(EXIT_FAILURE);
    }
    if (pipe.WriteByte(kReady) || !reader.Read(count) || pipe.WriteByte(kDrainedPrefix))
        _exit(EXIT_FAILURE);
    for (;;)
        pause();
}

struct DeathPoint {
    size_t prefix;
    size_t lead;
};

DeathPoint NextPoint(std::minstd_rand &random)
{
    // Leave at least one unread resident message and room for a post-registration write.
    const size_t prefix = random() % (kCapacity - kMinLead);
    return { prefix, kMinLead + random() % (kCapacity - prefix - kMinLead) };
}

bool FillBehindSlowReader(TestPipe &pipe, Stream &writer, Stream &resident, DeathPoint point)
{
    if (!ExpectByte(pipe, kReady, "slow-start") || !writer.Write(kCapacity)
        || !ExpectByte(pipe, kDrainedPrefix, "slow-read"))
        return false;
    return resident.Read(point.prefix + point.lead) && writer.Write(point.prefix) && writer.ExpectFull();
}

bool KillSlowReader(const char *name, Stream &writer, Stream &resident, DeathPoint point)
{
    TestPipe pipe;
    const pid_t parent = getpid();
    const pid_t pid = ForkWithPipe(pipe);
    if (pid < 0)
        return false;
    if (pid == 0)
        SlowReader(name, pipe, parent, writer.position, point.prefix);
    ChildProcess child(pid);
    pipe.CloseWrite();
    if (!FillBehindSlowReader(pipe, writer, resident, point) || !RejectExtraReader(name, ReaderOptions()))
        return false;
    if (kill(pid, SIGKILL))
        return Fail("kill", errno);
    int status;
    const int rc = child.WaitUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &status);
    if (rc)
        return Fail("wait", rc);
    return (WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL) || Fail("slow-exit", status);
}

bool CheckReplacement(Stream &writer, Stream &resident, Stream &replacement, size_t space)
{
    if (writer.handle->ctrl->num_users != kReaders || resident.handle->user_id == replacement.handle->user_id)
        return Fail("replacement-slot", -EIO, writer.position);
    if (!replacement.ExpectEmpty() || !writer.Write(space) || !writer.ExpectFull())
        return false;
    if (!resident.Drain(kCapacity))
        return false;
    // The replacement is now the only reader holding back the writer.
    const size_t remaining = kCapacity - space;
    if (!writer.Write(remaining) || !writer.ExpectFull())
        return false;
    return replacement.Drain(kCapacity) && resident.Drain(remaining);
}

bool Recover(const char *name, Stream &writer, Stream &resident, DeathPoint point, bool write_first)
{
    if (!KillSlowReader(name, writer, resident, point))
        return false;
    if (write_first) {
        if (!writer.Write(1))
            return false;
        if (writer.handle->ctrl->num_users != 1)
            return Fail("writer-reap", -EIO, writer.position);
    }
    const auto init = ReaderOptions();
    Stream replacement{ nullptr, writer.position };
    const int rc = ufifo_open(name, &init, &replacement.handle);
    if (rc)
        return Fail("replacement-open", rc, writer.position);
    const bool ok = CheckReplacement(writer, resident, replacement, point.lead - (write_first ? 1 : 0));
    const int closed = ufifo_close(replacement.handle);
    return closed ? Fail("replacement-close", closed, writer.position) : ok;
}

bool ExerciseDeaths(ufifo_t *owner, const char *name, long seconds)
{
    const auto init = ReaderOptions();
    Stream writer{ owner, 0 };
    Stream resident{ nullptr, 0 };
    const int rc = ufifo_open(name, &init, &resident.handle);
    if (rc)
        return Fail("resident-open", rc);
    std::minstd_rand random(kSeed);
    DeathPoint retry{ kCapacity - kMinLead - 1, kMinLead };
    DeathPoint attach{ 0, kCapacity - 1 };
    const bool ok = Repeat(owner, seconds, [&] {
        const auto next = std::chrono::steady_clock::now() + kDeathPairPeriod;
        if (!Recover(name, writer, resident, retry, true) || !Recover(name, writer, resident, attach, false))
            return false;
        retry = NextPoint(random);
        attach = NextPoint(random);
        std::this_thread::sleep_until(next);
        return true;
    });
    const int closed = ufifo_close(resident.handle);
    return closed ? Fail("resident-close", closed, writer.position) : ok;
}

bool Run(long seconds, bool reap)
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
    const bool ok = reap ? ExerciseDeaths(owner, name, seconds) : Exercise(owner, name, seconds);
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

long ParseSeconds(const char *value)
{
    if (std::strspn(value, "0123456789") != std::strlen(value))
        return 0;
    const long seconds = std::strtol(value, nullptr, 10);
    return seconds >= 1 && seconds <= kMaxSeconds ? seconds : 0;
}

bool ConfigureSignals()
{
    // An inherited SIG_IGN for SIGCHLD discards the exit status needed by waitpid.
    if (std::signal(SIGCHLD, SIG_DFL) == SIG_ERR || std::signal(SIGTERM, Cancel) == SIG_ERR
        || std::signal(SIGINT, Cancel) == SIG_ERR)
        return Fail("signal", errno);
    return true;
}

} // namespace

int main(int argc, char **argv)
{
    const bool reap = argc == 3 && std::strcmp(argv[2], "reap") == 0;
    const long seconds = argc == 2 || reap ? ParseSeconds(argv[1]) : 0;
    if (!seconds) {
        std::fprintf(stderr, "usage: ufifo_churn <1-%ld> [reap]\n", kMaxSeconds);
        return EXIT_FAILURE;
    }
    if (!ConfigureSignals())
        return EXIT_FAILURE;
    const bool ok = Run(seconds, reap);
    std::printf("mode=%s result=%s\n", reap ? "reap" : "churn", ok ? "passed" : "failed");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
