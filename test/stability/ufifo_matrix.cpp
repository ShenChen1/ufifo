#include "ufifo_scenario.hpp"
#include "ufifo_test_runtime.hpp"

#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <unistd.h>
#include <vector>

namespace {

struct Scenario {
    const char *name;
    ufifo_data_mode_e mode;
    ufifo_lock_e lock;
    size_t writers;
    size_t readers;
    size_t capacity;
};

constexpr size_t kRing = 65536;
constexpr size_t kSmallRing = 1024;
constexpr size_t kBatch = 256;
constexpr size_t kMaxWriters = 2;
constexpr auto kReportPeriod = std::chrono::minutes(1);
constexpr Scenario kScenarios[] = {
    { "sole", UFIFO_DATA_SOLE, UFIFO_LOCK_NONE, 1, 1, kRing },
    { "broadcast", UFIFO_DATA_SHARED, UFIFO_LOCK_NONE, 1, 8, kRing },
    { "process", UFIFO_DATA_SHARED, UFIFO_LOCK_PROCESS, 2, 2, kRing },
    { "tight", UFIFO_DATA_SHARED, UFIFO_LOCK_NONE, 1, 2, kSmallRing },
};
using Message = std::array<uint64_t, 127>;
using Order = std::array<uint8_t, kMaxWriters * kBatch>;
static_assert(sizeof(Message) < kSmallRing && 2 * sizeof(Message) > kSmallRing, "force backpressure");
enum class Command : char { Run, Corrupt, Stop };

volatile sig_atomic_t interrupted;

void Cancel(int signal)
{
    interrupted = signal;
}

bool Fail(const char *operation, long value, uint64_t sequence = 0)
{
    dprintf(STDERR_FILENO,
            "pid=%ld operation=%s result=%ld sequence=%llu\n",
            static_cast<long>(getpid()),
            operation,
            value,
            static_cast<unsigned long long>(sequence));
    return false;
}

Message Payload(size_t writer, uint64_t sequence)
{
    Message message;
    message[0] = writer;
    message[1] = sequence;
    for (size_t i = 2; i < message.size(); ++i)
        message[i] = message[i - 1] * UINT64_C(6364136223846793005) + writer + i;
    return message;
}

bool Publish(ufifo_t *fifo, size_t writer, uint64_t first, Command command)
{
    for (uint64_t seq = first; seq < first + kBatch; ++seq) {
        auto message = Payload(writer, seq);
        if (command == Command::Corrupt && writer == 0 && seq == kBatch - 1)
            message[message.size() / 2] ^= 1;
        const auto n = ufifo_put_block(fifo, message.data(), sizeof(message));
        if (n != sizeof(message))
            return Fail("put", n, seq);
    }
    return true;
}

bool CheckMessage(Message &message, uint64_t sequence, Command command)
{
    const auto expected = Payload(message[0], sequence);
    const bool damaged = command == Command::Corrupt && message[0] == 0 && sequence == kBatch - 1;
    if (message == expected)
        return !damaged || Fail("missed-corruption", -EIO, sequence);
    message[message.size() / 2] ^= 1;
    return (damaged && message == expected) || Fail("payload", -EIO, sequence);
}

bool Receive(ufifo_t *fifo, size_t writers, uint64_t first, Command command, Order &order)
{
    std::array<size_t, kMaxWriters> counts{};
    Message message;
    for (size_t i = 0; i < writers * kBatch; ++i) {
        const auto n = ufifo_get_block(fifo, message.data(), sizeof(message));
        if (n != sizeof(message))
            return Fail("get", n, first * writers + i);
        const uint64_t writer = message[0];
        if (writer >= writers || counts[writer] == kBatch)
            return Fail("writer", -ERANGE, first * writers + i);
        if (!CheckMessage(message, first + counts[writer]++, command))
            return false;
        order[i] = writer;
    }
    const auto n = ufifo_get(fifo, message.data(), sizeof(message));
    return n == -EAGAIN || Fail("trailing", n, first + kBatch);
}

bool Work(int fd, size_t id, const Scenario &scenario, const char *name)
{
    const bool writer = id < scenario.writers;
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ATTACH;
    init.role = writer ? UFIFO_ROLE_PRODUCER : UFIFO_ROLE_CONSUMER;
    ufifo_t *fifo;
    const int rc = ufifo_open(name, &init, &fifo);
    if (rc)
        return Fail("open", rc);
    Order order{};
    for (uint64_t first = 0;; first += kBatch) {
        if (send(fd, order.data(), sizeof(order), MSG_NOSIGNAL) != sizeof(order))
            return Fail("reply", errno, first);
        Command command;
        if (recv(fd, &command, sizeof(command), MSG_TRUNC) != sizeof(command))
            return Fail("command", -EPIPE, first);
        if (command == Command::Stop)
            return ufifo_close(fifo) == 0 || Fail("close", errno, first);
        const bool ok =
            writer ? Publish(fifo, id, first, command) : Receive(fifo, scenario.writers, first, command, order);
        if (!ok)
            return false;
    }
}

struct Peer {
    ChildProcess child;
    int fd = -1;

    ~Peer()
    {
        if (fd >= 0)
            close(fd);
    }
};

bool Launch(std::vector<Peer> &peers, size_t id, const Scenario &scenario, const char *name)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair))
        return Fail("socketpair", errno);
    peers[id].fd = pair[0];
    const pid_t parent = getpid();
    const pid_t pid = fork();
    if (pid == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
            _exit(EXIT_FAILURE);
        for (size_t i = 0; i <= id; ++i)
            close(peers[i].fd);
        _exit(Work(pair[1], id, scenario, name) ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    const int error = errno;
    close(pair[1]);
    if (pid < 0)
        return Fail("fork", error);
    peers[id].child = ChildProcess(pid);
    return true;
}

bool Send(const std::vector<Peer> &peers, Command command)
{
    for (const auto &peer : peers)
        if (send(peer.fd, &command, sizeof(command), MSG_NOSIGNAL | MSG_DONTWAIT) != sizeof(command))
            return Fail("send", errno);
    return true;
}

bool Collect(const std::vector<Peer> &peers, size_t writers)
{
    TestDeadline deadline(TEST_PROCESS_TIMEOUT);
    Order reference{};
    for (size_t i = 0; i < peers.size(); ++i) {
        pollfd socket{ peers[i].fd, POLLIN, 0 };
        const int rc = poll(&socket, 1, deadline.RemainingMilliseconds());
        if (rc <= 0)
            return Fail("poll", rc ? -errno : -ETIMEDOUT, i);
        Order order;
        if (recv(socket.fd, order.data(), sizeof(order), MSG_DONTWAIT | MSG_TRUNC) != sizeof(order))
            return Fail("worker", -EPIPE, i);
        // Per-writer sequence checks alone cannot detect different merges across readers.
        if (i == writers)
            reference = order;
        if (i > writers && order != reference)
            return Fail("order", -EIO, i);
    }
    return true;
}

bool Exercise(const std::vector<Peer> &peers, size_t writers, long seconds, Command command)
{
    using Clock = std::chrono::steady_clock;
    const auto start = Clock::now();
    const auto end = start + std::chrono::seconds(seconds);
    auto next = start + kReportPeriod;
    uint64_t messages = 0;
    while (!interrupted) {
        if (!Send(peers, command) || !Collect(peers, writers))
            return false;
        messages += kBatch * writers;
        const auto now = Clock::now();
        const bool done = now >= end || command == Command::Corrupt;
        if (now >= next || done) {
            const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(now - start);
            std::printf("elapsed_ms=%ld messages=%llu\n",
                        static_cast<long>(ms.count()),
                        static_cast<unsigned long long>(messages));
            std::fflush(stdout);
            next += kReportPeriod;
        }
        if (done)
            return true;
    }
    return false;
}

bool RunWorkers(const Scenario &scenario, const char *name, long seconds, Command command)
{
    std::vector<Peer> peers(scenario.writers + scenario.readers);
    for (size_t i = 0; i < peers.size(); ++i)
        if (!Launch(peers, i, scenario, name))
            return false;
    if (!Collect(peers, scenario.writers) || !Exercise(peers, scenario.writers, seconds, command)
        || !Send(peers, Command::Stop))
        return false;
    TestDeadline deadline(TEST_PROCESS_TIMEOUT);
    for (auto &peer : peers) {
        int status;
        const int rc = peer.child.WaitUntil(deadline, &status);
        if (rc || status)
            return Fail("wait", rc ? rc : status);
    }
    return true;
}

bool Run(const Scenario &scenario, long seconds, Command command)
{
    if (scenario.writers > kMaxWriters)
        return Fail("writers", -ERANGE);
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.role = UFIFO_ROLE_PRODUCER;
    init.alloc.size = scenario.capacity;
    init.alloc.max_users = scenario.readers;
    init.alloc.data_mode = scenario.mode;
    init.alloc.lock = scenario.lock;
    return stability::WithRing(
               "matrix",
               init,
               [&](ufifo_t *, const char *name) { return RunWorkers(scenario, name, seconds, command); })
           && !interrupted;
}

const Scenario *FindScenario(const char *name)
{
    for (const auto &scenario : kScenarios)
        if (std::strcmp(name, scenario.name) == 0)
            return &scenario;
    return nullptr;
}

} // namespace

int main(int argc, char **argv)
{
    const long seconds = argc == 3 ? stability::ParseSeconds(argv[1]) : 0;
    const bool corrupt = seconds && std::strcmp(argv[2], "corrupt") == 0;
    const auto *scenario = seconds ? FindScenario(corrupt ? "process" : argv[2]) : nullptr;
    if (!scenario) {
        std::fprintf(
            stderr, "usage: ufifo_matrix <1-%ld> <sole|broadcast|process|tight|corrupt>\n", stability::kMaxSeconds);
        return EXIT_FAILURE;
    }
    if (!stability::ConfigureSignals(Cancel))
        return EXIT_FAILURE;
    const bool ok = Run(*scenario, seconds, corrupt ? Command::Corrupt : Command::Run);
    std::printf("mode=%s result=%s\n", argv[2], ok ? "passed" : "failed");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
