#include "ufifo.h"

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
    RING_BYTES = 65536,
    MESSAGE_WORDS = 127,
    BATCH = 1024,
    SEED = 20261227,
    PAUSE_INTERVAL = 128,
    MAX_PAUSE_US = 500,
    MAX_SECONDS = 86400,
    PROGRESS_SECONDS = 60,
    WATCHDOG_MS = 5000,
    STALL_MS = 500
};
enum worker { WRITER, READER, REJOIN, WORKERS };
enum command { RUN = 1, CORRUPT, STALL, STOP };
enum reply { ERROR = -1, TIMEOUT, READY, DAMAGED, PAUSED };

struct peer {
    pid_t pid;
    int fd;
};

static volatile sig_atomic_t interrupted;

static void cancel(int signal_number)
{
    interrupted = signal_number;
}

static int report(const char *operation, long result, uint64_t sequence)
{
    dprintf(STDERR_FILENO,
            "pid=%ld operation=%s result=%ld sequence=%" PRIu64 "\n",
            (long)getpid(),
            operation,
            result,
            sequence);
    return ERROR;
}

static void fill(uint64_t *words, uint64_t seq)
{
    words[0] = seq;
    for (unsigned i = 1; i < MESSAGE_WORDS; ++i)
        words[i] = words[i - 1] * UINT64_C(6364136223846793005) + i;
}

static int read_message(ufifo_t *fifo, uint64_t *words, uint64_t seq)
{
    const size_t bytes = MESSAGE_WORDS * sizeof(*words);
    size_t used = 0;
    while (used < bytes) {
        ssize_t rc = ufifo_get_block(fifo, (char *)words + used, bytes - used);
        if (rc <= 0 || (size_t)rc > bytes - used)
            return report("get", rc, seq);
        used += (size_t)rc;
    }
    return READY;
}

static int mismatch(uint64_t *actual, const uint64_t *expected)
{
    dprintf(STDERR_FILENO,
            "pid=%ld operation=payload expected=%" PRIu64 " received=%" PRIu64 "\n",
            (long)getpid(),
            expected[0],
            actual[0]);
    if (expected[0] != BATCH - 1)
        return ERROR;
    actual[MESSAGE_WORDS / 2] ^= 1;
    return !memcmp(actual, expected, MESSAGE_WORDS * sizeof(*expected)) ? DAMAGED : ERROR;
}

static int receive_batch(ufifo_t *fifo, uint64_t first, unsigned *seed)
{
    uint64_t actual[MESSAGE_WORDS], expected[MESSAGE_WORDS];
    for (uint64_t seq = first; seq < first + BATCH; ++seq) {
        if (rand_r(seed) % PAUSE_INTERVAL == 0)
            usleep(1 + rand_r(seed) % MAX_PAUSE_US);
        if (read_message(fifo, actual, seq) != READY)
            return ERROR;
        fill(expected, seq);
        if (memcmp(actual, expected, sizeof(actual)))
            return mismatch(actual, expected);
    }
    ssize_t rc = ufifo_get(fifo, actual, sizeof(actual));
    return rc == -EAGAIN && errno == EAGAIN ? READY : report("drain", rc, first + BATCH);
}

static bool send_code(int fd, int code)
{
    return send(fd, &code, sizeof(code), MSG_NOSIGNAL) == sizeof(code);
}

static int send_batch(ufifo_t *fifo, uint64_t first, int command, int fd)
{
    if (command == STALL) {
        if (send_code(fd, PAUSED))
            pause();
        return ERROR;
    }
    uint64_t words[MESSAGE_WORDS];
    for (uint64_t seq = first; seq < first + BATCH; ++seq) {
        fill(words, seq);
        if (command == CORRUPT && seq == BATCH - 1)
            words[MESSAGE_WORDS / 2] ^= 1;
        ssize_t rc = ufifo_put_block(fifo, words, sizeof(words));
        if (rc != sizeof(words))
            return report("put", rc, seq);
    }
    return READY;
}

static int receive_code(int fd)
{
    int code;
    return recv(fd, &code, sizeof(code), 0) == sizeof(code) ? code : ERROR;
}

static int worker_loop(int fd, int id, const char *name)
{
    const ufifo_role_e roles[WORKERS] = { UFIFO_ROLE_PRODUCER, UFIFO_ROLE_CONSUMER, UFIFO_ROLE_CONSUMER };
    ufifo_init_t init = { .opt = UFIFO_OPT_ATTACH, .role = roles[id] };
    unsigned seed = SEED + id;
    ufifo_t *fifo = NULL;
    int reply = READY;
    uint64_t first = 0;
    for (;;) {
        if (!fifo) {
            int rc = ufifo_open(name, &init, &fifo);
            if (rc)
                return report("attach", rc, first);
        }
        if (!send_code(fd, reply))
            return report("reply", errno, first);
        int command = receive_code(fd);
        if (command == STOP)
            break;
        if (command == ERROR)
            return report("command", errno, first);
        reply = id == WRITER ? send_batch(fifo, first, command, fd) : receive_batch(fifo, first, &seed);
        if (reply == ERROR)
            return ERROR;
        first += BATCH;
        if (id == REJOIN) {
            if (ufifo_close(fifo))
                return report("detach", errno, first);
            fifo = NULL;
        }
    }
    return ufifo_close(fifo);
}

static bool launch(struct peer *peers, int id, const char *name)
{
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET, 0, pair))
        return false;
    pid_t supervisor = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != supervisor)
            _exit(EXIT_FAILURE);
        close(pair[0]);
        for (int i = 0; i < id; ++i)
            close(peers[i].fd);
        _exit(worker_loop(pair[1], id, name) == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
    }
    close(pair[1]);
    if (pid < 0) {
        close(pair[0]);
        return false;
    }
    peers[id] = (struct peer){ .pid = pid, .fd = pair[0] };
    return true;
}

static int await_code(int fd, int timeout_ms)
{
    struct pollfd socket = { .fd = fd, .events = POLLIN };
    int ready = poll(&socket, 1, timeout_ms);
    if (ready <= 0)
        return ready == 0 ? TIMEOUT : ERROR;
    return receive_code(fd);
}

static bool stop_gracefully(int fd)
{
    if (!send_code(fd, STOP))
        return false;
    struct pollfd socket = { .fd = fd, .events = POLLIN };
    return poll(&socket, 1, WATCHDOG_MS) > 0 && (socket.revents & POLLHUP);
}

static bool finish(struct peer *peer, bool abort_run)
{
    if (peer->pid <= 0)
        return true;

    bool killed = abort_run || !stop_gracefully(peer->fd);
    if (killed)
        kill(peer->pid, SIGKILL);
    int status;
    pid_t result;
    do {
        result = waitpid(peer->pid, &status, 0);
    } while (result < 0 && errno == EINTR);
    close(peer->fd);
    if (result != peer->pid)
        return false;
    if (abort_run)
        return WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
    return !killed && status == 0;
}

static bool check_group(struct peer *peers, int command, uint64_t seq)
{
    for (int i = 0; i < WORKERS; ++i) {
        int code = await_code(peers[i].fd, WATCHDOG_MS);
        if (command == STALL)
            return code == PAUSED && await_code(peers[i].fd, STALL_MS) == TIMEOUT;
        int wanted = command == CORRUPT && i != WRITER ? DAMAGED : READY;
        if (code != wanted) {
            report(code == TIMEOUT ? "timeout" : "worker", i, seq);
            return false;
        }
    }
    return true;
}

static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now))
        return -1;
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static bool run_batch(struct peer *peers, int command, uint64_t seq)
{
    for (int i = 0; i < WORKERS; ++i)
        if (!send_code(peers[i].fd, command))
            return false;
    return check_group(peers, command, seq);
}

static bool exercise(struct peer *peers, int seconds, int command)
{
    if (command != RUN)
        return run_batch(peers, command, 0);
    int64_t start = monotonic_ms();
    if (start < 0)
        return false;
    int64_t next_log = PROGRESS_SECONDS * 1000;
    uint64_t messages = 0;
    while (!interrupted) {
        if (!run_batch(peers, command, messages))
            return false;
        messages += BATCH;
        int64_t elapsed = monotonic_ms() - start;
        if (elapsed < 0)
            return false;
        if (messages < 2 * BATCH)
            continue;
        if (elapsed >= next_log || elapsed >= seconds * 1000) {
            printf("elapsed_ms=%" PRId64 " messages=%" PRIu64 " rejoins=%" PRIu64 "\n",
                   elapsed,
                   messages,
                   messages / BATCH);
            fflush(stdout);
            next_log += PROGRESS_SECONDS * 1000;
        }
        if (elapsed >= seconds * 1000)
            return true;
    }
    return false;
}

static bool run_group(const char *name, int seconds, int command)
{
    struct peer peers[WORKERS] = { 0 };
    bool started = true;
    for (int i = 0; i < WORKERS; ++i) {
        if (!launch(peers, i, name)) {
            report("launch", errno, 0);
            started = false;
            break;
        }
    }
    bool ok = started && check_group(peers, RUN, 0) && exercise(peers, seconds, command);
    for (int i = 0; i < WORKERS; ++i)
        if (!finish(&peers[i], !ok || command == STALL))
            ok = false;
    return ok && !interrupted;
}

static bool run(int seconds, int command)
{
    uint64_t nonce;
    if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce))
        return false;
    char name[UFIFO_NAME_MAX + 1];
    snprintf(name, sizeof(name), "/ufifo_soak_%ld_%016" PRIx64, (long)getpid(), nonce);

    ufifo_init_t init = { .opt = UFIFO_OPT_ALLOC,
                          .role = UFIFO_ROLE_PRODUCER,
                          .alloc = { .size = RING_BYTES,
                                     .lock = UFIFO_LOCK_NONE,
                                     .data_mode = UFIFO_DATA_SHARED,
                                     .max_users = WORKERS - 1 } };
    ufifo_t *owner;
    int rc = ufifo_open(name, &init, &owner);
    if (rc) {
        report("create", rc, 0);
        return false;
    }
    bool ok = run_group(name, seconds, command);
    if (ufifo_destroy(owner)) {
        report("destroy", errno, 0);
        (void)ufifo_close(owner);
        return false;
    }
    int fd = shm_open(name, O_RDONLY, 0);
    if (fd >= 0) {
        close(fd);
        return false;
    }
    return ok && errno == ENOENT;
}

static int parse_seconds(const char *arg)
{
    if (!*arg || strspn(arg, "0123456789") != strlen(arg))
        return 0;
    errno = 0;
    unsigned long value = strtoul(arg, NULL, 10);
    return errno || value > MAX_SECONDS ? 0 : (int)value;
}

static int parse_mode(const char *mode)
{
    if (!strcmp(mode, "corrupt"))
        return CORRUPT;
    if (!strcmp(mode, "stall"))
        return STALL;
    return ERROR;
}

int main(int argc, char **argv)
{
    int seconds = argc >= 2 ? parse_seconds(argv[1]) : 0;
    int command = argc == 3 ? parse_mode(argv[2]) : RUN;
    if (!seconds || argc > 3 || command == ERROR) {
        fprintf(stderr, "usage: ufifo_soak <1-%d> [corrupt|stall]\n", MAX_SECONDS);
        return EXIT_FAILURE;
    }
    struct sigaction action = { .sa_handler = cancel };
    if (sigaction(SIGINT, &action, NULL) || sigaction(SIGTERM, &action, NULL))
        return EXIT_FAILURE;
    bool ok = run(seconds, command);
    printf("mode=%s result=%s\n", argc == 3 ? argv[2] : "broadcast", ok ? "passed" : "failed");
    return ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
