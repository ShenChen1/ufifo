#include "ufifo.h"
#include <errno.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum {
    CAPACITY = 65536,
    MAX_READERS = 8,
    MAX_BYTES = 4096,
    MAX_MESSAGES = 16000000,
    STRIDE = 127,
    MAX_SAMPLES = (MAX_MESSAGES + STRIDE - 1) / STRIDE,
    WARMUP = 4096,
    WATCHDOG = 30,
    NAME_DIGITS = 24
};
enum phase { ATTACHED = MAX_READERS + 1, WARM, START, DONE, RELEASE };
enum mode { MEASURE, CHECK, CORRUPT, STALL };
typedef unsigned long long ns_t;

typedef struct {
    char name[UFIFO_NAME_MAX];
    unsigned readers, bytes, slots, count;
    enum mode mode;
    int cpu[MAX_READERS + 1];
} config_t;

typedef struct {
    _Alignas(64) unsigned phase;
    int pid;
    ns_t finish, cpu, retries, calls, maintenance, timed_gets;
    ns_t latency[MAX_SAMPLES];
} worker_t;

typedef struct {
    unsigned phase;
    worker_t worker[MAX_READERS + 1];
} group_t;

static void fail(const char *reason, long code)
{
    dprintf(STDERR_FILENO, "{\"pid\":%d,\"error\":\"%s\",\"code\":%ld}\n", getpid(), reason, code);
    _exit(EXIT_FAILURE);
}

static ns_t now(clockid_t clock)
{
    struct timespec stamp;
    if (clock_gettime(clock, &stamp))
        fail("clock", errno);
    return (ns_t)stamp.tv_sec * 1000000000ULL + stamp.tv_nsec;
}

static unsigned number(const char *text)
{
    char *end;
    errno = 0;
    unsigned long value = strtoul(text, &end, 10);
    if (!value || *end || errno || value > UINT_MAX || strspn(text, "0123456789") != strlen(text))
        fail("invalid number", EINVAL);
    return value;
}

static enum mode parse_mode(const char *text)
{
    const char *names[] = { "measure", "check", "corrupt", "stall" };
    for (unsigned i = 0; i < sizeof(names) / sizeof(*names); i++)
        if (!strcmp(names[i], text))
            return (enum mode)i;
    fail("unknown mode", EINVAL);
    return MEASURE;
}

static void validate_slots(const config_t *c)
{
    if (c->slots != 64 && c->slots != c->readers + 1 && c->slots != c->readers)
        fail("slot count", EINVAL);
    if (c->slots < c->readers + LEGACY || c->count > MAX_MESSAGES)
        fail("configuration out of range", EINVAL);
}

static void validate(const config_t *c)
{
    if (c->readers != 2 && c->readers != 4 && c->readers != 8)
        fail("reader count", EINVAL);
    if (c->bytes != 64 && c->bytes != 1024 && c->bytes != MAX_BYTES)
        fail("payload size", EINVAL);
    validate_slots(c);
}

static config_t parse(int argc, char **argv)
{
    if (argc != 7 || strlen(argv[1]) != NAME_DIGITS || strspn(argv[1], "0123456789abcdef") != NAME_DIGITS)
        fail("expected hex token, readers, bytes, slots, count and mode", EINVAL);
    config_t c = { .readers = number(argv[2]),
                   .bytes = number(argv[3]),
                   .slots = number(argv[4]),
                   .count = number(argv[5]),
                   .mode = parse_mode(argv[6]) };
    validate(&c);
    snprintf(c.name, sizeof(c.name), "/spmc_%s", argv[1]);
    cpu_set_t set;
    if (sched_getaffinity(0, sizeof(set), &set) || CPU_COUNT(&set) <= (int)c.readers)
        fail("insufficient CPU affinity", EINVAL);
    unsigned index = 0;
    for (int i = 0; index <= c.readers; i++)
        if (CPU_ISSET(i, &set))
            c.cpu[index++] = i;
    return c;
}

static void pin(int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    if (sched_setaffinity(0, sizeof(set), &set))
        fail("pin", errno);
}

static bool expected(ssize_t rc, int error)
{
    return rc == (LEGACY ? 0 : -error) && errno == error;
}

static void expect_empty(ufifo_t *fifo)
{
    char byte;
    errno = 0;
    if (!expected(ufifo_get(fifo, &byte, 1), EAGAIN))
        fail("expected empty", errno);
}

static ufifo_t *open_fifo(const config_t *c, unsigned id)
{
    ufifo_init_t init = { .opt = id ? UFIFO_OPT_ATTACH : UFIFO_OPT_ALLOC };
    if (!id) {
        init.alloc.size = CAPACITY;
        init.alloc.max_users = c->slots;
        init.alloc.lock = UFIFO_LOCK_NONE;
        init.alloc.data_mode = UFIFO_DATA_SHARED;
    }
#if !LEGACY
    init.role = id ? UFIFO_ROLE_CONSUMER : UFIFO_ROLE_PRODUCER;
#endif
    ufifo_t *fifo = NULL;
    int rc = ufifo_open(c->name, &init, &fifo);
    if (rc || ufifo_size(fifo) != CAPACITY)
        fail("open or capacity", rc);
#if !LEGACY
    char byte = 0;
    errno = 0;
    ssize_t wrong = id ? ufifo_put(fifo, &byte, 1) : ufifo_get(fifo, &byte, 1);
    if (!expected(wrong, EPERM))
        fail("role", wrong);
#endif
    if (id || LEGACY)
        expect_empty(fifo);
    return fifo;
}

static void signal_phase(unsigned *phase, unsigned value)
{
    __atomic_store_n(phase, value, __ATOMIC_RELEASE);
}

static void await_phase(unsigned *phase, unsigned value)
{
    while (__atomic_load_n(phase, __ATOMIC_ACQUIRE) < value)
        sched_yield();
}

static void send_one(ufifo_t *fifo, void *data, unsigned bytes, worker_t *w)
{
    for (;;) {
        ssize_t rc = ufifo_put(fifo, data, bytes);
        if (rc == bytes) {
            w->calls++;
            return;
        }
        if (!expected(rc, EAGAIN))
            fail("put", rc);
        w->retries++;
        sched_yield();
    }
}

static void read_one(ufifo_t *fifo, unsigned char *data, unsigned bytes, worker_t *w)
{
    unsigned offset = 0;
    while (offset < bytes) {
        ssize_t rc = ufifo_get(fifo, data + offset, bytes - offset);
        if (rc > 0 && rc <= bytes - offset) {
            offset += rc;
            w->calls++;
        } else if (expected(rc, EAGAIN)) {
            w->retries++;
            sched_yield();
        } else {
            fail("get", rc);
        }
    }
}

static void fill(unsigned char *data, unsigned size, unsigned seq)
{
    memset(data, (unsigned char)seq, size);
    memcpy(data, &seq, sizeof(seq));
    memset(data + sizeof(seq), 0, sizeof(ns_t));
    data[size - 1] = (unsigned char)~seq;
}

static void advance_owner(ufifo_t *fifo, const unsigned char *data, const config_t *c, unsigned seq, worker_t *w)
{
    unsigned char own[MAX_BYTES];
    bool sample = seq % STRIDE == STRIDE / 2;
    ns_t start = sample ? now(CLOCK_MONOTONIC) : 0;
    if (ufifo_get(fifo, own, c->bytes) != c->bytes)
        fail("producer self-read", seq);
    if (sample) {
        w->maintenance += now(CLOCK_MONOTONIC) - start;
        w->timed_gets++;
    }
    if (c->mode != MEASURE && memcmp(own, data, c->bytes))
        fail("producer copy", seq);
}

static void publish(ufifo_t *fifo, const config_t *c, worker_t *w, bool full)
{
    unsigned char data[MAX_BYTES] = { 0 };
    for (unsigned seq = 0; seq < c->count; seq++) {
        if (full)
            fill(data, c->bytes, seq);
        memcpy(data, &seq, sizeof(seq));
        data[c->bytes - 1] = (unsigned char)~seq;
        if (c->mode == CORRUPT && seq == 1)
            data[c->bytes / 2] ^= 1;
        if (seq % STRIDE == 0) {
            ns_t stamp = now(CLOCK_MONOTONIC);
            if (full)
                w->latency[seq / STRIDE] = stamp;
            else
                memcpy(data + sizeof(seq), &stamp, sizeof(stamp));
        }
        send_one(fifo, data, c->bytes, w);
        if (LEGACY)
            advance_owner(fifo, data, c, seq, w);
    }
}

static void consume(ufifo_t *fifo, const config_t *c, worker_t *w, worker_t *producer)
{
    bool full = c->mode != MEASURE;
    unsigned char data[MAX_BYTES], reference[MAX_BYTES];
    for (unsigned seq = 0; seq < c->count; seq++) {
        read_one(fifo, data, c->bytes, w);
        ns_t stamp;
        memcpy(&stamp, data + sizeof(seq), sizeof(stamp));
        if (seq % STRIDE == 0)
            w->latency[seq / STRIDE] = now(CLOCK_MONOTONIC) - (full ? producer->latency[seq / STRIDE] : stamp);
        if (memcmp(data, &seq, sizeof(seq)) || data[c->bytes - 1] != (unsigned char)~seq)
            fail("sequence or tail", seq);
        if (full) {
            fill(reference, c->bytes, seq);
            if (memcmp(reference, data, c->bytes))
                fail("payload", seq);
        }
    }
}

static void transfer(ufifo_t *fifo, const config_t *c, group_t *group, unsigned id)
{
    worker_t *w = &group->worker[id];
    ns_t begin = now(CLOCK_PROCESS_CPUTIME_ID);
    if (id)
        consume(fifo, c, w, &group->worker[0]);
    else
        publish(fifo, c, w, c->mode != MEASURE);
    w->finish = now(CLOCK_MONOTONIC);
    w->cpu = now(CLOCK_PROCESS_CPUTIME_ID) - begin;
}

static void reader(config_t c, group_t *group, unsigned id, pid_t parent)
{
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
        fail("lost parent", errno);
    alarm(WATCHDOG);
    pin(c.cpu[id]);
    worker_t *w = &group->worker[id];
    await_phase(&group->phase, id);
    ufifo_t *fifo = open_fifo(&c, id);
    signal_phase(&w->phase, ATTACHED);
    await_phase(&group->phase, WARM);
    config_t warm = c;
    warm.count = WARMUP;
    warm.mode = CHECK;
    consume(fifo, &warm, w, &group->worker[0]);
    w->calls = w->retries = 0;
    signal_phase(&w->phase, WARM);
    await_phase(&group->phase, START);
    transfer(fifo, &c, group, id);
    expect_empty(fifo);
    signal_phase(&w->phase, DONE);
    await_phase(&group->phase, RELEASE);
    if (ufifo_close(fifo))
        fail("reader close", errno);
    _exit(0);
}

static void wait_readers(group_t *group, unsigned readers, unsigned phase)
{
    for (unsigned i = 1; i <= readers; i++) {
        worker_t *w = &group->worker[i];
        while (__atomic_load_n(&w->phase, __ATOMIC_ACQUIRE) < phase) {
            if (waitpid(w->pid, NULL, WNOHANG) != 0)
                fail("reader exited early", i);
            sched_yield();
        }
    }
}

static void launch(group_t *group, const config_t *c)
{
    pid_t parent = getpid();
    group->worker[0].pid = parent;
    for (unsigned i = 1; i <= c->readers; i++) {
        pid_t pid = fork();
        if (pid < 0)
            fail("fork", errno);
        if (!pid)
            reader(*c, group, i, parent);
        group->worker[i].pid = pid;
    }
    pin(c->cpu[0]);
}

static void prepare(group_t *group, config_t c, ufifo_t *fifo)
{
    for (unsigned id = 1; id <= c.readers; id++) {
        signal_phase(&group->phase, id);
        await_phase(&group->worker[id].phase, ATTACHED);
    }
    ufifo_dump(fifo);
    fflush(stdout);
    if (c.mode == STALL)
        pause();
    signal_phase(&group->phase, WARM);
    c.count = WARMUP;
    c.mode = CHECK;
    worker_t *w = &group->worker[0];
    publish(fifo, &c, w, true);
    wait_readers(group, c.readers, WARM);
    w->calls = w->retries = w->maintenance = w->timed_gets = 0;
}

static void finish(group_t *group, unsigned readers, ufifo_t *fifo)
{
    wait_readers(group, readers, DONE);
    signal_phase(&group->phase, RELEASE);
    for (unsigned i = 1; i <= readers; i++) {
        int status;
        pid_t pid = group->worker[i].pid;
        if (waitpid(pid, &status, 0) != pid || status)
            fail("reader exit", i);
    }
    if (ufifo_destroy(fifo))
        fail("destroy", errno);
}

static int compare_ns(const void *a, const void *b)
{
    ns_t left = *(const ns_t *)a, right = *(const ns_t *)b;
    return (left > right) - (left < right);
}

static void print_latency(ns_t *values, unsigned n)
{
    qsort(values, n, sizeof(*values), compare_ns);
    printf("\"p50_ns\":%llu,\"p99_ns\":%llu", values[(n - 1) / 2], values[(99 * n - 1) / 100]);
}

static void report(group_t *group, const config_t *c, ns_t start)
{
    unsigned n = (c->count + STRIDE - 1) / STRIDE;
    worker_t *producer = &group->worker[0];
    ns_t *last = producer->latency;
    memset(last, 0, n * sizeof(*last));
    printf("{\"messages\":%u,\"samples\":%u,\"maintenance_ns\":%llu,\"timed_gets\":%llu,\"workers\":[",
           c->count,
           n,
           producer->maintenance,
           producer->timed_gets);
    for (unsigned i = 0; i <= c->readers; i++) {
        worker_t *w = &group->worker[i];
        printf("%s{\"pid\":%d,\"cpu\":%d,\"loop_cpu_ns\":%llu,\"elapsed_ns\":%llu,\"calls\":%llu,\"retries\":%llu",
               i ? "," : "",
               w->pid,
               c->cpu[i],
               w->cpu,
               w->finish - start,
               w->calls,
               w->retries);
        if (i) {
            for (unsigned j = 0; j < n; j++)
                if (w->latency[j] > last[j])
                    last[j] = w->latency[j];
            printf(",");
            print_latency(w->latency, n);
        }
        printf("}");
    }
    printf("],");
    print_latency(last, n);
    puts("}");
}

int main(int argc, char **argv)
{
    config_t c = parse(argc, argv);
    alarm(WATCHDOG);
    group_t *group = mmap(NULL, sizeof(*group), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (group == MAP_FAILED)
        fail("shared results", errno);
    memset(group, 0, sizeof(*group));
    launch(group, &c);
    ufifo_t *fifo = open_fifo(&c, 0);
    prepare(group, c, fifo);
    ns_t start = now(CLOCK_MONOTONIC);
    signal_phase(&group->phase, START);
    transfer(fifo, &c, group, 0);
    finish(group, c.readers, fifo);
    report(group, &c, start);
    return 0;
}
