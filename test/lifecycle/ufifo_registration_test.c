#include "ufifo_internal.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/prctl.h>
#include <sys/wait.h>

/* Only this test instruments slot publication in the registration unit. */
enum { EXIT_REGISTER = 10, EXIT_UNREGISTER };
static bool exit_after_active;
static bool advance_pending;
static bool cross_half_range;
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

static void before_publish(bool active)
{
    if (!advance_pending)
        return;
    if (cross_half_range && active) {
        /* No active readers yet. Model the writer advancing past half the counter range. */
        const size_t position = SIZE_MAX / 2 + 1 + writer->shm_size;
        ufifo_atomic_store_relaxed(writer->kfifo.in, position);
        ufifo_atomic_store_relaxed(writer->kfifo.out, position);
        return;
    }
    advance_pending = false;
    advance_writer();
}

#undef ufifo_atomic_store_release
#define ufifo_atomic_store_release(p, value)                      \
    do {                                                          \
        const bool active = _Generic((p), bool *: 1, default: 0); \
        before_publish(active);                                   \
        __atomic_store_n((p), (value), __ATOMIC_RELEASE);         \
        if (active && exit_after_active)                          \
            _exit((value) ? EXIT_REGISTER : EXIT_UNREGISTER);     \
    } while (0)
#include "../../src/ufifo_init.c"

static bool reject_control_lock;
static pthread_mutex_t *orphaned_mutex;

int __real_pthread_mutex_lock(pthread_mutex_t *mutex);
int __wrap_pthread_mutex_lock(pthread_mutex_t *mutex)
{
    if (reject_control_lock && mutex == &writer->ctrl->ctrl_mutex)
        return ENOTRECOVERABLE;
    /* After waitpid no contender remains. Never hang on a missing owner-death notification. */
    if (mutex == orphaned_mutex)
        return pthread_mutex_trylock(mutex);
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
    return ufifo_put(writer, payload, sizeof(output)) == sizeof(output) && ufifo_put(writer, payload, 1) == -EAGAIN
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
    advance_pending = true;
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

static bool exited_with(pid_t pid, int expected)
{
    int status;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited < 0 && errno == EINTR);
    return waited > 0 && WIFEXITED(status) && WEXITSTATUS(status) == expected;
}

static bool interrupt_reader(const char *name, bool joining)
{
    pid_t pid = fork();
    if (pid < 0)
        return false;
    if (!pid) {
        ufifo_init_t init = { .opt = UFIFO_OPT_ATTACH, .role = UFIFO_ROLE_CONSUMER };
        ufifo_t *reader = NULL;
        exit_after_active = joining;
        if (ufifo_open(name, &init, &reader))
            _exit(EXIT_FAILURE);
        exit_after_active = true;
        ufifo_close(reader);
        _exit(EXIT_FAILURE);
    }
    const bool interrupted = exited_with(pid, joining ? EXIT_REGISTER : EXIT_UNREGISTER);
    orphaned_mutex = &writer->ctrl->ctrl_mutex;
    return interrupted;
}

static bool recover_control(bool joining)
{
    ufifo_ctrl_t *ctrl = writer->ctrl;
    /* The child has changed active but died before updating num_users. */
    if (ufifo_atomic_load_acquire(&ctrl->users[1].active) != joining || ctrl->num_users != (joining ? 1U : 2U))
        return false;
    const int rc = __ufifo_ctrl_lock(writer);
    if (rc) {
        fprintf(stderr, "operation=recover_control result=%d\n", rc);
        return false;
    }
    orphaned_mutex = NULL;
    const bool recovered = ctrl->num_users == 1 && ufifo_atomic_load_acquire(&ctrl->users[0].active)
                           && !ufifo_atomic_load_acquire(&ctrl->users[1].active);
    return __ufifo_ctrl_unlock(writer) == 0 && recovered;
}

static bool check_backlog(const char *name)
{
    ufifo_init_t init = { .opt = UFIFO_OPT_ATTACH, .role = UFIFO_ROLE_CONSUMER };
    ufifo_t *replacement = NULL;
    if (ufifo_open(name, &init, &replacement))
        return false;
    char output[4];
    char next = 'N';
    const bool preserved =
        writer->ctrl->num_users == 2 && ufifo_len(replacement) == 0 && ufifo_put(writer, &next, 1) == -EAGAIN
        && ufifo_get(writer, output, sizeof(output)) == sizeof(output) && !memcmp(output, "abcd", sizeof(output));
    const bool delivered =
        preserved && ufifo_put(writer, &next, 1) == 1 && ufifo_get(replacement, output, 1) == 1 && output[0] == next;
    return ufifo_close(replacement) == 0 && delivered;
}

static bool check_owner_death(bool joining)
{
    char name[UFIFO_NAME_MAX + 1];
    snprintf(name, sizeof(name), "/ufifo_interrupted_%ld", (long)getpid());
    char data[] = "abcd";
    ufifo_init_t init = { .opt = UFIFO_OPT_ALLOC,
                          .role = UFIFO_ROLE_DUPLEX,
                          .alloc = { .size = sizeof(data) - 1,
                                     .max_users = 2,
                                     .data_mode = UFIFO_DATA_SHARED,
                                     .lock = UFIFO_LOCK_PROCESS } };
    if (ufifo_open(name, &init, &writer))
        return false;
    bool ok = ufifo_put(writer, data, sizeof(data) - 1) == sizeof(data) - 1 && interrupt_reader(name, joining)
              && recover_control(joining) && check_backlog(name);
    return ufifo_destroy(writer) == 0 && ok;
}

static void leave_inherited_slot(const char *name, int gate[2])
{
    close(gate[1]);
    ufifo_init_t init = { .opt = UFIFO_OPT_ATTACH, .role = UFIFO_ROLE_CONSUMER };
    ufifo_t *reader = NULL;
    if (ufifo_open(name, &init, &reader))
        _exit(EXIT_FAILURE);
    pid_t holder = fork();
    if (holder != 0)
        _exit(holder < 0 ? EXIT_FAILURE : EXIT_SUCCESS);

    char byte;
    if (ufifo_get(reader, &byte, 1) != -ECHILD)
        _exit(EXIT_FAILURE);
    _exit(read(gate[0], &byte, 1) == 0 ? EXIT_SUCCESS : EXIT_FAILURE);
}

static bool slot_held(const char *name)
{
    char data[] = "abcd";
    ufifo_init_t init = { .opt = UFIFO_OPT_ATTACH, .role = UFIFO_ROLE_CONSUMER };
    ufifo_t *extra = NULL;
    int rc = ufifo_open(name, &init, &extra);
    if (!rc)
        ufifo_close(extra);
    return rc == -ENOSPC && !extra && ufifo_put(writer, data, sizeof(data) - 1) == sizeof(data) - 1
           && ufifo_put(writer, data, 1) == -EAGAIN;
}

static bool check_last_reference(const char *name)
{
    int gate[2];
    if (pipe(gate))
        return false;
    pid_t reader = fork();
    if (!reader)
        leave_inherited_slot(name, gate);
    close(gate[0]);
    const bool joined = reader > 0 && exited_with(reader, EXIT_SUCCESS);
    const bool held = joined && slot_held(name);
    close(gate[1]);
    /* Only the one adopted child can remain in this isolated test process. */
    const bool released = exited_with(-1, EXIT_SUCCESS);
    if (!held || !released)
        return false;
    char next = 'x';
    return ufifo_put(writer, &next, 1) == 1 && writer->ctrl->num_users == 0;
}

static bool check_inherited(void)
{
    if (prctl(PR_SET_CHILD_SUBREAPER, 1))
        return false;
    char name[UFIFO_NAME_MAX + 1];
    snprintf(name, sizeof(name), "/ufifo_inherited_%ld", (long)getpid());
    ufifo_init_t init = { .opt = UFIFO_OPT_ALLOC,
                          .role = UFIFO_ROLE_PRODUCER,
                          .alloc = {
                              .size = 4, .max_users = 1, .data_mode = UFIFO_DATA_SHARED, .lock = UFIFO_LOCK_NONE } };
    if (ufifo_open(name, &init, &writer))
        return false;
    bool ok = check_last_reference(name);
    return ufifo_destroy(writer) == 0 && ok;
}

static int check_exit_mode(const char *mode)
{
    if (signal(SIGCHLD, SIG_DFL) == SIG_ERR)
        return EXIT_FAILURE;
    bool ok;
    if (!strcmp(mode, "inherited"))
        ok = check_inherited();
    else if (!strcmp(mode, "register") || !strcmp(mode, "unregister"))
        ok = check_owner_death(!strcmp(mode, "register"));
    else
        return EXIT_FAILURE;
    if (ok)
        return EXIT_SUCCESS;
    fprintf(stderr, "operation=%s result=failed\n", mode);
    return EXIT_FAILURE;
}

int main(int argc, char **argv)
{
    if (argc == 2)
        return check_exit_mode(argv[1]);
    if (argc != 1)
        return EXIT_FAILURE;

    bool ok = true;
    for (ufifo_lock_e lock = UFIFO_LOCK_NONE; lock < UFIFO_LOCK_MAX; ++lock)
        if (!check_mode(lock))
            ok = false;
    cross_half_range = true;
    return check_mode(UFIFO_LOCK_NONE) && ok ? EXIT_SUCCESS : EXIT_FAILURE;
}
