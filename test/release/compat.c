#include <ufifo.h>

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <unistd.h>

#define NAME_PREFIX "/ufifo_release_"
enum { RING_SIZE = 64, SNAPSHOT_LIMIT = 4096, FIRST = 17, SECOND = 38 };

static bool fail(const char *step, long result)
{
    fprintf(stderr, "layout=%d step=%s result=%ld\n", EXPECT_LAYOUT, step, result);
    return false;
}

static bool expect_rejection(int rc, ufifo_t *peer)
{
    if (rc == -EPROTO && !peer)
        return true;
    if (rc == 0)
        ufifo_close(peer);
    return fail("expected-EPROTO", rc);
}

static bool attach(const char *name, bool reject, bool append)
{
    ufifo_init_t init = { .opt = UFIFO_OPT_ATTACH, .role = append ? UFIFO_ROLE_PRODUCER : UFIFO_ROLE_CONSUMER };
    ufifo_t *peer = NULL;
    int rc = ufifo_open(name, &init, &peer);
    if (reject)
        return expect_rejection(rc, peer);
    if (rc)
        return fail("attach", rc);

    uint8_t marker = SECOND;
    ssize_t n = append ? ufifo_put(peer, &marker, sizeof(marker)) : 0;
    rc = ufifo_close(peer);
    if (rc)
        return fail("close", rc);
    return !append || n == sizeof(marker) || fail("append", n);
}

static bool run_client(const char *path, const char *operation, const char *name)
{
    pid_t child = fork();
    if (child < 0)
        return fail("fork", errno);
    if (child == 0) {
        execl(path, path, operation, name, (char *)NULL);
        _exit(EXIT_FAILURE);
    }
    int status;
    if (waitpid(child, &status, 0) != child)
        return fail("wait", errno);
    return (WIFEXITED(status) && WEXITSTATUS(status) == 0) || fail(operation, status);
}

static bool reject_foreign(const char *name, const char *foreign)
{
    uint8_t before[SNAPSHOT_LIMIT], after[SNAPSHOT_LIMIT];
    int fd = shm_open(name, O_RDONLY, 0);
    if (fd < 0)
        return fail("snapshot", errno);

    ssize_t size = pread(fd, before, sizeof(before), 0);
    bool rejected = run_client(foreign, "--reject", name);
    ssize_t remaining = pread(fd, after, sizeof(after), 0);
    close(fd);
    if (!rejected)
        return false;
    if (size < (ssize_t)sizeof(uint32_t) || size >= SNAPSHOT_LIMIT || size != remaining)
        return fail("snapshot-size", size);
    uint32_t layout;
    memcpy(&layout, before, sizeof(layout));
    if (layout != EXPECT_LAYOUT)
        return fail("layout", layout);
    return memcmp(before, after, size) == 0 || fail("modified", -EIO);
}

static bool exchange(ufifo_t *owner, const char *name, const char *foreign, const char *local)
{
    uint8_t expected[] = { FIRST, SECOND };
    ssize_t n = ufifo_put(owner, expected, sizeof(expected[0]));
    if (n != sizeof(expected[0]))
        return fail("seed", n);
    if (!run_client(local, "--join", name) || !reject_foreign(name, foreign) || !run_client(local, "--append", name))
        return false;
    uint8_t output[sizeof(expected)];
    n = ufifo_get(owner, output, sizeof(output));
    if (n != sizeof(output) || memcmp(expected, output, sizeof(output)))
        return fail("read-back", n);
    return ufifo_len(owner) == 0 || fail("trailing", -EIO);
}

static bool check_mode(ufifo_data_mode_e mode, const char *foreign, const char *local)
{
    unsigned long long nonce;
    if (getrandom(&nonce, sizeof(nonce), 0) != sizeof(nonce))
        return fail("random", errno);
    char name[UFIFO_NAME_MAX + 1];
    snprintf(name, sizeof(name), NAME_PREFIX "%ld_%016llx", (long)getpid(), nonce);
    ufifo_init_t init = {
        .opt = UFIFO_OPT_ALLOC,
        .alloc = { .size = RING_SIZE, .lock = UFIFO_LOCK_PROCESS, .data_mode = mode, .max_users = 2 },
    };
    ufifo_t *owner = NULL;
    int rc = ufifo_open(name, &init, &owner);
    if (rc)
        return fail("create", rc);
    bool ok = exchange(owner, name, foreign, local);
    rc = ufifo_destroy(owner);
    if (rc)
        return fail("destroy", rc);

    int fd = shm_open(name, O_RDONLY, 0);
    if (fd >= 0)
        close(fd);
    if (fd >= 0 || errno != ENOENT)
        return fail("unlink", fd);
    printf("layout=%d mode=%s result=%s\n",
           EXPECT_LAYOUT,
           mode == UFIFO_DATA_SOLE ? "sole" : "shared",
           ok ? "passed" : "failed");
    return ok;
}

static bool check_version(void)
{
    ufifo_version_t version;
    int rc = ufifo_get_version_info(NULL, &version);
    if (rc)
        return fail("version", rc);
    return version.major == 2 || fail("major", version.major);
}

int main(int argc, char **argv)
{
    if (argc != 3 || signal(SIGCHLD, SIG_DFL) == SIG_ERR || !check_version())
        return EXIT_FAILURE;
    bool reject = strcmp(argv[1], "--reject") == 0;
    bool append = strcmp(argv[1], "--append") == 0;
    if (reject || append || strcmp(argv[1], "--join") == 0) {
        if (strncmp(argv[2], NAME_PREFIX, strlen(NAME_PREFIX)))
            return EXIT_FAILURE;
        return !attach(argv[2], reject, append);
    }
    if (!check_mode(UFIFO_DATA_SOLE, argv[1], argv[2]))
        return EXIT_FAILURE;
    return check_mode(UFIFO_DATA_SHARED, argv[1], argv[2]) ? EXIT_SUCCESS : EXIT_FAILURE;
}
