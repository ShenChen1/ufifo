#include "ufifo.h"
#include <cerrno>
#include <gtest/gtest.h>
#include <string>
#include <sys/mman.h>
#include <unistd.h>

namespace {

constexpr size_t kOriginalSize = 64;
constexpr size_t kReplacementSize = 128;
std::string name;
ufifo_t *replacement;
enum class Schedule { Normal, Replace, Interrupt, FailResize };
Schedule schedule;
int failed_fd = -1;

ufifo_init_t Producer(size_t size, bool force)
{
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.role = UFIFO_ROLE_PRODUCER;
    init.alloc.size = size;
    init.alloc.max_users = 1;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.force = force;
    return init;
}

void Replace()
{
    const auto init = Producer(kReplacementSize, true);
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &replacement));
}

class UfifoCreationTest : public testing::Test {
  protected:
    ufifo_t *original = nullptr;
    ufifo_t *reader = nullptr;

    void SetUp() override
    {
        name = "/ufifo_creation_" + std::to_string(getpid());
        replacement = nullptr;
    }

    void TearDown() override
    {
        schedule = Schedule::Normal;
        failed_fd = -1;
        if (reader) {
            EXPECT_EQ(0, ufifo_close(reader));
        }
        if (original) {
            EXPECT_EQ(0, ufifo_close(original));
        }
        if (replacement) {
            EXPECT_EQ(0, ufifo_destroy(replacement));
        }
    }

    void CheckReplacement()
    {
        ASSERT_NE(nullptr, replacement);
        ufifo_init_t attach{};
        attach.opt = UFIFO_OPT_ATTACH;
        attach.role = UFIFO_ROLE_CONSUMER;
        ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &reader));
        ASSERT_EQ(kReplacementSize, ufifo_size(reader));
        char input = 'N', output = 0;
        ASSERT_EQ(1, ufifo_put(replacement, &input, 1));
        ASSERT_EQ(1, ufifo_get(reader, &output, 1));
        EXPECT_EQ(input, output);
    }
};

TEST_F(UfifoCreationTest, RejectsReplacementBeforeInitialLock)
{
    const auto init = Producer(kOriginalSize, false);
    schedule = Schedule::Replace;
    EXPECT_EQ(-EAGAIN, ufifo_open(name.c_str(), &init, &original));
    EXPECT_EQ(nullptr, original);
    CheckReplacement();
}

TEST_F(UfifoCreationTest, InterruptedLockLeavesNewObjectIntact)
{
    const auto init = Producer(kOriginalSize, false);
    schedule = Schedule::Interrupt;
    EXPECT_EQ(-EINTR, ufifo_open(name.c_str(), &init, &original));
    EXPECT_EQ(nullptr, original);
    CheckReplacement();
}

TEST_F(UfifoCreationTest, ResizeFailureCannotUnlinkAfterClose)
{
    const auto init = Producer(kOriginalSize, false);
    schedule = Schedule::FailResize;
    EXPECT_EQ(-ENOSPC, ufifo_open(name.c_str(), &init, &original));
    EXPECT_EQ(nullptr, original);
    CheckReplacement();
}

} // namespace

extern "C" int __real___ufifo_lifetime_lock_exclusive(int fd, bool wait);
extern "C" int __wrap___ufifo_lifetime_lock_exclusive(int fd, bool wait)
{
    if (wait && (schedule == Schedule::Replace || schedule == Schedule::Interrupt)) {
        const bool interrupt = schedule == Schedule::Interrupt;
        schedule = Schedule::Normal;
        Replace();
        if (interrupt)
            return -EINTR;
    }
    return __real___ufifo_lifetime_lock_exclusive(fd, wait);
}

extern "C" int __real_ftruncate(int fd, off_t length);
extern "C" int __wrap_ftruncate(int fd, off_t length)
{
    if (schedule != Schedule::FailResize)
        return __real_ftruncate(fd, length);
    schedule = Schedule::Normal;
    failed_fd = fd;
    errno = ENOSPC;
    return -1;
}

extern "C" int __real_close(int fd);
extern "C" int __wrap_close(int fd)
{
    const int rc = __real_close(fd);
    if (fd >= 0 && fd == failed_fd) {
        failed_fd = -1;
        Replace();
    }
    return rc;
}
