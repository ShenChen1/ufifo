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
bool replace_before_lock;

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
        replace_before_lock = false;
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
    replace_before_lock = true;
    EXPECT_EQ(-EAGAIN, ufifo_open(name.c_str(), &init, &original));
    EXPECT_EQ(nullptr, original);
    CheckReplacement();
}

} // namespace

extern "C" int __real___ufifo_lifetime_lock_exclusive(int fd, bool wait);
extern "C" int __wrap___ufifo_lifetime_lock_exclusive(int fd, bool wait)
{
    if (wait && replace_before_lock) {
        replace_before_lock = false;
        Replace();
    }
    return __real___ufifo_lifetime_lock_exclusive(fd, wait);
}
