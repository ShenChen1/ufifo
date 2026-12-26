#include <future>

#include "ufifo_test_support.hpp"

#include <dirent.h>

extern "C" {
#include "ufifo_predicate.h"
}

namespace {

ufifo_t *OpenWaitTestFifo(const char *prefix, size_t size, ufifo_lock_e lock = UFIFO_LOCK_THREAD)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = size;
    init.alloc.force = 1;
    init.alloc.lock = lock;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.max_users = 1;

    ufifo_t *fifo = nullptr;
    const std::string name = GenerateName(prefix);
    EXPECT_EQ(0, ufifo_open(name.c_str(), &init, &fifo));
    return fifo;
}

size_t CountOpenEventFds()
{
    DIR *directory = opendir("/proc/self/fd");
    EXPECT_NE(nullptr, directory);
    if (!directory)
        return 0;

    size_t count = 0;
    while (const dirent *entry = readdir(directory)) {
        if (entry->d_name[0] == '.')
            continue;
        const std::string path = std::string("/proc/self/fd/") + entry->d_name;
        char target[128] = {};
        const ssize_t length = readlink(path.c_str(), target, sizeof(target) - 1);
        if (length > 0 && std::string(target, static_cast<size_t>(length)) == "anon_inode:[eventfd]")
            count++;
    }
    closedir(directory);
    return count;
}

ufifo_init_t MakeCoreOptions(ufifo_lock_e lock, ufifo_data_mode_e mode)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = lock;
    init.alloc.data_mode = mode;
    init.alloc.max_users = 2;
    return init;
}

std::future<ssize_t> StartTimedRead(ufifo_t *fifo, std::chrono::milliseconds timeout)
{
    return std::async(std::launch::async, [fifo, timeout] {
        char output = 0;
        return ufifo_get_timeout(fifo, &output, 1, timeout.count());
    });
}

void CheckTimeoutBeforeUnlock(ufifo_t *fifo, std::future<ssize_t> &waiter)
{
    const auto completion = waiter.wait_for(TEST_PROCESS_TIMEOUT);
    EXPECT_EQ(0, pthread_mutex_unlock(&fifo->ctrl->data_mutex));
    EXPECT_EQ(std::future_status::ready, completion);
    EXPECT_EQ(-ETIMEDOUT, waiter.get());
}

enum class SharedCapacityChange { CloseReader, ResetAll };

void CheckSharedCapacityWakesWriter(SharedCapacityChange change)
{
    constexpr size_t kCapacity = 128;
    constexpr long kWriterTimeoutMs = 3000;
    const std::string name = GenerateName("shared_capacity_wakeup");
    ufifo_init_t init = MakeCoreOptions(UFIFO_LOCK_THREAD, UFIFO_DATA_SHARED);
    init.alloc.size = kCapacity;
    ufifo_t *writer = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &writer));

    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &reader));

    // Duplex writers must advance their own cursor; the reader holds capacity.
    char data[kCapacity / 2] = {};
    for (size_t offset = 0; offset < kCapacity; offset += sizeof(data)) {
        ASSERT_EQ(sizeof(data), ufifo_put(writer, data, sizeof(data)));
        ASSERT_EQ(1, ufifo_skip(writer));
    }
    ASSERT_EQ(-EAGAIN, ufifo_put(writer, data, 1));

    ssize_t writer_result = -EINPROGRESS;
    std::thread blocked_writer([&] {
        char value = 'x';
        writer_result = ufifo_put_timeout(writer, &value, 1, kWriterTimeoutMs);
    });
    const bool armed = WaitForWaitWordArm(__ufifo_tx_wait_word(writer));
    int publish_result = -ETIMEDOUT;
    if (armed) {
        if (change == SharedCapacityChange::CloseReader) {
            publish_result = ufifo_close(reader);
            if (publish_result == 0)
                reader = nullptr;
        } else {
            publish_result = ufifo_reset(writer);
        }
    }
    blocked_writer.join();

    EXPECT_TRUE(armed);
    EXPECT_EQ(0, publish_result);
    EXPECT_EQ(1, writer_result);
    if (reader != nullptr) {
        EXPECT_EQ(0, ufifo_close(reader));
    }
    EXPECT_EQ(0, ufifo_destroy(writer));
}

} // namespace

TEST(UfifoWaitIntegrationTest, PutWakesBlockedReader)
{
    ufifo_t *fifo = OpenWaitTestFifo("wait_reader", 64);
    ASSERT_NE(nullptr, fifo);

    char received = 0;
    std::thread reader([&] { EXPECT_EQ(1u, ufifo_get_block(fifo, &received, 1)); });
    const bool armed = WaitForWaitWordArm(__ufifo_rx_wait_word(fifo));

    const char sent = 'x';
    EXPECT_EQ(1u, ufifo_put(fifo, const_cast<char *>(&sent), 1));
    reader.join();
    EXPECT_TRUE(armed);

    EXPECT_EQ(sent, received);
    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoWaitIntegrationTest, GetWakesBlockedWriter)
{
    ufifo_t *fifo = OpenWaitTestFifo("wait_writer", 64);
    ASSERT_NE(nullptr, fifo);

    char fill[64] = {};
    ASSERT_EQ(sizeof(fill), ufifo_put(fifo, fill, sizeof(fill)));

    char pending = 'x';
    std::thread writer([&] { EXPECT_EQ(1u, ufifo_put_block(fifo, &pending, 1)); });
    const bool armed = WaitForWaitWordArm(__ufifo_tx_wait_word(fifo));

    char received = 0;
    EXPECT_EQ(1u, ufifo_get(fifo, &received, 1));
    writer.join();
    EXPECT_TRUE(armed);

    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoWaitIntegrationTest, ArmedWriterUsesStrictSpaceRecheck)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_NONE;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.max_users = 1;

    const std::string name = GenerateName("wait_writer_recheck");
    ufifo_t *fifo = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &fifo));

    char data[64] = {};
    ASSERT_EQ(sizeof(data), ufifo_put(fifo, data, sizeof(data)));
    ASSERT_EQ(0U, __ufifo_tx_available_fast(fifo));

    __ufifo_wait_arm(__ufifo_tx_wait_word(fifo));
    ufifo_atomic_store_release(fifo->kfifo.out, 1);
    ASSERT_EQ(1U, ufifo_atomic_load_acquire(__ufifo_tx_wait_word(fifo)) & 1U);
    EXPECT_EQ(1U, __ufifo_tx_available_after_arm(fifo));
    __ufifo_wait_notify(__ufifo_tx_wait_word(fifo));

    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoWaitIntegrationTest, LockFreeGetWakesBlockedWriter)
{
    ufifo_t *fifo = OpenWaitTestFifo("wait_lock_free_writer", 64, UFIFO_LOCK_NONE);
    ASSERT_NE(nullptr, fifo);

    char data[64] = {};
    ASSERT_EQ(sizeof(data), ufifo_put(fifo, data, sizeof(data)));

    std::atomic<ssize_t> writer_result{ -EINPROGRESS };
    char pending = 'x';
    std::thread writer([&] { writer_result.store(ufifo_put_timeout(fifo, &pending, 1, 2000)); });
    const bool armed = WaitForWaitWordArm(__ufifo_tx_wait_word(fifo));

    EXPECT_EQ(1, ufifo_get(fifo, data, 1));
    writer.join();
    EXPECT_TRUE(armed);

    EXPECT_EQ(1, writer_result.load());
    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoWaitIntegrationTest, TimedOutArmIsClearedByNextPublish)
{
    ufifo_t *fifo = OpenWaitTestFifo("wait_timeout", 64);
    ASSERT_NE(nullptr, fifo);

    char received = 0;
    errno = 0;
    EXPECT_EQ(-ETIMEDOUT, ufifo_get_timeout(fifo, &received, 1, 20));
    EXPECT_EQ(ETIMEDOUT, errno);
    EXPECT_EQ(1U, ufifo_atomic_load_acquire(__ufifo_rx_wait_word(fifo)) & 1U);

    char sent = 'x';
    EXPECT_EQ(1u, ufifo_put(fifo, &sent, 1));
    EXPECT_EQ(0U, ufifo_atomic_load_acquire(__ufifo_rx_wait_word(fifo)) & 1U);

    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoWaitIntegrationTest, NoWaiterPublishLeavesWaitWordsIdle)
{
    ufifo_t *fifo = OpenWaitTestFifo("wait_idle", 64);
    ASSERT_NE(nullptr, fifo);

    char value = 'x';
    ASSERT_EQ(1u, ufifo_put(fifo, &value, 1));
    EXPECT_EQ(0U, ufifo_atomic_load_acquire(__ufifo_rx_wait_word(fifo)));

    ASSERT_EQ(1u, ufifo_get(fifo, &value, 1));
    EXPECT_EQ(0U, ufifo_atomic_load_acquire(__ufifo_tx_wait_word(fifo)));

    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoWaitIntegrationTest, SharedHandlesUseOneReceiveEpoch)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_NONE;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.max_users = 2;

    const std::string name = GenerateName("wait_shared_epoch");
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &reader));

    EXPECT_EQ(1U, __ufifo_wait_arm(__ufifo_rx_wait_word(owner)));
    EXPECT_EQ(1U, ufifo_atomic_load_acquire(__ufifo_rx_wait_word(reader)));
    __ufifo_wait_notify(__ufifo_rx_wait_word(reader));
    EXPECT_EQ(2U, ufifo_atomic_load_acquire(__ufifo_rx_wait_word(owner)));

    EXPECT_EQ(0, ufifo_close(reader));
    EXPECT_EQ(0, ufifo_destroy(owner));
}

TEST(UfifoWaitIntegrationTest, SharedWriterEpochAdvancesOnlyWithCapacity)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_NONE;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.max_users = 2;

    const std::string name = GenerateName("wait_shared_capacity");
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &reader));

    char value = 'x';
    ASSERT_EQ(1, ufifo_put(owner, &value, 1));
    const uint32_t armed_tx_epoch = __ufifo_wait_arm(__ufifo_tx_wait_word(owner));
    ASSERT_EQ(1, ufifo_get(owner, &value, 1));
    EXPECT_EQ(armed_tx_epoch, ufifo_atomic_load_acquire(__ufifo_tx_wait_word(owner)));
    ASSERT_EQ(1, ufifo_get(reader, &value, 1));
    EXPECT_EQ(armed_tx_epoch + 1U, ufifo_atomic_load_acquire(__ufifo_tx_wait_word(owner)));

    EXPECT_EQ(0, ufifo_close(reader));
    EXPECT_EQ(0, ufifo_destroy(owner));
}

TEST(UfifoWaitIntegrationTest, CoreOpenDoesNotCreateEventFds)
{
    const size_t before = CountOpenEventFds();
    ufifo_t *fifo = OpenWaitTestFifo("wait_no_eventfd", 64);
    ASSERT_NE(nullptr, fifo);

    EXPECT_EQ(before, CountOpenEventFds());

    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST_F(EdgeCaseTest, ReaderCloseWakesBlockedWriter)
{
    CheckSharedCapacityWakesWriter(SharedCapacityChange::CloseReader);
}

TEST_F(EdgeCaseTest, ResetWakesBlockedWriter)
{
    CheckSharedCapacityWakesWriter(SharedCapacityChange::ResetAll);
}

TEST_F(EdgeCaseTest, DeadReaderReapWakesBlockedWriter)
{
    constexpr long kWriterTimeoutMs = 3000;
    const auto name = GenerateName("wr_wakeup");
    ufifo_init_t init = MakeCoreOptions(UFIFO_LOCK_PROCESS, UFIFO_DATA_SHARED);
    init.role = UFIFO_ROLE_PRODUCER;
    init.alloc.max_users = 1;
    ufifo_t *writer = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &writer));
    std::unique_ptr<ufifo_t, decltype(&ufifo_destroy)> owner(writer, ufifo_destroy);

    TestPipe ready;
    ASSERT_EQ(0, TestPipe::Create(&ready));
    const pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        ready.CloseRead();
        ufifo_init_t attach = {};
        attach.opt = UFIFO_OPT_ATTACH;
        attach.role = UFIFO_ROLE_CONSUMER;
        ufifo_t *reader = nullptr;
        if (ufifo_open(name.c_str(), &attach, &reader) != 0 || ready.WriteByte('R') != 0)
            _exit(1);
        // Abandon the only reader slot once the real writer has armed TX.
        _exit(WaitForWaitWordArm(__ufifo_tx_wait_word(reader), TEST_PROCESS_TIMEOUT) ? 0 : 2);
    }
    ChildProcess child(pid);
    ready.CloseWrite();
    char signal = 0;
    ASSERT_EQ(0, ready.ReadByteUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &signal));
    ASSERT_EQ('R', signal);

    std::vector<char> fill(init.alloc.size);
    ASSERT_EQ(fill.size(), ufifo_put(writer, fill.data(), fill.size()));
    const auto *tx = __ufifo_tx_wait_word(writer);
    ASSERT_EQ(0U, ufifo_atomic_load_acquire(tx));
    ASSERT_EQ(0U, __ufifo_tx_available_fast(writer));

    ssize_t result = -EINPROGRESS;
    std::thread blocked_writer([&] {
        char pending = 'w';
        result = ufifo_put_timeout(writer, &pending, 1, kWriterTimeoutMs);
    });
    int status = 0;
    const int exit_result = child.WaitUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &status);
    EXPECT_EQ(0, exit_result);
    EXPECT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);
    EXPECT_TRUE(ufifo_atomic_load_acquire(&writer->ctrl->users[0].active));
    EXPECT_EQ(UFIFO_WAIT_ARMED, ufifo_atomic_load_acquire(tx));

    // Process exit alone does not notify TX. Another write under pressure reaps the slot.
    char trigger = 't';
    const ssize_t triggered = ufifo_put(writer, &trigger, 1);
    blocked_writer.join();
    EXPECT_EQ(1, triggered);
    EXPECT_EQ(1, result);
    EXPECT_FALSE(ufifo_atomic_load_acquire(&writer->ctrl->users[0].active));
    EXPECT_EQ(0U, writer->ctrl->num_users);
    EXPECT_EQ(UFIFO_WAIT_ARMED + 1U, ufifo_atomic_load_acquire(tx));
    EXPECT_EQ(fill.size() + 2, ufifo_atomic_load_acquire(writer->kfifo.in));
}

TEST(UfifoCoreRegressionTest, TimeoutIncludesInitialDataLockWait)
{
    ufifo_t *fifo = OpenWaitTestFifo("timeout_initial_lock", 64, UFIFO_LOCK_PROCESS);
    ASSERT_NE(nullptr, fifo);
    char input = 'x';
    ASSERT_EQ(1, ufifo_put(fifo, &input, 1));
    ASSERT_EQ(0, pthread_mutex_lock(&fifo->ctrl->data_mutex));
    constexpr std::chrono::milliseconds kInitialLockTimeout{100};
    auto waiter = StartTimedRead(fifo, kInitialLockTimeout);
    CheckTimeoutBeforeUnlock(fifo, waiter);
    EXPECT_EQ(1, ufifo_len(fifo));
    EXPECT_EQ(0, ufifo_destroy(fifo));
}

TEST(UfifoCoreRegressionTest, TimeoutIncludesDataLockReacquire)
{
    ufifo_t *fifo = OpenWaitTestFifo("timeout_relock", 64, UFIFO_LOCK_PROCESS);
    ASSERT_NE(nullptr, fifo);
    constexpr std::chrono::seconds kArmTimeout{1};
    auto waiter = StartTimedRead(fifo, 2 * kArmTimeout);
    auto *rx = __ufifo_rx_wait_word(fifo);
    const bool armed = WaitForWaitWordArm(rx, kArmTimeout);
    const int lock_result = armed ? pthread_mutex_lock(&fifo->ctrl->data_mutex) : EINVAL;
    if (lock_result == 0) {
        EXPECT_EQ(std::future_status::timeout, waiter.wait_for(std::chrono::milliseconds::zero()));
        __ufifo_wait_notify(rx);
        CheckTimeoutBeforeUnlock(fifo, waiter);
    } else {
        waiter.wait();
    }
    EXPECT_TRUE(armed);
    EXPECT_EQ(0, lock_result);
    EXPECT_EQ(0, ufifo_destroy(fifo));
}
