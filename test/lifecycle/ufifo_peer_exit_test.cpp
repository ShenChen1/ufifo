#include "ufifo_test_support.hpp"

namespace {

[[noreturn]] void LeaveSlotWhenArmed(const std::string &name, TestPipe &ready)
{
    ready.CloseRead();
    ufifo_init_t attach{};
    attach.opt = UFIFO_OPT_ATTACH;
    attach.role = UFIFO_ROLE_CONSUMER;
    ufifo_t *reader = nullptr;
    if (ufifo_open(name.c_str(), &attach, &reader))
        _exit(1);
    if (ready.WriteByte('R'))
        _exit(2);
    _exit(WaitForWaitWordArm(__ufifo_tx_wait_word(reader), TEST_PROCESS_TIMEOUT) ? 0 : 3);
}

} // namespace

TEST(UfifoLifetimeTest, RetryAfterSilentReaderExitPreservesLiveBacklog)
{
    constexpr long kTimeoutMs = 500;
    const auto name = GenerateName("silent_exit");
    UfifoTestAdapter queue(DataFormat::BYTESTREAM, DataMode::SHARED, UFIFO_LOCK_NONE, name);
    ASSERT_EQ(0, queue.Create(4, 2, UFIFO_ROLE_PRODUCER));
    auto *writer = queue.GetMainHandle();
    ufifo_t *live = nullptr;
    ASSERT_EQ(0, queue.Attach(&live, UFIFO_ROLE_CONSUMER));

    TestPipe ready;
    ASSERT_EQ(0, TestPipe::Create(&ready));
    const auto pid = fork();
    ASSERT_GE(pid, 0);
    if (!pid)
        LeaveSlotWhenArmed(name, ready);
    ChildProcess child(pid);
    ready.CloseWrite();
    char signal = 0;
    ASSERT_EQ(0, ready.ReadByteUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &signal));
    ASSERT_EQ('R', signal);

    char input[] = "abcdefg";
    char output[4]{};
    ASSERT_EQ(4, ufifo_put(writer, input, 4));
    ASSERT_EQ(3, ufifo_get(live, output, 3));
    EXPECT_EQ(0, memcmp(input, output, 3));
    std::atomic<bool> finished{ false };
    ssize_t result = 0;
    int error = 0;
    std::thread blocked([&] {
        result = ufifo_put_timeout(writer, input + 4, 2, kTimeoutMs);
        error = errno;
        finished = true;
    });
    int status = 0;
    const int waited = child.WaitUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &status);
    const bool exited_before_return = !finished;
    blocked.join();
    ASSERT_EQ(0, waited);
    ASSERT_TRUE(exited_before_return);
    ASSERT_EQ(-ETIMEDOUT, result);
    EXPECT_EQ(ETIMEDOUT, error);
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));
    EXPECT_EQ(2U, writer->ctrl->num_users);
    ASSERT_EQ(1, ufifo_len(live));

    ASSERT_EQ(2, ufifo_put(writer, input + 4, 2));
    ASSERT_EQ(1U, writer->ctrl->num_users);
    ufifo_t *replacement = nullptr;
    ASSERT_EQ(0, queue.Attach(&replacement, UFIFO_ROLE_CONSUMER));
    EXPECT_NE(live->user_id, replacement->user_id);
    EXPECT_EQ(-EAGAIN, ufifo_get(replacement, output, sizeof(output)));
    ASSERT_EQ(1, ufifo_put(writer, input + 6, 1));
    EXPECT_EQ(-EAGAIN, ufifo_put(writer, input, 1));
    ASSERT_EQ(4, ufifo_get(live, output, sizeof(output)));
    EXPECT_EQ(0, memcmp(output, "defg", 4));
    ASSERT_EQ(1, ufifo_get(replacement, output, sizeof(output)));
    EXPECT_EQ('g', output[0]);
}

namespace {

[[noreturn]] void HoldDataLock(const std::string &name, TestPipe &ready, TestPipe &gate)
{
    ready.CloseRead();
    gate.CloseWrite();
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ATTACH;
    init.role = UFIFO_ROLE_PRODUCER;
    ufifo_t *holder = nullptr;
    if (ufifo_open(name.c_str(), &init, &holder))
        _exit(1);
    if (!WaitForWaitWordArm(__ufifo_tx_wait_word(holder), TEST_PROCESS_TIMEOUT))
        _exit(2);
    if (__ufifo_data_lock(holder))
        _exit(3);
    if (ready.WriteByte('L'))
        _exit(4);
    char unused;
    _exit(gate.ReadByteUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &unused) == -EPIPE ? 0 : 5);
}

void CheckNewGeneration(const std::string &name, char value)
{
    UfifoTestAdapter old(DataFormat::BYTESTREAM, DataMode::SOLE, UFIFO_LOCK_PROCESS, name);
    ASSERT_EQ(0, old.Create(4));
    auto *stale = old.GetMainHandle();
    ASSERT_EQ(0, shm_unlink(name.c_str()));
    UfifoTestAdapter current(DataFormat::BYTESTREAM, DataMode::SOLE, UFIFO_LOCK_PROCESS, name);
    ASSERT_EQ(0, current.Create(8, 2));
    ASSERT_EQ(-ESTALE, old.Detach(stale));
    EXPECT_EQ(ESTALE, errno);
    EXPECT_EQ(0, ufifo_close(stale));
    ufifo_t *reader = nullptr;
    ASSERT_EQ(0, current.Attach(&reader, UFIFO_ROLE_CONSUMER));
    EXPECT_EQ(8, ufifo_size(reader));
    ASSERT_EQ(1, ufifo_put(current.GetMainHandle(), &value, 1));
    char received = 0;
    ASSERT_EQ(1, ufifo_get(reader, &received, 1));
    EXPECT_EQ(value, received);
    EXPECT_EQ(0, current.Detach(reader));
    EXPECT_EQ(0, current.Detach(current.GetMainHandle()));
    const int fd = shm_open(name.c_str(), O_RDONLY, 0);
    const int error = errno;
    if (fd >= 0)
        close(fd);
    ASSERT_EQ(-1, fd);
    EXPECT_EQ(ENOENT, error);
}

} // namespace

TEST(UfifoLifetimeTest, DestroyRejectsReplacedNameAndLeavesNewObjectUsable)
{
    constexpr int kGenerations = 32;
    const auto name = GenerateName("replaced_name");
    for (int i = 0; i < kGenerations; ++i) {
        SCOPED_TRACE(i);
        ASSERT_NO_FATAL_FAILURE(CheckNewGeneration(name, static_cast<char>(i + 1)));
    }
}

TEST(UfifoLifetimeTest, DataLockRecoveryWakesWriterAfterReaderRegistration)
{
    const auto name = GenerateName("recover_tx");
    UfifoTestAdapter queue(DataFormat::BYTESTREAM, DataMode::SHARED, UFIFO_LOCK_PROCESS, name);
    ASSERT_EQ(0, queue.Create(4, 2, UFIFO_ROLE_PRODUCER));
    auto *writer = queue.GetMainHandle();
    ufifo_t *live = nullptr;
    ASSERT_EQ(0, queue.Attach(&live, UFIFO_ROLE_CONSUMER));
    char old[] = "full";
    ASSERT_EQ(4, ufifo_put(writer, old, 4));

    TestPipe ready, gate;
    ASSERT_EQ(0, TestPipe::Create(&ready));
    ASSERT_EQ(0, TestPipe::Create(&gate));
    const pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (!pid)
        HoldDataLock(name, ready, gate);
    ChildProcess holder(pid);
    ready.CloseWrite();
    gate.CloseRead();

    char next = 'N';
    ssize_t result = 0;
    constexpr long kTimeoutMs = std::chrono::milliseconds(TEST_PROCESS_TIMEOUT).count();
    std::thread blocked([&] { result = ufifo_put_timeout(writer, &next, 1, kTimeoutMs); });
    char signal = 0;
    const int locked = ready.ReadByteUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &signal);
    ufifo_t *joined = nullptr;
    const int attached = locked == 0 ? queue.Attach(&joined, UFIFO_ROLE_CONSUMER) : locked;
    gate.CloseWrite();
    int status = 0;
    const int waited = holder.WaitUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &status);
    char output = 0;
    const auto recovery = ufifo_get_timeout(live, &output, 1, kTimeoutMs);
    const int error = errno;
    blocked.join();

    ASSERT_EQ(0, locked);
    ASSERT_EQ('L', signal);
    ASSERT_EQ(0, attached);
    ASSERT_EQ(0, waited);
    ASSERT_EQ(0, status);
    ASSERT_EQ(-EOWNERDEAD, recovery);
    EXPECT_EQ(EOWNERDEAD, error);
    ASSERT_EQ(1, result);
    for (auto *reader : { live, joined }) {
        ASSERT_EQ(1, ufifo_get(reader, &output, 1));
        EXPECT_EQ(next, output);
        EXPECT_EQ(-EAGAIN, ufifo_get(reader, &output, 1));
    }
}
