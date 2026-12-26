#include "ufifo_test_support.hpp"

class UfifoReapTest : public ::testing::Test {
  protected:
    std::string name;

    void SetUp() override
    {
        name = GenerateName("reap_test");
    }

    void LeaveDeadSlot(const ufifo_init_t &attach)
    {
        const pid_t pid = fork();
        ASSERT_GE(pid, 0);
        if (pid == 0) {
            ufifo_t *late = nullptr;
            _exit(ufifo_open(name.c_str(), &attach, &late) == 0 ? 0 : 1);
        }
        ChildProcess child(pid);
        int status = 0;
        ASSERT_EQ(0, child.WaitUntil(TestDeadline(TEST_PROCESS_TIMEOUT), &status));
        ASSERT_TRUE(WIFEXITED(status));
        ASSERT_EQ(0, WEXITSTATUS(status));
    }

    void TearDown() override
    {
        shm_unlink(name.c_str());
    }
};

TEST_F(UfifoReapTest, ReapDeadUserOnRegister)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 1024;
    init.alloc.max_users = 2;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.force = 1;

    ufifo_t *fifo1 = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &fifo1));

    ufifo_init_t attach_init = {};
    attach_init.opt = UFIFO_OPT_ATTACH;
    ASSERT_NO_FATAL_FAILURE(LeaveDeadSlot(attach_init));

    ufifo_t *fifo2 = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach_init, &fifo2));

    EXPECT_EQ(0, ufifo_close(fifo2));
    EXPECT_EQ(0, ufifo_destroy(fifo1));
}

TEST_F(UfifoReapTest, NoLockWriterDefersReapingUntilRefreshedSpaceIsInsufficient)
{
    constexpr size_t kCapacity = 8;
    constexpr size_t kHalf = kCapacity / 2;
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.role = UFIFO_ROLE_PRODUCER;
    init.alloc.size = kCapacity;
    init.alloc.force = 1;
    init.alloc.max_users = 2;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.lock = UFIFO_LOCK_NONE;
    ufifo_t *writer = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &writer));
    std::unique_ptr<ufifo_t, decltype(&ufifo_destroy)> owner(writer, ufifo_destroy);

    init.opt = UFIFO_OPT_ATTACH;
    init.role = UFIFO_ROLE_CONSUMER;
    ufifo_t *reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &reader));
    std::unique_ptr<ufifo_t, decltype(&ufifo_close)> live(reader, ufifo_close);
    char data[] = "abcdefghijklm";
    ASSERT_EQ(kHalf, ufifo_put(writer, data, kHalf));
    ASSERT_NO_FATAL_FAILURE(LeaveDeadSlot(init));
    ASSERT_EQ(2U, writer->ctrl->num_users);

    ASSERT_EQ(kHalf, ufifo_put(writer, data + kHalf, kHalf));
    char output[kCapacity]{};
    constexpr size_t kConsumed = kHalf + 1;
    ASSERT_EQ(kConsumed, ufifo_peek(reader, output, kConsumed));
    // Model an out publication before the reader refreshes the shared minimum.
    ufifo_atomic_store_release(reader->kfifo.out, kConsumed);
    ASSERT_EQ(0, memcmp(output, data, kConsumed));
    ASSERT_EQ(kCapacity, ufifo_len(writer));
    ASSERT_EQ(kHalf, ufifo_put(writer, data + kCapacity, kHalf));
    EXPECT_EQ(2U, writer->ctrl->num_users);
    EXPECT_EQ(kHalf, ufifo_atomic_load_acquire(&writer->ctrl->cached_min_out));

    ASSERT_EQ(1, ufifo_put_timeout(writer, data + kCapacity + kHalf, 1, 0));
    EXPECT_EQ(1U, writer->ctrl->num_users);
    EXPECT_EQ(-EAGAIN, ufifo_put(writer, data, 1));
    ASSERT_EQ(kCapacity, ufifo_get(reader, output, kCapacity));
    EXPECT_EQ(0, memcmp(output, data + kConsumed, kCapacity));
}

TEST_F(UfifoReapTest, ReapDeadUserOnPut)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.max_users = 2;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.force = 1;

    ufifo_t *producer = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &producer));

    TestPipe ready_pipe;
    ASSERT_EQ(0, TestPipe::Create(&ready_pipe));
    pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        ready_pipe.CloseRead();
        ufifo_init_t attach_init = {};
        attach_init.opt = UFIFO_OPT_ATTACH;
        ufifo_t *reader = nullptr;
        const char ready = ufifo_open(name.c_str(), &attach_init, &reader) == 0 ? '1' : '0';
        if (ready_pipe.WriteByte(ready) != 0 || ready != '1')
            _exit(1);
        char value = 0;
        _exit(ufifo_get_timeout(reader, &value, 1, 1000) == 1 && value == 'A' ? 0 : 1);
    }

    ChildProcess child(pid);
    ready_pipe.CloseWrite();
    char ready = 0;
    TestDeadline ready_deadline(TEST_PROCESS_TIMEOUT);
    ASSERT_EQ(0, ready_pipe.ReadByteUntil(ready_deadline, &ready));
    ASSERT_EQ('1', ready);

    char data = 'A';
    ASSERT_EQ(1, ufifo_put(producer, &data, 1));
    ASSERT_EQ(1, ufifo_skip(producer));

    int status = 0;
    TestDeadline child_deadline(TEST_PROCESS_TIMEOUT);
    ASSERT_EQ(0, child.WaitUntil(child_deadline, &status));
    ASSERT_TRUE(WIFEXITED(status) && WEXITSTATUS(status) == 0);

    char buffer[64] = {};
    memset(buffer, 'B', sizeof(buffer));
    ASSERT_EQ(sizeof(buffer), ufifo_put(producer, buffer, sizeof(buffer)));
    for (size_t i = 0; i < sizeof(buffer); i++)
        ASSERT_EQ(1, ufifo_skip(producer));

    EXPECT_EQ(1, ufifo_put_timeout(producer, buffer, 1, 1000));
    EXPECT_EQ(0, ufifo_destroy(producer));
}

namespace {

ufifo_init_t MakeRecoveryOptions(ufifo_lock_e lock, ufifo_data_mode_e mode)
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

} // namespace

TEST(UfifoCoreRegressionTest, ReapDoesNotRemoveReusedLiveSlot)
{
    const std::string name = GenerateName("reap_reused_slot");
    ufifo_init_t init = MakeRecoveryOptions(UFIFO_LOCK_PROCESS, UFIFO_DATA_SHARED);
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));

    const pid_t pid = fork();
    ASSERT_GE(pid, 0);
    if (pid == 0) {
        ufifo_init_t attach = {};
        attach.opt = UFIFO_OPT_ATTACH;
        ufifo_t *reader = nullptr;
        _exit(ufifo_open(name.c_str(), &attach, &reader) == 0 ? 0 : 1);
    }

    ChildProcess child(pid);
    int status = 0;
    TestDeadline child_deadline(TEST_PROCESS_TIMEOUT);
    ASSERT_EQ(0, child.WaitUntil(child_deadline, &status));
    ASSERT_TRUE(WIFEXITED(status));
    ASSERT_EQ(0, WEXITSTATUS(status));

    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *replacement = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &replacement));
    ASSERT_EQ(0, __ufifo_ctrl_lock(owner));
    __ufifo_reap_dead_user(owner, replacement->user_id);
    ASSERT_EQ(0, __ufifo_ctrl_unlock(owner));

    EXPECT_TRUE(ufifo_atomic_load_acquire(&owner->ctrl->users[replacement->user_id].active));
    EXPECT_EQ(2U, owner->ctrl->num_users);
    EXPECT_EQ(0, ufifo_close(replacement));
    EXPECT_EQ(0, ufifo_destroy(owner));
}

TEST(UfifoCoreRegressionTest, ControlMutexRecoversWithLockNone)
{
    const std::string name = GenerateName("lock_none_ctrl_owner_death");
    const pid_t scenario = fork();
    ASSERT_GE(scenario, 0);
    if (scenario == 0) {
        ufifo_init_t init = MakeRecoveryOptions(UFIFO_LOCK_NONE, UFIFO_DATA_SHARED);
        ufifo_t *owner = nullptr;
        if (ufifo_open(name.c_str(), &init, &owner) != 0)
            _exit(1);

        const pid_t holder = fork();
        if (holder == 0) {
            ufifo_init_t attach = {};
            attach.opt = UFIFO_OPT_ATTACH;
            ufifo_t *reader = nullptr;
            if (ufifo_open(name.c_str(), &attach, &reader) != 0)
                _exit(2);
            if (pthread_mutex_lock(&reader->ctrl->ctrl_mutex) != 0)
                _exit(3);
            _exit(0);
        }

        ChildProcess holder_process(holder);
        int holder_status = 0;
        TestDeadline holder_deadline(TEST_PROCESS_TIMEOUT);
        if (holder < 0 || holder_process.WaitUntil(holder_deadline, &holder_status) != 0 || holder_status != 0)
            _exit(4);
        alarm(1);
        if (__ufifo_ctrl_lock(owner) != 0)
            _exit(5);
        alarm(0);
        if (__ufifo_ctrl_unlock(owner) != 0 || ufifo_destroy(owner) != 0)
            _exit(6);
        _exit(0);
    }

    ChildProcess scenario_process(scenario);
    int status = 0;
    TestDeadline scenario_deadline(TEST_PROCESS_TIMEOUT);
    ASSERT_EQ(0, scenario_process.WaitUntil(scenario_deadline, &status));
    EXPECT_TRUE(WIFEXITED(status));
    EXPECT_EQ(0, WEXITSTATUS(status));
    shm_unlink(name.c_str());
}
