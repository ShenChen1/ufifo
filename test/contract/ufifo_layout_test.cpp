#include "ufifo_test_support.hpp"

#include <cstddef>

TEST(UfifoLayoutTest, AtomicFieldsPreserveScalarLayout)
{
    EXPECT_EQ(sizeof(bool), sizeof(ufifo_atomic_bool_t));
    EXPECT_EQ(alignof(bool), alignof(ufifo_atomic_bool_t));
    EXPECT_EQ(sizeof(size_t), sizeof(ufifo_atomic_size_t));
    EXPECT_EQ(alignof(size_t), alignof(ufifo_atomic_size_t));
    EXPECT_EQ(sizeof(uint32_t), sizeof(ufifo_atomic_uint32_t));
    EXPECT_EQ(alignof(uint32_t), alignof(ufifo_atomic_uint32_t));
}

TEST(UfifoLayoutTest, WaitEpochsUseSeparateCacheLines)
{
    EXPECT_EQ(UFIFO_CACHELINE_SIZE, sizeof(ufifo_wait_word_t));
    EXPECT_EQ(0U, offsetof(ufifo_ctrl_t, rx_wait) % UFIFO_CACHELINE_SIZE);
    EXPECT_EQ(0U, offsetof(ufifo_ctrl_t, tx_wait) % UFIFO_CACHELINE_SIZE);
    EXPECT_EQ(UFIFO_CACHELINE_SIZE, offsetof(ufifo_ctrl_t, tx_wait) - offsetof(ufifo_ctrl_t, rx_wait));
}

TEST(UfifoLayoutTest, ReaderCursorsUseSeparateCacheLines)
{
    EXPECT_EQ(UFIFO_CACHELINE_SIZE, sizeof(ufifo_sub_ctrl_t));
    EXPECT_EQ(UFIFO_CACHELINE_SIZE, alignof(ufifo_sub_ctrl_t));
    EXPECT_EQ(sizeof(ufifo_ctrl_t), offsetof(ufifo_ctrl_t, users));
    EXPECT_EQ(0U, sizeof(ufifo_ctrl_t) % UFIFO_CACHELINE_SIZE);
}

TEST(UfifoLayoutTest, ExtraSlotOverflowLeavesNoObject)
{
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = UFIFO_CACHELINE_SIZE;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.max_users = (SIZE_MAX - sizeof(ufifo_ctrl_t)) / sizeof(ufifo_sub_ctrl_t);
    const auto name = GenerateName("layout_slot_overflow");
    ufifo_t *owner = nullptr;
    EXPECT_EQ(-EOVERFLOW, ufifo_open(name.c_str(), &init, &owner));
    EXPECT_EQ(nullptr, owner);
    EXPECT_EQ(-1, shm_open(name.c_str(), O_RDWR, 0));
    EXPECT_EQ(ENOENT, errno);
}

TEST(UfifoLayoutTest, SharedAtomicScalarsAreAlwaysLockFree)
{
    EXPECT_TRUE(__atomic_always_lock_free(sizeof(ufifo_atomic_bool_t), nullptr));
    EXPECT_TRUE(__atomic_always_lock_free(sizeof(ufifo_atomic_size_t), nullptr));
    EXPECT_TRUE(__atomic_always_lock_free(sizeof(ufifo_atomic_uint32_t), nullptr));
}

TEST(UfifoLayoutTest, CompareExchangeUpdatesExpectedOnlyOnFailure)
{
    ufifo_atomic_uint32_t word = 41;
    uint32_t expected = 39;
    EXPECT_FALSE(ufifo_atomic_compare_exchange_acq_rel(&word, &expected, 42));
    EXPECT_EQ(41U, expected);
    EXPECT_EQ(41U, ufifo_atomic_load_acquire(&word));
    EXPECT_TRUE(ufifo_atomic_compare_exchange_acq_rel(&word, &expected, 42));
    EXPECT_EQ(41U, expected);
    EXPECT_EQ(42U, ufifo_atomic_load_acquire(&word));
}

TEST(UfifoLayoutTest, RejectsIncompatibleSharedLayout)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.max_users = 2;

    const std::string name = GenerateName("layout_abi");
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));

    constexpr uint32_t kPackedSlotAbi = 4;
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    for (uint32_t incompatible : { kPackedSlotAbi, UFIFO_LAYOUT_ABI - 1 }) {
        owner->ctrl->layout_abi = incompatible;
        ufifo_t *client = nullptr;
        EXPECT_EQ(-EPROTO, ufifo_open(name.c_str(), &attach, &client));
        EXPECT_EQ(nullptr, client);
        if (client) {
            EXPECT_EQ(0, ufifo_close(client));
        }
    }

    owner->ctrl->layout_abi = UFIFO_LAYOUT_ABI;
    EXPECT_EQ(0, ufifo_destroy(owner));
}

TEST(UfifoLayoutTest, RejectsInvalidDataOffset)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.max_users = 2;

    const std::string name = GenerateName("layout_offset");
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));

    const size_t data_offset = owner->ctrl->data_offset;
    owner->ctrl->data_offset += 64;
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *client = nullptr;
    EXPECT_EQ(-EPROTO, ufifo_open(name.c_str(), &attach, &client));
    EXPECT_EQ(nullptr, client);

    owner->ctrl->data_offset = data_offset;
    EXPECT_EQ(0, ufifo_destroy(owner));
}

TEST(UfifoLayoutTest, RejectsMaxUsersLayoutOverflow)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 64;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_PROCESS;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.max_users = 2;

    const std::string name = GenerateName("layout_users_overflow");
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));

    owner->ctrl->max_users = SIZE_MAX;
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *client = nullptr;
    EXPECT_EQ(-EPROTO, ufifo_open(name.c_str(), &attach, &client));
    EXPECT_EQ(nullptr, client);

    owner->ctrl->max_users = init.alloc.max_users;
    EXPECT_EQ(0, ufifo_destroy(owner));
}

TEST(UfifoLayoutTest, RejectsBackingSizeOutsideOffT)
{
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = (static_cast<size_t>(INT64_MAX) / 2) + 2;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_NONE;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.max_users = 1;

    const std::string name = GenerateName("layout_overflow");
    ufifo_t *owner = nullptr;
    EXPECT_EQ(-EOVERFLOW, ufifo_open(name.c_str(), &init, &owner));
    EXPECT_EQ(nullptr, owner);
    errno = 0;
    EXPECT_EQ(-1, shm_open(name.c_str(), O_RDWR, 0));
    EXPECT_EQ(ENOENT, errno);
}

TEST(UfifoLayoutTest, InvalidForceLayoutPreservesExistingData)
{
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = UFIFO_CACHELINE_SIZE;
    init.alloc.max_users = 1;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    const auto name = GenerateName("force_layout");
    ufifo_t *owner = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));
    char input = 'x';
    ASSERT_EQ(1, ufifo_put(owner, &input, 1));
    ASSERT_EQ(0, ufifo_close(owner));

    init.alloc.size = SIZE_MAX;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));
    EXPECT_EQ(UFIFO_CACHELINE_SIZE, ufifo_size(owner));
    ASSERT_EQ(0, ufifo_close(owner));

    init.alloc.force = 1;
    EXPECT_EQ(-EOVERFLOW, ufifo_open(name.c_str(), &init, &owner));
    EXPECT_EQ(nullptr, owner);
    init.alloc.size = UFIFO_CACHELINE_SIZE;
    init.alloc.max_users = (SIZE_MAX - sizeof(ufifo_ctrl_t)) / sizeof(ufifo_sub_ctrl_t);
    EXPECT_EQ(-EOVERFLOW, ufifo_open(name.c_str(), &init, &owner));
    EXPECT_EQ(nullptr, owner);
    if (sizeof(off_t) == sizeof(size_t)) {
        init.alloc.max_users = SSIZE_MAX / sizeof(ufifo_sub_ctrl_t);
        EXPECT_EQ(-EOVERFLOW, ufifo_open(name.c_str(), &init, &owner));
        EXPECT_EQ(nullptr, owner);
    }

    init.opt = UFIFO_OPT_ATTACH;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &owner));
    char output = 0;
    EXPECT_EQ(1, ufifo_get(owner, &output, 1));
    EXPECT_EQ(input, output);
    EXPECT_EQ(0, ufifo_destroy(owner));
}
