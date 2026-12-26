#include "ufifo_test_support.hpp"

namespace {

bool WaitForTxEpoch(ufifo_t *writer, uint32_t expected)
{
    const auto *tx = __ufifo_tx_wait_word(writer);
    TestDeadline deadline(TEST_PROCESS_TIMEOUT);
    while (ufifo_atomic_load_acquire(tx) != expected) {
        if (deadline.Expired())
            return false;
        std::this_thread::yield();
    }
    return true;
}

} // namespace

TEST(UfifoWaitIntegrationTest, SharedWriterRearmsAcrossCursorAndEpochWrap)
{
    char initial[] = "abcdefgh";
    char pending[] = "ijkl";
    constexpr size_t kCapacity = sizeof(initial) - 1;
    constexpr size_t kRequest = sizeof(pending) - 1;
    constexpr size_t kPrefix = kRequest - 1;
    constexpr size_t kStart = SIZE_MAX - (kPrefix - 1);
    constexpr long kWriteTimeoutMs = 12000;
    UfifoTestAdapter fifo(DataFormat::BYTESTREAM, DataMode::SHARED, UFIFO_LOCK_NONE, GenerateName("tx_wrap"));
    ASSERT_EQ(0, fifo.Create(kCapacity, 2, UFIFO_ROLE_PRODUCER));
    auto *writer = fifo.GetMainHandle();
    ufifo_t *fast = nullptr;
    ufifo_t *slow = nullptr;
    ASSERT_EQ(0, fifo.Attach(&fast, UFIFO_ROLE_CONSUMER));
    ASSERT_EQ(0, fifo.Attach(&slow, UFIFO_ROLE_CONSUMER));

    // The first partial release wraps both the slow cursor and the armed TX epoch to zero.
    auto *tx = __ufifo_tx_wait_word(writer);
    auto *minimum = &writer->ctrl->cached_min_out;
    ufifo_atomic_store_relaxed(writer->kfifo.in, kStart);
    ufifo_atomic_store_relaxed(minimum, kStart);
    ufifo_atomic_store_relaxed(fast->kfifo.out, kStart);
    ufifo_atomic_store_relaxed(slow->kfifo.out, kStart);
    ufifo_atomic_store_relaxed(tx, UINT32_MAX - 1U);
    ASSERT_EQ(kCapacity, ufifo_put(writer, initial, kCapacity));
    ASSERT_EQ(-EAGAIN, ufifo_put(writer, pending, kRequest));

    ssize_t result = -EINPROGRESS;
    std::thread blocked([&] { result = ufifo_put_timeout(writer, pending, kRequest, kWriteTimeoutMs); });
    EXPECT_TRUE(WaitForTxEpoch(writer, UINT32_MAX));
    char output[kCapacity]{};
    EXPECT_EQ(kCapacity, ufifo_get(fast, output, kCapacity));
    EXPECT_EQ(0, memcmp(output, initial, kCapacity));
    EXPECT_EQ(kStart, ufifo_atomic_load_acquire(minimum));
    EXPECT_EQ(UINT32_MAX, ufifo_atomic_load_acquire(tx));

    EXPECT_EQ(kPrefix, ufifo_get(slow, output, kPrefix));
    EXPECT_TRUE(WaitForTxEpoch(writer, UFIFO_WAIT_ARMED));
    EXPECT_EQ(0U, ufifo_atomic_load_acquire(minimum));
    EXPECT_EQ(kStart + kCapacity, ufifo_atomic_load_acquire(writer->kfifo.in));
    EXPECT_EQ(1, ufifo_peek(slow, output, 1));
    EXPECT_EQ('d', output[0]);
    EXPECT_EQ(UFIFO_WAIT_ARMED, ufifo_atomic_load_acquire(tx));
    EXPECT_EQ(1, ufifo_skip(slow));
    blocked.join();

    ASSERT_EQ(kRequest, result);
    EXPECT_EQ(UFIFO_WAIT_ARMED + 1U, ufifo_atomic_load_acquire(tx));
    EXPECT_EQ(-EAGAIN, ufifo_put(writer, pending, 1));
    ASSERT_EQ(kRequest, ufifo_get(fast, output, kCapacity));
    EXPECT_EQ(0, memcmp(output, pending, kRequest));
    ASSERT_EQ(kCapacity, ufifo_get(slow, output, kCapacity));
    EXPECT_EQ(0, memcmp(output, "efghijkl", kCapacity));
    EXPECT_EQ(0, ufifo_len(writer));
}
