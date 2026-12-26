#include "ufifo_ring_fixture.hpp"

namespace ufifo_ring_test {

class UfifoPrecheckedWriteTest : public RingFixture {
  protected:
    ssize_t Put(Variant variant, void *data, size_t length)
    {
        if (variant == Variant::Nonblocking)
            return ufifo_put(writer_, data, length);
        if (variant == Variant::Blocking)
            return ufifo_put_block(writer_, data, length);
        return ufifo_put_timeout(writer_, data, length, kTimeoutMs);
    }
};

TEST_P(UfifoPrecheckedWriteTest, ExactCapacityWriteCrossesRingTail)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        auto input = kInput;
        std::array<uint8_t, kCapacity> output{};
        ASSERT_EQ(3, Put(variant, input.data(), 3));
        ASSERT_EQ(3, ufifo_get(reader_, output.data(), 3));
        EXPECT_EQ(0, memcmp(input.data(), output.data(), 3));
        ASSERT_EQ(kCapacity, Put(variant, input.data(), input.size()));
        ASSERT_EQ(kCapacity, ufifo_get(reader_, output.data(), output.size()));
        EXPECT_EQ(input, output);
    }
}

TEST_P(UfifoPrecheckedWriteTest, RejectedWritesPreserveUnreadBytes)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        auto input = kInput;
        std::array<uint8_t, kCapacity + 1> oversized{};
        ASSERT_EQ(kCapacity, Put(variant, input.data(), input.size()));
        const size_t before = ufifo_atomic_load_acquire(writer_->kfifo.in);
        EXPECT_EQ(-EMSGSIZE, Put(variant, oversized.data(), oversized.size()));
        EXPECT_EQ(EMSGSIZE, errno);
        EXPECT_EQ(-EAGAIN, ufifo_put(writer_, input.data(), 1));
        EXPECT_EQ(EAGAIN, errno);
        EXPECT_EQ(before, ufifo_atomic_load_acquire(writer_->kfifo.in));
        std::array<uint8_t, kCapacity> output{};
        ASSERT_EQ(kCapacity, ufifo_get(reader_, output.data(), output.size()));
        EXPECT_EQ(input, output);
    }
}

TEST_P(UfifoPrecheckedWriteTest, FullQueueAllowsZeroLengthWithoutIndexAdvance)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        auto input = kInput;
        ASSERT_EQ(kCapacity, Put(variant, input.data(), input.size()));
        const size_t before = ufifo_atomic_load_acquire(writer_->kfifo.in);
        EXPECT_EQ(0, Put(variant, input.data(), 0));
        EXPECT_EQ(before, ufifo_atomic_load_acquire(writer_->kfifo.in));
        std::array<uint8_t, kCapacity> output{};
        ASSERT_EQ(kCapacity, ufifo_get(reader_, output.data(), output.size()));
        EXPECT_EQ(input, output);
    }
}

TEST_P(UfifoPrecheckedWriteTest, IndexWrapPreservesExactWrite)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        constexpr size_t start = SIZE_MAX - 2;
        SetEmptyPosition(start);
        auto input = kInput;
        ASSERT_EQ(kCapacity, Put(variant, input.data(), input.size()));
        EXPECT_EQ(start + kCapacity, ufifo_atomic_load_acquire(writer_->kfifo.in));
        std::array<uint8_t, kCapacity> output{};
        ASSERT_EQ(kCapacity, ufifo_get(reader_, output.data(), output.size()));
        EXPECT_EQ(input, output);
        EXPECT_EQ(start + kCapacity, ufifo_atomic_load_acquire(reader_->kfifo.out));
    }
}

class UfifoSharedDuplexWriteTest : public UfifoPrecheckedWriteTest {};

TEST_P(UfifoSharedDuplexWriteTest, SharedDuplexRetainsLocalClampWhenCacheIsAhead)
{
    constexpr size_t kUnreadBytes = 4;
    constexpr size_t kCachedOut = 2;
    constexpr size_t kRequested = kUnreadBytes + 1;
    constexpr size_t kWritable = kCapacity - kUnreadBytes;
    constexpr uint8_t kWrittenByte = 0xaa;
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        memcpy(writer_->shm_mem, kInput.data(), kUnreadBytes);
        ufifo_atomic_store_release(writer_->kfifo.in, kUnreadBytes);
        ufifo_atomic_store_release(&writer_->ctrl->cached_min_out, kCachedOut);
        std::array<uint8_t, kRequested> input{};
        input.fill(kWrittenByte);
        ASSERT_EQ(kWritable, Put(variant, input.data(), input.size()));
        EXPECT_EQ(kCapacity, ufifo_atomic_load_acquire(writer_->kfifo.in));
        std::array<uint8_t, kCapacity> output{};
        ASSERT_EQ(kCapacity, ufifo_get(reader_, output.data(), output.size()));
        EXPECT_EQ(0, memcmp(kInput.data(), output.data(), kUnreadBytes));
        EXPECT_EQ(0, memcmp(input.data(), output.data() + kUnreadBytes, kWritable));
    }
}

INSTANTIATE_TEST_SUITE_P(ModesLocksAndRoles, UfifoPrecheckedWriteTest, AllConfigurations());
INSTANTIATE_TEST_SUITE_P(ModesLocksAndRoles,
                         UfifoSharedDuplexWriteTest,
                         ::testing::Combine(::testing::Values(UFIFO_DATA_SHARED),
                                            Locks(),
                                            ::testing::Values(UFIFO_ROLE_DUPLEX)));

} // namespace ufifo_ring_test
