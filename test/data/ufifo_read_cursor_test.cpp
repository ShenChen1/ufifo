#include "ufifo_ring_fixture.hpp"

namespace ufifo_ring_test {

constexpr uint8_t kSentinel = 0xa5;

static size_t FailingReadHook(uint8_t *, size_t, uint8_t *, void *)
{
    return 0;
}

class UfifoReadCursorTest : public RingFixture {
  protected:
    ssize_t Read(Variant variant, void *data, size_t length)
    {
        if (variant == Variant::Nonblocking)
            return ufifo_get(reader_, data, length);
        if (variant == Variant::Blocking)
            return ufifo_get_block(reader_, data, length);
        return ufifo_get_timeout(reader_, data, length, kTimeoutMs);
    }

    ssize_t Peek(Variant variant, void *data, size_t length)
    {
        if (variant == Variant::Nonblocking)
            return ufifo_peek(reader_, data, length);
        if (variant == Variant::Blocking)
            return ufifo_peek_block(reader_, data, length);
        return ufifo_peek_timeout(reader_, data, length, kTimeoutMs);
    }
};

TEST_P(UfifoReadCursorTest, ShortReadCrossesRingTailAndPreservesOutputGuards)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        auto input = kInput;
        std::array<uint8_t, kCapacity + 2> output{};
        ASSERT_EQ(5, ufifo_put(writer_, input.data(), 5));
        ASSERT_EQ(5, Read(variant, output.data(), 5));
        ASSERT_EQ(4, ufifo_put(writer_, input.data(), 4));
        output.fill(kSentinel);
        auto expected = output;
        memcpy(expected.data() + 1, input.data(), 4);
        EXPECT_EQ(4, Peek(variant, output.data() + 1, kCapacity));
        EXPECT_EQ(expected, output);
        EXPECT_EQ(5U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
        output.fill(kSentinel);
        EXPECT_EQ(4, Read(variant, output.data() + 1, kCapacity));
        EXPECT_EQ(expected, output);
        EXPECT_EQ(9U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
    }
}

TEST_P(UfifoReadCursorTest, ExactReadPreservesIndexWrap)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        constexpr size_t start = SIZE_MAX - 2;
        SetEmptyPosition(start);
        auto input = kInput;
        ASSERT_EQ(kCapacity, ufifo_put(writer_, input.data(), input.size()));
        std::array<uint8_t, kCapacity> output{};
        ASSERT_EQ(kCapacity, Read(variant, output.data(), output.size()));
        EXPECT_EQ(input, output);
        EXPECT_EQ(start + kCapacity, ufifo_atomic_load_relaxed(reader_->kfifo.out));
    }
}

TEST_P(UfifoReadCursorTest, NonemptyZeroLengthReadKeepsCursorAndOutput)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        auto input = kInput;
        ASSERT_EQ(3, ufifo_put(writer_, input.data(), 3));
        std::array<uint8_t, kCapacity> output{};
        output.fill(kSentinel);
        const auto before = output;
        EXPECT_EQ(0, Read(variant, output.data(), 0));
        EXPECT_EQ(before, output);
        EXPECT_EQ(0U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
        ASSERT_EQ(3, Read(variant, output.data(), output.size()));
        EXPECT_EQ(0, memcmp(input.data(), output.data(), 3));
    }
}

TEST_P(UfifoReadCursorTest, EmptyFailuresPreserveOutputAndAllowRetry)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        std::array<uint8_t, kCapacity> output{};
        output.fill(kSentinel);
        const auto before = output;
        EXPECT_EQ(-EAGAIN, ufifo_get(reader_, output.data(), output.size()));
        EXPECT_EQ(EAGAIN, errno);
        EXPECT_EQ(-ETIMEDOUT, ufifo_get_timeout(reader_, output.data(), output.size(), 0));
        EXPECT_EQ(ETIMEDOUT, errno);
        EXPECT_EQ(before, output);
        EXPECT_EQ(0U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
        auto input = kInput;
        ASSERT_EQ(3, ufifo_put(writer_, input.data(), 3));
        ASSERT_EQ(3, Read(variant, output.data(), output.size()));
        EXPECT_EQ(0, memcmp(input.data(), output.data(), 3));
    }
}

TEST_P(UfifoReadCursorTest, OnlySuccessfulGetReleasesRecordCapacity)
{
    reader_->hook.recsize = [](uint8_t *first, size_t, uint8_t *) { return size_t(*first); };
    auto input = kInput;
    input.front() = kCapacity;
    auto *tx = __ufifo_tx_wait_word(writer_);
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        ASSERT_EQ(kCapacity, ufifo_put(writer_, input.data(), input.size()));
        const auto armed = __ufifo_wait_arm(tx);
        std::array<uint8_t, kCapacity> output{};
        reader_->hook.recget = FailingReadHook;
        EXPECT_EQ(-ENOBUFS, Peek(variant, output.data(), output.size() - 1));
        EXPECT_EQ(ENOBUFS, errno);
        EXPECT_EQ(-ENOBUFS, Read(variant, output.data(), output.size() - 1));
        EXPECT_EQ(ENOBUFS, errno);
        EXPECT_EQ(-EIO, Peek(variant, output.data(), output.size()));
        EXPECT_EQ(EIO, errno);
        EXPECT_EQ(-EIO, Read(variant, output.data(), output.size()));
        EXPECT_EQ(EIO, errno);
        reader_->hook.recget = [](uint8_t *first, size_t, uint8_t *, void *buf) {
            memcpy(buf, first, kCapacity);
            return kCapacity;
        };
        ASSERT_EQ(kCapacity, Peek(variant, output.data(), output.size()));
        EXPECT_EQ(input, output);
        EXPECT_EQ(0U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
        EXPECT_EQ(0U, ufifo_atomic_load_acquire(&writer_->ctrl->cached_min_out));
        EXPECT_EQ(armed, ufifo_atomic_load_acquire(tx));
        output.fill(kSentinel);
        ASSERT_EQ(kCapacity, Read(variant, output.data(), output.size()));
        EXPECT_EQ(input, output);
        EXPECT_EQ(kCapacity, ufifo_atomic_load_relaxed(reader_->kfifo.out));
        if (__ufifo_is_shared(reader_)) {
            EXPECT_EQ(kCapacity, ufifo_atomic_load_acquire(&writer_->ctrl->cached_min_out));
        }
        EXPECT_EQ(armed + 1, ufifo_atomic_load_acquire(tx));
    }
}

TEST_P(UfifoReadCursorTest, NewestTagCanMatchAtZeroAfterIndexWrap)
{
    constexpr size_t start = SIZE_MAX - 1;
    SetEmptyPosition(start);
    reader_->hook.rectag = [](uint8_t *first, size_t, uint8_t *) { return size_t(*first); };
    uint8_t tags[] = {1, 2, 1, 3};
    ASSERT_EQ(sizeof(tags), ufifo_put(writer_, tags, sizeof(tags)));
    ASSERT_EQ(0, ufifo_oldest(reader_, 1));
    EXPECT_EQ(start, ufifo_atomic_load_relaxed(reader_->kfifo.out));
    ASSERT_EQ(0, ufifo_newest(reader_, 1));
    EXPECT_EQ(0U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
    EXPECT_EQ(-ESPIPE, ufifo_newest(reader_, 2));
    EXPECT_EQ(ESPIPE, errno);
    EXPECT_EQ(2U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
}

TEST_P(UfifoReadCursorTest, LengthOverflowDoesNotConsumeOrLeaveTheLockHeld)
{
    auto input = kInput;
    ASSERT_EQ(kCapacity, ufifo_put(writer_, input.data(), input.size()));
    reader_->hook.recsize = [](uint8_t *, size_t, uint8_t *) { return SIZE_MAX; };
    EXPECT_EQ(-EOVERFLOW, ufifo_peek_len(reader_));
    EXPECT_EQ(EOVERFLOW, errno);
    EXPECT_EQ(-EOVERFLOW, ufifo_skip(reader_));
    EXPECT_EQ(EOVERFLOW, errno);
    reader_->hook.recsize = nullptr;
    ASSERT_EQ(kCapacity, ufifo_len(reader_));
    ASSERT_EQ(1, ufifo_peek_len(reader_));
    ASSERT_EQ(1, ufifo_skip(reader_));
    EXPECT_EQ(kCapacity - 1, ufifo_len(reader_));
}

TEST_P(UfifoReadCursorTest, FailedReadHookDoesNotPublishConsumption)
{
    for (const auto variant : kVariants) {
        SCOPED_TRACE(static_cast<int>(variant));
        ASSERT_EQ(0, ufifo_reset(writer_));
        auto input = kInput;
        ASSERT_EQ(3, ufifo_put(writer_, input.data(), 3));
        std::array<uint8_t, kCapacity> output{};
        output.fill(kSentinel);
        const auto before = output;
        reader_->hook.recget = FailingReadHook;
        EXPECT_EQ(-EIO, Read(variant, output.data(), output.size()));
        EXPECT_EQ(EIO, errno);
        EXPECT_EQ(before, output);
        EXPECT_EQ(0U, ufifo_atomic_load_relaxed(reader_->kfifo.out));
        reader_->hook.recget = nullptr;
        ASSERT_EQ(3, Read(variant, output.data(), output.size()));
        EXPECT_EQ(0, memcmp(input.data(), output.data(), 3));
    }
}

INSTANTIATE_TEST_SUITE_P(ModesLocksAndRoles, UfifoReadCursorTest, AllConfigurations());

} // namespace ufifo_ring_test
