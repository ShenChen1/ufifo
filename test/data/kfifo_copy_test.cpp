#include "kfifo.h"
#include <algorithm>
#include <array>
#include <gtest/gtest.h>
#include <sys/mman.h>
#include <unistd.h>
#include <vector>

namespace {
constexpr size_t CAPACITY = 8;
constexpr unsigned char SENTINEL = 0xa5;
const std::array<unsigned char, CAPACITY> INPUT{0, 1, 2, 3, 4, 5, 6, 7};
}

TEST(KfifoCopyTest, RoundTripsEveryOffsetAndLengthIncludingIndexWrap)
{
    for (const size_t base : {size_t{0}, SIZE_MAX - CAPACITY + 1}) {
        for (size_t offset = 0; offset < CAPACITY; ++offset) {
            for (size_t length = 0; length <= CAPACITY; ++length) {
                SCOPED_TRACE(::testing::Message() << base << '/' << offset << '/' << length);
                ufifo_atomic_size_t in = base + offset;
                ufifo_atomic_size_t out = in;
                const size_t start = in;
                kfifo_t fifo{&in, &out, CAPACITY - 1};
                std::array<unsigned char, CAPACITY + 2> ring, output;
                ring.fill(SENTINEL);
                output.fill(SENTINEL);
                ASSERT_EQ(length, kfifo_in(&fifo, ring.data() + 1, INPUT.data(), length));
                EXPECT_EQ(start + length, ufifo_atomic_load_relaxed(&in));
                auto expected_ring = std::array<unsigned char, CAPACITY + 2>{};
                expected_ring.fill(SENTINEL);
                for (size_t index = 0; index < length; ++index)
                    expected_ring[1 + ((offset + index) & fifo.mask)] = INPUT[index];
                EXPECT_EQ(expected_ring, ring);
                auto expected_output = std::array<unsigned char, CAPACITY + 2>{};
                expected_output.fill(SENTINEL);
                for (size_t index = 0; index < length; ++index)
                    expected_output[index + 1] = INPUT[index];
                ASSERT_EQ(length, kfifo_out_peek(&fifo, ring.data() + 1, output.data() + 1, length));
                EXPECT_EQ(expected_output, output);
                EXPECT_EQ(start, ufifo_atomic_load_relaxed(&out));
                output.fill(SENTINEL);
                ASSERT_EQ(length, kfifo_out(&fifo, ring.data() + 1, output.data() + 1, length));
                EXPECT_EQ(start + length, ufifo_atomic_load_relaxed(&out));
                EXPECT_EQ(expected_output, output);
                EXPECT_EQ(CAPACITY, __kfifo_unused(&fifo));
            }
        }
    }
}

TEST(KfifoCopyTest, WriteClampsToCapacityWithoutOverwritingUnreadBytes)
{
    ufifo_atomic_size_t in = 6, out = 2;
    kfifo_t fifo{&in, &out, CAPACITY - 1};
    std::array<unsigned char, CAPACITY> ring;
    ring.fill(SENTINEL);
    ASSERT_EQ(4U, kfifo_in(&fifo, ring.data(), INPUT.data(), INPUT.size()));
    EXPECT_EQ(10U, ufifo_atomic_load_relaxed(&in));
    EXPECT_EQ(2U, ufifo_atomic_load_relaxed(&out));
    for (size_t index = 2; index < 6; ++index)
        EXPECT_EQ(SENTINEL, ring[index]);
    for (size_t index = 0; index < 4; ++index)
        EXPECT_EQ(INPUT[index], ring[(6 + index) & fifo.mask]);
    EXPECT_EQ(0U, __kfifo_unused(&fifo));
    const auto full_ring = ring;
    EXPECT_EQ(0U, kfifo_in(&fifo, ring.data(), INPUT.data(), 1));
    EXPECT_EQ(full_ring, ring);
    EXPECT_EQ(10U, ufifo_atomic_load_relaxed(&in));
}

TEST(KfifoCopyTest, ReadClampsToPublishedDataAndLeavesOutputTailUntouched)
{
    ufifo_atomic_size_t in = 9, out = 6;
    kfifo_t fifo{&in, &out, CAPACITY - 1};
    auto ring = INPUT;
    std::array<unsigned char, CAPACITY> output;
    output.fill(SENTINEL);
    ASSERT_EQ(3U, kfifo_out(&fifo, ring.data(), output.data(), output.size()));
    EXPECT_EQ(9U, ufifo_atomic_load_relaxed(&out));
    EXPECT_EQ(6U, output[0]);
    EXPECT_EQ(7U, output[1]);
    EXPECT_EQ(0U, output[2]);
    for (size_t index = 3; index < output.size(); ++index)
        EXPECT_EQ(SENTINEL, output[index]);
    const auto before_empty_read = output;
    EXPECT_EQ(0U, kfifo_out(&fifo, ring.data(), output.data(), output.size()));
    EXPECT_EQ(before_empty_read, output);
    EXPECT_EQ(9U, ufifo_atomic_load_relaxed(&out));
}

namespace {
void CheckRoundTrip(size_t capacity, size_t offset, size_t requested, size_t alignment, size_t base)
{
    SCOPED_TRACE(::testing::Message() << capacity << '/' << offset << '/' << requested << '/' << alignment << '/' << base);
    const size_t copied = std::min(requested, capacity);
    const size_t start = base + offset;
    ufifo_atomic_size_t in = start, out = start;
    kfifo_t fifo{&in, &out, capacity - 1};
    std::vector<uint8_t> ring(capacity + 2, SENTINEL);
    std::vector<uint8_t> input(capacity + alignment + 4, SENTINEL);
    std::vector<uint8_t> output(input.size(), SENTINEL);
    for (size_t index = 0; index < capacity + 3; ++index)
        input[alignment + index] = static_cast<uint8_t>(index + 1);
    auto expected_ring = ring;
    auto expected_output = output;
    for (size_t index = 0; index < copied; ++index) {
        expected_ring[1 + ((offset + index) & fifo.mask)] = input[alignment + index];
        expected_output[alignment + index] = input[alignment + index];
    }
    ASSERT_EQ(copied, kfifo_in(&fifo, ring.data() + 1, input.data() + alignment, requested));
    EXPECT_EQ(expected_ring, ring);
    EXPECT_EQ(start + copied, ufifo_atomic_load_relaxed(&in));
    ASSERT_EQ(copied, kfifo_out_peek(&fifo, ring.data() + 1, output.data() + alignment, requested));
    EXPECT_EQ(expected_output, output);
    EXPECT_EQ(start, ufifo_atomic_load_relaxed(&out));
    output.assign(output.size(), SENTINEL);
    ASSERT_EQ(copied, kfifo_out(&fifo, ring.data() + 1, output.data() + alignment, requested));
    EXPECT_EQ(expected_output, output);
    EXPECT_EQ(start + copied, ufifo_atomic_load_relaxed(&out));
    EXPECT_EQ(0U, kfifo_out(&fifo, ring.data() + 1, output.data() + alignment, 1));
    EXPECT_EQ(expected_output, output);
    EXPECT_EQ(capacity, __kfifo_unused(&fifo));
}

class KfifoShortCopyTest : public ::testing::TestWithParam<size_t> {};

TEST_P(KfifoShortCopyTest, AllOffsetsLengthsAlignmentsAndIndexWrapRetainGuards)
{
    const size_t capacity = GetParam();
    for (const size_t base : {size_t{0}, SIZE_MAX - capacity + 1}) {
        for (const size_t alignment : {size_t{1}, size_t{3}}) {
            for (size_t offset = 0; offset < capacity; ++offset) {
                for (size_t requested = 0; requested <= capacity + 3; ++requested)
                    CheckRoundTrip(capacity, offset, requested, alignment, base);
            }
        }
    }
}

INSTANTIATE_TEST_SUITE_P(Capacities, KfifoShortCopyTest, ::testing::Values(2U, 4U, 8U, 16U, 64U));

// Each buffer ends immediately before an inaccessible page; copying past it must fail.
class KfifoGuardedCopyTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        const long size = sysconf(_SC_PAGESIZE);
        ASSERT_GT(size, 0);
        page_size_ = static_cast<size_t>(size);
        input_ = mmap(nullptr, page_size_ * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ASSERT_NE(MAP_FAILED, input_);
        output_ = mmap(nullptr, page_size_ * 2, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        ASSERT_NE(MAP_FAILED, output_);
        ASSERT_EQ(0, mprotect(static_cast<char *>(input_) + page_size_, page_size_, PROT_NONE));
        ASSERT_EQ(0, mprotect(static_cast<char *>(output_) + page_size_, page_size_, PROT_NONE));
    }

    void TearDown() override
    {
        if (input_ != MAP_FAILED) {
            EXPECT_EQ(0, munmap(input_, page_size_ * 2));
        }
        if (output_ != MAP_FAILED) {
            EXPECT_EQ(0, munmap(output_, page_size_ * 2));
        }
    }

    size_t page_size_ = 0;
    void *input_ = MAP_FAILED;
    void *output_ = MAP_FAILED;
};

TEST_F(KfifoGuardedCopyTest, ExactShortBuffersDoNotReadOrWriteBeyondTheirEnds)
{
    constexpr size_t kCapacity = 16;
    for (const size_t length : {sizeof(uint32_t), sizeof(uint64_t)}) {
        for (const size_t offset : {size_t{0}, kCapacity - length, kCapacity - length + 1, kCapacity - 1}) {
            SCOPED_TRACE(::testing::Message() << length << '/' << offset);
            auto *input = static_cast<uint8_t *>(input_) + page_size_ - length;
            auto *output = static_cast<uint8_t *>(output_) + page_size_ - length;
            for (size_t index = 0; index < length; ++index)
                input[index] = static_cast<uint8_t>(index + 1);
            ufifo_atomic_size_t in = offset, out = offset;
            kfifo_t fifo{&in, &out, kCapacity - 1};
            std::array<uint8_t, kCapacity> ring{};
            ASSERT_EQ(length, kfifo_in(&fifo, ring.data(), input, length));
            ASSERT_EQ(length, kfifo_out_peek(&fifo, ring.data(), output, length));
            EXPECT_EQ(0, memcmp(input, output, length));
            EXPECT_EQ(offset, ufifo_atomic_load_relaxed(&out));
            memset(output, SENTINEL, length);
            ASSERT_EQ(length, kfifo_out(&fifo, ring.data(), output, length));
            EXPECT_EQ(0, memcmp(input, output, length));
            EXPECT_EQ(offset + length, ufifo_atomic_load_relaxed(&out));
        }
    }
}
} // namespace
