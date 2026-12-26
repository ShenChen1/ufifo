#include "ufifo_test_support.hpp"

namespace {

constexpr int kDefaultCapacity = 512;

class SingletonTest : public UfifoAdapterTest {
  protected:
    int ValueBytes() const
    {
        if (GetParam().format == DataFormat::RECORD)
            return sizeof(TestRecord) + sizeof(int);
        if (GetParam().format == DataFormat::TAG)
            return sizeof(TaggedRecord) + sizeof(int);
        return sizeof(int);
    }
};

TEST_P(SingletonTest, OpenClose)
{
    ASSERT_EQ(0, adapter_.Create(kDefaultCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    ASSERT_NE(nullptr, fifo);
    EXPECT_EQ(0, adapter_.Detach(fifo));
}

TEST_P(SingletonTest, UsesConfiguredLock)
{
    ASSERT_EQ(0, adapter_.Create(kDefaultCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    ASSERT_NE(nullptr, fifo);
    EXPECT_EQ(GetParam().lock, fifo->lock_type);
}

TEST_P(SingletonTest, BasicPutGet)
{
    ASSERT_EQ(0, adapter_.Create(kDefaultCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    ASSERT_EQ(ValueBytes(), adapter_.PutValue(fifo, 42));
    int out = 0;
    ASSERT_EQ(ValueBytes(), adapter_.GetValue(fifo, out));
    EXPECT_EQ(42, out);
}

TEST_P(SingletonTest, SkipOperation)
{
    ASSERT_EQ(0, adapter_.Create(kDefaultCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    ASSERT_EQ(ValueBytes(), adapter_.PutValue(fifo, 1));
    ASSERT_EQ(ValueBytes(), adapter_.PutValue(fifo, 2));
    ASSERT_EQ(ValueBytes(), adapter_.Skip(fifo));
    int out = 0;
    ASSERT_EQ(ValueBytes(), adapter_.GetValue(fifo, out));
    EXPECT_EQ(2, out);
}

TEST_P(SingletonTest, FifoFullEmpty)
{
    constexpr int kCapacity = 128;
    ASSERT_EQ(0, adapter_.Create(kCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    int out = 0;
    ASSERT_EQ(-EAGAIN, adapter_.GetValue(fifo, out));

    const int bytes = ValueBytes();
    const int count = kCapacity / bytes;
    ASSERT_GT(count, 0);
    for (int value = 1; value <= count; ++value)
        ASSERT_EQ(bytes, adapter_.PutValue(fifo, value));
    EXPECT_EQ(-EAGAIN, adapter_.PutValue(fifo, count + 1));
    EXPECT_EQ(count * bytes, ufifo_len(fifo));

    for (int expected = 1; expected <= count; ++expected) {
        ASSERT_EQ(bytes, adapter_.GetValue(fifo, out));
        EXPECT_EQ(expected, out);
    }
    EXPECT_EQ(0, ufifo_len(fifo));
    EXPECT_EQ(-EAGAIN, adapter_.GetValue(fifo, out));
}

TEST_P(SingletonTest, PeekLen)
{
    ASSERT_EQ(0, adapter_.Create(kDefaultCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    ASSERT_EQ(ValueBytes(), adapter_.PutValue(fifo, 99));
    EXPECT_EQ(GetParam().format == DataFormat::BYTESTREAM ? 1 : ValueBytes(), adapter_.PeekLen(fifo));
    int out = 0;
    ASSERT_EQ(ValueBytes(), adapter_.GetValue(fifo, out));
    EXPECT_EQ(99, out);
    EXPECT_EQ(0, adapter_.PeekLen(fifo));
}

TEST_P(SingletonTest, SizeAndLenAndReset)
{
    constexpr int kCapacity = 256;
    ASSERT_EQ(0, adapter_.Create(kCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    EXPECT_EQ(kCapacity, ufifo_size(fifo));
    EXPECT_EQ(0, ufifo_len(fifo));
    ASSERT_EQ(ValueBytes(), adapter_.PutValue(fifo, 1));
    EXPECT_EQ(ValueBytes(), ufifo_len(fifo));
    ASSERT_EQ(0, ufifo_reset(fifo));
    EXPECT_EQ(0, ufifo_len(fifo));
}

TEST_P(SingletonTest, LargeDataThroughput)
{
    constexpr int kCapacity = 4096;
    constexpr int kIterations = 500;
    ASSERT_EQ(0, adapter_.Create(kCapacity));
    ufifo_t *fifo = adapter_.GetMainHandle();
    for (int value = 0; value < kIterations; ++value) {
        ASSERT_EQ(ValueBytes(), adapter_.PutValue(fifo, value));
        int out = -1;
        ASSERT_EQ(ValueBytes(), adapter_.GetValue(fifo, out));
        EXPECT_EQ(value, out);
    }
}

INSTANTIATE_TEST_SUITE_P(UfifoTests, SingletonTest, testing::ValuesIn(ALL_COMBINATIONS), PrintParam);

} // namespace
