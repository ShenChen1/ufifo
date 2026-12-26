#include "ufifo_test_support.hpp"

#include <array>

TEST_F(EdgeCaseTest, SharedModePutRespectsMinOut)
{
    std::string name = GenerateName("mpsc_minout");
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 256;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_THREAD;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.max_users = 2;

    ufifo_t *fast_reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &fast_reader));

    ufifo_t *slow_reader = nullptr;
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &slow_reader));

    char original[120];
    memset(original, 0xAA, sizeof(original));
    ASSERT_EQ(120, ufifo_put(fast_reader, original, sizeof(original)));

    char fast_output[120] = {};
    ASSERT_EQ(120, ufifo_get(fast_reader, fast_output, sizeof(fast_output)));

    char oversized[200];
    memset(oversized, 0xBB, sizeof(oversized));
    EXPECT_EQ(-EAGAIN, ufifo_put(fast_reader, oversized, sizeof(oversized)));

    char fitting[100];
    memset(fitting, 0xCC, sizeof(fitting));
    EXPECT_EQ(100, ufifo_put(fast_reader, fitting, sizeof(fitting)));

    char slow_output[120] = {};
    ASSERT_EQ(120, ufifo_get(slow_reader, slow_output, sizeof(slow_output)));
    EXPECT_EQ(0, memcmp(slow_output, original, sizeof(original)));

    EXPECT_EQ(0, ufifo_close(slow_reader));
    EXPECT_EQ(0, ufifo_destroy(fast_reader));
}

TEST_F(EdgeCaseTest, SharedModeNoUnsignedOverflow)
{
    std::string name = GenerateName("mpsc_nooverflow");
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 256;
    init.alloc.force = 1;
    init.alloc.lock = UFIFO_LOCK_THREAD;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.max_users = 2;

    ufifo_t *fast_reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &fast_reader));

    ufifo_t *slow_reader = nullptr;
    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &slow_reader));

    char data[128];
    char output[128];
    memset(data, 0xAB, sizeof(data));
    size_t total_put = 0;
    for (int iteration = 0; iteration < 10; iteration++) {
        const ssize_t result = ufifo_put(fast_reader, data, sizeof(data));
        if (result <= 0)
            break;
        total_put += static_cast<size_t>(result);
        ASSERT_EQ(result, ufifo_get(fast_reader, output, sizeof(output)));
    }
    EXPECT_LE(total_put, 256U);

    size_t total_read = 0;
    while (total_read < total_put) {
        const ssize_t result = ufifo_get(slow_reader, output, sizeof(output));
        if (result <= 0)
            break;
        total_read += static_cast<size_t>(result);
    }
    EXPECT_EQ(total_put, total_read);

    EXPECT_EQ(0, ufifo_close(slow_reader));
    EXPECT_EQ(0, ufifo_destroy(fast_reader));
}

TEST(UfifoSharedProgressTest, BacklogDefersScanningUntilPressureOrCatchUp)
{
    constexpr size_t kCapacity = 8;
    const auto name = GenerateName("shared_progress");
    ufifo_init_t init{};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = kCapacity;
    init.alloc.max_users = 2;
    init.alloc.data_mode = UFIFO_DATA_SHARED;
    init.alloc.lock = UFIFO_LOCK_NONE;
    init.role = UFIFO_ROLE_PRODUCER;
    ufifo_t *writer = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &writer));
    std::unique_ptr<ufifo_t, decltype(&ufifo_destroy)> owner(writer, ufifo_destroy);
    init.opt = UFIFO_OPT_ATTACH;
    init.role = UFIFO_ROLE_CONSUMER;
    ufifo_t *fast = nullptr;
    ufifo_t *slow = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &fast));
    std::unique_ptr<ufifo_t, decltype(&ufifo_close)> fast_guard(fast, ufifo_close);
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &slow));
    std::unique_ptr<ufifo_t, decltype(&ufifo_close)> slow_guard(slow, ufifo_close);

    char data[] = "abcdefgh";
    char output[kCapacity]{};
    ASSERT_EQ(kCapacity, ufifo_put(writer, data, kCapacity));
    ASSERT_EQ(3, ufifo_get(fast, output, 3));
    ASSERT_EQ(1, ufifo_skip(slow));
    EXPECT_EQ(0U, ufifo_atomic_load_acquire(&writer->ctrl->cached_min_out));
    EXPECT_EQ(-EAGAIN, ufifo_put(writer, data, 2));
    EXPECT_EQ(1U, ufifo_atomic_load_acquire(&writer->ctrl->cached_min_out));
    ASSERT_EQ(1, ufifo_put(writer, data, 1));

    ASSERT_EQ(6, ufifo_get(fast, output, kCapacity));
    EXPECT_EQ(0, memcmp(output, "defgha", 6));
    EXPECT_EQ(kCapacity, ufifo_len(writer));
    ASSERT_EQ(kCapacity, ufifo_get(slow, output, kCapacity));
    EXPECT_EQ(0, memcmp(output, "bcdefgha", kCapacity));
    EXPECT_EQ(0, ufifo_len(writer));
}

TEST(UfifoSharedProgressTest, FullBurstReusesSpaceOnlyAfterEveryReaderAdvances)
{
    constexpr size_t kReaderSlots = 64;
    constexpr size_t kReaders = 8;
    constexpr size_t kBurst = 64;
    constexpr size_t kMessageBytes = 1024;
    using Message = std::array<uint8_t, kMessageBytes>;
    UfifoTestAdapter fifo(DataFormat::BYTESTREAM, DataMode::SHARED, UFIFO_LOCK_NONE, GenerateName("shared_burst"));
    ASSERT_EQ(0, fifo.Create(kBurst * kMessageBytes, kReaderSlots, UFIFO_ROLE_PRODUCER));
    ufifo_t *writer = fifo.GetMainHandle();
    std::array<ufifo_t *, kReaders> readers{};
    for (auto &reader : readers)
        ASSERT_EQ(0, fifo.Attach(&reader, UFIFO_ROLE_CONSUMER));

    Message input{};
    for (size_t seq = 1; seq <= kBurst; ++seq) {
        input.fill(static_cast<uint8_t>(seq));
        ASSERT_EQ(kMessageBytes, ufifo_put(writer, input.data(), input.size())) << seq;
    }

    Message expected{}, output{};
    expected.fill(1);
    input.fill(kBurst + 1);
    for (auto *reader : readers) {
        ASSERT_EQ(-EAGAIN, ufifo_put(writer, input.data(), input.size()));
        ASSERT_EQ(kMessageBytes, ufifo_get(reader, output.data(), output.size()));
        ASSERT_EQ(expected, output);
    }
    ASSERT_EQ(kMessageBytes, ufifo_put(writer, input.data(), input.size()));
    ASSERT_EQ(-EAGAIN, ufifo_put(writer, input.data(), input.size()));

    for (auto *reader : readers) {
        for (size_t seq = 2; seq <= kBurst + 1; ++seq) {
            expected.fill(static_cast<uint8_t>(seq));
            ASSERT_EQ(kMessageBytes, ufifo_get(reader, output.data(), output.size())) << seq;
            ASSERT_EQ(expected, output) << seq;
        }
        EXPECT_EQ(-EAGAIN, ufifo_get(reader, output.data(), output.size()));
    }
    EXPECT_EQ(0, ufifo_len(writer));
}

TEST(UfifoSharedProgressTest, CatchUpPublishesPartialProgressAcrossAnInactiveSlot)
{
    constexpr size_t kSlots = 3;
    char input[] = "abcdefgh";
    constexpr size_t kCapacity = sizeof(input) - 1;
    constexpr size_t kPrefix = 3;
    UfifoTestAdapter fifo(DataFormat::BYTESTREAM, DataMode::SHARED, UFIFO_LOCK_NONE, GenerateName("shared_hole"));
    ASSERT_EQ(0, fifo.Create(kCapacity, kSlots, UFIFO_ROLE_PRODUCER));
    ufifo_t *writer = fifo.GetMainHandle();
    ufifo_t *departing = nullptr;
    ufifo_t *duplex = nullptr;
    ufifo_t *consumer = nullptr;
    ASSERT_EQ(0, fifo.Attach(&departing, UFIFO_ROLE_CONSUMER));
    ASSERT_EQ(0, fifo.Attach(&duplex, UFIFO_ROLE_DUPLEX));
    ASSERT_EQ(0, fifo.Attach(&consumer, UFIFO_ROLE_CONSUMER));
    ASSERT_EQ(0, fifo.Detach(departing));

    char output[kCapacity]{};
    ASSERT_EQ(kCapacity, ufifo_put(writer, input, kCapacity));
    ASSERT_EQ(kPrefix, ufifo_get(duplex, output, kPrefix));
    EXPECT_EQ(kCapacity, ufifo_len(writer));
    EXPECT_EQ(-EAGAIN, ufifo_put(writer, input, 1));

    ASSERT_EQ(kCapacity, ufifo_get(consumer, output, kCapacity));
    EXPECT_EQ(0, memcmp(input, output, kCapacity));
    EXPECT_EQ(kCapacity - kPrefix, ufifo_len(writer));
    ASSERT_EQ(kCapacity - kPrefix, ufifo_get(duplex, output, kCapacity));
    EXPECT_EQ(0, memcmp(input + kPrefix, output, kCapacity - kPrefix));
    EXPECT_EQ(0, ufifo_len(writer));
}
