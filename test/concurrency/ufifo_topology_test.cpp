#include <algorithm>

#include "ufifo_test_support.hpp"

namespace {

struct Topology {
    int producers;
    int consumers;

    std::vector<TestParam> Configurations() const
    {
        std::vector<TestParam> supported;
        for (const auto &param : ALL_COMBINATIONS) {
            if (param.lock == UFIFO_LOCK_NONE && producers > 1)
                continue;
            if (param.lock == UFIFO_LOCK_NONE && consumers > 1 && param.mode == DataMode::SOLE)
                continue;
            supported.push_back(param);
        }
        return supported;
    }
};

constexpr Topology kSpsc{ 1, 1 };
constexpr Topology kSpmc{ 1, 3 };
constexpr Topology kMpsc{ 3, 1 };
constexpr Topology kMpmc{ 2, 2 };
constexpr int kProducerStride = 100000;
constexpr long kReadTimeoutMs = 10;

struct TopologyRun {
    TopologyRun(Topology topology, int messages_per_producer, bool shared)
        : producer_count(topology.producers),
          messages_per_producer(messages_per_producer),
          total_messages(topology.producers * messages_per_producer),
          shared(shared),
          gate(topology.producers + topology.consumers),
          deadline(std::chrono::seconds(30)),
          received(topology.consumers)
    {}

    void Fail(int failure)
    {
        first_failure.Record(failure);
    }

    bool ShouldStop()
    {
        if (!first_failure.Ok())
            return true;
        if (!deadline.Expired())
            return false;
        Fail(-ETIMEDOUT);
        return true;
    }

    bool NeedsMore(const std::vector<int> &values) const
    {
        if (shared)
            return values.size() < static_cast<size_t>(total_messages);
        return sole_consumed.load(std::memory_order_relaxed) < total_messages;
    }

    int producer_count;
    int messages_per_producer;
    int total_messages;
    bool shared;
    StartGate gate;
    TestDeadline deadline;
    std::atomic<int> sole_consumed{ 0 };
    FirstFailure first_failure;
    std::vector<std::vector<int>> received;
    std::vector<std::thread> threads;
};

class TopologyTest : public UfifoAdapterTest {
  protected:
    void AddProducer(TopologyRun &run, int producer_index)
    {
        run.threads.emplace_back([&, producer_index]() {
            if (!run.gate.ArriveAndWait(run.deadline)) {
                run.Fail(-ETIMEDOUT);
                return;
            }
            ufifo_t *handle = adapter_.GetHandle(producer_index);
            if (!handle) {
                run.Fail(-EINVAL);
                return;
            }
            for (int count = 0; count < run.messages_per_producer && !run.ShouldStop();) {
                const int value = producer_index * kProducerStride + count;
                ssize_t ret = adapter_.PutValue(handle, value, producer_index);
                if (ret > 0) {
                    count++;
                } else if (ret == -EAGAIN) {
                    std::this_thread::yield();
                } else {
                    run.Fail(ret < 0 ? static_cast<int>(ret) : -EIO);
                }
            }
        });
    }

    void AddConsumer(TopologyRun &run, int handle_index)
    {
        run.threads.emplace_back([&, handle_index]() {
            if (!run.gate.ArriveAndWait(run.deadline)) {
                run.Fail(-ETIMEDOUT);
                return;
            }
            ufifo_t *handle = adapter_.GetHandle(handle_index);
            if (!handle) {
                run.Fail(-EINVAL);
                return;
            }
            std::vector<int> &values = run.received[handle_index - run.producer_count];
            values.reserve(run.total_messages);
            while (run.NeedsMore(values) && !run.ShouldStop()) {
                int value = 0;
                ssize_t ret = adapter_.GetValue(handle, value, kReadTimeoutMs);
                if (ret > 0) {
                    values.push_back(value);
                    if (!run.shared)
                        run.sole_consumed.fetch_add(1, std::memory_order_relaxed);
                } else if (ret != -EAGAIN && ret != -ETIMEDOUT) {
                    run.Fail(ret < 0 ? static_cast<int>(ret) : -EIO);
                }
            }
        });
    }

    std::vector<int> ExpectedValues(const TopologyRun &run)
    {
        std::vector<int> expected;
        expected.reserve(run.total_messages);
        for (int producer = 0; producer < run.producer_count; producer++) {
            for (int count = 0; count < run.messages_per_producer; count++)
                expected.push_back(producer * kProducerStride + count);
        }
        return expected;
    }

    void ExpectProducerOrder(const TopologyRun &run, const std::vector<int> &values)
    {
        std::vector<int> next_count(run.producer_count, 0);
        for (int value : values) {
            const int producer = value / kProducerStride;
            const int count = value % kProducerStride;
            if (producer < 0 || producer >= run.producer_count) {
                ADD_FAILURE() << "Invalid producer id in value " << value;
                continue;
            }
            EXPECT_EQ(next_count[producer], count) << "Out-of-order value from producer " << producer;
            next_count[producer]++;
        }
        for (int count : next_count)
            EXPECT_EQ(run.messages_per_producer, count);
    }

    void ExpectExactValues(const std::vector<int> &expected, std::vector<int> actual)
    {
        std::sort(actual.begin(), actual.end());
        EXPECT_EQ(expected, actual);
    }

    void RunTopology(Topology topology, int messages_per_producer, int fifo_size)
    {
        ASSERT_LE(messages_per_producer, kProducerStride);
        const int handle_count = topology.producers + topology.consumers;
        ASSERT_EQ(0, adapter_.Create(fifo_size, handle_count, UFIFO_ROLE_PRODUCER));
        for (int index = 1; index < handle_count; index++) {
            ufifo_t *handle = nullptr;
            const ufifo_role_e role = (index < topology.producers) ? UFIFO_ROLE_PRODUCER : UFIFO_ROLE_CONSUMER;
            ASSERT_EQ(0, adapter_.Attach(&handle, role));
        }

        TopologyRun run(topology, messages_per_producer, adapter_.GetMode() == DataMode::SHARED);
        for (int producer = 0; producer < topology.producers; producer++)
            AddProducer(run, producer);
        for (int consumer = 0; consumer < topology.consumers; consumer++)
            AddConsumer(run, topology.producers + consumer);
        if (!run.gate.Release(run.deadline))
            run.Fail(-ETIMEDOUT);
        for (auto &thread : run.threads)
            thread.join();

        ASSERT_EQ(0, run.first_failure.Get());
        CheckResults(run);
    }

    void CheckResults(const TopologyRun &run)
    {
        const std::vector<int> expected = ExpectedValues(run);
        if (run.shared) {
            for (const auto &values : run.received) {
                EXPECT_EQ(run.total_messages, static_cast<int>(values.size()));
                ExpectExactValues(expected, values);
                ExpectProducerOrder(run, values);
            }
        } else {
            std::vector<int> all_values;
            all_values.reserve(run.total_messages);
            for (const auto &values : run.received)
                all_values.insert(all_values.end(), values.begin(), values.end());
            EXPECT_EQ(run.total_messages, run.sole_consumed.load(std::memory_order_relaxed));
            ExpectExactValues(expected, std::move(all_values));
        }
    }
};

class SpscTest : public TopologyTest {};
class SpmcTest : public TopologyTest {};
class MpscTest : public TopologyTest {};
class MpmcTest : public TopologyTest {};

TEST_P(SpscTest, Basic)
{
    RunTopology(kSpsc, 1000, 4096);
}

TEST_P(SpscTest, Boundary)
{
    RunTopology(kSpsc, 200, 128);
}

TEST_P(SpscTest, Stress)
{
    RunTopology(kSpsc, 30000, 4096);
}

INSTANTIATE_TEST_SUITE_P(UfifoTests, SpscTest, testing::ValuesIn(kSpsc.Configurations()), PrintParam);

TEST_P(SpmcTest, Basic)
{
    RunTopology(kSpmc, 1000, 4096);
}

TEST_P(SpmcTest, Boundary)
{
    RunTopology(kSpmc, 200, 128);
}

TEST_P(SpmcTest, Stress)
{
    RunTopology(kSpmc, 30000, 4096);
}

INSTANTIATE_TEST_SUITE_P(UfifoTests, SpmcTest, testing::ValuesIn(kSpmc.Configurations()), PrintParam);

TEST_P(MpscTest, Basic)
{
    RunTopology(kMpsc, 1000, 4096);
}

TEST_P(MpscTest, Boundary)
{
    RunTopology(kMpsc, 200, 128);
}

TEST_P(MpscTest, Stress)
{
    RunTopology(kMpsc, 30000, 4096);
}

INSTANTIATE_TEST_SUITE_P(UfifoTests, MpscTest, testing::ValuesIn(kMpsc.Configurations()), PrintParam);

TEST_P(MpmcTest, Basic)
{
    RunTopology(kMpmc, 1000, 4096);
}

TEST_P(MpmcTest, Boundary)
{
    RunTopology(kMpmc, 200, 128);
}

TEST_P(MpmcTest, Stress)
{
    RunTopology(kMpmc, 30000, 4096);
}

INSTANTIATE_TEST_SUITE_P(UfifoTests, MpmcTest, testing::ValuesIn(kMpmc.Configurations()), PrintParam);

} // namespace

TEST_F(EdgeCaseTest, LockFreeLostWakeupStress)
{
    std::string name = GenerateName("lf_wakeup_stress");
    ufifo_init_t init = {};
    init.opt = UFIFO_OPT_ALLOC;
    init.alloc.size = 1024;
    init.alloc.max_users = 2;
    init.alloc.data_mode = UFIFO_DATA_SOLE;
    init.alloc.lock = UFIFO_LOCK_NONE;
    init.alloc.force = 1;

    ufifo_t *writer = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &writer));

    ufifo_init_t attach = {};
    attach.opt = UFIFO_OPT_ATTACH;
    ufifo_t *reader = nullptr;
    ASSERT_EQ(0, ufifo_open(name.c_str(), &attach, &reader));

    const int iterations = 50000;
    std::atomic<int> consumed{ 0 };
    FirstFailure first_failure;
    std::atomic<bool> stop{ false };
    TestDeadline deadline(std::chrono::seconds(10));

    std::thread reader_thread([&]() {
        char buf[1];
        for (int i = 0; i < iterations; i++) {
            ssize_t ret = ufifo_get_timeout(reader, buf, 1, 500);
            if (ret == 1) {
                consumed++;
            } else {
                first_failure.Record(ret < 0 ? static_cast<int>(ret) : -EIO);
                stop.store(true);
                break;
            }
        }
    });

    for (int i = 0; i < iterations; i++) {
        char data[1] = { 0x42 };
        for (;;) {
            ssize_t ret = ufifo_put(writer, data, 1);
            if (ret == 1)
                break;
            if (ret != -EAGAIN) {
                first_failure.Record(ret < 0 ? static_cast<int>(ret) : -EIO);
                stop.store(true);
                break;
            }
            if (stop.load() || deadline.Expired()) {
                first_failure.Record(-ETIMEDOUT);
                stop.store(true);
                break;
            }
            std::this_thread::yield();
        }
        if (stop.load())
            break;
    }

    stop.store(true);
    reader_thread.join();
    EXPECT_EQ(0, first_failure.Get());
    EXPECT_EQ(iterations, consumed.load()) << "Lost wakeup occurred during Lock-Free stress test";

    EXPECT_EQ(0, ufifo_close(reader));
    EXPECT_EQ(0, ufifo_destroy(writer));
}
