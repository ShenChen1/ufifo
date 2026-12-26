#ifndef UFIFO_RING_FIXTURE_HPP
#define UFIFO_RING_FIXTURE_HPP

#include "ufifo_test_support.hpp"

#include <array>
#include <tuple>

namespace ufifo_ring_test {

using Configuration = std::tuple<ufifo_data_mode_e, ufifo_lock_e, ufifo_role_e>;
constexpr size_t kCapacity = 8;
constexpr std::array<uint8_t, kCapacity> kInput{ 0, 1, 2, 3, 4, 5, 6, 7 };
constexpr long kTimeoutMs = 1000;
enum class Variant { Nonblocking, Blocking, Timed };
constexpr Variant kVariants[] = { Variant::Nonblocking, Variant::Blocking, Variant::Timed };

inline auto Locks()
{
    return ::testing::Values(UFIFO_LOCK_NONE, UFIFO_LOCK_THREAD, UFIFO_LOCK_PROCESS);
}

inline auto AllConfigurations()
{
    return ::testing::Combine(::testing::Values(UFIFO_DATA_SOLE, UFIFO_DATA_SHARED),
                              Locks(),
                              ::testing::Values(UFIFO_ROLE_PRODUCER, UFIFO_ROLE_DUPLEX));
}

class RingFixture : public ::testing::TestWithParam<Configuration> {
  protected:
    void SetUp() override
    {
        ufifo_init_t init{};
        init.opt = UFIFO_OPT_ALLOC;
        init.role = std::get<2>(GetParam());
        init.alloc.size = kCapacity;
        init.alloc.force = 1;
        init.alloc.max_users = 1;
        init.alloc.data_mode = std::get<0>(GetParam());
        init.alloc.lock = std::get<1>(GetParam());
        const auto name = GenerateName("ring");
        ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &writer_));
        if (init.role == UFIFO_ROLE_DUPLEX) {
            reader_ = writer_;
            return;
        }
        init.opt = UFIFO_OPT_ATTACH;
        init.role = UFIFO_ROLE_CONSUMER;
        ASSERT_EQ(0, ufifo_open(name.c_str(), &init, &reader_));
    }

    void TearDown() override
    {
        if (reader_ && reader_ != writer_) {
            EXPECT_EQ(0, ufifo_close(reader_));
        }
        if (writer_) {
            EXPECT_EQ(0, ufifo_destroy(writer_));
        }
    }

    void SetEmptyPosition(size_t position)
    {
        ufifo_atomic_store_relaxed(writer_->kfifo.in, position);
        ufifo_atomic_store_relaxed(reader_->kfifo.out, position);
        ufifo_atomic_store_relaxed(&writer_->ctrl->cached_min_out, position);
    }

    ufifo_t *writer_ = nullptr;
    ufifo_t *reader_ = nullptr;
};

} // namespace ufifo_ring_test

#endif /* UFIFO_RING_FIXTURE_HPP */
