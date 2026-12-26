#include <array>
#include <gtest/gtest.h>
#include <new>
#include <vector>

extern "C" {
#include "ufifo_internal.h"
int __real_pthread_mutex_lock(pthread_mutex_t *mutex);
int __real_pthread_mutex_clocklock(pthread_mutex_t *mutex, clockid_t clock, const timespec *deadline);
int __real_pthread_mutex_consistent(pthread_mutex_t *mutex);
int __real_pthread_mutex_unlock(pthread_mutex_t *mutex);
void __real___ufifo_reset_data_locked(ufifo_t *handle);
void __real___ufifo_wait_notify(ufifo_atomic_uint32_t *word);
}

namespace {
enum class Event { Lock, TimedLock, Reset, Consistent, NotifyRx, NotifyTx, Unlock };

struct LockScript {
    ufifo_t *handle = nullptr;
    pthread_mutex_t *mutex = nullptr;
    const timespec *deadline = nullptr;
    int lock_result = 0;
    int consistent_result = 0;
    int unlock_result = 0;
    std::vector<Event> events;
};

// Link-time boundary doubles apply only to this fixture's mutex and handle.
LockScript *current_script = nullptr;

class UfifoDataLockTest : public ::testing::Test {
  protected:
    void SetUp() override
    {
        ctrl_ = new (storage_.data()) ufifo_ctrl_t{};
        handle_.ctrl = ctrl_;
        handle_.lock_type = UFIFO_LOCK_PROCESS;
        script_.handle = &handle_;
        script_.mutex = &ctrl_->data_mutex;
        current_script = &script_;
    }

    void TearDown() override
    {
        current_script = nullptr;
        ctrl_->~ufifo_ctrl_t();
    }

    int RunTimed()
    {
        script_.deadline = &deadline_;
        return __ufifo_data_lock_until(&handle_, script_.deadline);
    }

    void ExpectEvents(std::initializer_list<Event> events)
    {
        EXPECT_EQ(std::vector<Event>(events), script_.events);
    }

    alignas(ufifo_ctrl_t) std::array<unsigned char, sizeof(ufifo_ctrl_t)> storage_{};
    ufifo_ctrl_t *ctrl_ = nullptr;
    ufifo_t handle_{};
    timespec deadline_{123, 456};
    LockScript script_;
};

TEST_F(UfifoDataLockTest, UntimedSuccessKeepsLockOwnership)
{
    handle_.lock_type = UFIFO_LOCK_THREAD;
    EXPECT_EQ(0, __ufifo_data_lock(&handle_));
    ExpectEvents({Event::Lock});
}

TEST_F(UfifoDataLockTest, TimedSuccessUsesOriginalDeadline)
{
    EXPECT_EQ(0, RunTimed());
    ExpectEvents({Event::TimedLock});
    EXPECT_EQ(123, deadline_.tv_sec);
    EXPECT_EQ(456, deadline_.tv_nsec);
}

TEST_F(UfifoDataLockTest, LockNoneDoesNotTouchMutexOrDeadline)
{
    handle_.lock_type = UFIFO_LOCK_NONE;
    EXPECT_EQ(0, __ufifo_data_lock(&handle_));
    EXPECT_EQ(0, RunTimed());
    ExpectEvents({});
}

TEST_F(UfifoDataLockTest, OrdinaryFailuresDoNotRecoverOrUnlock)
{
    for (const int error : {ETIMEDOUT, ENOTRECOVERABLE, EINVAL}) {
        script_.events.clear();
        script_.lock_result = error;
        EXPECT_EQ(-error, RunTimed());
        ExpectEvents({Event::TimedLock});
    }
}

TEST_F(UfifoDataLockTest, OwnerDeathResetsNotifiesAndReleasesLock)
{
    script_.lock_result = EOWNERDEAD;
    EXPECT_EQ(-EOWNERDEAD, __ufifo_data_lock(&handle_));
    ExpectEvents({Event::Lock, Event::Reset, Event::Consistent, Event::NotifyRx, Event::NotifyTx, Event::Unlock});
}

TEST_F(UfifoDataLockTest, TimedOwnerDeathUsesSameRecoveryOrder)
{
    script_.lock_result = EOWNERDEAD;
    EXPECT_EQ(-EOWNERDEAD, RunTimed());
    ExpectEvents({Event::TimedLock, Event::Reset, Event::Consistent, Event::NotifyRx, Event::NotifyTx, Event::Unlock});
}

TEST_F(UfifoDataLockTest, ConsistentFailureWinsOverUnlockFailure)
{
    script_.lock_result = EOWNERDEAD;
    script_.consistent_result = EINVAL;
    script_.unlock_result = EPERM;
    EXPECT_EQ(-EINVAL, __ufifo_data_lock(&handle_));
    ExpectEvents({Event::Lock, Event::Reset, Event::Consistent, Event::Unlock});
}

TEST_F(UfifoDataLockTest, UnlockFailureWinsOverOwnerDeathReport)
{
    script_.lock_result = EOWNERDEAD;
    script_.unlock_result = EPERM;
    EXPECT_EQ(-EPERM, __ufifo_data_lock(&handle_));
    ExpectEvents({Event::Lock, Event::Reset, Event::Consistent, Event::NotifyRx, Event::NotifyTx, Event::Unlock});
}
} // namespace

extern "C" int __wrap_pthread_mutex_lock(pthread_mutex_t *mutex)
{
    if (!current_script || mutex != current_script->mutex)
        return __real_pthread_mutex_lock(mutex);
    current_script->events.push_back(Event::Lock);
    return current_script->lock_result;
}

extern "C" int __wrap_pthread_mutex_clocklock(pthread_mutex_t *mutex, clockid_t clock, const timespec *deadline)
{
    if (!current_script || mutex != current_script->mutex)
        return __real_pthread_mutex_clocklock(mutex, clock, deadline);
    EXPECT_EQ(CLOCK_MONOTONIC, clock);
    EXPECT_EQ(current_script->deadline, deadline);
    current_script->events.push_back(Event::TimedLock);
    return current_script->lock_result;
}

extern "C" int __wrap_pthread_mutex_consistent(pthread_mutex_t *mutex)
{
    if (!current_script || mutex != current_script->mutex)
        return __real_pthread_mutex_consistent(mutex);
    current_script->events.push_back(Event::Consistent);
    return current_script->consistent_result;
}

extern "C" int __wrap_pthread_mutex_unlock(pthread_mutex_t *mutex)
{
    if (!current_script || mutex != current_script->mutex)
        return __real_pthread_mutex_unlock(mutex);
    current_script->events.push_back(Event::Unlock);
    return current_script->unlock_result;
}

extern "C" void __wrap___ufifo_reset_data_locked(ufifo_t *handle)
{
    if (!current_script || handle != current_script->handle)
        return __real___ufifo_reset_data_locked(handle);
    current_script->events.push_back(Event::Reset);
}

extern "C" void __wrap___ufifo_wait_notify(ufifo_atomic_uint32_t *word)
{
    if (!current_script)
        return __real___ufifo_wait_notify(word);
    if (word == __ufifo_rx_wait_word(current_script->handle)) {
        current_script->events.push_back(Event::NotifyRx);
    } else if (word == __ufifo_tx_wait_word(current_script->handle)) {
        current_script->events.push_back(Event::NotifyTx);
    } else {
        __real___ufifo_wait_notify(word);
    }
}
