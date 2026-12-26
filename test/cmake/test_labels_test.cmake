cmake_minimum_required(VERSION 3.14)

function(set_tests_properties name)
    if(NOT ARGC EQUAL 4 OR NOT ARGV1 STREQUAL "PROPERTIES" OR NOT ARGV2 STREQUAL "LABELS")
        message(FATAL_ERROR "Unexpected properties for ${name}")
    endif()
    set_property(GLOBAL PROPERTY "labels_${name}" "${ARGV3}")
endfunction()

set(ufifo_test_TESTS
    UfifoApiTest.GetVersion
    UfifoTests/SingletonTest.LargeDataThroughput/Byte_Sole_NoLock
    UfifoTests/SpmcTest.Basic/Byte_Shared_NoLock
    UfifoTests/SpmcTest.Stress/Byte_Shared_NoLock
    EdgeCaseTest.DeadReaderReapWakesBlockedWriter
    FaultInjectionTest.LockNoneWaiterRace
    UfifoBenchTest.SummaryUsesMedianAndReportsSpread)
set(ufifo_wait_protocol_test_TESTS SharedTx/UfifoSharedWriterTest.PartialProgressInvalidatesTheFirstEpoch/0)
set(ufifo_data_lock_test_TESTS UfifoDataLockTest.TimedOwnerDeathUsesSameRecoveryOrder)
include("${CMAKE_CURRENT_LIST_DIR}/labels.cmake")

function(expect_labels name expected)
    get_property(labels GLOBAL PROPERTY "labels_${name}")
    if(NOT "${labels}" STREQUAL "${expected}")
        message(FATAL_ERROR "${name} expected ${expected}, got ${labels}")
    endif()
endfunction()

expect_labels(UfifoApiTest.GetVersion "functional;quick;contract")
expect_labels(UfifoTests/SingletonTest.LargeDataThroughput/Byte_Sole_NoLock "functional;quick;data")
expect_labels(UfifoTests/SpmcTest.Basic/Byte_Shared_NoLock "functional;quick;concurrency")
expect_labels(UfifoTests/SpmcTest.Stress/Byte_Shared_NoLock "functional;stress;concurrency")
expect_labels(EdgeCaseTest.DeadReaderReapWakesBlockedWriter "functional;quick;wait")
expect_labels(FaultInjectionTest.LockNoneWaiterRace "functional;stress;lifecycle")
expect_labels(UfifoBenchTest.SummaryUsesMedianAndReportsSpread "tools")
expect_labels("${ufifo_wait_protocol_test_TESTS}" "functional;quick;wait;protocol")
expect_labels("${ufifo_data_lock_test_TESTS}" "functional;quick;lifecycle;protocol")
