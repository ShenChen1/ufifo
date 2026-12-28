# CTest loads this file after GoogleTest has expanded parameterized instances.
function(ufifo_assign_area area)
    foreach(key IN LISTS ARGN)
        set("ufifo_area_${key}" "${area}" PARENT_SCOPE)
    endforeach()
endfunction()

ufifo_assign_area(contract UfifoApiTest UfifoErrnoTest UfifoLayoutTest UfifoRoleTest)
ufifo_assign_area(data SingletonTest KfifoCopyTest KfifoGuardedCopyTest KfifoShortCopyTest TagSpecificTest
    UfifoPrecheckedWriteTest UfifoSharedDuplexWriteTest UfifoReadCursorTest UfifoSharedProgressTest
    EdgeCaseTest.SharedModePutRespectsMinOut EdgeCaseTest.SharedModeNoUnsignedOverflow)
ufifo_assign_area(wait UfifoPredicateTest UfifoSharedPredicateTest UfifoWaitIntegrationTest UfifoWaitPolicyTest
    UfifoSharedWaitPolicyTest UfifoWaitWordTest EdgeCaseTest.ReaderCloseWakesBlockedWriter
    EdgeCaseTest.ResetWakesBlockedWriter EdgeCaseTest.DeadReaderReapWakesBlockedWriter
    UfifoCoreRegressionTest.TimeoutIncludesInitialDataLockWait UfifoCoreRegressionTest.TimeoutIncludesDataLockReacquire)
ufifo_assign_area(concurrency SpscTest SpmcTest MpscTest MpmcTest EdgeCaseTest.LockFreeLostWakeupStress)
ufifo_assign_area(lifecycle FaultInjectionTest UfifoLifetimeTest UfifoReapTest EdgeCaseTest.AllocForceOverwrite
    EdgeCaseTest.SoleModeSlotReusePreservesUnreadData EdgeCaseTest.SharedModeUserLimit
    UfifoCoreRegressionTest.ReapDoesNotRemoveReusedLiveSlot UfifoCoreRegressionTest.ControlMutexRecoversWithLockNone)
ufifo_assign_area(tools UfifoBenchTest UfifoTestRuntimeTest)

foreach(name IN LISTS ufifo_test_TESTS)
    string(REGEX REPLACE "^[^./]+/" "" case "${name}")
    string(REGEX REPLACE "/.*$" "" case "${case}")
    string(REGEX REPLACE "[.].*$" "" suite "${case}")
    if(DEFINED ufifo_area_${case})
        set(area "${ufifo_area_${case}}")
    elseif(DEFINED ufifo_area_${suite})
        set(area "${ufifo_area_${suite}}")
    else()
        message(FATAL_ERROR "Unclassified GoogleTest case ${name} in test/cmake/labels.cmake")
    endif()

    if(area STREQUAL "tools")
        set_tests_properties("${name}" PROPERTIES LABELS tools)
    elseif(case MATCHES "[.](Stress|LockFreeLostWakeupStress|LockNoneWaiterRace)$")
        set_tests_properties("${name}" PROPERTIES LABELS "functional;stress;${area}")
    else()
        set_tests_properties("${name}" PROPERTIES LABELS "functional;quick;${area}")
    endif()
endforeach()
foreach(name IN LISTS ufifo_wait_protocol_test_TESTS)
    set_tests_properties("${name}" PROPERTIES LABELS "functional;quick;wait;protocol")
endforeach()
foreach(name IN LISTS ufifo_data_lock_test_TESTS ufifo_creation_test_TESTS)
    set_tests_properties("${name}" PROPERTIES LABELS "functional;quick;lifecycle;protocol")
endforeach()
