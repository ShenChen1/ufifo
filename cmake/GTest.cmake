# GTest support
include(FetchContent)
FetchContent_Declare(
    googletest
    URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
)
set(gtest_force_shared_crt ON CACHE BOOL "" FORCE)
set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(googletest)

# Integration tests share one executable; boundary doubles run in isolated executables.
add_executable(ufifo_test
    test/contract/ufifo_api_test.cpp
    test/contract/ufifo_errno_test.cpp
    test/contract/ufifo_layout_test.cpp
    test/contract/ufifo_role_test.cpp
    test/data/kfifo_copy_test.cpp
    test/data/ufifo_single_handle_test.cpp
    test/data/ufifo_prechecked_write_test.cpp
    test/data/ufifo_read_cursor_test.cpp
    test/data/ufifo_shared_data_regression_test.cpp
    test/data/ufifo_tag_test.cpp
    test/wait/ufifo_predicate_test.cpp
    test/wait/ufifo_wait_integration_test.cpp
    test/wait/ufifo_wait_policy_test.cpp
    test/wait/ufifo_wait_word_test.cpp
    test/concurrency/ufifo_topology_test.cpp
    test/lifecycle/ufifo_fault_test.cpp
    test/lifecycle/ufifo_lifetime_test.cpp
    test/lifecycle/ufifo_recovery_test.cpp
    test/support/ufifo_test_runtime_test.cpp
    test/benchmark/ufifo_bench_test.cpp
    test/support/ufifo_test_runtime.cpp
    test/support/ufifo_test_support.cpp
    test/benchmark/ufifo_bench_support.cpp
)
target_include_directories(ufifo_test PRIVATE
    ${CMAKE_SOURCE_DIR}/inc
    ${CMAKE_SOURCE_DIR}/test/support
    ${CMAKE_SOURCE_DIR}/test/benchmark
)
target_compile_options(ufifo_test PRIVATE -Wno-error=maybe-uninitialized)

add_executable(ufifo_wait_protocol_test test/wait/ufifo_wait_protocol_test.cpp)
target_link_options(ufifo_wait_protocol_test PRIVATE
    -Wl,--wrap=__ufifo_wait_arm
    -Wl,--wrap=__ufifo_futex_wait
    -Wl,--wrap=__ufifo_data_unlock
    -Wl,--wrap=__ufifo_data_lock_until
)

add_executable(ufifo_data_lock_test test/lifecycle/ufifo_data_lock_test.cpp)
target_link_options(ufifo_data_lock_test PRIVATE
    -Wl,--wrap=pthread_mutex_lock
    -Wl,--wrap=pthread_mutex_clocklock
    -Wl,--wrap=pthread_mutex_consistent
    -Wl,--wrap=pthread_mutex_unlock
    -Wl,--wrap=__ufifo_reset_data_locked
    -Wl,--wrap=__ufifo_wait_notify
)

add_executable(ufifo_creation_test test/lifecycle/ufifo_creation_test.cpp)
target_link_options(ufifo_creation_test PRIVATE
    -Wl,--wrap=__ufifo_lifetime_lock_exclusive
    -Wl,--wrap=__ufifo_lock_init
    -Wl,--wrap=close
)

foreach(target ufifo_test ufifo_wait_protocol_test ufifo_data_lock_test ufifo_creation_test)
    target_link_libraries(${target} PRIVATE ufifo_static ${RT_LIBRARY} ${PTHREAD_LIBRARY} GTest::gtest_main)
    target_compile_options(${target} PRIVATE -g -O0 -Wall -Werror)
    if(COVERAGE)
        ufifo_enable_coverage(${target})
    endif()
endforeach()
add_dependencies(ufifo_test ufifo_wait_protocol_test ufifo_data_lock_test ufifo_creation_test)

include(GoogleTest)
if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
    gtest_discover_tests(ufifo_test PROPERTIES TIMEOUT 45)
    gtest_discover_tests(ufifo_wait_protocol_test NO_PRETTY_VALUES PROPERTIES TIMEOUT 5)
    gtest_discover_tests(ufifo_data_lock_test PROPERTIES TIMEOUT 5)
    gtest_discover_tests(ufifo_creation_test PROPERTIES TIMEOUT 5)
    set_property(DIRECTORY APPEND PROPERTY TEST_INCLUDE_FILES "${CMAKE_SOURCE_DIR}/test/cmake/labels.cmake")
endif()

include(Stability)
if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
    add_test(NAME UfifoRegistrationTest.ExitDuringRegister COMMAND ufifo_registration_test register)
    add_test(NAME UfifoRegistrationTest.ExitDuringUnregister COMMAND ufifo_registration_test unregister)
    add_test(NAME UfifoRegistrationTest.LastInheritedReference COMMAND ufifo_registration_test inherited)
    set_tests_properties(UfifoRegistrationTest.ExitDuringRegister UfifoRegistrationTest.ExitDuringUnregister
        UfifoRegistrationTest.LastInheritedReference PROPERTIES TIMEOUT 10 LABELS "functional;quick;lifecycle;protocol")
endif()

if(NOT CMAKE_CROSSCOMPILING)
    find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        add_test(NAME UfifoSoakTest.ResourceMonitor COMMAND ${Python3_EXECUTABLE} -B -m unittest test_monitor
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/test/stability)
        set_tests_properties(UfifoSoakTest.ResourceMonitor PROPERTIES LABELS tools TIMEOUT 15)
    endif()
endif()

foreach(target ufifo_churn ufifo_matrix)
    add_executable(${target} test/stability/${target}.cpp test/support/ufifo_test_runtime.cpp)
    target_include_directories(${target} PRIVATE test/support)
    target_compile_options(${target} PRIVATE -Wall -Werror)
    target_link_libraries(${target} PRIVATE ufifo_shared ${RT_LIBRARY} ${PTHREAD_LIBRARY})
    add_dependencies(ufifo_test ${target})
endforeach()
if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
    add_test(NAME UfifoChurnTest.DynamicReader COMMAND ufifo_churn 1)
    add_test(NAME UfifoChurnTest.ReaderDeath COMMAND ufifo_churn 1 reap)
    set_tests_properties(UfifoChurnTest.DynamicReader UfifoChurnTest.ReaderDeath PROPERTIES
        TIMEOUT 30 LABELS "functional;stress;lifecycle;process")

    foreach(scenario sole broadcast process tight corrupt)
        add_test(NAME UfifoMatrixTest.${scenario} COMMAND ufifo_matrix 1 ${scenario})
        set_tests_properties(UfifoMatrixTest.${scenario} PROPERTIES
            TIMEOUT 30 LABELS "functional;stress;concurrency;process")
    endforeach()
endif()
if(NOT CMAKE_CROSSCOMPILING)
    add_test(NAME UfifoMatrixTest.Runner COMMAND bash ${CMAKE_SOURCE_DIR}/test/stability/test_matrix.sh)
    set_tests_properties(UfifoMatrixTest.Runner PROPERTIES TIMEOUT 10 LABELS tools)
    add_test(NAME UfifoArm64Test.Runner COMMAND bash ${CMAKE_SOURCE_DIR}/test/stability/test_arm64.sh)
    set_tests_properties(UfifoArm64Test.Runner PROPERTIES TIMEOUT 30 LABELS tools)
endif()
