target_sources(ufifo_test PRIVATE
    test/wait/ufifo_progress_test.cpp
    test/lifecycle/ufifo_peer_exit_test.cpp
)

add_executable(ufifo_registration_test test/lifecycle/ufifo_registration_test.c)
target_link_libraries(ufifo_registration_test PRIVATE ufifo_static ${RT_LIBRARY} ${PTHREAD_LIBRARY})
target_compile_options(ufifo_registration_test PRIVATE -Wall -Werror)
target_link_options(ufifo_registration_test PRIVATE -Wl,--wrap=pthread_mutex_lock)
add_dependencies(ufifo_test ufifo_registration_test)
if(COVERAGE)
    ufifo_enable_coverage(ufifo_registration_test)
endif()
if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
    add_test(NAME UfifoRegistrationTest.PublishAfterTwoLaps COMMAND ufifo_registration_test)
    set_tests_properties(UfifoRegistrationTest.PublishAfterTwoLaps
        PROPERTIES TIMEOUT 10 LABELS "functional;quick;lifecycle;protocol")
endif()

add_executable(ufifo_soak test/stability/ufifo_soak.c)
target_link_libraries(ufifo_soak PRIVATE ufifo_shared ${RT_LIBRARY} ${PTHREAD_LIBRARY})
target_compile_options(ufifo_soak PRIVATE -Wall -Werror)
add_dependencies(ufifo_test ufifo_soak)
if(NOT CMAKE_CROSSCOMPILING OR CMAKE_CROSSCOMPILING_EMULATOR)
    add_test(NAME UfifoSoakTest.Broadcast COMMAND ufifo_soak 1)
    add_test(NAME UfifoSoakTest.Corruption COMMAND ufifo_soak 1 corrupt)
    add_test(NAME UfifoSoakTest.Stall COMMAND ufifo_soak 1 stall)
    set_tests_properties(UfifoSoakTest.Broadcast UfifoSoakTest.Corruption UfifoSoakTest.Stall
        PROPERTIES TIMEOUT 30 LABELS "functional;stress;concurrency;process")
endif()
