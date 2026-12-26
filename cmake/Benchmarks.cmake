add_executable(ufifo_bench
    test/benchmark/ufifo_bench_main.cpp
    test/benchmark/ufifo_bench_scenarios.cpp
    test/benchmark/ufifo_bench_support.cpp
)
target_link_libraries(ufifo_bench PRIVATE
    ufifo_shared
    ${RT_LIBRARY}
    ${PTHREAD_LIBRARY}
)
target_include_directories(ufifo_bench PRIVATE
    ${CMAKE_SOURCE_DIR}/inc
    ${CMAKE_SOURCE_DIR}/test/benchmark
)
target_compile_options(ufifo_bench PRIVATE -g -O3 -flto -Wall -Werror)
target_link_options(ufifo_bench PRIVATE -flto)

add_executable(ufifo_spmc EXCLUDE_FROM_ALL test/benchmark/spmc/broadcast.c)
target_compile_definitions(ufifo_spmc PRIVATE LEGACY=0)
target_compile_options(ufifo_spmc PRIVATE -g -O3 -Wall -Wextra -Werror)
target_link_libraries(ufifo_spmc PRIVATE ufifo_shared ${RT_LIBRARY} ${PTHREAD_LIBRARY})
