cmake_minimum_required(VERSION 3.14)
project(ufifo VERSION 2.0.0 LANGUAGES C CXX)

set(UFIFO_ABI_VERSION ${PROJECT_VERSION_MAJOR})

# Options
set(SANITIZER "" CACHE STRING "Sanitizer to enable: asan, tsan, ubsan (comma-separated, e.g. asan,ubsan)")
option(COVERAGE "Enable code coverage with gcov/lcov" OFF)
option(BUILD_TESTING "Build functional tests and register CTest cases" ON)
if(COVERAGE AND NOT BUILD_TESTING)
    message(FATAL_ERROR "COVERAGE requires BUILD_TESTING=ON")
endif()

# Compiler settings
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
add_compile_definitions(_GNU_SOURCE)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Output directories
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# Include directories
# (Moved to target_include_directories)

include(GNUInstallDirs)

# Include custom modules
list(APPEND CMAKE_MODULE_PATH "${CMAKE_SOURCE_DIR}/cmake")
include(GitVersion)
include(Sanitizers)
include(Coverage)
include(DbgInfo)
include(Doxygen)

# Find required libraries
find_library(RT_LIBRARY rt)
find_library(PTHREAD_LIBRARY pthread)

# Library source files
set(LIB_SOURCES
    src/ufifo_capacity.c
    src/ufifo_opts.c
    src/ufifo_state.c
    src/ufifo_sync.c
    src/ufifo_wait.c
    src/ufifo_wait_word.c
    src/ufifo_lifetime.c
    src/ufifo_process.c
    src/ufifo_init.c
    src/ufifo_info.c
)

# Create static library
add_library(ufifo_static STATIC ${LIB_SOURCES})
set_target_properties(ufifo_static PROPERTIES
    OUTPUT_NAME ufifo
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(ufifo_static PUBLIC inc)
target_compile_options(ufifo_static PRIVATE -g -O3 -Wall -Werror)
if(COVERAGE)
    ufifo_enable_coverage(ufifo_static)
endif()

# Create shared library
add_library(ufifo_shared SHARED ${LIB_SOURCES})
set_target_properties(ufifo_shared PROPERTIES
    OUTPUT_NAME ufifo
    VERSION ${UFIFO_VERSION_MAJOR}.${UFIFO_VERSION_MINOR}.${UFIFO_VERSION_PATCH}
    SOVERSION ${UFIFO_ABI_VERSION}
    POSITION_INDEPENDENT_CODE ON
)
target_include_directories(ufifo_shared PUBLIC inc)
target_compile_options(ufifo_shared PRIVATE -g -O3 -flto -Wall -Werror -fvisibility=hidden)
if(COVERAGE)
    ufifo_enable_coverage(ufifo_shared)
endif()

# Example executables
set(EXAMPLES
    bytestream
    nolock
    pressure
    record
    record-tag
    record-tag-cb
)

foreach(example ${EXAMPLES})
    add_executable(${example} example/${example}.c)
    target_compile_options(${example} PRIVATE -g -O3 -Wall -Werror)
    target_link_libraries(${example} PRIVATE ufifo_static ${RT_LIBRARY} ${PTHREAD_LIBRARY})
endforeach()

# Generate pkg-config file
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/ufifo.pc.in
    ${CMAKE_CURRENT_BINARY_DIR}/ufifo.pc
    @ONLY
)

# Install targets
install(FILES inc/ufifo.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/ufifo
    COMPONENT release
)

install(TARGETS ufifo_shared ufifo_static
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT release
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT release
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT release
)

install(FILES ${CMAKE_CURRENT_BINARY_DIR}/ufifo.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig
    COMPONENT release
)

# Use DbgInfo to install targets and separate debug info
ufifo_target_separate_dbginfo(ufifo_shared ${CMAKE_INSTALL_LIBDIR} release dbgsym)
ufifo_target_separate_dbginfo(ufifo_static ${CMAKE_INSTALL_LIBDIR} release dbgsym)

include(Benchmarks)

if(BUILD_TESTING)
    enable_testing()
    include(GTest)
    add_test(NAME UfifoCMakeTest.SanitizerOptions
        COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/test/cmake/sanitizer_options_test.cmake)
    add_test(NAME UfifoCMakeTest.Labels
        COMMAND ${CMAKE_COMMAND} -P ${CMAKE_CURRENT_SOURCE_DIR}/test/cmake/test_labels_test.cmake)
    set_tests_properties(UfifoCMakeTest.SanitizerOptions UfifoCMakeTest.Labels PROPERTIES LABELS tools TIMEOUT 10)
    foreach(example ${EXAMPLES})
        add_test(NAME ${example} COMMAND ${example})
    endforeach()
    set_tests_properties(${EXAMPLES} PROPERTIES LABELS example TIMEOUT 60)
    set_tests_properties(record-tag record-tag-cb PROPERTIES RESOURCE_LOCK record_tag_shm)

    find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND AND NOT CMAKE_CROSSCOMPILING)
        add_test(NAME UfifoBenchTest.BroadcastTools
            COMMAND ${Python3_EXECUTABLE} -B -m unittest test_current.CurrentTest test_report.ReportingTest test_spmc.PlanTest
            WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/test/benchmark/spmc)
        set_tests_properties(UfifoBenchTest.BroadcastTools PROPERTIES LABELS tools TIMEOUT 15)
    endif()
endif()

# Setup CPack for generating deb, rpm, tar files
set(CPACK_PACKAGE_NAME "ufifo")
set(CPACK_PACKAGE_VENDOR "Peter Shen")
set(CPACK_PACKAGE_VERSION_MAJOR ${UFIFO_VERSION_MAJOR})
set(CPACK_PACKAGE_VERSION_MINOR ${UFIFO_VERSION_MINOR})
set(CPACK_PACKAGE_VERSION_PATCH ${UFIFO_VERSION_PATCH})

# CPack generator settings
set(CPACK_GENERATOR "TGZ")
set(CPACK_ARCHIVE_COMPONENT_INSTALL ON) # Install each component as separate archive
set(CPACK_COMPONENTS_ALL release dbgsym)

include(CPack)
