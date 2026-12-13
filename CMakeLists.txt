cmake_minimum_required(VERSION 3.22)
project(libsecp521r1 VERSION 0.0.0 LANGUAGES C)

include(CTest)
option(SECP521R1_CTIME_TESTS "Run secret-data checks under Valgrind Memcheck" OFF)
option(SECP521R1_BENCHMARKS "Build standalone benchmarks" OFF)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(secp521r1_arithmetic OBJECT src/field.c src/scalar.c src/group.c)
target_include_directories(secp521r1_arithmetic PUBLIC src)
target_compile_options(secp521r1_arithmetic PRIVATE
    $<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wall;-Wextra;-Wconversion;-Wshadow;-Wpedantic>)

if(SECP521R1_BENCHMARKS)
    add_executable(bench_field tools/bench_field.c)
    target_link_libraries(bench_field PRIVATE secp521r1_arithmetic)
endif()

if(BUILD_TESTING)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    foreach(suite IN ITEMS field scalar group)
        add_executable(test_${suite} tests/${suite}.c)
        target_link_libraries(test_${suite} PRIVATE secp521r1_arithmetic OpenSSL::Crypto)
        add_test(NAME secp521r1.${suite} COMMAND test_${suite})
    endforeach()

    if(SECP521R1_CTIME_TESTS)
        find_program(VALGRIND_EXECUTABLE valgrind REQUIRED)
        find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)
        add_executable(test_ctime tests/ctime.c)
        target_include_directories(test_ctime SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
        target_link_libraries(test_ctime PRIVATE secp521r1_arithmetic)
        add_test(NAME secp521r1.ctime COMMAND "${VALGRIND_EXECUTABLE}"
            --tool=memcheck --quiet --track-origins=yes --error-exitcode=1
            $<TARGET_FILE:test_ctime>)
    endif()
endif()
