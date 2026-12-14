cmake_minimum_required(VERSION 3.22)
project(libsecp521r1 VERSION 0.0.0 LANGUAGES C)

include(CTest)
include(GNUInstallDirs)
include(GenerateExportHeader)
include(CMakePackageConfigHelpers)
option(BUILD_SHARED_LIBS "Build shared libraries" OFF)
option(SECP521R1_CTIME_TESTS "Run secret-data checks under Valgrind Memcheck" OFF)
option(SECP521R1_BENCHMARKS "Build standalone benchmarks" OFF)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(secp521r1_arithmetic OBJECT src/field.c src/scalar.c src/group.c src/sha512.c src/nonce.c)
target_include_directories(secp521r1_arithmetic PUBLIC src)
set_target_properties(secp521r1_arithmetic PROPERTIES POSITION_INDEPENDENT_CODE ${BUILD_SHARED_LIBS})

add_library(secp521r1 src/secp521r1.c src/der.c src/context.c $<TARGET_OBJECTS:secp521r1_arithmetic>)
add_library(secp521r1::secp521r1 ALIAS secp521r1)
target_include_directories(secp521r1
    PRIVATE src
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
           $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
           $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
set_target_properties(secp521r1 PROPERTIES VERSION "${PROJECT_VERSION}" SOVERSION 0)
generate_export_header(secp521r1 EXPORT_FILE_NAME include/secp521r1_export.h)
foreach(target IN ITEMS secp521r1_arithmetic secp521r1)
    set_target_properties(${target} PROPERTIES C_VISIBILITY_PRESET hidden)
    target_compile_options(${target} PRIVATE
        $<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wall;-Wextra;-Wconversion;-Wshadow;-Wpedantic>)
endforeach()

install(TARGETS secp521r1 EXPORT secp521r1-targets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})
install(FILES include/secp521r1.h "${CMAKE_CURRENT_BINARY_DIR}/include/secp521r1_export.h"
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
set(package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/secp521r1")
install(EXPORT secp521r1-targets NAMESPACE secp521r1:: FILE secp521r1-config.cmake
    DESTINATION "${package_dir}")
write_basic_package_version_file(secp521r1-config-version.cmake COMPATIBILITY ExactVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/secp521r1-config-version.cmake" DESTINATION "${package_dir}")
file(RELATIVE_PATH SECP521R1_PC_PREFIX "${CMAKE_INSTALL_FULL_LIBDIR}/pkgconfig" "${CMAKE_INSTALL_PREFIX}")
file(RELATIVE_PATH SECP521R1_PC_INCLUDEDIR "${CMAKE_INSTALL_PREFIX}" "${CMAKE_INSTALL_FULL_INCLUDEDIR}")
configure_file(cmake/libsecp521r1.pc.in libsecp521r1.pc @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/libsecp521r1.pc" DESTINATION "${CMAKE_INSTALL_LIBDIR}/pkgconfig")

if(SECP521R1_BENCHMARKS)
    add_executable(bench_field tools/bench_field.c)
    target_link_libraries(bench_field PRIVATE secp521r1_arithmetic)
    add_executable(bench_api tools/bench_api.c)
    target_link_libraries(bench_api PRIVATE secp521r1)
endif()

if(BUILD_TESTING)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    foreach(suite IN ITEMS field scalar group hash)
        add_executable(test_${suite} tests/${suite}.c)
        target_link_libraries(test_${suite} PRIVATE secp521r1_arithmetic OpenSSL::Crypto)
        add_test(NAME secp521r1.${suite} COMMAND test_${suite})
    endforeach()
    add_executable(test_api tests/api.c)
    target_link_libraries(test_api PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.api COMMAND test_api)
    add_executable(test_context tests/context.c)
    target_link_libraries(test_context PRIVATE secp521r1)
    add_test(NAME secp521r1.context COMMAND test_context)
    add_executable(test_ecdsa tests/ecdsa.c)
    target_link_libraries(test_ecdsa PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.ecdsa COMMAND test_ecdsa)
    add_executable(test_wycheproof_ecdh tests/wycheproof_ecdh.c)
    target_link_libraries(test_wycheproof_ecdh PRIVATE secp521r1)
    add_test(NAME secp521r1.wycheproof_ecdh COMMAND test_wycheproof_ecdh
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/wycheproof-p521-ecdh.txt")
    add_executable(test_wycheproof_ecdsa tests/wycheproof_ecdsa.c)
    target_link_libraries(test_wycheproof_ecdsa PRIVATE secp521r1 OpenSSL::Crypto)
    foreach(encoding IN ITEMS der compact)
        add_test(NAME secp521r1.wycheproof_ecdsa_${encoding} COMMAND test_wycheproof_ecdsa ${encoding}
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/vectors/wycheproof-p521-ecdsa-${encoding}.txt")
    endforeach()

    if(SECP521R1_CTIME_TESTS)
        find_program(VALGRIND_EXECUTABLE valgrind REQUIRED)
        find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)
        target_include_directories(secp521r1 SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
        target_compile_definitions(secp521r1 PRIVATE SECP521R1_MEMCHECK)
        add_executable(test_ctime tests/ctime.c)
        target_include_directories(test_ctime SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
        target_link_libraries(test_ctime PRIVATE secp521r1_arithmetic secp521r1)
        add_test(NAME secp521r1.ctime COMMAND "${VALGRIND_EXECUTABLE}"
            --tool=memcheck --quiet --track-origins=yes --error-exitcode=1
            $<TARGET_FILE:test_ctime>)
    endif()
endif()
