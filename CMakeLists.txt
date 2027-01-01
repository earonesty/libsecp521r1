cmake_minimum_required(VERSION 3.22)
project(libsecp521r1 VERSION 0.1.0 LANGUAGES C)

include(CTest)
include(GNUInstallDirs)
include(GenerateExportHeader)
include(CMakePackageConfigHelpers)
include(CheckCSourceCompiles)
option(BUILD_SHARED_LIBS "Build shared libraries" OFF)
option(SECP521R1_CTIME_TESTS "Run secret-data checks under Valgrind Memcheck" OFF)
option(SECP521R1_TIMING_TESTS "Build the statistical timing sample collector" OFF)
option(SECP521R1_BENCHMARKS "Build standalone benchmarks" OFF)
option(SECP521R1_FUZZ_TESTS "Build and run Clang libFuzzer tests with ASan and UBSan" OFF)
set(SECP521R1_X86_64_ASM "AUTO" CACHE STRING "Linux x86-64 P-521 assembly (AUTO, ON, or OFF)")
set_property(CACHE SECP521R1_X86_64_ASM PROPERTY STRINGS AUTO ON OFF)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

if(SECP521R1_FUZZ_TESTS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "^(Clang|AppleClang)$" OR NOT BUILD_TESTING)
        message(FATAL_ERROR "Fuzz tests require Clang with libFuzzer and BUILD_TESTING=ON")
    endif()
    if(SECP521R1_CTIME_TESTS)
        message(FATAL_ERROR "Run ASan fuzz tests and Valgrind Memcheck in separate builds")
    endif()
    add_compile_options($<$<CONFIG:Debug>:-O1> -fsanitize=fuzzer-no-link,address,undefined
        -fno-sanitize-recover=all -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()

set(SECP521R1_FIELD_BACKEND "auto" CACHE STRING "Field arithmetic backend (auto, portable, or wide)")
set_property(CACHE SECP521R1_FIELD_BACKEND PROPERTY STRINGS auto portable wide)
if(NOT SECP521R1_FIELD_BACKEND MATCHES "^(auto|portable|wide)$")
    message(FATAL_ERROR "SECP521R1_FIELD_BACKEND must be auto, portable, or wide")
endif()
set(field_backend portable)
if(NOT SECP521R1_FIELD_BACKEND STREQUAL "portable")
    check_c_source_compiles([=[
        __extension__ typedef unsigned __int128 uint128;
        typedef char check_uint128_size[sizeof(uint128) == 16 ? 1 : -1];
        int main(void) { return 0; }
    ]=] SECP521R1_HAS_UINT128)
    if(SECP521R1_HAS_UINT128)
        set(field_backend wide)
    elseif(SECP521R1_FIELD_BACKEND STREQUAL "wide")
        message(FATAL_ERROR "The wide field backend requires compiler support for unsigned __int128")
    endif()
endif()
message(STATUS "libsecp521r1 field backend: ${field_backend}")

if(field_backend STREQUAL "wide")
    add_compile_definitions(SECP521R1_FIELD_WIDE)
endif()

add_library(secp521r1_arithmetic OBJECT
    src/field.c src/field_${field_backend}.c src/inverse.c src/scalar.c src/sha512.c src/nonce.c)
target_include_directories(secp521r1_arithmetic PUBLIC src)
if(field_backend STREQUAL "wide")
    target_compile_definitions(secp521r1_arithmetic PRIVATE SECP521R1_WIDE_SCALAR)
endif()
if(NOT SECP521R1_X86_64_ASM MATCHES "^(AUTO|ON|OFF)$")
    message(FATAL_ERROR "SECP521R1_X86_64_ASM must be AUTO, ON, or OFF")
endif()
set(x86_64_asm OFF)
if(NOT SECP521R1_X86_64_ASM STREQUAL "OFF" AND
   CMAKE_SYSTEM_NAME STREQUAL "Linux" AND
   CMAKE_SYSTEM_PROCESSOR MATCHES "^(x86_64|amd64|AMD64)$" AND
   CMAKE_SIZEOF_VOID_P EQUAL 8 AND
   CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$" AND
   field_backend STREQUAL "wide")
    set(x86_64_asm ON)
endif()
if(SECP521R1_X86_64_ASM STREQUAL "ON" AND NOT x86_64_asm)
    message(FATAL_ERROR "SECP521R1_X86_64_ASM requires Linux x86-64, GCC or Clang, and the wide field backend")
endif()
message(STATUS "libsecp521r1 x86-64 assembly: ${x86_64_asm}")

add_library(secp521r1_group OBJECT src/group.c)
if(x86_64_asm)
    if(NOT CMAKE_ASM_COMPILER)
        # Use the same compiler driver and target for the C and assembly sources.
        set(CMAKE_ASM_COMPILER "${CMAKE_C_COMPILER}")
    endif()
    if(CMAKE_C_COMPILER_TARGET AND NOT CMAKE_ASM_COMPILER_TARGET)
        set(CMAKE_ASM_COMPILER_TARGET "${CMAKE_C_COMPILER_TARGET}")
    endif()
    enable_language(ASM)
    target_sources(secp521r1_arithmetic PRIVATE src/x86_64/s2n-bignum/bignum_inv_p521.S)
    target_sources(secp521r1_group PRIVATE
        src/x86_64/s2n-bignum/p521_jdouble.S
        src/x86_64/s2n-bignum/p521_jmixadd.S)
    foreach(target IN ITEMS secp521r1_arithmetic secp521r1_group)
        target_compile_definitions(${target} PRIVATE
            $<$<COMPILE_LANGUAGE:C>:SECP521R1_X86_64_ASM>
            $<$<COMPILE_LANGUAGE:ASM>:S2N_BN_HIDE_SYMBOLS>)
    endforeach()
    target_compile_definitions(secp521r1_arithmetic PRIVATE
        $<$<COMPILE_LANGUAGE:ASM>:bignum_inv_p521=secp521r1_x86_inverse>)
    target_compile_definitions(secp521r1_group PRIVATE
        $<$<COMPILE_LANGUAGE:ASM>:p521_jdouble=secp521r1_x86_jdouble;p521_jmixadd=secp521r1_x86_jmixadd>)
    install(FILES src/x86_64/s2n-bignum/LICENSE src/x86_64/s2n-bignum/NOTICE
        DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/libsecp521r1/s2n-bignum")
endif()
set_target_properties(secp521r1_arithmetic secp521r1_group PROPERTIES POSITION_INDEPENDENT_CODE ${BUILD_SHARED_LIBS})

add_library(secp521r1 src/secp521r1.c src/der.c src/context.c
    $<TARGET_OBJECTS:secp521r1_arithmetic> $<TARGET_OBJECTS:secp521r1_group>)
add_library(secp521r1::secp521r1 ALIAS secp521r1)
target_include_directories(secp521r1
    PRIVATE src
    PUBLIC $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
           $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include>
           $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
set_target_properties(secp521r1 PROPERTIES VERSION "${PROJECT_VERSION}" SOVERSION 0)
generate_export_header(secp521r1 EXPORT_FILE_NAME include/secp521r1_export.h)
foreach(target IN ITEMS secp521r1_arithmetic secp521r1_group secp521r1)
    set_target_properties(${target} PROPERTIES C_VISIBILITY_PRESET hidden)
    target_compile_options(${target} PRIVATE
        $<$<COMPILE_LANG_AND_ID:C,GNU,Clang,AppleClang>:-Wall;-Wextra;-Wconversion;-Wshadow;-Wpedantic>)
endforeach()

install(FILES LICENSE DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/libsecp521r1")
install(FILES licenses/libsecp256k1-MIT.txt
    DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/libsecp521r1")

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
    add_executable(bench_scalar tools/bench_scalar.c)
    target_link_libraries(bench_scalar PRIVATE secp521r1_arithmetic)
    add_executable(bench_api tools/bench_api.c)
    target_link_libraries(bench_api PRIVATE secp521r1)
endif()

if(SECP521R1_TIMING_TESTS)
    add_executable(timing_samples tools/timing_samples.c)
    target_link_libraries(timing_samples PRIVATE secp521r1)
    if(x86_64_asm)
        target_compile_definitions(timing_samples PRIVATE SECP521R1_X86_64_ASM)
    endif()
    target_compile_definitions(timing_samples PRIVATE
        SECP521R1_TIMING_BACKEND="${field_backend}"
        SECP521R1_TIMING_COMPILER="${CMAKE_C_COMPILER_ID} ${CMAKE_C_COMPILER_VERSION}"
        SECP521R1_TIMING_CONFIG="$<IF:$<BOOL:$<CONFIG>>,$<CONFIG>,unspecified>")
endif()

if(BUILD_TESTING)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    if(SECP521R1_BENCHMARKS)
        foreach(comparison IN ITEMS ecdh ecdsa)
            add_executable(bench_${comparison} tools/bench_${comparison}.c)
            target_link_libraries(bench_${comparison} PRIVATE secp521r1 OpenSSL::Crypto)
            add_test(NAME secp521r1.bench_${comparison}_smoke COMMAND bench_${comparison} --check)
        endforeach()
        add_test(NAME secp521r1.bench_ecdh_report COMMAND bench_ecdh 40)
        set_tests_properties(secp521r1.bench_ecdh_report PROPERTIES PASS_REGULAR_EXPRESSION
            "Median paired time change vs OpenSSL EVP: raw [-+][0-9]+[.][0-9]+%, blinded [-+][0-9]+[.][0-9]+%")
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT SECP521R1_FUZZ_TESTS)
            include(CMakePushCheckState)
            cmake_push_check_state(RESET)
            set(CMAKE_REQUIRED_LIBRARIES "${CMAKE_DL_LIBS}")
            check_c_source_compiles([=[
                #define _GNU_SOURCE
                #include <dlfcn.h>
                int main(void) {
                    return dlmopen(LM_ID_NEWLM, "baseline.so", RTLD_NOW | RTLD_LOCAL) == 0;
                }
            ]=] SECP521R1_HAVE_DLMOPEN)
            cmake_pop_check_state()
            if(SECP521R1_HAVE_DLMOPEN)
                target_compile_definitions(bench_ecdh PRIVATE SECP521R1_HAVE_DLMOPEN)
                target_link_libraries(bench_ecdh PRIVATE ${CMAKE_DL_LIBS})
                if(BUILD_SHARED_LIBS)
                    add_test(NAME secp521r1.bench_ecdh_baseline_smoke
                        COMMAND bench_ecdh --baseline $<TARGET_FILE:secp521r1> --check)
                endif()
            endif()
        endif()
    endif()
    if(SECP521R1_TIMING_TESTS OR SECP521R1_FUZZ_TESTS)
        find_package(Python3 REQUIRED COMPONENTS Interpreter)
    endif()
    foreach(suite IN ITEMS field scalar group hash group_exhaustive native_preconditions)
        add_executable(test_${suite} tests/${suite}.c)
        target_link_libraries(test_${suite} PRIVATE secp521r1_arithmetic OpenSSL::Crypto)
        add_test(NAME secp521r1.${suite} COMMAND test_${suite})
    endforeach()
    add_executable(test_inversion_batches tests/inversion_batches.c)
    target_link_libraries(test_inversion_batches PRIVATE OpenSSL::Crypto)
    add_test(NAME secp521r1.inversion_batches COMMAND test_inversion_batches)
    target_link_libraries(test_group PRIVATE secp521r1_group)
    if(x86_64_asm)
        add_executable(test_native_guards tests/native_guards.c)
        target_link_libraries(test_native_guards PRIVATE secp521r1_arithmetic secp521r1_group OpenSSL::Crypto)
        target_link_options(test_native_guards PRIVATE "LINKER:--wrap=secp521r1_x86_inverse")
        add_test(NAME secp521r1.native_guards COMMAND test_native_guards)
    endif()
    target_include_directories(test_group_exhaustive PRIVATE tests)
    target_compile_definitions(test_group_exhaustive PRIVATE SECP521R1_TEST_EXHAUSTIVE)
    if(field_backend STREQUAL "wide")
        add_library(secp521r1_field_reference OBJECT src/field_portable.c tests/field_reference.c)
        target_compile_definitions(secp521r1_field_reference PRIVATE
            SECP521R1_FIELD_REFERENCE
            fe_add=fe_reference_add fe_mul=fe_reference_mul fe_square=fe_reference_square)
        target_compile_definitions(test_field PRIVATE SECP521R1_TEST_FIELD_REFERENCE)
        target_link_libraries(test_field PRIVATE secp521r1_field_reference)
    endif()
    add_executable(test_api tests/api.c)
    target_link_libraries(test_api PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.api COMMAND test_api)
    add_executable(test_extrakeys tests/extrakeys.c)
    target_link_libraries(test_extrakeys PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.extrakeys COMMAND test_extrakeys)
    add_executable(test_context tests/context.c)
    target_link_libraries(test_context PRIVATE secp521r1)
    add_test(NAME secp521r1.context COMMAND test_context)
    add_executable(test_ecdsa tests/ecdsa.c)
    target_link_libraries(test_ecdsa PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.ecdsa COMMAND test_ecdsa)
    add_executable(test_interop tests/interop.c)
    target_link_libraries(test_interop PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.interop COMMAND test_interop)
    add_executable(test_sign_retry tests/sign_retry.c)
    target_link_libraries(test_sign_retry PRIVATE secp521r1 OpenSSL::Crypto)
    add_test(NAME secp521r1.sign_retry COMMAND test_sign_retry)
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

    if(SECP521R1_FUZZ_TESTS)
        foreach(target IN ITEMS fuzz_encodings fuzz_operations)
            add_executable(${target} tests/${target}.c)
            target_link_libraries(${target} PRIVATE secp521r1)
            target_link_options(${target} PRIVATE -fsanitize=fuzzer)
        endforeach()
        target_link_libraries(fuzz_operations PRIVATE OpenSSL::Crypto)
        add_test(NAME secp521r1.fuzz_encodings COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/fuzz-encodings.py" $<TARGET_FILE:fuzz_encodings>
            -seed=521 -runs=12000)
        add_test(NAME secp521r1.fuzz_operations COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tools/fuzz-encodings.py" $<TARGET_FILE:fuzz_operations>
            --operations -seed=521 -runs=1200 -max_len=229)
    endif()

    if(SECP521R1_TIMING_TESTS)
        foreach(operation IN ITEMS keygen sign sign-nonce ecdh ecdh-derive keypair-tweak)
            foreach(mode IN ITEMS blinded unblinded)
                add_test(NAME secp521r1.timing_${operation}_${mode}
                    COMMAND timing_samples ${operation} ${mode} 64 521)
            endforeach()
        endforeach()
        add_test(NAME secp521r1.timing_analysis COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/timing_analysis.py")
        add_test(NAME secp521r1.timing_release COMMAND "${Python3_EXECUTABLE}"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/timing_release.py")
    endif()

    if(SECP521R1_CTIME_TESTS)
        find_program(VALGRIND_EXECUTABLE valgrind REQUIRED)
        find_path(VALGRIND_INCLUDE_DIR valgrind/memcheck.h REQUIRED)
        target_include_directories(secp521r1 SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
        target_compile_definitions(secp521r1 PRIVATE SECP521R1_MEMCHECK)
        add_executable(test_ctime tests/ctime.c)
        if(x86_64_asm)
            target_compile_definitions(test_ctime PRIVATE SECP521R1_CTIME_NATIVE_BUILD)
        endif()
        target_include_directories(test_ctime SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
        target_link_libraries(test_ctime PRIVATE secp521r1_arithmetic secp521r1_group secp521r1)
        add_test(NAME secp521r1.ctime COMMAND "${VALGRIND_EXECUTABLE}"
            --tool=memcheck --quiet --track-origins=yes --error-exitcode=1
            $<TARGET_FILE:test_ctime>)
        if(x86_64_asm)
            target_compile_definitions(test_native_guards PRIVATE SECP521R1_CTIME_NATIVE_GUARDS)
            target_include_directories(test_native_guards SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
            set(native_ctime_launcher sh "${CMAKE_CURRENT_SOURCE_DIR}/tests/run-native-ctime.sh"
                $<TARGET_FILE:test_native_guards> "${VALGRIND_EXECUTABLE}"
                --tool=memcheck --quiet --track-origins=yes --error-exitcode=1)
            add_test(NAME secp521r1.ctime_native_guards COMMAND ${native_ctime_launcher}
                $<TARGET_FILE:test_native_guards> --secret-native)
            set_tests_properties(secp521r1.ctime_native_guards PROPERTIES SKIP_RETURN_CODE 77)

            if(NOT BUILD_SHARED_LIBS)
                # Link a test-only group translation unit which overrides CPUID
                # inside the test executable; the production archive is unchanged.
                add_executable(test_ctime_native tests/ctime.c tests/ctime_native_group.c)
                target_compile_definitions(test_ctime_native PRIVATE SECP521R1_CTIME_NATIVE_BUILD
                    SECP521R1_CTIME_FORCE_NATIVE SECP521R1_X86_64_ASM)
                target_include_directories(test_ctime_native PRIVATE src)
                target_include_directories(test_ctime_native SYSTEM PRIVATE "${VALGRIND_INCLUDE_DIR}")
                target_link_libraries(test_ctime_native PRIVATE secp521r1)
                add_test(NAME secp521r1.ctime_native COMMAND ${native_ctime_launcher}
                    $<TARGET_FILE:test_ctime_native>)
                set_tests_properties(secp521r1.ctime_native PROPERTIES SKIP_RETURN_CODE 77)
            endif()
        endif()
    endif()
endif()
