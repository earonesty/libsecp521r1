cmake_minimum_required(VERSION 3.22)
project(libsecp521r1 VERSION 0.0.0 LANGUAGES C)

include(CTest)
set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

add_library(secp521r1_field OBJECT src/field.c)
target_include_directories(secp521r1_field PUBLIC src)
target_compile_options(secp521r1_field PRIVATE
    $<$<C_COMPILER_ID:GNU,Clang,AppleClang>:-Wall;-Wextra;-Wconversion;-Wshadow;-Wpedantic>)

if(BUILD_TESTING)
    find_package(OpenSSL 3.0 REQUIRED COMPONENTS Crypto)
    add_executable(test_field tests/field.c)
    target_link_libraries(test_field PRIVATE secp521r1_field OpenSSL::Crypto)
    add_test(NAME secp521r1.field COMMAND test_field)
endif()
