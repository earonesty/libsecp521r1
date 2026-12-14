cmake_minimum_required(VERSION 3.22)
project(secp521r1_install_consumer LANGUAGES C)

enable_testing()
find_package(secp521r1 CONFIG REQUIRED)
option(TEST_PKG_CONFIG "Test the installed pkg-config module" ON)

function(add_consumer package library)
    add_executable(pubkey_${package} ../../examples/pubkey.c)
    target_link_libraries(pubkey_${package} PRIVATE ${library})
    add_test(NAME installed.${package} COMMAND pubkey_${package})
    set_tests_properties(installed.${package} PROPERTIES PASS_REGULAR_EXPRESSION
        "0200c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66")
endfunction()

add_consumer(cmake secp521r1::secp521r1)
if(TEST_PKG_CONFIG)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(SECP521R1 REQUIRED IMPORTED_TARGET libsecp521r1)
    add_consumer(pkgconfig PkgConfig::SECP521R1)
endif()
