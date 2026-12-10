add_executable(watchdog-parity harness.cpp json.cpp process.cpp)
add_executable(watchdog-parity-fixture fixture_helper.cpp)

set(parity_fixture "${CMAKE_CURRENT_SOURCE_DIR}/fixture.json")
add_test(NAME parity-identical
    COMMAND watchdog-parity --fixture "${parity_fixture}"
    --rust-command /bin/cat --cpp-command /bin/cat)
set_tests_properties(parity-identical PROPERTIES TIMEOUT 15)

function(add_parity_control name mode expected_status expected_stderr)
    set(case_fixture "${CMAKE_CURRENT_BINARY_DIR}/${mode}.json")
    configure_file("${parity_fixture}" "${case_fixture}" COPYONLY)
    set(rust_command /bin/cat)
    if(mode STREQUAL "nonzero")
        set(rust_command "$<TARGET_FILE:watchdog-parity-fixture>")
    endif()
    add_test(NAME "${name}"
        COMMAND "${CMAKE_COMMAND}"
        "-DHARNESS=$<TARGET_FILE:watchdog-parity>"
        "-DRUST_COMMAND=${rust_command}"
        "-DHELPER=$<TARGET_FILE:watchdog-parity-fixture>"
        "-DFIXTURE=${case_fixture}"
        "-DEXPECTED_STATUS=${expected_status}"
        "-DEXPECTED_STDERR=${expected_stderr}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/verify_parity.cmake")
    set_tests_properties("${name}" PROPERTIES TIMEOUT 15)
endfunction()

add_parity_control(parity-mismatch mismatch 1
    "Mismatch at $.results[0].status\nRust: \"ready\"\nC++: \"busy\"\n")
add_parity_control(parity-normalization "fixture with spaces" 0 "")
add_parity_control(parity-precision precision 1
    "Mismatch at $.results[0].count\nRust: 18446744073709551617\nC++: 18446744073709551618\n")
add_parity_control(parity-similar-key similar-key 1
    "Mismatch at $.results[0].timestamp_ms\nRust: 26\nC++: 27\n")
add_parity_control(parity-missing-key missing-key 1
    "Mismatch at $.results[0].detail\nRust: null\nC++: <missing>\n")
add_parity_control(parity-streams streams 0 "")
add_parity_control(parity-stdout-limit overflow-stdout 2 "C++ command: fixture stdout exceeds 1 MiB\n")
add_parity_control(parity-stderr-limit overflow-stderr 2 "C++ command: fixture stderr exceeds 1 MiB\n")
add_parity_control(parity-invalid-json malformed 2 "C++ stdout invalid JSON at byte 18 (unexpected character)\n")
add_parity_control(parity-nonzero-exit nonzero 2
    "Rust command: fixture exited with status 42\nC++ command: fixture exited with status 42\n")
add_parity_control(parity-descendant-cleanup descendant 0 "")
add_parity_control(parity-timeout timeout 2 "C++ command: fixture command timed out\n")
