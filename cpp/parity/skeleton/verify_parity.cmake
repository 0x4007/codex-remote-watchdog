execute_process(
    COMMAND "${HARNESS}" --fixture "${FIXTURE}" --rust-command "${RUST_COMMAND}" --cpp-command "${HELPER}"
    RESULT_VARIABLE status
    OUTPUT_VARIABLE stdout
    ERROR_VARIABLE stderr)

if(NOT status STREQUAL EXPECTED_STATUS OR NOT stdout STREQUAL "" OR NOT stderr STREQUAL EXPECTED_STDERR)
    message(FATAL_ERROR
        "Expected status ${EXPECTED_STATUS} and stderr [${EXPECTED_STDERR}], "
        "got status ${status}, stdout [${stdout}], and stderr [${stderr}]")
endif()
