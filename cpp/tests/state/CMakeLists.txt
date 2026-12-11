find_package(Threads REQUIRED)
add_executable(watchdog_state_tests main.cpp state_roundtrip_test.cpp notification_cooldown_test.cpp
                                    router_test.cpp wire_bytes_test.cpp)
target_compile_definitions(watchdog_state_tests PRIVATE
  WATCHDOG_STATE_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
  WATCHDOG_STATE_TEST_DIR="${CMAKE_CURRENT_BINARY_DIR}")
target_link_libraries(watchdog_state_tests PRIVATE watchdog_state watchdog_doctest Threads::Threads)
add_test(NAME state.foundation COMMAND watchdog_state_tests)
set_tests_properties(state.foundation PROPERTIES TIMEOUT 20)
