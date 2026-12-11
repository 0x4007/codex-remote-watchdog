add_executable(watchdog_core_tests
  core_test.cpp
  helper_call_test.cpp
  protocol_test.cpp
  wire_bytes_test.cpp)
target_compile_definitions(watchdog_core_tests PRIVATE
  WATCHDOG_CORE_FIXTURES="${CMAKE_CURRENT_SOURCE_DIR}/fixtures")
target_link_libraries(watchdog_core_tests PRIVATE watchdog_core watchdog_doctest)
add_test(NAME core.contracts COMMAND watchdog_core_tests)
set_tests_properties(core.contracts PROPERTIES TIMEOUT 20)
