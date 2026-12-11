add_executable(watchdog_controller_tests
  main.cpp fixtures.cpp model_test.cpp diagnostics_test.cpp journal_test.cpp
  engine_test.cpp observation_test.cpp maintenance_test.cpp gateway_recovery_test.cpp debounce_test.cpp
  validation_test.cpp sharing_test.cpp sharing_wire_test.cpp sharing_cycle_test.cpp refresh_test.cpp)
target_link_libraries(watchdog_controller_tests PRIVATE watchdog_controller watchdog_doctest)
target_include_directories(watchdog_controller_tests PRIVATE "${PROJECT_SOURCE_DIR}/src/controller")
target_compile_definitions(watchdog_controller_tests PRIVATE
  WATCHDOG_CONTROLLER_TEST_DIR="${CMAKE_CURRENT_BINARY_DIR}"
  WATCHDOG_CONTROLLER_FIXTURES_DIR="${CMAKE_CURRENT_SOURCE_DIR}/fixtures"
  WATCHDOG_NATIVE_FIXTURES_DIR="${PROJECT_SOURCE_DIR}/../native/tests/fixtures")
add_test(NAME controller.contracts COMMAND watchdog_controller_tests)
