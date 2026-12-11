add_executable(watchdog_ops_app_tests "${CMAKE_CURRENT_LIST_DIR}/ops_cli_test.cpp")
target_link_libraries(watchdog_ops_app_tests PRIVATE ${app_test_platform} watchdog_doctest)
target_compile_definitions(watchdog_ops_app_tests PRIVATE
  WATCHDOG_NATIVE_OPS_APP="$<TARGET_FILE:watchdog-native-ops>"
  WATCHDOG_CANARY_APP="$<TARGET_FILE:watchdog-platform-canary>")
add_dependencies(watchdog_ops_app_tests watchdog-native-ops watchdog-platform-canary)
add_test(NAME apps.ops_cli COMMAND watchdog_ops_app_tests --test-suite=native-ops)
add_test(NAME apps.canary_cli COMMAND watchdog_ops_app_tests --test-suite=platform-canary)
set_tests_properties(apps.ops_cli apps.canary_cli PROPERTIES TIMEOUT 30)
