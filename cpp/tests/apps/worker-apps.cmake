add_executable(watchdog_worker_apps_tests
  "${PROJECT_SOURCE_DIR}/tests/apps/worker_apps_test.cpp")
target_include_directories(watchdog_worker_apps_tests PRIVATE "${PROJECT_SOURCE_DIR}/src/apps/production")
target_compile_definitions(watchdog_worker_apps_tests PRIVATE
  WATCHDOG_APP_MACOS_POLICIES="${PROJECT_SOURCE_DIR}/../native/policies/macos"
  WATCHDOG_CONTROLLER_APP="$<TARGET_FILE:run-controller>"
  WATCHDOG_HELPER_APP="$<TARGET_FILE:run-helper>")
target_link_libraries(watchdog_worker_apps_tests PRIVATE
  watchdog_controller watchdog_helper ${app_test_platform} watchdog_doctest)
add_dependencies(watchdog_worker_apps_tests run-controller run-helper)
add_test(NAME apps.worker_contracts COMMAND watchdog_worker_apps_tests)
set_tests_properties(apps.worker_contracts PROPERTIES TIMEOUT 30)
