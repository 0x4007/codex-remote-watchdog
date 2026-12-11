find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(bundle_test "${CMAKE_CURRENT_LIST_DIR}/bundle_test.py")
add_test(NAME apps.bundle
  COMMAND "${Python3_EXECUTABLE}" "${bundle_test}"
    "$<TARGET_FILE:watchdog-native-ops>" "${CMAKE_CURRENT_BINARY_DIR}")
if(APPLE)
  set(bundle_target macos-arm64)
else()
  set(bundle_target linux-arm64)
endif()
if(WATCHDOG_LINUX_ARM64_RELEASE)
  set(bundle_acceptance --require-fleet-package)
  add_executable(watchdog_linux_stack_guard_test linux_stack_guard_test.c)
  add_test(NAME apps.linux_stack_guard COMMAND watchdog_linux_stack_guard_test)
  set_tests_properties(apps.linux_stack_guard PROPERTIES TIMEOUT 15)
endif()
add_test(NAME apps.bundle_artifacts
  COMMAND "${Python3_EXECUTABLE}" "${bundle_test}"
    "$<TARGET_FILE:watchdog-native-ops>" "${CMAKE_CURRENT_BINARY_DIR}"
    ${bundle_acceptance}
    --artifacts "${bundle_target}"
    "$<TARGET_FILE:run-controller>" "$<TARGET_FILE:run-helper>"
    "$<TARGET_FILE:watchdog-native-ops>" "$<TARGET_FILE:watchdog-platform-canary>")
set_tests_properties(apps.bundle apps.bundle_artifacts PROPERTIES TIMEOUT 90)
