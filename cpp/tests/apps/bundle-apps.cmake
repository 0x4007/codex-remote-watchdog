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
add_test(NAME apps.bundle_artifacts
  COMMAND "${Python3_EXECUTABLE}" "${bundle_test}"
    "$<TARGET_FILE:watchdog-native-ops>" "${CMAKE_CURRENT_BINARY_DIR}"
    --artifacts "${bundle_target}"
    "$<TARGET_FILE:run-controller>" "$<TARGET_FILE:run-helper>"
    "$<TARGET_FILE:watchdog-native-ops>" "$<TARGET_FILE:watchdog-platform-canary>")
set_tests_properties(apps.bundle apps.bundle_artifacts PROPERTIES TIMEOUT 90)
