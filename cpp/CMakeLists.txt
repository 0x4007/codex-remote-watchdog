cmake_minimum_required(VERSION 3.22)
project(watchdog_cpp LANGUAGES CXX)

include(cmake/deps.cmake)
include(cmake/profiles.cmake)
option(WATCHDOG_BUILD_TESTS "Build the offline watchdog tests" ON)

add_library(watchdog_accounts STATIC src/accounts/registry.cpp)
target_include_directories(watchdog_accounts PUBLIC include)
target_compile_features(watchdog_accounts PUBLIC cxx_std_20)

add_subdirectory(src/core)
add_subdirectory(src/state)
add_subdirectory(src/io)
foreach(component IN ITEMS credentials gateway platform helper controller)
  add_library(watchdog_${component} STATIC)
endforeach()

set(programs run-controller run-helper watchdog-native-ops watchdog-platform-canary)
foreach(program IN LISTS programs)
  add_executable(${program} src/apps/production/${program}.cpp)
endforeach()
target_link_libraries(run-controller PRIVATE watchdog_controller watchdog_platform)
target_link_libraries(run-helper PRIVATE watchdog_helper watchdog_platform)
target_link_libraries(watchdog-native-ops PRIVATE watchdog_bundle)
target_link_libraries(watchdog-platform-canary PRIVATE watchdog_platform)
configure_file(src/apps/production/build-tools.in CMakeFiles/watchdog-build-tools.in @ONLY)
file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/watchdog-build-tools-$<CONFIG>.txt"
  INPUT "${CMAKE_CURRENT_BINARY_DIR}/CMakeFiles/watchdog-build-tools.in")

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "${CMAKE_BINARY_DIR}/stage" CACHE PATH "Local staging directory" FORCE)
endif()
install(TARGETS ${programs} RUNTIME DESTINATION bin)

if(WATCHDOG_BUILD_TESTS)
  enable_testing()

  add_library(watchdog_doctest INTERFACE)
  target_include_directories(watchdog_doctest SYSTEM INTERFACE third_party/doctest)

  add_executable(watchdog_accounts_tests tests/accounts/registry_test.cpp)
  target_link_libraries(watchdog_accounts_tests PRIVATE watchdog_accounts watchdog_doctest)
  add_test(NAME accounts.registry COMMAND watchdog_accounts_tests)

  add_executable(watchdog_smoke_tests tests/smoke/phase0_test.cpp)
  target_link_libraries(watchdog_smoke_tests PRIVATE watchdog_io watchdog_doctest)
  add_dependencies(watchdog_smoke_tests ${programs})
  add_test(NAME phase0.smoke COMMAND watchdog_smoke_tests
    $<TARGET_FILE:run-controller> $<TARGET_FILE:run-helper>
    $<TARGET_FILE:watchdog-native-ops> $<TARGET_FILE:watchdog-platform-canary>)
  set_tests_properties(phase0.smoke PROPERTIES TIMEOUT 15)

  add_subdirectory(parity/skeleton)
  add_subdirectory(tests/core)
  add_subdirectory(tests/state)
  add_subdirectory(tests/io)
endif()

add_subdirectory(src/platform)
add_subdirectory(src/helper)
add_subdirectory(src/controller)
add_subdirectory(manifest)
if(WATCHDOG_BUILD_TESTS)
  add_subdirectory(tests/apps)
  add_subdirectory(tests/gateway_parity)
endif()
