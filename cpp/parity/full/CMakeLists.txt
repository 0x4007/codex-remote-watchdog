cmake_minimum_required(VERSION 3.22)
project(watchdog_cycle_replay LANGUAGES C CXX)

set(cpp_root "${CMAKE_CURRENT_LIST_DIR}/../..")
set(WATCHDOG_BUILD_TESTS OFF)
add_subdirectory("${cpp_root}" watchdog EXCLUDE_FROM_ALL)

add_executable(cpp-oracle replay.cpp "${cpp_root}/tests/controller/fixtures.cpp")
target_link_libraries(cpp-oracle PRIVATE watchdog_controller)
target_include_directories(cpp-oracle PRIVATE "${cpp_root}/tests/controller")
target_compile_definitions(cpp-oracle PRIVATE
  WATCHDOG_CONTROLLER_TEST_DIR="."
  WATCHDOG_CONTROLLER_FIXTURES_DIR="${cpp_root}/tests/controller/fixtures")
target_compile_options(cpp-oracle PRIVATE -Wall -Wextra -Wshadow -Wconversion -Werror)

# Only the shadow executable provides the RAM-backed state filesystem. The
# legacy oracle and the watchdog executables keep their ordinary stores.
add_executable(cpp-shadow shadow_main.cpp shadow_runtime.cpp shadow_store.cpp)
target_link_libraries(cpp-shadow PRIVATE watchdog_controller watchdog_simdjson)
target_include_directories(cpp-shadow PRIVATE "${cpp_root}/src/state" "${cpp_root}/src/controller")
target_compile_options(cpp-shadow PRIVATE -Wall -Wextra -Wshadow -Wconversion -Werror)
