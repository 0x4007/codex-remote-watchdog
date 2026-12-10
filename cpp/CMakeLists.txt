cmake_minimum_required(VERSION 3.22)
project(watchdog_cpp LANGUAGES CXX)

include(cmake/profiles.cmake)
option(WATCHDOG_BUILD_TESTS "Build offline Phase 0 tests" ON)

set(placeholder src/apps/phase0/phase0_unresolved.cpp)
foreach(component IN ITEMS core accounts state io credentials gateway platform helper controller)
  add_library(watchdog_${component} STATIC ${placeholder})
endforeach()

set(programs run-controller run-helper watchdog-native-ops watchdog-platform-canary)
foreach(program IN LISTS programs)
  add_executable(${program} src/apps/phase0/main.cpp)
endforeach()
target_link_libraries(run-controller PRIVATE watchdog_controller)
target_link_libraries(run-helper PRIVATE watchdog_helper)
target_link_libraries(watchdog-native-ops PRIVATE watchdog_platform)
target_link_libraries(watchdog-platform-canary PRIVATE watchdog_platform)

if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
  set(CMAKE_INSTALL_PREFIX "${CMAKE_BINARY_DIR}/stage" CACHE PATH "Local staging directory" FORCE)
endif()
install(TARGETS ${programs} RUNTIME DESTINATION bin)

if(WATCHDOG_BUILD_TESTS)
  enable_testing()
endif()
