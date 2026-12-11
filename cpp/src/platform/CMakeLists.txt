# Phase 0 reserves watchdog_platform. Populate that target in place so existing
# executable and parent-project links continue to name the same library.
set(platform_sources
  platform.cpp
  ../broker/broker.cpp
  ../broker/client.cpp
  ../broker/dispatch_detail.cpp
  ../broker/home.cpp
  ../broker/home_credentials.cpp
  ../broker/fixed.cpp
  ../broker/fixed_gateway.cpp
  ../broker/fixed_socket.cpp
  ../broker/fixture_fixed.cpp
  ../release/digest.cpp
  ../broker/wire.cpp
  ../ipc/ipc.cpp)
target_sources(watchdog_platform PRIVATE ${platform_sources})

set(platform_targets watchdog_platform)
if(WATCHDOG_BUILD_TESTS)
  # Cargo's integration fixtures use debug_assertions-only trusted constructors.
  # Exercise them under optimization without exposing them to release callers.
  if(CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo|MinSizeRel)$")
    add_library(watchdog_platform_fixture STATIC ${platform_sources})
    target_compile_options(watchdog_platform_fixture PUBLIC -UNDEBUG)
    list(APPEND platform_targets watchdog_platform_fixture)
    set(platform_test_library watchdog_platform_fixture)
  else()
    set(platform_test_library watchdog_platform)
  endif()
endif()

foreach(target IN LISTS platform_targets)
  target_compile_features(${target} PUBLIC cxx_std_20)
  target_include_directories(${target} PUBLIC "${PROJECT_SOURCE_DIR}/include")
  target_link_libraries(${target} PUBLIC watchdog_io watchdog_state PRIVATE watchdog_simdjson watchdog_tomlplusplus)
  if(NOT APPLE)
    target_link_libraries(${target} PRIVATE OpenSSL::Crypto)
  endif()
endforeach()

if(WATCHDOG_BUILD_TESTS)
  find_package(OpenSSL REQUIRED COMPONENTS Crypto)
  set(platform_tests "${PROJECT_SOURCE_DIR}/tests/platform")
  set(broker_tests "${PROJECT_SOURCE_DIR}/tests/broker")
  add_executable(watchdog_broker_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/socket_fixture.cpp"
    "${broker_tests}/broker_test.cpp"
    "${broker_tests}/home_test.cpp"
    "${broker_tests}/fixed_effects_test.cpp"
    "${broker_tests}/socket_capability_test.cpp"
    "${broker_tests}/fixed_test.cpp"
    "${broker_tests}/fixed_gateway_test.cpp"
    "${broker_tests}/ipc_test.cpp"
    "${broker_tests}/wire_test.cpp")
  target_link_libraries(watchdog_broker_tests PRIVATE ${platform_test_library} watchdog_doctest OpenSSL::Crypto)
  add_executable(watchdog_platform_tests
    "${platform_tests}/main.cpp"
    "${platform_tests}/platform_grants_test.cpp")
  target_link_libraries(watchdog_platform_tests PRIVATE ${platform_test_library} watchdog_doctest)
  add_test(NAME platform.contracts COMMAND watchdog_platform_tests)
  add_test(NAME broker.contracts COMMAND watchdog_broker_tests)
  set_tests_properties(broker.contracts PROPERTIES TIMEOUT 90)
endif()
