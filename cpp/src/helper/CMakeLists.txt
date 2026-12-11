add_subdirectory(../credentials "${PROJECT_BINARY_DIR}/src/credentials")
add_subdirectory(../gateway "${PROJECT_BINARY_DIR}/src/gateway")

set_property(TARGET watchdog_helper PROPERTY SOURCES "")
target_sources(watchdog_helper PRIVATE
  helper.cpp credential_ops.cpp config.cpp config_edit.cpp config_ensure.cpp
  diagnostics.cpp gateway_ops.cpp probe.cpp recovery.cpp service.cpp support.cpp)
target_compile_definitions(watchdog_helper PRIVATE TOML_ENABLE_UNRELEASED_FEATURES=1)
target_include_directories(watchdog_helper PRIVATE ../credentials)
target_link_libraries(watchdog_helper PUBLIC watchdog_credentials watchdog_gateway
  PRIVATE watchdog_io watchdog_tomlplusplus Threads::Threads)

if(WATCHDOG_BUILD_TESTS)
  add_executable(watchdog_helper_tests
    ../../tests/helper/main.cpp
    ../../tests/helper/config_test.cpp
    ../../tests/helper/dispatch_test.cpp
    ../../tests/helper/gateway_ops_test.cpp
    ../../tests/helper/gateway_ops_reload_test.cpp
    ../../tests/helper/helper_access_test.cpp
    ../../tests/helper/probe_test.cpp
    ../../tests/helper/recovery_safety_test.cpp
    ../../tests/helper/recovery_test.cpp
    ../../tests/helper/support_test.cpp
    ../../tests/helper/validation_generation_test.cpp)
  target_link_libraries(watchdog_helper_tests PRIVATE
    watchdog_helper watchdog_io watchdog_doctest Threads::Threads)
  if(TARGET OpenSSL::Crypto)
    target_link_libraries(watchdog_helper_tests PRIVATE OpenSSL::Crypto)
  endif()
  add_test(NAME helper.verbs COMMAND watchdog_helper_tests)
endif()
