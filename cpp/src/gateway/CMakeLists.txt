set_property(TARGET watchdog_gateway PROPERTY SOURCES "")
target_sources(watchdog_gateway PRIVATE gateway.cpp health.cpp listener.cpp)
target_link_libraries(watchdog_gateway PUBLIC watchdog_core PRIVATE watchdog_credentials)

if(WATCHDOG_BUILD_TESTS)
  add_executable(watchdog_gateway_tests
    ../../tests/gateway/gateway_contract_test.cpp
    ../../tests/gateway/health_test.cpp)
  target_compile_definitions(watchdog_gateway_tests PRIVATE
    WATCHDOG_GATEWAY_BASELINE="${PROJECT_SOURCE_DIR}/../verification/baseline.json")
  target_link_libraries(watchdog_gateway_tests PRIVATE watchdog_gateway watchdog_doctest)
  add_test(NAME gateway.contracts COMMAND watchdog_gateway_tests)
endif()
