target_sources(watchdog_controller PRIVATE
  alerts.cpp auth_health.cpp diagnostics.cpp digest.cpp engine.cpp gateway_alert.cpp journal.cpp
  model.cpp ports.cpp refresh.cpp repair.cpp services.cpp sharing.cpp sharing_wire.cpp
  update.cpp validation.cpp)
target_link_libraries(watchdog_controller PUBLIC watchdog_state watchdog_io)
if(TARGET OpenSSL::Crypto)
  target_link_libraries(watchdog_controller PRIVATE OpenSSL::Crypto)
  target_compile_definitions(watchdog_controller PRIVATE WATCHDOG_CONTROLLER_USE_OPENSSL)
endif()

if(WATCHDOG_BUILD_TESTS)
  add_subdirectory("${PROJECT_SOURCE_DIR}/tests/controller" "${CMAKE_CURRENT_BINARY_DIR}/tests")
endif()
