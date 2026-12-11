# Phase 0 declares the archive target before the engine phases replace its source.
set_property(TARGET watchdog_credentials PROPERTY SOURCES "")
target_sources(watchdog_credentials PRIVATE
  credentials.cpp jwt.cpp inspect.cpp promote.cpp access.cpp toml.cpp)
target_include_directories(watchdog_credentials PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_compile_features(watchdog_credentials PUBLIC cxx_std_20)
target_link_libraries(watchdog_credentials PUBLIC watchdog_core
  PRIVATE watchdog_io watchdog_tomlplusplus)
target_compile_definitions(watchdog_credentials PRIVATE TOML_ENABLE_UNRELEASED_FEATURES=1)

if(TARGET OpenSSL::Crypto)
  target_compile_definitions(watchdog_credentials PRIVATE WATCHDOG_CREDENTIALS_USE_OPENSSL)
  target_link_libraries(watchdog_credentials PRIVATE OpenSSL::Crypto)
endif()

if(WATCHDOG_BUILD_TESTS)
  add_executable(watchdog_credentials_tests
    "${PROJECT_SOURCE_DIR}/tests/credentials/credentials_test.cpp"
    "${PROJECT_SOURCE_DIR}/tests/credentials/access_test.cpp")
  target_compile_definitions(watchdog_credentials_tests PRIVATE
    WATCHDOG_BASELINE_PATH="${PROJECT_SOURCE_DIR}/../verification/baseline.json")
  target_link_libraries(watchdog_credentials_tests PRIVATE watchdog_credentials watchdog_doctest Threads::Threads)
  add_test(NAME credentials.foundation COMMAND watchdog_credentials_tests)
endif()
