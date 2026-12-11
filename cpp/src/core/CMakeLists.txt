add_library(watchdog_core STATIC
  helper_call.cpp
  host.cpp
  json.cpp
  process.cpp
  protocol.cpp
  runtime.cpp
  verb.cpp)
target_include_directories(watchdog_core PUBLIC "${PROJECT_SOURCE_DIR}/include")
target_compile_features(watchdog_core PUBLIC cxx_std_20)
target_link_libraries(watchdog_core PUBLIC watchdog_accounts PRIVATE watchdog_simdjson)
