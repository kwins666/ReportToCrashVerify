# SYNTHETIC pilot fixture for Report-to-Crash-Verify.
# This harmless example is not a real vulnerability, scanner target, or fuzz
# harness. Build rules are exercised only by a separately authorized user;
# the offline rtc CLI and its tests never configure, compile, or run it.
cmake_minimum_required(VERSION 3.16)
project(rtc_synthetic_example LANGUAGES CXX)

add_library(synthetic_example STATIC src/example.cpp)
target_include_directories(synthetic_example PUBLIC include)
target_compile_features(synthetic_example PUBLIC cxx_std_17)

enable_testing()
add_executable(synthetic_example_test tests/example_test.cpp)
target_link_libraries(synthetic_example_test PRIVATE synthetic_example)
add_test(NAME synthetic_example_test COMMAND synthetic_example_test)
