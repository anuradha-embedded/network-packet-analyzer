cmake_minimum_required(VERSION 3.16)

project(network-packet-analyzer
        VERSION 1.0.0
        DESCRIPTION "Dependency-free libpcap parser and traffic analyzer"
        LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(MSVC)
    add_compile_options(/W4)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Core library shared by the CLI, the tests, and the sample generator.
add_library(npa_core STATIC
    src/packet.cpp
    src/pcap_reader.cpp
    src/analyzer.cpp
    src/reporter.cpp)
target_include_directories(npa_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/include)

# Main analyzer binary.
add_executable(pktanalyzer src/main.cpp)
target_link_libraries(pktanalyzer PRIVATE npa_core)

# Fixture generator. Standalone (no library dependency) so it can run early.
add_executable(gen_sample tools/gen_sample.cpp)

# Regenerate the bundled sample capture at configure/build time. The committed
# examples/sample.pcap is produced by exactly this command.
set(SAMPLE_PCAP ${CMAKE_CURRENT_SOURCE_DIR}/examples/sample.pcap)
add_custom_command(
    OUTPUT ${SAMPLE_PCAP}
    COMMAND gen_sample ${SAMPLE_PCAP}
    DEPENDS gen_sample
    COMMENT "Generating examples/sample.pcap"
    VERBATIM)
add_custom_target(sample ALL DEPENDS ${SAMPLE_PCAP})

# Test driver. The suite relies on assert(); keep assertions live even in a
# Release configuration by clearing NDEBUG for this target only.
enable_testing()
add_executable(npa_tests tests/run_tests.cpp)
target_link_libraries(npa_tests PRIVATE npa_core)
target_compile_options(npa_tests PRIVATE -UNDEBUG)
add_dependencies(npa_tests sample)

add_test(NAME unit_and_sample
         COMMAND npa_tests ${SAMPLE_PCAP})
