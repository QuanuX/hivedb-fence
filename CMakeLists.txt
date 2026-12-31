# Copyright (c) 2026 QuanuX
# SPDX-License-Identifier: AGPL-3.0-only
cmake_minimum_required(VERSION 3.31)
project(HiveDBFence VERSION 0.2.0 LANGUAGES CXX)
include(GNUInstallDirs)
include(CMakePackageConfigHelpers)
option(BUILD_TESTING "Exercise storage-side fencing and handoff" OFF)

find_package(HiveDB 0.1.0 EXACT CONFIG REQUIRED)
get_target_property(core_definitions HiveDB::hivedb INTERFACE_COMPILE_DEFINITIONS)
if(NOT UNIX OR "HIVEDB_READER_ONLY=1" IN_LIST core_definitions)
    message(FATAL_ERROR "Fencing requires the full POSIX HiveDB engine")
endif()
set(CMAKE_CXX_STANDARD 26)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_CXX_SCAN_FOR_MODULES OFF)
add_compile_options(-Wall -Wextra -Wpedantic -Werror)
add_library(fence STATIC src/fence.cpp)
add_library(HiveDB::fence ALIAS fence)
set_target_properties(fence PROPERTIES POSITION_INDEPENDENT_CODE ON)
target_compile_features(fence PUBLIC cxx_std_26)
target_include_directories(fence PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
target_link_libraries(fence PUBLIC HiveDB::hivedb)

set(package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/HiveDBFence")
install(FILES LICENSE NOTICE DESTINATION "${CMAKE_INSTALL_DATADIR}/licenses/HiveDBFence")
install(TARGETS fence EXPORT HiveDBFenceTargets
        ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
install(FILES include/hivedb/fence.hpp DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/hivedb")
install(EXPORT HiveDBFenceTargets NAMESPACE HiveDB:: DESTINATION "${package_dir}")
configure_package_config_file(cmake/HiveDBFenceConfig.cmake.in
    "${CMAKE_CURRENT_BINARY_DIR}/HiveDBFenceConfig.cmake" INSTALL_DESTINATION "${package_dir}")
write_basic_package_version_file("${CMAKE_CURRENT_BINARY_DIR}/HiveDBFenceConfigVersion.cmake"
    COMPATIBILITY ExactVersion)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/HiveDBFenceConfig.cmake"
              "${CMAKE_CURRENT_BINARY_DIR}/HiveDBFenceConfigVersion.cmake"
        DESTINATION "${package_dir}")

if(BUILD_TESTING)
    enable_testing()
    add_executable(fence_test tests/fence.cpp)
    target_link_libraries(fence_test PRIVATE HiveDB::fence)
    add_test(NAME fence COMMAND fence_test)
    add_executable(writer-probe tests/probe.cpp)
    target_link_libraries(writer-probe PRIVATE HiveDB::fence)
    add_test(NAME writer_handoff COMMAND writer-probe local)
    set_tests_properties(fence writer_handoff PROPERTIES TIMEOUT 90)
endif()
