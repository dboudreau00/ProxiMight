cmake_minimum_required(VERSION 3.24)

# The one place the version is written. pmx_version.h and the Windows version
# resource are generated from it; tests/test_version.c checks the built program.
project(ProxiMight
  VERSION 3.0.1
  DESCRIPTION "Per-application proxifier for Windows"
  LANGUAGES C CXX
)

# --------------------------------------------------------------------------- #
#  Options                                                                    #
# --------------------------------------------------------------------------- #
option(PMX_BUILD_GUI "Build the desktop program (OFF: engine and tests only)" ON)

# Without this the exe needs the Visual C++ redistributable. OFF for ordinary
# dev builds, where /MT only slows linking down.
option(PMX_STATIC_RUNTIME "Link the MSVC runtime statically (release packaging)" OFF)
if(PMX_STATIC_RUNTIME AND MSVC)
  set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

# --------------------------------------------------------------------------- #
#  Global settings                                                            #
# --------------------------------------------------------------------------- #
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Debug CACHE STRING "" FORCE)
endif()

# Icon, version block and manifest. RC only exists on Windows, so it is not in
# project(LANGUAGES).
if(WIN32)
  enable_language(RC)
endif()

set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

set(PMX_GENERATED_INCLUDE_DIR "${CMAKE_BINARY_DIR}/generated")
configure_file(include/proximight/pmx_version.h.in
  "${PMX_GENERATED_INCLUDE_DIR}/proximight/pmx_version.h" @ONLY)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_SOURCE_DIR}/cmake")
include(CompilerWarnings)
# Before the dependencies: control flow guard only holds when every object in
# the program was compiled with it.
include(Hardening)

enable_testing()

include(cmake/dependencies.cmake)

# --------------------------------------------------------------------------- #
#  Subprojects                                                                #
# --------------------------------------------------------------------------- #
add_subdirectory(src/core)     # proximight_core   (portable C engine + backends)
if(PMX_BUILD_GUI)
  add_subdirectory(src/gui)    # proximight        (the desktop program)
endif()
add_subdirectory(tests)        # CTest unit tests

message(STATUS "")
message(STATUS "ProxiMight ${PROJECT_VERSION}")
message(STATUS "  build type      : ${CMAKE_BUILD_TYPE}")
message(STATUS "  C / C++         : ${CMAKE_C_COMPILER_ID} / ${CMAKE_CXX_COMPILER_ID}")
message(STATUS "  desktop program : ${PMX_BUILD_GUI}")
message(STATUS "  output dir      : ${CMAKE_RUNTIME_OUTPUT_DIRECTORY}")
message(STATUS "")
