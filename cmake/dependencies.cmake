# Third-party dependencies, fetched at configure time via FetchContent.
#
# First configure needs internet. After that they live under build/_deps and are
# cached. Versions below are deliberately conservative; bump once verified.
#
# What we pull:
#   glfw   - windowing + GL context + input (drag/drop, DPI). Zlib license.
#   cimgui - C API bindings for Dear ImGui, with imgui bundled as a submodule so
#            the C API and the C++ core always match. MIT.
#   cJSON  - profile (de)serialization. MIT.
#
# The Dear ImGui GLFW/OpenGL3 *backends* are compiled directly into the GUI
# target from cimgui's bundled imgui/backends (see src/gui/CMakeLists.txt),
# so we never fight a version mismatch between cimgui and imgui.

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

# Everything static: a proxifier should be one self-contained binary.
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

# ---------------------------------------------------------------- GLFW --------
set(GLFW_BUILD_DOCS      OFF CACHE BOOL "" FORCE)
set(GLFW_BUILD_TESTS     OFF CACHE BOOL "" FORCE)
set(GLFW_BUILD_EXAMPLES  OFF CACHE BOOL "" FORCE)
set(GLFW_INSTALL         OFF CACHE BOOL "" FORCE)
FetchContent_Declare(glfw
    GIT_REPOSITORY https://github.com/glfw/glfw.git
    GIT_TAG        3.4
    GIT_SHALLOW    TRUE
)

# ---------------------------------------------------------------- cJSON -------
set(ENABLE_CJSON_TEST         OFF CACHE BOOL "" FORCE)
set(ENABLE_CJSON_UTILS        OFF CACHE BOOL "" FORCE)
set(CJSON_BUILD_SHARED_LIBS   OFF CACHE BOOL "" FORCE)
set(ENABLE_TARGET_EXPORT      OFF CACHE BOOL "" FORCE)
set(ENABLE_CUSTOM_COMPILER_FLAGS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(cjson
    GIT_REPOSITORY https://github.com/DaveGamble/cJSON.git
    GIT_TAG        v1.7.18
    GIT_SHALLOW    TRUE
)

# ---------------------------------------------------------------- cimgui ------
# SOURCE_SUBDIR points at a directory with no CMakeLists so MakeAvailable only
# *populates* cimgui (fetches sources + the imgui submodule) without running
# cimgui's own CMake. We build our own tightly-controlled targets from the
# sources in src/gui/CMakeLists.txt.
FetchContent_Declare(cimgui
    GIT_REPOSITORY https://github.com/cimgui/cimgui.git
    GIT_TAG        master
    GIT_SHALLOW    TRUE
    GIT_SUBMODULES_RECURSE TRUE
    SOURCE_SUBDIR  cmake_do_not_configure
)

FetchContent_MakeAvailable(glfw cjson cimgui)

# Normalize the cJSON target name across versions: some expose `cjson`, older
# ones only the object files. Create an alias the rest of the tree can rely on.
if(TARGET cjson AND NOT TARGET pmx::cjson)
    add_library(pmx::cjson ALIAS cjson)
endif()

# Expose cimgui's populated source dir to the whole project.
set(CIMGUI_SOURCE_DIR "${cimgui_SOURCE_DIR}" CACHE INTERNAL "cimgui source dir")
set(IMGUI_SOURCE_DIR  "${cimgui_SOURCE_DIR}/imgui" CACHE INTERNAL "bundled imgui dir")
