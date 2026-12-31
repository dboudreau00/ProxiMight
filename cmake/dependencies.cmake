# Third-party code, fetched at configure time with FetchContent. The first
# configure needs internet; after that it lives under build/<preset>/_deps.
#
# Everything is pinned to a commit, not a tag or a branch, so a clean configure
# gives the same source every time. CI keys its cache on this file.
#
#   glfw   - window, OpenGL context, input, file drop. zlib licence.
#   cimgui - C bindings for Dear ImGui, with imgui as a submodule. MIT.
#   cJSON  - profile files. MIT.
#
# tools/package.ps1 copies their licence texts into the release.

include(FetchContent)
set(FETCHCONTENT_QUIET OFF)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)

# ---------------------------------------------------------------- cJSON -------
set(ENABLE_CJSON_TEST         OFF CACHE BOOL "" FORCE)
set(ENABLE_CJSON_UTILS        OFF CACHE BOOL "" FORCE)
set(CJSON_BUILD_SHARED_LIBS   OFF CACHE BOOL "" FORCE)
set(ENABLE_TARGET_EXPORT      OFF CACHE BOOL "" FORCE)
set(ENABLE_CUSTOM_COMPILER_FLAGS OFF CACHE BOOL "" FORCE)
FetchContent_Declare(cjson
  GIT_REPOSITORY https://github.com/DaveGamble/cJSON.git
  GIT_TAG        acc76239bee01d8e9c858ae2cab296704e52d916 # v1.7.18
)
set(_pmx_deps cjson)

if(PMX_BUILD_GUI)
  # -------------------------------------------------------------- GLFW -------
  set(GLFW_BUILD_DOCS      OFF CACHE BOOL "" FORCE)
  set(GLFW_BUILD_TESTS     OFF CACHE BOOL "" FORCE)
  set(GLFW_BUILD_EXAMPLES  OFF CACHE BOOL "" FORCE)
  set(GLFW_INSTALL         OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(glfw
    GIT_REPOSITORY https://github.com/glfw/glfw.git
    GIT_TAG        7b6aead9fb88b3623e3b3725ebb42670cbe4c579 # 3.4
  )

  # ------------------------------------------------------------ cimgui -------
  # cimgui carries imgui as a submodule, so this one commit (tag 1.92.8) pins the
  # whole toolkit. imgui changes its API between releases and
  # some breaks are visual only: after moving it, build every preset AND look at
  # the program (docs/GUI-DESIGN.md).
  #
  # SOURCE_SUBDIR names a directory without a CMakeLists.txt, so the sources are
  # fetched but cimgui's own build is not run. src/gui/CMakeLists.txt builds them.
  FetchContent_Declare(cimgui
    GIT_REPOSITORY https://github.com/cimgui/cimgui.git
    GIT_TAG        d298666861ebf00dcfeb2407409931c04e47e33c # imgui 1.92.8
    GIT_SUBMODULES_RECURSE TRUE
    SOURCE_SUBDIR  cmake_do_not_configure
  )
  list(APPEND _pmx_deps glfw cimgui)
endif()

FetchContent_MakeAvailable(${_pmx_deps})

# Older cJSON releases name the target differently.
if(TARGET cjson AND NOT TARGET pmx::cjson)
  add_library(pmx::cjson ALIAS cjson)
endif()

# Third-party headers must not be able to fail our build under PMX_WERROR.
foreach(_dep glfw cjson)
  if(TARGET ${_dep})
    get_target_property(_inc ${_dep} INTERFACE_INCLUDE_DIRECTORIES)
    if(_inc)
      set_target_properties(${_dep} PROPERTIES
        INTERFACE_SYSTEM_INCLUDE_DIRECTORIES "${_inc}")
    endif()
  endif()
endforeach()

if(PMX_BUILD_GUI)
  set(CIMGUI_SOURCE_DIR "${cimgui_SOURCE_DIR}" CACHE INTERNAL "cimgui source dir")
  set(IMGUI_SOURCE_DIR  "${cimgui_SOURCE_DIR}/imgui" CACHE INTERNAL "bundled imgui dir")
endif()
