# The ProxiMight desktop app: Dear ImGui via cimgui, GLFW + OpenGL3.
#
# Language split (honors the "C where possible" goal):
#   - imgui core + cimgui bindings ...... C++  (library, built once below)
#   - imgui GLFW/OpenGL3 backends ........ C++  (compiled into gui_backend shim)
#   - gui_backend.cpp .................... C++  (window, render loop, OS services)
#   - gui_draw.cpp ....................... C++  (fonts and ImDrawList wrappers)
#   - everything else (app, theme, icons, C11
#     widgets, panels) ................... C11  (uses cimgui's C API)

find_package(OpenGL REQUIRED)

# --------------------------------------------------------------------------- #
#  cimgui : imgui core + the generated C API, as one static lib.              #
#  We predefine CIMGUI_API / IMGUI_API empty so MSVC emits plain (non-DLL)    #
#  symbols suitable for static linking.                                       #
# --------------------------------------------------------------------------- #
set(PMX_CIMGUI_SOURCES
    ${CIMGUI_SOURCE_DIR}/cimgui.cpp
    ${IMGUI_SOURCE_DIR}/imgui.cpp
    ${IMGUI_SOURCE_DIR}/imgui_draw.cpp
    ${IMGUI_SOURCE_DIR}/imgui_tables.cpp
    ${IMGUI_SOURCE_DIR}/imgui_widgets.cpp
    ${IMGUI_SOURCE_DIR}/imgui_demo.cpp
)
add_library(cimgui STATIC ${PMX_CIMGUI_SOURCES})
# SYSTEM: cimgui.h and the imgui headers are third-party. Without this their
# warnings arrive inside every one of our translation units at /W4 (cimgui.h
# alone produced ~50), which buries our own and makes PMX_WERROR unusable.
target_include_directories(cimgui SYSTEM PUBLIC
    ${CIMGUI_SOURCE_DIR} ${IMGUI_SOURCE_DIR})
target_compile_definitions(cimgui PUBLIC
    "CIMGUI_API="
    "IMGUI_API="
    IMGUI_DISABLE_OBSOLETE_FUNCTIONS
    IMGUI_DISABLE_DEMO_WINDOWS
)
set_target_properties(cimgui PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)

# The same library with Dear ImGui's test hooks, which report every control and
# where it is. Only the headless GUI test links it, so only that builds it.
add_library(cimgui_hooked STATIC EXCLUDE_FROM_ALL ${PMX_CIMGUI_SOURCES})
target_include_directories(cimgui_hooked SYSTEM PUBLIC
    ${CIMGUI_SOURCE_DIR} ${IMGUI_SOURCE_DIR})
target_compile_definitions(cimgui_hooked
    PUBLIC  $<TARGET_PROPERTY:cimgui,INTERFACE_COMPILE_DEFINITIONS>
    PRIVATE IMGUI_ENABLE_TEST_ENGINE
)
set_target_properties(cimgui_hooked PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)

# --------------------------------------------------------------------------- #
#  The interface: everything but the window. The headless test links it too,   #
#  with its own build of cimgui, so whoever links this brings the library.     #
# --------------------------------------------------------------------------- #
add_library(proximight_gui OBJECT
    gui_draw.cpp
    gui_app.c
    gui_edit.c
    gui_review.c
    gui_traffic.c
    gui_theme.c
    gui_icons.c
    gui_widgets.c
    panels/panel_dashboard.c
    panels/panel_proxies.c
    panels/panel_rules.c
    panels/panel_chains.c
    panels/panel_vpn.c
    panels/panel_connections.c
    panels/panel_checker.c
    panels/panel_lockdown.c
    panels/panel_settings.c
)
target_include_directories(proximight_gui PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_include_directories(proximight_gui SYSTEM PUBLIC
    ${CIMGUI_SOURCE_DIR} ${IMGUI_SOURCE_DIR})
target_compile_definitions(proximight_gui PRIVATE
    $<TARGET_PROPERTY:cimgui,INTERFACE_COMPILE_DEFINITIONS>)
target_link_libraries(proximight_gui PUBLIC pmx::core)
set_target_properties(proximight_gui PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
pmx_set_warnings(proximight_gui)

# --------------------------------------------------------------------------- #
#  The application                                                            #
# --------------------------------------------------------------------------- #

# C++ shim + the imgui platform/renderer backends (compiled here, not in cimgui,
# so they share cimgui's single imgui symbol set).
set(PMX_GUI_CXX_SOURCES
    gui_backend.cpp
    ${IMGUI_SOURCE_DIR}/backends/imgui_impl_glfw.cpp
    ${IMGUI_SOURCE_DIR}/backends/imgui_impl_opengl3.cpp
)

add_executable(proximight gui_main.c ${PMX_GUI_CXX_SOURCES})

# imgui's own GLFW/OpenGL3 backend headers — third-party, same reasoning as above.
target_include_directories(proximight SYSTEM PRIVATE ${IMGUI_SOURCE_DIR}/backends)

target_link_libraries(proximight PRIVATE
    proximight_gui
    cimgui
    glfw
    OpenGL::GL
)

pmx_set_warnings(proximight)

# Ship a console alongside the window in Debug (logs), hide it in Release.
if(WIN32)
    # Icon and version block. RC gets the include paths but not the /D options.
    target_sources(proximight PRIVATE proximight.rc)
    set_source_files_properties(proximight.rc PROPERTIES
        COMPILE_OPTIONS "$<$<CONFIG:Debug>:/DPMX_RC_DEBUG>")

    # CMake merges a .manifest source with the linker's own and embeds one
    # result. /MANIFESTUAC:NO because ours already states the execution level.
    configure_file(proximight.manifest.in
        "${CMAKE_CURRENT_BINARY_DIR}/proximight.manifest" @ONLY)
    target_sources(proximight PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/proximight.manifest")
    target_link_options(proximight PRIVATE /MANIFESTUAC:NO)

    # Release builds use the WINDOWS subsystem so no console flashes up. MSVC
    # then looks for WinMain(), but we have a portable main() — point the entry
    # point back at the CRT's main startup rather than writing a second entry.
    set_target_properties(proximight PROPERTIES
        WIN32_EXECUTABLE $<CONFIG:RelWithDebInfo,Release>
    )
    target_link_options(proximight PRIVATE
        $<$<CONFIG:RelWithDebInfo,Release>:/ENTRY:mainCRTStartup>
    )
    # dwmapi: title bar. comdlg32: file dialog. shell32, ole32, uuid: tray icon,
    # open folder, restart as administrator, dropped shortcuts.
    target_link_libraries(proximight PRIVATE dwmapi comdlg32 shell32 ole32 uuid)
endif()

if(APPLE)
    target_link_libraries(proximight PRIVATE
        "-framework Cocoa" "-framework IOKit" "-framework CoreVideo"
    )
endif()
