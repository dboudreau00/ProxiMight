# proximight_core — the portable C engine (no GUI, no platform UI deps).
# Other front-ends (a CLI, a service) could link this directly.

set(PMX_CORE_SOURCES
    pmx_error.c
    pmx_log.c
    pmx_net.c
    pmx_thread.c
    pmx_socks.c
    pmx_http_connect.c
    pmx_proxy.c
    pmx_rule.c
    pmx_chain.c
    pmx_profile.c
    pmx_json.c
    pmx_checker.c
    pmx_lockdown.c
    pmx_engine.c
)

# Redirection / firewall backends. The stub is always built and is the default;
# real platform backends compile to safe no-ops unless their SDK is present.
set(PMX_BACKEND_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../backend/backend_stub.c
)
if(WIN32)
    list(APPEND PMX_BACKEND_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/backend_windivert.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/firewall_wfp.c
    )
elseif(APPLE)
    list(APPEND PMX_BACKEND_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/macos/backend_pf.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/macos/firewall_pf.c
    )
endif()

add_library(proximight_core STATIC ${PMX_CORE_SOURCES} ${PMX_BACKEND_SOURCES})
add_library(pmx::core ALIAS proximight_core)

target_include_directories(proximight_core
    PUBLIC  ${CMAKE_SOURCE_DIR}/include
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
            ${cjson_SOURCE_DIR}   # cJSON.h (target's interface include dir isn't reliable across versions)
)

target_link_libraries(proximight_core PRIVATE pmx::cjson)

# Platform networking / firewall system libs.
if(WIN32)
    target_link_libraries(proximight_core PUBLIC ws2_32 iphlpapi)
    # Uncomment once you drop the WinDivert SDK in third_party/windivert and
    # define PMX_HAVE_WINDIVERT to enable the real Windows backend:
    #   target_compile_definitions(proximight_core PRIVATE PMX_HAVE_WINDIVERT)
    #   target_link_libraries(proximight_core PRIVATE WinDivert)
elseif(APPLE)
    target_link_libraries(proximight_core PUBLIC "-framework CoreFoundation")
endif()

if(WIN32)
    target_compile_definitions(proximight_core PUBLIC PMX_PLATFORM_WINDOWS=1)
elseif(APPLE)
    target_compile_definitions(proximight_core PUBLIC PMX_PLATFORM_MACOS=1)
else()
    target_compile_definitions(proximight_core PUBLIC PMX_PLATFORM_LINUX=1)
endif()

pmx_set_warnings(proximight_core)
