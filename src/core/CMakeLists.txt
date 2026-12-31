# proximight_core — the portable C engine (no GUI, no platform UI deps).
# Other front-ends (a CLI, a service) could link this directly.

set(PMX_CORE_SOURCES
    pmx_error.c
    pmx_log.c
    pmx_net.c
    pmx_stream.c
    pmx_tls.c
    pmx_thread.c
    pmx_procinfo.c
    pmx_socks.c
    pmx_http_connect.c
    pmx_proxy.c
    pmx_rule.c
    pmx_ruleset.c
    pmx_chain.c
    pmx_profile.c
    pmx_protect.c
    pmx_json.c
    pmx_checker.c
    pmx_netpath.c
    pmx_vpn.c
    pmx_vpn_run.c
    pmx_ovpn.c
    pmx_proc.c
    pmx_lockdown.c
    pmx_posture.c
    pmx_hostwatch.c
    pmx_dnsclient.c
    pmx_relay.c
    pmx_nat.c
    pmx_engine.c
    pmx_export.c
    pmx_uistate.c
    pmx_dnsmap.c
    pmx_ip.c
    pmx_fs.c
    pmx_history.c
)

# Redirection / firewall backends. The stub is always built and is the default;
# real platform backends compile to safe no-ops unless their SDK is present.
set(PMX_BACKEND_SOURCES
    ${CMAKE_CURRENT_SOURCE_DIR}/../backend/backend_stub.c
)
if(WIN32)
    list(APPEND PMX_BACKEND_SOURCES
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/backend_windivert.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/pmx_windivert_ask.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/pmx_windivert_load.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/pmx_windivert_packet.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/pmx_windivert_reports.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/pmx_windivert_service.c
        ${CMAKE_CURRENT_SOURCE_DIR}/../backend/windows/pmx_windivert_system.c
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
            ${PMX_GENERATED_INCLUDE_DIR}   # pmx_version.h
    PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
            ${cjson_SOURCE_DIR}   # cJSON.h (target's interface include dir isn't reliable across versions)
)

target_link_libraries(proximight_core PRIVATE pmx::cjson)

# Platform networking / firewall system libs.
if(WIN32)
    # ws2_32/iphlpapi: sockets + per-app attribution. crypt32: DPAPI (at-rest
    # profile sealing in pmx_protect.c) and certificate checks. secur32: Schannel,
    # the TLS used towards HTTPS proxies (pmx_tls.c). bcrypt: random DNS query ids,
    # passwords for OpenVPN's control port, and the hash of the WinDivert files.
    target_link_libraries(proximight_core PUBLIC ws2_32 iphlpapi crypt32 secur32 bcrypt)

    # normaliz: xn-- names in host patterns (pmx_rule.c). Part of Windows.
    target_link_libraries(proximight_core PUBLIC normaliz)

    # --- Real kill-switch enforcement via WFP --------------------------------
    # fwpuclnt ships with the Windows SDK, so unlike WinDivert there is nothing
    # for the user to supply and nothing gated on a licence. It is still a
    # RUNTIME privilege question: engaging needs Administrator, and failing that
    # lockdown reports FAILED_OPEN rather than pretending to block.
    option(PMX_ENABLE_WFP "Build the real WFP kill-switch firewall" ON)
    if(PMX_ENABLE_WFP)
        target_link_libraries(proximight_core PRIVATE fwpuclnt)
        target_compile_definitions(proximight_core PRIVATE PMX_HAVE_WFP)
        message(STATUS "WFP kill switch enabled (needs Administrator at run time)")
    else()
        message(STATUS "WFP kill switch disabled -> lockdown uses the stub firewall")
    endif()

    # WinDivert is loaded at run time from beside the program, never linked and never
    # bundled: one executable works with and without it. Nothing to find or link here.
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
