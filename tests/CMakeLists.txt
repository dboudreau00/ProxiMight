# Unit tests for the portable core. Plain C, no framework — a tiny assert macro
# in pmx_test.h. Each file is its own CTest case.

set(PMX_TESTS
    test_socks
    test_profile_json
    test_protect
    test_rules
    test_chain_failover
    test_procinfo
    test_socks_e2e
    test_relay
    test_simulation
    test_decide_snapshot
    test_netpath
    test_vpn
    test_proc
    test_nat
    test_relay_chain
    test_relay_load
    test_relay_splice
    test_relay_bind
    test_net_dial
    test_proxy_hostile
    test_checker
    test_uistate
    test_export
    test_failover
    test_posture
    test_lockdown
    test_dnsclient
    test_engine_health
    test_engine_lockdown
    test_backend_lost
    test_vpn_direct
    test_unidentified
    test_dnsmap
    test_history
    test_events
    test_profile_safety
    test_log
    test_ruleset
    test_ovpn
)

if(WIN32)
    # The parts of the WinDivert backend that need no driver.
    set(PMX_WINDIVERT_TESTS test_packet test_ask test_reports test_windivert_files
                            test_windivert_service test_windivert_backend)
    list(APPEND PMX_TESTS ${PMX_WINDIVERT_TESTS})
endif()

foreach(t ${PMX_TESTS})
    add_executable(${t} ${t}.c)
    target_link_libraries(${t} PRIVATE pmx::core)
    target_include_directories(${t} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    pmx_set_warnings(${t})
    add_test(NAME ${t} COMMAND ${t})
endforeach()
foreach(t ${PMX_WINDIVERT_TESTS})
    target_include_directories(${t} PRIVATE ${CMAKE_SOURCE_DIR}/src/backend/windows)
endforeach()

# Compares the two matchers, one of which is private.
target_include_directories(test_ruleset PRIVATE ${CMAKE_SOURCE_DIR}/src/core)

# Drives the handshakes through a stream of its own.
target_include_directories(test_proxy_hostile PRIVATE ${CMAKE_SOURCE_DIR}/src/core)

# Its own copy of the relay, so that idle threads end while the test watches.
target_sources(test_relay_load PRIVATE ${CMAKE_SOURCE_DIR}/src/core/pmx_relay.c)
target_compile_definitions(test_relay_load PRIVATE RELAY_DIALER_IDLE_MS=300)

# And one that waits less before it resets a client whose proxy broke.
target_sources(test_relay_splice PRIVATE ${CMAKE_SOURCE_DIR}/src/core/pmx_relay.c)
target_compile_definitions(test_relay_splice PRIVATE RELAY_LAST_WORDS_MS=600)

# The relay again, with limits small enough to reach.
add_executable(test_relay_limits test_relay_limits.c ${CMAKE_SOURCE_DIR}/src/core/pmx_relay.c)
target_link_libraries(test_relay_limits PRIVATE pmx::core)
target_include_directories(test_relay_limits PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(test_relay_limits PRIVATE
    RELAY_MAX_PENDING=8 RELAY_MAX_DIALERS=4 RELAY_MAX_PUMPS=4 PUMP_CONNS=2
    RELAY_PENDING_TTL_MS=400 RELAY_DIALER_IDLE_MS=100 RELAY_PATH_MS=900 RELAY_QUEUE_MS=300
    RELAY_HALF_OPEN_MS=300)
pmx_set_warnings(test_relay_limits)
add_test(NAME test_relay_limits COMMAND test_relay_limits)

# The real interface without a window: see tests/gui/headless.h.
if(TARGET proximight_gui)
    add_executable(test_gui gui/test_gui.c gui/headless.cpp)
    target_link_libraries(test_gui PRIVATE proximight_gui cimgui_hooked)
    target_include_directories(test_gui PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                                                ${CMAKE_CURRENT_SOURCE_DIR}/gui)
    set_target_properties(test_gui PROPERTIES CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON)
    pmx_set_warnings(test_gui)
    add_test(NAME test_gui COMMAND test_gui)
    list(APPEND PMX_TESTS test_gui)
endif()

if(WIN32)
    # Drives the real backend for tests/live/redirect.ps1, in a lab VM. Not a CTest.
    add_executable(pmx_live live/pmx_live.c)
    target_link_libraries(pmx_live PRIVATE pmx::core)
    target_include_directories(pmx_live PRIVATE ${CMAKE_SOURCE_DIR}/src/backend/windows)
    pmx_set_warnings(pmx_live)
    # Programs that try to get around their rule, for the same scenarios.
    add_executable(attack live/attack.c)
    target_link_libraries(attack PRIVATE ws2_32)
    pmx_set_warnings(attack)
    add_library(stub MODULE live/stub.c)
    pmx_set_warnings(stub)
endif()

# HTTPS proxies against a Schannel server with certificates made at run time. Each
# test compiles its own copy of pmx_tls.c: only that copy can be told to trust the
# test's root, the program has no such function.
if(WIN32)
    foreach(t test_tls_proxy test_tls_hostile test_tls_certs)
        add_executable(${t} ${t}.c ${CMAKE_SOURCE_DIR}/src/core/pmx_tls.c)
        target_link_libraries(${t} PRIVATE pmx::core ncrypt)
        target_include_directories(${t} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}
                                                ${CMAKE_SOURCE_DIR}/src/core)
        target_compile_definitions(${t} PRIVATE PMX_TLS_TEST_ROOT)
        pmx_set_warnings(${t})
        add_test(NAME ${t} COMMAND ${t})
    endforeach()
    # The relay waits a second before each reset, as in the program. With less, a reader that
    # the PC holds up for a moment loses what it had not read yet.
    target_sources(test_tls_hostile PRIVATE ${CMAKE_SOURCE_DIR}/src/core/pmx_relay.c)
    target_compile_definitions(test_tls_hostile PRIVATE RELAY_SLOW_READER=100000)
endif()

# Programs for the lab in tests/live. They install real filters, so they are
# built on Windows but never run as a CTest.
if(WIN32)
    add_executable(pmx_lockdown_live live/lockdown_live.c)
    target_link_libraries(pmx_lockdown_live PRIVATE pmx::core fwpuclnt)
    pmx_set_warnings(pmx_lockdown_live)
    add_executable(lockdown_probe live/lockdown_probe.c)
    target_link_libraries(lockdown_probe PRIVATE ws2_32 iphlpapi)
    pmx_set_warnings(lockdown_probe)
endif()

# Private headers, and the UTF-8 code page that the program itself runs with.
target_include_directories(test_ovpn PRIVATE ${CMAKE_SOURCE_DIR}/src/core)
if(MSVC)
    target_sources(test_ovpn PRIVATE utf8.manifest)
endif()

# Reads the version block and the manifest back out of the built program and
# compares them with the header, and checks that the changelog has the release.
if(WIN32 AND TARGET proximight)
    add_executable(test_version test_version.c)
    target_link_libraries(test_version PRIVATE pmx::core version)
    pmx_set_warnings(test_version)
    add_test(NAME test_version
        COMMAND test_version $<TARGET_FILE:proximight> ${CMAKE_SOURCE_DIR}/CHANGELOG.md)
    list(APPEND PMX_TESTS test_version)
endif()

# No CTest may reach the real firewall, also not one that is added tomorrow: this
# covers every test registered above. test_backend_lost checks that it works.
get_property(_pmx_all_tests DIRECTORY PROPERTY TESTS)
foreach(t ${_pmx_all_tests})
    if(NOT TARGET ${t})
        message(FATAL_ERROR "Name the test ${t} like its program, so that it gets the firewall guard.")
    endif()
    target_sources(${t} PRIVATE no_platform_firewall.c)
endforeach()

# A test that needs something this machine lacks calls pmx_test_skip() and shows
# as "Skipped", never as passed.
set_tests_properties(${PMX_TESTS} PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120)
