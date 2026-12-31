/* no_platform_firewall.c: linked into every CTest by tests/CMakeLists.txt.
 *
 * Runs before main() and makes the simulated firewall the only one there is.
 * Without it a test that starts an engine on a fake "real" backend with lockdown
 * on would block this PC for real, as soon as it runs elevated, which CI does. */
#include "../src/core/pmx_firewall_hook.h"

#if defined(_MSC_VER)
static void __cdecl guard(void) { pmx_firewall_set_factory(pmx_firewall_stub_create); }
#pragma section(".CRT$XCU", read)
__declspec(allocate(".CRT$XCU")) void(__cdecl *pmx_test_firewall_guard)(void) = guard;
/* Nothing refers to it, so tell the linker to keep it. */
#pragma comment(linker, "/include:pmx_test_firewall_guard")
#else
__attribute__((constructor)) static void guard(void) {
    pmx_firewall_set_factory(pmx_firewall_stub_create);
}
#endif
