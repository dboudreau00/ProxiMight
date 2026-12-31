/*
 * pmx_firewall_hook.h: PRIVATE. Keeps tests away from the real firewall.
 *
 * An engine with a backend that is not simulated gets the platform firewall, and
 * on Windows that one blocks the whole PC. Every CTest links
 * tests/no_platform_firewall.c, which calls this before main() runs. The program
 * itself never does, and nothing a user can reach leads here.
 */
#ifndef PMX_INTERNAL_FIREWALL_HOOK_H
#define PMX_INTERNAL_FIREWALL_HOOK_H

#include "proximight/pmx_lockdown.h"

typedef pmx_firewall *(*pmx_firewall_factory)(void);

/* What pmx_firewall_platform_create() returns from now on. NULL undoes it. */
void pmx_firewall_set_factory(pmx_firewall_factory make);

#endif /* PMX_INTERNAL_FIREWALL_HOOK_H */
