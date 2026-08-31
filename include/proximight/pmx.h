/*
 * pmx.h — umbrella header + version. Include this to pull in the whole engine.
 */
#ifndef PROXIMIGHT_PMX_H
#define PROXIMIGHT_PMX_H

#define PMX_VERSION_MAJOR 2
#define PMX_VERSION_MINOR 0
#define PMX_VERSION_PATCH 2
/* The version number is a release label, NOT a capability claim. Per-app
 * traffic REDIRECTION has still never been observed on the wire
 * (caps.real == false), the UI says so on every screen, and a PROXY verdict
 * still fails closed. Do not let a bigger number quietly retire any of that:
 * the banner goes away when the WinDivert wire test in
 * docs/SETUP-WINDIVERT.md passes, not when the version bumps. */
#define PMX_VERSION_STRING "2.0.2"
#define PMX_APP_NAME "ProxiMight"

#include "proximight/pmx_types.h"
#include "proximight/pmx_error.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_proxy.h"
#include "proximight/pmx_socks.h"        /* SOCKS4/4a/5 codecs   */
#include "proximight/pmx_http_connect.h" /* HTTP CONNECT + base64 */
#include "proximight/pmx_rule.h"
#include "proximight/pmx_chain.h"
#include "proximight/pmx_profile.h"
#include "proximight/pmx_protect.h"
#include "proximight/pmx_checker.h"
#include "proximight/pmx_procinfo.h"
#include "proximight/pmx_netpath.h"
#include "proximight/pmx_vpn.h"
#include "proximight/pmx_proc.h"
#include "proximight/pmx_relay.h"
#include "proximight/pmx_nat.h"
#include "proximight/pmx_backend.h"
#include "proximight/pmx_lockdown.h"
#include "proximight/pmx_engine.h"
#include "proximight/pmx_export.h"
#include "proximight/pmx_uistate.h"

#endif /* PROXIMIGHT_PMX_H */
