/* test_lockdown.c: the kill switch controller against a fake firewall and a fake
 * resolver. The rule under test throughout: the state never claims to block
 * unless the firewall says it does. */
#include "proximight/pmx.h"
#include "proximight/pmx_hostwatch.h"
#include "pmx_test.h"

#include <stdlib.h>
#include <string.h>

/* ---- a firewall that remembers what it was told -------------------------- */

typedef struct fake_fw {
    bool engaged;
    bool refuse;        /* engage() fails; what is in force stays in force */
    pmx_fw_check check;
    int engages;
    int disengages;
    pmx_lockdown_policy policy;
    pmx_fw_endpoint *allow;
    size_t allow_count;

    /* As a firewall with a thread of its own: wishes are carried out by settle(),
     * or by busy() unless `stuck` (another program has the lock). */
    bool threaded;
    bool stuck;
    int wish; /* 0 none, 1 engage, 2 disengage */
    pmx_fw_endpoint *wanted;
    size_t wanted_count;
    pmx_lockdown_policy wanted_policy;
    pmx_status answer;
} fake_fw;

static pmx_status ff_install(fake_fw *f, const pmx_fw_endpoint *allow, size_t n,
                             const pmx_lockdown_policy *p) {
    if (f->refuse) {
        return PMX_ERR_FIREWALL;
    }
    free(f->allow);
    f->allow = (pmx_fw_endpoint *)calloc(n + 1, sizeof(*allow));
    if (n > 0) {
        memcpy(f->allow, allow, n * sizeof(*allow));
    }
    f->allow_count = n;
    f->policy = *p;
    f->engaged = true;
    f->check = PMX_FW_IN_FORCE;
    return PMX_OK;
}
static pmx_status ff_engage(pmx_firewall *self, const pmx_fw_endpoint *allow,
                            size_t n, const pmx_lockdown_policy *p) {
    fake_fw *f = (fake_fw *)self->impl;
    f->engages++;
    if (!f->threaded) {
        return ff_install(f, allow, n, p);
    }
    free(f->wanted);
    f->wanted = (pmx_fw_endpoint *)calloc(n + 1, sizeof(*allow));
    if (n > 0) {
        memcpy(f->wanted, allow, n * sizeof(*allow));
    }
    f->wanted_count = n;
    f->wanted_policy = *p;
    f->wish = 1;
    return PMX_OK;
}
static pmx_status ff_disengage(pmx_firewall *self) {
    fake_fw *f = (fake_fw *)self->impl;
    f->disengages++;
    if (f->threaded) {
        f->wish = 2;
    } else {
        f->engaged = false;
    }
    return PMX_OK;
}
static bool ff_busy(pmx_firewall *self, int wait_ms, pmx_status *result) {
    fake_fw *f = (fake_fw *)self->impl;
    if (f->wish != 0 && f->stuck) {
        pmx_sleep_ms(wait_ms);
        return true;
    }
    if (f->wish == 1) {
        f->answer = ff_install(f, f->wanted, f->wanted_count, &f->wanted_policy);
    } else if (f->wish == 2) {
        f->engaged = false;
        f->answer = PMX_OK;
    }
    f->wish = 0;
    if (result != NULL) {
        *result = f->answer;
    }
    return false;
}
static bool ff_engaged(pmx_firewall *self) {
    return ((fake_fw *)self->impl)->engaged;
}
static pmx_fw_check ff_check(pmx_firewall *self) {
    fake_fw *f = (fake_fw *)self->impl;
    if (f->check == PMX_FW_LOST) {
        f->engaged = false;
    }
    return f->check;
}

typedef struct rig {
    fake_fw f;
    pmx_firewall fw;
    pmx_lockdown_policy pol;
    pmx_lockdown *ld;
} rig;

static void rig_up(rig *r, pmx_lockdown_mode mode) {
    memset(r, 0, sizeof(*r));
    r->fw.name = "fake";
    r->fw.impl = &r->f;
    r->fw.engage = ff_engage;
    r->fw.disengage = ff_disengage;
    r->fw.is_engaged = ff_engaged;
    r->fw.check = ff_check;
    r->fw.busy = ff_busy;
    pmx_lockdown_policy_defaults(&r->pol);
    r->pol.mode = mode;
    r->ld = pmx_lockdown_create(&r->pol, &r->fw);
    CHECK(r->ld != NULL);
}
static void rig_down(rig *r) {
    r->f.stuck = false;
    pmx_lockdown_destroy(r->ld);
    ff_busy(&r->fw, 0, NULL);
    CHECK(!r->f.engaged);
    free(r->f.allow);
    free(r->f.wanted);
}
static void allow_one(rig *r, const char *host) {
    pmx_fw_endpoint e;
    memset(&e, 0, sizeof(e));
    pmx_strlcpy(e.host, host, sizeof(e.host));
    e.port = 1080;
    CHECK_EQ_INT(pmx_lockdown_set_allowlist(r->ld, &e, 1), PMX_OK);
}
static bool allows(const rig *r, const char *ip) {
    for (size_t i = 0; i < r->f.allow_count; i++) {
        if (strcmp(r->f.allow[i].host, ip) == 0) {
            return true;
        }
    }
    return false;
}
static void health(rig *r, bool ok, int times) {
    while (times-- > 0) {
        pmx_lockdown_on_health(r->ld, ok, NULL);
    }
}
#define STATE(r) pmx_lockdown_get_state((r)->ld)

/* ---- the state against the firewall --------------------------------------- */

/* Whatever happens in whatever order: a blocking state and an engaged firewall
 * are the same thing, and an open one is never called anything else. */
static void test_state_never_lies(bool threaded) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    r.f.threaded = threaded;
    allow_one(&r, "10.0.0.1");
    uint32_t seed = 12345;
    bool armed = false;
    int seen[PMX_LD_STATE__COUNT] = {0};
    for (int i = 0; i < 20000; i++) {
        seed = seed * 1103515245u + 12345u;
        const uint32_t pick = (seed >> 16) % 15;
        const bool coin = (seed >> 8) & 1;
        switch (pick) {
        case 0: r.f.stuck = false; pmx_lockdown_arm(r.ld); armed = true; break;
        case 1: if (coin) {
                    r.f.stuck = false;
                    pmx_lockdown_disarm(r.ld);
                    armed = false;
                } break;
        case 2: r.pol.mode = (pmx_lockdown_mode)((seed >> 9) % 4);
                pmx_lockdown_set_policy(r.ld, &r.pol); break;
        case 3: r.pol.block_until_verified = coin;
                pmx_lockdown_set_policy(r.ld, &r.pol); break;
        case 4: r.f.refuse = coin; break;
        case 5: r.f.check = PMX_FW_LOST; r.f.engaged = false; break;
        case 6: pmx_lockdown_set_backup_available(r.ld, coin); break;
        case 7: allow_one(&r, coin ? "10.0.0.1" : "10.0.0.2"); break;
        case 8: pmx_lockdown_reset_health(r.ld); break;
        /* Stuck only now and then, and never while arming: that would wait. */
        case 9: r.f.stuck = threaded && armed && coin; break;
        default: pmx_lockdown_on_health(r.ld, coin, NULL); break;
        }
        pmx_lockdown_poll(r.ld);
        const pmx_lockdown_state s = STATE(&r);
        const bool blocks = r.pol.mode == PMX_LOCKDOWN_FAIL_CLOSED ||
                            r.pol.mode == PMX_LOCKDOWN_FAIL_BACKUP;
        seen[s]++;
        CHECK(pmx_lockdown_state_blocks(s) == r.f.engaged);
        CHECK(s == PMX_LD_INACTIVE || (armed && r.pol.mode != PMX_LOCKDOWN_OFF) ||
              r.f.engaged);
        CHECK(!(armed && blocks) || s != PMX_LD_INACTIVE);
        CHECK(!r.f.engaged || (armed && blocks) || r.f.wish == 2);
        CHECK(s != PMX_LD_FAILING_OVER || r.pol.mode == PMX_LOCKDOWN_FAIL_BACKUP);
        if (armed && blocks && r.pol.block_until_verified && !r.f.engaged) {
            CHECK_EQ_INT(s, PMX_LD_FAILED_OPEN);
        }
    }
    for (int s = 0; s < PMX_LD_STATE__COUNT; s++) {
        CHECK(seen[s] > 0); /* the walk visited every state */
    }
    rig_down(&r);
}

/* Another program holds the Windows filter engine. Nobody waits for it but the
 * firewall's own thread, and the state says what is in force meanwhile. */
static void test_slow_firewall(void) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    r.f.threaded = true;
    r.f.stuck = true;
    allow_one(&r, "10.0.0.1");

    /* Start: a short wait, then the truth. */
    uint64_t t0 = pmx_now_ms();
    CHECK_EQ_INT(pmx_lockdown_arm(r.ld), PMX_ERR_TIMEOUT);
    CHECK(pmx_now_ms() - t0 < 1000);
    CHECK_EQ_INT(STATE(&r), PMX_LD_FAILED_OPEN);
    t0 = pmx_now_ms();
    for (int i = 0; i < 1000; i++) {
        pmx_lockdown_poll(r.ld);
    }
    CHECK(pmx_now_ms() - t0 < 200);
    CHECK_EQ_INT(r.f.engages, 1); /* one wish is enough */
    r.f.stuck = false;
    pmx_lockdown_poll(r.ld);
    CHECK_EQ_INT(STATE(&r), PMX_LD_TRIPPED_BLOCKING);
    CHECK_EQ_INT(pmx_lockdown_last_error(r.ld), PMX_OK);

    /* A change: the old set stays in force and in the state, and the newest of
     * several wishes is the one that counts. */
    r.f.stuck = true;
    t0 = pmx_now_ms();
    allow_one(&r, "10.0.0.2");
    allow_one(&r, "10.0.0.3");
    r.pol.block_ipv6 = false;
    pmx_lockdown_set_policy(r.ld, &r.pol);
    pmx_lockdown_poll(r.ld);
    CHECK(pmx_now_ms() - t0 < 200);
    CHECK_EQ_INT(STATE(&r), PMX_LD_TRIPPED_BLOCKING);
    CHECK(allows(&r, "10.0.0.1"));
    CHECK(r.f.policy.block_ipv6);
    r.f.stuck = false;
    pmx_lockdown_poll(r.ld);
    CHECK(allows(&r, "10.0.0.3") && !allows(&r, "10.0.0.1"));
    CHECK(!r.f.policy.block_ipv6);
    CHECK_EQ_INT(r.f.disengages, 0);

    /* Nobody can look: nothing is torn down, and the doubt is told. */
    const int engages = r.f.engages;
    r.f.check = PMX_FW_UNSURE;
    pmx_sleep_ms(1100);
    pmx_lockdown_poll(r.ld);
    CHECK(pmx_lockdown_unchecked(r.ld));
    CHECK_EQ_INT(STATE(&r), PMX_LD_TRIPPED_BLOCKING);
    CHECK_EQ_INT(r.f.engages, engages);
    /* The same while a change waits for the lock. */
    r.f.check = PMX_FW_IN_FORCE;
    pmx_sleep_ms(1100);
    pmx_lockdown_poll(r.ld);
    CHECK(!pmx_lockdown_unchecked(r.ld));
    r.f.check = PMX_FW_UNSURE;
    r.f.stuck = true;
    allow_one(&r, "10.0.0.4");
    pmx_sleep_ms(1100);
    pmx_lockdown_poll(r.ld);
    CHECK(pmx_lockdown_unchecked(r.ld));
    r.f.stuck = false;
    r.f.check = PMX_FW_IN_FORCE;
    pmx_sleep_ms(1100);
    pmx_lockdown_poll(r.ld);
    CHECK(!pmx_lockdown_unchecked(r.ld) && allows(&r, "10.0.0.4"));

    /* Stop: "blocking" until it has really let go. */
    r.f.stuck = true;
    t0 = pmx_now_ms();
    pmx_lockdown_disarm(r.ld);
    CHECK(pmx_now_ms() - t0 < 1000);
    CHECK(pmx_lockdown_state_blocks(STATE(&r)));
    r.f.stuck = false;
    ff_busy(&r.fw, 0, NULL);
    pmx_lockdown_poll(r.ld);
    CHECK_EQ_INT(STATE(&r), PMX_LD_INACTIVE);
    rig_down(&r);
}

static void test_until_verified(void) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    r.pol.block_until_verified = false;
    pmx_lockdown_set_policy(r.ld, &r.pol);
    CHECK_EQ_INT(pmx_lockdown_arm(r.ld), PMX_OK);
    CHECK_EQ_INT(STATE(&r), PMX_LD_WATCHING);
    CHECK(!r.f.engaged);
    /* One probe is no verdict. */
    health(&r, false, 1);
    CHECK(!r.f.engaged);
    /* A bad verdict blocks just as a good one does. */
    health(&r, false, 1);
    CHECK(r.f.engaged);
    CHECK_EQ_INT(STATE(&r), PMX_LD_TRIPPED_BLOCKING);
    /* Editing the proxy voids the verdict, not the protection. */
    pmx_lockdown_reset_health(r.ld);
    pmx_lockdown_poll(r.ld);
    CHECK(r.f.engaged);
    CHECK_EQ_INT(r.f.disengages, 0);
    /* A new session starts over. */
    pmx_lockdown_disarm(r.ld);
    pmx_lockdown_arm(r.ld);
    CHECK_EQ_INT(STATE(&r), PMX_LD_WATCHING);
    rig_down(&r);
}

/* ---- changing what is allowed --------------------------------------------- */

static void test_update_without_gap(void) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    allow_one(&r, "10.0.0.1");
    pmx_lockdown_arm(r.ld);
    CHECK_EQ_INT(r.f.engages, 1);
    CHECK(allows(&r, "10.0.0.1"));
    for (int i = 0; i < 50; i++) {
        allow_one(&r, i % 2 ? "10.0.0.1" : "10.0.0.2");
        CHECK(r.f.engaged);
    }
    CHECK_EQ_INT(r.f.engages, 51);
    CHECK_EQ_INT(r.f.disengages, 0);
    /* The same list again changes nothing. */
    allow_one(&r, "10.0.0.1");
    pmx_lockdown_poll(r.ld);
    CHECK_EQ_INT(r.f.engages, 51);

    /* A failed update leaves the old list in force: still blocking, and said so,
     * together with the error. Trying again is the controller's job. */
    r.f.refuse = true;
    allow_one(&r, "10.0.0.9");
    CHECK_EQ_INT(STATE(&r), PMX_LD_TRIPPED_BLOCKING);
    CHECK_EQ_INT(pmx_lockdown_last_error(r.ld), PMX_ERR_FIREWALL);
    CHECK(allows(&r, "10.0.0.1"));
    r.f.refuse = false;
    const uint64_t t0 = pmx_now_ms();
    while (!allows(&r, "10.0.0.9") && pmx_now_ms() - t0 < 8000) {
        pmx_lockdown_poll(r.ld);
        pmx_sleep_ms(20);
    }
    CHECK(allows(&r, "10.0.0.9"));
    CHECK_EQ_INT(pmx_lockdown_last_error(r.ld), PMX_OK);
    CHECK_EQ_INT(r.f.disengages, 0);

    /* The same failure with nothing in force is an open machine. */
    pmx_lockdown_disarm(r.ld);
    r.f.refuse = true;
    CHECK(pmx_lockdown_arm(r.ld) != PMX_OK);
    CHECK_EQ_INT(STATE(&r), PMX_LD_FAILED_OPEN);
    rig_down(&r);
}

static void test_switches_apply_at_once(void) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    allow_one(&r, "10.0.0.1");
    pmx_lockdown_arm(r.ld);
    CHECK(r.f.policy.block_ipv6 && !r.f.policy.block_dns_leak);
    r.pol.block_ipv6 = false;
    pmx_lockdown_set_policy(r.ld, &r.pol);
    CHECK(!r.f.policy.block_ipv6);
    r.pol.block_dns_leak = true;
    pmx_lockdown_set_policy(r.ld, &r.pol);
    CHECK(r.f.policy.block_dns_leak);
    CHECK_EQ_INT(r.f.disengages, 0);
    const int before = r.f.engages;
    for (int i = 0; i < 100; i++) {
        pmx_lockdown_set_policy(r.ld, &r.pol); /* the UI does this every frame */
    }
    CHECK_EQ_INT(r.f.engages, before);
    rig_down(&r);
}

static void test_many_endpoints(void) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    const size_t many = PMX_MAX_ALLOWLIST + 40;
    pmx_fw_endpoint *e = (pmx_fw_endpoint *)calloc(many, sizeof(*e));
    for (size_t i = 0; i < many; i++) {
        snprintf(e[i].host, sizeof(e[i].host), "10.1.%d.%d", (int)(i / 250),
                 (int)(i % 250) + 1);
        e[i].port = 1080;
    }
    /* The old limit was 32, and the 33rd proxy vanished without a word. */
    CHECK_EQ_INT(pmx_lockdown_set_allowlist(r.ld, e, 100), PMX_OK);
    pmx_lockdown_arm(r.ld);
    CHECK_EQ_INT(r.f.allow_count, 100);
    CHECK(allows(&r, e[99].host));
    /* Beyond the limit: closed for the rest, and reported. */
    CHECK_EQ_INT(pmx_lockdown_set_allowlist(r.ld, e, many), PMX_ERR_UNSUPPORTED);
    CHECK_EQ_INT(r.f.allow_count, PMX_MAX_ALLOWLIST);
    CHECK_EQ_INT(pmx_lockdown_allowlist_dropped(r.ld), 40);
    CHECK_EQ_INT(pmx_lockdown_endpoint_count(r.ld), many);
    CHECK(!allows(&r, e[many - 1].host));
    /* No endpoint at all stays closed. */
    CHECK_EQ_INT(pmx_lockdown_set_allowlist(r.ld, NULL, 0), PMX_OK);
    CHECK(r.f.engaged);
    CHECK_EQ_INT(r.f.allow_count, 0);
    CHECK_EQ_INT(pmx_lockdown_endpoint_count(r.ld), 0);
    CHECK(pmx_lockdown_state_blocks(STATE(&r)));
    free(e);
    rig_down(&r);
}

static void test_lost_filters(void) {
    rig r;
    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    allow_one(&r, "10.0.0.1");
    pmx_lockdown_arm(r.ld);
    r.f.check = PMX_FW_LOST;
    r.f.refuse = true;
    uint64_t t0 = pmx_now_ms();
    while (STATE(&r) != PMX_LD_FAILED_OPEN && pmx_now_ms() - t0 < 4000) {
        pmx_lockdown_poll(r.ld);
        pmx_sleep_ms(20);
    }
    CHECK_EQ_INT(STATE(&r), PMX_LD_FAILED_OPEN); /* and says so */
    r.f.refuse = false;
    t0 = pmx_now_ms();
    while (!r.f.engaged && pmx_now_ms() - t0 < 8000) {
        pmx_lockdown_poll(r.ld);
        pmx_sleep_ms(20);
    }
    CHECK_EQ_INT(STATE(&r), PMX_LD_TRIPPED_BLOCKING); /* and recovers alone */

    /* Stopping while the filters are lost still tells the firewall to let go: it may
     * hold some of them. */
    r.f.check = PMX_FW_LOST;
    r.f.refuse = true;
    t0 = pmx_now_ms();
    while (r.f.engaged && pmx_now_ms() - t0 < 4000) {
        pmx_lockdown_poll(r.ld);
        pmx_sleep_ms(20);
    }
    const int let_go = r.f.disengages;
    pmx_lockdown_disarm(r.ld);
    CHECK_EQ_INT(r.f.disengages, let_go + 1);
    r.f.refuse = false;
    pmx_lockdown_arm(r.ld);

    /* A changed network asks for a new set of filters, without a gap. */
    const int engages = r.f.engages, disengages = r.f.disengages;
    r.f.check = PMX_FW_STALE;
    t0 = pmx_now_ms();
    while (r.f.engages == engages && pmx_now_ms() - t0 < 4000) {
        pmx_lockdown_poll(r.ld);
        pmx_sleep_ms(20);
    }
    CHECK_EQ_INT(r.f.engages, engages + 1);
    CHECK_EQ_INT(r.f.disengages, disengages);
    rig_down(&r);
}

/* ---- names ---------------------------------------------------------------- */

typedef struct fake_dns {
    pmx_mutex *m;
    bool hold;  /* lookups do not come back */
    bool fail;
    int calls;
    char ip[2][PMX_MAX_IP];
} fake_dns;

static pmx_status fd_resolve(void *user, const char *host, bool (*cancelled)(void *),
                             void *ctx, pmx_ip_text *out, size_t max, size_t *count) {
    fake_dns *d = (fake_dns *)user;
    (void)host;
    pmx_mutex_lock(d->m);
    d->calls++;
    while (d->hold && !cancelled(ctx)) {
        pmx_mutex_unlock(d->m);
        pmx_sleep_ms(5);
        pmx_mutex_lock(d->m);
    }
    *count = 0;
    for (int i = 0; i < 2 && !d->fail; i++) {
        if (d->ip[i][0] != '\0' && *count < max) {
            pmx_strlcpy(out[(*count)++], d->ip[i], sizeof(out[0]));
        }
    }
    const bool ok = *count > 0;
    pmx_mutex_unlock(d->m);
    return ok ? PMX_OK : PMX_ERR_DNS;
}
static void dns_set(fake_dns *d, bool hold, bool fail, const char *a, const char *b) {
    pmx_mutex_lock(d->m);
    d->hold = hold;
    d->fail = fail;
    pmx_strlcpy(d->ip[0], a, sizeof(d->ip[0]));
    pmx_strlcpy(d->ip[1], b, sizeof(d->ip[1]));
    pmx_mutex_unlock(d->m);
}
static int dns_calls(fake_dns *d) {
    pmx_mutex_lock(d->m);
    const int n = d->calls;
    pmx_mutex_unlock(d->m);
    return n;
}
static bool poll_until(rig *r, const char *ip, bool want) {
    const uint64_t t0 = pmx_now_ms();
    while (allows(r, ip) != want && pmx_now_ms() - t0 < 4000) {
        pmx_lockdown_poll(r->ld);
        pmx_sleep_ms(5);
    }
    return allows(r, ip) == want;
}

static void test_names(void) {
    rig r;
    fake_dns d;
    memset(&d, 0, sizeof(d));
    d.m = pmx_mutex_create();
    dns_set(&d, true, false, "10.0.0.5", "2001:db8::5");
    pmx_hostwatch_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.resolve = fd_resolve;
    cfg.user = &d;
    cfg.refresh_ms = 30;
    cfg.retry_ms = 20;
    cfg.keep_ms = 400;

    rig_up(&r, PMX_LOCKDOWN_FAIL_CLOSED);
    CHECK_EQ_INT(pmx_lockdown_set_resolver(r.ld, &cfg), PMX_OK);
    pmx_fw_endpoint e[2];
    memset(e, 0, sizeof(e));
    pmx_strlcpy(e[0].host, "10.0.0.1", sizeof(e[0].host));
    e[0].port = 1080;
    pmx_strlcpy(e[1].host, "proxy.test", sizeof(e[1].host));
    e[1].port = 3128;
    pmx_lockdown_set_allowlist(r.ld, e, 2);
    pmx_sleep_ms(60);
    CHECK_EQ_INT(dns_calls(&d), 0); /* not armed: nobody's business yet */

    /* A lookup that hangs holds up neither the caller nor the blocking. */
    uint64_t t0 = pmx_now_ms();
    CHECK_EQ_INT(pmx_lockdown_arm(r.ld), PMX_OK);
    CHECK(pmx_now_ms() - t0 < 500);
    CHECK(r.f.engaged);
    CHECK(allows(&r, "10.0.0.1"));
    CHECK_EQ_INT(pmx_lockdown_unresolved(r.ld), 1);
    pmx_ip_text ips[PMX_HOST_ADDRS];
    size_t n = 99;
    CHECK(pmx_hostpin_get("proxy.test", ips, PMX_HOST_ADDRS, &n));
    CHECK_EQ_INT(n, 0); /* pinned to "no address", not left to chance */

    /* The answer arrives: opened with the name's own port, and pinned. IPv6 is
     * blocked by policy, so its address must not be offered for dialling. */
    dns_set(&d, false, false, "10.0.0.5", "2001:db8::5");
    t0 = pmx_now_ms();
    CHECK(poll_until(&r, "10.0.0.5", true));
    CHECK(pmx_now_ms() - t0 < 1000); /* at once, not at the next retry */
    CHECK_EQ_INT(pmx_lockdown_unresolved(r.ld), 0);
    for (size_t i = 0; i < r.f.allow_count; i++) {
        if (strcmp(r.f.allow[i].host, "10.0.0.5") == 0) {
            CHECK_EQ_INT(r.f.allow[i].port, 3128);
        }
    }
    CHECK(pmx_hostpin_get("proxy.test", ips, PMX_HOST_ADDRS, &n));
    CHECK_EQ_INT(n, 1);
    CHECK_STR_EQ(ips[0], "10.0.0.5");
    CHECK(!pmx_hostpin_get("other.test", ips, PMX_HOST_ADDRS, &n));

    /* It moves: the new address is open before anybody is told to dial it, and
     * comes first. The old one stays for a while, then closes. */
    dns_set(&d, false, false, "10.0.0.6", "");
    t0 = pmx_now_ms();
    bool open_first = true;
    do {
        pmx_hostpin_get("proxy.test", ips, PMX_HOST_ADDRS, &n);
        if (n > 0 && strcmp(ips[0], "10.0.0.6") == 0 && !allows(&r, "10.0.0.6")) {
            open_first = false;
        }
        pmx_lockdown_poll(r.ld);
    } while (!allows(&r, "10.0.0.6") && pmx_now_ms() - t0 < 4000);
    CHECK(open_first);
    pmx_hostpin_get("proxy.test", ips, PMX_HOST_ADDRS, &n);
    CHECK_STR_EQ(ips[0], "10.0.0.6");
    CHECK(allows(&r, "10.0.0.5"));
    CHECK(poll_until(&r, "10.0.0.5", false));

    /* DNS stops answering: what is known stays open. */
    dns_set(&d, false, true, "", "");
    const int calls = dns_calls(&d);
    t0 = pmx_now_ms();
    while (pmx_now_ms() - t0 < 700) {
        pmx_lockdown_poll(r.ld);
        pmx_sleep_ms(10);
    }
    CHECK(dns_calls(&d) > calls);
    CHECK(allows(&r, "10.0.0.6"));
    CHECK_EQ_INT(r.f.disengages, 0);

    /* Stop: nothing pinned, nothing looked up, and no waiting for a lookup that
     * hangs. */
    dns_set(&d, true, false, "10.0.0.7", "");
    pmx_sleep_ms(150);
    pmx_lockdown_disarm(r.ld);
    CHECK(!pmx_hostpin_get("proxy.test", ips, PMX_HOST_ADDRS, &n));
    t0 = pmx_now_ms();
    rig_down(&r);
    CHECK(pmx_now_ms() - t0 < 1000);
    pmx_mutex_destroy(d.m);
}

static void test_lookup_effect(void) {
    pmx_lockdown_policy p;
    pmx_lockdown_policy_defaults(&p);
    CHECK_EQ_INT(pmx_lockdown_lookup_effect(&p), PMX_LOOKUPS_OPEN);
    p.block_dns_leak = true;
    CHECK_EQ_INT(pmx_lockdown_lookup_effect(&p), PMX_LOOKUPS_STOPPED);
    p.mode = PMX_LOCKDOWN_OFF;
    CHECK_EQ_INT(pmx_lockdown_lookup_effect(&p), PMX_LOOKUPS_UNCHANGED);
    p.mode = PMX_LOCKDOWN_FAIL_OPEN;
    CHECK_EQ_INT(pmx_lockdown_lookup_effect(&p), PMX_LOOKUPS_UNCHANGED);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_state_never_lies(false);
    test_state_never_lies(true);
    test_slow_firewall();
    test_until_verified();
    test_update_without_gap();
    test_switches_apply_at_once();
    test_many_endpoints();
    test_lost_filters();
    test_names();
    test_lookup_effect();
    return pmx_test_report();
}
