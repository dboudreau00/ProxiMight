/* test_events.c: the connection log says what happened, not what is likely.
 *
 * A scripted backend reports flows and transport results in the orders real
 * threads produce: result before flow, result after the row is gone, and results
 * from a backend that no longer exists. It is marked simulated while the engine
 * binds it, so the engine never creates a real firewall for this test. */
#include "pmx_test.h"
#include "proximight/pmx.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct script {
    pmx_flow_cb flow;
    void *flow_user;
    pmx_decide_fn decide;
    void *decide_user;
    pmx_outcome_cb outcome;
    void *outcome_user;
    bool active;
    int applied;
} script;

static pmx_status sc_start(pmx_backend *b, const pmx_backend_config *cfg) {
    (void)cfg;
    ((script *)b->impl)->active = true;
    return PMX_OK;
}
static pmx_status sc_stop(pmx_backend *b) {
    ((script *)b->impl)->active = false;
    return PMX_OK;
}
static bool sc_active(pmx_backend *b) { return ((script *)b->impl)->active; }
static void sc_flow_cb(pmx_backend *b, pmx_flow_cb cb, void *user) {
    ((script *)b->impl)->flow = cb;
    ((script *)b->impl)->flow_user = user;
}
static void sc_decide_cb(pmx_backend *b, pmx_decide_fn fn, void *user) {
    ((script *)b->impl)->decide = fn;
    ((script *)b->impl)->decide_user = user;
}
static void sc_outcome_cb(pmx_backend *b, pmx_outcome_cb cb, void *user) {
    ((script *)b->impl)->outcome = cb;
    ((script *)b->impl)->outcome_user = user;
}
static pmx_status sc_apply(pmx_backend *b, const pmx_flow *f, const pmx_decision *d) {
    (void)f;
    (void)d;
    ((script *)b->impl)->applied++;
    return PMX_OK;
}
static void sc_destroy(pmx_backend *b) {
    free(b->impl);
    free(b);
}

static pmx_backend *script_create(void) {
    pmx_backend *b = (pmx_backend *)calloc(1, sizeof(*b));
    b->impl = calloc(1, sizeof(script));
    b->name = "script";
    b->caps.simulated = true;
    b->caps.host_names = true;
    b->start = sc_start;
    b->stop = sc_stop;
    b->is_active = sc_active;
    b->set_flow_cb = sc_flow_cb;
    b->set_decide_cb = sc_decide_cb;
    b->set_outcome_cb = sc_outcome_cb;
    b->apply_decision = sc_apply;
    b->destroy = sc_destroy;
    return b;
}

static pmx_flow make_flow(uint64_t id, const char *host, const char *ip) {
    pmx_flow f;
    memset(&f, 0, sizeof(f));
    f.flow_id = id;
    pmx_strlcpy(f.app_name, "app.exe", sizeof(f.app_name));
    pmx_strlcpy(f.dst_host, host, sizeof(f.dst_host));
    pmx_strlcpy(f.dst_ip, ip, sizeof(f.dst_ip));
    f.dst_port = 443;
    f.created_ms = pmx_now_ms();
    return f;
}

static void report(script *s, const pmx_flow *f) { s->flow(s->flow_user, f); }
static void result(script *s, uint64_t id, pmx_outcome o, const char *detail) {
    s->outcome(s->outcome_user, id, o, detail);
}

/* The row for a flow id, newest first. */
static bool row(pmx_engine *e, uint64_t id, pmx_conn_event *out) {
    static pmx_conn_event evs[512];
    size_t n = pmx_engine_recent_events(e, evs, 512);
    while (n-- > 0) {
        if (evs[n].flow_id == id) {
            *out = evs[n];
            return true;
        }
    }
    return false;
}

static pmx_outcome outcome_of(pmx_engine *e, uint64_t id) {
    pmx_conn_event ev = {0};
    return row(e, id, &ev) ? ev.outcome : PMX_OUTCOME__COUNT;
}

static pmx_engine *setup(script **s) {
    pmx_engine *e = pmx_engine_create();
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_profile_free(pf);
    pmx_profile_init(pf);
    pf->lockdown.mode = PMX_LOCKDOWN_OFF;
    pmx_backend *b = script_create();
    *s = (script *)b->impl;
    CHECK_EQ_INT(pmx_engine_set_backend(e, b), PMX_OK);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    pmx_engine_pump(e);
    return e;
}

static void test_fields(void) {
    script *s;
    pmx_engine *e = setup(&s);
    pmx_flow f = make_flow(1, "alpha.lab.test", "203.0.113.10");
    f.udp = true;
    report(s, &f);
    /* Pretend the next run is a real one. The firewall stays the stub. */
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    pmx_engine_backend(e)->caps.simulated = false;
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    CHECK_STR_EQ(pmx_lockdown_firewall_name(pmx_engine_lockdown(e)), "stub");
    f = make_flow(2, "203.0.113.10", "203.0.113.10");
    report(s, &f);
    pmx_engine_pump(e);
    pmx_conn_event a = {0}, b = {0};
    CHECK(row(e, 1, &a));
    CHECK(row(e, 2, &b));
    CHECK_STR_EQ(a.source, "script");
    CHECK(a.simulated && !b.simulated);
    CHECK(a.udp && !b.udp);
    CHECK_STR_EQ(a.host, "alpha.lab.test");
    CHECK_STR_EQ(a.host_ip, "203.0.113.10");
    CHECK_STR_EQ(b.host_ip, ""); /* `host` already is the address */
    CHECK_EQ_INT(a.outcome, PMX_OUTCOME_NONE);
    CHECK(a.seq != 0 && b.seq > a.seq);
    CHECK_EQ_INT(s->applied, 2);
    pmx_engine_destroy(e);
}

static int g_never, g_encrypted;
static void sink(void *user, pmx_log_level level, uint64_t ts_ms, const char *msg) {
    (void)user;
    (void)level;
    (void)ts_ms;
    g_never += strstr(msg, "will never match") != NULL;
    g_encrypted += strstr(msg, "encrypted DNS") != NULL;
}

/* A name rule is called dead only on a backend that has no names, and gets a
 * note about its limits on a real one that does. */
static void test_name_rule_notes(void) {
    script *s;
    pmx_engine *e = setup(&s);
    pmx_rule *r = pmx_profile_add_rule(pmx_engine_profile(e));
    pmx_strlcpy(r->host_pattern, "10.*;*.lab.test", sizeof(r->host_pattern));
    pmx_engine_stop(e);
    pmx_log_set_level(PMX_LOG_INFO);
    pmx_log_set_sink(sink, NULL);
    pmx_backend_caps *caps = &pmx_engine_backend(e)->caps;
    static const struct { bool names, simulated, enabled; int never, encrypted; } want[] = {
        {true, true, true, 0, 0},  {false, true, true, 1, 0},
        {true, false, true, 0, 1}, {false, false, false, 0, 0},
    };
    for (size_t i = 0; i < PMX_ARRAY_LEN(want); i++) {
        g_never = g_encrypted = 0;
        caps->host_names = want[i].names;
        caps->simulated = want[i].simulated;
        r->enabled = want[i].enabled;
        CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
        CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
        CHECK_EQ_INT(g_never, want[i].never);
        CHECK_EQ_INT(g_encrypted, want[i].encrypted);
    }
    pmx_log_set_sink(NULL, NULL);
    pmx_log_set_level(PMX_LOG_OFF);
    pmx_engine_destroy(e);
}

/* The rule changed after the connection was let through. The log has to show
 * the verdict that was enforced. */
static void test_log_shows_the_enforced_verdict(void) {
    script *s;
    pmx_engine *e = setup(&s);
    pmx_profile *pf = pmx_engine_profile(e);
    pmx_flow f = make_flow(1, "203.0.113.30", "203.0.113.30");
    pmx_decision d;
    s->decide(s->decide_user, &f, &d);
    CHECK_EQ_INT(d.verdict, PMX_VERDICT_DIRECT);
    pmx_flow_set_decision(&f, &d);
    report(s, &f);

    pf->default_rule.action = PMX_ACTION_BLOCK; /* edited before the pump */
    pmx_strlcpy(pf->default_rule.name, "Block all", sizeof(pf->default_rule.name));
    pmx_engine_pump(e);
    pmx_conn_event ev = {0};
    CHECK(row(e, 1, &ev));
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_DIRECT);
    CHECK_STR_EQ(ev.rule_name, "Default");
    CHECK_EQ_INT(s->applied, 0); /* already enforced, nothing to apply */
    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_direct, 1);
    CHECK_EQ_INT(st.flows_blocked, 0);

    /* The next connection gets the new rule. */
    f = make_flow(2, "203.0.113.30", "203.0.113.30");
    s->decide(s->decide_user, &f, &d);
    pmx_flow_set_decision(&f, &d);
    report(s, &f);
    pmx_engine_pump(e);
    CHECK(row(e, 2, &ev));
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_BLOCK);
    CHECK_STR_EQ(ev.rule_name, "Block all");
    pmx_engine_destroy(e);
}

static void test_outcome_order(void) {
    script *s;
    pmx_engine *e = setup(&s);
    pmx_flow f = make_flow(1, "a", "203.0.113.1");

    /* The result overtakes the flow, first by a queue, then by a whole pump. */
    result(s, 1, PMX_OUTCOME_TUNNELED, NULL);
    report(s, &f);
    pmx_engine_pump(e);
    CHECK_EQ_INT(outcome_of(e, 1), PMX_OUTCOME_TUNNELED);
    result(s, 2, PMX_OUTCOME_PENDING, NULL);
    result(s, 2, PMX_OUTCOME_FAILED, "proxy refused the connection");
    pmx_engine_pump(e);
    f = make_flow(2, "b", "203.0.113.2");
    report(s, &f);
    pmx_engine_pump(e);
    pmx_conn_event ev = {0};
    CHECK(row(e, 2, &ev));
    CHECK_EQ_INT(ev.outcome, PMX_OUTCOME_FAILED);
    CHECK_STR_EQ(ev.outcome_detail, "proxy refused the connection");

    /* The usual order, with a late PENDING from the slower thread. */
    f = make_flow(3, "c", "203.0.113.3");
    report(s, &f);
    result(s, 3, PMX_OUTCOME_PENDING, NULL);
    pmx_engine_pump(e);
    CHECK_EQ_INT(outcome_of(e, 3), PMX_OUTCOME_PENDING);
    result(s, 3, PMX_OUTCOME_TUNNELED, NULL);
    result(s, 3, PMX_OUTCOME_PENDING, NULL);
    result(s, 3, PMX_OUTCOME_TUNNELED, NULL); /* said twice, counted once */
    pmx_engine_pump(e);
    CHECK_EQ_INT(outcome_of(e, 3), PMX_OUTCOME_TUNNELED);

    /* A leak is never talked away afterwards. */
    f = make_flow(4, "d", "203.0.113.4");
    report(s, &f);
    result(s, 4, PMX_OUTCOME_LEAKED, "fail open");
    result(s, 4, PMX_OUTCOME_ALLOWED, "fine");
    result(s, 4, PMX_OUTCOME__COUNT, NULL);
    result(s, 4, PMX_OUTCOME_NONE, NULL);
    pmx_engine_pump(e);
    CHECK(row(e, 4, &ev));
    CHECK_EQ_INT(ev.outcome, PMX_OUTCOME_LEAKED);
    CHECK_STR_EQ(ev.outcome_detail, "fail open");

    /* Blocked by a rule is one thing, stopped by the kill switch another. */
    f = make_flow(5, "e", "203.0.113.5");
    report(s, &f);
    result(s, 5, PMX_OUTCOME_BLOCKED, NULL);
    for (uint64_t id = 6; id <= 7; id++) {
        f = make_flow(id, "f", "203.0.113.6");
        report(s, &f);
        result(s, id, PMX_OUTCOME_BLOCKED, PMX_DETAIL_KILL_SWITCH);
        result(s, id, PMX_OUTCOME_BLOCKED, PMX_DETAIL_KILL_SWITCH); /* again */
    }
    pmx_engine_pump(e);

    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_stopped, 2);
    CHECK_EQ_INT(st.flows_tunneled, 2);
    CHECK_EQ_INT(st.flows_failed, 1);
    CHECK_EQ_INT(st.flows_leaked, 1);
    pmx_engine_destroy(e);
}

static void test_row_left_the_ring(void) {
    script *s;
    pmx_engine *e = setup(&s);
    for (uint64_t id = 1; id <= 600; id++) {
        pmx_flow f = make_flow(id, "h", "203.0.113.1");
        report(s, &f);
    }
    pmx_engine_pump(e);
    pmx_conn_event ev = {0};
    CHECK(!row(e, 1, &ev));
    result(s, 1, PMX_OUTCOME_LEAKED, NULL);
    result(s, 600, PMX_OUTCOME_TUNNELED, NULL);
    pmx_engine_pump(e);
    CHECK_EQ_INT(outcome_of(e, 600), PMX_OUTCOME_TUNNELED);
    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_leaked, 1); /* no row left, still counted */
    pmx_engine_clear_events(e);
    result(s, 600, PMX_OUTCOME_FAILED, NULL);
    pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_failed, 1);
    CHECK(!row(e, 600, &ev));
    pmx_engine_destroy(e);
}

/* The same flow ids again, from a backend with the same name. */
static void test_ids_restart(void) {
    script *s;
    pmx_engine *e = setup(&s);
    pmx_flow f = make_flow(1, "first", "203.0.113.1");
    report(s, &f);
    result(s, 1, PMX_OUTCOME_PENDING, NULL);
    result(s, 9, PMX_OUTCOME_TUNNELED, NULL); /* never gets its flow */
    pmx_engine_pump(e);
    CHECK_EQ_INT(outcome_of(e, 1), PMX_OUTCOME_PENDING);
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    pmx_conn_event ev = {0};
    CHECK(row(e, 1, &ev)); /* a stopped relay is not still connecting */
    CHECK_EQ_INT(ev.outcome, PMX_OUTCOME_FAILED);
    CHECK(ev.outcome_detail[0] != '\0');
    uint64_t first_seq = ev.seq;

    pmx_backend *b = script_create();
    s = (script *)b->impl;
    CHECK_EQ_INT(pmx_engine_set_backend(e, b), PMX_OK);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    result(s, 1, PMX_OUTCOME_TUNNELED, NULL); /* before its flow, again */
    pmx_engine_pump(e);
    CHECK(row(e, 1, &ev));
    CHECK_STR_EQ(ev.host, "first");
    CHECK_EQ_INT(ev.outcome, PMX_OUTCOME_FAILED);
    f = make_flow(1, "second", "203.0.113.1");
    report(s, &f);
    f = make_flow(9, "ninth", "203.0.113.1");
    report(s, &f);
    pmx_engine_pump(e);
    CHECK(row(e, 1, &ev));
    CHECK_STR_EQ(ev.host, "second");
    CHECK_EQ_INT(ev.outcome, PMX_OUTCOME_TUNNELED);
    CHECK(ev.seq != first_seq);
    CHECK_EQ_INT(outcome_of(e, 9), PMX_OUTCOME_NONE);

    /* A restart of the same backend may number from 1 again too. */
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    result(s, 1, PMX_OUTCOME_LEAKED, NULL);
    pmx_engine_pump(e);
    CHECK_EQ_INT(outcome_of(e, 1), PMX_OUTCOME_TUNNELED);
    pmx_engine_destroy(e);
}

/* A result that is reported again counts once, with or without a row to show it. */
static void test_repeated_results_count_once(void) {
    script *s;
    pmx_engine *e = setup(&s);
    result(s, 7, PMX_OUTCOME_FAILED, "no row for this one");
    result(s, 7, PMX_OUTCOME_FAILED, NULL);
    pmx_engine_pump(e);
    result(s, 7, PMX_OUTCOME_FAILED, NULL);
    pmx_engine_pump(e);
    pmx_flow f = make_flow(8, "a", "203.0.113.1");
    report(s, &f);
    result(s, 8, PMX_OUTCOME_LEAKED, NULL);
    pmx_engine_pump(e);
    pmx_engine_clear_events(e); /* the row is gone, the count is not */
    result(s, 8, PMX_OUTCOME_LEAKED, NULL);
    pmx_engine_pump(e);
    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_failed, 1);
    CHECK_EQ_INT(st.flows_leaked, 1);
    /* The next run numbers its flows from 1 again: a new flow, a new count. */
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    CHECK_EQ_INT(pmx_engine_start(e), PMX_OK);
    result(s, 7, PMX_OUTCOME_FAILED, NULL);
    pmx_engine_pump(e);
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_failed, 2);
    pmx_engine_destroy(e);
}

/* A flow of the old backend is still queued when another takes its place. The new
 * one never saw it and must not be told what to do with it. */
static void test_decision_after_a_backend_switch(void) {
    script *s;
    pmx_engine *e = setup(&s);
    CHECK_EQ_INT(pmx_engine_stop(e), PMX_OK);
    pmx_flow f = make_flow(1, "old", "203.0.113.1");
    report(s, &f); /* undecided, and nobody pumps before the switch */
    pmx_backend *b = script_create();
    b->name = "script two";
    s = (script *)b->impl;
    CHECK_EQ_INT(pmx_engine_set_backend(e, b), PMX_OK);
    pmx_engine_pump(e);
    CHECK_EQ_INT(s->applied, 0);
    pmx_conn_event ev = {0};
    CHECK(row(e, 1, &ev));
    CHECK_STR_EQ(ev.source, "script");
    f = make_flow(1, "new", "203.0.113.1");
    report(s, &f);
    pmx_engine_pump(e);
    CHECK_EQ_INT(s->applied, 1);
    pmx_engine_destroy(e);
}

/* A page can make the browser look up a name of its own with the address of another
 * site. The name is on the row; the proxy has to be asked for the address, which is
 * what the program connected to. */
static void test_destination_is_the_address(void) {
    pmx_flow f = make_flow(1, "x.evil.example", "203.0.113.20");
    CHECK_STR_EQ(pmx_flow_destination(&f), "203.0.113.20");
    f = make_flow(1, "2001:db8::1", "2001:db8::1");
    CHECK_STR_EQ(pmx_flow_destination(&f), "2001:db8::1");
    f = make_flow(1, "x.evil.example", "");
    CHECK_STR_EQ(pmx_flow_destination(&f), ""); /* and never the name instead */
    CHECK_STR_EQ(pmx_flow_destination(NULL), "");
}

/* ---- several names for one address ------------------------------------------ */

static pmx_rule *add_name_rule(pmx_profile *pf, const char *host, pmx_action a) {
    pmx_rule *r = pmx_profile_add_rule(pf);
    pmx_strlcpy(r->name, host, sizeof(r->name));
    pmx_strlcpy(r->host_pattern, host, sizeof(r->host_pattern));
    r->action = a;
    return r;
}

/* Decide about 203.0.113.20 under these names, the last one first, the way a gating
 * backend does it, and return the row. */
static pmx_conn_event judge(pmx_engine *e, script *s, uint64_t id, const char *a,
                            const char *b, const char *c) {
    pmx_name_list names = {0};
    const char *const all[] = {a, b, c};
    for (size_t i = 0; i < 3 && all[i] != NULL; i++)
        pmx_strlcpy(names.name[names.count++], all[i], PMX_MAX_HOST);
    pmx_flow f = make_flow(id, a, "203.0.113.20");
    f.names = &names;
    pmx_decision d;
    s->decide(s->decide_user, &f, &d);
    pmx_flow_set_decision(&f, &d);
    CHECK(f.names == NULL);
    report(s, &f);
    pmx_engine_pump(e);
    pmx_conn_event ev = {0};
    CHECK(row(e, id, &ev));
    CHECK_STR_EQ(ev.host_ip, "203.0.113.20");
    return ev;
}

static void test_strictest_name_decides(void) {
    script *s;
    pmx_engine *e = setup(&s);
    pmx_profile *pf = pmx_engine_profile(e);
    add_name_rule(pf, "*.corp.test", PMX_ACTION_DIRECT);
    add_name_rule(pf, "ads.test", PMX_ACTION_BLOCK);
    add_name_rule(pf, "news.test", PMX_ACTION_PROXY);
    pmx_engine_pump(e);

    /* Whoever looked the address up last: the blocked name still blocks. */
    pmx_conn_event ev = judge(e, s, 1, "x.evil.test", "ads.test", NULL);
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_BLOCK);
    CHECK_STR_EQ(ev.host, "ads.test");
    CHECK_STR_EQ(ev.rule_name, "ads.test");
    ev = judge(e, s, 2, "ads.test", "x.evil.test", NULL);
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_BLOCK);
    /* Proxy beats direct, also direct by a rule that comes first. */
    ev = judge(e, s, 3, "a.corp.test", "x.evil.test", "news.test");
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_PROXY);
    CHECK_STR_EQ(ev.host, "news.test");
    ev = judge(e, s, 4, "news.test", "ads.test", "a.corp.test");
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_BLOCK);
    /* Equal answers: the name looked up last, with its rule. */
    ev = judge(e, s, 5, "x.evil.test", "a.corp.test", NULL);
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_DIRECT);
    CHECK_STR_EQ(ev.host, "x.evil.test");
    CHECK_STR_EQ(ev.rule_name, "Default");
    ev = judge(e, s, 6, "a.corp.test", "x.evil.test", NULL);
    CHECK_STR_EQ(ev.host, "a.corp.test");
    CHECK_STR_EQ(ev.rule_name, "*.corp.test");
    /* A stricter default is what a name without a rule gets. */
    pf->default_rule.action = PMX_ACTION_BLOCK;
    pmx_engine_pump(e);
    ev = judge(e, s, 7, "a.corp.test", "x.evil.test", NULL);
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_BLOCK);
    CHECK_STR_EQ(ev.host, "x.evil.test");
    ev = judge(e, s, 8, "a.corp.test", NULL, NULL);
    CHECK_EQ_INT(ev.verdict, PMX_VERDICT_DIRECT);
    pmx_engine_destroy(e);
}

/* More results than the queue holds: the counters stay right. */
static void test_flood(void) {
    script *s;
    pmx_engine *e = setup(&s);
    for (uint64_t i = 0; i < 20000; i++) {
        result(s, i + 1, PMX_OUTCOME_FAILED, "x");
    }
    pmx_engine_pump(e);
    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_failed, 20000);
    pmx_engine_destroy(e);
}

typedef struct racer {
    script *s;
    uint64_t base;
} racer;

static void race(void *arg) {
    racer *r = (racer *)arg;
    for (uint64_t i = 1; i <= 60; i++) {
        uint64_t id = r->base + i;
        pmx_flow f = make_flow(id, "h", "203.0.113.1");
        if (i % 2) {
            result(r->s, id, PMX_OUTCOME_TUNNELED, "early");
        }
        report(r->s, &f);
        if (i % 2 == 0) {
            result(r->s, id, PMX_OUTCOME_TUNNELED, "late");
        }
        if (i % 20 == 0) {
            pmx_sleep_ms(1);
        }
    }
}

static void test_threads(void) {
    script *s;
    pmx_engine *e = setup(&s);
    racer r[4];
    pmx_thread *t[4];
    for (int i = 0; i < 4; i++) {
        r[i].s = s;
        r[i].base = (uint64_t)i * 1000;
        CHECK_EQ_INT(pmx_thread_start(race, &r[i], &t[i]), PMX_OK);
    }
    for (int i = 0; i < 20; i++) {
        pmx_engine_pump(e);
        pmx_sleep_ms(1);
    }
    for (int i = 0; i < 4; i++) {
        pmx_thread_join(t[i]);
    }
    pmx_engine_pump(e);
    static pmx_conn_event evs[512];
    size_t n = pmx_engine_recent_events(e, evs, 512);
    CHECK_EQ_INT(n, 240);
    for (size_t i = 0; i < n; i++) {
        CHECK_EQ_INT(evs[i].outcome, PMX_OUTCOME_TUNNELED);
    }
    pmx_engine_status st;
    pmx_engine_get_status(e, &st);
    CHECK_EQ_INT(st.flows_tunneled, 240);
    pmx_engine_destroy(e);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_fields();
    test_name_rule_notes();
    test_log_shows_the_enforced_verdict();
    test_outcome_order();
    test_row_left_the_ring();
    test_ids_restart();
    test_repeated_results_count_once();
    test_decision_after_a_backend_switch();
    test_destination_is_the_address();
    test_strictest_name_decides();
    test_flood();
    test_threads();
    return pmx_test_report();
}
