/* test_history.c: undo, redo, the saved mark, and what a dropped copy leaves. */
#include "pmx_test.h"
#include "proximight/pmx_history.h"
#include "proximight/pmx_log.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SECRET "hunter2-test-only"

static bool holds(const void *mem, size_t len, const char *needle) {
    size_t n = strlen(needle);
    const char *p = (const char *)mem;
    for (size_t i = 0; i + n <= len; i++) {
        if (memcmp(p + i, needle, n) == 0) {
            return true;
        }
    }
    return false;
}

/* One of everything, every text field in use. */
static void fill(pmx_profile *pf) {
    pmx_profile_init(pf);
    pmx_strlcpy(pf->label, "Everything", sizeof(pf->label));
    pmx_proxy *p = pmx_profile_add_proxy(pf);
    pmx_strlcpy(p->label, "P", sizeof(p->label));
    pmx_strlcpy(p->host, "proxy.example", sizeof(p->host));
    pmx_strlcpy(p->username, "user", sizeof(p->username));
    pmx_strlcpy(p->password, SECRET, sizeof(p->password));
    pmx_id pid = p->id;
    pmx_rule *r = pmx_profile_add_rule(pf);
    pmx_strlcpy(r->app_pattern, "a.exe", sizeof(r->app_pattern));
    pmx_strlcpy(r->host_pattern, "*.example", sizeof(r->host_pattern));
    pmx_strlcpy(r->port_spec, "443", sizeof(r->port_spec));
    pmx_chain *c = pmx_profile_add_chain(pf);
    pmx_strlcpy(c->label, "C", sizeof(c->label));
    pmx_chain_add_hop(c, pid);
    pmx_chain_add_hop(c, pid);
    pmx_vpn *v = pmx_profile_add_vpn(pf);
    pmx_strlcpy(v->label, "V", sizeof(v->label));
    pmx_strlcpy(v->config_path, "C:\\v.conf", sizeof(v->config_path));
    pmx_strlcpy(v->dns, "10.0.0.1", sizeof(v->dns));
    pmx_strlcpy(v->address, "10.0.0.2", sizeof(v->address));
    pmx_strlcpy(v->allowed_ips, "0.0.0.0/0", sizeof(v->allowed_ips));
    pmx_strlcpy(v->peer_public_key, "key", sizeof(v->peer_public_key));
    pmx_strlcpy(v->cipher, "c", sizeof(v->cipher));
    pmx_strlcpy(v->auth_digest, "a", sizeof(v->auth_digest));
    pmx_strlcpy(v->dev, "tun", sizeof(v->dev));
    pmx_strlcpy(v->endpoints[0].host, "vpn.example", sizeof(v->endpoints[0].host));
    v->endpoints[0].port = 51820;
    v->endpoint_count = 1;
    pmx_strlcpy(pf->settings.wireguard_path, "w", sizeof(pf->settings.wireguard_path));
    pmx_strlcpy(pf->settings.openvpn_path, "o", sizeof(pf->settings.openvpn_path));
}

/* Flip the low bit of every byte of a struct. Whatever equality does not notice
 * must not change what gets saved either: padding, or text past its end. */
static void flip_bytes(const pmx_profile *a, pmx_profile *b, void *at, size_t size,
                       const char *json, const char *what) {
    unsigned char *p = (unsigned char *)at;
    size_t noticed = 0, missed = 0;
    for (size_t i = 0; i < size; i++) {
        p[i] ^= 1u;
        if (!pmx_profile_equal(a, b)) {
            noticed++;
        } else {
            char *j = NULL;
            if (pmx_profile_to_json(b, &j) != PMX_OK || strcmp(j, json) != 0) {
                missed++;
            }
            pmx_profile_string_free(j);
        }
        p[i] ^= 1u;
    }
    if (missed > 0) {
        fprintf(stderr, "  %s: %zu byte(s) change the file but not equality\n",
                what, missed);
    }
    CHECK_EQ_INT(missed, 0);
    CHECK(noticed > 0);
}

static void test_equality_is_complete(void) {
    pmx_profile a, b;
    fill(&a);
    pmx_profile_init(&b);
    CHECK_EQ_INT(pmx_profile_copy(&b, &a), PMX_OK);
    CHECK(pmx_profile_equal(&a, &b));
    char *json = NULL;
    CHECK_EQ_INT(pmx_profile_to_json(&a, &json), PMX_OK);
    flip_bytes(&a, &b, &b.proxies[0], sizeof(b.proxies[0]), json, "proxy");
    flip_bytes(&a, &b, &b.rules[0], sizeof(b.rules[0]), json, "rule");
    flip_bytes(&a, &b, &b.chains[0], sizeof(b.chains[0]), json, "chain");
    flip_bytes(&a, &b, &b.vpns[0], sizeof(b.vpns[0]), json, "vpn");
    flip_bytes(&a, &b, &b.default_rule, sizeof(b.default_rule), json, "default");
    flip_bytes(&a, &b, &b.lockdown, sizeof(b.lockdown), json, "lockdown");
    flip_bytes(&a, &b, &b.settings, sizeof(b.settings), json, "settings");
    flip_bytes(&a, &b, b.label, sizeof(b.label), json, "label");
    CHECK(pmx_profile_equal(&a, &b));

    /* Leftovers in a text field, the path and the id counter are not edits. */
    memcpy(b.rules[0].name + strlen(b.rules[0].name) + 1, "old", 4);
    pmx_strlcpy(b.path, "elsewhere", sizeof(b.path));
    b.next_id += 5;
    CHECK(pmx_profile_equal(&a, &b));
    CHECK(!pmx_profile_equal(&a, NULL));
    pmx_profile_string_free(json);
    pmx_profile_free(&a);
    pmx_profile_free(&b);
}

static void test_undo_redo(void) {
    pmx_profile live;
    pmx_profile_init(&live);
    pmx_history *h = pmx_history_create(&live, 0);
    CHECK(h != NULL);
    CHECK(!pmx_history_can_undo(h));
    CHECK(!pmx_history_can_redo(h));
    CHECK_STR_EQ(pmx_history_undo_label(h), "");
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_ERR_STATE);
    CHECK_EQ_INT(pmx_history_redo(h, &live), PMX_ERR_STATE);

    pmx_id a = pmx_profile_add_rule(&live)->id;
    CHECK_EQ_INT(pmx_history_record(h, &live, "Add rule"), PMX_OK);
    pmx_id b = pmx_profile_add_rule(&live)->id;
    CHECK_EQ_INT(pmx_history_record(h, &live, "Add another"), PMX_OK);
    CHECK_EQ_INT(pmx_history_record(h, &live, "Nothing"), PMX_OK); /* no-op */
    CHECK_STR_EQ(pmx_history_undo_label(h), "Add another");

    pmx_profile_remove_rule(&live, a);
    CHECK_EQ_INT(pmx_history_record(h, &live, "Delete rule"), PMX_OK);
    CHECK(pmx_profile_find_rule(&live, a) == NULL);
    pmx_strlcpy(live.path, "C:\\saved-as.pmxprofile", sizeof(live.path));

    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK(pmx_profile_find_rule(&live, a) == &live.rules[0]); /* same id, same place */
    CHECK(pmx_profile_find_rule(&live, b) == &live.rules[1]);
    CHECK_STR_EQ(live.path, "C:\\saved-as.pmxprofile");
    CHECK_STR_EQ(pmx_history_redo_label(h), "Delete rule");
    CHECK_STR_EQ(pmx_history_undo_label(h), "Add another");
    CHECK_EQ_INT(pmx_history_redo(h, &live), PMX_OK);
    CHECK_EQ_INT(live.rule_count, 1);
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK_EQ_INT(live.rule_count, 0);
    CHECK(!pmx_history_can_undo(h));

    /* An id that was given out is never given out again. */
    pmx_id c = pmx_profile_add_rule(&live)->id;
    CHECK(c != a && c != b);
    CHECK_EQ_INT(pmx_history_record(h, &live, "Add rule"), PMX_OK);
    CHECK(!pmx_history_can_redo(h)); /* a new edit ends the redo line */

    /* An edit nobody recorded is the first thing undo takes back. */
    pmx_strlcpy(live.rules[0].name, "typed", sizeof(live.rules[0].name));
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK_EQ_INT(live.rule_count, 1);
    CHECK_STR_EQ(live.rules[0].name, "New rule");
    CHECK_EQ_INT(pmx_history_redo(h, &live), PMX_OK);
    CHECK_STR_EQ(live.rules[0].name, "typed");

    pmx_history_reset(h, &live);
    CHECK(!pmx_history_can_undo(h));
    CHECK(!pmx_history_is_dirty(h, &live));
    pmx_history_destroy(h);
    pmx_profile_free(&live);
}

static void test_bounded(void) {
    pmx_profile live;
    pmx_profile_init(&live);
    pmx_history *h = pmx_history_create(&live, 4);
    for (int i = 0; i < 20; i++) {
        live.settings.demo_interval_ms = 1000 + i;
        CHECK_EQ_INT(pmx_history_record(h, &live, "Interval"), PMX_OK);
    }
    int undone = 0;
    while (pmx_history_undo(h, &live) == PMX_OK) {
        undone++;
    }
    CHECK_EQ_INT(undone, 3);
    CHECK_EQ_INT(live.settings.demo_interval_ms, 1016);
    pmx_history_destroy(h);
    pmx_profile_free(&live);
}

static void test_dirty(void) {
    pmx_profile live;
    pmx_profile_init(&live);
    pmx_history *h = pmx_history_create(&live, 0);
    CHECK(!pmx_history_is_dirty(h, &live));
    live.default_rule.action = PMX_ACTION_BLOCK;
    CHECK(pmx_history_is_dirty(h, &live)); /* before it is even recorded */
    pmx_history_record(h, &live, "Default");
    CHECK(pmx_history_is_dirty(h, &live));
    pmx_history_mark_saved(h);
    CHECK(!pmx_history_is_dirty(h, &live));
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK(pmx_history_is_dirty(h, &live)); /* the file still has the edit */
    CHECK_EQ_INT(pmx_history_redo(h, &live), PMX_OK);
    CHECK(!pmx_history_is_dirty(h, &live));
    pmx_history_destroy(h);
    pmx_profile_free(&live);

    pmx_history_destroy(NULL);
    CHECK(pmx_history_create(NULL, 4) == NULL);
    CHECK(!pmx_history_is_dirty(NULL, NULL));
    CHECK_EQ_INT(pmx_history_undo(NULL, NULL), PMX_ERR_INVALID_ARG);
}

/* Undo copies into reused arrays, so a shorter list must not leave the password
 * of a removed proxy behind it. */
static void test_no_credentials_past_the_end(void) {
    pmx_profile live;
    pmx_profile_init(&live);
    pmx_history *h = pmx_history_create(&live, 0);
    pmx_proxy *p = pmx_profile_add_proxy(&live);
    pmx_strlcpy(p->password, SECRET, sizeof(p->password));
    pmx_id id = p->id;
    size_t bytes = live.proxy_cap * sizeof(*live.proxies);
    CHECK(holds(live.proxies, bytes, SECRET));
    CHECK_EQ_INT(pmx_history_record(h, &live, "Add proxy"), PMX_OK);
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK_EQ_INT(live.proxy_count, 0);
    CHECK(!holds(live.proxies, bytes, SECRET));

    CHECK_EQ_INT(pmx_history_redo(h, &live), PMX_OK);
    CHECK(holds(live.proxies, bytes, SECRET));
    CHECK_EQ_INT(pmx_profile_remove_proxy(&live, id), PMX_OK);
    CHECK(!holds(live.proxies, bytes, SECRET));
    CHECK_EQ_INT(pmx_history_undo(h, &live), PMX_OK);
    CHECK(holds(live.proxies, bytes, SECRET));
    pmx_profile_clear(&live);
    CHECK(!holds(live.proxies, bytes, SECRET));

    /* Growth keeps every entry. */
    for (int i = 0; i < 40; i++) {
        p = pmx_profile_add_proxy(&live);
        snprintf(p->password, sizeof(p->password), "%s-%d", SECRET, i);
    }
    CHECK_STR_EQ(live.proxies[0].password, SECRET "-0");
    CHECK_STR_EQ(live.proxies[39].password, SECRET "-39");
    pmx_history_destroy(h);
    pmx_profile_free(&live);
}

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);
    test_equality_is_complete();
    test_undo_redo();
    test_bounded();
    test_dirty();
    test_no_credentials_past_the_end();
    return pmx_test_report();
}
