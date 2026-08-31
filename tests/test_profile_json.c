#include "pmx_test.h"
#include "proximight/pmx_profile.h"
#include "proximight/pmx_log.h"

#include <string.h>

int main(void) {
    pmx_log_set_level(PMX_LOG_OFF);

    pmx_profile a;
    pmx_profile_seed_defaults(&a);

    /* The shipped profile must not rely on host NAMES: a real redirection
     * backend sees the connect after the app resolved the name, so it only
     * reports a numeric address and a name pattern would silently never fire. */
    for (size_t i = 0; i < a.rule_count; i++) {
        CHECK(!pmx_host_pattern_needs_names(a.rules[i].host_pattern));
    }

    /* Add a proxy with credentials to exercise auth round-tripping. */
    pmx_proxy *p = pmx_profile_add_proxy(&a);
    CHECK(p != NULL);
    pmx_strlcpy(p->label, "Auth SOCKS", sizeof(p->label));
    p->type = PMX_PROXY_SOCKS5;
    pmx_strlcpy(p->host, "proxy.example.net", sizeof(p->host));
    p->port = 1080;
    p->use_auth = true;
    pmx_strlcpy(p->username, "alice", sizeof(p->username));
    pmx_strlcpy(p->password, "s3cr3t", sizeof(p->password));

    size_t proxies = a.proxy_count, rules = a.rule_count, chains = a.chain_count;
    pmx_id auth_id = p->id;

    char *json = NULL;
    CHECK(pmx_profile_to_json(&a, &json) == PMX_OK);
    CHECK(json != NULL);

    pmx_profile b;
    pmx_profile_init(&b);
    CHECK(pmx_profile_from_json(&b, json) == PMX_OK);

    CHECK_EQ_INT(b.proxy_count, proxies);
    CHECK_EQ_INT(b.rule_count, rules);
    CHECK_EQ_INT(b.chain_count, chains);
    CHECK_STR_EQ(b.label, a.label);

    const pmx_proxy *bp = pmx_profile_find_proxy_c(&b, auth_id);
    CHECK(bp != NULL);
    if (bp != NULL) {
        CHECK_STR_EQ(bp->host, "proxy.example.net");
        CHECK_EQ_INT(bp->type, PMX_PROXY_SOCKS5);
        CHECK(bp->use_auth == true);
        CHECK_STR_EQ(bp->username, "alice");
        CHECK_STR_EQ(bp->password, "s3cr3t");
    }

    /* next_id must exceed every stored id. */
    CHECK(b.next_id > auth_id);

    /* Rejecting non-profile JSON. */
    pmx_profile c;
    pmx_profile_init(&c);
    CHECK(pmx_profile_from_json(&c, "{\"hello\":true}") == PMX_ERR_PARSE);

    /* ---- autostart round-trips, and is off for old files ---------------- */
    {
        CHECK(a.settings.autostart == false); /* seeded default */
        a.settings.autostart = true;
        char *j2 = NULL;
        CHECK(pmx_profile_to_json(&a, &j2) == PMX_OK);
        pmx_profile d;
        pmx_profile_init(&d);
        CHECK(pmx_profile_from_json(&d, j2) == PMX_OK);
        CHECK(d.settings.autostart == true);
        pmx_profile_string_free(j2);
        pmx_profile_free(&d);
        /* A pre-QoL file has no "autostart" key: it must stay off, an engine
         * that starts itself unasked is not a convenience. `b` above can't
         * prove that — its JSON was written by to_json and carries an explicit
         * false — so parse a blob genuinely missing the key. */
        pmx_profile e2;
        pmx_profile_init(&e2);
        CHECK(pmx_profile_from_json(
                  &e2, "{\"format\":\"pmxprofile\",\"version\":1,"
                       "\"settings\":{\"demo_traffic\":true}}") == PMX_OK);
        CHECK(e2.settings.autostart == false);
        pmx_profile_free(&e2);
        a.settings.autostart = false;
    }

    /* ---- duplication ----------------------------------------------------- */
    {
        /* Proxy: deep copy, fresh id, "(copy)" label, credentials included. */
        size_t before = a.proxy_count;
        pmx_proxy *dp = pmx_profile_duplicate_proxy(&a, auth_id);
        CHECK(dp != NULL);
        CHECK_EQ_INT(a.proxy_count, before + 1);
        if (dp != NULL) {
            CHECK(dp->id != auth_id);
            CHECK(dp->id != PMX_ID_NONE);
            CHECK_STR_EQ(dp->label, "Auth SOCKS (copy)");
            CHECK_STR_EQ(dp->host, "proxy.example.net");
            CHECK_STR_EQ(dp->password, "s3cr3t");
            CHECK(pmx_profile_find_proxy(&a, dp->id) == dp);
        }

        /* Rule: lands directly after the original, same criteria and target —
         * and the rule that used to sit there is SHIFTED, not overwritten. */
        pmx_rule *r0 = &a.rules[0];
        pmx_id r0_id = r0->id;
        pmx_id r1_id = a.rule_count > 1 ? a.rules[1].id : PMX_ID_NONE;
        pmx_strlcpy(r0->app_pattern, "chrome.exe;msedge.exe",
                    sizeof(r0->app_pattern));
        size_t rbefore = a.rule_count;
        pmx_rule *dr = pmx_profile_duplicate_rule(&a, r0_id);
        CHECK(dr != NULL);
        CHECK_EQ_INT(a.rule_count, rbefore + 1);
        if (dr != NULL) {
            CHECK(dr == &a.rules[1]);
            CHECK(a.rules[0].id == r0_id);
            CHECK(dr->id != r0_id);
            CHECK_STR_EQ(dr->app_pattern, "chrome.exe;msedge.exe");
            CHECK_EQ_INT(dr->action, a.rules[0].action);
            CHECK_EQ_INT((long)dr->target_id, (long)a.rules[0].target_id);
            CHECK(strstr(dr->name, " (copy)") != NULL);
            if (r1_id != PMX_ID_NONE) {
                CHECK((long)a.rules[2].id == (long)r1_id);
            }
        }

        /* Chain: hops come along. */
        pmx_chain *ch = pmx_profile_add_chain(&a);
        CHECK(ch != NULL);
        pmx_strlcpy(ch->label, "Two hops", sizeof(ch->label));
        pmx_chain_add_hop(ch, auth_id);
        pmx_chain_add_hop(ch, dp ? dp->id : auth_id);
        pmx_id ch_id = ch->id;
        pmx_chain *dc = pmx_profile_duplicate_chain(&a, ch_id);
        CHECK(dc != NULL);
        if (dc != NULL) {
            CHECK(dc->id != ch_id);
            CHECK_STR_EQ(dc->label, "Two hops (copy)");
            CHECK_EQ_INT(dc->hop_count, 2);
            CHECK_EQ_INT((long)dc->hops[0], (long)auth_id);
        }

        /* An empty label still yields a visible name. */
        pmx_proxy *anon = pmx_profile_add_proxy(&a);
        CHECK(anon != NULL);
        if (anon != NULL) {
            anon->label[0] = '\0';
            pmx_proxy *danon = pmx_profile_duplicate_proxy(&a, anon->id);
            CHECK(danon != NULL);
            if (danon != NULL) {
                CHECK_STR_EQ(danon->label, "(copy)");
            }
        }

        /* Unknown ids fail cleanly. */
        CHECK(pmx_profile_duplicate_proxy(&a, 999999) == NULL);
        CHECK(pmx_profile_duplicate_rule(&a, 999999) == NULL);
        CHECK(pmx_profile_duplicate_chain(&a, 999999) == NULL);

        /* Duplicated ids survive a save/load round-trip without colliding. */
        char *j3 = NULL;
        CHECK(pmx_profile_to_json(&a, &j3) == PMX_OK);
        pmx_profile e;
        pmx_profile_init(&e);
        CHECK(pmx_profile_from_json(&e, j3) == PMX_OK);
        CHECK_EQ_INT(e.proxy_count, a.proxy_count);
        CHECK_EQ_INT(e.rule_count, a.rule_count);
        CHECK_EQ_INT(e.chain_count, a.chain_count);
        for (size_t i = 0; i < e.proxy_count; i++) {
            for (size_t j = i + 1; j < e.proxy_count; j++) {
                CHECK(e.proxies[i].id != e.proxies[j].id);
            }
            CHECK(e.next_id > e.proxies[i].id);
        }
        for (size_t i = 0; i < e.rule_count; i++) {
            for (size_t j = i + 1; j < e.rule_count; j++) {
                CHECK(e.rules[i].id != e.rules[j].id);
            }
            CHECK(e.next_id > e.rules[i].id);
        }
        for (size_t i = 0; i < e.chain_count; i++) {
            for (size_t j = i + 1; j < e.chain_count; j++) {
                CHECK(e.chains[i].id != e.chains[j].id);
            }
            CHECK(e.next_id > e.chains[i].id);
        }
        pmx_profile_string_free(j3);
        pmx_profile_free(&e);
    }

    pmx_profile_string_free(json);
    pmx_profile_free(&a);
    pmx_profile_free(&b);
    pmx_profile_free(&c);
    return pmx_test_report();
}
