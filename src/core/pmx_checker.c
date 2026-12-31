#include "proximight/pmx_checker.h"
#include "proximight/pmx_netpath.h"
#include "proximight/pmx_net.h"
#include "proximight/pmx_protect.h"
#include "proximight/pmx_thread.h"

#include <string.h>
#include <stdlib.h>
#include <stdio.h>

void pmx_check_opts_defaults(pmx_check_opts *opts) {
    if (opts == NULL) {
        return;
    }
    memset(opts, 0, sizeof(*opts));
    pmx_strlcpy(opts->probe_host, "example.com", sizeof(opts->probe_host));
    opts->probe_port = 443;
    opts->timeout_ms = 5000;
    opts->measure_egress_ip = false;
    pmx_strlcpy(opts->egress_service, "api.ipify.org", sizeof(opts->egress_service));
    pmx_strlcpy(opts->egress_path, "/", sizeof(opts->egress_path));
    opts->measure_ping = true;
}

/* One connection through the proxy, everything within `dl`. */
static pmx_status open_through(const pmx_proxy *p, const char *host, pmx_port port,
                               const pmx_deadline *dl, bool *reachable, pmx_stream **out) {
    pmx_socket sock = PMX_INVALID_SOCKET;
    pmx_status st = pmx_tcp_dial(p->host, p->port, dl, &sock);
    *reachable = st == PMX_OK;
    if (st != PMX_OK) {
        return st;
    }
    pmx_stream *s = pmx_stream_from_socket(sock);
    if (s == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    st = pmx_proxy_handshake(&s, p, host, port, dl);
    if (st != PMX_OK) {
        pmx_stream_close(s, true);
        return st;
    }
    *out = s;
    return PMX_OK;
}

/* The answer comes from a third party through somebody else's proxy, and it ends
 * up on screen: take the first line that is an IP address and nothing else. */
static void find_ip(const char *resp, char *ip_out, size_t ip_cap) {
    const char *at = strstr(resp, "\r\n\r\n");
    if (at == NULL || strncmp(resp, "HTTP/1.", 7) != 0 || strncmp(resp + 8, " 200", 4) != 0) {
        return;
    }
    for (at += 4; *at != '\0';) {
        size_t n = strcspn(at, "\r\n");
        char line[PMX_MAX_IP];
        uint8_t ip[16];
        if (n > 0 && n < sizeof(line)) {
            memcpy(line, at, n);
            line[n] = '\0';
            if (pmx_ip_parse(line, ip) != 0) {
                pmx_strlcpy(ip_out, line, ip_cap);
                return;
            }
        }
        at += n + (at[n] != '\0');
    }
}

/* Optional: fetch our egress IP by tunneling an HTTP GET through the proxy. */
static void measure_egress(const pmx_proxy *p, const pmx_check_opts *opts,
                           const pmx_waker *cancel, char *ip_out, size_t ip_cap) {
    if (opts->egress_service[0] == '\0') {
        return;
    }
    pmx_deadline dl = pmx_deadline_in(opts->timeout_ms, cancel);
    pmx_stream *s = NULL;
    bool reachable = false;
    if (open_through(p, opts->egress_service, 80, &dl, &reachable, &s) != PMX_OK) {
        return;
    }
    char req[512];
    int n = snprintf(req, sizeof(req),
                     "GET %s HTTP/1.1\r\nHost: %s\r\n"
                     "User-Agent: ProxiMight/checker\r\nConnection: close\r\n\r\n",
                     opts->egress_path[0] ? opts->egress_path : "/",
                     opts->egress_service);
    if (n > 0 && (size_t)n < sizeof(req) &&
        pmx_stream_write_all(s, req, (size_t)n, &dl) == PMX_OK) {
        char resp[2048];
        size_t total = 0, got = 0;
        while (total < sizeof(resp) - 1 && ip_out[0] == '\0' &&
               pmx_stream_read_some(s, resp + total, sizeof(resp) - 1 - total, &got, &dl) ==
                   PMX_OK) {
            total += got;
            resp[total] = '\0';
            /* Not before the line is complete, or 1.2.3.45 could read 1.2.3.4. */
            if (resp[total - 1] == '\n') {
                find_ip(resp, ip_out, ip_cap);
            }
        }
        resp[total] = '\0';
        if (ip_out[0] == '\0') {
            find_ip(resp, ip_out, ip_cap);
        }
    }
    pmx_stream_close(s, true);
}

bool pmx_check_usable(pmx_status status, bool reached_before) {
    const bool answers = status == PMX_ERR_TARGET || status == PMX_ERR_PROXY_FORBIDS;
    return status == PMX_OK || (answers && !reached_before);
}

pmx_status pmx_check_proxy(const pmx_proxy *p, const pmx_check_opts *opts,
                           pmx_check_result *out) {
    return pmx_check_proxy_until(p, opts, NULL, out);
}

pmx_status pmx_check_proxy_until(const pmx_proxy *p, const pmx_check_opts *opts,
                                 const pmx_waker *cancel, pmx_check_result *out) {
    if (p == NULL || opts == NULL || out == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->proxy_id = p->id;
    out->hop_index = -1;
    out->latency_ms = -1;
    out->ping_ms = -1;

    pmx_net_init();

    /* ICMP round-trip to the proxy host. This is the raw network latency to the
     * box, separate from the TCP+handshake time measured below; comparing the
     * two tells you whether slowness is the network or the proxy itself. */
    if (opts->measure_ping) {
        pmx_ping_result pr;
        int ping_timeout = opts->timeout_ms > 1500 ? 1500 : opts->timeout_ms;
        if (pmx_ping_until(p->host, 0, ping_timeout, cancel, &pr) == PMX_OK && pr.reachable) {
            out->ping_ms = pr.rtt_ms;
        }
    }

    uint64_t start = pmx_now_ms();
    pmx_deadline dl = pmx_deadline_in(opts->timeout_ms, cancel);
    pmx_stream *s = NULL;
    pmx_status st = open_through(p, opts->probe_host, opts->probe_port, &dl, &out->reachable, &s);
    pmx_stream_close(s, true); /* nothing was asked of the probe target */

    out->status = st;
    out->handshake_ok = (st == PMX_OK);
    if (out->reachable) {
        out->latency_ms = (int)(pmx_now_ms() - start);
    }
    if (st == PMX_OK) {
        snprintf(out->message, sizeof(out->message), "OK via %s, %d ms",
                 pmx_proxy_type_str(p->type), out->latency_ms);
        if (opts->measure_egress_ip) {
            measure_egress(p, opts, cancel, out->egress_ip, sizeof(out->egress_ip));
        }
    } else {
        snprintf(out->message, sizeof(out->message), "%s %s",
                 out->reachable ? "reachable, but" : "unreachable:", pmx_status_str(st));
    }
    out->checked_at_ms = pmx_now_ms();
    pmx_net_shutdown();
    return st;
}

/* ------------------------------------------------------------ async checker */

/* Carries its own result, so a finished check can never be lost to a failed
 * allocation: whoever submitted it would wait for the answer forever. */
typedef struct check_job {
    pmx_proxy proxy;
    int hop_index;
    pmx_check_result result;
    struct check_job *next;
} check_job;

typedef struct job_list {
    check_job *head, *tail;
} job_list;

struct pmx_checker {
    pmx_check_opts opts;
    pmx_mutex *mutex;
    pmx_cond *cond;
    pmx_waker *cancel; /* ends the check in progress */
    pmx_thread *worker;
    bool running;

    job_list queued, finished;
    size_t pending;
};

static void job_push(job_list *l, check_job *j) {
    j->next = NULL;
    if (l->tail != NULL) {
        l->tail->next = j;
    } else {
        l->head = j;
    }
    l->tail = j;
}

static check_job *job_pop(job_list *l) {
    check_job *j = l->head;
    if (j != NULL) {
        l->head = j->next;
        l->tail = l->head != NULL ? l->tail : NULL;
    }
    return j;
}

/* Jobs hold credentials. */
static void job_free(check_job *j) {
    pmx_protect_wipe(j, sizeof(*j));
    free(j);
}

static void checker_free(pmx_checker *chk) {
    check_job *j;
    while ((j = job_pop(&chk->queued)) != NULL || (j = job_pop(&chk->finished)) != NULL) {
        job_free(j);
    }
    pmx_mutex_destroy(chk->mutex);
    pmx_cond_destroy(chk->cond);
    pmx_waker_destroy(chk->cancel);
    free(chk);
}

static void checker_worker(void *arg) {
    pmx_checker *chk = (pmx_checker *)arg;
    for (;;) {
        pmx_mutex_lock(chk->mutex);
        while (chk->running && chk->queued.head == NULL) {
            pmx_cond_wait(chk->cond, chk->mutex);
        }
        /* Shutting down: ABANDON whatever is still queued rather than draining
         * it. The exit test used to be (!running && job_head == NULL), so
         * clearing `running` only stopped the worker waiting for MORE work — it
         * still ran the entire backlog first, while pmx_checker_destroy blocked
         * on the join. Queue eight checks against blackholed hosts, then close
         * the window, and the GUI thread froze for the whole backlog (~6.5 s
         * each) with no cancel. destroy() frees the abandoned jobs. */
        if (!chk->running) {
            pmx_mutex_unlock(chk->mutex);
            break;
        }
        check_job *job = job_pop(&chk->queued);
        pmx_check_opts opts = chk->opts;
        pmx_mutex_unlock(chk->mutex);

        if (job == NULL) {
            continue;
        }
        pmx_check_proxy_until(&job->proxy, &opts, chk->cancel, &job->result);
        job->result.hop_index = job->hop_index;
        pmx_protect_wipe(&job->proxy, sizeof(job->proxy));

        pmx_mutex_lock(chk->mutex);
        job_push(&chk->finished, job);
        if (chk->pending > 0) {
            chk->pending--;
        }
        pmx_mutex_unlock(chk->mutex);
    }
}

pmx_checker *pmx_checker_create(const pmx_check_opts *opts) {
    pmx_checker *chk = (pmx_checker *)calloc(1, sizeof(*chk));
    if (chk == NULL) {
        return NULL;
    }
    if (opts != NULL) {
        chk->opts = *opts;
    } else {
        pmx_check_opts_defaults(&chk->opts);
    }
    chk->mutex = pmx_mutex_create();
    chk->cond = pmx_cond_create();
    chk->cancel = pmx_waker_create();
    chk->running = true;
    if (chk->mutex == NULL || chk->cond == NULL || chk->cancel == NULL ||
        pmx_thread_start(checker_worker, chk, &chk->worker) != PMX_OK) {
        checker_free(chk);
        return NULL;
    }
    return chk;
}

void pmx_checker_destroy(pmx_checker *chk) {
    if (chk == NULL) {
        return;
    }
    pmx_mutex_lock(chk->mutex);
    chk->running = false;
    pmx_cond_broadcast(chk->cond);
    pmx_mutex_unlock(chk->mutex);
    pmx_waker_wake(chk->cancel);
    pmx_thread_join(chk->worker);
    checker_free(chk);
}

void pmx_checker_set_opts(pmx_checker *chk, const pmx_check_opts *opts) {
    if (chk == NULL || opts == NULL) {
        return;
    }
    pmx_mutex_lock(chk->mutex);
    chk->opts = *opts;
    pmx_mutex_unlock(chk->mutex);
}

static pmx_status enqueue_job(pmx_checker *chk, const pmx_proxy *p, int hop) {
    check_job *job = (check_job *)calloc(1, sizeof(*job));
    if (job == NULL) {
        return PMX_ERR_NO_MEMORY;
    }
    job->proxy = *p;
    job->hop_index = hop;
    pmx_mutex_lock(chk->mutex);
    job_push(&chk->queued, job);
    chk->pending++;
    pmx_cond_signal(chk->cond);
    pmx_mutex_unlock(chk->mutex);
    return PMX_OK;
}

pmx_status pmx_checker_submit(pmx_checker *chk, const pmx_proxy *p) {
    if (chk == NULL || p == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    return enqueue_job(chk, p, -1);
}

pmx_status pmx_checker_submit_chain(pmx_checker *chk, const pmx_chain *c,
                                    const pmx_proxy *proxies, size_t count) {
    if (chk == NULL || c == NULL || proxies == NULL) {
        return PMX_ERR_INVALID_ARG;
    }
    for (size_t h = 0; h < c->hop_count; h++) {
        const pmx_proxy *found = NULL;
        for (size_t i = 0; i < count; i++) {
            if (proxies[i].id == c->hops[h]) {
                found = &proxies[i];
                break;
            }
        }
        if (found != NULL) {
            enqueue_job(chk, found, (int)h);
        }
    }
    return PMX_OK;
}

bool pmx_checker_poll(pmx_checker *chk, pmx_check_result *out) {
    if (chk == NULL || out == NULL) {
        return false;
    }
    pmx_mutex_lock(chk->mutex);
    check_job *j = job_pop(&chk->finished);
    pmx_mutex_unlock(chk->mutex);
    if (j == NULL) {
        return false;
    }
    *out = j->result;
    job_free(j);
    return true;
}

size_t pmx_checker_pending(pmx_checker *chk) {
    if (chk == NULL) {
        return 0;
    }
    pmx_mutex_lock(chk->mutex);
    size_t p = chk->pending;
    pmx_mutex_unlock(chk->mutex);
    return p;
}
