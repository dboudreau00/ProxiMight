/*
 * pmx_export.h — turn the connections log into a CSV people can actually use
 * (spreadsheets, grep, diffing two capture sessions).
 *
 * pmx_conn_event.ts_ms comes from pmx_now_ms(), which is MONOTONIC — it has no
 * epoch. To print real timestamps the caller passes one (mono, wall) pair
 * sampled together "now"; each event's wall time is then now_wall minus the
 * event's monotonic age. Keeping the clock inputs explicit also makes the
 * formatting deterministic under test.
 */
#ifndef PROXIMIGHT_PMX_EXPORT_H
#define PROXIMIGHT_PMX_EXPORT_H

#include "proximight/pmx_engine.h"

PMX_BEGIN_DECLS

/* Render `n` events as CSV: a header row, then one row per event in the given
 * order. Columns: time_utc,app,target_host,target_port,verdict,via,rule,
 * protocol,target_ip,source,outcome,detail. New columns only ever go at the end.
 * target_ip is empty when only the name is known, outcome when the backend did
 * not report one, and source says "(simulated)" for rows that never were traffic.
 * time_utc is ISO 8601 UTC ("2026-08-30T14:03:22Z"). Fields are quoted and
 * escaped per RFC 4180 whenever they contain a comma, quote or newline, and a
 * field starting with '=', '+', '-', '@' or a tab is prefixed with an
 * apostrophe so a spreadsheet displays it as text instead of evaluating it —
 * app names and imported-profile labels are attacker-influenced.
 * `now_mono_ms` / `now_wall_s` are pmx_now_ms() and time(NULL) sampled
 * together. Caller frees *out with pmx_export_string_free. */
pmx_status pmx_events_to_csv(const pmx_conn_event *evs, size_t n,
                             uint64_t now_mono_ms, int64_t now_wall_s,
                             char **out);

/* Same, written to `path` (UTF-8; replaced in one step). */
pmx_status pmx_events_csv_save(const pmx_conn_event *evs, size_t n,
                               uint64_t now_mono_ms, int64_t now_wall_s,
                               const char *path);

void pmx_export_string_free(char *s);

PMX_END_DECLS

#endif /* PROXIMIGHT_PMX_EXPORT_H */
