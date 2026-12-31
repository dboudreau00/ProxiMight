# GUI design notes

The front end is Dear ImGui, driven from C through cimgui. Two C++ files sit underneath:
`gui_backend.cpp` owns the window, the render loop and everything the operating system
does (tray, dialogs, elevation, shutdown), `gui_draw.cpp` owns fonts and drawing.

## Design language

- **Interlocking links.** The brand mark is two overlapping links, mint behind and violet
  in front (`guix_draw_chain_mark`). The same shape is the `Chains` icon.
- **Ink surfaces, three colors with one meaning each.** Violet is Proxy and the accent,
  mint is Direct and "works", coral is Block and "broken". Amber is a warning, and
  simulation. A color never stands alone: there is always a word beside it.
- **The flow map** on the dashboard shows what the rules decided. What became of a
  connection (tunneled, failed, leaked) is a separate line, because the kill switch and
  dead proxies have a say too.
- **Two themes, same roles.** `gui_theme_dark()` and `gui_theme_light()` fill the same
  struct. Text keeps at least 4.5:1 on every surface it is used on; `test_gui` checks it.

## Rules for panels

- Cards, rows, grids, notes, segmented choices and list rows come from `gui_widgets.c`.
  A panel that needs a new shape adds it there.
- Long text goes through `guix_draw_text_fit` or `gui_cell`: shortened with an ellipsis,
  whole in the tooltip.
- Every panel works from 720 x 500 logical pixels up, at 100 to 200 percent, without
  scrolling sideways. Below about 640 px of content, list and editor stack.
- Say what is true now. The header and the Lockdown panel read the engine status, not the
  settings, and real mode that cannot start is never replaced by simulation.
- What is wrong with a proxy comes from `gui_proxy_fault` and `gui_check_text`, so that the
  review, the checker, the header and the Lockdown page never disagree. A proxy that works
  but cannot reach the test site, or does not allow it, is amber, not red.
- The kill switch has three choices. `PMX_LOCKDOWN_FAIL_BACKUP` blocks the same as
  *Only through proxies* and shows as that; a profile keeps it until the user picks another.
- Copy a name with `gui_copy`, which never cuts a character in half. Chinese, Japanese and
  Korean come from a system font that `gui_draw.cpp` adds when the first such character is
  drawn.

## Editing

- **Fields commit when they are left**, not per letter (`gui_text`, `gui_number`). A live
  rule must never hold a half-typed pattern, and an empty one matches every app.
  Moving the focus can make two fields hold text in one frame, so each has a slot of its own.
- **Every change ends in `gui_commit(app, "Name of the edit")`**, which records it for undo.
  Going back to the saved file is a change like any other. Undo refuses a step that would
  remove a VPN tunnel whose client is still running.
- **A test result belongs to the proxy as it was asked.** Editing the proxy drops it.
- **Structure changes are queued** (`gui_act_queue`) and run after the last widget of the
  frame, so no pointer into a profile array outlives the array.
- **The file is written when the user saves, and at no other time.** Every way out asks
  when there are unsaved changes. When Windows shuts down there is no time to ask: the
  changes go to `profile.pmxprofile.unsaved` and the next start offers them.
- **Once the program asks about unsaved changes, no other dialog may open.** Check
  `exit_kind` before opening one that nobody clicked for.

## Threads

The interface runs on one thread. Starting and stopping the engine and the administrator
prompt run on a worker (`gui_job_begin`). While one of them runs, the worker owns the
engine: the window is drawn but disabled, the engine is not pumped, and panels use the
status copied before. VPN clients get a worker of their own and leave everything usable.

A copy that restarts as administrator only gets the options in `gui_restart_args`. None of
them names a file: the command line comes from a process with fewer rights.

## Tests

`tests/gui` drives this code without a window or a graphics card: events in, checks on the
profile out, plus a check of every panel at every size and scale for controls that are cut
off or overlap. `hl_sees` reads the drawn text back, so wording can be checked too.
`tests/no_platform_firewall.c` is linked into every test and keeps the real firewall away.
`PMX_GUI_SHOTS=<folder>` makes it write a picture of each, and
`PMX_GUI_ONLY=<part of the name>` limits which.
