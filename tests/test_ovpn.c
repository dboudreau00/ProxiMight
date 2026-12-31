/*
 * test_ovpn.c: OpenVPN's control port, against stand-ins.
 *
 * No real OpenVPN is involved. The conversation is played by small servers that
 * follow OpenVPN 2.6's manage.c, and on Windows this program also plays
 * openvpn.exe: started with --cd it reads the password file, opens the port
 * and answers, or misbehaves as the first line of its config says.
 */
#include "pmx_test.h"
#include "pmx_ovpn.h"
#include "pmx_vpn_cmd.h"
#include "proximight/pmx_log.h"
#include "proximight/pmx_proc.h"
#include "proximight/pmx_thread.h"
#include "proximight/pmx_vpn.h"

#include <stdlib.h>
#include <string.h>
#if !defined(_WIN32)
#include <signal.h>
#endif

#define WELCOME ">INFO:OpenVPN Management Interface Version 5 -- type 'help' for more info\r\n"
#define STATE_UP "1700000000,CONNECTED,SUCCESS,10.8.0.2,192.0.2.10,1194,,\r\n"

/* ---- quoting -------------------------------------------------------------- */

static void test_quoting(void) {
    char buf[256] = "";
    CHECK(pmx_cmdline_add(buf, sizeof(buf), "C:\\Program Files\\x.exe"));
    CHECK(pmx_cmdline_add(buf, sizeof(buf), "--config"));
    CHECK(pmx_cmdline_add(buf, sizeof(buf), "D:\\my dir\\"));
    CHECK(pmx_cmdline_add(buf, sizeof(buf), "a\"b"));
    CHECK(pmx_cmdline_add(buf, sizeof(buf), "a\\\"b"));
    CHECK(pmx_cmdline_add(buf, sizeof(buf), ""));
    CHECK_STR_EQ(buf, "\"C:\\Program Files\\x.exe\" --config \"D:\\my dir\\\\\" "
                      "\"a\\\"b\" \"a\\\\\\\"b\" \"\"");

    /* Too long or not a file name: refused, and nothing half-written. */
    char tiny[8] = "abc";
    CHECK(!pmx_cmdline_add(tiny, sizeof(tiny), "long one"));
    CHECK_STR_EQ(tiny, "abc");
    CHECK(!pmx_cmdline_add(buf, sizeof(buf), "a\nb"));
    CHECK(!pmx_cmdline_add(buf, sizeof(buf), NULL));

    char cmd[512];
#if defined(_WIN32)
    const char *config = "D:\\--vpn dir\\a.ovpn", *top = "D:\\a.ovpn";
    const char *want = "o.exe --cd \"D:\\--vpn dir\\\\\" --config "
                       "\"D:\\--vpn dir\\a.ovpn\" --management 127.0.0.1 1 p";
    const char *want_top = "o.exe --cd \"D:\\\\\" --config \"D:\\a.ovpn\" "
                           "--management 127.0.0.1 1 p";
#else
    const char *config = "/--vpn dir/a.ovpn", *top = "/a.ovpn";
    const char *want = "o.exe --cd \"/--vpn dir/\" --config \"/--vpn dir/a.ovpn\" "
                       "--management 127.0.0.1 1 p";
    const char *want_top = "o.exe --cd / --config /a.ovpn --management 127.0.0.1 1 p";
#endif
    CHECK(pmx_vpn_openvpn_command(cmd, sizeof(cmd), "o.exe", config, "1", "p") ==
          PMX_OK);
    CHECK_STR_EQ(cmd, want);
    CHECK(pmx_vpn_openvpn_command(cmd, sizeof(cmd), "o.exe", top, "1", "p") == PMX_OK);
    CHECK_STR_EQ(cmd, want_top);
    CHECK(pmx_vpn_openvpn_command(cmd, sizeof(cmd), "o\"x.exe", config, "1", "p") !=
          PMX_OK);
    CHECK_STR_EQ(cmd, "");
    CHECK(pmx_vpn_openvpn_command(cmd, 40, "o.exe", config, "1", "p") != PMX_OK);
    CHECK_STR_EQ(cmd, "");
}

/* ---- configs that want the port for themselves ------------------------------ */

static void test_own_control(void) {
    static const struct {
        const char *text;
        int line;
    } cases[] = {
        {"client\nremote a 1194\n", 0},
        {"client\nmanagement 127.0.0.1 7505\n", 2},
        {"client\n\n  management-hold\n", 3},
        {"client\n\"management-client\"\n", 2},
        {"client\n--management-query-passwords\n", 2},
        {"\xEF\xBB\xBFmanagement 0.0.0.0 1\n", 1},
        {"client\r\nmanagement\t127.0.0.1 1\r\n", 2},
        {"# management 127.0.0.1 1\n;management-hold\n", 0},
        {"management_x 1\nmanagements 1\n", 0},
        {"<ca>\nmanagement 1 2\n</CA>\nmanagement 1 2\n</ca>\nclient\n", 0},
        {"<ca>\nx\n</ca>\nmanagement 1 2\n", 4},
        {"<connection>\nmanagement-hold\n</connection>\n", 2},
        /* Not an inline file, whatever it looks like: what follows counts. */
        {"<ca> x\nmanagement 1 2\n</ca>\n", 2},
        {"<ca\nmanagement 1 2\n", 2},
        /* An inline file, although quoted, commented or with dashes. */
        {"\"<ca>\"\nmanagement 1 2\n</ca>\n", 0},
        {"<ca> # x\nmanagement 1 2\n</ca>\n", 0},
        {"--<ca>\nmanagement 1 2\n  </ca>x\nmanagement-hold\n", 4},
        {"client\nconfig other.conf\n", 2},
        {"<config>\nother.conf\n</config>\n", 1},
        {"configure\nremote config 1\n", 0},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        char name[48] = "";
        int got = pmx_vpn_own_control(cases[i].text, name, sizeof(name));
        if (got != cases[i].line) {
            fprintf(stderr, "  own_control case %d\n", (int)i);
        }
        CHECK_EQ_INT(got, cases[i].line);
        CHECK((got != 0) == (strncmp(name, "management", 10) == 0 ||
                             strcmp(name, "config") == 0));
    }

    /* What OpenVPN gives up on is refused here too, naming the line. */
    char longer[400], name[48];
    memset(longer, 'x', sizeof(longer));
    longer[sizeof(longer) - 1] = '\0';
    const char *const broken[] = {"client\nremote \"a 1\n", "client\nca c:\\x\n",
                                  "client\n<ca>\nabc\n", longer};
    const int lines[] = {2, 2, 2, 1};
    for (size_t i = 0; i < sizeof(broken) / sizeof(broken[0]); i++) {
        pmx_vpn v;
        CHECK_EQ_INT(pmx_vpn_own_control(broken[i], name, sizeof(name)), lines[i]);
        CHECK_STR_EQ(name, "");
        CHECK(pmx_vpn_parse_openvpn(broken[i], &v) == PMX_ERR_PARSE);
    }

    /* OpenVPN reads a block in pieces of 255 characters and looks for the end tag
     * at the start of each. A longer line must not hide the end from us. */
    char split[600];
    strcpy(split, "<ca>\n");
    memset(split + 5, 'A', 255);
    strcpy(split + 5 + 255, "</ca>\nmanagement-hold\n");
    CHECK_EQ_INT(pmx_vpn_own_control(split, name, sizeof(name)), 4);
}

/* ---- the conversation ------------------------------------------------------- */

typedef enum fake_kind {
    FAKE_GOOD,
    FAKE_SILENT,
    FAKE_OPEN,        /* no password: greets at once         */
    FAKE_FLOOD,       /* endless output instead of a prompt  */
    FAKE_FLOOD_LATER, /* a good login, then endless output   */
    FAKE_NO_NEWLINE,  /* a good login, then an endless line  */
    FAKE_HANGUP,      /* closes after the prompt             */
    FAKE_STUCK_REPLY  /* never sends END                     */
} fake_kind;

typedef struct fake {
    fake_kind kind;
    const char *password;
    pmx_socket listener;
    pmx_port port;
    pmx_thread *thread;
    char got[256]; /* everything the client sent */
    size_t got_n;
} fake;

static bool say(pmx_socket s, const char *text) {
    return pmx_send_all(s, text, strlen(text)) == PMX_OK;
}

static bool hear_line(fake *f, pmx_socket s, char *line, size_t cap) {
    size_t n = 0;
    char c = 0;
    while (pmx_recv_exact(s, &c, 1, 5000) == PMX_OK) {
        if (f->got_n + 1 < sizeof(f->got)) {
            f->got[f->got_n++] = c;
        }
        if (c == '\n') {
            line[n] = '\0';
            return true;
        }
        if (n + 1 < cap) {
            line[n++] = c;
        }
    }
    return false;
}

static void flood(pmx_socket s, const char *text) {
    while (say(s, text)) {
    }
}

static void serve(fake *f, pmx_socket s) {
    char line[128];
    switch (f->kind) {
    case FAKE_SILENT:
        hear_line(f, s, line, sizeof(line));
        return;
    case FAKE_OPEN:
        say(s, WELCOME);
        hear_line(f, s, line, sizeof(line));
        return;
    case FAKE_FLOOD:
        flood(s, "ENTER your name please and then some more\r\n");
        return;
    default:
        break;
    }
    say(s, "ENTER PASSWORD:");
    if (f->kind == FAKE_HANGUP) {
        return;
    }
    while (hear_line(f, s, line, sizeof(line))) {
        if (strcmp(line, f->password) != 0) {
            say(s, "ERROR: bad password\r\nENTER PASSWORD:");
            continue;
        }
        say(s, "SUCCESS: password is correct\r\n" WELCOME);
        if (!hear_line(f, s, line, sizeof(line))) {
            return;
        }
        if (f->kind == FAKE_FLOOD_LATER) {
            flood(s, "1700000000,CONNECTING,,,,,,\r\n");
        } else if (f->kind == FAKE_NO_NEWLINE) {
            flood(s, "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx");
        } else if (f->kind == FAKE_STUCK_REPLY) {
            say(s, STATE_UP);
            hear_line(f, s, line, sizeof(line));
        } else if (strcmp(line, "state") == 0) {
            say(s, ">LOG:a notice in between\r\n" STATE_UP "END\r\n");
        }
        return;
    }
}

static void fake_worker(void *arg) {
    fake *f = (fake *)arg;
    pmx_socket s = PMX_INVALID_SOCKET;
    if (pmx_tcp_accept(f->listener, &s, NULL) == PMX_OK) {
        serve(f, s);
        pmx_socket_close(s);
    }
}

static bool fake_start(fake *f, fake_kind kind) {
    memset(f, 0, sizeof(*f));
    f->kind = kind;
    f->password = "correct-horse";
    return pmx_tcp_listen("127.0.0.1", 0, &f->listener, &f->port) == PMX_OK &&
           pmx_thread_start(fake_worker, f, &f->thread) == PMX_OK;
}

static void fake_stop(fake *f) {
    pmx_socket_close(f->listener);
    pmx_thread_join(f->thread);
}

static void test_conversation(void) {
    static const struct {
        fake_kind kind;
        const char *password;
        pmx_status want;
        const char *sent; /* what the other side may have learned */
    } cases[] = {
        {FAKE_GOOD, "correct-horse", PMX_OK, "correct-horse\nstate\n"},
        {FAKE_GOOD, "wrong", PMX_ERR_PERMISSION, "wrong\n"},
        {FAKE_SILENT, "correct-horse", PMX_ERR_TIMEOUT, ""},
        {FAKE_OPEN, "correct-horse", PMX_ERR_PARSE, ""},
        {FAKE_FLOOD, "correct-horse", PMX_ERR_PARSE, ""},
        {FAKE_FLOOD_LATER, "correct-horse", PMX_ERR_PARSE, "correct-horse\nstate\n"},
        {FAKE_NO_NEWLINE, "correct-horse", PMX_ERR_PARSE, "correct-horse\nstate\n"},
        {FAKE_HANGUP, "correct-horse", PMX_ERR_NET, ""},
        {FAKE_STUCK_REPLY, "correct-horse", PMX_ERR_TIMEOUT, "correct-horse\nstate\n"},
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        fake f;
        CHECK(fake_start(&f, cases[i].kind));
        pmx_socket s = PMX_INVALID_SOCKET;
        CHECK(pmx_tcp_connect("127.0.0.1", f.port, 2000, &s) == PMX_OK);
        char out[512], why[PMX_MAX_MSG];
        uint64_t t0 = pmx_now_ms();
        pmx_status st = pmx_ovpn_exchange(s, cases[i].password, "state",
                                          cases[i].want == PMX_ERR_TIMEOUT ? 600 : 5000,
                                          out, sizeof(out), why, sizeof(why));
        uint64_t took = pmx_now_ms() - t0;
        pmx_socket_close(s);
        fake_stop(&f);
        f.got[f.got_n] = '\0';
        if (st != cases[i].want || strcmp(f.got, cases[i].sent) != 0) {
            fprintf(stderr, "  conversation case %d: %s, sent \"%s\"\n", (int)i,
                    pmx_status_str(st), f.got);
        }
        CHECK_EQ_INT(st, cases[i].want);
        CHECK_STR_EQ(f.got, cases[i].sent);
        CHECK(took < 3000);
        CHECK(strstr(why, cases[i].password) == NULL);
        if (st == PMX_OK) {
            CHECK_STR_EQ(why, "");
            pmx_vpn_status vs;
            CHECK(pmx_ovpn_parse_state(out, &vs) == PMX_OK);
            CHECK(vs.connected);
            CHECK_STR_EQ(vs.assigned_ip, "10.8.0.2");
        } else {
            CHECK_STR_EQ(out, "");
            CHECK(why[0] != '\0');
        }
    }
}

/* ---- Windows: files, processes and ports ------------------------------------- */
#if defined(_WIN32)

#include <windows.h>
#include <aclapi.h>
#include <shellapi.h>

static bool exists(const char *path) {
    WCHAR w[PMX_MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, PMX_MAX_PATH);
    return GetFileAttributesW(w) != INVALID_FILE_ATTRIBUTES;
}

static bool write_text(const char *path, const char *text) {
    WCHAR w[PMX_MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, PMX_MAX_PATH);
    FILE *f = _wfopen(w, L"wb");
    if (f == NULL) {
        return false;
    }
    fputs(text, f);
    fclose(f);
    return true;
}

static void read_text(const char *path, char *out, size_t cap) {
    WCHAR w[PMX_MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, path, -1, w, PMX_MAX_PATH);
    FILE *f = _wfopen(w, L"r");
    size_t n = f != NULL ? fread(out, 1, cap - 1, f) : 0;
    out[n] = '\0';
    if (f != NULL) {
        fclose(f);
    }
}

/* Windows' own parser must give back what went in. */
static void test_quoting_round_trip(void) {
    static const char *const args[] = {
        "plain", "with space", "C:\\dir with space\\", "C:\\no-space\\", "q\"uote",
        "\\\\server\\share\\\\\"x\\\\", "", "100% & ^ ' ; ,", "\t", "tail\\\\",
        "\xC3\xBC\xE6\x97\xA5 .ovpn"};
    const int n = (int)(sizeof(args) / sizeof(args[0]));
    char cmd[1024] = "";
    CHECK(pmx_cmdline_add(cmd, sizeof(cmd), "C:\\a b\\x.exe"));
    for (int i = 0; i < n; i++) {
        bool ok = pmx_cmdline_add(cmd, sizeof(cmd), args[i]);
        CHECK(ok == (args[i][0] != '\t')); /* control characters are refused */
    }
    WCHAR w[1024];
    MultiByteToWideChar(CP_UTF8, 0, cmd, -1, w, 1024);
    int argc = 0;
    LPWSTR *argv = CommandLineToArgvW(w, &argc);
    CHECK_EQ_INT(argc, n); /* the program, and all but one argument */
    for (int i = 0, k = 1; i < n && argv != NULL && k < argc; i++) {
        if (args[i][0] == '\t') {
            continue;
        }
        char back[256];
        WideCharToMultiByte(CP_UTF8, 0, argv[k++], -1, back, sizeof(back), NULL, NULL);
        CHECK_STR_EQ(back, args[i]);
    }
    LocalFree(argv);
}

static void test_password_file(void) {
    pmx_ovpn_secret a, b;
    CHECK(pmx_ovpn_secret_create(&a) == PMX_OK);
    CHECK(pmx_ovpn_secret_create(&b) == PMX_OK);
    CHECK_EQ_INT(strlen(a.password), PMX_OVPN_PASSWORD_LEN);
    CHECK(strcmp(a.password, b.password) != 0);
    CHECK(strcmp(a.path, b.path) != 0);

    /* Readable for a program of ours the way OpenVPN reads it. */
    char text[128], want[128];
    read_text(a.path, text, sizeof(text));
    snprintf(want, sizeof(want), "%s\n", a.password);
    CHECK_STR_EQ(text, want);

    /* Nobody inherits a way in, and nobody but us (or administrators) is named. */
    WCHAR w[PMX_MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, a.path, -1, w, PMX_MAX_PATH);
    PACL acl = NULL;
    PSECURITY_DESCRIPTOR sd = NULL;
    CHECK(GetNamedSecurityInfoW(w, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION, NULL,
                                NULL, &acl, NULL, &sd) == ERROR_SUCCESS);
    SECURITY_DESCRIPTOR_CONTROL control = 0;
    DWORD rev = 0;
    CHECK(GetSecurityDescriptorControl(sd, &control, &rev));
    CHECK((control & SE_DACL_PROTECTED) != 0);
    bool elevated = pmx_proc_is_elevated();
    CHECK(acl != NULL);
    CHECK_EQ_INT(acl != NULL ? acl->AceCount : -1, elevated ? 2 : 1);
    for (WORD i = 0; acl != NULL && i < acl->AceCount; i++) {
        ACCESS_ALLOWED_ACE *ace = NULL;
        CHECK(GetAce(acl, i, (void **)&ace));
        CHECK(ace != NULL && ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE);
        PSID sid = ace != NULL ? (PSID)&ace->SidStart : NULL;
        BYTE buf[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
        DWORD size = 0;
        HANDLE token = NULL;
        CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token));
        CHECK(GetTokenInformation(token, TokenUser, buf, sizeof(buf), &size));
        CloseHandle(token);
        CHECK(sid != NULL &&
              (elevated ? IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
                              IsWellKnownSid(sid, WinLocalSystemSid)
                        : EqualSid(sid, ((TOKEN_USER *)buf)->User.Sid)));
    }
    LocalFree(sd);

    /* While it is in use it cannot be swapped for another one. */
    CHECK(!DeleteFileW(w));
    CHECK(!MoveFileW(w, L"proximight-moved.txt"));
    HANDLE h = CreateFileW(w, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h == INVALID_HANDLE_VALUE);

    char path[PMX_MAX_PATH];
    pmx_strlcpy(path, a.path, sizeof(path));
    CHECK(pmx_ovpn_secret_drop_file(&a));
    CHECK(!exists(path));
    CHECK_EQ_INT(strlen(a.password), PMX_OVPN_PASSWORD_LEN); /* still needed */
    pmx_strlcpy(path, b.path, sizeof(path));
    pmx_ovpn_secret_wipe(&b);
    CHECK(!exists(path));
    CHECK_STR_EQ(b.password, "");
    pmx_ovpn_secret_wipe(&a);
}

static void test_foreign_port(void) {
    char out[256], why[PMX_MAX_MSG];
    const uint32_t me = GetCurrentProcessId();

    fake f;
    CHECK(fake_start(&f, FAKE_GOOD));
    CHECK(pmx_ovpn_port_is_ours(f.port, me));
    CHECK(!pmx_ovpn_port_is_ours(f.port, me + 4));
    /* The port belongs to somebody else: no connection, no password. */
    CHECK(pmx_ovpn_ask(f.port, me + 4, "correct-horse", "state", 1000, out,
                       sizeof(out), why, sizeof(why)) == PMX_ERR_PERMISSION);
    CHECK_STR_EQ(out, "");
    CHECK(strstr(why, "another program") != NULL);
    CHECK_EQ_INT(f.got_n, 0);
    /* The control: with the right owner the same port answers. */
    CHECK(pmx_ovpn_ask(f.port, me, "correct-horse", "state", 1000, out,
                       sizeof(out), why, sizeof(why)) == PMX_OK);
    CHECK(strstr(out, "CONNECTED") != NULL);
    fake_stop(&f);

    /* The second look, after connecting: the listener was ours a moment ago, but
     * this connection is held by somebody else. */
    for (int owner = 0; owner < 2; owner++) {
        CHECK(fake_start(&f, FAKE_GOOD));
        pmx_socket s = PMX_INVALID_SOCKET;
        CHECK(pmx_tcp_connect("127.0.0.1", f.port, 2000, &s) == PMX_OK);
        pmx_status st = pmx_ovpn_exchange_with(s, f.port, owner ? me : me + 4,
                                               "correct-horse", "state", 5000, out,
                                               sizeof(out), why, sizeof(why));
        pmx_socket_close(s);
        fake_stop(&f);
        f.got[f.got_n] = '\0';
        CHECK_EQ_INT(st, owner ? PMX_OK : PMX_ERR_PERMISSION);
        CHECK_STR_EQ(f.got, owner ? "correct-horse\nstate\n" : "");
    }

    /* A program on all addresses would also receive our connection. */
    pmx_socket any = PMX_INVALID_SOCKET;
    pmx_port port = 0;
    CHECK(pmx_tcp_listen("0.0.0.0", 0, &any, &port) == PMX_OK);
    CHECK(!pmx_ovpn_port_is_ours(port, me + 4));
    pmx_socket_close(any);
    CHECK(!pmx_ovpn_port_is_ours(port, me)); /* nobody there */
}

/* ---- playing openvpn.exe ----------------------------------------------------- */

#define ARGS_FILE "ovpn-args.txt"
#define SEEN_FILE "ovpn-password.txt"

/* argv: exe --cd <folder> --config <file> --management 127.0.0.1 <port> <password
 * file>. Like the real one it changes to the folder first and then opens names as
 * they are. */
static int play_openvpn(void) {
    int argc = 0;
    LPWSTR *w = CommandLineToArgvW(GetCommandLineW(), &argc);
    static char argv[16][PMX_MAX_PATH];
    FILE *args = fopen(ARGS_FILE, "wb");
    for (int i = 1; i < argc && i < 16; i++) {
        WideCharToMultiByte(CP_UTF8, 0, w[i], -1, argv[i], PMX_MAX_PATH, NULL, NULL);
        fprintf(args, "%s\n", argv[i]);
    }
    fclose(args);
    char config[256], password[128], beside[64], seen[PMX_MAX_PATH];
    WCHAR full[PMX_MAX_PATH];
    GetFullPathNameW(L"" SEEN_FILE, PMX_MAX_PATH, full, NULL);
    WideCharToMultiByte(CP_UTF8, 0, full, -1, seen, sizeof(seen), NULL, NULL);
    if (argc != 9 || !SetCurrentDirectoryW(w[2])) {
        return 6;
    }
    read_text("ca.crt", beside, sizeof(beside)); /* a relative name from the config */
    read_text(argv[4], config, sizeof(config));
    if (strcmp(beside, "the right one") != 0 || strstr(config, "fake-exit") != NULL) {
        return 3;
    }
    if (strstr(config, "fake-hang") != NULL) {
        pmx_sleep_ms(60000);
        return 4;
    }
    read_text(argv[8], password, sizeof(password));
    password[strcspn(password, "\r\n")] = '\0';
    write_text(seen, password);

    fake f;
    memset(&f, 0, sizeof(f));
    f.kind = FAKE_GOOD;
    f.password = strstr(config, "fake-other-password") != NULL ? "x" : password;
    if (pmx_tcp_listen("127.0.0.1", (pmx_port)atoi(argv[7]), &f.listener, NULL) !=
        PMX_OK) {
        return 5;
    }
    for (;;) {
        fake_worker(&f);
    }
}

static char g_log[16384];
static void log_sink(void *user, pmx_log_level level, uint64_t ts_ms,
                     const char *line) {
    (void)user;
    (void)level;
    (void)ts_ms;
    size_t n = strlen(g_log);
    snprintf(g_log + n, sizeof(g_log) - n, "%s\n", line);
}

/* Poll until the state is not STARTING any more. */
static pmx_vpn_state settle(pmx_vpn_runner *r, pmx_id id) {
    for (int i = 0; i < 400; i++) {
        pmx_vpn_runner_poll(r);
        pmx_vpn_state st = pmx_vpn_runner_state(r, id);
        if (st != PMX_VPN_STARTING) {
            return st;
        }
        pmx_sleep_ms(25);
    }
    return PMX_VPN_STARTING;
}

/* The last of the arguments openvpn was started with: the password file. */
static void started_with(char *args, size_t cap, char *file, size_t file_cap) {
    args[0] = '\0';
    for (int i = 0; i < 200; i++) {
        read_text(ARGS_FILE, args, cap);
        size_t n = strlen(args);
        if (n > 0 && args[n - 1] == '\n' && strstr(args, "127.0.0.1") != NULL) {
            args[n - 1] = '\0';
            break;
        }
        pmx_sleep_ms(25);
    }
    const char *last = strrchr(args, '\n');
    pmx_strlcpy(file, last != NULL ? last + 1 : "", file_cap);
}

static void test_runner(void) {
    pmx_log_set_level(PMX_LOG_TRACE);
    pmx_log_set_sink(log_sink, NULL);

    pmx_vpn_client self;
    WCHAR exe[PMX_MAX_PATH];
    GetModuleFileNameW(NULL, exe, PMX_MAX_PATH);
    self.found = WideCharToMultiByte(CP_UTF8, 0, exe, -1, self.path,
                                     sizeof(self.path), NULL, NULL) > 0;
    /* Spaces, shell characters and letters outside every Western code page. */
#define VPN_DIR "my vpn & 100% \xC3\xBC\xE6\x97\xA5"
    const char *config = VPN_DIR "\\home \xC3\xBC.ovpn";
    WCHAR wdir[256], wfull[PMX_MAX_PATH];
    char folder[PMX_MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, VPN_DIR, -1, wdir, 256);
    CreateDirectoryW(wdir, NULL);
    GetFullPathNameW(wdir, PMX_MAX_PATH, wfull, NULL);
    WideCharToMultiByte(CP_UTF8, 0, wfull, -1, folder, sizeof(folder), NULL, NULL);
    /* The config's own certificate, and one where ProxiMight happens to run. */
    CHECK(write_text(VPN_DIR "\\ca.crt", "the right one"));
    CHECK(write_text("ca.crt", "planted"));
    CHECK(write_text(config, "# fake-good\nclient\nremote vpn.example.com 1194\n"));

    pmx_vpn v;
    CHECK(pmx_vpn_load_file(config, &v) == PMX_OK);
    v.id = 7;

    char preview[1024];
    CHECK(pmx_vpn_bringup_command(&v, &self, preview, sizeof(preview)) == PMX_OK);
    CHECK(strstr(preview, "127.0.0.1 \"<port>\" \"<password file>\"") != NULL);

    /* A leftover from a crash goes when a runner is made. */
    char stale[PMX_MAX_PATH];
    WCHAR wtmp[MAX_PATH + 1];
    GetTempPathW(MAX_PATH + 1, wtmp);
    WideCharToMultiByte(CP_UTF8, 0, wtmp, -1, stale, sizeof(stale), NULL, NULL);
    strcat_s(stale, sizeof(stale), "proximight-ovpn-stale.txt");
    CHECK(write_text(stale, "old"));
    pmx_vpn_runner *r = pmx_vpn_runner_create();
    CHECK(r != NULL);
    CHECK(!exists(stale));

    char passwords[2][128];
    pmx_vpn_status vs;
    for (int round = 0; round < 2; round++) {
        remove(ARGS_FILE);
        CHECK(pmx_vpn_up(r, &v, &self) == PMX_OK);
        CHECK_EQ_INT(settle(r, v.id), PMX_VPN_RUNNING);
        char args[4096], file[PMX_MAX_PATH], want[PMX_MAX_PATH * 2 + 64];
        started_with(args, sizeof(args), file, sizeof(file));
        snprintf(want, sizeof(want), "--cd\n%s\\\n--config\n%s\\home \xC3\xBC.ovpn\n--management\n127.0.0.1\n",
                 folder, folder);
        CHECK(strncmp(args, want, strlen(want)) == 0);
        CHECK(file[0] != '\0' && !exists(file)); /* read, so deleted */

        read_text(SEEN_FILE, passwords[round], sizeof(passwords[round]));
        CHECK_EQ_INT(strlen(passwords[round]), PMX_OVPN_PASSWORD_LEN);
        CHECK(strstr(args, passwords[round]) == NULL);

        for (int again = 0; again < 2; again++) {
            CHECK(pmx_vpn_query_status(r, &v, &self, &vs) == PMX_OK);
            CHECK(vs.verified && vs.connected);
            CHECK_STR_EQ(vs.assigned_ip, "10.8.0.2");
        }
        CHECK(strstr(g_log, passwords[round]) == NULL);
        CHECK(pmx_vpn_down(r, &v, &self) == PMX_OK);
        CHECK_EQ_INT(pmx_vpn_runner_state(r, v.id), PMX_VPN_DOWN);
        CHECK(pmx_vpn_query_status(r, &v, &self, &vs) == PMX_ERR_STATE);
    }
    CHECK(strcmp(passwords[0], passwords[1]) != 0);

    /* Everything that can go wrong. Nothing may leave the file behind. */
    static const struct {
        const char *text;
        pmx_status up;
        pmx_vpn_state state;
        const char *message;
    } bad[] = {
        {"# fake-exit\nremote a 1\n", PMX_OK, PMX_VPN_FAILED, "code 3"},
        {"# fake-hang\nremote a 1\n", PMX_OK, PMX_VPN_FAILED, "in time"},
        {"# fake-good\nmanagement-hold\nremote a 1\n", PMX_ERR_INVALID_ARG,
         PMX_VPN_FAILED, "line 2 of the config sets \"management-hold\""},
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        const bool hangs = strcmp(bad[i].message, "in time") == 0;
        pmx_vpn_runner_set_start_limit(r, hangs ? 700 : 10000);
        remove(ARGS_FILE);
        CHECK(write_text(config, bad[i].text));
        CHECK(pmx_vpn_up(r, &v, &self) == bad[i].up);
        char args[4096], file[PMX_MAX_PATH] = "";
        if (bad[i].up == PMX_OK) {
            started_with(args, sizeof(args), file, sizeof(file));
            CHECK(file[0] != '\0');
        }
        CHECK_EQ_INT(settle(r, v.id), bad[i].state);
        CHECK(strstr(pmx_vpn_runner_message(r, v.id), bad[i].message) != NULL);
        CHECK(file[0] == '\0' || !exists(file));
        CHECK(bad[i].up == PMX_OK || !exists(ARGS_FILE)); /* never started */
    }

    /* A client that does not take our password: said plainly, and not logged. */
    pmx_vpn_runner_set_start_limit(r, 10000);
    CHECK(write_text(config, "# fake-other-password\nremote a 1\n"));
    CHECK(pmx_vpn_up(r, &v, &self) == PMX_OK);
    CHECK_EQ_INT(settle(r, v.id), PMX_VPN_RUNNING);
    CHECK(pmx_vpn_query_status(r, &v, &self, &vs) == PMX_ERR_PERMISSION);
    CHECK(!vs.verified && !vs.connected);
    CHECK(strstr(vs.detail, "refused") != NULL);
    read_text(SEEN_FILE, passwords[0], sizeof(passwords[0]));
    CHECK(strstr(g_log, passwords[0]) == NULL && strstr(vs.detail, passwords[0]) == NULL);

    /* A program that does not exist, and closing the program during a start. */
    pmx_vpn_client none = {true, "C:\\no such folder\\openvpn.exe"};
    CHECK(write_text(config, "# fake-hang\nremote a 1\n"));
    CHECK(pmx_vpn_up(r, &v, &none) != PMX_OK);
    CHECK_EQ_INT(pmx_vpn_runner_state(r, v.id), PMX_VPN_FAILED);
    remove(ARGS_FILE);
    CHECK(pmx_vpn_up(r, &v, &self) == PMX_OK);
    char args[4096], file[PMX_MAX_PATH];
    started_with(args, sizeof(args), file, sizeof(file));
    CHECK(exists(file)); /* the control: it is there while it is needed */
    pmx_vpn_runner_destroy(r);
    CHECK(!exists(file));

    pmx_log_set_sink(NULL, NULL);
    CHECK(strstr(g_log, "OpenVPN client started") != NULL); /* the sink worked */
    WCHAR wconfig[256];
    MultiByteToWideChar(CP_UTF8, 0, config, -1, wconfig, 256);
    DeleteFileW(wconfig);
    MultiByteToWideChar(CP_UTF8, 0, VPN_DIR "\\ca.crt", -1, wconfig, 256);
    DeleteFileW(wconfig);
    RemoveDirectoryW(wdir);
    remove("ca.crt");
    remove(ARGS_FILE);
    remove(SEEN_FILE);
}
#endif

int main(int argc, char **argv) {
    pmx_net_init();
#if defined(_WIN32)
    if (argc > 1 && strcmp(argv[1], "--cd") == 0) {
        return play_openvpn();
    }
#else
    signal(SIGPIPE, SIG_IGN); /* the flooding servers write until we hang up */
#endif
    (void)argc;
    (void)argv;
    pmx_log_set_level(PMX_LOG_OFF);
    test_quoting();
    test_own_control();
    test_conversation();
#if defined(_WIN32)
    test_quoting_round_trip();
    test_password_file();
    test_foreign_port();
    test_runner();
#endif
    pmx_net_shutdown();
    return pmx_test_report();
}
