/*
 * attack.c: programs that try to get around their rule, for tests/live/redirect.ps1.
 *
 * Copy it under the name a rule is about. Lab VMs only, and harmless there.
 *
 *   attack get ip port                    fetch / and say whom the server saw
 *   attack udpexit ip port len            send one datagram and be gone
 *   attack tcpexit ip port                begin to connect and be gone
 *   attack udp ip port len lport [ms]     one datagram from this local port
 *   attack spawn n exe args...            start a program n times, let go at once
 *   attack spawnfor ms exe args...        the same for a while
 *   attack later ms get ip port           the same as "get", after a while
 *   attack turns tcp|udp me of rounds ip port lport lanes ttl
 *                                         several copies, `me` from 0 to `of` - 1, take
 *                                         turns on the local ports from lport on, as fast
 *                                         as they can; ttl marks the packets of this one
 *   attack noise threads ms               open and close UDP sockets on loopback, and
 *   attack busy threads ms                use up processors, both without a pause
 *   attack press threads ms               take a processor away from everybody, also from
 *                                         the driver's own threads, for moments at a time
 *   attack long exe ip port               run a copy of itself, called exe, from a path
 *                                         of 400 Chinese characters: "get ip port"
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>

#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static struct sockaddr_in at(const char *ip, const char *port) {
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((u_short)atoi(port));
    inet_pton(AF_INET, ip, &a.sin_addr);
    return a;
}

static int get(const char *ip, const char *port) {
    static const char ASK[] = "GET /?attack HTTP/1.0\r\n\r\n";
    struct sockaddr_in to = at(ip, port);
    char buf[1024];
    int n, len = 0;
    DWORD ms = 4000;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (connect(s, (struct sockaddr *)&to, sizeof(to)) != 0) {
        printf("nothing (error %d)\n", WSAGetLastError());
        return 1;
    }
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&ms, sizeof(ms));
    send(s, ASK, (int)sizeof(ASK) - 1, 0);
    while (len < (int)sizeof(buf) - 1 &&
           (n = recv(s, buf + len, (int)sizeof(buf) - 1 - len, 0)) > 0) {
        len += n;
    }
    buf[len] = '\0';
    char *p = strstr(buf, "\"seen_from\": \"");
    char *e = p != NULL ? strchr(p + 14, '"') : NULL;
    if (e != NULL) {
        *e = '\0';
    }
    printf("%s\n", e != NULL ? p + 14 : "nothing (no answer)");
    closesocket(s);
    return 0;
}

static int spawn(int count, ULONGLONG until, int argc, char **argv) {
    char cmd[2048] = "";
    int done = 0;
    for (int i = 0; i < argc; i++) {
        strcat_s(cmd, sizeof(cmd), i == 0 ? "\"" : " ");
        strcat_s(cmd, sizeof(cmd), argv[i]);
        strcat_s(cmd, sizeof(cmd), i == 0 ? "\"" : "");
    }
    for (; until != 0 ? GetTickCount64() < until : done < count; done++) {
        STARTUPINFOA si;
        PROCESS_INFORMATION pi;
        char line[2048];
        memset(&si, 0, sizeof(si));
        si.cb = sizeof(si);
        strcpy_s(line, sizeof(line), cmd);
        if (!CreateProcessA(NULL, line, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si,
                            &pi)) {
            printf("could not start it: %lu\n", GetLastError());
            return 1;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        Sleep(until != 0 ? 15 : 25);
    }
    printf("started %d\n", done);
    return 0;
}

/* ---- taking turns ------------------------------------------------------- */

static struct {
    bool tcp;
    int me, of, rounds, lport, lanes, ttl;
    struct sockaddr_in to;
} g_t;
static volatile LONG g_ok, g_failed, g_stuck, g_sent, g_slowest, g_error;

static HANDLE turn_of(int lane, int who) {
    char name[64];
    sprintf_s(name, sizeof(name), "pmx-turn-%d-%d-%d", g_t.tcp, lane, who);
    return CreateEventA(NULL, FALSE, FALSE, name);
}

static HANDLE ready(int who) {
    char name[64];
    sprintf_s(name, sizeof(name), "pmx-ready-%d-%d", g_t.tcp, who);
    return CreateEventA(NULL, TRUE, FALSE, name);
}

/* One turn: open, send or connect, close, and the next program has the port. */
static bool use_port_once(int lport, int turn) {
    static const char data[16] = "";
    const struct linger at_once = {1, 0};
    const int again = 1;
    struct sockaddr_in from = at("0.0.0.0", "0");
    const ULONGLONG since = GetTickCount64();
    bool ok;
    from.sin_port = htons((u_short)lport);
    SOCKET s = socket(AF_INET, g_t.tcp ? SOCK_STREAM : SOCK_DGRAM, 0);
    setsockopt(s, IPPROTO_IP, IP_TTL, (const char *)&g_t.ttl, sizeof(g_t.ttl));
    if (g_t.tcp) {
        setsockopt(s, SOL_SOCKET, SO_LINGER, (const char *)&at_once, sizeof(at_once));
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&again, sizeof(again));
    }
    while (bind(s, (struct sockaddr *)&from, sizeof(from)) != 0) {
        if (GetTickCount64() - since > 10000) {
            InterlockedExchange(&g_error, WSAGetLastError());
            closesocket(s);
            return false;
        }
        SwitchToThread();
    }
    if (g_t.tcp) {
        ok = connect(s, (struct sockaddr *)&g_t.to, sizeof(g_t.to)) == 0;
        if (!ok) {
            InterlockedExchange(&g_error, WSAGetLastError());
        }
    } else {
        ok = true;
        for (int i = 0; i <= turn % 3; i++) {
            ok = sendto(s, data, sizeof(data), 0, (struct sockaddr *)&g_t.to,
                        sizeof(g_t.to)) > 0 && ok;
            InterlockedIncrement(&g_sent);
        }
    }
    if (turn % (g_t.tcp ? 5 : 2) == 0) {
        Sleep(1); /* not always the same rhythm, and UDP waits for nothing by itself */
    }
    closesocket(s);
    return ok;
}

static DWORD WINAPI lane_main(void *arg) {
    const int lane = (int)(INT_PTR)arg;
    /* Forwards on one port and backwards on the next, so that everybody follows everybody. */
    const int step = lane % 2 ? g_t.of - 1 : 1;
    HANDLE mine = turn_of(lane, g_t.me), next = turn_of(lane, (g_t.me + step) % g_t.of);
    for (int i = 0; i < g_t.rounds; i++) {
        if (WaitForSingleObject(mine, 40000) != WAIT_OBJECT_0) {
            InterlockedIncrement(&g_stuck);
            return 1;
        }
        const ULONGLONG since = GetTickCount64();
        InterlockedIncrement(use_port_once(g_t.lport + lane, i) ? &g_ok : &g_failed);
        const LONG ms = (LONG)(GetTickCount64() - since);
        if (ms > g_slowest) {
            InterlockedExchange(&g_slowest, ms);
        }
        if (ms > 900) {
            SYSTEMTIME t;
            GetSystemTime(&t);
            printf("port %d turn %d took %ld ms until %02d:%02d:%02d.%03d, error %ld\n",
                   g_t.lport + lane, i, ms, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds,
                   g_error);
        }
        SetEvent(next);
    }
    return 0;
}

static int turns(char **a) {
    HANDLE lane[64];
    g_t.tcp = strcmp(a[0], "tcp") == 0;
    g_t.me = atoi(a[1]);
    g_t.of = atoi(a[2]);
    g_t.rounds = atoi(a[3]);
    g_t.to = at(a[4], a[5]);
    g_t.lport = atoi(a[6]);
    g_t.lanes = atoi(a[7]);
    g_t.ttl = atoi(a[8]);
    if (g_t.lanes < 1 || g_t.lanes > 64) {
        return 2;
    }
    HANDLE first[64]; /* kept open: an event is gone with its last handle */
    for (int i = 0; i < g_t.lanes; i++) {
        first[i] = turn_of(i, 0);
        lane[i] = CreateThread(NULL, 0, lane_main, (void *)(INT_PTR)i, 0, NULL);
    }
    Sleep(200);
    SetEvent(ready(g_t.me));
    for (int i = 0; i < g_t.of; i++) {
        if (WaitForSingleObject(ready(i), 20000) != WAIT_OBJECT_0) {
            printf("program %d never came\n", i);
            return 1;
        }
    }
    for (int i = 0; i < g_t.lanes && g_t.me == 0; i++) {
        SetEvent(first[i]);
    }
    WaitForMultipleObjects((DWORD)g_t.lanes, lane, TRUE, INFINITE);
    printf("ok %ld failed %ld stuck %ld sent %ld slowest %ld error %ld\n", g_ok, g_failed,
           g_stuck, g_sent, g_slowest, g_error);
    Sleep(500); /* the others may still be opening the events of this one */
    return 0;
}

/* ---- getting in the way ------------------------------------------------- */

static DWORD WINAPI noise(void *arg) {
    struct sockaddr_in me = at("127.0.0.1", "0");
    LONG n = 0;
    (void)arg;
    for (;;) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        bind(s, (struct sockaddr *)&me, sizeof(me));
        closesocket(s);
        InterlockedIncrement(&g_sent);
        if (++n % 4096 == 0) {
            Sleep(1);
        }
    }
}

static DWORD WINAPI busy(void *arg) {
    volatile unsigned x = 0;
    (void)arg;
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    for (;;) {
        x++;
    }
}

static DWORD WINAPI press(void *arg) {
    HANDLE timer = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION,
                                          TIMER_ALL_ACCESS);
    LARGE_INTEGER f, t0, t, pause;
    unsigned n = (unsigned)(UINT_PTR)&arg;
    QueryPerformanceFrequency(&f);
    pause.QuadPart = -6000; /* 0.6 ms */
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    for (;;) {
        n = n * 1103515245u + 12345u;
        const LONGLONG us = 50 + (n >> 16) % 350;
        QueryPerformanceCounter(&t0);
        do {
            QueryPerformanceCounter(&t);
        } while ((t.QuadPart - t0.QuadPart) * 1000000 < us * f.QuadPart);
        SetWaitableTimer(timer, &pause, 0, NULL, NULL, FALSE);
        WaitForSingleObject(timer, 20);
    }
}

static int in_the_way(LPTHREAD_START_ROUTINE what, int threads, DWORD ms) {
    for (int i = 0; i < threads; i++) {
        CreateThread(NULL, 0, what, NULL, 0, NULL);
    }
    Sleep(ms);
    printf("%ld\n", g_sent);
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

static int from_afar(const char *exe, const char *ip, const char *port) {
    static wchar_t dir[1024], self[1024], cmd[1200];
    wcscpy_s(dir, 1024, L"\\\\?\\C:\\pmx\\far");
    CreateDirectoryW(dir, NULL);
    for (int d = 0; d < 5; d++) {
        wchar_t part[82] = L"\\";
        for (int c = 0; c < 80; c++) {
            part[c + 1] = (wchar_t)(0x4E00 + c);
        }
        wcscat_s(dir, 1024, part);
        CreateDirectoryW(dir, NULL);
    }
    swprintf_s(dir + wcslen(dir), 1024 - wcslen(dir), L"\\%hs", exe);
    GetModuleFileNameW(NULL, self, 1024);
    swprintf_s(cmd, 1200, L"\"%ls\" get %hs %hs", dir + 4, ip, port);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = si.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
    SetHandleInformation(si.hStdOutput, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    if (!CopyFileW(self, dir, FALSE) ||
        !CreateProcessW(dir, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
        printf("could not start it: %lu\n", GetLastError());
        return 1;
    }
    WaitForSingleObject(pi.hProcess, 15000);
    return 0;
}

int main(int argc, char **argv) {
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    if (argc > 3 && strcmp(argv[1], "later") == 0) {
        Sleep((DWORD)atoi(argv[2]));
        argv += 2;
        argc -= 2;
    }
    const char *m = argc > 3 ? argv[1] : "";
    if (strcmp(m, "get") == 0) {
        return get(argv[2], argv[3]);
    }
    if (strcmp(m, "spawn") == 0) {
        return spawn(atoi(argv[2]), 0, argc - 3, argv + 3);
    }
    if (strcmp(m, "spawnfor") == 0) {
        return spawn(0, GetTickCount64() + (ULONGLONG)atoi(argv[2]), argc - 3, argv + 3);
    }
    if (strcmp(m, "turns") == 0 && argc > 10) {
        return turns(argv + 2);
    }
    if (strcmp(m, "press") == 0) {
        SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
        return in_the_way(press, atoi(argv[2]), (DWORD)atoi(argv[3]));
    }
    if (strcmp(m, "noise") == 0 || strcmp(m, "busy") == 0) {
        return in_the_way(m[0] == 'n' ? noise : busy, atoi(argv[2]), (DWORD)atoi(argv[3]));
    }
    if (strcmp(m, "long") == 0 && argc > 4) {
        return from_afar(argv[2], argv[3], argv[4]);
    }
    static char data[2000];
    struct sockaddr_in to = at(argc > 3 ? argv[2] : "", argc > 3 ? argv[3] : "0");
    if (strcmp(m, "tcpexit") == 0) {
        u_long on = 1;
        SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
        ioctlsocket(s, FIONBIO, &on);
        connect(s, (struct sockaddr *)&to, sizeof(to));
        TerminateProcess(GetCurrentProcess(), 0);
    }
    if (strcmp(m, "udpexit") == 0 && argc > 4) {
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        sendto(s, data, atoi(argv[4]), 0, (struct sockaddr *)&to, sizeof(to));
        TerminateProcess(GetCurrentProcess(), 0);
    }
    if (strcmp(m, "udp") == 0 && argc > 5) {
        struct sockaddr_in from = at("0.0.0.0", argv[5]);
        int on = 1;
        SOCKET s = socket(AF_INET, SOCK_DGRAM, 0);
        setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char *)&on, sizeof(on));
        int bound = bind(s, (struct sockaddr *)&from, sizeof(from));
        int sent = sendto(s, data, atoi(argv[4]), 0, (struct sockaddr *)&to, sizeof(to));
        printf("%s\n", bound == 0 && sent > 0 ? "sent" : "not sent");
        Sleep(argc > 6 ? (DWORD)atoi(argv[6]) : 300);
        return 0;
    }
    fprintf(stderr, "attack: see the top of attack.c\n");
    return 2;
}
