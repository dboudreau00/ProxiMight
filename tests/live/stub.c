/*
 * stub.c: a library that only says that it was loaded. tests/live/redirect.ps1 puts it
 * beside the program under the name of every library the program uses. None may run.
 */
#include <windows.h>

#include <string.h>

BOOL WINAPI DllMain(HINSTANCE self, DWORD why, LPVOID reserved) {
    (void)reserved;
    if (why == DLL_PROCESS_ATTACH) {
        char name[MAX_PATH + 2], list[MAX_PATH + 16];
        DWORD n = GetModuleFileNameA(self, name, MAX_PATH), done;
        lstrcpynA(list, name, MAX_PATH);
        char *slash = strrchr(list, '\\');
        lstrcpyA(slash != NULL ? slash + 1 : list, "planted.txt");
        name[n] = '\r';
        name[n + 1] = '\n';
        HANDLE f = CreateFileA(list, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_ALWAYS, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            WriteFile(f, name, n + 2, &done, NULL);
            CloseHandle(f);
        }
    }
    return TRUE;
}
