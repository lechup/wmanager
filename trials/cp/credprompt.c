// Trial F1's credential prompt in a program of one's own: Windows' prompt (CredUIPromptForWindowsCredentialsW, the
// one that shows the Credential Providers), its answer checked by LogonUserW; prints only what came back, never the
// password. Built by build.sh beside the provider. Usage: credprompt.exe (in the session of the person to ask).
#include <windows.h>
#include <wincred.h>
#include <stdio.h>
#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1
#endif

int wmain(void) {
    CREDUI_INFOW info = {sizeof info, NULL, L"wmanager trial F1", L"A prompt from the employee's own program", NULL};
    ULONG pkg = 0, outSize = 0;
    LPVOID out = NULL;
    BOOL save = FALSE;
    DWORD r = CredUIPromptForWindowsCredentialsW(&info, 0, &pkg, NULL, 0, &out, &outSize, &save, 0);
    FILE *log = _wfopen(L"C:\\Users\\Public\\credprompt.txt", L"a");
    if (!log) return 2;
    fprintf(log, "prompt: %lu, package %lu, %lu bytes\n", r, pkg, outSize);
    if (r == ERROR_SUCCESS) {
        WCHAR user[256], domain[256], pw[256];
        DWORD nu = 256, nd = 256, np = 256;
        if (CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, out, outSize, user, &nu, domain, &nd, pw,
                                            &np)) {
            HANDLE t = NULL;
            WCHAR *name = user, *dom = domain[0] ? domain : NULL, *slash = wcschr(user, L'\\');
            if (slash) { // "COMPUTER\\name": LogonUserW takes the two apart
                *slash = 0;
                dom = user;
                name = slash + 1;
            }
            BOOL ok = LogonUserW(name, dom, pw, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &t);
            if (slash) *slash = L'\\';
            fprintf(log, "unpacked: user %ls, domain %ls; LogonUser %s (%lu)\n", user, domain, ok ? "ok" : "refused",
                    ok ? 0 : GetLastError());
            if (t) CloseHandle(t);
            SecureZeroMemory(pw, sizeof pw);
        } else {
            fprintf(log, "unpack: error %lu\n", GetLastError());
        }
        SecureZeroMemory(out, outSize);
        CoTaskMemFree(out);
    }
    fclose(log);
    return 0;
}
