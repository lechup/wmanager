// Trial F1 of v1.5 (docs/v1.5.md, its results in docs/trials.md): a Credential Provider of one's own, built with
// mingw-w64. It wraps Windows' password provider, adds a field for a code to each of its tiles, and asks the agent's
// side of the trial (trials/cmd/wm2fa, a SYSTEM service) through a local pipe whether the code is right for the tile's
// account before it hands the password provider's serialization on; a filter in the same DLL hides every other
// provider. It is not part of wmanager: requirement 45's parts take over what the trial shows.
//
// Logs to C:\ProgramData\wm-trial-2fa\cp.log where the process may write there (LogonUI's and consent.exe's, as
// SYSTEM); never a password or a code.

#include <windows.h>
#include <credentialprovider.h>
#include <sddl.h>
#include <aclapi.h>
#include <wincred.h>
#include <lm.h>
#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1 // wincred.h of the Windows SDK; not in mingw-w64's
#endif
#include <shlwapi.h>
#include <stdio.h>
#include <new>

// {d1b0691b-b7a7-47c3-94db-9d17e1b5c8ae}
static const CLSID CLSID_Provider = {0xd1b0691b, 0xb7a7, 0x47c3, {0x94, 0xdb, 0x9d, 0x17, 0xe1, 0xb5, 0xc8, 0xae}};
// {9afe7b63-efdf-4817-a5bb-6d6cda5bb57f}
static const CLSID CLSID_Filter = {0x9afe7b63, 0xefdf, 0x4817, {0xa5, 0xbb, 0x6d, 0x6c, 0xda, 0x5b, 0xb5, 0x7f}};
// Windows' password provider, {60b78e88-ead8-445c-9cfd-0b87f74ea6cd}
static const CLSID CLSID_Password = {0x60b78e88, 0xead8, 0x445c, {0x9c, 0xfd, 0x0b, 0x87, 0xf7, 0x4e, 0xa6, 0xcd}};

static LONG g_objects = 0, g_locks = 0;

static void Log(const char *fmt, ...) {
    FILE *f = fopen("C:\\ProgramData\\wm-trial-2fa\\cp.log", "a");
    if (!f) f = fopen("C:\\Users\\Public\\wmtrialcp-user.log", "a"); // the trial only: a program of the person's
    if (!f) return;
    SYSTEMTIME t;
    GetLocalTime(&t);
    char exe[MAX_PATH] = "";
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    fprintf(f, "%02d:%02d:%02d pid %lu %s: ", t.wHour, t.wMinute, t.wSecond, GetCurrentProcessId(),
            PathFindFileNameA(exe));
    va_list a;
    va_start(a, fmt);
    vfprintf(f, fmt, a);
    va_end(a);
    fputc('\n', f);
    fclose(f);
}

static const char *Scenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO s) {
    switch (s) {
    case CPUS_LOGON: return "logon";
    case CPUS_UNLOCK_WORKSTATION: return "unlock";
    case CPUS_CHANGE_PASSWORD: return "change-password";
    case CPUS_CREDUI: return "credui";
    case CPUS_PLAP: return "plap";
    default: return "other";
    }
}

// TrialFail is trial F9's switch, HKLM\SOFTWARE\wm-trial-2fa CpFail (a DWORD), making the provider fail one way to
// see what LogonUI shows then: 1 the provider not made, 2 a scenario declined, 3 no tile, 4 the tiles' count failing.
static DWORD TrialFail() {
    DWORD v = 0, n = sizeof v;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\wm-trial-2fa", L"CpFail", RRF_RT_REG_DWORD, NULL, &v, &n) !=
        ERROR_SUCCESS)
        return 0;
    return v;
}

static bool InConsent() {
    wchar_t exe[MAX_PATH] = L"";
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    return lstrcmpiW(PathFindFileNameW(exe), L"consent.exe") == 0;
}

// ForeignAccount (F9's proposal): a prompt's account of another host, which can't sign in here: its domain named
// (DOMAIN\name, a UPN's suffix, or the serialization's domain), neither this computer's name nor its domain, and no
// account here by that name (ERROR_NONE_MAPPED: any other failure, a DC not reached, isn't taken as foreign). Trial 64
// found it wrong: Windows takes localhost\name, 127.0.0.1\name or any unknown host's name with a local account's name
// and password as that local account, so the name typed can't tell another host's account.
static bool ForeignAccount(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs) {
    wchar_t user[CREDUI_MAX_USERNAME_LENGTH + 1], domain[CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1],
        pw[CREDUI_MAX_PASSWORD_LENGTH + 1];
    DWORD nu = ARRAYSIZE(user), nd = ARRAYSIZE(domain), np = ARRAYSIZE(pw);
    BOOL got = CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, cs->rgbSerialization,
                                               cs->cbSerialization, user, &nu, domain, &nd, pw, &np);
    SecureZeroMemory(pw, sizeof pw);
    if (!got) return false;
    wchar_t dom[256] = L"", name[ARRAYSIZE(user) + ARRAYSIZE(domain) + 2];
    wchar_t *bs = wcschr(user, L'\\'), *at = wcschr(user, L'@');
    if (bs) {
        *bs = 0;
        lstrcpynW(dom, user, ARRAYSIZE(dom));
        *bs = L'\\';
        lstrcpynW(name, user, ARRAYSIZE(name));
    } else if (at) {
        lstrcpynW(dom, at + 1, ARRAYSIZE(dom));
        lstrcpynW(name, user, ARRAYSIZE(name));
    } else {
        lstrcpynW(dom, domain, ARRAYSIZE(dom));
        _snwprintf(name, ARRAYSIZE(name), L"%ls\\%ls", domain, user);
        name[ARRAYSIZE(name) - 1] = 0;
    }
    if (!dom[0] || !lstrcmpW(dom, L".")) return false;
    wchar_t here[256];
    COMPUTER_NAME_FORMAT kinds[] = {ComputerNameNetBIOS, ComputerNameDnsHostname, ComputerNameDnsDomain};
    for (COMPUTER_NAME_FORMAT k : kinds) {
        DWORD nh = ARRAYSIZE(here);
        if (GetComputerNameExW(k, here, &nh) && here[0] && !lstrcmpiW(dom, here)) return false;
    }
    LPWSTR joined = NULL;
    NETSETUP_JOIN_STATUS js;
    if (NetGetJoinInformation(NULL, &joined, &js) == NERR_Success) {
        bool same = js == NetSetupDomainName && joined && !lstrcmpiW(dom, joined);
        NetApiBufferFree(joined);
        if (same) return false;
    }
    BYTE sidBuf[SECURITY_MAX_SID_SIZE];
    DWORD ns = sizeof sidBuf, ndom = ARRAYSIZE(domain);
    SID_NAME_USE use;
    if (LookupAccountNameW(NULL, name, sidBuf, &ns, domain, &ndom, &use)) return false;
    DWORD e = GetLastError();
    Log("credui: the account's domain %ls, its lookup %lu", dom, e);
    return e == ERROR_NONE_MAPPED;
}

// AskAgent sends "<SID>\t<code>\n" to the agent's pipe; true only for its "ok". Fails closed: no agent, no sign-in.
static bool AskAgent(const wchar_t *sid, const wchar_t *code, char *why, size_t whyLen) {
    snprintf(why, whyLen, "no agent");
    char line[256];
    int n = snprintf(line, sizeof line, "%ls\t%ls\n", sid, code);
    if (n <= 0 || n >= (int)sizeof line) return false;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 3 && h == INVALID_HANDLE_VALUE; i++) {
        // identification only: a server can't act as LogonUI's SYSTEM with this provider's token
        h = CreateFileW(L"\\\\.\\pipe\\wmtrial-2fa", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            DWORD e = GetLastError();
            snprintf(why, whyLen, "no agent (%lu)", e);
            if (e != ERROR_PIPE_BUSY && e != ERROR_FILE_NOT_FOUND) return false;
            WaitNamedPipeW(L"\\\\.\\pipe\\wmtrial-2fa", 1000);
        }
    }
    if (h == INVALID_HANDLE_VALUE) return false;
    // the agent's pipe is SYSTEM's: one made by another account (its owner) answers nothing here (found in the
    // trials' review: an account could make an instance of its own when the pipe's list let it)
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR psd = NULL;
    DWORD se = GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &psd);
    bool system = se == ERROR_SUCCESS && owner && IsWellKnownSid(owner, WinLocalSystemSid);
    if (psd) LocalFree(psd);
    if (!system) {
        snprintf(why, whyLen, "no agent (the pipe isn't SYSTEM's: %lu)", se);
        CloseHandle(h);
        return false;
    }
    DWORD done = 0;
    bool ok = false;
    if (WriteFile(h, line, (DWORD)n, &done, NULL) && done == (DWORD)n) {
        char reply[64] = "";
        if (ReadFile(h, reply, sizeof reply - 1, &done, NULL) && done > 0) {
            reply[done] = 0;
            char *nl = strchr(reply, '\n');
            if (nl) *nl = 0;
            ok = strcmp(reply, "ok") == 0;
            snprintf(why, whyLen, "%s", reply);
        }
    }
    SecureZeroMemory(line, sizeof line);
    CloseHandle(h);
    return ok;
}

// Events: the password provider's credential tells LogonUI of its fields' changes with its own pointer; LogonUI
// knows only the wrapper, so the events are passed on with the wrapper in its place.
class EventsProxy : public ICredentialProviderCredentialEvents2 {
    LONG ref_ = 1;
    ICredentialProviderCredentialEvents *outer_;
    ICredentialProviderCredentialEvents2 *outer2_ = NULL;
    ICredentialProviderCredential *wrapper_; // not held: the wrapper holds this proxy
public:
    EventsProxy(ICredentialProviderCredentialEvents *outer, ICredentialProviderCredential *wrapper)
        : outer_(outer), wrapper_(wrapper) {
        outer_->AddRef();
        outer_->QueryInterface(IID_PPV_ARGS(&outer2_));
        InterlockedIncrement(&g_objects);
    }
    virtual ~EventsProxy() {
        if (outer2_) outer2_->Release();
        outer_->Release();
        InterlockedDecrement(&g_objects);
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) {
        if (riid == IID_IUnknown || riid == __uuidof(ICredentialProviderCredentialEvents) ||
            (riid == __uuidof(ICredentialProviderCredentialEvents2) && outer2_)) {
            *ppv = static_cast<ICredentialProviderCredentialEvents2 *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&ref_); }
    IFACEMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&ref_);
        if (!r) delete this;
        return r;
    }
    IFACEMETHODIMP SetFieldState(ICredentialProviderCredential *, DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE s) {
        return outer_->SetFieldState(wrapper_, id, s);
    }
    IFACEMETHODIMP SetFieldInteractiveState(ICredentialProviderCredential *, DWORD id,
                                            CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE s) {
        return outer_->SetFieldInteractiveState(wrapper_, id, s);
    }
    IFACEMETHODIMP SetFieldString(ICredentialProviderCredential *, DWORD id, LPCWSTR v) {
        return outer_->SetFieldString(wrapper_, id, v);
    }
    IFACEMETHODIMP SetFieldCheckbox(ICredentialProviderCredential *, DWORD id, BOOL c, LPCWSTR l) {
        return outer_->SetFieldCheckbox(wrapper_, id, c, l);
    }
    IFACEMETHODIMP SetFieldBitmap(ICredentialProviderCredential *, DWORD id, HBITMAP b) {
        return outer_->SetFieldBitmap(wrapper_, id, b);
    }
    IFACEMETHODIMP SetFieldComboBoxSelectedItem(ICredentialProviderCredential *, DWORD id, DWORD i) {
        return outer_->SetFieldComboBoxSelectedItem(wrapper_, id, i);
    }
    IFACEMETHODIMP DeleteFieldComboBoxItem(ICredentialProviderCredential *, DWORD id, DWORD i) {
        return outer_->DeleteFieldComboBoxItem(wrapper_, id, i);
    }
    IFACEMETHODIMP AppendFieldComboBoxItem(ICredentialProviderCredential *, DWORD id, LPCWSTR s) {
        return outer_->AppendFieldComboBoxItem(wrapper_, id, s);
    }
    IFACEMETHODIMP SetFieldSubmitButton(ICredentialProviderCredential *, DWORD id, DWORD adj) {
        return outer_->SetFieldSubmitButton(wrapper_, id, adj);
    }
    IFACEMETHODIMP OnCreatingWindow(HWND *h) { return outer_->OnCreatingWindow(h); }
    IFACEMETHODIMP BeginFieldUpdates() { return outer2_ ? outer2_->BeginFieldUpdates() : E_NOTIMPL; }
    IFACEMETHODIMP EndFieldUpdates() { return outer2_ ? outer2_->EndFieldUpdates() : E_NOTIMPL; }
    IFACEMETHODIMP SetFieldOptions(ICredentialProviderCredential *, DWORD id, CREDENTIAL_PROVIDER_CREDENTIAL_FIELD_OPTIONS o) {
        return outer2_ ? outer2_->SetFieldOptions(wrapper_, id, o) : E_NOTIMPL;
    }
};

// Credential wraps one of the password provider's tiles and adds the code field after its fields.
class Credential : public ICredentialProviderCredential2 {
    LONG ref_ = 1;
    ICredentialProviderCredential *inner_;
    ICredentialProviderCredential2 *inner2_ = NULL;
    DWORD codeField_;
    bool asks_; // the code is asked in this scenario
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus_;
    wchar_t code_[32] = L""; // a TOTP code, or a recovery code with its dashes (F5)
    ICredentialProviderCredentialEvents *events_ = NULL;
    EventsProxy *proxy_ = NULL;
public:
    Credential(ICredentialProviderCredential *inner, DWORD codeField, CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus)
        : inner_(inner), codeField_(codeField), cpus_(cpus) {
        inner_->AddRef();
        inner_->QueryInterface(IID_PPV_ARGS(&inner2_));
        asks_ = cpus != CPUS_CHANGE_PASSWORD;
        InterlockedIncrement(&g_objects);
    }
    virtual ~Credential() {
        SecureZeroMemory(code_, sizeof code_);
        if (proxy_) proxy_->Release();
        if (events_) events_->Release();
        if (inner2_) inner2_->Release();
        inner_->Release();
        InterlockedDecrement(&g_objects);
    }
    bool Wraps(ICredentialProviderCredential *c) { return c == inner_; }
    IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) {
        if (riid == IID_IUnknown || riid == __uuidof(ICredentialProviderCredential) ||
            (riid == __uuidof(ICredentialProviderCredential2) && inner2_)) {
            *ppv = static_cast<ICredentialProviderCredential2 *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&ref_); }
    IFACEMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&ref_);
        if (!r) delete this;
        return r;
    }
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents *e) {
        UnAdvise();
        events_ = e;
        events_->AddRef();
        proxy_ = new (std::nothrow) EventsProxy(e, this);
        return proxy_ ? inner_->Advise(proxy_) : E_OUTOFMEMORY;
    }
    IFACEMETHODIMP UnAdvise() {
        HRESULT hr = inner_->UnAdvise();
        if (proxy_) { proxy_->Release(); proxy_ = NULL; }
        if (events_) { events_->Release(); events_ = NULL; }
        return hr;
    }
    IFACEMETHODIMP SetSelected(BOOL *autoLogon) { return inner_->SetSelected(autoLogon); }
    IFACEMETHODIMP SetDeselected() {
        SecureZeroMemory(code_, sizeof code_);
        if (events_) events_->SetFieldString(this, codeField_, L"");
        return inner_->SetDeselected();
    }
    IFACEMETHODIMP GetFieldState(DWORD id, CREDENTIAL_PROVIDER_FIELD_STATE *s, CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE *is) {
        if (id == codeField_) {
            *s = asks_ ? CPFS_DISPLAY_IN_SELECTED_TILE : CPFS_HIDDEN;
            *is = CPFIS_NONE;
            return S_OK;
        }
        return inner_->GetFieldState(id, s, is);
    }
    IFACEMETHODIMP GetStringValue(DWORD id, LPWSTR *v) {
        if (id == codeField_) return SHStrDupW(code_, v);
        return inner_->GetStringValue(id, v);
    }
    IFACEMETHODIMP GetBitmapValue(DWORD id, HBITMAP *b) { return inner_->GetBitmapValue(id, b); }
    IFACEMETHODIMP GetCheckboxValue(DWORD id, BOOL *c, LPWSTR *l) { return inner_->GetCheckboxValue(id, c, l); }
    IFACEMETHODIMP GetSubmitButtonValue(DWORD id, DWORD *adj) { return inner_->GetSubmitButtonValue(id, adj); }
    IFACEMETHODIMP GetComboBoxValueCount(DWORD id, DWORD *n, DWORD *sel) { return inner_->GetComboBoxValueCount(id, n, sel); }
    IFACEMETHODIMP GetComboBoxValueAt(DWORD id, DWORD i, LPWSTR *v) { return inner_->GetComboBoxValueAt(id, i, v); }
    IFACEMETHODIMP SetStringValue(DWORD id, LPCWSTR v) {
        if (id == codeField_) {
            lstrcpynW(code_, v ? v : L"", ARRAYSIZE(code_));
            return S_OK;
        }
        return inner_->SetStringValue(id, v);
    }
    IFACEMETHODIMP SetCheckboxValue(DWORD id, BOOL c) { return inner_->SetCheckboxValue(id, c); }
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD id, DWORD i) { return inner_->SetComboBoxSelectedValue(id, i); }
    IFACEMETHODIMP CommandLinkClicked(DWORD id) { return inner_->CommandLinkClicked(id); }
    // GetSerialization lets the password provider make its serialization first, then checks the code for the
    // account in it (the tile's SID is only logged beside: a prompt's tile with a typed name has none), and hands it
    // on only when the agent says the code is right.
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *r, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs,
                                    LPWSTR *status, CREDENTIAL_PROVIDER_STATUS_ICON *icon) {
        HRESULT hr = inner_->GetSerialization(r, cs, status, icon);
        Log("%s: the password provider's serialization: hr %#lx, response %d, %lu bytes", Scenario(cpus_), hr, (int)*r,
            SUCCEEDED(hr) ? cs->cbSerialization : 0);
        if (!asks_ || FAILED(hr) || *r != CPGSR_RETURN_CREDENTIAL_FINISHED) return hr;
        if (cpus_ == CPUS_CREDUI && !InConsent() && ForeignAccount(cs)) {
            Log("credui: another host's account, passed on unchecked");
            return hr;
        }
        wchar_t sid[192] = L"", tileSid[192] = L"";
        LPWSTR ts = NULL;
        if (inner2_ && SUCCEEDED(inner2_->GetUserSid(&ts)) && ts) {
            lstrcpynW(tileSid, ts, ARRAYSIZE(tileSid));
            CoTaskMemFree(ts);
        }
        AccountOf(cs, sid, ARRAYSIZE(sid));
        char why[64] = "no account";
        bool ok = sid[0] && AskAgent(sid, code_, why, sizeof why);
        Log("%s: the account %ls (the tile's %ls), the agent: %s", Scenario(cpus_), sid[0] ? sid : L"unknown",
            tileSid[0] ? tileSid : L"none", why);
        SecureZeroMemory(code_, sizeof code_);
        if (events_) events_->SetFieldString(this, codeField_, L"");
        if (ok) return hr;
        if (*status) {
            CoTaskMemFree(*status);
            *status = NULL;
        }
        SecureZeroMemory(cs->rgbSerialization, cs->cbSerialization);
        CoTaskMemFree(cs->rgbSerialization);
        cs->rgbSerialization = NULL;
        cs->cbSerialization = 0;
        *r = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        SHStrDupW(L"wmtrial: the code isn't right (Kod nieprawidłowy)", status);
        *icon = CPSI_ERROR;
        return S_OK;
    }
    // AccountOf finds the SID of the account a serialization signs in, its password unpacked into a buffer zeroed after.
    static void AccountOf(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs, wchar_t *sid, size_t n) {
        wchar_t user[CREDUI_MAX_USERNAME_LENGTH + 1], domain[CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1],
            pw[CREDUI_MAX_PASSWORD_LENGTH + 1];
        DWORD nu = ARRAYSIZE(user), nd = ARRAYSIZE(domain), np = ARRAYSIZE(pw);
        BOOL got = CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, cs->rgbSerialization, cs->cbSerialization,
                                                   user, &nu, domain, &nd, pw, &np);
        SecureZeroMemory(pw, sizeof pw);
        if (!got) {
            Log("the serialization's account: not unpacked (%lu)", GetLastError());
            return;
        }
        wchar_t name[ARRAYSIZE(user) + ARRAYSIZE(domain) + 2];
        if (domain[0] && !wcschr(user, L'\\') && !wcschr(user, L'@'))
            _snwprintf(name, ARRAYSIZE(name), L"%ls\\%ls", domain, user);
        else
            lstrcpynW(name, user, ARRAYSIZE(name));
        name[ARRAYSIZE(name) - 1] = 0;
        BYTE sidBuf[SECURITY_MAX_SID_SIZE];
        DWORD ns = sizeof sidBuf, ndom = ARRAYSIZE(domain);
        SID_NAME_USE use;
        LPWSTR str = NULL;
        if (LookupAccountNameW(NULL, name, sidBuf, &ns, domain, &ndom, &use) && ConvertSidToStringSidW(sidBuf, &str)) {
            lstrcpynW(sid, str, (int)n);
            LocalFree(str);
        } else {
            Log("the serialization's account %ls: not found (%lu)", name, GetLastError());
        }
    }
    IFACEMETHODIMP ReportResult(NTSTATUS st, NTSTATUS sub, LPWSTR *status, CREDENTIAL_PROVIDER_STATUS_ICON *icon) {
        Log("%s: result %#lx/%#lx", Scenario(cpus_), (unsigned long)st, (unsigned long)sub);
        return inner_->ReportResult(st, sub, status, icon);
    }
    IFACEMETHODIMP GetUserSid(LPWSTR *sid) { return inner2_ ? inner2_->GetUserSid(sid) : E_NOTIMPL; }
};

class Provider : public ICredentialProvider, public ICredentialProviderSetUserArray {
    LONG ref_ = 1;
    ICredentialProvider *inner_ = NULL;
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus_ = CPUS_INVALID;
    DWORD innerFields_ = 0;
    Credential **creds_ = NULL;
    DWORD ncreds_ = 0;
    void Clear() {
        for (DWORD i = 0; i < ncreds_; i++) creds_[i]->Release();
        delete[] creds_;
        creds_ = NULL;
        ncreds_ = 0;
    }
public:
    Provider() { InterlockedIncrement(&g_objects); }
    virtual ~Provider() {
        Clear();
        if (inner_) inner_->Release();
        InterlockedDecrement(&g_objects);
    }
    HRESULT Init() {
        HRESULT hr = CoCreateInstance(CLSID_Password, NULL, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&inner_));
        Log("provider made, the password provider: hr %#lx", hr);
        return hr;
    }
    IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) {
        if (riid == IID_IUnknown || riid == __uuidof(ICredentialProvider)) {
            *ppv = static_cast<ICredentialProvider *>(this);
        } else if (riid == __uuidof(ICredentialProviderSetUserArray)) {
            *ppv = static_cast<ICredentialProviderSetUserArray *>(this);
        } else {
            *ppv = NULL;
            return E_NOINTERFACE;
        }
        AddRef();
        return S_OK;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&ref_); }
    IFACEMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&ref_);
        if (!r) delete this;
        return r;
    }
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD flags) {
        cpus_ = cpus;
        if (TrialFail() == 2) {
            Log("F9: scenario %s declined", Scenario(cpus));
            return E_NOTIMPL;
        }
        HRESULT hr = inner_->SetUsageScenario(cpus, flags);
        DWORD n = 0;
        if (SUCCEEDED(hr)) inner_->GetFieldDescriptorCount(&n);
        innerFields_ = n;
        Log("scenario %s (flags %#lx): the password provider hr %#lx, %lu fields", Scenario(cpus), flags, hr, n);
        return hr;
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs) {
        // a remote sign-in's credential, sent here by the filter: given to the password provider as its own
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION c = *cs;
        if (c.clsidCredentialProvider == CLSID_Provider) c.clsidCredentialProvider = CLSID_Password;
        HRESULT hr = inner_->SetSerialization(&c);
        Log("%s: a serialization given (%lu bytes): the password provider hr %#lx", Scenario(cpus_),
            cs->cbSerialization, hr);
        return hr;
    }
    IFACEMETHODIMP Advise(ICredentialProviderEvents *e, UINT_PTR ctx) { return inner_->Advise(e, ctx); }
    IFACEMETHODIMP UnAdvise() { return inner_->UnAdvise(); }
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD *n) {
        *n = innerFields_ + 1;
        return S_OK;
    }
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD i, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR **d) {
        if (i < innerFields_) return inner_->GetFieldDescriptorAt(i, d);
        if (i != innerFields_) return E_INVALIDARG;
        CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR *f =
            (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR *)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
        if (!f) return E_OUTOFMEMORY;
        ZeroMemory(f, sizeof *f);
        f->dwFieldID = i;
        f->cpft = CPFT_EDIT_TEXT;
        HRESULT hr = SHStrDupW(L"Code (Kod)", &f->pszLabel);
        if (FAILED(hr)) {
            CoTaskMemFree(f);
            return hr;
        }
        *d = f;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialCount(DWORD *count, DWORD *def, BOOL *autoLogon) {
        DWORD tf = TrialFail();
        if (tf == 3 || tf == 4) {
            Log("F9: %s: %s", Scenario(cpus_), tf == 3 ? "no tile" : "the count failing");
            *count = 0;
            *def = CREDENTIAL_PROVIDER_NO_DEFAULT;
            *autoLogon = FALSE;
            Clear();
            return tf == 3 ? S_OK : E_FAIL;
        }
        HRESULT hr = inner_->GetCredentialCount(count, def, autoLogon);
        if (FAILED(hr)) return hr;
        Credential **next = new (std::nothrow) Credential *[*count ? *count : 1];
        if (!next) return E_OUTOFMEMORY;
        for (DWORD i = 0; i < *count; i++) {
            ICredentialProviderCredential *c = NULL;
            next[i] = NULL;
            if (SUCCEEDED(inner_->GetCredentialAt(i, &c)) && c) {
                for (DWORD j = 0; j < ncreds_ && !next[i]; j++)
                    if (creds_[j] && creds_[j]->Wraps(c)) {
                        next[i] = creds_[j];
                        next[i]->AddRef();
                    }
                if (!next[i]) next[i] = new (std::nothrow) Credential(c, innerFields_, cpus_);
                c->Release();
            }
            if (!next[i]) {
                for (DWORD j = 0; j < i; j++) next[j]->Release();
                delete[] next;
                return E_OUTOFMEMORY;
            }
        }
        Clear();
        creds_ = next;
        ncreds_ = *count;
        Log("%s: %lu tiles (default %lu, automatic %d)", Scenario(cpus_), *count, *def, *autoLogon);
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialAt(DWORD i, ICredentialProviderCredential **c) {
        if (i >= ncreds_) return E_INVALIDARG;
        *c = creds_[i];
        (*c)->AddRef();
        return S_OK;
    }
    IFACEMETHODIMP SetUserArray(ICredentialProviderUserArray *users) {
        ICredentialProviderSetUserArray *s = NULL;
        HRESULT hr = inner_->QueryInterface(IID_PPV_ARGS(&s));
        if (SUCCEEDED(hr)) {
            hr = s->SetUserArray(users);
            s->Release();
        }
        return hr;
    }
};

// ProviderFilter leaves only this provider in the sign-in, the unlock, a password's change and the credential prompts, and
// sends a remote sign-in's credential (Remote Desktop's, with Network Level Authentication) to it.
class ProviderFilter : public ICredentialProviderFilter {
    LONG ref_ = 1;
public:
    ProviderFilter() { InterlockedIncrement(&g_objects); }
    virtual ~ProviderFilter() { InterlockedDecrement(&g_objects); }
    IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) {
        if (riid == IID_IUnknown || riid == __uuidof(ICredentialProviderFilter)) {
            *ppv = static_cast<ICredentialProviderFilter *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&ref_); }
    IFACEMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&ref_);
        if (!r) delete this;
        return r;
    }
    IFACEMETHODIMP Filter(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD flags, GUID *clsids, BOOL *allow, DWORD n) {
        int kept = 0;
        // every scenario, the pre-logon access one (PLAP, "Network sign-in") too: a scenario left out keeps Windows'
        // password tile there (found in the trials' review)
        for (DWORD i = 0; i < n; i++) {
            allow[i] = clsids[i] == CLSID_Provider;
            kept += allow[i] ? 1 : 0;
        }
        Log("filter %s (flags %#lx): %lu providers, %d kept", Scenario(cpus), flags, n, kept);
        return S_OK;
    }
    IFACEMETHODIMP UpdateRemoteCredential(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *in,
                                          CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *out) {
        if (!in || !in->cbSerialization) return E_NOTIMPL;
        out->rgbSerialization = (BYTE *)CoTaskMemAlloc(in->cbSerialization);
        if (!out->rgbSerialization) return E_OUTOFMEMORY;
        CopyMemory(out->rgbSerialization, in->rgbSerialization, in->cbSerialization);
        out->cbSerialization = in->cbSerialization;
        out->ulAuthenticationPackage = in->ulAuthenticationPackage;
        out->clsidCredentialProvider = CLSID_Provider;
        Log("filter: a remote credential (%lu bytes) sent to this provider", in->cbSerialization);
        return S_OK;
    }
};

class Factory : public IClassFactory {
    LONG ref_ = 1;
    CLSID clsid_;
public:
    Factory(REFCLSID c) : clsid_(c) {}
    virtual ~Factory() {}
    IFACEMETHODIMP QueryInterface(REFIID riid, void **ppv) {
        if (riid == IID_IUnknown || riid == IID_IClassFactory) {
            *ppv = static_cast<IClassFactory *>(this);
            AddRef();
            return S_OK;
        }
        *ppv = NULL;
        return E_NOINTERFACE;
    }
    IFACEMETHODIMP_(ULONG) AddRef() { return InterlockedIncrement(&ref_); }
    IFACEMETHODIMP_(ULONG) Release() {
        LONG r = InterlockedDecrement(&ref_);
        if (!r) delete this;
        return r;
    }
    IFACEMETHODIMP CreateInstance(IUnknown *outer, REFIID riid, void **ppv) {
        *ppv = NULL;
        if (outer) return CLASS_E_NOAGGREGATION;
        if (clsid_ == CLSID_Filter) {
            ProviderFilter *f = new (std::nothrow) ProviderFilter();
            if (!f) return E_OUTOFMEMORY;
            HRESULT hr = f->QueryInterface(riid, ppv);
            f->Release();
            return hr;
        }
        if (TrialFail() == 1) {
            Log("F9: the provider not made");
            return E_FAIL;
        }
        Provider *p = new (std::nothrow) Provider();
        if (!p) return E_OUTOFMEMORY;
        HRESULT hr = p->Init();
        if (SUCCEEDED(hr)) hr = p->QueryInterface(riid, ppv);
        p->Release();
        return hr;
    }
    IFACEMETHODIMP LockServer(BOOL lock) {
        if (lock) InterlockedIncrement(&g_locks);
        else InterlockedDecrement(&g_locks);
        return S_OK;
    }
};

extern "C" HRESULT __stdcall DllGetClassObject(REFCLSID clsid, REFIID riid, void **ppv) {
    *ppv = NULL;
    if (clsid != CLSID_Provider && clsid != CLSID_Filter) return CLASS_E_CLASSNOTAVAILABLE;
    Factory *f = new (std::nothrow) Factory(clsid);
    if (!f) return E_OUTOFMEMORY;
    HRESULT hr = f->QueryInterface(riid, ppv);
    f->Release();
    return hr;
}

extern "C" HRESULT __stdcall DllCanUnloadNow() { return (g_objects == 0 && g_locks == 0) ? S_OK : S_FALSE; }

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(inst);
    return TRUE;
}
