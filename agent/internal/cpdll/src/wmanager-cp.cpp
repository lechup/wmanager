// wmanager-cp.dll, wmanager's Credential Provider (v1.5, requirement 45, part 45b; docs/v1.5.md "The provider and the
// agent", docs/agent.md "The second factor"), built with mingw-w64 (build.sh) and embedded in wmanager-agent.exe,
// which writes it out and registers it. It wraps Windows' password provider, adds a field for the code to each of its
// tiles, and asks the agent through its pipe, for the account the password provider's serialization names, before it
// hands that serialization on; a filter in the same DLL keeps no other provider. It holds no secret and decides
// nothing: no agent, or an agent that isn't SYSTEM's, means no sign-in. It logs nothing (the agent logs each ask).
// Grown from trial F1's (trials/cp, docs/trials.md trials 58 to 64).

#include <windows.h>
#include <credentialprovider.h>
#include <sddl.h>
#include <aclapi.h>
#include <wincred.h>
#ifndef CRED_PACK_PROTECTED_CREDENTIALS
#define CRED_PACK_PROTECTED_CREDENTIALS 0x1 // wincred.h of the Windows SDK; not in mingw-w64's
#endif
#include <shlwapi.h>
#include <stdio.h>
#include <string.h>
#include <new>

// {d1b0691b-b7a7-47c3-94db-9d17e1b5c8ae}
static const CLSID CLSID_Provider = {0xd1b0691b, 0xb7a7, 0x47c3, {0x94, 0xdb, 0x9d, 0x17, 0xe1, 0xb5, 0xc8, 0xae}};
// {9afe7b63-efdf-4817-a5bb-6d6cda5bb57f}
static const CLSID CLSID_Filter = {0x9afe7b63, 0xefdf, 0x4817, {0xa5, 0xbb, 0x6d, 0x6c, 0xda, 0x5b, 0xb5, 0x7f}};
// Windows' password provider, {60b78e88-ead8-445c-9cfd-0b87f74ea6cd}
static const CLSID CLSID_Password = {0x60b78e88, 0xead8, 0x445c, {0x9c, 0xfd, 0x0b, 0x87, 0xf7, 0x4e, 0xa6, 0xcd}};

static LONG g_objects = 0, g_locks = 0;

// The agent's pipes (agent/internal/secondfactor: PipeSystem, PipePrograms, the request's form, MaxRequest), under the
// prefix only the administrators, SYSTEM among them, make pipes in, so no signed-in account takes their names: the
// sign-in's, UAC's and a PLAP's, SYSTEM's alone (LogonUI, consent.exe), and the programs' prompts'.
static const wchar_t kPipeSystem[] = L"\\\\.\\pipe\\ProtectedPrefix\\Administrators\\wmanager-2fa";
static const wchar_t kPipePrograms[] = L"\\\\.\\pipe\\ProtectedPrefix\\Administrators\\wmanager-2fa-programs";
static const int kMaxRequest = 2048, kMaxReply = 1024;
static const DWORD kAskTime = 15000; // the agent's own bound is 10 seconds

// The words the agent writes for the computer's language when it registers the provider, English without them.
static const wchar_t kWordsKey[] = L"SOFTWARE\\wmanager\\SecondFactor";

static void Words(const wchar_t *name, const wchar_t *fallback, wchar_t *out, DWORD n) {
    DWORD bytes = n * sizeof(wchar_t);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, kWordsKey, name, RRF_RT_REG_SZ, NULL, out, &bytes) != ERROR_SUCCESS || !out[0])
        lstrcpynW(out, fallback, (int)n);
}

static const char *Scenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO s) {
    switch (s) {
    case CPUS_LOGON: return "logon";
    case CPUS_UNLOCK_WORKSTATION: return "unlock";
    case CPUS_CHANGE_PASSWORD: return "change-password";
    case CPUS_CREDUI: return "credui";
    case CPUS_PLAP: return "plap";
    default: return NULL;
    }
}

// Utf8 appends a text as UTF-8, false when it isn't one to send: not UTF-16, a control character (the request's
// separators among them) or no room left.
static bool Utf8(const wchar_t *s, char *out, int *len, int cap) {
    for (const wchar_t *c = s; *c; c++)
        if (*c < 0x20 || *c == 0x7f) return false;
    if (!*s) return true;
    int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, s, -1, out + *len, cap - *len, NULL, NULL);
    if (n <= 0) return false;
    *len += n - 1; // without its zero
    return true;
}

// Account is the account the password provider's serialization signs in, as it names it: its user and domain,
// the password unpacked into a buffer zeroed after.
static bool Account(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs, wchar_t *user, DWORD nu, wchar_t *domain,
                    DWORD nd) {
    wchar_t pw[CREDUI_MAX_PASSWORD_LENGTH + 1];
    DWORD np = ARRAYSIZE(pw);
    BOOL got = CredUnPackAuthenticationBufferW(CRED_PACK_PROTECTED_CREDENTIALS, cs->rgbSerialization,
                                               cs->cbSerialization, user, &nu, domain, &nd, pw, &np);
    SecureZeroMemory(pw, sizeof pw);
    return got && user[0];
}

// Io runs one overlapped read or write on the pipe, within the ask's time.
static bool Io(HANDLE h, bool write, void *buf, DWORD n, DWORD *done, DWORD until) {
    OVERLAPPED o = {};
    o.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!o.hEvent) return false;
    BOOL ok = write ? WriteFile(h, buf, n, NULL, &o) : ReadFile(h, buf, n, NULL, &o);
    if (!ok && GetLastError() == ERROR_IO_PENDING) {
        DWORD now = GetTickCount();
        DWORD left = (int)(until - now) > 0 ? until - now : 0;
        if (WaitForSingleObject(o.hEvent, left) != WAIT_OBJECT_0) {
            CancelIoEx(h, &o);
            GetOverlappedResult(h, &o, done, TRUE);
            CloseHandle(o.hEvent);
            return false;
        }
        ok = TRUE;
    }
    if (ok) ok = GetOverlappedResult(h, &o, done, FALSE);
    CloseHandle(o.hEvent);
    return ok != FALSE;
}

// AsSystem: whether this process runs as SYSTEM (LogonUI, consent.exe), so asks through the sign-in's pipe.
static bool AsSystem() {
    HANDLE t;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t)) return false;
    union {
        TOKEN_USER user;
        BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    } u;
    DWORD n = 0;
    bool system = GetTokenInformation(t, TokenUser, &u, sizeof u, &n) && IsWellKnownSid(u.user.User.Sid, WinLocalSystemSid);
    CloseHandle(t);
    return system;
}

// AskAgent sends "1\t<scenario>\t<user>\t<domain>\t<code>\n" to the agent's pipe and reads its answer: true only for
// "ok\n"; a refusal's message (the agent's, in the computer's language) in msg. Fails closed: no agent, an agent
// whose pipe isn't SYSTEM's, or no answer in its time, no sign-in.
static bool AskAgent(const char *scenario, const wchar_t *user, const wchar_t *domain, const wchar_t *code,
                     wchar_t *msg, DWORD msgLen) {
    Words(L"NoAgent", L"wmanager's agent isn't answering: the sign-in can't be checked.", msg, msgLen);
    char line[kMaxRequest + 1];
    int n = snprintf(line, sizeof line, "1\t%s\t", scenario);
    bool formed = n > 0 && Utf8(user, line, &n, kMaxRequest);
    if (formed && n + 1 < kMaxRequest) line[n++] = '\t';
    formed = formed && Utf8(domain, line, &n, kMaxRequest);
    if (formed && n + 1 < kMaxRequest) line[n++] = '\t';
    formed = formed && Utf8(code, line, &n, kMaxRequest);
    if (!formed || n + 1 >= kMaxRequest) {
        SecureZeroMemory(line, sizeof line);
        Words(L"BadRequest", L"The name or the code can't be checked.", msg, msgLen);
        return false;
    }
    line[n++] = '\n';
    DWORD until = GetTickCount() + kAskTime;
    const wchar_t *pipe = AsSystem() ? kPipeSystem : kPipePrograms;
    HANDLE h = INVALID_HANDLE_VALUE;
    for (int i = 0; i < 6 && h == INVALID_HANDLE_VALUE; i++) {
        // identification only: the agent can't act as LogonUI's SYSTEM, nor as the account whose prompt this is
        h = CreateFileW(pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING,
                        FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, NULL);
        if (h != INVALID_HANDLE_VALUE) break;
        DWORD e = GetLastError();
        if (e == ERROR_PIPE_BUSY) WaitNamedPipeW(pipe, 1000);
        else if (e == ERROR_FILE_NOT_FOUND) Sleep(500); // the agent starting again (its restart takes 2 seconds)
        else break;
    }
    if (h == INVALID_HANDLE_VALUE) {
        SecureZeroMemory(line, sizeof line);
        return false;
    }
    // The agent's pipe is SYSTEM's: one another account made answers nothing here
    PSID owner = NULL;
    PSECURITY_DESCRIPTOR psd = NULL;
    DWORD se = GetSecurityInfo(h, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &owner, NULL, NULL, NULL, &psd);
    bool system = se == ERROR_SUCCESS && owner && IsWellKnownSid(owner, WinLocalSystemSid);
    if (psd) LocalFree(psd);
    bool ok = false;
    DWORD done = 0;
    if (system && Io(h, true, line, (DWORD)n, &done, until) && done == (DWORD)n) {
        char reply[kMaxReply + 1];
        int got = 0;
        while (got < kMaxReply && !memchr(reply, '\n', got)) {
            if (!Io(h, false, reply + got, kMaxReply - got, &done, until) || !done) break;
            got += (int)done;
        }
        reply[got] = 0;
        char *nl = (char *)memchr(reply, '\n', got);
        if (nl) {
            *nl = 0;
            if (!strcmp(reply, "ok")) {
                ok = true;
            } else if (!strncmp(reply, "no\t", 3)) {
                char *text = strchr(reply + 3, '\t');
                if (text && text[1] && MultiByteToWideChar(CP_UTF8, 0, text + 1, -1, msg, (int)msgLen) <= 0)
                    msg[0] = 0;
            }
        }
    }
    SecureZeroMemory(line, sizeof line);
    CloseHandle(h);
    if (!ok && !msg[0]) Words(L"NoAgent", L"wmanager's agent isn't answering: the sign-in can't be checked.", msg, msgLen);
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
    // GetSerialization lets the password provider make its serialization first, then asks the agent for the account
    // in it (not the tile's: a prompt's tile with a typed name has no SID), and hands it on only on the agent's "ok".
    IFACEMETHODIMP GetSerialization(CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE *r, CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs,
                                    LPWSTR *status, CREDENTIAL_PROVIDER_STATUS_ICON *icon) {
        HRESULT hr = inner_->GetSerialization(r, cs, status, icon);
        if (!asks_) return hr;
        if (FAILED(hr) || *r != CPGSR_RETURN_CREDENTIAL_FINISHED) {
            SecureZeroMemory(code_, sizeof code_); // typed again with the password
            if (events_) events_->SetFieldString(this, codeField_, L"");
            return hr;
        }
        wchar_t user[CREDUI_MAX_USERNAME_LENGTH + 1] = L"", domain[CREDUI_MAX_DOMAIN_TARGET_LENGTH + 1] = L"";
        wchar_t msg[512] = L"";
        const char *scenario = Scenario(cpus_);
        bool ok = scenario && Account(cs, user, ARRAYSIZE(user), domain, ARRAYSIZE(domain)) &&
                  AskAgent(scenario, user, domain, code_, msg, ARRAYSIZE(msg));
        if (!ok && !msg[0]) Words(L"NoAccount", L"The account can't be read: the sign-in can't be checked.", msg, ARRAYSIZE(msg));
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
        SHStrDupW(msg, status);
        *icon = CPSI_ERROR;
        return S_OK;
    }
    IFACEMETHODIMP ReportResult(NTSTATUS st, NTSTATUS sub, LPWSTR *status, CREDENTIAL_PROVIDER_STATUS_ICON *icon) {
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
        HRESULT hr = inner_->SetUsageScenario(cpus, flags);
        DWORD n = 0;
        if (SUCCEEDED(hr)) inner_->GetFieldDescriptorCount(&n);
        innerFields_ = n;
        return hr;
    }
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION *cs) {
        // a remote sign-in's credential, sent here by the filter: given to the password provider as its own
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION c = *cs;
        if (c.clsidCredentialProvider == CLSID_Provider) c.clsidCredentialProvider = CLSID_Password;
        HRESULT hr = inner_->SetSerialization(&c);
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
        f->cpft = CPFT_PASSWORD_TEXT; // hidden as a password is (trial 73 showed it in clear as a text)
        wchar_t label[128];
        Words(L"CodeLabel", L"Code", label, ARRAYSIZE(label));
        HRESULT hr = SHStrDupW(label, &f->pszLabel);
        if (FAILED(hr)) {
            CoTaskMemFree(f);
            return hr;
        }
        *d = f;
        return S_OK;
    }
    IFACEMETHODIMP GetCredentialCount(DWORD *count, DWORD *def, BOOL *autoLogon) {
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
        // every scenario, the pre-logon access one (PLAP, "Network sign-in") too: a scenario left out keeps Windows'
        // password tile there (found in the trials' review)
        for (DWORD i = 0; i < n; i++) {
            allow[i] = clsids[i] == CLSID_Provider;
        }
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
