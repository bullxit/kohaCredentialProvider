#include <atlbase.h>
#include <atlcom.h>
#include <strsafe.h>
#include "Provider.h"
#include "Guids.h"

HINSTANCE HINST_THISCOMPONENT = nullptr;

class CKohaModule : public CAtlDllModuleT<CKohaModule>
{
} _Module;

OBJECT_ENTRY_AUTO(CLSID_KohaCredentialProvider, Provider)

extern "C" BOOL WINAPI DllMain(HINSTANCE hInstance, DWORD dwReason, LPVOID lpReserved)
{
    if (dwReason == DLL_PROCESS_ATTACH)
        HINST_THISCOMPONENT = hInstance;
    return _Module.DllMain(dwReason, lpReserved);
}

extern "C" HRESULT __stdcall DllGetClassObject(REFCLSID rclsid, REFIID riid, void** ppv)
{
    return _Module.DllGetClassObject(rclsid, riid, ppv);
}

extern "C" HRESULT __stdcall DllCanUnloadNow()
{
    return _Module.DllCanUnloadNow();
}

static const WCHAR c_szClsid[] = L"{64890C3F-0298-4CF5-95A5-FF49CAE38D91}";
static const WCHAR c_szDesc[]  = L"Koha Credential Provider";

extern "C" HRESULT __stdcall DllRegisterServer()
{
    WCHAR szModule[MAX_PATH] = {};
    GetModuleFileNameW((HMODULE)&__ImageBase, szModule, MAX_PATH);

    HKEY hKey = nullptr;
    LONG lr;
    WCHAR szKey[256];

    // HKCR\CLSID\{...}
    StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"CLSID\\%s", c_szClsid);
    lr = RegCreateKeyExW(HKEY_CLASSES_ROOT, szKey, 0, nullptr,
                         REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (lr != ERROR_SUCCESS) return HRESULT_FROM_WIN32(lr);
    RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                   (BYTE*)c_szDesc, (DWORD)((wcslen(c_szDesc) + 1) * sizeof(WCHAR)));
    RegCloseKey(hKey);

    // HKCR\CLSID\{...}\InprocServer32
    StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"CLSID\\%s\\InprocServer32", c_szClsid);
    lr = RegCreateKeyExW(HKEY_CLASSES_ROOT, szKey, 0, nullptr,
                         REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (lr != ERROR_SUCCESS) return HRESULT_FROM_WIN32(lr);
    RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                   (BYTE*)szModule, (DWORD)((wcslen(szModule) + 1) * sizeof(WCHAR)));
    static const WCHAR c_szApt[] = L"Apartment";
    RegSetValueExW(hKey, L"ThreadingModel", 0, REG_SZ,
                   (BYTE*)c_szApt, (DWORD)((wcslen(c_szApt) + 1) * sizeof(WCHAR)));
    RegCloseKey(hKey);

    // HKLM\...\Credential Providers\{...}
    StringCchPrintfW(szKey, ARRAYSIZE(szKey),
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\%s",
        c_szClsid);
    lr = RegCreateKeyExW(HKEY_LOCAL_MACHINE, szKey, 0, nullptr,
                         REG_OPTION_NON_VOLATILE, KEY_WRITE, nullptr, &hKey, nullptr);
    if (lr != ERROR_SUCCESS) return HRESULT_FROM_WIN32(lr);
    RegSetValueExW(hKey, nullptr, 0, REG_SZ,
                   (BYTE*)c_szDesc, (DWORD)((wcslen(c_szDesc) + 1) * sizeof(WCHAR)));
    RegCloseKey(hKey);

    return S_OK;
}

extern "C" HRESULT __stdcall DllUnregisterServer()
{
    WCHAR szKey[256];

    StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"CLSID\\%s\\InprocServer32", c_szClsid);
    RegDeleteKeyW(HKEY_CLASSES_ROOT, szKey);

    StringCchPrintfW(szKey, ARRAYSIZE(szKey), L"CLSID\\%s", c_szClsid);
    RegDeleteKeyW(HKEY_CLASSES_ROOT, szKey);

    StringCchPrintfW(szKey, ARRAYSIZE(szKey),
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Authentication\\Credential Providers\\%s",
        c_szClsid);
    RegDeleteKeyW(HKEY_LOCAL_MACHINE, szKey);

    return S_OK;
}
