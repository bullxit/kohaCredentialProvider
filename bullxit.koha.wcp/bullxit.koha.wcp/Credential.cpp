#include "Credential.h"
#include "resource.h"
#include <strsafe.h>
#include <shlwapi.h>
#include <winhttp.h>
#include <ntsecapi.h>
#include <wincred.h>
#include <wincrypt.h>
#include <lm.h>
#include "C:\\Program Files\\Portugal Identity Card\\sdk\\eidlib.h"
#include "C:\\Program Files\\Portugal Identity Card\\sdk\\eidlibException.h"
#include <wincodec.h>   // WIC — load PNG with transparency
#include <sddl.h>       // ConvertSidToStringSidW

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "Secur32.lib")
#pragma comment(lib, "Credui.lib")
#pragma comment(lib, "Crypt32.lib")
#pragma comment(lib, "Netapi32.lib")
#pragma comment(lib, "C:\\Program Files\\Portugal Identity Card\\sdk\\pteidlib.lib")
#pragma comment(lib, "windowscodecs.lib")
#pragma comment(lib, "Advapi32.lib")

static WCHAR g_cachedCcId[64] = {};
static BOOL g_hasCachedCcId = FALSE;
static BOOL g_requireCardReinsertAfterFail = FALSE;
static WCHAR g_lastProcessedCcId[64] = {};
static BOOL g_blockCardAuthUntilRemoval = FALSE;
static volatile LONG g_ccInsertAutoLogonPending = 0;

static BOOL IsAnyCardPresent()
{
    try
    {
        eIDMW::PTEID_ReaderSet& readers = eIDMW::PTEID_ReaderSet::instance();
        unsigned long count = readers.readerCount(true);
        for (unsigned long i = 0; i < count; ++i)
        {
            if (readers.getReaderByNum(i).isCardPresent())
                return TRUE;
        }
    }
    catch (...)
    {
    }
    return FALSE;
}

Credential::Credential()
{
    _username = nullptr;
    _password = nullptr;
    _pcpce = nullptr;
    ZeroMemory(_ccCallbackHandles, sizeof(_ccCallbackHandles));
    _ccCallbackCount = 0;
    _cachedCcId[0] = L'\0';
    _cardModeReady = FALSE;
    _autoLogonReady = FALSE;

    if (g_hasCachedCcId && g_cachedCcId[0] && InterlockedCompareExchange(&g_ccInsertAutoLogonPending, 0, 0) != 0)
    {
        StringCchCopyW(_cachedCcId, ARRAYSIZE(_cachedCcId), g_cachedCcId);
        _cardModeReady = TRUE;
    }
}

static void AppendKohaLogA(const char* pszLine)
{
    if (!pszLine)
        return;

    const PCWSTR paths[] = {
        L"C:\\ProgramData\\koha_cp.log",
        L"C:\\Windows\\Temp\\koha_cp.log"
    };

    HANDLE hLog = INVALID_HANDLE_VALUE;
    for (auto path : paths)
    {
        hLog = CreateFileW(path,
            FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
            OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (hLog != INVALID_HANDLE_VALUE)
            break;
    }

    if (hLog == INVALID_HANDLE_VALUE)
        return;

    DWORD dwWritten = 0;
    WriteFile(hLog, pszLine, (DWORD)strlen(pszLine), &dwWritten, nullptr);
    WriteFile(hLog, "\r\n", 2, &dwWritten, nullptr);
    CloseHandle(hLog);
}

static void KohaCardEventCallback(long lRet, unsigned long ulState, void* pvRef)
{
    UNREFERENCED_PARAMETER(lRet);
    UNREFERENCED_PARAMETER(ulState);
    Credential* self = reinterpret_cast<Credential*>(pvRef);
    if (!self)
        return;
    self->OnCardEvent();
}

// Forward declaration
static BOOL TryReadCcIdFromSmartCard(PWSTR pszOutId, DWORD cchOutId);

static void SecureFreeString(PWSTR& psz)
{
    if (psz)
    {
        SecureZeroMemory(psz, wcslen(psz) * sizeof(WCHAR));
        CoTaskMemFree(psz);
        psz = nullptr;
    }
}

Credential::~Credential()
{
    if (_ccCallbackCount > 0)
    {
        try
        {
            eIDMW::PTEID_ReaderSet::initSDK();
            eIDMW::PTEID_ReaderSet& readers = eIDMW::PTEID_ReaderSet::instance();
            unsigned long count = readers.readerCount(true);
            for (unsigned long i = 0; i < count && i < _ccCallbackCount; ++i)
            {
                if (_ccCallbackHandles[i] != 0)
                    readers.getReaderByNum(i).StopEventCallback(_ccCallbackHandles[i]);
            }
            eIDMW::PTEID_ReaderSet::releaseSDK();
        }
        catch (...)
        {
        }
    }
    else
    {
        // Best effort release if callbacks were not tracked but SDK got initialized.
        try { eIDMW::PTEID_ReaderSet::releaseSDK(); } catch (...) {}
    }

    if (_pcpce)
    {
        _pcpce->Release();
        _pcpce = nullptr;
    }

    SecureFreeString(_username);
    SecureFreeString(_password);
}

IFACEMETHODIMP Credential::Advise(ICredentialProviderCredentialEvents* pcpce)
{
    AppendKohaLogA("[SER] Advise called");

    if (_pcpce)
    {
        _pcpce->Release();
        _pcpce = nullptr;
    }

    _pcpce = pcpce;
    if (_pcpce)
        _pcpce->AddRef();

    // Register card-insert callbacks so user can just insert the card.
    _ccCallbackCount = 0;
    ZeroMemory(_ccCallbackHandles, sizeof(_ccCallbackHandles));

    try
    {
        eIDMW::PTEID_ReaderSet::initSDK();
        eIDMW::PTEID_ReaderSet& readers = eIDMW::PTEID_ReaderSet::instance();
        unsigned long count = readers.readerCount(true);
        if (count > ARRAYSIZE(_ccCallbackHandles))
            count = ARRAYSIZE(_ccCallbackHandles);

        for (unsigned long i = 0; i < count; ++i)
        {
            eIDMW::PTEID_ReaderContext& reader = readers.getReaderByNum(i);
            _ccCallbackHandles[i] = reader.SetEventCallback(&KohaCardEventCallback, this);
            _ccCallbackCount++;
        }
        AppendKohaLogA("[SER] Card callbacks registered");
    }
    catch (...)
    {
        AppendKohaLogA("[SER] Failed registering card callbacks");
        try { eIDMW::PTEID_ReaderSet::releaseSDK(); } catch (...) {}
    }

    return S_OK;
}

IFACEMETHODIMP Credential::UnAdvise()
{
    AppendKohaLogA("[SER] UnAdvise called");

    if (_ccCallbackCount > 0)
    {
        try
        {
            eIDMW::PTEID_ReaderSet::initSDK();
            eIDMW::PTEID_ReaderSet& readers = eIDMW::PTEID_ReaderSet::instance();
            unsigned long count = readers.readerCount(true);
            for (unsigned long i = 0; i < count && i < _ccCallbackCount; ++i)
            {
                if (_ccCallbackHandles[i] != 0)
                    readers.getReaderByNum(i).StopEventCallback(_ccCallbackHandles[i]);
            }
            eIDMW::PTEID_ReaderSet::releaseSDK();
        }
        catch (...)
        {
        }
    }
    else
    {
        try { eIDMW::PTEID_ReaderSet::releaseSDK(); } catch (...) {}
    }

    _ccCallbackCount = 0;
    ZeroMemory(_ccCallbackHandles, sizeof(_ccCallbackHandles));

    if (_pcpce)
    {
        _pcpce->Release();
        _pcpce = nullptr;
    }

    return S_OK;
}

void Credential::OnCardEvent()
{
    if (g_blockCardAuthUntilRemoval)
    {
        if (IsAnyCardPresent())
            return;
        g_blockCardAuthUntilRemoval = FALSE;
        AppendKohaLogA("[SER] Card removed, auth block cleared");
        return;
    }

    if (g_requireCardReinsertAfterFail)
    {
        if (IsAnyCardPresent())
        {
            AppendKohaLogA("[SER] Card still inserted after failure; waiting for removal");
            return;
        }

        g_requireCardReinsertAfterFail = FALSE;
        g_hasCachedCcId = FALSE;
        g_cachedCcId[0] = L'\0';
        g_lastProcessedCcId[0] = L'\0';
        AppendKohaLogA("[SER] Card removed after failure; reinsert now allowed");
        return;
    }

    WCHAR ccid[64] = {};
    if (!TryReadCcIdFromSmartCard(ccid, ARRAYSIZE(ccid)))
        return;

    StringCchCopyW(_cachedCcId, ARRAYSIZE(_cachedCcId), ccid);
    _cardModeReady = TRUE;
    _autoLogonReady = TRUE;
    StringCchCopyW(g_cachedCcId, ARRAYSIZE(g_cachedCcId), ccid);
    g_hasCachedCcId = TRUE;
    InterlockedExchange(&g_ccInsertAutoLogonPending, 1);
    AppendKohaLogA("[SER] Card event: CC ID cached, refreshing tile");

    // Fill username field as visual feedback and keep password empty.
    SecureFreeString(_username);
    SHStrDupW(L"", &_username);
    SecureFreeString(_password);

    if (_pcpce)
    {
        ICredentialProviderCredentialEvents2* pEvents2 = nullptr;
        if (SUCCEEDED(_pcpce->QueryInterface(IID_PPV_ARGS(&pEvents2))) && pEvents2)
        {
            pEvents2->BeginFieldUpdates();
            pEvents2->SetFieldString(this, FID_USERNAME, L"");
            pEvents2->SetFieldString(this, FID_PASSWORD, L"");
            pEvents2->EndFieldUpdates();
            pEvents2->Release();
        }
        else
        {
            _pcpce->SetFieldString(this, FID_USERNAME, L"");
            _pcpce->SetFieldString(this, FID_PASSWORD, L"");
        }

        AppendKohaLogA("[SER] Tile updated after card insert");
    }

    // Ask provider to refresh credentials and trigger auto-logon with default tile.
    InterlockedExchange(&g_ccAutoLogonRequested, 1);
    if (g_pProviderEvents)
    {
        g_pProviderEvents->CredentialsChanged(g_upAdviseContext);
        AppendKohaLogA("[SER] Provider CredentialsChanged triggered after card insert");
    }
}

IFACEMETHODIMP Credential::SetSelected(BOOL* pbAutoLogon)
{
    if (g_blockCardAuthUntilRemoval && IsAnyCardPresent())
    {
        *pbAutoLogon = FALSE;
        return S_OK;
    }

    *pbAutoLogon = (_autoLogonReady || InterlockedExchange(&g_ccInsertAutoLogonPending, 0) != 0) ? TRUE : FALSE;
    if (_autoLogonReady)
    {
        AppendKohaLogA("[SER] Auto-logon requested after card insert");
        _autoLogonReady = FALSE;
    }
    return S_OK;
}

IFACEMETHODIMP Credential::SetDeselected()
{
    return S_OK;
}

IFACEMETHODIMP Credential::GetFieldState(
    DWORD dwFieldID,
    CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
    CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis)
{
    switch (dwFieldID)
    {
    case FID_TILE_IMAGE:
        *pcpfs  = CPFS_DISPLAY_IN_BOTH;
        *pcpfis = CPFIS_NONE;
        break;
    case FID_USERNAME:
        *pcpfs  = CPFS_DISPLAY_IN_SELECTED_TILE;
        *pcpfis = CPFIS_FOCUSED;
        break;
    case FID_PASSWORD:
        *pcpfs  = CPFS_DISPLAY_IN_SELECTED_TILE;
        *pcpfis = CPFIS_NONE;
        break;
    case FID_SUBMIT:
        *pcpfs  = CPFS_DISPLAY_IN_SELECTED_TILE;
        *pcpfis = CPFIS_NONE;
        break;
    default:
        return E_INVALIDARG;
    }
    return S_OK;
}

IFACEMETHODIMP Credential::GetStringValue(DWORD dwFieldID, PWSTR* ppwsz)
{
    *ppwsz = nullptr;
    if (dwFieldID == FID_USERNAME)
    {
        if (_cardModeReady)
            return SHStrDupW(L"", ppwsz);
        if (_username)
            return SHStrDupW(_username, ppwsz);
    }
    return S_OK;
}

IFACEMETHODIMP Credential::GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp)
{
    *phbmp = nullptr;
    if (dwFieldID != FID_TILE_IMAGE)
        return E_INVALIDARG;

    // Use WIC to load the PNG (supports full RGBA transparency).
    // Place logo.png next to the DLL, e.g. C:\Windows\System32\koha_logo.png
    IWICImagingFactory* pFactory = nullptr;
    HRESULT hr = CoCreateInstance(
        CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER,
        IID_PPV_ARGS(&pFactory));
    if (FAILED(hr)) return hr;

    IWICBitmapDecoder* pDecoder = nullptr;
    hr = pFactory->CreateDecoderFromFilename(
        KOHA_TILE_IMAGE,                        // path defined in Credential.h
        nullptr, GENERIC_READ,
        WICDecodeMetadataCacheOnLoad, &pDecoder);

    IWICBitmapFrameDecode* pFrame = nullptr;
    if (SUCCEEDED(hr)) hr = pDecoder->GetFrame(0, &pFrame);

    // Convert to 32bpp BGRA so we get the alpha channel
    IWICFormatConverter* pConverter = nullptr;
    if (SUCCEEDED(hr)) hr = pFactory->CreateFormatConverter(&pConverter);
    if (SUCCEEDED(hr))
        hr = pConverter->Initialize(pFrame, GUID_WICPixelFormat32bppBGRA,
            WICBitmapDitherTypeNone, nullptr, 0.0, WICBitmapPaletteTypeCustom);

    HBITMAP hbmp = nullptr;
    if (SUCCEEDED(hr))
    {
        UINT cx = 0, cy = 0;
        pConverter->GetSize(&cx, &cy);

        BITMAPINFO bmi = {};
        bmi.bmiHeader.biSize        = sizeof(BITMAPINFOHEADER);
        bmi.bmiHeader.biWidth       = (LONG)cx;
        bmi.bmiHeader.biHeight      = -(LONG)cy; // top-down
        bmi.bmiHeader.biPlanes      = 1;
        bmi.bmiHeader.biBitCount    = 32;
        bmi.bmiHeader.biCompression = BI_RGB;

        void* pvBits = nullptr;
        HDC hdcScreen = GetDC(nullptr);
        hbmp = CreateDIBSection(hdcScreen, &bmi, DIB_RGB_COLORS, &pvBits, nullptr, 0);
        ReleaseDC(nullptr, hdcScreen);

        if (hbmp && pvBits)
        {
            UINT stride = cx * 4;
            UINT cbBuffer = stride * cy;
            hr = pConverter->CopyPixels(nullptr, stride, cbBuffer, (BYTE*)pvBits);
            if (FAILED(hr))
            {
                DeleteObject(hbmp);
                hbmp = nullptr;
            }
        }
    }

    if (pConverter) pConverter->Release();
    if (pFrame)     pFrame->Release();
    if (pDecoder)   pDecoder->Release();
    if (pFactory)   pFactory->Release();

    if (!hbmp) return FAILED(hr) ? hr : E_FAIL;
    *phbmp = hbmp;
    return S_OK;
}

IFACEMETHODIMP Credential::GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, PWSTR* ppwszLabel)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP Credential::GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo)
{
    *pdwAdjacentTo = FID_PASSWORD;
    return S_OK;
}

IFACEMETHODIMP Credential::SetStringValue(DWORD dwFieldID, PCWSTR pwz)
{
    if (dwFieldID == FID_USERNAME)
    {
        SecureFreeString(_username);
        SHStrDupW(pwz, &_username);
    }
    else if (dwFieldID == FID_PASSWORD)
    {
        SecureFreeString(_password);
        SHStrDupW(pwz, &_password);
    }
    return S_OK;
}

IFACEMETHODIMP Credential::SetCheckboxValue(DWORD dwFieldID, BOOL bChecked)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP Credential::GetComboBoxValueCount(DWORD dwFieldID, DWORD* pdwCount, DWORD* pdwCurrentlySelectedItem)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP Credential::GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, PWSTR* ppwszItem)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP Credential::SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem)
{
    return E_NOTIMPL;
}

IFACEMETHODIMP Credential::CommandLinkClicked(DWORD dwFieldID)
{
    return E_NOTIMPL;
}

static void JsonExtractString(const char* pszJson, const char* pszField, PWSTR pszOut, DWORD cchOut);

// Calls the Koha REST API to validate credentials and returns the server's
// message in pszMessage when authentication is denied.
static BOOL KohaAuthenticate(PCWSTR pszUsername, PCWSTR pszPassword, PWSTR pszMessage, DWORD cchMessage)
{
    if (pszMessage && cchMessage > 0)
        pszMessage[0] = L'\0';

    if (!pszUsername || !pszPassword)
        return FALSE;

    BOOL bSuccess = FALSE;

    HINTERNET hSession = WinHttpOpen(
        L"KohaCredentialProvider/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession)
        return FALSE;

    HINTERNET hConnect = WinHttpConnect(hSession, KOHA_API_HOST, KOHA_API_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return FALSE; }

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect, L"POST", KOHA_API_PATH,
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return FALSE; }

    // Build Basic Auth header value: base64("user:pass")
    WCHAR szRawCreds[512];
    StringCchPrintfW(szRawCreds, ARRAYSIZE(szRawCreds), L"%s:%s", KOHA_BASIC_USER, KOHA_BASIC_PASS);
    int cbRaw = WideCharToMultiByte(CP_UTF8, 0, szRawCreds, -1, nullptr, 0, nullptr, nullptr);
    LPSTR pszRawA = (LPSTR)_alloca(cbRaw);
    WideCharToMultiByte(CP_UTF8, 0, szRawCreds, -1, pszRawA, cbRaw, nullptr, nullptr);
    DWORD cbRawLen = cbRaw - 1;
    DWORD cbB64 = 0;
    CryptBinaryToStringA((BYTE*)pszRawA, cbRawLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &cbB64);
    LPSTR pszB64 = (LPSTR)_alloca(cbB64 + 1);
    CryptBinaryToStringA((BYTE*)pszRawA, cbRawLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, pszB64, &cbB64);
    SecureZeroMemory(pszRawA, cbRaw);
    SecureZeroMemory(szRawCreds, sizeof(szRawCreds));

    // Build "Authorization: Basic <b64>" and "Content-Type" as a wide string header
    WCHAR szHeaders[768];
    StringCchPrintfW(szHeaders, ARRAYSIZE(szHeaders),
        L"Content-Type: application/json\r\nAuthorization: Basic %S\r\n", pszB64);
    SecureZeroMemory(pszB64, cbB64);

    // Build JSON body matching KeyValuePair<string,string>:
    // {"Key":"<username>","Value":"<password>"}
    WCHAR szBody[512];
    StringCchPrintfW(szBody, ARRAYSIZE(szBody),
        L"{\"Key\":\"%s\",\"Value\":\"%s\"}", pszUsername, pszPassword);

    // Convert body to UTF-8
    int cbBody = WideCharToMultiByte(CP_UTF8, 0, szBody, -1, nullptr, 0, nullptr, nullptr);
    LPSTR pszBodyA = (LPSTR)_alloca(cbBody);
    WideCharToMultiByte(CP_UTF8, 0, szBody, -1, pszBodyA, cbBody, nullptr, nullptr);
    DWORD dwBodyLen = cbBody - 1;

    BOOL bSent = WinHttpSendRequest(
        hRequest,
        szHeaders, (DWORD)-1,
        (LPVOID)pszBodyA, dwBodyLen, dwBodyLen, 0);

    if (bSent && WinHttpReceiveResponse(hRequest, nullptr))
    {
        DWORD dwStatusCode = 0;
        DWORD dwSize = sizeof(dwStatusCode);
        WinHttpQueryHeaders(hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &dwStatusCode, &dwSize, WINHTTP_NO_HEADER_INDEX);

        if (dwStatusCode == 200)
        {
            DWORD dwCapacity = 256;
            DWORD dwOffset = 0;
            char* pszResp = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwCapacity);
            if (pszResp)
            {
                DWORD dwRead = 0;
                while (WinHttpReadData(hRequest, pszResp + dwOffset,
                    dwCapacity - dwOffset - 1, &dwRead) && dwRead > 0)
                {
                    dwOffset += dwRead;
                    if (dwOffset >= dwCapacity - 1)
                    {
                        DWORD dwNewCapacity = dwCapacity * 2;
                        char* pszNew = (char*)HeapReAlloc(
                            GetProcessHeap(), HEAP_ZERO_MEMORY, pszResp, dwNewCapacity);
                        if (!pszNew)
                            break;
                        pszResp = pszNew;
                        dwCapacity = dwNewCapacity;
                    }
                }
                pszResp[dwOffset] = '\0';

                const char* pszSuccess = strstr(pszResp, "\"success\":");
                if (pszSuccess)
                {
                    pszSuccess += strlen("\"success\":");
                    while (*pszSuccess == ' ' || *pszSuccess == '\t' ||
                        *pszSuccess == '\r' || *pszSuccess == '\n')
                    {
                        ++pszSuccess;
                    }
                    bSuccess = (strncmp(pszSuccess, "true", 4) == 0);
                }

                if (!bSuccess && pszMessage && cchMessage > 0)
                    JsonExtractString(pszResp, "message", pszMessage, cchMessage);

                HeapFree(GetProcessHeap(), 0, pszResp);
            }
        }
    }

    // Wipe the body buffer before freeing stack memory
    SecureZeroMemory(pszBodyA, cbBody);
    SecureZeroMemory(szBody, sizeof(szBody));

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return bSuccess;
}

// Reads the Portuguese citizen ID from SDK getCivilianIdNumber().
// Uses only the first 8 digits found in that value.
static BOOL ExtractFirstNineDigits(PCWSTR pszIn, PWSTR pszOut, DWORD cchOut)
{
    if (!pszIn || !pszOut || cchOut < 9)
        return FALSE;

    DWORD n = 0;
    for (const WCHAR* p = pszIn; *p && n < 8; ++p)
    {
        if (*p >= L'0' && *p <= L'9')
            pszOut[n++] = *p;
    }

    if (n != 8)
        return FALSE;

    pszOut[8] = L'\0';
    return TRUE;
}

static BOOL TryReadCcIdFromSmartCard(PWSTR pszOutId, DWORD cchOutId)
{
    if (!pszOutId || cchOutId < 9)
        return FALSE;
    pszOutId[0] = L'\0';

    try
    {
        AppendKohaLogA("[CC] Reading CC ID through initialized eID SDK");

        eIDMW::PTEID_ReaderSet& readers = eIDMW::PTEID_ReaderSet::instance();
        unsigned long count = readers.readerCount(true);
        {
            char szDbg[64] = {};
            StringCchPrintfA(szDbg, ARRAYSIZE(szDbg), "[CC] Reader count: %lu", count);
            AppendKohaLogA(szDbg);
        }
        if (count == 0)
        {
            return FALSE;
        }

        BOOL bFound = FALSE;
        for (unsigned long i = 0; i < count && !bFound; ++i)
        {
            eIDMW::PTEID_ReaderContext& reader = readers.getReaderByNum(i);
            {
                char szDbg[128] = {};
                StringCchPrintfA(szDbg, ARRAYSIZE(szDbg), "[CC] Checking reader %lu: %s", i, reader.getName());
                AppendKohaLogA(szDbg);
            }
            if (!reader.isCardPresent())
                continue;

            try
            {
                eIDMW::PTEID_EIDCard& card = reader.getEIDCard();
                eIDMW::PTEID_EId& idDoc = card.getID();
                const char* pszCivilianId = idDoc.getCivilianIdNumber();
                if (pszCivilianId && pszCivilianId[0])
                {
                    WCHAR wszIdRaw[64] = {};
                    MultiByteToWideChar(CP_UTF8, 0, pszCivilianId, -1, wszIdRaw, ARRAYSIZE(wszIdRaw));

                    WCHAR wszId9[16] = {};
                    bFound = ExtractFirstNineDigits(wszIdRaw, wszId9, ARRAYSIZE(wszId9));
                    if (bFound)
                        StringCchCopyW(pszOutId, cchOutId, wszId9);

                    if (bFound)
                    {
                        char szDbg[256] = {};
                        char szIdA[128] = {};
                        WideCharToMultiByte(CP_UTF8, 0, pszOutId, -1, szIdA, ARRAYSIZE(szIdA), nullptr, nullptr);
                        StringCchPrintfA(szDbg, ARRAYSIZE(szDbg), "[CC] Civilian ID read: %s", szIdA);
                        AppendKohaLogA(szDbg);
                    }
                    else
                    {
                        AppendKohaLogA("[CC] Civilian ID read but could not extract first 8 digits");
                    }
                }
            }
            catch (eIDMW::PTEID_Exception& exReader)
            {
                char szDbg[256] = {};
                StringCchPrintfA(szDbg, ARRAYSIZE(szDbg), "[CC] Reader/card exception ignored. Code=%ld", exReader.GetError());
                AppendKohaLogA(szDbg);
                continue;
            }
        }

        return bFound;
    }
    catch (eIDMW::PTEID_Exception& ex)
    {
        char szDbg[512] = {};
        StringCchPrintfA(szDbg, ARRAYSIZE(szDbg),
            "[CC] SDK exception. Code=%ld",
            ex.GetError());
        AppendKohaLogA(szDbg);
        return FALSE;
    }
    catch (...)
    {
        AppendKohaLogA("[CC] Unknown exception while reading smart card");
        return FALSE;
    }
}

// Resolves a user number from citizen card ID via /gnubcc/{pteid}.
// Returns TRUE and fills pszOutUserNumber when API returns a user number.
// Returns FALSE for NF/ERR/HTTP failures.
static BOOL KohaResolveUserByCc(PCWSTR pszCcId, PWSTR pszOutUserNumber, DWORD cchOutUserNumber)
{
    if (!pszCcId || !pszOutUserNumber || cchOutUserNumber < 2)
        return FALSE;

    pszOutUserNumber[0] = L'\0';

    // Safety normalization at send time: always use first 8 digits only.
    WCHAR szCc9[16] = {};
    if (!ExtractFirstNineDigits(pszCcId, szCc9, ARRAYSIZE(szCc9)))
    {
        AppendKohaLogA("[CC] gnubcc request aborted: could not normalize CC ID to 8 digits");
        return FALSE;
    }

    {
        char idA[64] = {};
        char dbg[128] = {};
        WideCharToMultiByte(CP_UTF8, 0, szCc9, -1, idA, ARRAYSIZE(idA), nullptr, nullptr);
        StringCchPrintfA(dbg, ARRAYSIZE(dbg), "[CC] gnubcc request pteid=%s len=%u", idA, (unsigned)wcslen(szCc9));
        AppendKohaLogA(dbg);
    }

    BOOL bSuccess = FALSE;

    HINTERNET hSession = WinHttpOpen(
        L"KohaCredentialProvider/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession)
        return FALSE;

    HINTERNET hConnect = WinHttpConnect(hSession, KOHA_API_HOST, KOHA_API_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return FALSE; }

    WCHAR szPath[256] = {};
    StringCchPrintfW(szPath, ARRAYSIZE(szPath), KOHA_API_PATH_CC, szCc9);

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect, L"GET", szPath,
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return FALSE; }

    WCHAR szRawCreds[512];
    StringCchPrintfW(szRawCreds, ARRAYSIZE(szRawCreds), L"%s:%s", KOHA_BASIC_USER, KOHA_BASIC_PASS);
    int cbRaw = WideCharToMultiByte(CP_UTF8, 0, szRawCreds, -1, nullptr, 0, nullptr, nullptr);
    LPSTR pszRawA = (LPSTR)_alloca(cbRaw);
    WideCharToMultiByte(CP_UTF8, 0, szRawCreds, -1, pszRawA, cbRaw, nullptr, nullptr);
    DWORD cbRawLen = cbRaw - 1;
    DWORD cbB64 = 0;
    CryptBinaryToStringA((BYTE*)pszRawA, cbRawLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &cbB64);
    LPSTR pszB64 = (LPSTR)_alloca(cbB64 + 1);
    CryptBinaryToStringA((BYTE*)pszRawA, cbRawLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, pszB64, &cbB64);
    SecureZeroMemory(pszRawA, cbRaw);
    SecureZeroMemory(szRawCreds, sizeof(szRawCreds));

    WCHAR szHeaders[512];
    StringCchPrintfW(szHeaders, ARRAYSIZE(szHeaders),
        L"Authorization: Basic %S\r\n", pszB64);
    SecureZeroMemory(pszB64, cbB64);

    BOOL bSent = WinHttpSendRequest(
        hRequest,
        szHeaders, (DWORD)-1,
        nullptr, 0, 0, 0);

    if (bSent && WinHttpReceiveResponse(hRequest, nullptr))
    {
        DWORD dwStatusCode = 0;
        DWORD dwSize = sizeof(dwStatusCode);
        WinHttpQueryHeaders(hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &dwStatusCode, &dwSize, WINHTTP_NO_HEADER_INDEX);

        if (dwStatusCode == 200)
        {
            DWORD dwRead = 0;
            char szResp[64] = {};
            WinHttpReadData(hRequest, szResp, sizeof(szResp) - 1, &dwRead);
            if (dwRead > 0)
            {
                // Normalize response: trim whitespace/newlines and optional quotes.
                size_t len = strlen(szResp);
                while (len > 0 && (szResp[len - 1] == '\r' || szResp[len - 1] == '\n' || szResp[len - 1] == ' ' || szResp[len - 1] == '\t'))
                    szResp[--len] = '\0';
                char* p = szResp;
                while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')
                    ++p;
                if (*p == '"')
                {
                    ++p;
                    char* q = strrchr(p, '"');
                    if (q) *q = '\0';
                }

                {
                    char dbg[128] = {};
                    StringCchPrintfA(dbg, ARRAYSIZE(dbg), "[CC] gnubcc response: %s", p);
                    AppendKohaLogA(dbg);
                }

                // API returns: userNumber | "NF" | "ERR"
                if (_stricmp(p, "NF") != 0 && _stricmp(p, "ERR") != 0 && p[0] != '\0')
                {
                    WCHAR wszUser[64] = {};
                    MultiByteToWideChar(CP_UTF8, 0, p, -1, wszUser, ARRAYSIZE(wszUser));
                    StringCchCopyW(pszOutUserNumber, cchOutUserNumber, wszUser);
                    bSuccess = TRUE;
                }
            }
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return bSuccess;
}

// Forward declarations
static void SetUserAccountPicture(PCWSTR pszUsername, const char* pszBase64Start, DWORD cbBase64);

// Extracts the value of a JSON string field from a UTF-8 buffer.
// Handles both "field":"value" and "field": "value" (with optional space).
static void JsonExtractString(const char* pszJson, const char* pszField, PWSTR pszOut, DWORD cchOut)
{
    pszOut[0] = L'\0';
    // Build search key: "fieldName":
    char szKey[64];
    StringCchPrintfA(szKey, ARRAYSIZE(szKey), "\"%s\":", pszField);
    const char* p = strstr(pszJson, szKey);
    if (!p) return;
    p += strlen(szKey);
    // Skip optional whitespace
    while (*p == ' ' || *p == '\t') p++;
    // Expect opening quote
    if (*p != '"') return;
    p++;
    const char* pEnd = strchr(p, '"');
    if (!pEnd) return;
    int cch = MultiByteToWideChar(CP_UTF8, 0, p, (int)(pEnd - p), pszOut, (int)cchOut - 1);
    pszOut[cch] = L'\0';
}

// Returns the first word of a wide string (space-delimited).
static void FirstWord(PCWSTR pszIn, PWSTR pszOut, DWORD cchOut)
{
    const WCHAR* p = wcschr(pszIn, L' ');
    if (!p)
        StringCchCopyW(pszOut, cchOut, pszIn);
    else
    {
        DWORD len = min((DWORD)(p - pszIn), cchOut - 1);
        wcsncpy_s(pszOut, cchOut, pszIn, len);
    }
}

// Returns the last word of a wide string (space-delimited).
static void LastWord(PCWSTR pszIn, PWSTR pszOut, DWORD cchOut)
{
    const WCHAR* p = wcsrchr(pszIn, L' ');
    StringCchCopyW(pszOut, cchOut, p ? p + 1 : pszIn);
}

// Calls GET /api/Utentes/search/{cardnumber} and returns the account name as
// FirstName.Split(' ').First + " " + LastName.Split(' ').Last
// pszAccountName must be at least 64 chars. Returns FALSE on any failure.
static BOOL KohaGetAccountName(PCWSTR pszCardNumber, PWSTR pszAccountName, DWORD cchAccountName)
{
    pszAccountName[0] = L'\0';

    HINTERNET hSession = WinHttpOpen(
        L"KohaCredentialProvider/1.0",
        WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
        WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return FALSE;

    HINTERNET hConnect = WinHttpConnect(hSession, KOHA_API_HOST, KOHA_API_PORT, 0);
    if (!hConnect) { WinHttpCloseHandle(hSession); return FALSE; }

    // Build path: /api/Utentes/search/<cardnumber>
    WCHAR szPath[256];
    StringCchPrintfW(szPath, ARRAYSIZE(szPath), L"/api/Utentes/search/%s", pszCardNumber);

    HINTERNET hRequest = WinHttpOpenRequest(
        hConnect, L"GET", szPath,
        nullptr, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES,
        WINHTTP_FLAG_SECURE);
    if (!hRequest) { WinHttpCloseHandle(hConnect); WinHttpCloseHandle(hSession); return FALSE; }

    // Basic Auth header (same credentials as /auth)
    WCHAR szRawCreds[512];
    StringCchPrintfW(szRawCreds, ARRAYSIZE(szRawCreds), L"%s:%s", KOHA_BASIC_USER, KOHA_BASIC_PASS);
    int cbRaw = WideCharToMultiByte(CP_UTF8, 0, szRawCreds, -1, nullptr, 0, nullptr, nullptr);
    LPSTR pszRawA = (LPSTR)_alloca(cbRaw);
    WideCharToMultiByte(CP_UTF8, 0, szRawCreds, -1, pszRawA, cbRaw, nullptr, nullptr);
    DWORD cbRawLen = cbRaw - 1;
    DWORD cbB64 = 0;
    CryptBinaryToStringA((BYTE*)pszRawA, cbRawLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &cbB64);
    LPSTR pszB64 = (LPSTR)_alloca(cbB64 + 1);
    CryptBinaryToStringA((BYTE*)pszRawA, cbRawLen, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, pszB64, &cbB64);
    SecureZeroMemory(pszRawA, cbRaw);
    SecureZeroMemory(szRawCreds, sizeof(szRawCreds));

    WCHAR szHeaders[512];
    StringCchPrintfW(szHeaders, ARRAYSIZE(szHeaders),
        L"Authorization: Basic %S\r\n", pszB64);
    SecureZeroMemory(pszB64, cbB64);

    BOOL bResult = FALSE;
    if (WinHttpSendRequest(hRequest, szHeaders, (DWORD)-1, nullptr, 0, 0, 0) &&
        WinHttpReceiveResponse(hRequest, nullptr))
    {
        DWORD dwStatusCode = 0;
        DWORD dwSize = sizeof(dwStatusCode);
        WinHttpQueryHeaders(hRequest,
            WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
            WINHTTP_HEADER_NAME_BY_INDEX,
            &dwStatusCode, &dwSize, WINHTTP_NO_HEADER_INDEX);

        // Log the HTTP status code
        {
            HANDLE hLog = CreateFileW(L"C:\\Windows\\Temp\\koha_cp.log",
                GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (hLog != INVALID_HANDLE_VALUE)
            {
                SetFilePointer(hLog, 0, nullptr, FILE_END);
                DWORD dw; char szDbg[64];
                int n = wsprintfA(szDbg, "HTTP status=%lu\r\n", dwStatusCode);
                WriteFile(hLog, szDbg, n, &dw, nullptr);
                CloseHandle(hLog);
            }
        }

        if (dwStatusCode == 200)
        {
            // Read full response into a heap buffer — imagefile is base64 and can be very large
            DWORD dwCapacity = 65536;
            char* pszResp = (char*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwCapacity);
            DWORD dwOffset = 0;
            if (pszResp)
            {
                DWORD dwRead = 0;
                while (WinHttpReadData(hRequest, pszResp + dwOffset,
                    dwCapacity - dwOffset - 1, &dwRead) && dwRead > 0)
                {
                    dwOffset += dwRead;
                    if (dwOffset >= dwCapacity - 1)
                    {
                        // Grow buffer if needed
                        dwCapacity *= 2;
                        char* pNew = (char*)HeapReAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, pszResp, dwCapacity);
                        if (!pNew) break;
                        pszResp = pNew;
                    }
                }
            }

            // Debug: write raw response (first 512 bytes) and parsed fields to log
            {
                HANDLE hLog = CreateFileW(L"C:\\Windows\\Temp\\koha_cp.log",
                    GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hLog != INVALID_HANDLE_VALUE)
                {
                    SetFilePointer(hLog, 0, nullptr, FILE_END);
                    DWORD dw;
                    WriteFile(hLog, "=== KohaGetAccountName ===\r\n", 27, &dw, nullptr);
                    // Only log the tail of the response where firstName/lastName appear
                    const char* pTail = pszResp ? strstr(pszResp, "\"firstName\"") : nullptr;
                    if (pTail)
                        WriteFile(hLog, pTail, (DWORD)min(512UL, strlen(pTail)), &dw, nullptr);
                    else
                        WriteFile(hLog, "(firstName not found in response)", 33, &dw, nullptr);
                    WriteFile(hLog, "\r\n", 2, &dw, nullptr);
                    CloseHandle(hLog);
                }
            }

            // Parse first record's FirstName and LastName
            WCHAR szFirst[128] = {}, szLast[128] = {};
            if (pszResp)
            {
                JsonExtractString(pszResp, "firstName", szFirst, ARRAYSIZE(szFirst));
                JsonExtractString(pszResp, "lastName",  szLast,  ARRAYSIZE(szLast));
            }

            // Debug: log parsed names
            {
                HANDLE hLog = CreateFileW(L"C:\\Windows\\Temp\\koha_cp.log",
                    GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
                if (hLog != INVALID_HANDLE_VALUE)
                {
                    SetFilePointer(hLog, 0, nullptr, FILE_END);
                    DWORD dw;
                    char szDbg[512];
                    int n = WideCharToMultiByte(CP_UTF8, 0, szFirst, -1, szDbg, sizeof(szDbg), nullptr, nullptr);
                    WriteFile(hLog, "firstName=", 10, &dw, nullptr);
                    WriteFile(hLog, szDbg, n - 1, &dw, nullptr);
                    WriteFile(hLog, "\r\n", 2, &dw, nullptr);
                    n = WideCharToMultiByte(CP_UTF8, 0, szLast, -1, szDbg, sizeof(szDbg), nullptr, nullptr);
                    WriteFile(hLog, "lastName=", 9, &dw, nullptr);
                    WriteFile(hLog, szDbg, n - 1, &dw, nullptr);
                    WriteFile(hLog, "\r\n", 2, &dw, nullptr);
                    CloseHandle(hLog);
                }
            }

            if (szFirst[0] && szLast[0])
            {
                // FirstName.Split(' ').First + " " + LastName.Split(' ').Last
                WCHAR szFirstWord[64] = {}, szLastWord[64] = {};
                FirstWord(szFirst, szFirstWord, ARRAYSIZE(szFirstWord));
                LastWord(szLast,   szLastWord,  ARRAYSIZE(szLastWord));

                // Windows account names max 20 chars, no special chars
                StringCchPrintfW(pszAccountName, cchAccountName, L"%s %s", szFirstWord, szLastWord);

                // Truncate to 20 chars if needed
                if (wcslen(pszAccountName) > 20)
                    pszAccountName[20] = L'\0';

                bResult = TRUE;
            }

            // Extract and apply the account picture from imagefile (base64 PNG).
            // Handles "imagefile":"<base64>", "imagefile":"" and "imagefile":null safely.
            if (pszResp)
            {
                const char* pImgKey = strstr(pszResp, "\"imagefile\":");
                if (pImgKey)
                {
                    pImgKey += 12; // skip past "imagefile":
                    // Skip optional whitespace
                    while (*pImgKey == ' ' || *pImgKey == '\t') pImgKey++;
                    // Only proceed if the value is a quoted string (not null/false/0)
                    if (*pImgKey == '"')
                    {
                        pImgKey++; // skip opening quote
                        const char* pImgEnd = strchr(pImgKey, '"');
                        if (pImgEnd && pImgEnd > pImgKey) // non-empty string
                            SetUserAccountPicture(pszCardNumber, pImgKey, (DWORD)(pImgEnd - pImgKey));
                    }
                }
            }

            if (pszResp) HeapFree(GetProcessHeap(), 0, pszResp);
        }
    }

    WinHttpCloseHandle(hRequest);
    WinHttpCloseHandle(hConnect);
    WinHttpCloseHandle(hSession);
    return bResult;
}

// Saves a PNG from base64 data and sets it as the Windows account picture for pszUsername.
static void SetUserAccountPicture(PCWSTR pszUsername, const char* pszBase64Start, DWORD cbBase64)
{
    // Decode base64 to binary PNG
    DWORD cbPng = 0;
    CryptStringToBinaryA(pszBase64Start, cbBase64, CRYPT_STRING_BASE64, nullptr, &cbPng, nullptr, nullptr);
    if (!cbPng) return;

    BYTE* pPng = (BYTE*)HeapAlloc(GetProcessHeap(), 0, cbPng);
    if (!pPng) return;

    if (!CryptStringToBinaryA(pszBase64Start, cbBase64, CRYPT_STRING_BASE64, pPng, &cbPng, nullptr, nullptr))
    {
        HeapFree(GetProcessHeap(), 0, pPng);
        return;
    }

    // Save PNG to ProgramData — accessible by the system before profile is loaded
    WCHAR szPicPath[MAX_PATH];
    StringCchPrintfW(szPicPath, ARRAYSIZE(szPicPath),
        L"C:\\ProgramData\\Microsoft\\User Account Pictures\\%s.png", pszUsername);

    // Ensure directory exists
    CreateDirectoryW(L"C:\\ProgramData\\Microsoft\\User Account Pictures", nullptr);

    HANDLE hFile = CreateFileW(szPicPath, GENERIC_WRITE, 0, nullptr,
        CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (hFile != INVALID_HANDLE_VALUE)
    {
        DWORD dw;
        WriteFile(hFile, pPng, cbPng, &dw, nullptr);
        CloseHandle(hFile);
    }
    HeapFree(GetProcessHeap(), 0, pPng);

    // Get user SID to build the registry key path
    BYTE sidBuf[256] = {};
    DWORD cbSid = sizeof(sidBuf);
    WCHAR szDomain[128] = {};
    DWORD cbDomain = ARRAYSIZE(szDomain);
    SID_NAME_USE sidType;
    if (!LookupAccountNameW(nullptr, pszUsername, sidBuf, &cbSid, szDomain, &cbDomain, &sidType))
        return;

    PWSTR pszSid = nullptr;
    if (!ConvertSidToStringSidW((PSID)sidBuf, &pszSid) || !pszSid)
        return;

    // Write registry: HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\AccountPicture\Users\<SID>
    // All image size values point to the same PNG — Windows picks the best fit.
    WCHAR szKey[256];
    StringCchPrintfW(szKey, ARRAYSIZE(szKey),
        L"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AccountPicture\\Users\\%s", pszSid);
    LocalFree(pszSid);

    HKEY hKey = nullptr;
    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, szKey, 0, nullptr,
        REG_OPTION_NON_VOLATILE, KEY_SET_VALUE, nullptr, &hKey, nullptr) == ERROR_SUCCESS)
    {
        DWORD cbPath = (DWORD)((wcslen(szPicPath) + 1) * sizeof(WCHAR));
        const PCWSTR sizes[] = { L"Image32", L"Image40", L"Image48", L"Image96", L"Image208", L"Image448" };
        for (auto sz : sizes)
            RegSetValueExW(hKey, sz, 0, REG_SZ, (BYTE*)szPicPath, cbPath);
        RegCloseKey(hKey);
    }
}

// Ensures a local account exists with the given username and password.
// If the account already exists, updates the password to keep it in sync.
static void EnsureLocalAccount(PCWSTR pszUsername, PCWSTR pszPassword)
{
    // Check if the user already exists
    USER_INFO_0* pInfo = nullptr;
    NET_API_STATUS status = NetUserGetInfo(nullptr, pszUsername, 0, (LPBYTE*)&pInfo);
    if (pInfo) NetApiBufferFree(pInfo);

    if (status == NERR_Success)
    {
        // User exists — sync the password so Windows can validate it
        USER_INFO_1003 ui = {};
        ui.usri1003_password = const_cast<PWSTR>(pszPassword);
        NetUserSetInfo(nullptr, pszUsername, 1003, (LPBYTE)&ui, nullptr);
    }
    else if (status == NERR_UserNotFound)
    {
        // Create the local account
        USER_INFO_1 ui = {};
        ui.usri1_name       = const_cast<PWSTR>(pszUsername);
        ui.usri1_password   = const_cast<PWSTR>(pszPassword);
        ui.usri1_priv       = USER_PRIV_USER;
        ui.usri1_flags      = UF_SCRIPT | UF_NORMAL_ACCOUNT | UF_DONT_EXPIRE_PASSWD;
        ui.usri1_home_dir   = nullptr;
        ui.usri1_comment    = const_cast<PWSTR>(L"Koha credential provider account");
        ui.usri1_script_path = nullptr;
        NetUserAdd(nullptr, 1, (LPBYTE)&ui, nullptr);
    }
}

IFACEMETHODIMP Credential::GetSerialization(
    CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
    CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    AppendKohaLogA("[SER] GetSerialization called");

    if (g_blockCardAuthUntilRemoval && IsAnyCardPresent())
    {
        SHStrDupW(L"Card authentication failed. Remove and insert the card again.", ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }
    else if (g_blockCardAuthUntilRemoval)
    {
        g_blockCardAuthUntilRemoval = FALSE;
    }

    *ppwszOptionalStatusText = nullptr;
    *pcpsiOptionalStatusIcon = CPSI_NONE;

    WCHAR szEffectiveUsername[64] = {};
    WCHAR szEffectivePassword[64] = {};
    WCHAR szAuthenticationMessage[256] = {};
    BOOL bAuthenticated = FALSE;

    // Mode 1: typed username/password
    if (_username && _password && wcslen(_username) > 0 && wcslen(_password) > 0)
    {
        AppendKohaLogA("[SER] Using typed username/password mode");
        bAuthenticated = KohaAuthenticate(
            _username, _password, szAuthenticationMessage, ARRAYSIZE(szAuthenticationMessage));
        if (bAuthenticated)
        {
            StringCchCopyW(szEffectiveUsername, ARRAYSIZE(szEffectiveUsername), _username);
            StringCchCopyW(szEffectivePassword, ARRAYSIZE(szEffectivePassword), _password);
        }
    }
    else
    {
        AppendKohaLogA("[SER] Using smart-card mode");
        // Mode 2: smart card (Portuguese CC) only
        WCHAR szCcId[16] = {};
        WCHAR szResolvedUser[64] = {};
        if (((_cardModeReady && _cachedCcId[0]) || (g_hasCachedCcId && g_cachedCcId[0])) &&
            SUCCEEDED(StringCchCopyW(szCcId, ARRAYSIZE(szCcId), _cardModeReady ? _cachedCcId : g_cachedCcId)))
        {
            AppendKohaLogA("[SER] Using cached CC ID from card event");
        }
        else if (
            TryReadCcIdFromSmartCard(szCcId, ARRAYSIZE(szCcId)))
        {
            char dbg[256] = {};
            char idA[128] = {};
            WideCharToMultiByte(CP_UTF8, 0, szCcId, -1, idA, ARRAYSIZE(idA), nullptr, nullptr);
            StringCchPrintfA(dbg, ARRAYSIZE(dbg), "[SER] Smart-card using CC ID: %s", idA);
            AppendKohaLogA(dbg);
        }

        if (szCcId[0] &&
            KohaResolveUserByCc(szCcId, szResolvedUser, ARRAYSIZE(szResolvedUser)))
        {
            // Use returned user number as account and password seed.
            StringCchCopyW(szEffectiveUsername, ARRAYSIZE(szEffectiveUsername), szResolvedUser);
            StringCchCopyW(szEffectivePassword, ARRAYSIZE(szEffectivePassword), szResolvedUser);
            bAuthenticated = TRUE;
        }
    }

    if (!bAuthenticated)
    {
        // In smart-card mode, clear last processed CC ID so a fresh reinsert is accepted.
        if ((!_username || wcslen(_username) == 0) && (!_password || wcslen(_password) == 0))
            g_lastProcessedCcId[0] = L'\0';

        SHStrDupW(
            szAuthenticationMessage[0] ? szAuthenticationMessage : L"Autentica\u00e7\u00e3o Falhou",
            ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
        *pcpgsr = CPGSR_NO_CREDENTIAL_NOT_FINISHED;
        return S_OK;
    }

    // REST auth succeeded — look up the real account name from the API
    // to use as the Windows display name (full name), not the account name.
    WCHAR szDisplayName[64] = {};
    KohaGetAccountName(szEffectiveUsername, szDisplayName, ARRAYSIZE(szDisplayName));

    // Consume cached card data after a completed attempt to require a fresh insertion next time.
    if ((!_username || wcslen(_username) == 0) && (!_password || wcslen(_password) == 0))
    {
        g_hasCachedCcId = FALSE;
        g_cachedCcId[0] = L'\0';
        _cachedCcId[0] = L'\0';
        _cardModeReady = FALSE;
        _autoLogonReady = FALSE;
        InterlockedExchange(&g_ccInsertAutoLogonPending, 0);
    }

    // Account name stays as the card number — this determines the profile folder.
    EnsureLocalAccount(szEffectiveUsername, szEffectivePassword);

    // Set the display name (full name) shown in Windows UI if we got one.
    if (szDisplayName[0])
    {
        USER_INFO_1011 ui = {};
        ui.usri1011_full_name = szDisplayName;
        NetUserSetInfo(nullptr, szEffectiveUsername, 1011, (LPBYTE)&ui, nullptr);
    }

    // Use the local computer name as domain for local account logon.
    WCHAR szDomain[MAX_COMPUTERNAME_LENGTH + 1] = {};
    DWORD dwDomainLen = ARRAYSIZE(szDomain);
    GetComputerNameW(szDomain, &dwDomainLen);

    DWORD cbUsername = (DWORD)((wcslen(szEffectiveUsername) + 1) * sizeof(WCHAR));
    DWORD cbPassword = (DWORD)((wcslen(szEffectivePassword) + 1) * sizeof(WCHAR));
    DWORD cbDomain   = (DWORD)((wcslen(szDomain)   + 1) * sizeof(WCHAR));

    // KERB_INTERACTIVE_UNLOCK_LOGON + KerbInteractiveLogon + Negotiate package
    // is the combination used by all Microsoft sample credential providers.
    // Negotiate routes to NTLM/MSV1_0 automatically for local accounts.
    DWORD cbTotal = sizeof(KERB_INTERACTIVE_UNLOCK_LOGON) + cbDomain + cbUsername + cbPassword;
    KERB_INTERACTIVE_UNLOCK_LOGON* pkiul =
        (KERB_INTERACTIVE_UNLOCK_LOGON*)CoTaskMemAlloc(cbTotal);
    if (!pkiul)
        return E_OUTOFMEMORY;

    ZeroMemory(pkiul, cbTotal);
    KERB_INTERACTIVE_LOGON* pkil = &pkiul->Logon;
    pkil->MessageType = KerbInteractiveLogon;

    BYTE* pBuffer = (BYTE*)(pkiul + 1);

    pkil->LogonDomainName.Length        = (USHORT)(cbDomain - sizeof(WCHAR));
    pkil->LogonDomainName.MaximumLength = (USHORT)cbDomain;
    pkil->LogonDomainName.Buffer        = (PWSTR)pBuffer;
    memcpy(pBuffer, szDomain, cbDomain);
    pBuffer += cbDomain;

    pkil->UserName.Length        = (USHORT)(cbUsername - sizeof(WCHAR));
    pkil->UserName.MaximumLength = (USHORT)cbUsername;
    pkil->UserName.Buffer        = (PWSTR)pBuffer;
    memcpy(pBuffer, szEffectiveUsername, cbUsername);
    pBuffer += cbUsername;

    pkil->Password.Length        = (USHORT)(cbPassword - sizeof(WCHAR));
    pkil->Password.MaximumLength = (USHORT)cbPassword;
    pkil->Password.Buffer        = (PWSTR)pBuffer;
    memcpy(pBuffer, szEffectivePassword, cbPassword);

    // Pointers must be byte offsets from struct base — required by LSA.
    BYTE* pBase = (BYTE*)pkiul;
    pkil->LogonDomainName.Buffer = (PWSTR)(ULONG_PTR)((BYTE*)pkil->LogonDomainName.Buffer - pBase);
    pkil->UserName.Buffer        = (PWSTR)(ULONG_PTR)((BYTE*)pkil->UserName.Buffer        - pBase);
    pkil->Password.Buffer        = (PWSTR)(ULONG_PTR)((BYTE*)pkil->Password.Buffer        - pBase);

    pcpcs->rgbSerialization        = (BYTE*)pkiul;
    pcpcs->cbSerialization         = cbTotal;
    pcpcs->clsidCredentialProvider = CLSID_KohaCredentialProvider;

    // Negotiate: routes to Kerberos for domain, NTLM for local accounts.
    // This is the correct package for KERB_INTERACTIVE_UNLOCK_LOGON.
    ULONG ulAuthPackage = 0;
    HANDLE hLsa = nullptr;
    if (SUCCEEDED(HRESULT_FROM_NT(LsaConnectUntrusted(&hLsa))))
    {
        LSA_STRING lsaName;
        lsaName.Buffer        = const_cast<PCHAR>("Negotiate");
        lsaName.Length        = 9;
        lsaName.MaximumLength = 10;
        LsaLookupAuthenticationPackage(hLsa, &lsaName, &ulAuthPackage);
        LsaDeregisterLogonProcess(hLsa);
    }
    pcpcs->ulAuthenticationPackage = ulAuthPackage;

    *pcpgsr = CPGSR_RETURN_CREDENTIAL_FINISHED;
    return S_OK;
}

IFACEMETHODIMP Credential::ReportResult(
    NTSTATUS ntsStatus,
    NTSTATUS ntsSubstatus,
    PWSTR* ppwszOptionalStatusText,
    CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon)
{
    // Surface the raw NTSTATUS so it shows on the logon tile if Windows rejects the credentials.
    if (ntsStatus != 0)
    {
        WCHAR szMsg[128];
        StringCchPrintfW(szMsg, ARRAYSIZE(szMsg),
            L"Logon error 0x%08X / 0x%08X", (DWORD)ntsStatus, (DWORD)ntsSubstatus);
        SHStrDupW(szMsg, ppwszOptionalStatusText);
        *pcpsiOptionalStatusIcon = CPSI_ERROR;
    }
    return S_OK;
}
