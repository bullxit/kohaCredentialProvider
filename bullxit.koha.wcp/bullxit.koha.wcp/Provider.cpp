#include "Provider.h"
#include "Credential.h"
#include <shlwapi.h>
#pragma comment(lib, "shlwapi.lib")

ICredentialProviderEvents* g_pProviderEvents = nullptr;
UINT_PTR g_upAdviseContext = 0;
volatile LONG g_ccAutoLogonRequested = 0;

Provider::Provider()
{}

Provider::~Provider()
{}

IFACEMETHODIMP Provider::SetUsageScenario(
    CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus,
    DWORD dwFlags)
{
    // We only support logon and unlock
    if (cpus == CPUS_LOGON || cpus == CPUS_UNLOCK_WORKSTATION)
        return S_OK;

    return E_NOTIMPL;
}

IFACEMETHODIMP Provider::SetSerialization(
    const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs)
{
    // We are not using pre-serialized credentials
    return E_NOTIMPL;
}

IFACEMETHODIMP Provider::Advise(
    ICredentialProviderEvents* pcpe,
    UINT_PTR upAdviseContext)
{
    if (g_pProviderEvents)
    {
        g_pProviderEvents->Release();
        g_pProviderEvents = nullptr;
    }

    g_pProviderEvents = pcpe;
    if (g_pProviderEvents)
        g_pProviderEvents->AddRef();

    g_upAdviseContext = upAdviseContext;

    return S_OK;
}

IFACEMETHODIMP Provider::UnAdvise()
{
    if (g_pProviderEvents)
    {
        g_pProviderEvents->Release();
        g_pProviderEvents = nullptr;
    }
    g_upAdviseContext = 0;
    return S_OK;
}

IFACEMETHODIMP Provider::GetFieldDescriptorCount(DWORD* pdwCount)
{
    *pdwCount = FID_COUNT;
    return S_OK;
}

IFACEMETHODIMP Provider::GetFieldDescriptorAt(
    DWORD dwIndex,
    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd)
{
    static const struct { DWORD id; CREDENTIAL_PROVIDER_FIELD_TYPE type; PCWSTR label; } fields[] =
    {
        { FID_TILE_IMAGE, CPFT_TILE_IMAGE,     L"BLCS"     },
        { FID_USERNAME,   CPFT_EDIT_TEXT,      L"Utente"   },
        { FID_PASSWORD,   CPFT_PASSWORD_TEXT,  L"Password" },
        { FID_SUBMIT,     CPFT_SUBMIT_BUTTON,  L"Autenticar" },
    };

    if (dwIndex >= FID_COUNT || !ppcpfd)
        return E_INVALIDARG;

    CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR* pcpfd =
        (CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR*)CoTaskMemAlloc(sizeof(CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR));
    if (!pcpfd)
        return E_OUTOFMEMORY;

    ZeroMemory(pcpfd, sizeof(*pcpfd));
    pcpfd->dwFieldID = fields[dwIndex].id;
    pcpfd->cpft      = fields[dwIndex].type;

    HRESULT hr = SHStrDupW(fields[dwIndex].label, &pcpfd->pszLabel);
    if (FAILED(hr))
    {
        CoTaskMemFree(pcpfd);
        return hr;
    }

    *ppcpfd = pcpfd;
    return S_OK;
}

IFACEMETHODIMP Provider::GetCredentialCount(
    DWORD* pdwCount,
    DWORD* pdwDefault,
    BOOL* pbAutoLogonWithDefault)
{
    *pdwCount = 1;       // one tile
    *pdwDefault = 0;     // default tile
    *pbAutoLogonWithDefault = (InterlockedExchange(&g_ccAutoLogonRequested, 0) != 0) ? TRUE : FALSE;
    return S_OK;
}

IFACEMETHODIMP Provider::GetCredentialAt(
    DWORD dwIndex,
    ICredentialProviderCredential** ppcpc)
{
    if (dwIndex != 0 || !ppcpc)
        return E_INVALIDARG;

    if (!_credential)
    {
        CComObject<Credential>* pCred = nullptr;
        HRESULT hr = CComObject<Credential>::CreateInstance(&pCred);
        if (FAILED(hr))
            return hr;
        _credential = pCred; // CComPtr takes ownership, no manual AddRef needed
    }

    return _credential.CopyTo(ppcpc);
}
