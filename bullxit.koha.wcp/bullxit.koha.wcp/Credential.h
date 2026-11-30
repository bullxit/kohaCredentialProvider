#pragma once
#include <atlbase.h>
#include <atlcom.h>
#include <winhttp.h>
#include "credentialprovider.h"
#include "Guids.h"

// REST API endpoint for authentication
#define KOHA_API_HOST       L"www.blcs.pt"       // TODO: set your server hostname
#define KOHA_API_PATH       L"/api/Utentes/authv2"                    // returns { "success": bool, "message": string }
#define KOHA_API_PATH_CC    L"/api/Utentes/gnubcc/%s"                 // smart card lookup endpoint (returns user number, NF or ERR)
#define KOHA_API_PORT       443

// Basic Authentication credentials for the API endpoint
// These are the credentials used to reach the API itself, not the user credentials.
#define KOHA_BASIC_USER     L"f10"              // TODO: set Basic Auth username
#define KOHA_BASIC_PASS     L"fdecimal2015"          // TODO: set Basic Auth password

// Tile image shown on the Windows logon screen (PNG with transparency supported)
#define KOHA_TILE_IMAGE     L"C:\\Windows\\System32\\bxwcp_logo.png"  // TODO: set your logo path

// Field IDs
extern HINSTANCE HINST_THISCOMPONENT;
extern ICredentialProviderEvents* g_pProviderEvents;
extern UINT_PTR g_upAdviseContext;
extern volatile LONG g_ccAutoLogonRequested;

enum KOHA_FIELD_ID : DWORD
{
    FID_TILE_IMAGE = 0,
    FID_USERNAME   = 1,
    FID_PASSWORD   = 2,
    FID_SUBMIT     = 3,
    FID_COUNT      = 4
};

class Credential :
    public CComObjectRootEx<CComMultiThreadModel>,
    public CComCoClass<Credential, &CLSID_KohaCredential>,
    public ICredentialProviderCredential
{
public:
    DECLARE_NOT_AGGREGATABLE(Credential)

    BEGIN_COM_MAP(Credential)
        COM_INTERFACE_ENTRY(ICredentialProviderCredential)
    END_COM_MAP()

    Credential();
    ~Credential();

    // ICredentialProviderCredential
    IFACEMETHODIMP Advise(ICredentialProviderCredentialEvents* pcpce) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP SetSelected(BOOL* pbAutoLogon) override;
    IFACEMETHODIMP SetDeselected() override;
    IFACEMETHODIMP GetFieldState(DWORD dwFieldID,
        CREDENTIAL_PROVIDER_FIELD_STATE* pcpfs,
        CREDENTIAL_PROVIDER_FIELD_INTERACTIVE_STATE* pcpfis) override;
    IFACEMETHODIMP GetStringValue(DWORD dwFieldID, PWSTR* ppwsz) override;
    IFACEMETHODIMP GetBitmapValue(DWORD dwFieldID, HBITMAP* phbmp) override;
    IFACEMETHODIMP GetCheckboxValue(DWORD dwFieldID, BOOL* pbChecked, PWSTR* ppwszLabel) override;
    IFACEMETHODIMP GetSubmitButtonValue(DWORD dwFieldID, DWORD* pdwAdjacentTo) override;
    IFACEMETHODIMP SetStringValue(DWORD dwFieldID, PCWSTR pwz) override;
    IFACEMETHODIMP SetCheckboxValue(DWORD dwFieldID, BOOL bChecked) override;
    IFACEMETHODIMP GetComboBoxValueCount(DWORD dwFieldID, DWORD* pdwCount, DWORD* pdwCurrentlySelectedItem) override;
    IFACEMETHODIMP GetComboBoxValueAt(DWORD dwFieldID, DWORD dwItem, PWSTR* ppwszItem) override;
    IFACEMETHODIMP SetComboBoxSelectedValue(DWORD dwFieldID, DWORD dwSelectedItem) override;
    IFACEMETHODIMP CommandLinkClicked(DWORD dwFieldID) override;
    IFACEMETHODIMP GetSerialization(
        CREDENTIAL_PROVIDER_GET_SERIALIZATION_RESPONSE* pcpgsr,
        CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs,
        PWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;
    IFACEMETHODIMP ReportResult(
        NTSTATUS ntsStatus,
        NTSTATUS ntsSubstatus,
        PWSTR* ppwszOptionalStatusText,
        CREDENTIAL_PROVIDER_STATUS_ICON* pcpsiOptionalStatusIcon) override;

    void OnCardEvent();

private:
    PWSTR _username;
    PWSTR _password;
    ICredentialProviderCredentialEvents* _pcpce;
    DWORD _ccCallbackHandles[8];
    DWORD _ccCallbackCount;
    WCHAR _cachedCcId[64];
    BOOL _cardModeReady;
    BOOL _autoLogonReady;
};
