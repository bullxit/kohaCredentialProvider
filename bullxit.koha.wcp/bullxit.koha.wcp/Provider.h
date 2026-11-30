#pragma once
#include <atlbase.h>
#include <atlcom.h>
#include "credentialprovider.h"
#include "Guids.h"
#include "resource.h"

class Provider :
    public CComObjectRootEx<CComMultiThreadModel>,
    public CComCoClass<Provider, &CLSID_KohaCredentialProvider>,
    public ICredentialProvider
{
public:
    DECLARE_NOT_AGGREGATABLE(Provider)
    DECLARE_CLASSFACTORY()
    DECLARE_REGISTRY_RESOURCEID(IDR_PROVIDER)

    BEGIN_COM_MAP(Provider)
        COM_INTERFACE_ENTRY(ICredentialProvider)
    END_COM_MAP()

    // ICredentialProvider
    IFACEMETHODIMP SetUsageScenario(CREDENTIAL_PROVIDER_USAGE_SCENARIO cpus, DWORD dwFlags) override;
    IFACEMETHODIMP SetSerialization(const CREDENTIAL_PROVIDER_CREDENTIAL_SERIALIZATION* pcpcs) override;
    IFACEMETHODIMP Advise(ICredentialProviderEvents* pcpe, UINT_PTR upAdviseContext) override;
    IFACEMETHODIMP UnAdvise() override;
    IFACEMETHODIMP GetFieldDescriptorCount(DWORD* pdwCount) override;
    IFACEMETHODIMP GetFieldDescriptorAt(DWORD dwIndex, CREDENTIAL_PROVIDER_FIELD_DESCRIPTOR** ppcpfd) override;
    IFACEMETHODIMP GetCredentialCount(DWORD* pdwCount, DWORD* pdwDefault, BOOL* pbAutoLogonWithDefault) override;
    IFACEMETHODIMP GetCredentialAt(DWORD dwIndex, ICredentialProviderCredential** ppcpc) override;

    Provider();
    ~Provider();

private:
    CComPtr<ICredentialProviderCredential> _credential;
};
