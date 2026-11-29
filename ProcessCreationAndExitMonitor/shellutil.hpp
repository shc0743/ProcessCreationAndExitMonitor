#pragma once
#include "framework.h"
#include "../../w32oop/w32use.hpp"
#include <shobjidl.h>
#include <shlobj.h>
#include <string>

// TODO: add customizable args
static std::wstring GetUserOpenFileName(HWND hwnd) {
    std::wstring result;
    IFileOpenDialog* pFileOpen = nullptr;
    IShellItem* pItem = nullptr;
    PWSTR filePath = nullptr;
    bool needUninit = false;

    COMDLG_FILTERSPEC filter[] = {
        { L"Application", L"*.exe;*.com;*.scr" },
        { L"All Files", L"*.*" }
    };
    PWSTR pProfilePath = nullptr;

    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    if (SUCCEEDED(hr)) {
        needUninit = true;
    }
    else if (hr != RPC_E_CHANGED_MODE) {
        MessageBoxW(hwnd, ErrorChecker(hr).message().c_str(), NULL, MB_ICONHAND);
        goto cleanup;
    }

    hr = CoCreateInstance(
        CLSID_FileOpenDialog,
        NULL,
        CLSCTX_INPROC_SERVER,
        IID_IFileOpenDialog,
        reinterpret_cast<void**>(&pFileOpen)
    );
    if (FAILED(hr)) {
        MessageBoxW(hwnd, ErrorChecker(hr).message().c_str(), NULL, MB_ICONHAND);
        goto cleanup;
    }

    // {4B3DC92B-E117-4031-9EA2-795FB554FCEE}
    static const GUID client = 
    { 0x4b3dc92b, 0xe117, 0x4031, { 0x9e, 0xa2, 0x79, 0x5f, 0xb5, 0x54, 0xfc, 0xee } };
    pFileOpen->SetClientGuid(client);

    pFileOpen->SetFileTypes(_countof(filter), filter);

    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, NULL, &pProfilePath))) {
        IShellItem* pDefaultFolder = nullptr;
        if (SUCCEEDED(SHCreateItemFromParsingName(
            pProfilePath, NULL, IID_IShellItem,
            reinterpret_cast<void**>(&pDefaultFolder)))) {
            pFileOpen->SetDefaultFolder(pDefaultFolder);
            pDefaultFolder->Release();
        }
        CoTaskMemFree(pProfilePath);
        pProfilePath = nullptr;
    }

    pFileOpen->SetTitle(L"Choose an application");

    hr = pFileOpen->Show(hwnd);
    if (FAILED(hr)) goto cleanup;

    hr = pFileOpen->GetResult(&pItem);
    if (FAILED(hr)) goto cleanup;

    hr = pItem->GetDisplayName(SIGDN_FILESYSPATH, &filePath);
    if (FAILED(hr)) goto cleanup;

    result = filePath;

cleanup:
    if (filePath)   CoTaskMemFree(filePath);
    if (pItem)      pItem->Release();
    if (pFileOpen)  pFileOpen->Release();
    if (needUninit) CoUninitialize();

    return result;
}

