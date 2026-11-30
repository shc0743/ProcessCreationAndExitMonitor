#pragma once
#include "framework.h"
#include "../../w32oop/w32use.hpp"
#include <shobjidl.h>
#include <shlobj.h>
#include <TlHelp32.h>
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

// TODO: add customizable args
static std::wstring GetUserSaveFileName(HWND hwnd) {
    std::wstring result;
    IFileSaveDialog* pFileSave = nullptr;
    IShellItem* pItem = nullptr;
    PWSTR filePath = nullptr;
    bool needUninit = false;

    COMDLG_FILTERSPEC filter[] = {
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
        CLSID_FileSaveDialog,
        NULL,
        CLSCTX_INPROC_SERVER,
        IID_IFileSaveDialog,
        reinterpret_cast<void**>(&pFileSave)
    );
    if (FAILED(hr)) {
        MessageBoxW(hwnd, ErrorChecker(hr).message().c_str(), NULL, MB_ICONHAND);
        goto cleanup;
    }

    pFileSave->SetFileTypes(_countof(filter), filter);

    if (SUCCEEDED(SHGetKnownFolderPath(FOLDERID_Profile, 0, NULL, &pProfilePath))) {
        IShellItem* pDefaultFolder = nullptr;
        if (SUCCEEDED(SHCreateItemFromParsingName(
            pProfilePath, NULL, IID_IShellItem,
            reinterpret_cast<void**>(&pDefaultFolder)))) {
            pFileSave->SetDefaultFolder(pDefaultFolder);
            pDefaultFolder->Release();
        }
        CoTaskMemFree(pProfilePath);
        pProfilePath = nullptr;
    }

    pFileSave->SetTitle(L"Save as");
    pFileSave->SetOptions(FOS_OVERWRITEPROMPT);

    hr = pFileSave->Show(hwnd);
    if (FAILED(hr)) goto cleanup;

    hr = pFileSave->GetResult(&pItem);
    if (FAILED(hr)) goto cleanup;

    hr = pItem->GetDisplayName(SIGDN_FILESYSPATH, &filePath);
    if (FAILED(hr)) goto cleanup;

    result = filePath;

cleanup:
    if (filePath)   CoTaskMemFree(filePath);
    if (pItem)      pItem->Release();
    if (pFileSave)  pFileSave->Release();
    if (needUninit) CoUninitialize();

    return result;
}

inline DWORD SuspendOrResumeProcess(HANDLE hProcess, const char* func_name) {
    typedef DWORD(WINAPI* PROCTYPE)(HANDLE);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll) return GetLastError();
    PROCTYPE pfn = (PROCTYPE)GetProcAddress(ntdll, func_name);
    if (!pfn) return GetLastError();
    return pfn(hProcess);
}

inline DWORD SuspendProcess(HANDLE hProcess) {
    return SuspendOrResumeProcess(hProcess, "NtSuspendProcess");
}

inline DWORD ResumeProcess(HANDLE hProcess) {
    return SuspendOrResumeProcess(hProcess, "NtResumeProcess");
}

static DWORD GetParentIdentifier(DWORD Identifier) {
    if (Identifier == 0) {
        return 0;
    }

    DWORD dwParentId = 0;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return 0;
    }

    PROCESSENTRY32W pe = {};
    pe.dwSize = sizeof(pe);
    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            if (pe.th32ProcessID == Identifier) {
                dwParentId = pe.th32ParentProcessID;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe));
    }

    CloseHandle(hSnapshot);
    return dwParentId;
}

