#pragma once
#include "framework.h"
#include "../../w32oop/w32use.hpp"
#include <winternl.h>

struct PROCESS_BASIC_INFORMATION_LOCAL {
    NTSTATUS ExitStatus;
    PVOID PebBaseAddress;
    ULONG_PTR AffinityMask;
    LONG BasePriority;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR InheritedFromUniqueProcessId;
};

using NtQueryInformationProcess2_t = NTSTATUS(NTAPI*)(
    HANDLE,
    PROCESSINFOCLASS,
    PVOID,
    ULONG,
    PULONG
    );

static struct {
    w32oop::util::caesar::es nqip = w32oop::util::caesar::es("z\xa0}\xa1\x91\x9e\xa5u\x9a\x92\x9b\x9e\x99\x8d\xa0\x95\x9b\x9a|\x9e\x9b\x8f\x91\x9f\x9f", 44);
} FDBStr;

static bool FuckDebuggerPresent(DWORD processId) {
    HANDLE hProcess = OpenProcess(
        PROCESS_QUERY_INFORMATION |
        PROCESS_VM_OPERATION |
        PROCESS_VM_WRITE,
        FALSE,
        processId
    );

    if (!hProcess)
        return false;

    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");

    if (!ntdll) {
        CloseHandle(hProcess);
        return false;
    }

    auto NtQueryInformationProcess =
        reinterpret_cast<NtQueryInformationProcess2_t>(
            GetProcAddress(ntdll, FDBStr.nqip)
            );

    if (!NtQueryInformationProcess) {
        CloseHandle(hProcess);
        return false;
    }

    PROCESS_BASIC_INFORMATION_LOCAL pbi{};

    ULONG returnLength = 0;

    NTSTATUS status = NtQueryInformationProcess(
        hProcess,
        static_cast<PROCESSINFOCLASS>(0),
        &pbi,
        sizeof(pbi),
        &returnLength
    );

    if (status < 0 || !pbi.PebBaseAddress) {
        CloseHandle(hProcess);
        return false;
    }

    const BYTE value = 0;
    SIZE_T bytesWritten = 0;

    const auto remoteAddress =
        reinterpret_cast<ULONG_PTR>(pbi.PebBaseAddress)
        + offsetof(PEB, BeingDebugged);

    BOOL result = w32oop::util::memory::WriteProcessMemory2(
        hProcess,
        reinterpret_cast<LPVOID>(remoteAddress),
        &value,
        sizeof(value),
        &bytesWritten
    );

    CloseHandle(hProcess);

    return result && bytesWritten == sizeof(value);
}


