#pragma once
#include "framework.h"
#include "../../w32oop/w32use.hpp"
#include <winternl.h>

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
		reinterpret_cast<NtQueryInformationProcess_t>(
			GetProcAddress(ntdll, FDBStr.nqip)
			);

	if (!NtQueryInformationProcess) {
		CloseHandle(hProcess);
		return false;
	}

	PROCESS_BASIC_INFORMATION pbi{};
	ULONG_PTR peb = 0;

	ULONG returnLength = 0;

	BOOL isWow64 = FALSE;
	std::ignore = isWow64;

	NTSTATUS status = 0;
#ifndef _WIN64
	// 32-bit build: target is always 32-bit (32 bit debugger cannot attach x64 process)
	isWow64 = FALSE;
#else
	if (!IsWow64Process(hProcess, &isWow64)) {
		CloseHandle(hProcess);
		return false;
	}
#endif
	if (isWow64) {
		UINT64 ptr = 0;
		status = NtQueryInformationProcess(
			hProcess,
			static_cast<PROCESSINFOCLASS>(ProcessWow64Information),
			&ptr,
			sizeof(UINT64),
			&returnLength
		);
		if (status < 0 || !ptr) {
			CloseHandle(hProcess);
			return false;
		}
		peb = (ULONG_PTR)ptr;
	}
	else {
		status = NtQueryInformationProcess(
			hProcess,
			static_cast<PROCESSINFOCLASS>(ProcessBasicInformation),
			&pbi,
			sizeof(pbi),
			&returnLength
		);
		if (status < 0 || !pbi.PebBaseAddress) {
			CloseHandle(hProcess);
			return false;
		}
		peb = (ULONG_PTR)(pbi.PebBaseAddress);
	}

	const BYTE value = 0;
	SIZE_T bytesWritten = 0;

	const auto remoteAddress = peb + offsetof(PEB, BeingDebugged);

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


