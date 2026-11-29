#pragma once
#include "framework.h"
#include <DbgHelp.h>
#include <memory>
#include <functional>
#pragma comment(lib, "Dbghelp.lib")

static BOOL EnableDebugPrivilege() {
	HANDLE hToken;
	LUID sedebugnameValue;
	TOKEN_PRIVILEGES tkp{};
	if (!OpenProcessToken(GetCurrentProcess(),
		TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
		return FALSE;
	}
	if (!LookupPrivilegeValue(NULL, SE_DEBUG_NAME, &sedebugnameValue)) {
		__try { if (hToken) CloseHandle(hToken); }
		__except (EXCEPTION_EXECUTE_HANDLER) {};
		return FALSE;
	}
	tkp.PrivilegeCount = 1;
	tkp.Privileges[0].Luid = sedebugnameValue;
	tkp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
	if (!AdjustTokenPrivileges(hToken, FALSE, &tkp, sizeof(tkp), NULL, NULL)) {
		__try { if (hToken) CloseHandle(hToken); }
		__except (EXCEPTION_EXECUTE_HANDLER) {};
		return FALSE;
	}
	__try { if (hToken) CloseHandle(hToken); }
	__except (EXCEPTION_EXECUTE_HANDLER) {};
	return TRUE;
}

namespace {
	using NtQueryInformationProcess_t = NTSTATUS(NTAPI*)(
		HANDLE,
		ULONG,
		PVOID,
		ULONG,
		PULONG
		);

	using NtSetInformationProcess_t = NTSTATUS(NTAPI*)(
		HANDLE,
		ULONG,
		PVOID,
		ULONG
		);

	constexpr ULONG ProcessDebugFlags = 0x1F;
	constexpr ULONG PROCESS_DEBUG_INHERIT = 0x00000001;

	NTSTATUS SetDebugInherit(HANDLE hProcess, bool inherit) {
		static const auto NtQueryInformationProcess =
			reinterpret_cast<NtQueryInformationProcess_t>(
				GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
					"NtQueryInformationProcess"));

		static const auto NtSetInformationProcess =
			reinterpret_cast<NtSetInformationProcess_t>(
				GetProcAddress(GetModuleHandleW(L"ntdll.dll"),
					"NtSetInformationProcess"));

		if (!NtQueryInformationProcess || !NtSetInformationProcess)
			return static_cast<NTSTATUS>(0xC000007A);

		ULONG flags = 0;
		ULONG returned = 0;

		NTSTATUS status = NtQueryInformationProcess(
			hProcess,
			ProcessDebugFlags,
			&flags,
			sizeof(flags),
			&returned
		);

		if (status < 0)
			return status;

		if (inherit)
			flags |= PROCESS_DEBUG_INHERIT;
		else
			flags &= ~PROCESS_DEBUG_INHERIT;

		return NtSetInformationProcess(
			hProcess,
			ProcessDebugFlags,
			&flags,
			sizeof(flags)
		);
	}
}

static BOOL DebugActiveProcess2(
	_In_ DWORD dwProcessId
) {
	if (!DebugActiveProcess(dwProcessId)) return FALSE;
	HANDLE hProcess = OpenProcess(
		PROCESS_QUERY_INFORMATION | PROCESS_SET_INFORMATION,
		FALSE,
		dwProcessId
	);
	NTSTATUS status = SetDebugInherit(hProcess, true);
	CloseHandle(hProcess);
	if (status < 0) {
		return 2;
	}
	return TRUE;
}

static BOOL WaitForDebugEvent2(
	_Out_ LPDEBUG_EVENT lpDebugEvent,
	_In_ DWORD dwMilliseconds
) {
	using t = BOOL(APIENTRY*)(LPDEBUG_EVENT, DWORD);
	static HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
	if (!k32) __fastfail(2);
	static t fp = nullptr;
	if (!fp) {
		fp = (t)GetProcAddress(k32, "WaitForDebugEventEx");
		if (!fp) fp = (t)GetProcAddress(k32, "WaitForDebugEvent");
		if (!fp) __fastfail(2);
	}
	return fp(lpDebugEvent, dwMilliseconds);
}

// https://learn.microsoft.com/zh-cn/windows/win32/debug/writing-the-debugger-s-main-loop
