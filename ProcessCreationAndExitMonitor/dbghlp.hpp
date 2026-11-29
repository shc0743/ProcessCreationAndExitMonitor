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
