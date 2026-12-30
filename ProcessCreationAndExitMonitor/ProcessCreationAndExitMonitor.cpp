// ProcessCreationAndExitMonitor.cpp : 定义应用程序的入口点。
//

#include "framework.h"
#include "ProcessCreationAndExitMonitor.h"
#include "../../w32oop/w32use.hpp"
#include "shellutil.hpp"
#include "dbghlp.hpp"
#include "hacked.hpp"
#include <unordered_set>
#include <shared_mutex>
#include <filesystem>

#pragma comment(linker, "\"/manifestdependency:type='win32' \
	name='Microsoft.Windows.Common-Controls' version='6.0.0.0' \
	processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")
#pragma comment(lib, "comctl32.lib")

static bool DoesUserUsesChinese() {
	static auto langID = PRIMARYLANGID(GetUserDefaultUILanguage());
#pragma warning(push)
#pragma warning(disable: 6287)
	return langID == LANG_CHINESE ||
		langID == LANG_CHINESE_SIMPLIFIED ||
		langID == LANG_CHINESE_TRADITIONAL;
#pragma warning(pop)
}

static std::wstring GetFilePathByHandle(HANDLE hFile, DWORD dwFlags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS) {
	if (hFile == INVALID_HANDLE_VALUE || !hFile) return {};

	DWORD needed = GetFinalPathNameByHandleW(hFile, nullptr, 0, dwFlags);
	if (needed == 0) return {};

	std::wstring path(needed, L'\0');
	DWORD ret = GetFinalPathNameByHandleW(hFile, path.data(), needed, dwFlags);
	if (ret == 0 || ret >= needed) return {};

	path.resize(ret);
	return path;
}

static bool LoadResToString(
	DWORD dwResName, std::wstring lpResType, std::string& outData, HMODULE hInst
) {
	HMODULE hInstance = hInst ? hInst : GetModuleHandle(NULL);

	HRSRC hResID = ::FindResourceW(
		hInstance, MAKEINTRESOURCEW(dwResName), lpResType.c_str());
	if (!hResID) return false;

	HGLOBAL hRes = ::LoadResource(hInstance, hResID);
	if (!hRes) return false;

	LPVOID pRes = ::LockResource(hRes);
	if (pRes == NULL) return false;

	DWORD dwResSize = ::SizeofResource(hInstance, hResID);
	if (dwResSize == 0) {
		outData.clear();
		return true;
	}

	outData.assign(static_cast<const char*>(pRes), dwResSize);
	return true;
}

struct AppVersion {
	bool created{};
	WORD major{}, minor{}, build{}, revision{};
};
#pragma comment(lib, "Version.lib")

static AppVersion GetSelfVersion() {
	auto path = ([]() -> std::wstring {
		auto buffer = std::make_unique<WCHAR[]>(32768);
		const DWORD length = GetModuleFileNameW(NULL, buffer.get(), 32768);
		if (length == 0 || length >= MAX_PATH) {
			return L".";
		}
		std::wstring path(buffer.get(), length);
		return path;
	})();

	DWORD dummy = 0;
	DWORD size = ::GetFileVersionInfoSizeW(path.c_str(), &dummy);
	if (size == 0) return AppVersion{ .created = true };

	std::vector<BYTE> data(size);
	if (!::GetFileVersionInfoW(path.c_str(), 0, size, data.data()))
		throw std::runtime_error("GetFileVersionInfoW failed");

	AppVersion v;
	v.created = true;

	VS_FIXEDFILEINFO* ffi = nullptr; UINT ffiLen = 0;
	if (::VerQueryValueW(data.data(), L"\\", reinterpret_cast<LPVOID*>(&ffi), &ffiLen)
		&& ffiLen >= sizeof(VS_FIXEDFILEINFO))
	{
		v.major = HIWORD(ffi->dwFileVersionMS);
		v.minor = LOWORD(ffi->dwFileVersionMS);
		v.build = HIWORD(ffi->dwFileVersionLS);
		v.revision = LOWORD(ffi->dwFileVersionLS);
	}
	return v;
}

static std::wstring GetSelfVersionStr() {
	auto data = GetSelfVersion();
	return std::format(L"{}.{}.{}.{}", data.major, data.minor, data.build, data.revision);
}

static void showMsgAsync(HWND hwnd2, std::wstring text, std::wstring title, UINT flags) {
	struct metablock {
		HWND hwnd;
		UINT flags;
		SIZE_T cbtext, cbtitle;
	};
	metablock m{};
	m.hwnd = hwnd2;
	m.flags = flags;
	m.cbtext = text.size() * sizeof(WCHAR);
	m.cbtitle = title.size() * sizeof(WCHAR);
	LPBYTE mem = (LPBYTE)VirtualAlloc(0, SIZE_T(sizeof(m) + m.cbtext + m.cbtitle),
		MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
	if (!mem) return;
	memcpy(mem, &m, sizeof(m));
	memcpy(mem + sizeof(m), text.data(), m.cbtext);
	memcpy(mem + sizeof(m) + m.cbtext, title.data(), m.cbtitle);
	try {
		std::thread([](LPBYTE data) {
			metablock* m = (metablock*)data;
			std::wstring text(LPCWSTR(data + sizeof(metablock)), m->cbtext / sizeof(WCHAR));
			std::wstring title(LPCWSTR(data + sizeof(metablock) + m->cbtext), m->cbtitle / sizeof(WCHAR));

			MessageBoxW(m->hwnd, text.c_str(), title.c_str(), m->flags);

			VirtualFree(data, 0, MEM_RELEASE);
		}, mem).detach();
	}
	catch (...) {
		VirtualFree(mem, 0, MEM_RELEASE);
		throw;
	}
}

namespace {
	static BOOL CALLBACK QuitAppHelper(HWND hWnd, LPARAM lParam) {
		static DWORD mypid = GetCurrentProcessId();
		DWORD pid = 0;
		GetWindowThreadProcessId(hWnd, &pid);
		if (pid == mypid && !GetParent(hWnd)) {
			((std::vector<HWND>*)lParam)->push_back(hWnd);
		}
		return TRUE;
	}
}
static void QuitApp() {
	std::vector<HWND> res;
	EnumWindows(QuitAppHelper, (LPARAM)(LPVOID)(&res));
	for (auto& i : res) PostMessageW(i, WM_CLOSE, 0, 0);
}


// app internal
constexpr UINT MYWM_CONFIRM_EXIT = WM_USER + 0x100 + 0x1;
constexpr UINT MYWM_FORCE_EXIT_INSTANCE = WM_USER + 0x100 + 0x2;
constexpr UINT MYWM_PASTE_RUN = WM_USER + 0x100 + 0x3;
constexpr UINT MYWM_COPY_SELECTED_EVENTS = WM_USER + 0x100 + 0x4;
constexpr UINT MYWM_SHOW_CREDITS = WM_USER + 0x100 + 0x5;
// app cross
constexpr UINT MYWM_FULLUPDATE = WM_USER + 0x200 + 0x1;
constexpr UINT MYWM_INFOUPDATE = WM_USER + 0x200 + 0x2;
constexpr UINT MYWM_CREATE_PROCESS = WM_USER + 0x200 + 0x3;
constexpr UINT MYWM_ATTACH_PROCESS = WM_USER + 0x200 + 0x4;
constexpr UINT MYWM_LOAD_PRELOAD_FILES = WM_USER + 0x200 + 0x5;


static std::array<HANDLE, 64> appInstances;
static std::shared_mutex appInstancesLock;
static std::vector<HANDLE> deadInstances;
static std::shared_mutex deadInstancesLock;
static std::atomic<bool> DoNotAskAgainForUserWantsToNewInstance = false;


class SettingsFactory {
	std::wstring appid;
public:
	SettingsFactory(std::wstring appid) : appid(appid) {}

public:
	RegistryKey work() {
		return RegistryKey(HKEY_CURRENT_USER).create(L"Software\\" + appid);
	}
};

static SettingsFactory appSettings(APPID);


class ProcessCreationAndExitMonitor_MainWindow;
class ProcessCreationAndExitMonitor_EmptyPlaceholder : public Window {
public:
	ProcessCreationAndExitMonitor_EmptyPlaceholder() : Window(L"", 640, 480, 0, 0, WS_OVERLAPPED) {}

protected:
	LinearLayout layout1;
	ConstraintLayout layout;

	void setup_event_handlers() override {
		setLayoutManager(&layout1);
	}

	COLORREF get_window_background_color() override {
		return RgbColor("#f0f0f0");
	}

	Static text1;
	Button button2, button3, button4;

	friend class ProcessCreationAndExitMonitor_MainWindow;

	void onCreated() override {
		layout1.orientation(LinearLayout::Orientation::Vertical);
		layout1.define(layout).margin(10).width(300).gravityCenter();
		
		text1.create(this, L"No process has been attached", 1, 1, 0, 0, text1.STYLE | SS_CENTER | SS_CENTERIMAGE);
		layout.define(text1)
			.constraintStart_toStartOf(nullptr).constraintTop_toTopOf(nullptr).constraintEnd_toEndOf(nullptr)
			.width(layout.MATCH_CONSTRAINT).height(30);

		button2.create(this, L"Create new process");
		layout.define(button2)
			.constraintStart_toStartOf(nullptr).constraintTop_toBottomOf(text1).constraintEnd_toEndOf(nullptr)
			.width(layout.MATCH_CONSTRAINT).height(30).marginTop(10);

		button4.create(this, L"Create custom process");
		layout.define(button4)
			.constraintStart_toStartOf(nullptr).constraintTop_toBottomOf(button2).constraintEnd_toEndOf(nullptr)
			.width(layout.MATCH_CONSTRAINT).height(30).marginTop(10);

		button3.create(this, L"Attach to an existing process");
		layout.define(button3)
			.constraintStart_toStartOf(nullptr).constraintTop_toBottomOf(button4).constraintEnd_toEndOf(nullptr)
			.width(layout.MATCH_CONSTRAINT).height(30).marginTop(10);

		if (DoesUserUsesChinese()) {
			text1.text(L"未附加任何进程");
			button2.text(L"创建新的进程");
			button4.text(L"创建自定义进程");
			button3.text(L"附加到现有的进程");
		}

		button2.onClick([this](EventData&) {
			PostMessageW(GetParent(hwnd), MYWM_CREATE_PROCESS, 0, 0);
		});

		button4.onClick([this](EventData&) {
			PostMessageW(GetParent(hwnd), MYWM_CREATE_PROCESS, 1, 0);
		});

		button3.onClick([this](EventData&) {
			PostMessageW(GetParent(hwnd), MYWM_ATTACH_PROCESS, 0, 0);
		});
	}

public:
	void focus() {
		button2.focus();
	}
};


class ProcessCreationAndExitMonitor_MainWindow : public Window {
public:
	ProcessCreationAndExitMonitor_MainWindow(size_t slotId) : Window(L"Process Creation And Exit Monitor", 
		640, 480, 0, 0, WS_OVERLAPPEDWINDOW, WS_EX_CONTROLPARENT), m_mySlot(slotId) {
		InitializeSRWLock(&EventsListLock);
	}

	HICON get_window_icon() override {
		return LoadIconW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDI_PROCESSCREATIONANDEXITMONITOR));
	}

	void focus() {
		placeholder_panel.focus();
	}

	void setPreloadFiles(std::vector<std::wstring> value) {
		preloadFiles = std::move(value);
	}

protected:
	size_t m_mySlot = 0;

	RegistryKey settings;

	struct psinfo {
		HANDLE hProcess;
		DWORD dwProcessId;
	};
	std::vector<psinfo> items;
	std::mutex itemsLock;
	std::vector<std::wstring> preloadFiles;
	
	EventObject stopEvent;
	EventObject workEvent;
	std::thread worker;

	struct workdata {
		enum WorkType {
			Unknown,
			ExitProcess, // deprecated: only keep for compatibility Reason
			AttachToProcess,
			DetachFromProcess,
			ForceDetachKillProcess,
		} type;
		struct {
			DWORD ExitCode;
			DWORD ProcessId;
			HANDLE ResumeAndCloseTheThreadAfterAttach;
			BOOL KillIfFail;
		} content;
	};
	std::deque<workdata> workQueue;
	std::mutex workQueueLock;

	ProcessCreationAndExitMonitor_EmptyPlaceholder placeholder_panel;
	SimpleListView list;
	SimpleListView list_processes_under_control;
	int dispmode = 0;
	bool autoscroll = true;
	std::atomic<bool> FailClosed = true;

	std::vector<SimpleListView::Row> EventsList;
	SRWLOCK EventsListLock;

	std::wstring saveFilePath;

	std::wstring sysTitleSuffix;

	struct {
		std::atomic<bool> pscreate = false;
		std::atomic<bool> psexit = false;
	} interference;

	void onCreated() override {
		settings = appSettings.work().create(L"Settings");
		sysTitleSuffix = L"Process Creation And Exit Monitor";

		SetMenu(hwnd, LoadMenuW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDC_PROCESSCREATIONANDEXITMONITOR)));
		placeholder_panel.create();
		append(placeholder_panel);
		placeholder_panel.override_style(WS_CHILD);
		list.set_parent(this);
		list.create(L"", 1, 1);
		list.set_columns({
			{L"PID", 80},
			{L"TID", 80},
			{L"Event", 2000},
		});
		list.full_row_select(true);
		list_processes_under_control.set_parent(this);
		list_processes_under_control.create(L"", 1, 1);
		list_processes_under_control.set_columns({
			{L"PID", 80},
			{L"Handle", 200},
		});
		list_processes_under_control.full_row_select(true);
		update();

		worker = std::thread([this] (const EventObject* stopEvent, EventObject* workEvent) {
			SetThreadDescription(GetCurrentThread(), (L"Worker Thread " + std::to_wstring(m_mySlot)).c_str());
			auto strBuffer = std::make_unique<uint8_t[]>(65538);
			DEBUG_EVENT ev{};
			HANDLE eventsToWait[10]{};
			std::vector<DWORD> debugging;
			while (!stopEvent->signaled()) {
				DWORD dwContinueStatus = DBG_CONTINUE; // exception continuation 
				bool hasDebugEvent = false;
				if (WaitForDebugEvent2(&ev, 1000)) {
					hasDebugEvent = true;
					// handle debug event
					switch (ev.dwDebugEventCode) {
					case EXCEPTION_DEBUG_EVENT:
						// Process the exception code. When handling 
						// exceptions, remember to set the continuation 
						// status parameter (dwContinueStatus). This value 
						// is used by the ContinueDebugEvent function. 

						switch (ev.u.Exception.ExceptionRecord.ExceptionCode)
						{
						case EXCEPTION_BREAKPOINT:
							// First chance: Display the current 
							// instruction and register values. 
							break;
#if 0
						case EXCEPTION_ACCESS_VIOLATION:
							// First chance: Pass this on to the system. 
							// Last chance: Display an appropriate error. 
							break;

						case EXCEPTION_DATATYPE_MISALIGNMENT:
							// First chance: Pass this on to the system. 
							// Last chance: Display an appropriate error. 
							break;

						case EXCEPTION_SINGLE_STEP:
							// First chance: Update the display of the 
							// current instruction and register values. 
							break;

						case DBG_CONTROL_C:
							// First chance: Pass this on to the system. 
							// Last chance: Display an appropriate error. 
							break;
#endif
						default:
							// Handle other exceptions. 
							dwContinueStatus = DBG_EXCEPTION_NOT_HANDLED;
							break;
						}

						break;

					case CREATE_THREAD_DEBUG_EVENT:
						// As needed, examine or change the thread's registers 
						// with the GetThreadContext and SetThreadContext functions; 
						// and suspend and resume thread execution with the 
						// SuspendThread and ResumeThread functions. 

						addEvent(ev.dwProcessId, ev.dwThreadId, std::format(L"Created a thread: TID {} at {}",
							GetThreadId(ev.u.CreateThread.hThread), (LPVOID)ev.u.CreateThread.lpStartAddress));
						//dwContinueStatus = OnCreateThreadDebugEvent(DebugEv);
						//if (DebugEv->u.CreateThread.hThread) CloseHandle(DebugEv->u.CreateThread.hThread);
						break;

					case CREATE_PROCESS_DEBUG_EVENT:
						// As needed, examine or change the registers of the
						// process's initial thread with the GetThreadContext and
						// SetThreadContext functions; read from and write to the
						// process's virtual memory with the ReadProcessMemory and
						// WriteProcessMemory functions; and suspend and resume
						// thread execution with the SuspendThread and ResumeThread
						// functions. Be sure to close the handle to the process image
						// file with CloseHandle.

						if (ev.u.CreateProcessInfo.hProcess) do {
							DWORD pid = GetProcessId(ev.u.CreateProcessInfo.hProcess);
							if (std::find(debugging.begin(), debugging.end(), pid) != debugging.end()) break;
							DWORD ppid = GetParentIdentifier(pid);
							auto evstr = std::format(L"Process {} created a process: PID {} File: {}",
								ppid, pid, GetFilePathByHandle(ev.u.CreateProcessInfo.hFile));
							addEvent(ev.dwProcessId, ev.dwThreadId, evstr);
							if (interference.pscreate) {
								dialog::TaskDialog dlg;
								dlg.owner(hwnd).title(L"Event Interference")
									.instruction(L"A process is trying to create a process")
									.content(evstr)
									.closeable()
									.add_button({ 0x101, L"Allow (&Y)" })
									.add_button({ 0x102, L"Block (&N)" })
									.default_button(0x101)
									.icon(dialog::TaskDialog::Icon::Question)
									.show();
								if (dlg.nButton() == 0x102) {
									BOOL r = TerminateProcess(ev.u.CreateProcessInfo.hProcess, 1);
									addEvent(ev.dwProcessId, ev.dwThreadId, L"User blocked process creation. "
										L"Blocked: " + std::wstring(r ? L"success" : L"failed"));
								}
							}
							HANDLE copiedProcess = nullptr;
							if (!FuckDebuggerPresent(ev.dwProcessId) || !DuplicateHandle(GetCurrentProcess(),
								ev.u.CreateProcessInfo.hProcess,
								GetCurrentProcess(),
								&copiedProcess,
								0, FALSE, DUPLICATE_SAME_ACCESS)) {
								if (FailClosed) {
									if (TerminateProcess(ev.u.CreateProcessInfo.hProcess, 0xc0000142)) addEvent(
										ev.dwProcessId, ev.dwThreadId, L"Cannot open process or duplicate handle. This "
										L"process has been killed because fail-closed is on");
									else addEvent(ev.dwProcessId, ev.dwThreadId, L"Warning: This process is out of control");
								}
								break;
							}
							{
								std::lock_guard gg(itemsLock);
								items.push_back(psinfo{ .hProcess = copiedProcess, .dwProcessId = pid });
							}
							debugging.push_back(pid);
							post(MYWM_FULLUPDATE);
						} while (0);
						else {
							addEvent(ev.dwProcessId, ev.dwThreadId, L"Process tried to create an process but failed");
						}

						//dwContinueStatus = OnCreateProcessDebugEvent(DebugEv);
						if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
						//if (DebugEv->u.CreateProcessInfo.hProcess) CloseHandle(DebugEv->u.CreateProcessInfo.hProcess);
						//if (DebugEv->u.CreateProcessInfo.hThread) CloseHandle(DebugEv->u.CreateProcessInfo.hThread);
						break;

					case EXIT_THREAD_DEBUG_EVENT:
						// Display the thread's exit code. 

						addEvent(ev.dwProcessId, ev.dwThreadId, std::format(L"Thread exited with code {}",
							ev.u.ExitThread.dwExitCode));
						//dwContinueStatus = OnExitThreadDebugEvent(DebugEv);
						break;

					case EXIT_PROCESS_DEBUG_EVENT:
						// Display the process's exit code. 
						// Important: This event might not be triggered, such as process being killed (not normal exit)
						// so we must not depend on all this

						if (interference.psexit) {
							dialog::alert(hwnd, std::format(L"Process {} thread {} exited with code {}",
								ev.dwProcessId, ev.dwThreadId, ev.u.ExitProcess.dwExitCode));
						}
						addEvent(ev.dwProcessId, ev.dwThreadId, std::format(L"Process exited with code {}",
							ev.u.ExitProcess.dwExitCode)); // TODO: if process killed cannot detect. should open&check
						{
							std::lock_guard gg(itemsLock);
							std::erase_if(items, [&ev](const psinfo& item) {
								if (item.dwProcessId == ev.dwProcessId) {
									CloseHandle(item.hProcess);
									return true;
								}
								return false;
							});
						}
						std::erase(debugging, ev.dwProcessId);
						post(MYWM_FULLUPDATE);
						//dwContinueStatus = OnExitProcessDebugEvent(DebugEv);
						break;

					case LOAD_DLL_DEBUG_EVENT:
						// Read the debugging information included in the newly 
						// loaded DLL. Be sure to close the handle to the loaded DLL 
						// with CloseHandle.

						addEvent(ev.dwProcessId, ev.dwThreadId, std::format(L"Load DLL: {} File: {}",
							(LPVOID)ev.u.LoadDll.lpBaseOfDll, GetFilePathByHandle(ev.u.LoadDll.hFile)));
						//dwContinueStatus = OnLoadDllDebugEvent(DebugEv);
						if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
						break;

					case UNLOAD_DLL_DEBUG_EVENT:
						// Display a message that the DLL has been unloaded. 

						addEvent(ev.dwProcessId, ev.dwThreadId, std::format(L"Unload DLL: {}",
							LPVOID(ev.u.UnloadDll.lpBaseOfDll)));
						//dwContinueStatus = OnUnloadDllDebugEvent(DebugEv);
						break;

					case RIP_EVENT:
						//dwContinueStatus = OnRipEvent(DebugEv);
						addEvent(ev.dwProcessId, ev.dwThreadId, L"Debug event: RIP Event");
						break;

					case OUTPUT_DEBUG_STRING_EVENT:
						// Display the output debugging string. 

						//dwContinueStatus = OnOutputDebugStringEvent(DebugEv);
						if (ev.u.DebugString.nDebugStringLength) {
							ZeroMemory(strBuffer.get(), 65538);
							HANDLE hProcess = OpenProcess(PROCESS_VM_OPERATION | PROCESS_VM_READ,
								FALSE, ev.dwProcessId);
							if (hProcess) {
								SIZE_T read = 0;
								if (ReadProcessMemory(hProcess, ev.u.DebugString.lpDebugStringData, strBuffer.get(),
									ev.u.DebugString.nDebugStringLength, &read)) {
									using namespace std;
									if (ev.u.DebugString.fUnicode) {
										OutputDebugStringW((LPCWSTR)strBuffer.get());
										addEvent(ev.dwProcessId, ev.dwThreadId, L"Debug string from process: "s +
											(LPCWSTR)strBuffer.get());
									}
									else {
										OutputDebugStringA((LPCSTR)strBuffer.get());
										addEvent(ev.dwProcessId, ev.dwThreadId, L"Debug string from process: "s +
											w32oop::util::str::converts::str_wstr((LPCSTR)strBuffer.get()));
									}
								}
								CloseHandle(hProcess);
							}
						}
						break;
					}

					ContinueDebugEvent(ev.dwProcessId,
						ev.dwThreadId,
						dwContinueStatus);
				}
				// wait for any event
				eventsToWait[0] = stopEvent->get();
				eventsToWait[1] = workEvent->get();
				// if we has debug event, we only peek the external events so that debug events doesnt get stuck
				if (WAIT_TIMEOUT == WaitForMultipleObjects(2, eventsToWait, FALSE, hasDebugEvent ? 0 : 1000))
					continue;
				// handle event
				if (stopEvent->signaled()) break;
				if (workEvent->signaled()) {
					// drain work queue
					decltype(workQueue) cache;
					{
						std::lock_guard gg(workQueueLock);
						cache = workQueue;
						workQueue.clear();
						workEvent->reset();
					}
					// process work
					for (auto& i : cache) switch (i.type) {
					case workdata::ExitProcess:
						//ExitProcess(i.content.ExitCode);
						post(MYWM_FORCE_EXIT_INSTANCE);
						break;
					case workdata::AttachToProcess:
						if (true) {
							auto r = std::find_if(debugging.begin(), debugging.end(), [&i](const DWORD& item) {
								return item == i.content.ProcessId;
								});
							if (r != debugging.end()) {
								// already attached
								addEvent(i.content.ProcessId, INFINITE, L"Already attached to the process. "
									L"Skip the request for attaching again.");
								if (i.content.ResumeAndCloseTheThreadAfterAttach) {
									ResumeThread(i.content.ResumeAndCloseTheThreadAfterAttach);
									CloseHandle(i.content.ResumeAndCloseTheThreadAfterAttach);
								}
								break;
							}
							if (DebugActiveProcess2(i.content.ProcessId)) {
								debugging.push_back(i.content.ProcessId);
								if (FuckDebuggerPresent(i.content.ProcessId)) {
									addEvent(i.content.ProcessId, INFINITE, L"Attached to process");
									if (i.content.ResumeAndCloseTheThreadAfterAttach) {
										ResumeThread(i.content.ResumeAndCloseTheThreadAfterAttach);
										CloseHandle(i.content.ResumeAndCloseTheThreadAfterAttach);
									}
									break;
								}
							}
							ErrorChecker err;
							{
								std::lock_guard gg(itemsLock);
								std::erase_if(items, [&i](const psinfo& item) {
									if (item.dwProcessId == i.content.ProcessId) {
										CloseHandle(item.hProcess);
										return true;
									}
									return false;
								});
								post(MYWM_FULLUPDATE);
							}
							showMsgAsync(hwnd, err.message().c_str(), L"Cannot Attach To Process", MB_ICONERROR);
							if (i.content.ResumeAndCloseTheThreadAfterAttach) {
#pragma warning(push)
#pragma warning(disable: 6258)
								if (i.content.KillIfFail)
									TerminateThread(i.content.ResumeAndCloseTheThreadAfterAttach, 1);
#pragma warning(pop)
								CloseHandle(i.content.ResumeAndCloseTheThreadAfterAttach);
							}
						}
						break;
					case workdata::DetachFromProcess:
					case workdata::ForceDetachKillProcess:
						if (!DebugActiveProcessStop(i.content.ProcessId)) {
							ErrorChecker err;
							showMsgAsync(hwnd, err.message().c_str(), L"Cannot Detach From Process", MB_ICONERROR);
						}
						else {
							if (i.type == workdata::ForceDetachKillProcess) try { std::thread([] (DWORD pid) {
								DebugSetProcessKillOnExit(TRUE);
								DebugActiveProcess2(pid);
							}, i.content.ProcessId).join(); }
							catch (...) {}
							{
								std::lock_guard gg(itemsLock);
								std::erase_if(items, [&i](const psinfo& item) {
									if (item.dwProcessId == i.content.ProcessId) {
										CloseHandle(item.hProcess);
										return true;
									}
									return false;
								});
							}
							std::erase(debugging, i.content.ProcessId);
							addEvent(i.content.ProcessId, INFINITE, (i.type == workdata::ForceDetachKillProcess) ?
								L"Force detached and killed process" : L"Detached from process");
							post(MYWM_FULLUPDATE);
						}
						break;

					default:
						// unknown
						break;
					}
				}
			}
			for (auto& i : debugging) {
				DebugActiveProcessStop(i); // so that they will not be killed
			}
			debugging.clear();
		}, &stopEvent, &workEvent);

		list_processes_under_control.onContextMenu([this](SimpleListView::ContextMenuInfo ev) {
			HMENU menu1 = GetSubMenu(GetMenu(hwnd), 2);
			if (!menu1) return;
			TrackPopupMenu(menu1, TPM_LEFTALIGN | TPM_TOPALIGN | TPM_RIGHTBUTTON,
				ev.realPos.x, ev.realPos.y, 0, hwnd, NULL);
		});

		list.onContextMenu([this](SimpleListView::ContextMenuInfo ev) {
			Menu({
				MenuItem(DoesUserUsesChinese() ? L"复制" : L"Copy", 1, [this] {
					post(MYWM_COPY_SELECTED_EVENTS);
				}),
				MenuItem(DoesUserUsesChinese() ? L"仅复制此格" : L"Copy this cell", 2, [this, &ev] {
					ClipboardSession(hwnd).setText(list.get_cell(ev.item, ev.subItem));
				}),
			}).pop(ev.screenPos, this);
		});

		auto doCopySelect = [this](EventData& ev) {
			auto* key = reinterpret_cast<NMLVKEYDOWN*>(ev.lParam);
			if (key->wVKey == 'C' && (GetKeyState(VK_CONTROL) & 0x8000) &&
				!(GetKeyState(VK_SHIFT) & 0x8000) &&
				!(GetKeyState(VK_MENU) & 0x8000) &&
				!(GetKeyState(VK_LWIN) & 0x8000) &&
				!(GetKeyState(VK_RWIN) & 0x8000)
			) {
				ev.preventDefault();
				post(MYWM_COPY_SELECTED_EVENTS);
			}
		};
		list.onKeyDown(doCopySelect);
		list_processes_under_control.onKeyDown(doCopySelect);

		// for small or special logic we use framework hotkey;
		// for menu keys we use haccel so that same logic does not appear twice.
		register_hot_key(true, false, false, 'W', [this](HotKeyProcData& ev) {
			ev.preventDefault();
			close();
		}, HotKeyOptions::Windowed);
		register_hot_key(true, false, false, 'X', [this](HotKeyProcData& ev) {
			ev.preventDefault();
			clearEvent();
		}, HotKeyOptions::Windowed);
		register_hot_key(true, false, false, 'V', [this](HotKeyProcData& ev) {
			if (GetFocus() != hwnd) return;
			ev.preventDefault();
			post(MYWM_PASTE_RUN);
		}, HotKeyOptions::Windowed);
		register_hot_key(true, false, false, '1', [this](HotKeyProcData& ev) {
			ev.preventDefault();
			dispmode = 0;
			updateInfo();
			updateMenuCheck();
			doLayout();
		}, HotKeyOptions::Windowed);
		register_hot_key(true, false, false, '2', [this](HotKeyProcData& ev) {
			ev.preventDefault();
			dispmode = 1;
			updateInfo();
			updateMenuCheck();
			doLayout();
		}, HotKeyOptions::Windowed);
		register_hot_key(false, true, false, 'T', [this](HotKeyProcData& ev) {
			ev.preventDefault();
			set_topmost(!(get_extended_style()& WS_EX_TOPMOST));
			updateMenuCheck();
		}, HotKeyOptions::Windowed);

		applySettings();

		updateInfo();
		updateMenuCheck();
	}

	void onDestroy() override {
		stopEvent.set();
		if (worker.joinable()) worker.join();
		saveSettings();
	}

	void setup_event_handlers() override {
		DragAcceptFiles(hwnd, TRUE);
		set_accelerator(LoadAcceleratorsW(GetModuleHandleW(NULL), MAKEINTRESOURCEW(IDC_PROCESSCREATIONANDEXITMONITOR)));
		WINDOW_add_handler(WM_MENU_CHECKED, onCommand);
		WINDOW_add_handler(WM_WINDOWPOSCHANGED, [this](EventData&) { doLayout(); });
		WINDOW_add_handler(WM_CLOSE, onAttemptClose);
		WINDOW_add_handler(WM_QUERYENDSESSION, [this](EventData&) { destroy(); });
		WINDOW_add_handler(WM_DROPFILES, onDropFiles);
		WINDOW_add_handler(MYWM_CONFIRM_EXIT, onConfirmExit);
		WINDOW_add_handler(MYWM_FORCE_EXIT_INSTANCE, [this](EventData&) { stopEvent.set(); destroy(); });
		WINDOW_add_handler(MYWM_PASTE_RUN, onPasteRun);
		WINDOW_add_handler(MYWM_COPY_SELECTED_EVENTS, onCopySelectedEvents);
		WINDOW_add_handler(MYWM_SHOW_CREDITS, onShowCredits);
		WINDOW_add_handler(MYWM_FULLUPDATE, [this](EventData&) { updateInfo(); doLayout(); update(); });
		WINDOW_add_handler(MYWM_INFOUPDATE, [this](EventData&) { updateInfo(); });
		WINDOW_add_handler(MYWM_CREATE_PROCESS, onMyCreateProcess);
		WINDOW_add_handler(MYWM_ATTACH_PROCESS, onMyAttachProcess);
		WINDOW_add_handler(MYWM_LOAD_PRELOAD_FILES, onLoadPreloadFiles);
	}

	void applySettings() {
		auto viewType = settings.get_value_or<ULONGLONG>(L"ViewType", 1);
		switch (viewType) {
		case 1:
			dispmode = 0; break;
		case 2:
			dispmode = 1; break;
		default:
			settings.delete_value(L"ViewType");
		}

		set_topmost(settings.get_value_or<DWORD>(L"TopMost", 0));
		autoscroll = settings.get_value_or<DWORD>(L"AutoScroll", 1);
		FailClosed = settings.get_value_or<DWORD>(L"FailClosed", 1);
		DoNotAskAgainForUserWantsToNewInstance =
			settings.get_value_or<DWORD>(L"DoNotAskAgainForUserWantsToNewInstance", 0);

		interference.pscreate = settings.get_value_or<DWORD>(L"Interference::pscreate", 0);
		interference.psexit = settings.get_value_or<DWORD>(L"Interference::psexit", 0);
	}

	void saveSettings() {
		settings.set(L"ViewType", RegistryValue(ULONGLONG(dispmode == 0 ? 1 : 2), REG_QWORD));
		settings.set(L"TopMost", RegistryValue((get_extended_style() & WS_EX_TOPMOST) ? 1ul : 0ul, REG_DWORD));
		settings.set(L"AutoScroll", RegistryValue(autoscroll ? 1ul : 0ul, REG_DWORD));
		settings.set(L"FailClosed", RegistryValue(FailClosed ? 1ul : 0ul, REG_DWORD));
		settings.set(L"DoNotAskAgainForUserWantsToNewInstance",
			RegistryValue(DoNotAskAgainForUserWantsToNewInstance ? 1ul : 0ul, REG_DWORD));
		settings.set(L"Interference::pscreate", RegistryValue(interference.pscreate ? 1ul : 0ul, REG_DWORD));
		settings.set(L"Interference::psexit", RegistryValue(interference.psexit ? 1ul : 0ul, REG_DWORD));
	}

	void insertWork(const workdata& data) {
		std::lock_guard gg(workQueueLock);
		workQueue.push_back(data);
		workEvent.set();
	}

	void addItem(const psinfo& info) {
		{
			std::lock_guard gg(itemsLock);
			auto existing = std::find_if(items.begin(), items.end(), [&info](const psinfo& d) {
				return d.dwProcessId == info.dwProcessId;
			});
			if (existing == items.end()) items.push_back(info);
			else *existing = info;
		}
		updateInfo();
	}

	void addEvent(DWORD pid, DWORD tid, std::wstring message) {
		w32oop::util::SRWLockGuard gg(&EventsListLock, w32oop::util::SRWLockGuard::Exclusive);
		EventsList.push_back(SimpleListView::Row{ .cells = {
			pid == INFINITE ? L"" : std::to_wstring(pid),
			tid == INFINITE ? L"" : std::to_wstring(tid), message}});

		post(MYWM_INFOUPDATE);
	}

	void clearEvent() {
		w32oop::util::SRWLockGuard gg(&EventsListLock, w32oop::util::SRWLockGuard::Exclusive);
		EventsList.clear();
		post(MYWM_FULLUPDATE);
	}

	void updateInfo() {
		// only update visible part
		if (dispmode == 0) {
			w32oop::util::SRWLockGuard gg(&EventsListLock, w32oop::util::SRWLockGuard::Shared);
			list.set_rows(EventsList);
			if (autoscroll && list.row_count()) list.ensure_visible(list.row_count() - 1);
		}
		if (dispmode == 1) {
			std::vector<SimpleListView::Row> rows;
			{
				std::lock_guard lock(itemsLock);
				for (auto& i : items) {
					rows.push_back(SimpleListView::Row{ .cells = {
						std::to_wstring(i.dwProcessId),
						std::to_wstring((UINT_PTR)i.hProcess),
					}, .image = -1 });
				}
			}
			list_processes_under_control.set_rows(rows);
		}
	}

	void updateMenuCheck() {
		HMENU menu = GetMenu(hwnd);
		CheckMenuItem(menu, ID_32790, MF_BYCOMMAND | (autoscroll ? MF_CHECKED : MF_UNCHECKED));
		CheckMenuItem(menu, ID_32792, MF_BYCOMMAND | 
			((get_extended_style() & WS_EX_TOPMOST) ? MF_CHECKED : MF_UNCHECKED));
		CheckMenuRadioItem(menu, ID_32785, ID_32786, (dispmode == 0 ? ID_32785 : 
			(dispmode == 1 ? ID_32786 : 0)), MF_BYCOMMAND);
		EnableMenuItem(menu, ID_32793, IsUserAnAdmin() ? MF_DISABLED | MF_GRAYED : MF_ENABLED);
		CheckMenuItem(menu, ID_32816, MF_BYCOMMAND | (interference.pscreate ? MF_CHECKED : MF_UNCHECKED));
		CheckMenuItem(menu, ID_32817, MF_BYCOMMAND | (interference.psexit ? MF_CHECKED : MF_UNCHECKED));
		CheckMenuItem(menu, ID_32818, MF_BYCOMMAND | (FailClosed ? MF_CHECKED : MF_UNCHECKED));
	}

	bool confirm(std::wstring text2 = L"") {
		if (text2.empty()) text2 = DoesUserUsesChinese() ? L"确认" : L"Confirm";
		return Window::confirm(text2);
	}

	void onCommand(EventData& ev) {
		switch (ev.wParam) {
		case IDM_ABOUT:
		{
			dialog::TaskDialog dlg;
			dlg.owner(hwnd).title(text()).instruction(text()).content(std::format(L"{} {}",
				DoesUserUsesChinese() ? L"版本" : L"Version",
				GetSelfVersionStr()
			)).icon(dialog::TaskDialog::Icon::Information).closable(true).add_button({
				.id = 0x101,.text = DoesUserUsesChinese() ? L"打开项目主页" : L"Open Project Homepage"
			}).add_button({
				.id = 0x102,.text = DoesUserUsesChinese() ? L"开放源代码许可" : L"Open Source Licenses"
			}).common_buttons(TDCBF_CLOSE_BUTTON).use_command_links().show();
			if (dlg.nButton() == 0x101) {
				wchar_t page[] = L"kwwsv=22jlwkxe1frp2vkf3:762SurfhvvFuhdwlrqDqgH{lwPrqlwru";
				for (size_t i = 0; page[i]; ++i) page[i] -= 3;
				ShellExecuteW(hwnd, L"open", page, NULL, NULL, SW_NORMAL);
			}
			if (dlg.nButton() == 0x102) {
				post(MYWM_SHOW_CREDITS, 0);
			}
		}
			break;
		case IDM_EXIT:
			close();
			break;
		case ID_32823:
			QuitApp();
			break;
		case ID_32771:
		case ID_32772:
			post(MYWM_CREATE_PROCESS, ev.wParam == ID_32771 ? 0 : 1, 0);
			break;
		case ID_32773:
			post(MYWM_ATTACH_PROCESS, 0, 0);
			break;
		case ID_32782:
			alert(L"Not implemented", std::nullopt, TD_ERROR_ICON);
			break;
		case ID_32783:
		case ID_32784:
			saveData(ev.wParam == ID_32784 ? true : false);
			break;
		case ID_32785:
		case ID_32786:
			dispmode = (ev.wParam == ID_32785) ? 0 : 1;
			saveSettings();
			updateInfo();
			updateMenuCheck();
			doLayout();
			break;
		case ID_32790:
			autoscroll = !autoscroll;
			saveSettings();
			updateMenuCheck();
			break;
		case ID_32791:
			clearEvent();
			break;
		case ID_32792:
			set_topmost(!(get_extended_style() & WS_EX_TOPMOST));
			saveSettings();
			updateMenuCheck();
			break;
		case ID_32794:
			post(MYWM_PASTE_RUN);
			break;
		case ID_32820:
			if (newInstanceConfirm(DoesUserUsesChinese() ? L"是否确定新建应用程序的实例？" : L"Are you sure "
				L"you want to create a new instance of this application?")) {
				std::shared_lock gg(appInstancesLock);
				SetEvent(appInstances[0]);
			}
			break;
		case ID_32781:
			if (newInstanceConfirm(DoesUserUsesChinese() ? L"是否确定在单独的地址空间中新建应用程序的实例？" : L"A"
				L"re you sure you want to create a new instance of this application in a new address space?")) {
				STARTUPINFOW si{}; GetStartupInfoW(&si);
				PROCESS_INFORMATION pi{};
				auto exe = std::make_unique<WCHAR[]>(32768);
				GetModuleFileNameW(NULL, exe.get(), 32768);
				WCHAR cmd[] = L"App";
				if (CreateProcessW(exe.get(), cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
					CloseHandle(pi.hProcess);
					CloseHandle(pi.hThread);
				}
				else {
					alert(ErrorChecker().message(), L"Error", TD_ERROR_ICON);
				}
			}
			break;
		case ID_32793:
		{
			auto exe = std::make_unique<WCHAR[]>(32768);
			GetModuleFileNameW(NULL, exe.get(), 32768);
			SHELLEXECUTEINFOW s{};
			s.cbSize = sizeof(s);
			s.hwnd = hwnd;
			s.lpFile = exe.get();
			s.lpVerb = L"runas";
			s.lpParameters = L"/wait";
			s.nShow = SW_NORMAL;
			s.fMask = SEE_MASK_NOCLOSEPROCESS;
			if (ShellExecuteExW(&s)) {
				if (send(MYWM_CONFIRM_EXIT) != 1) {
					// user is not exiting...
					TerminateProcess(s.hProcess, 1);
				}
				CloseHandle(s.hProcess);
			}
			else {
				alert(ErrorChecker().message(), L"Error", TD_ERROR_ICON);
			}
		}
			break;
		case ID_32775: // detach selected
		case ID_32776: // detach all
		case ID_32778: // force detach selected
		case ID_32779: // force detach all
		case ID_32788: // kill selected
		case ID_32789: // kill all
			if (dispmode != 1) {
				alert(DoesUserUsesChinese() ? L"当前没有在进程列表视图，请先切换视图。" :
					L"Currently you are not in process list view. Please switch the view first.",
					std::nullopt, TD_ERROR_ICON);
				break;
			}
			{
				bool isEmpty;
				{
					std::lock_guard lock(itemsLock);
					isEmpty = items.empty();
				}
				if (isEmpty) {
					alert(DoesUserUsesChinese() ? L"进程列表为空。" : L"The process list is empty.",
						std::nullopt, TD_ERROR_ICON);
					break;
				}
			}
			{
				bool isAll = (ev.wParam == ID_32776 || ev.wParam == ID_32779 || ev.wParam == ID_32789);
				std::vector<DWORD> opobj;
				if (isAll) {
					std::lock_guard lock(itemsLock);
					for (auto& i : items) opobj.push_back(i.dwProcessId);
				}
				else {
					auto data = list_processes_under_control.get_selected_items();
					const auto& rows = list_processes_under_control.rows();
					for (auto& i : data) try {
						opobj.push_back(std::stoul(rows.at(i).cells.at(0)));
					}
					catch (...) {}
				}
				if (IDOK != confirm()) break;
				if (ev.wParam == ID_32788 || ev.wParam == ID_32789) {
					size_t fail = 0, skip = 0, size = 0;
					std::vector<psinfo> result;
					{
						std::lock_guard lock(itemsLock);
						result.reserve(size);
						for (const auto& item : items) {
							for (auto& pid : opobj) {
								if (item.dwProcessId == pid) {
									result.push_back(item);
									break;
								}
							}
						}
					}
					size = result.size();

					std::unordered_set<DWORD> toRemove;
					for (auto& i : result) {
						if (i.hProcess) {
							if (TerminateProcess(i.hProcess, 1)) {
								CloseHandle(i.hProcess);
								toRemove.insert(i.dwProcessId);
							}
							else ++fail;
						}
						else ++skip;
					}
					if (!toRemove.empty()) {
						std::lock_guard lock(itemsLock);
						std::erase_if(items, [&](const psinfo& it) {
							return toRemove.contains(it.dwProcessId);
						});
					}

					size_t successCount = size - fail - skip;
					bool allOk = (fail == 0);
					alert(std::format(L"{}{}{}{}{}{}{}", DoesUserUsesChinese() ? L"操作已完成，成功 " :
						L"The operation has completed.\r\nSuccess: ", successCount, DoesUserUsesChinese() ?
						L" 个，失败 " : L"\r\nFailure: ", fail, DoesUserUsesChinese() ? L" 个" : L"", skip ? (
							std::format(L"{}{}{}", DoesUserUsesChinese() ? L"，另有 " : L"\r\nCannot kill: ",
								skip, DoesUserUsesChinese() ? L" 个不是由本应用程序创建，无法杀死" :
								L" (they are not created by me)")) : L"", DoesUserUsesChinese() ? L"。" : L""
					).c_str(), DoesUserUsesChinese() ? L"操作" : L"Operation",
						allOk ? IDI_INFORMATION : TD_ERROR_ICON);
					break;
				}
				auto type = (ev.wParam == ID_32775 || ev.wParam == ID_32776) ? workdata::DetachFromProcess : (
					(ev.wParam == ID_32778 || ev.wParam == ID_32779) ? workdata::ForceDetachKillProcess : (
						workdata::Unknown
						)
					);
				std::lock_guard gg(workQueueLock);
				for (auto& i : opobj) {
					workQueue.push_back(workdata{ .type = type,.content = {.ProcessId = i} });
				}
				workEvent.set();
			}
			break;
		case ID_32780:
			if (IDOK == confirm()) nukeAllSession();
			break;
		case ID_32796:
			if (dispmode == 0) list.select_all();
			if (dispmode == 1) list_processes_under_control.select_all();
			break;
		case ID_32815:
			if (dispmode == 0 && IsWindowVisible(list)) post(MYWM_COPY_SELECTED_EVENTS);
			else {
				alert(DoesUserUsesChinese() ? L"不知道要复制什么内容。" : L"Don't know what to copy.",
					L"Error", TD_ERROR_ICON);
			}
			break;
		case ID_32816:
			interference.pscreate = !interference.pscreate;
			saveSettings();
			updateMenuCheck();
			break;
		case ID_32817:
			interference.psexit = !interference.psexit;
			saveSettings();
			updateMenuCheck();
			break;
		case ID_32818:
			FailClosed = !FailClosed;
			saveSettings();
			updateMenuCheck();
			break;
		case ID_32826:
			post(MYWM_SHOW_CREDITS, 0);
			break;
		case ID_32828:
			post(MYWM_SHOW_CREDITS, 1);
			break;
		case ID_32829:
			if (auto value = prompt(DoesUserUsesChinese() ? L"请输入名称" : L"Please input name", text(),
				DoesUserUsesChinese() ? L"为窗口命名" : L"Name the window")) {
				text(value.value_or(L""));
			}
			break;
		default: return;
		}
		ev.preventDefault();
	}

	void doLayout() {
		if (!placeholder_panel || !list) return;

		bool isEmpty = false;
		{
			std::lock_guard lock(itemsLock);
			w32oop::util::SRWLockGuard gg(&EventsListLock, w32oop::util::SRWLockGuard::Shared);
			isEmpty = items.empty() && EventsList.empty();
		}
		if (isEmpty) {
			list.hide();
			list_processes_under_control.hide();
			placeholder_panel.show();
			placeholder_panel.resize(client_rect());
		}
		else {
			placeholder_panel.hide();
			if (dispmode == 0) {
				list_processes_under_control.hide();
				list.show();
				list.resize(client_rect());
			}
			if (dispmode == 1) {
				list.hide();
				list_processes_under_control.show();
				list_processes_under_control.resize(client_rect());
			}
		}
	}

	bool newInstanceConfirm(std::wstring c) {
		if (DoNotAskAgainForUserWantsToNewInstance) return true;
		dialog::TaskDialog dlg;
		dlg.owner(hwnd).content(c).title(text()).icon(dialog::TaskDialog::Icon::Question)
			.common_buttons(TDCBF_YES_BUTTON | TDCBF_NO_BUTTON).closable()
			.checkbox_text(DoesUserUsesChinese() ? L"不再询问(&A)" : L"Do not &ask again").show();
		if (dlg.nButton() != IDYES) return false;
		if (dlg.checked()) {
			DoNotAskAgainForUserWantsToNewInstance = true;
			saveSettings();
		}
		return true;
	}

	void nukeAllSession(bool nukeAndDie = false) {
		std::lock_guard gg(workQueueLock);
		{
			std::lock_guard lock(itemsLock);
			for (auto& i : items) {
				workQueue.push_back(workdata{ .type = workdata::ForceDetachKillProcess,
					.content = {.ProcessId = i.dwProcessId} });
			}
		}
		if (nukeAndDie) workQueue.push_back(workdata{ .type = workdata::ExitProcess,.content = {.ExitCode = 0} });
		workEvent.set();
	}

	void onDropFiles(EventData& ev) {
		ev.preventDefault();

		HDROP hDrop = (HDROP)ev.wParam;
		auto szFilePath = std::make_unique<WCHAR[]>(32768);
		int fileCount = DragQueryFileW(hDrop, (UINT)-1, NULL, 0); // 获取拖放文件的数量

		LVITEMW lvI{};
		// Initialize LVITEM members that are common to all items.
		lvI.pszText = LPSTR_TEXTCALLBACK; // Sends an LVN_GETDISPINFO message.
		lvI.mask = LVIF_TEXT | LVIF_STATE;
		lvI.stateMask = 0;
		lvI.iSubItem = 0;
		lvI.state = 0;

		std::unordered_set<std::wstring> files;

		// 遍历所有拖放的文件  
		for (int i = 0; i < fileCount; ++i) {
			if (DragQueryFileW(hDrop, i, szFilePath.get(), 32768)) // 获取文件路径
				files.emplace(szFilePath.get());
		}

		DragFinish(hDrop);

		if (!files.empty() && confirm(DoesUserUsesChinese() ? 
			std::format(L"确认运行 {} 个文件？", files.size()) :
			std::format(L"Are you sure you want to launch {} files?", files.size())
		)) {
			for (auto& i : files) normalLaunch(i);
		}
	}

	void onAttemptClose(EventData& ev) {
		{
			std::lock_guard lock(itemsLock);
			if (items.empty()) return;
		}
		ev.preventDefault();
		post(MYWM_CONFIRM_EXIT);
	}

	void onConfirmExit(EventData& ev) {
		{
			bool isEmpty;
			{
				std::lock_guard lock(itemsLock);
				isEmpty = items.empty();
			}
			if (isEmpty) {
				destroy();
				ev.returnValue(1);
				return;
			}
		}
		ev.preventDefault();
		dialog::TaskDialog dlg;
		dlg.owner(hwnd).title(DoesUserUsesChinese() ? L"确定退出应用程序？" : L"Are you sure you want to exit?")
			.instruction(DoesUserUsesChinese() ? L"仍然有正在被附加的应用程序。请选择它们的处理方法。" :
				L"There are still attached processes. Please select how do you want to deal with them.").content(
					DoesUserUsesChinese() ? L"点击「拆离」以拆离它们，然后退出。\n点击「强制拆离」以强制拆离它们，然后"
					"退出。\n点击「取消」以继续使用应用程序。\n点击「关闭」以强制关闭应用程序（危险）。" : L"Click \"D"
					"etach\" to detach them, then exit.\nClick \"Force Detach\" to force detach them, then exit.\n"
					"Click \"Cancel\" to continue using the application.\nClick \"Close\" to force close the appli"
					"cation (dangerous).")
			.common_buttons(TDCBF_CLOSE_BUTTON | TDCBF_CANCEL_BUTTON)
			.add_button({ .id = 0x101, .text = DoesUserUsesChinese() ? L"拆离" : L"Detach" })
			.add_button({ .id = 0x102, .text = DoesUserUsesChinese() ? L"强制拆离" : L"Force Detach" })
			.icon(dialog::TaskDialog::Icon::Question).show();
		if (dlg.nButton() == IDCANCEL) return;
		if (dlg.nButton() == IDCLOSE) ExitProcess(0);
		if (dlg.nButton() == 0x101) {
			destroy(); ev.returnValue(1); return;
		} // the handler automatically detach before thread exit
		if (dlg.nButton() == 0x102) {
			disable();
			nukeAllSession(true);
			ev.returnValue(1);
		}
	}

#pragma warning(disable: 6335)
	void normalLaunch(std::wstring app) {
		STARTUPINFOW si{}; PROCESS_INFORMATION pi{};
		auto dir = std::filesystem::path(app).parent_path().wstring();
		if (!CreateProcessW(app.c_str(), NULL, NULL, NULL, FALSE, CREATE_SUSPENDED | CREATE_NEW_CONSOLE |
			CREATE_NEW_PROCESS_GROUP | CREATE_DEFAULT_ERROR_MODE, NULL,
			dir.c_str(), &si, &pi)) {
			ErrorChecker err;
			dialog::TaskDialog().owner(hwnd).title(L"Cannot Create Process").icon(dialog::TaskDialog::Icon::Error)
				.instruction(err.message())
				.content(app)
				.show();
			return;
		}
		customLaunchFinalize(pi);
	}

	void customLaunch() {
		dialog::TaskDialog dlg;
		std::wstring app, cmd, dir;
		DWORD flags = CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP | CREATE_DEFAULT_ERROR_MODE;
		auto escape = [](std::wstring text) {
			return w32oop::util::str::operations::toReplaced(text, L"<", L"&lt;");
		};
		auto updateContent = [&] {
			dlg.content(std::format(
				L"Target Application: <a href=\"app\">{}</a>\n"
				L"Or <a href=\"chooseapp\">Choose an application</a>\n"
				L"Command line: <a href=\"cmd\">{}</a>\n"
				L"Creation flags: <a href=\"flags\">{:#x}</a>\n"
				L"Startup directory: <a href=\"dir\">{}</a>\n"
				,
				app.empty() ? L"(click to set)" : escape(app),
				cmd.empty() ? L"(click to set)" : escape(cmd),
				flags,
				dir.empty() ? L"(click to set)" : escape(dir)
			));
			bool canContinue = (!app.empty() || !cmd.empty());
			dlg.set_button_attributes(0x101, { .disabled = !canContinue });
		};
		dlg.onHyperlink([&](std::wstring link) -> bool {
			if (link == L"app" || link == L"chooseapp") {
				std::optional<std::wstring> value = link == L"app" ?
					dialog::prompt(dlg.get_window_handle(), L"Please enter target application", app) : 
					GetUserOpenFileName(dlg.get_window_handle());
				if (value.has_value() && (link == L"app" ? true : !value.value().empty())) {
					app = value.value();
					if (dir.empty()) try { dir = std::filesystem::path(app).parent_path().wstring(); } catch (...) {}
					updateContent();
				}
			}
			if (link == L"cmd") {
				auto value = dialog::prompt(dlg.get_window_handle(), L"Please enter command line", cmd);
				if (value.has_value()) {
					cmd = value.value();
					updateContent();
				}
			}
			if (link == L"flags") {
				auto value = dialog::prompt(dlg.get_window_handle(), L"Please enter flags", std::format(L"{:#x}", flags));
				if (value.has_value()) try {
					flags = std::stoul(value.value(), nullptr, 0);
					updateContent();
				}
				catch (std::exception& exc) {
					dialog::TaskDialog().owner(dlg.get_window_handle()).title(L"Error").instruction(L"Invalid Input")
						.content(w32oop::util::str::converts::str_wstr(typeid(exc).name() + std::string(": ") + exc.what()))
						.icon(TD_ERROR_ICON).common_buttons(TDCBF_CANCEL_BUTTON).show();
				}
			}
			if (link == L"dir") {
				auto value = dialog::prompt(dlg.get_window_handle(), L"Please enter startup directory", dir);
				if (value.has_value()) {
					dir = value.value();
					updateContent();
				}
			}
			return true;
		});
		dlg.owner(hwnd).title(L"Custom Launch Process").closable(true).instruction(L"Please complete the form")
			.icon(dialog::TaskDialog::Icon::Question).common_buttons(TDCBF_CANCEL_BUTTON)
			.add_button({ 0x101, L"Create Process", { .disabled = true } });
		updateContent();
		dlg.show();
		if (dlg.nButton() != 0x101) return;

		STARTUPINFOW si{}; PROCESS_INFORMATION pi{};
		bool suspendIt = (flags & CREATE_SUSPENDED);
		flags |= CREATE_SUSPENDED;
		if (!CreateProcessW(app.empty() ? NULL : app.c_str(), cmd.empty() ? NULL : cmd.data(),
			NULL, NULL, FALSE, flags, NULL,
			dir.empty() ? NULL : dir.c_str(), &si, &pi)) {
			ErrorChecker err;
			dialog::TaskDialog().owner(hwnd).title(L"Cannot Create Process").icon(dialog::TaskDialog::Icon::Error)
				.instruction(err.message())
				.content(app)
				.show();
			return;
		}
		if (suspendIt) SuspendThread(pi.hThread);
		customLaunchFinalize(pi);
	}

	void customLaunchFinalize(PROCESS_INFORMATION pi) {
		addItem(psinfo{ .hProcess = pi.hProcess, .dwProcessId = pi.dwProcessId });
		workdata work{};
		work.type = work.AttachToProcess;
		work.content.ProcessId = pi.dwProcessId;
		work.content.ResumeAndCloseTheThreadAfterAttach = pi.hThread;
		work.content.KillIfFail = TRUE;
		insertWork(work);
		doLayout();
	}

	void onPasteRun(EventData& ev) {
		ev.preventDefault();
		try {
			auto files = ClipboardSession(hwnd).getFiles();
			if (!files.has_value()) {
				alert(DoesUserUsesChinese() ? L"剪贴板中没有文件。" : L"There are no files in the clipboard.",
					std::nullopt, TD_ERROR_ICON);
				return;
			}
			if (confirm(DoesUserUsesChinese() ?
				std::format(L"确认运行 {} 个文件？", files.value().size()) :
				std::format(L"Are you sure you want to launch {} files?", files.value().size())
			)) for (auto& i : files.value()) normalLaunch(i);
		}
		catch (...) {
			alert(L"Cannot paste", L"Error", TD_ERROR_ICON);
		}
	}

	void onMyCreateProcess(EventData& ev) {
		ev.preventDefault();
		bool detailed = (ev.wParam);
		if (detailed) {
			customLaunch();
			return;
		}
		auto user2 = GetUserOpenFileName(hwnd);
		if (user2.empty()) return;
		normalLaunch(user2);
	}

	void onMyAttachProcess(EventData& ev) {
		ev.preventDefault();
		InputDialog idd(hwnd);
		auto pid2 = idd.getInput<DWORD>(DoesUserUsesChinese() ? L"输入目标进程标识符:" : L"Please input target PID:");
		if (!pid2.has_value()) return;
		DWORD pid = pid2.value();
		if (!pid) return;
		addItem(psinfo{ .hProcess = NULL,.dwProcessId = pid });
		workdata work{};
		work.type = work.AttachToProcess;
		work.content.ProcessId = pid;
		insertWork(work);
		doLayout();
	}

	void onLoadPreloadFiles(EventData& ev) {
		ev.preventDefault();
		for (auto& i : preloadFiles) {
			normalLaunch(i);
		}
		preloadFiles.clear();
	}

	void onCopySelectedEvents(EventData& ev) {
		ev.preventDefault();
		try {
			std::wstring t, buf;
			auto selected = list.get_selected_items();
			if (selected.empty()) return;
			for (auto& i : selected) {
				buf.clear();
				for (auto& j : list.get_row(i).cells) {
					buf += j;
					buf += L"\t";
				}
				buf.pop_back();
				buf += L"\r\n";
				t += buf;
			}
			ClipboardSession(hwnd).setText(t);
		}
		catch (std::exception& exc) {
			alert(w32oop::util::str::converts::str_wstr(exc.what()), L"Cannot Copy", TD_ERROR_ICON);
		}
	}

	void saveData(bool forceNewFile) {
		if (forceNewFile || saveFilePath.empty()) {
			saveFilePath = GetUserSaveFileName(hwnd);
			if (saveFilePath.empty()) return;
		}
		w32FileHandle hFile = CreateFileW(saveFilePath.c_str(), FILE_WRITE_DATA, 0, NULL,
			CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
		if (!hFile.is_valid()) {
			alert(ErrorChecker().message(), L"Cannot Save", TD_ERROR_ICON);
			return;
		}
		BYTE buf1[4]{};
		buf1[0] = 0xEF;
		buf1[1] = 0xBB;
		buf1[2] = 0xBF;
		DWORD a{}, b{};
		a = 3;
		(void)WriteFile(hFile, buf1, a, &b, NULL);
		for (auto& i : list.rows()) {
			std::wstring buf;
			for (auto& j : i.cells) {
				buf += j; buf += L"\t";
			}
			buf.pop_back();
			buf.append(L"\r\n");
			std::string u8buf = w32oop::util::str::encodings::utf16_utf8(buf);
			(void)WriteFile(hFile, u8buf.data(), (DWORD)u8buf.size(), &b, NULL);
		}
		text(std::format(L"[{}] - {}", saveFilePath, sysTitleSuffix));
		alert(L"Saved");
	}

	void onShowCredits(EventData& ev) {
		ev.preventDefault();
		bool showLicense = ev.wParam;
		if (showLicense) {
			dialog::TaskDialog().owner(hwnd).title(text()).instruction(L"License is active")
				.content(L"License type: Free\nValid until: N/A").icon(TD_INFORMATION_ICON).show();
			return;
		}
		std::string str;
		if (!LoadResToString(IDR_BIN1, L"BIN", str, NULL)) {
			alert(L"Cannot load resource! The file is corrupted. Please reinstall this application.",
				L"Fatal Error", TD_ERROR_ICON);
			TerminateProcess(GetCurrentProcess(), ERROR_FILE_CORRUPT);
			return;
		}
		str = w32oop::util::caesar::es(str, 82);
		class ShowCredits : public Window {
		public:
			ShowCredits(HWND owner) : Window(L"Credits", 600, 400, 0, 0, WS_POPUP | WS_CAPTION | WS_SYSMENU |
				WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX, 0, NULL, owner) {}
		protected:
			Edit text;
			ConstraintLayout layout;
			void setup_event_handlers() override {
				setLayoutManager(&layout);
			}
			void onCreated() override {
				text.create(this, L"", 1, 1, 0, 0, Edit::STYLE | ES_MULTILINE | WS_HSCROLL | WS_VSCROLL |
					ES_AUTOHSCROLL | ES_AUTOVSCROLL | ES_WANTRETURN | ES_READONLY);
				text.remove_style_ex(WS_EX_CLIENTEDGE);
				text.font(Font(L"Consolas"));
				layout.define(text).matchConstraint()
					.constraintStart_toStartOf(nullptr)
					.constraintEnd_toEndOf(nullptr)
					.constraintTop_toTopOf(nullptr)
					.constraintBottom_toBottomOf(nullptr);
				EnableWindow(GetParent(hwnd), FALSE);
			}
			void onDestroy() override {
				EnableWindow(GetParent(hwnd), TRUE);
			}
		public:
			void setContent(std::wstring content) {
				text.text(std::move(content));
			}
		} creditsWindow(hwnd);
		creditsWindow.create();
		creditsWindow.center();
		creditsWindow.setContent(w32oop::util::str::encodings::utf8_utf16(str));
		creditsWindow.show();
		creditsWindow.run(&creditsWindow);
		focus();
	}
};

struct AppMainWrapperType {
	size_t slotId = 0;
	std::optional<std::vector<std::wstring>> files;
};

static int AppMain(AppMainWrapperType data) {
	SetThreadDescription(GetCurrentThread(), (L"Graphics User Interface Thread " + std::to_wstring(data.slotId)).c_str());
	ProcessCreationAndExitMonitor_MainWindow app(data.slotId);
	app.create();
	app.set_main_window();
	app.center();
	app.show();
	if (data.files.has_value()) {
		app.setPreloadFiles(data.files.value());
		app.post(MYWM_LOAD_PRELOAD_FILES);
	}
	app.focus();
	return app.run();
}

static unsigned __stdcall AppMainWrapper(void* data) {
	if (!data) return 1;
	auto typedData = (AppMainWrapperType*)data;
	size_t sid = typedData->slotId;
	w32oop::util::RAIIHelper makeSureDeleted([typedData] { delete typedData; });
	auto ret = (unsigned)AppMain(*typedData);
	{
		HANDLE myHandle;
		std::unique_lock gg(appInstancesLock);
		myHandle = appInstances[sid];
		appInstances[sid] = 0;
		std::unique_lock gg2(deadInstancesLock);
		deadInstances.push_back(myHandle);
	}
	return ret;
}

/// <summary>
/// Create new application instance. 
/// </summary>
/// <returns>Returns the slot identifier if success, returns 0 if fail.</returns>
static size_t NewApp(std::optional<std::vector<std::wstring>> files = std::nullopt) {
	// find a valid slot
	std::unique_lock gg(appInstancesLock);
	size_t n = 0;
	for (auto& i : appInstances) {
		if (i) {
			++n;
			continue;
		}
		AppMainWrapperType* data = new AppMainWrapperType;
		data->slotId = n;
		data->files = files;
		HANDLE hThread = (HANDLE)_beginthreadex(0, 0, AppMainWrapper, data, 0, 0);
		if (!hThread) {
			delete data;
			return 0;
		}
		i = hThread;
		return n;
	}
	return 0;
}

static void Client_OutputString(std::wstring text, std::wstring dialog_title) {
	bool hasStdOutput = GetStdHandle(STD_OUTPUT_HANDLE) != NULL;
	if (hasStdOutput) {
		std::string mb = w32oop::util::str::converts::wstr_str(text, GetConsoleOutputCP());
		fwrite(mb.data(), sizeof(std::string::value_type), mb.size(), stdout);
		fflush(stdout);
	}
	else {
		w32oop::util::str::operations::replace(text, L"\t", L"");
		dialog::TaskDialog().instance(GetModuleHandleW(NULL)).content(text).title(dialog_title)
			.icon(MAKEINTRESOURCEW(IDI_PROCESSCREATIONANDEXITMONITOR))
			.common_buttons(TDCBF_CLOSE_BUTTON).closable().size_to_content().show();
	}
}

int APIENTRY wWinMain(_In_ HINSTANCE hInstance,
					 _In_opt_ HINSTANCE hPrevInstance,
					 _In_ LPWSTR    lpCmdLine,
					 _In_ int       nCmdShow)
{
	UNREFERENCED_PARAMETER(hInstance);
	UNREFERENCED_PARAMETER(hPrevInstance);
	UNREFERENCED_PARAMETER(lpCmdLine);
	UNREFERENCED_PARAMETER(nCmdShow);

	int argc = 0;
	WCHAR** argv = CommandLineToArgvW(GetCommandLineW(), &argc);
	if (!argv) return GetLastError();
	if (argc > 1) {
		std::wstring action = argv[1];
		if (action == L"/?" || action == L"-h" || action == L"--help" || action == L"-?") {
			std::wstring helpText = L"Usage:\n"
				"\t%0 \n"
				"\t%0 /wait\n"
				"\t%0 <-h|--help>\n"
				"\t%0 <-V|--version>\n"
				"\t%0 <target_application...>\n"
				;
			{
				auto app = std::make_unique<WCHAR[]>(32770);
				app[0] = L'"';
				if (size_t len = GetModuleFileNameW(NULL, app.get() + 1, 32768)) {
					app[1 + len] = L'"';
					app[1 + len + 1] = L'\0';
				}
				else {
					app[0] = L'%';
					app[1] = L'0';
					app[2] = L'\0';
				}
				w32oop::util::str::operations::replace(helpText, L"%0", app.get());
			}
			Client_OutputString(helpText, L"Help Document");
			return 1;
		}
		if (action == L"-V" || action == L"--version") {
			Client_OutputString(GetSelfVersionStr(), L"Version");
			return 0;
		}
		if (action == L"/wait") {
			w32ProcessHandle hParent = OpenProcess(SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
				FALSE, GetParentIdentifier(GetCurrentProcessId()));
			if (hParent.is_valid()) {
				WaitForSingleObject(hParent, INFINITE);
			}
		}
	}

	SetThreadDescription(GetCurrentThread(), L"Orchestrator Thread");

	EnableDebugPrivilege();

	//Window::set_default_font(L"TODO");
#ifndef NDEBUG
	Window::set_global_option(app.Option_DebugMode, 1);
#endif

	auto k32 = LoadLibraryW(L"kernel32.dll");
	if (!k32) return GetLastError();
	auto tt = (decltype(&TerminateThread))GetProcAddress(k32, "TerminateThread");
	if (!tt) return GetLastError();

	appInstances[0] = CreateEventW(NULL, FALSE, FALSE, NULL);
	if (!appInstances[0]) return GetLastError();

	std::optional<std::vector<std::wstring>> startupFiles = std::nullopt;
	if (argc > 1) {
		decltype(startupFiles)::value_type value{};
		for (int i = 1; i < argc; ++i) {
			if (GetFileAttributesW(argv[i]) != INVALID_FILE_ATTRIBUTES) value.push_back(argv[i]);
		}
		if (!value.empty()) startupFiles = value;
	}
	NewApp(startupFiles);

	// Main loop
	while (true) {
		std::vector<HANDLE> validObjects, invalidObjects;
		validObjects.reserve(64);
		{
			std::shared_lock gg(appInstancesLock);
			std::unique_lock gg2(deadInstancesLock);
			for (auto& i : appInstances) if (i) validObjects.push_back(i);
			std::swap(invalidObjects, deadInstances);
		}
		for (auto& i : invalidObjects) {
			if (WAIT_TIMEOUT == WaitForSingleObject(i, 30000)) {
				// should never reach this
				tt(i, 1);
			}
			CloseHandle(i);
		}
		if (validObjects.size() < 2) break;
		auto result = WaitForMultipleObjects((DWORD)validObjects.size(), validObjects.data(), FALSE, INFINITE);
		if (result == WAIT_OBJECT_0) {
			// Create new app event
			if (!NewApp()) {
				showMsgAsync(NULL, DoesUserUsesChinese() ? L"无法在当前地址空间内创建更多应用程序的实例。请尝试在新的"
					"地址空间内创建实例。" : L"Cannot create more instances in the current address space. Please try"
					" to create instances in a new address space.", L"Error", MB_ICONERROR);
			}
		}
		SleepEx(10, TRUE);
	}

	// All other instances are dead
	{
		std::unique_lock gg2(deadInstancesLock);
		for (auto& i : deadInstances) CloseHandle(i);
		deadInstances.clear();
	}

	CloseHandle(appInstances[0]);
	appInstances[0] = NULL;

	return 0;
}

