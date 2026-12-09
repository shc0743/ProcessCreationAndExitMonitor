#pragma once
#include "framework.h"
#include "../../w32oop/w32use.hpp"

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

extern w32oop::util::caesar::es nqip;
extern w32oop::util::caesar::es nsip;
