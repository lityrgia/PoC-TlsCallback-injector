#pragma once
#include <windows.h>

using f_LoadLibraryA = HINSTANCE(WINAPI*)(const char* lpLibFilename);
using f_GetProcAddress = FARPROC(WINAPI*)(HMODULE hModule, LPCSTR lpProcName);
using f_DLL_ENTRY_POINT = BOOL(WINAPI*)(void* hDll, DWORD dwReason, void* pReserved);

#ifdef _WIN64
using f_RtlAddFunctionTable = BOOL(WINAPIV*)(PRUNTIME_FUNCTION FunctionTable, DWORD EntryCount, DWORD64 BaseAddress);
#endif

struct MANUAL_MAPPING_DATA
{
	f_LoadLibraryA pLoadLibraryA;
	f_GetProcAddress pGetProcAddress;
#ifdef _WIN64
	f_RtlAddFunctionTable pRtlAddFunctionTable;
#endif
	BYTE* pbase;
	HINSTANCE hMod;
	DWORD fdwReasonParam;
	LPVOID reservedParam;
	BOOL SEHSupport;
};

struct MANUAL_MAPPING_INFO
{
	IMAGE_NT_HEADERS* old_nt_header;
	IMAGE_FILE_HEADER* old_file_header;
	uintptr_t target_base;
	uintptr_t mapping_data_alloc;
	uintptr_t shellcode;
};

namespace injector {
    MANUAL_MAPPING_INFO manual_map(HANDLE hProc, BYTE* pSrcData, SIZE_T FileSize);
    bool inject(DWORD64 process_id, HANDLE thread_handle, std::wstring dll_path, std::wstring module_name);
}