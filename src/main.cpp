#include <windows.h>
#include <iostream>
#include <cstring>
#include <filesystem>
#include <tlhelp32.h>
#include <vector>
#include <shlwapi.h>

#include "MinHook.h"
#include "main/injector.hpp"
#include "sdk/ntdefines.h"

namespace fs = std::filesystem;

std::wstring g_dll_path = L"";
std::wstring g_module_name = L"";

bool read_unicode_str(
    HANDLE hProcess,
    UNICODE_STRING remote,
    std::wstring& out
) {
    if (!remote.Buffer || remote.Length == 0)
        return false;

    std::vector<wchar_t> buf(remote.Length / sizeof(wchar_t) + 1);
    SIZE_T read = 0;

    if (!ReadProcessMemory(
            hProcess,
            remote.Buffer,
            buf.data(),
            remote.Length,
            &read))
        return false;

    buf[remote.Length / sizeof(wchar_t)] = L'\0';
    out.assign(buf.data());
    return true;
}

bool get_proc_params(
    DWORD pid,
    std::wstring& imagePath,
    std::wstring& commandLine,
    std::wstring& currentDir
) {
    HANDLE hProcess = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ,
        FALSE,
        pid
    );

    if (!hProcess)
        return false;


    auto NtQueryInformationProcess =
        (NtQueryInformationProcess_t)GetProcAddress(
            GetModuleHandleW(L"ntdll.dll"),
            "NtQueryInformationProcess"
        );

    if (!NtQueryInformationProcess) {
        CloseHandle(hProcess);
        return false;
    }

    PROCESS_BASIC_INFORMATION pbi{};
    NTSTATUS st = NtQueryInformationProcess(
        hProcess,
        ProcessBasicInformation,
        &pbi,
        sizeof(pbi),
        nullptr
    );
    if (st < 0) {
        CloseHandle(hProcess);
        return false;
    }

    DWORD parent_pid = (DWORD)(ULONG_PTR)pbi.InheritedFromUniqueProcessId;
    ULONG size = 0;

     HANDLE parent_hProcess = OpenProcess(
        PROCESS_QUERY_LIMITED_INFORMATION,
        FALSE,
        parent_pid
    );

    if (!parent_hProcess)
        return false;

    NtQueryInformationProcess(
        parent_hProcess,
        ProcessImageFileName,
        nullptr,
        0,
        &size
    );

    PEB peb{};
    SIZE_T read = 0;
    if (!ReadProcessMemory(
            hProcess,
            pbi.PebBaseAddress,
            &peb,
            sizeof(peb),
            &read)) {
        CloseHandle(hProcess);
        return false;
    }

    RTL_USER_PROCESS_PARAMETERS params{};
    if (!ReadProcessMemory(
            hProcess,
            peb.ProcessParameters,
            &params,
            sizeof(params),
            &read)) {
        CloseHandle(hProcess);
        return false;
    }

    bool ok1 = read_unicode_str(hProcess, params.ImagePathName, imagePath);
    bool ok2 = read_unicode_str(hProcess, params.CommandLine, commandLine);
    bool ok3 = read_unicode_str(hProcess, params.CurrentDirectoryPath, currentDir);

    CloseHandle(hProcess);
    return ok1 && ok2 && ok3;
}

bool recreate_process(
    const std::wstring& imagePath,
    const std::wstring& commandLine,
    const std::wstring& currentDir
) {
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};

    BOOL ok = CreateProcessW(
        imagePath.c_str(),
        (LPWSTR)commandLine.c_str(),
        nullptr,
        nullptr,
        FALSE,
        CREATE_SUSPENDED,
        nullptr,
        currentDir.c_str(),
        &si,
        &pi
    );

    if(injector::inject(pi.dwProcessId, pi.hThread, g_dll_path, g_module_name)) {
        printf("[*] Successfly injected dll\n");
    }
    else {
        printf("[*] Failed to inject dll\n");
    }

    if (!ok)
        return false;

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    return true;
}

std::vector<DWORD> find_proc_ids(const std::wstring& wname) {
    if (wname.empty()) return {};

    std::vector<DWORD> processIds;

    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE)
        return {};

    PROCESSENTRY32W pe32;
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(hSnapshot, &pe32))
    {
        do
        {
            if (_wcsicmp(pe32.szExeFile, wname.c_str()) == 0)
            {
                processIds.push_back(pe32.th32ProcessID);
            }
        }
        while (Process32NextW(hSnapshot, &pe32));
    }

    CloseHandle(hSnapshot);
    return processIds;
}

bool kill_process(DWORD pid)
{
    HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pid);
    if (!hProcess)
        return false;

    BOOL ok = TerminateProcess(hProcess, 0);
    CloseHandle(hProcess);

    return ok;
}

int main() {
    AllocConsole();
    FILE* f;
    freopen_s(&f, "CONOUT$", "w", stdout);
    freopen_s(&f, "CONOUT$", "w", stderr);
    freopen_s(&f, "CONIN$",  "r", stdin);

    std::wstring img_path, cmdline, curr_dir, proc_name;

    printf("--- TLS MANUAL MAPPER ---\n");
    
    printf("[?] Enter process name: ");
    std::getline(std::wcin, proc_name);

    printf("[?] Enter dll path: ");
    std::getline(std::wcin, g_dll_path);
    if (fs::exists(g_dll_path) && fs::is_regular_file(g_dll_path)) {
        printf("[*] DLL found\n");
    } else {
        printf("[!] Invalid path\n");
        getchar();
        return false;
    }

    printf("[?] Enter module to inject name: ");
    std::getline(std::wcin, g_module_name);
    
    printf("[*] Waiting for process...\n");
    std::vector<DWORD> pids{};
    DWORD found_pid = 0;
    while(true) {
        pids = find_proc_ids(proc_name);
        for (auto& pid : pids) {
            if (get_proc_params(pid, img_path, cmdline, curr_dir)) {
                found_pid = pid;
                break;
            } else {
                printf("[!] Failed to get process parametrs id: %x\n", pid);
            }
        }

        if (found_pid != 0)
            break;

        Sleep(500);
    }

    kill_process(found_pid);
    if (!recreate_process(img_path, cmdline, curr_dir)) {
        printf("[!] Error failed to recreate process\n");
        getchar();
        return false;
    }

    getchar();
    return true;
}