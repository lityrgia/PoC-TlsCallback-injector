#include <iostream>
#include <windows.h>
#include <fstream>

#include "injector.hpp"
#include "../utils/memory.hpp"
#include "../sdk/ntstruct.h"

const bool SEHExceptionSupport = false;

MANUAL_MAPPING_INFO load_dll_and_mmap(HANDLE hProc, const std::wstring& dll_path) {
	std::ifstream File(dll_path.c_str(), std::ios::binary | std::ios::ate);

	if (File.fail()) {
		printf("[!] Opening the file failed: %X\n", (DWORD)File.rdstate());
		File.close();
		CloseHandle(hProc);
		system("PAUSE");
		return {};
	}

	auto FileSize = File.tellg();
	if (FileSize < 0x1000) {
		printf("[!] Filesize invalid.\n");
		File.close();
		CloseHandle(hProc);
		system("PAUSE");
		return {};
	}

	BYTE * pSrcData = new BYTE[(UINT_PTR)FileSize];
	if (!pSrcData) {
		printf("[!] Can't allocate dll file.\n");
		File.close();
		CloseHandle(hProc);
		system("PAUSE");
		return {};
	}

	File.seekg(0, std::ios::beg);
	File.read((char*)(pSrcData), FileSize);
	File.close();

	return injector::manual_map(hProc, pSrcData, FileSize);
}

unsigned char g_tls_shellcode[] = {
	0x41, 0x51, 0x41, 0x50, 0x51, 0x50, 0x52,	//push r9, r8, rcx, rax, rdx
	0x48, 0xB9, 								// movabs rcx, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,	// <- address for MANUAL_MAPPING_DATA						
	0x48, 0xB8, 								// movabs rax, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,    // <- address for manual mapping shellcode                      
	0xFF, 0xD0,                         		// call rax
	0x48, 0xB8, 								// movabs rax, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 	// <- address for is_completed variable 
	0xC6, 0x00, 0x01,							// mov byte ptr [rax], 1
	0xF3, 0x90,									// pause
	0x80, 0x38, 0x1,							// cmp byte ptr [rax], 1
	0x74, 0xF9,									// je -5
	0x5A, 0x58, 0x59, 0x41, 0x58, 0x41, 0x59	//pop rdx, rax, rcx, r8, r9
};

unsigned char g_hook_shellcode[] = {
	0x57,										// push rdi
	0x52,                               		// push rdx
	0x41, 0x50,                         		// push r8
	0x41, 0x51,                         		// push r9
	0x41, 0x52,                         		// push r10
	0x41, 0x53,                         		// push r11
	0x41, 0x54,									// push r12
	0x49, 0x89, 0xCC,							// mov r12, rcx
	0x51,                               		// push rcx
	0x65, 0x48, 								// mov rax, qword ptr gs:[0x60]     ; PEB
	0x8B, 0x04, 0x25, 0x60, 0x00, 0x00, 0x00,   
	0x48, 0x8B, 0x40, 0x18,             		// mov rax, [rax+0x18]              ; PEB->Ldr
	0x4C, 0x8B, 0x40, 0x20,             		// mov r8,  [rax+0x20]              ; &InMemoryOrderModuleList (head)
	0x4D, 0x89, 0xC1,                   		// mov r9,  r8                      ; save head in r9
	0x4D, 0x8B, 0x10,                   		// mov r10, [r8]                    ; curr = head->Flink
	0x4D, 0x39, 0xD1,                   		// cmp r10, r9
	0x0F, 0x84, 0x8E, 0x00, 0x00, 0x00,         // je  skip (rel32)                 ; if curr == head -> done (rel32)
	0x4D, 0x89, 0xD3,                   		// mov r11, r10
	0x49, 0x83, 0xEB, 0x10,             		// sub r11, 0x10                    ; entry = curr - 0x10 (InMemoryOrderLinks -> LDR entry)
	0x49, 0x8B, 0x53, 0x60,             		// mov rdx, [r11 + 0x60]            ; BaseDllName.Buffer (WCHAR*)
	0x48, 0x85, 0xD2,                   		// test rdx, rdx
	0x74, 0x4B,                         		// je  next_element	(rel8)
	0x48,0xBF,									// movabs rdi, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 	// <- dllname address
	0x66, 0x8B, 0x02,                           // mov ax, [rdx]
	0x66,0x3B,0x07,                             // cmp ax, [rdi]
	0x75, 0x39,                                 // jne next_element (rel8)
	0x66,0x85,0xC0,                             // test ax, ax
	0x74,0x08,                                  // je equal (rel8)
	0x48, 0xFF, 0xC2,							// inc rdx
	0x48, 0xFF, 0xC7,							// inc rdi
	0xEB,0xEB,                                  // jmp loop (rel8)
	0x49, 0x8B, 0x53, 0x30,             		// mov rdx, [r11 + 0x30]             ; DllBase
	0x48, 0x89, 0xD0, 							// mov rax, rdx
	0x8B, 0x48, 0x3C,                   		// mov ecx, [rax + 0x3C]             ; e_lfanew (DWORD)
	0x48, 0x01, 0xC8,                   		// add rax, rcx                      ; rax = base + e_lfanew -> NT_HEADERS
	0x8B, 0x80, 0xD0, 0x00, 0x00, 0x00, 		// mov eax, [rax + 0xD0]             ; TLS Directory RVA (DWORD) 
	0x48, 0x85, 0xC0,                      		// test rax, rax
	0x74, 0x14,                         		// je next_element
	0x48, 0x01, 0xC2,                   		// add rdx, rax                      ; rax = VA of TLS directory
	0x48, 0x8B, 0x4A, 0x18,             		// mov rcx, [rdx + 0x18]             ; AddressOfCallbacks (QWORD)
	0x48, 0x85, 0xC9,                   		// test rcx, rcx		
	0x74, 0x08,                         		// je next_element
	0x48, 0x8B, 0x09,                   		// mov rcx, [rcx]                    ; first TLS callback -> rcx
	0x4C, 0x39, 0xE1,                   		// cmp rcx, r12
	0x74, 0x05,                         		// je success
	0x4D, 0x8B, 0x12,                   		// mov r10, [r10]                    ; curr = curr->Flink
	0xEB, 0x97,                         		// jmp loop start  (relative back)   ; (assembler will fix rel)
	0x4C, 0x89, 0xE0,							// mov rax, r12
	0x48, 0xA3, 								// movabs [0], rax
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,	// <- address for original tls address
	0x48, 0xB8, 								// movabs rax, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00, 	// <- address for is_completed variable 
	0xC6, 0x00, 0x01,							// mov byte ptr [rax], 1
	0xF3, 0x90,									// pause
	0x80, 0x38, 0x1,							// cmp byte ptr [rax], 1
	0x74, 0xF9,									// je -5
	0x48, 0xB9, 								// movabs rcx, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,	// <- address for our fake tls callback
	0x58,										// pop rax 	(Было 8 пушей, без pop rcx станет 7, поэтому добавляем глушилку)
	0xEB, 0x01,									// jmp 1	(Перепрыгиваем pop rcx, что-бы новый аругмент сохранился)
	0x59,                               		// pop rcx
	0x41, 0x5C,									// pop r12
	0x41, 0x5B,                         		// pop r11
	0x41, 0x5A,                         		// pop r10
	0x41, 0x59,                         		// pop r9
	0x41, 0x58,                         		// pop r8
	0x5A,                               		// pop rdx
	0x5F,										// pop rdi
};

unsigned char g_stub[] = {
	0x50,                                       // push rax
	0x48, 0xB8, 								// movabs rax, 0
	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,    // <- jump address
	0x48, 0x87, 0x04, 0x24,                     // xchg [rsp], rax
	0xC3, 0x90                                  // ret
};

typedef LONG (WINAPI* RtlGetVersionPtr)(PRTL_OSVERSIONINFOW);

bool is_win10_or_greater()
{
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (!ntdll)
        return false;

    auto RtlGetVersion =
        (RtlGetVersionPtr)GetProcAddress(ntdll, "RtlGetVersion");

    if (!RtlGetVersion)
        return false;

    RTL_OSVERSIONINFOW info = {};
    info.dwOSVersionInfoSize = sizeof(info);

    if (RtlGetVersion(&info) != 0)
        return false;

	bool greater = (info.dwMajorVersion == 10 &&
            info.dwMinorVersion == 0 &&
            info.dwBuildNumber >= 22000);
    return greater;
}

bool injector::inject(DWORD64 pid, HANDLE thread_h, std::wstring dll_path, std::wstring module_name) {
    HANDLE process_h = OpenProcess(PROCESS_ALL_ACCESS, false, pid);
    if(!process_h) {
        printf("[*] Failed to open process err: %x", GetLastError());
        return false;
    }

    //Ищем LdrpCallInitRoutine что-бы перехватить вызов Tls callback дллки (лучше сделать через DbgHelp)
    uintptr_t call_routine_addr  = reinterpret_cast<uintptr_t>(memory::pattern_scan(
        GetModuleHandleW(L"ntdll.dll"), 
        std::vector<uint8_t>{0x48, 0x89, 0x5C, 0x24, 0x00, 0x44, 0x89, 0x44, 0x24, 0x00, 0x48, 0x89, 0x54, 0x24},
        0b11110111101111,
        0
    ));

	printf("[*] Hooked function %p\n", (void*)call_routine_addr);

	//Маппим в память наш длл
	MANUAL_MAPPING_INFO mmi = load_dll_and_mmap(process_h, dll_path);

	//Читаем оригинальные байты LdrpCallInitRoutine
    unsigned char original_bytes[17]{};
    memory::read(process_h, call_routine_addr, &original_bytes, sizeof(original_bytes));

	//Выделяем место под шеллкод перехватывающий вызов оригинального Tls callback, название античита, переменную is_found, фейковый Tls callback
    auto hook_shellcode_addr = reinterpret_cast<uintptr_t>(VirtualAllocEx(process_h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ));
    auto tls_shellcode_addr = reinterpret_cast<uintptr_t>(VirtualAllocEx(process_h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READ));
	auto original_tls_addr = reinterpret_cast<uintptr_t>(VirtualAllocEx(process_h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
	auto dllname_addr = reinterpret_cast<uintptr_t>(VirtualAllocEx(process_h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
	auto is_found_addr = reinterpret_cast<uintptr_t>(VirtualAllocEx(process_h, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));

	memory::write(process_h, dllname_addr, module_name.c_str(), (module_name.size() + 1) * sizeof(wchar_t)); 
	
	//Устанавливаем байт 0x90, обозначается что шеллкод еще не завершён 
	uint8_t nop = 0x90;
	memory::write(process_h, is_found_addr, &nop, sizeof(nop));  //Для hook_shellcode
	memory::write(process_h, is_found_addr + 1, &nop, sizeof(nop));  //Для tls_shellcode

	//Устанавливаем хук на шеллкод
	memcpy(g_stub + 3, &hook_shellcode_addr, sizeof(hook_shellcode_addr));
    memory::write(process_h, call_routine_addr, g_stub, sizeof(g_stub)); 
	FlushInstructionCache(process_h, reinterpret_cast<void*>(call_routine_addr), sizeof(g_stub));
	
	//Записываем данные в шеллкод и пишем его в процесс, добавляем после шеллкода оригинальный код из функции
	if(is_win10_or_greater()) {
		uint8_t num = 0x4D; //В win11 Tls callback передаётся через что-то типо оболочки, поэтому он выступает как третий параметр
		memcpy(g_hook_shellcode + 12, &num, sizeof(num));
	}
	memcpy(g_hook_shellcode + 66, &dllname_addr, sizeof(dllname_addr));
	memcpy(g_hook_shellcode + 149, &original_tls_addr, sizeof(original_tls_addr));
	memcpy(g_hook_shellcode + 159, &is_found_addr, sizeof(is_found_addr));
	memcpy(g_hook_shellcode + 179, &tls_shellcode_addr, sizeof(tls_shellcode_addr));
	memory::write(process_h, hook_shellcode_addr, g_hook_shellcode, sizeof(g_hook_shellcode));
    memory::write(process_h, hook_shellcode_addr + sizeof(g_hook_shellcode), original_bytes, sizeof(original_bytes));

	//Делаем прыжок назад в функцию и пишем в процесс
	void* stub_back_addr = reinterpret_cast<void*>(call_routine_addr + sizeof(g_stub));
	memcpy(g_stub + 3, &stub_back_addr, sizeof(stub_back_addr));
	BOOL write_result = memory::write(process_h, hook_shellcode_addr + sizeof(g_hook_shellcode) + sizeof(original_bytes), g_stub, sizeof(g_stub));

	if (!write_result) {
		DWORD err = GetLastError();
		printf("[!] Failed to write err: %x\n", err);
		return false;
	} 

	printf("[*] Loading...\n");
	
	//Запускаем основной поток
	ResumeThread(thread_h);

	//Ждём пока всё отработает
	while(true) {
		uint8_t is_found = 0x90;
		memory::read(process_h, is_found_addr, &is_found, sizeof(is_found));
		if(is_found != 0x90) break;
		Sleep(5);
	}

	printf("[*] Resuming #1\n");

	//Записываем данные в фейковый tls callback, и возврат на оригинальный 
	memcpy(g_tls_shellcode + 9, &mmi.mapping_data_alloc, sizeof(mmi.mapping_data_alloc));
	memcpy(g_tls_shellcode + 19, &mmi.shellcode, sizeof(mmi.shellcode));
	uintptr_t is_completed_addr = is_found_addr + 1;
	memcpy(g_tls_shellcode + 31, &is_completed_addr, sizeof(is_completed_addr));
	memory::write(process_h, tls_shellcode_addr, g_tls_shellcode, sizeof(g_tls_shellcode));

	uintptr_t original_tls = 0;
	memory::read(process_h, original_tls_addr, &original_tls, sizeof(original_tls));

	memcpy(g_stub + 3, &original_tls, sizeof(original_tls));
	memory::write(process_h, tls_shellcode_addr + sizeof(g_tls_shellcode), g_stub, sizeof(g_stub));

	//Восстанавливаем оригинальные байты функции, и делаем прыжок на её начало
	//Подчищаем основной чит и выделенную память под название античита
	VirtualFreeEx(process_h, reinterpret_cast<void*>(dllname_addr), 0, MEM_RELEASE);

	memcpy(g_stub + 3, &stub_back_addr, sizeof(stub_back_addr));
	memory::write(process_h, hook_shellcode_addr + sizeof(g_tls_shellcode) + sizeof(original_bytes), g_stub, sizeof(g_stub));

	memory::write(process_h, call_routine_addr, &original_bytes, sizeof(original_bytes));
	FlushInstructionCache(process_h, reinterpret_cast<void*>(call_routine_addr), sizeof(original_bytes));

	//printf("ready?\n");
	//std::cin.get();

	//Разрешаем продолжать исполнение
	memcpy(g_stub + 3, &call_routine_addr, sizeof(call_routine_addr));
	memory::write(process_h, hook_shellcode_addr + sizeof(g_tls_shellcode) + sizeof(original_bytes), g_stub, sizeof(g_stub));
	memory::write(process_h, is_found_addr, &nop, sizeof(nop));

	while(true) {
		uint8_t is_completed = 0x90;
		memory::read(process_h, is_completed_addr, &is_completed, sizeof(is_completed));
		if(is_completed != 0x90) break;
		Sleep(5);
	}

	printf("[*] Resuming #2\n");

	//Дофаршировываем dll в памяти
	BYTE* empty_buffer = (BYTE*)malloc(1024 * 1024 * 20);
	if (empty_buffer == nullptr) {
		printf("[!] Unable to allocate memory\n");
		return {};
	}
	memset(empty_buffer, 0, 1024 * 1024 * 20);

	if (!WriteProcessMemory(process_h, reinterpret_cast<LPVOID>(mmi.target_base), empty_buffer, 0x1000, nullptr)) {
		printf("WARNING!: Can't clear HEADER\n");
	}

	IMAGE_SECTION_HEADER* pSectionHeader = IMAGE_FIRST_SECTION(mmi.old_nt_header);
	for (UINT i = 0; i != mmi.old_file_header->NumberOfSections; ++i, ++pSectionHeader) {
		if (pSectionHeader->Misc.VirtualSize) {
			if ((SEHExceptionSupport ? 0 : strcmp((char*)pSectionHeader->Name, ".pdata") == 0) ||
				strcmp((char*)pSectionHeader->Name, ".rsrc") == 0 ||
				strcmp((char*)pSectionHeader->Name, ".reloc") == 0) {
				//printf("Processing %s removal\n", pSectionHeader->Name);
				if (!WriteProcessMemory(process_h, reinterpret_cast<LPVOID>(mmi.target_base + pSectionHeader->VirtualAddress), empty_buffer, pSectionHeader->Misc.VirtualSize, nullptr)) {
					printf("Can't clear section %s: 0x%x\n", pSectionHeader->Name, GetLastError());
				}
			}
		}
	}

	pSectionHeader = IMAGE_FIRST_SECTION(mmi.old_nt_header);
	for (UINT i = 0; i != mmi.old_file_header->NumberOfSections; ++i, ++pSectionHeader) {
		if (pSectionHeader->Misc.VirtualSize) {
			DWORD old = 0;
			DWORD newP = PAGE_READONLY;

			if ((pSectionHeader->Characteristics & IMAGE_SCN_MEM_WRITE) > 0) {
				newP = PAGE_READWRITE;
			}
			else if ((pSectionHeader->Characteristics & IMAGE_SCN_MEM_EXECUTE) > 0) {
				newP = PAGE_EXECUTE_READ;
			}
			if (VirtualProtectEx(process_h, reinterpret_cast<LPVOID>(mmi.target_base + pSectionHeader->VirtualAddress), pSectionHeader->Misc.VirtualSize, newP, &old)) {
				//printf("section %s set as %lX\n", (char*)pSectionHeader->Name, newP);
			}
			else {
				printf("FAIL: section %s not set as %lX err %x\n", (char*)pSectionHeader->Name, newP, GetLastError());
			}
		}
	}
	DWORD old = 0;
	VirtualProtectEx(process_h, reinterpret_cast<LPVOID>(mmi.target_base), IMAGE_FIRST_SECTION(mmi.old_nt_header)->VirtualAddress, PAGE_READONLY, &old);

	if (!VirtualFreeEx(process_h, reinterpret_cast<LPVOID>(hook_shellcode_addr), 0, MEM_RELEASE)) {
		printf("WARNING: Can't release hook shellcode memory\n");
	}
	if (!VirtualFreeEx(process_h, reinterpret_cast<LPVOID>(mmi.shellcode), 0, MEM_RELEASE)) {
		printf("WARNING: can't release shell code memory\n");
	}
	if (!VirtualFreeEx(process_h, reinterpret_cast<LPVOID>(mmi.mapping_data_alloc), 0, MEM_RELEASE)) {
		printf("WARNING: can't release mapping data memory\n");
	}

	printf("[*] Resuming #2\n");

	//Отправляем в последний путь - 「安らかな旅路を。」
	memory::write(process_h, is_completed_addr, &nop, sizeof(nop));

    CloseHandle(process_h);
    return true;
}

void __stdcall mapper_shellcode(MANUAL_MAPPING_DATA* pData);

std::vector<size_t> find_all_sigs(
    const std::vector<uint8_t>& data,
    const uint8_t* sig,
    size_t sig_size
) {
    std::vector<size_t> result;

    for (size_t i = 0; i + sig_size <= data.size(); ++i) {
        if (memcmp(&data[i], sig, sig_size) == 0)
            result.push_back(i);
    }
    return result;
}

std::vector<size_t> find_all_sigs(
    BYTE* data,
    size_t data_size,
    const uint8_t* sig,
    size_t sig_size
) {
    std::vector<size_t> result;

    if (!data || !sig || sig_size == 0 || data_size < sig_size)
        return result;

    for (size_t i = 0; i + sig_size <= data_size; ++i) {
        if (memcmp(data + i, sig, sig_size) == 0)
            result.push_back(i);
    }

    return result;
}

//https://github.com/TheCruZ/Simple-Manual-Map-Injector
MANUAL_MAPPING_INFO injector::manual_map(HANDLE hProc, BYTE* pSrcData, SIZE_T FileSize) {
    DWORD fdwReason = DLL_PROCESS_ATTACH;
    LPVOID lpReserved = nullptr;

    IMAGE_NT_HEADERS* pOldNtHeader = nullptr;
	IMAGE_OPTIONAL_HEADER* pOldOptHeader = nullptr;
	IMAGE_FILE_HEADER* pOldFileHeader = nullptr;
	BYTE* pTargetBase = nullptr;

	if (reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_magic != 0x5A4D) { //"MZ"
		printf("Invalid file\n");
		return {};
	}

	pOldNtHeader = reinterpret_cast<IMAGE_NT_HEADERS*>(pSrcData + reinterpret_cast<IMAGE_DOS_HEADER*>(pSrcData)->e_lfanew);
	pOldOptHeader = &pOldNtHeader->OptionalHeader;
	pOldFileHeader = &pOldNtHeader->FileHeader;

	pTargetBase = reinterpret_cast<BYTE*>(VirtualAllocEx(hProc, nullptr, pOldOptHeader->SizeOfImage, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
	if (!pTargetBase) {
		printf("Target process memory allocation failed (ex) 0x%X\n", GetLastError());
		return {};
	}

	DWORD oldp = 0;
	VirtualProtectEx(hProc, pTargetBase, pOldOptHeader->SizeOfImage, PAGE_EXECUTE_READWRITE, &oldp);

	MANUAL_MAPPING_DATA data{ 0 };
	data.pLoadLibraryA = LoadLibraryA;
	data.pGetProcAddress = GetProcAddress;
#ifdef _WIN64
	data.pRtlAddFunctionTable = (f_RtlAddFunctionTable)RtlAddFunctionTable;
#else 
	SEHExceptionSupport = false;
#endif
	data.pbase = pTargetBase;
	data.fdwReasonParam = fdwReason;
	data.reservedParam = lpReserved;
	data.SEHSupport = SEHExceptionSupport;

	//File header
	if (!WriteProcessMemory(hProc, pTargetBase, pSrcData, 0x1000, nullptr)) { //only first 0x1000 bytes for the header
		printf("Can't write file header 0x%X\n", GetLastError());
		VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
		return {};
	}

	IMAGE_SECTION_HEADER* pSectionHeader = IMAGE_FIRST_SECTION(pOldNtHeader);
	for (UINT i = 0; i != pOldFileHeader->NumberOfSections; ++i, ++pSectionHeader) {
		if (pSectionHeader->SizeOfRawData) {
			if (!WriteProcessMemory(hProc, pTargetBase + pSectionHeader->VirtualAddress, pSrcData + pSectionHeader->PointerToRawData, pSectionHeader->SizeOfRawData, nullptr)) {
				printf("Can't map sections: 0x%x\n", GetLastError());
				VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
				return {};
			}
		}
	}

	//Mapping params
	BYTE* MappingDataAlloc = reinterpret_cast<BYTE*>(VirtualAllocEx(hProc, nullptr, sizeof(MANUAL_MAPPING_DATA), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
	if (!MappingDataAlloc) {
		printf("Target process mapping allocation failed (ex) 0x%X\n", GetLastError());
		VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
		return {};
	}

	if (!WriteProcessMemory(hProc, MappingDataAlloc, &data, sizeof(MANUAL_MAPPING_DATA), nullptr)) {
		printf("Can't write mapping 0x%X\n", GetLastError());
		VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
		VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
		return {};
	}

	//Shell code
	void* pShellcode = VirtualAllocEx(hProc, nullptr, 0x1000, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (!pShellcode) {
		printf("Memory shellcode allocation failed (ex) 0x%X\n", GetLastError());
		VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
		VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
		return {};
	}

	if (!WriteProcessMemory(hProc, pShellcode, (void*)mapper_shellcode, 0x1000, nullptr)) {
		printf("Can't write shellcode 0x%X\n", GetLastError());
		VirtualFreeEx(hProc, pTargetBase, 0, MEM_RELEASE);
		VirtualFreeEx(hProc, MappingDataAlloc, 0, MEM_RELEASE);
		VirtualFreeEx(hProc, pShellcode, 0, MEM_RELEASE);
		return {};
	}

	printf("[*] Mapped DLL at %p\n", pTargetBase);
	printf("[*] Mapping info at %p\n", MappingDataAlloc);
	printf("[*] Shell code at %p\n", pShellcode);

	printf("[*] Data allocated\n");

#ifdef _DEBUG
	printf("[*] My shellcode pointer %p\n", Shellcode);
	printf("[*] Target point %p\n", pShellcode);
	system("pause");
#endif

	MANUAL_MAPPING_INFO mmi{};
	mmi.old_nt_header = pOldNtHeader;
	mmi.old_file_header = pOldFileHeader;
	mmi.target_base = reinterpret_cast<uintptr_t>(pTargetBase);
	mmi.mapping_data_alloc = reinterpret_cast<uintptr_t>(MappingDataAlloc);
	mmi.shellcode = reinterpret_cast<uintptr_t>(pShellcode);
	return mmi;
}


#define RELOC_FLAG32(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_HIGHLOW)
#define RELOC_FLAG64(RelInfo) ((RelInfo >> 0x0C) == IMAGE_REL_BASED_DIR64)

#ifdef _WIN64
#define RELOC_FLAG RELOC_FLAG64
#else
#define RELOC_FLAG RELOC_FLAG32
#endif

#pragma runtime_checks( "", off )
#pragma optimize( "", off )
void __stdcall mapper_shellcode(MANUAL_MAPPING_DATA* pData) {
	if (!pData) {
		pData->hMod = (HINSTANCE)0x404040;
		return;
	}

	BYTE* pBase = pData->pbase;
	auto* pOpt = &reinterpret_cast<IMAGE_NT_HEADERS*>(pBase + reinterpret_cast<IMAGE_DOS_HEADER*>((uintptr_t)pBase)->e_lfanew)->OptionalHeader;

	auto _LoadLibraryA = pData->pLoadLibraryA;
	auto _GetProcAddress = pData->pGetProcAddress;
#ifdef _WIN64
	auto _RtlAddFunctionTable = pData->pRtlAddFunctionTable;
#endif
	auto _DllMain = reinterpret_cast<f_DLL_ENTRY_POINT>(pBase + pOpt->AddressOfEntryPoint);

	BYTE* LocationDelta = pBase - pOpt->ImageBase;
	if (LocationDelta) {
		if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size) {
			auto* pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].VirtualAddress);
			const auto* pRelocEnd = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<uintptr_t>(pRelocData) + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC].Size);
			while (pRelocData < pRelocEnd && pRelocData->SizeOfBlock) {
				UINT AmountOfEntries = (pRelocData->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
				WORD* pRelativeInfo = reinterpret_cast<WORD*>(pRelocData + 1);

				for (UINT i = 0; i != AmountOfEntries; ++i, ++pRelativeInfo) {
					if (RELOC_FLAG(*pRelativeInfo)) {
						UINT_PTR* pPatch = reinterpret_cast<UINT_PTR*>(pBase + pRelocData->VirtualAddress + ((*pRelativeInfo) & 0xFFF));
						*pPatch += reinterpret_cast<UINT_PTR>(LocationDelta);
					}
				}
				pRelocData = reinterpret_cast<IMAGE_BASE_RELOCATION*>(reinterpret_cast<BYTE*>(pRelocData) + pRelocData->SizeOfBlock);
			}
		}
	}

	if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size) {
		auto* pImportDescr = reinterpret_cast<IMAGE_IMPORT_DESCRIPTOR*>(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress);
		while (pImportDescr->Name) {
			char* szMod = reinterpret_cast<char*>(pBase + pImportDescr->Name);
			HINSTANCE hDll = _LoadLibraryA(szMod);

			ULONG_PTR* pThunkRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->OriginalFirstThunk);
			ULONG_PTR* pFuncRef = reinterpret_cast<ULONG_PTR*>(pBase + pImportDescr->FirstThunk);

			if (!pImportDescr->OriginalFirstThunk)
				pThunkRef = pFuncRef;

			for (; *pThunkRef; ++pThunkRef, ++pFuncRef) {
				if (IMAGE_SNAP_BY_ORDINAL(*pThunkRef)) {
					*pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, reinterpret_cast<char*>(*pThunkRef & 0xFFFF));
				}
				else {
					auto* pImport = reinterpret_cast<IMAGE_IMPORT_BY_NAME*>(pBase + (*pThunkRef));
					*pFuncRef = (ULONG_PTR)_GetProcAddress(hDll, pImport->Name);
				}
			}
			++pImportDescr;
		}
	}

	if (pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].Size) {
		auto* pTLS = reinterpret_cast<IMAGE_TLS_DIRECTORY*>(pBase + pOpt->DataDirectory[IMAGE_DIRECTORY_ENTRY_TLS].VirtualAddress);
		auto* pCallback = reinterpret_cast<PIMAGE_TLS_CALLBACK*>(pTLS->AddressOfCallBacks);
		for (; pCallback && *pCallback; ++pCallback)
			(*pCallback)(pBase, DLL_PROCESS_ATTACH, nullptr);
	}

	bool ExceptionSupportFailed = false;

	_DllMain(pBase, pData->fdwReasonParam, pData->reservedParam);

	if (ExceptionSupportFailed)
		pData->hMod = reinterpret_cast<HINSTANCE>(0x505050);
	else
		pData->hMod = reinterpret_cast<HINSTANCE>(pBase);
}
