#include "scanner.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

/* caminhos que não fazem sentido pra DLLs legitimas */
static const char *PATHS_RUINS[] = {
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\local\\temp\\",
    "\\appdata\\roaming\\",
    "\\downloads\\",
    "\\programdata\\",
    "\\users\\public\\",
    NULL
};

static int caminho_suspeito(const char *path) {
    char lower[MAX_PATH * 2];
    size_t len = strlen(path);
    if (len >= sizeof(lower)) len = sizeof(lower) - 1;

    for (size_t i = 0; i < len; i++)
        lower[i] = (char)tolower((unsigned char)path[i]);
    lower[len] = '\0';

    for (int i = 0; PATHS_RUINS[i]; i++) {
        if (strstr(lower, PATHS_RUINS[i])) return 1;
    }
    return 0;
}

static void scan_regioes(DWORD pid, ResultadoScan *res) {
    HANDLE hProc = OpenProcess(
        PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!hProc) return;

    MEMORY_BASIC_INFORMATION mbi;
    ULONG_PTR addr = 0;

    while (VirtualQueryEx(hProc, (LPCVOID)addr, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        if (mbi.State != MEM_COMMIT) goto prox;

        DWORD prot = mbi.Protect & ~(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
        int flags  = 0;

        /* PAGE_EXECUTE_READWRITE = 0x40 — claro sinal de shellcode ou reflexive load */
        if (prot == PAGE_EXECUTE_READWRITE)
            flags |= FLAG_RWX;

        /* pagina executavel sem arquivo mapeado — suspeito em MEM_PRIVATE */
        if (mbi.Type == MEM_PRIVATE &&
            (prot == PAGE_EXECUTE          ||
             prot == PAGE_EXECUTE_READ     ||
             prot == PAGE_EXECUTE_READWRITE ||
             prot == PAGE_EXECUTE_WRITECOPY))
            flags |= FLAG_EXEC_ANON;

        if (flags && res->num_regioes < MAX_REGIOES) {
            RegiaoSuspeita *r = &res->regioes[res->num_regioes];
            r->pid     = pid;
            r->base    = (ULONG64)(uintptr_t)mbi.BaseAddress;
            r->tamanho = mbi.RegionSize;
            r->protect = mbi.Protect;
            r->flags   = flags;
            r->modulo[0] = '\0';

            /* tenta resolver o nome do arquivo mapeado */
            char nome[MAX_PATH];
            if (GetMappedFileNameA(hProc, mbi.BaseAddress, nome, sizeof(nome))) {
                strncpy(r->modulo, nome, MAX_PATH - 1);
                if (caminho_suspeito(nome))
                    r->flags |= FLAG_PATH_SUSPEITO;
            }

            res->num_regioes++;
        }

prox:
        if ((ULONG_PTR)mbi.BaseAddress + mbi.RegionSize <= addr) break;
        addr = (ULONG_PTR)mbi.BaseAddress + mbi.RegionSize;
    }

    CloseHandle(hProc);
}

void scanner_processos(ResultadoScan *res, DWORD pid_filtro) {
    res->num_regioes = 0;

    if (pid_filtro) {
        scan_regioes(pid_filtro, res);
        return;
    }

    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;

    PROCESSENTRY32 pe = { sizeof(pe) };
    if (!Process32First(snap, &pe)) {
        CloseHandle(snap);
        return;
    }

    do {
        /* ignora idle (0) e system (4) */
        if (pe.th32ProcessID <= 4) continue;
        scan_regioes(pe.th32ProcessID, res);
    } while (Process32Next(snap, &pe));

    CloseHandle(snap);
}

/* compara os campos criticos do PE header — relocacoes vao diferir,
 * mas machine/characteristics/section count devem bater */
int scanner_checar_hollow(DWORD pid, const char *exe_path) {
    HANDLE hFile = CreateFileA(exe_path, GENERIC_READ,
                               FILE_SHARE_READ | FILE_SHARE_WRITE,
                               NULL, OPEN_EXISTING, 0, NULL);
    if (hFile == INVALID_HANDLE_VALUE) return 0;

    uint8_t hdr_disco[512];
    DWORD lido;
    if (!ReadFile(hFile, hdr_disco, sizeof(hdr_disco), &lido, NULL) || lido < 64) {
        CloseHandle(hFile);
        return 0;
    }
    CloseHandle(hFile);

    if (hdr_disco[0] != 'M' || hdr_disco[1] != 'Z') return 0;

    HANDLE hProc = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
                                FALSE, pid);
    if (!hProc) return 0;

    HMODULE mod;
    DWORD needed;
    if (!EnumProcessModules(hProc, &mod, sizeof(mod), &needed)) {
        CloseHandle(hProc);
        return 0;
    }

    uint8_t hdr_mem[512] = {0};
    SIZE_T bytes_lidos;
    ReadProcessMemory(hProc, (LPCVOID)mod, hdr_mem, sizeof(hdr_mem), &bytes_lidos);
    CloseHandle(hProc);

    if (bytes_lidos < 64) return 0;

    /* compara e_magic, e_lfanew e assinatura PE */
    if (hdr_mem[0] != 'M' || hdr_mem[1] != 'Z') return 1;  /* hollowing certeiro */

    uint32_t lfanew_disco = *(uint32_t *)(hdr_disco + 0x3c);
    uint32_t lfanew_mem   = *(uint32_t *)(hdr_mem   + 0x3c);

    /* ponteiro PE diferente e sinal forte de substituicao de header */
    if (lfanew_disco != lfanew_mem) return 1;

    if (lfanew_disco + 6 >= (uint32_t)bytes_lidos) return 0;

    /* compara Machine e NumberOfSections */
    uint16_t machine_disco = *(uint16_t *)(hdr_disco + lfanew_disco + 4);
    uint16_t machine_mem   = *(uint16_t *)(hdr_mem   + lfanew_mem   + 4);
    if (machine_disco != machine_mem) return 1;

    return 0;
}
