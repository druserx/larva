#ifndef SCANNER_H
#define SCANNER_H

#include "larva.h"
#include <tlhelp32.h>
#include <psapi.h>

typedef struct {
    DWORD   pid;
    ULONG64 base;
    SIZE_T  tamanho;
    DWORD   protect;
    char    modulo[MAX_PATH];
    int     flags;
} RegiaoSuspeita;

#define FLAG_RWX           (1 << 0)  /* PAGE_EXECUTE_READWRITE */
#define FLAG_EXEC_ANON     (1 << 1)  /* executavel sem backing file */
#define FLAG_PATH_SUSPEITO (1 << 2)  /* modulo de caminho anomalo */

#define MAX_REGIOES 2048

typedef struct {
    RegiaoSuspeita regioes[MAX_REGIOES];
    int            num_regioes;
} ResultadoScan;

void scanner_processos(ResultadoScan *res, DWORD pid_filtro);
int  scanner_checar_hollow(DWORD pid, const char *exe_path);

#endif /* SCANNER_H */
