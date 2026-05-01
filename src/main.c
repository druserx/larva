#include "larva.h"
#include "scanner.h"
#include "etw.h"
#include "relatorio.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <tlhelp32.h>
#include <psapi.h>

#define INTERVALO_PADRAO_MS 5000

static volatile int g_parar = 0;

static BOOL WINAPI ctrl_handler(DWORD tipo) {
    if (tipo == CTRL_C_EVENT || tipo == CTRL_BREAK_EVENT) {
        g_parar = 1;
        return TRUE;
    }
    return FALSE;
}

static void uso(const char *prog) {
    fprintf(stderr,
        "uso: %s [opcoes]\n"
        "\n"
        "  -p <pid>   monitora so esse processo (0 = todos)\n"
        "  -i <ms>    intervalo entre scans em ms (padrao: %d)\n"
        "  -e         desativa ETW (so scan de memoria)\n"
        "  -H         checa hollowing nos processos (lento)\n"
        "  -o <arq>   salva alertas em log\n"
        "  -v         verboso\n"
        "  -h         ajuda\n",
        prog, INTERVALO_PADRAO_MS);
}

static void banner(void) {
    /* SetConsoleOutputCP(65001) pra suporte unicode no Windows Terminal */
    SetConsoleOutputCP(65001);
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode;
    if (GetConsoleMode(h, &mode))
        SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);

    printf("\n" BOLD C
        "  ██╗      █████╗ ██████╗ ██╗   ██╗ █████╗ \n"
        "  ██║     ██╔══██╗██╔══██╗██║   ██║██╔══██╗\n"
        "  ██║     ███████║██████╔╝╚██╗ ██╔╝███████║\n"
        "  ██║     ██╔══██║██╔══██╗ ╚████╔╝ ██╔══██║\n"
        "  ███████╗██║  ██║██║  ██║  ╚██╔╝  ██║  ██║\n"
        "  ╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝   ╚═╝  ╚═╝\n" RST);
    printf(DIM "  detector de injecao de processo via ETW — v" LARVA_VERSAO "\n\n" RST);
}

static int verificar_admin(void) {
    BOOL elevado = FALSE;
    HANDLE token;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) {
        TOKEN_ELEVATION elev;
        DWORD sz;
        if (GetTokenInformation(token, TokenElevation, &elev, sizeof(elev), &sz))
            elevado = elev.TokenIsElevated;
        CloseHandle(token);
    }
    return elevado;
}

static int nome_do_processo(DWORD pid, char *buf, size_t bufsz) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return 0;

    PROCESSENTRY32 pe = { sizeof(pe) };
    int achou = 0;
    if (Process32First(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) {
                strncpy(buf, pe.szExeFile, bufsz - 1);
                achou = 1;
                break;
            }
        } while (Process32Next(snap, &pe));
    }
    CloseHandle(snap);
    return achou;
}

/* deduplicacao simples — nao reporta a mesma regiao duas vezes */
static int ja_reportou(const Alerta *alertas, int n, DWORD pid, ULONG64 base) {
    for (int i = 0; i < n; i++) {
        if (alertas[i].pid == pid &&
            strstr(alertas[i].detalhe, "0x") &&
            (ULONG64)strtoull(alertas[i].detalhe + 2, NULL, 16) == base)
            return 1;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    DWORD       pid_filtro  = 0;
    int         intervalo   = INTERVALO_PADRAO_MS;
    int         usar_etw    = 1;
    int         checar_holl = 0;
    int         verbose     = 0;
    const char *saida       = NULL;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-p") == 0 && i + 1 < argc) {
            pid_filtro = (DWORD)atoi(argv[++i]);
        } else if (strcmp(argv[i], "-i") == 0 && i + 1 < argc) {
            intervalo = atoi(argv[++i]);
            if (intervalo < 500) intervalo = 500;
        } else if (strcmp(argv[i], "-e") == 0) {
            usar_etw = 0;
        } else if (strcmp(argv[i], "-H") == 0) {
            checar_holl = 1;
        } else if (strcmp(argv[i], "-o") == 0 && i + 1 < argc) {
            saida = argv[++i];
        } else if (strcmp(argv[i], "-v") == 0) {
            verbose = 1;
        } else if (strcmp(argv[i], "-h") == 0) {
            banner();
            uso(argv[0]);
            return 0;
        }
    }

    banner();

    if (!verificar_admin()) {
        printf(Y "[!] sem elevacao de privilegio — acesso a processos protegidos vai falhar\n" RST);
        printf(Y "    execute como Administrador pra cobertura completa\n\n" RST);
    }

    SetConsoleCtrlHandler(ctrl_handler, TRUE);

    ETWCtx etw = {0};
    if (usar_etw) {
        if (etw_iniciar(&etw)) {
            printf(G "[+] ETW iniciado — monitorando " BOLD "Microsoft-Windows-Kernel-Process\n" RST);
        } else {
            printf(Y "[!] ETW nao iniciou — continuando so com scan periodico\n" RST);
            usar_etw = 0;
        }
    }

    if (pid_filtro)
        printf(DIM "[*] modo focado: PID %lu\n" RST, (unsigned long)pid_filtro);
    printf(DIM "[*] scan a cada %dms — Ctrl+C pra parar\n\n" RST, intervalo);

    Alerta *alertas = (Alerta *)calloc(MAX_ALERTAS, sizeof(Alerta));
    if (!alertas) {
        fprintf(stderr, R "[!] calloc falhou\n" RST);
        return 1;
    }
    int n_alertas = 0;

    while (!g_parar) {
        ResultadoScan scan = {0};
        scanner_processos(&scan, pid_filtro);

        for (int i = 0; i < scan.num_regioes && n_alertas < MAX_ALERTAS; i++) {
            RegiaoSuspeita *r = &scan.regioes[i];

            if (ja_reportou(alertas, n_alertas, r->pid, r->base)) continue;

            Alerta *a = &alertas[n_alertas];
            a->pid    = r->pid;

            if (r->flags & FLAG_PATH_SUSPEITO) {
                a->tipo       = INJ_MOD_SUSPEITO;
                a->severidade = SEV_CRITICO;
            } else if (r->flags & FLAG_RWX) {
                a->tipo       = INJ_RWX_ANONIMO;
                a->severidade = SEV_ALTO;
            } else {
                a->tipo       = INJ_RWX_ANONIMO;
                a->severidade = SEV_MEDIO;
            }

            nome_do_processo(r->pid, a->proc_nome, sizeof(a->proc_nome));

            snprintf(a->descricao, sizeof(a->descricao),
                     "regiao %s%s em %s (PID %lu) — %zu bytes",
                     (r->flags & FLAG_RWX)       ? "RWX" :
                     (r->flags & FLAG_EXEC_ANON)  ? "exec-anonima" : "suspeita",
                     (r->flags & FLAG_PATH_SUSPEITO) ? "+path-suspeito" : "",
                     a->proc_nome[0] ? a->proc_nome : "?",
                     (unsigned long)r->pid,
                     r->tamanho);

            if (r->modulo[0])
                strncpy(a->detalhe, r->modulo, sizeof(a->detalhe) - 1);
            else
                snprintf(a->detalhe, sizeof(a->detalhe),
                         "0x%llx", (unsigned long long)r->base);

            GetSystemTimeAsFileTime(&a->quando);
            relatorio_alerta(a, verbose);

            if (saida) relatorio_salvar(a, 1, saida);
            n_alertas++;
        }

        /* hollowing: verifica se PE em memoria bate com o arquivo em disco */
        if (checar_holl && !pid_filtro) {
            HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if (snap != INVALID_HANDLE_VALUE) {
                PROCESSENTRY32 pe = { sizeof(pe) };
                if (Process32First(snap, &pe)) {
                    do {
                        if (pe.th32ProcessID <= 4) continue;
                        char path[MAX_PATH] = {0};
                        HANDLE hProc = OpenProcess(
                            PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                            pe.th32ProcessID);
                        if (hProc) {
                            DWORD sz = sizeof(path);
                            QueryFullProcessImageNameA(hProc, 0, path, &sz);
                            CloseHandle(hProc);
                        }
                        if (!path[0]) continue;

                        if (scanner_checar_hollow(pe.th32ProcessID, path) &&
                            n_alertas < MAX_ALERTAS) {
                            Alerta *a     = &alertas[n_alertas];
                            a->pid        = pe.th32ProcessID;
                            a->tipo       = INJ_HOLLOWING;
                            a->severidade = SEV_CRITICO;
                            strncpy(a->proc_nome, pe.szExeFile,
                                    sizeof(a->proc_nome) - 1);
                            snprintf(a->descricao, sizeof(a->descricao),
                                     "PE header em memoria difere do disco: %s",
                                     pe.szExeFile);
                            strncpy(a->detalhe, path, sizeof(a->detalhe) - 1);
                            GetSystemTimeAsFileTime(&a->quando);
                            relatorio_alerta(a, verbose);
                            if (saida) relatorio_salvar(a, 1, saida);
                            n_alertas++;
                        }
                    } while (Process32Next(snap, &pe));
                }
                CloseHandle(snap);
            }
        }

        Sleep(intervalo);
    }

    printf("\n" BOLD "[ resumo — %d alertas ]\n" RST, n_alertas);
    relatorio_resumo(alertas, n_alertas);
    printf("\n");

    if (usar_etw) etw_parar(&etw);

    free(alertas);
    return 0;
}
