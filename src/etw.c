#include "etw.h"
#include "relatorio.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SESSAO_NOME "larva_monitor_sessao"

/* Microsoft-Windows-Kernel-Process
 * precisa de privilegio SeSystemProfilePrivilege ou admin */
static const GUID GUID_KERNEL_PROCESS = {
    0x22FB2CD6, 0x0E7B, 0x422B,
    { 0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16 }
};

static ETWCtx *g_ctx = NULL;

static VOID WINAPI etw_callback(PEVENT_RECORD ev) {
    if (!g_ctx || !g_ctx->rodando) return;

    if (!IsEqualGUID(&ev->EventHeader.ProviderId, &GUID_KERNEL_PROCESS))
        return;

    USHORT eid = ev->EventHeader.EventDescriptor.Id;

    if (eid == KP_EVT_THREAD_START) {
        DWORD pid_alvo = ev->EventHeader.ProcessId;

        /* thread criada em processo diferente de quem chamou CreateThread
         * heuristica: se o tid nao aparece no historico de threads do pid,
         * provavelmente veio de fora — sem acesso ao creator aqui via ETW basico */
        if (pid_alvo != GetCurrentProcessId() &&
            g_ctx->num_alertas < MAX_ALERTAS) {

            /* UserData do ThreadStart contem win32StartAddr no offset 32 (32-bit)
             * ou 40 (64-bit) — extrai pra checar se cai em regiao anonima */
            if (ev->UserDataLength >= 40) {
                ULONG64 start_addr = 0;
                memcpy(&start_addr, (uint8_t *)ev->UserData + 32, sizeof(ULONG64));

                /* verifica se o endereco fica em regiao MEM_PRIVATE executavel */
                HANDLE hProc = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid_alvo);
                if (hProc) {
                    MEMORY_BASIC_INFORMATION mbi;
                    if (VirtualQueryEx(hProc, (LPCVOID)(uintptr_t)start_addr,
                                       &mbi, sizeof(mbi)) == sizeof(mbi)) {

                        DWORD prot = mbi.Protect &
                                     ~(PAGE_GUARD | PAGE_NOCACHE | PAGE_WRITECOMBINE);
                        int exec = (prot == PAGE_EXECUTE ||
                                    prot == PAGE_EXECUTE_READ ||
                                    prot == PAGE_EXECUTE_READWRITE ||
                                    prot == PAGE_EXECUTE_WRITECOPY);

                        if (exec && mbi.Type == MEM_PRIVATE) {
                            Alerta *a  = &g_ctx->alertas[g_ctx->num_alertas];
                            a->pid     = pid_alvo;
                            a->tipo    = INJ_THREAD_REMOTO;
                            a->severidade = SEV_ALTO;
                            snprintf(a->descricao, sizeof(a->descricao),
                                     "thread com start addr 0x%llx em regiao privada exec",
                                     (unsigned long long)start_addr);
                            snprintf(a->detalhe, sizeof(a->detalhe),
                                     "0x%llx", (unsigned long long)start_addr);
                            GetSystemTimeAsFileTime(&a->quando);
                            g_ctx->num_alertas++;

                            relatorio_alerta(a, 0);
                        }
                    }
                    CloseHandle(hProc);
                }
            }
        }
    } else if (eid == KP_EVT_IMAGE_LOAD && ev->UserDataLength >= sizeof(ULONG64)) {
        /* ImageLoad: primeiros bytes sao ImageBase, depois ImageSize,
         * depois offset pra string do caminho (varia por versao) */
        /* simplificado — ignora por ora, scanner.c cobre isso */
        (void)ev;
    }
}

static DWORD WINAPI thread_consume_fn(LPVOID param) {
    TRACEHANDLE h = *(TRACEHANDLE *)param;
    ProcessTrace(&h, 1, NULL, NULL);
    return 0;
}

int etw_iniciar(ETWCtx *ctx) {
    g_ctx = ctx;
    ctx->num_alertas     = 0;
    ctx->rodando         = 0;
    ctx->thread_consume  = NULL;
    ctx->hsessao         = 0;
    ctx->hconsumer       = 0;

    ULONG bufsz = sizeof(EVENT_TRACE_PROPERTIES) +
                  (ULONG)(strlen(SESSAO_NOME) + 1) * sizeof(WCHAR);
    EVENT_TRACE_PROPERTIES *props =
        (EVENT_TRACE_PROPERTIES *)calloc(1, bufsz);
    if (!props) return 0;

    props->Wnode.BufferSize    = bufsz;
    props->Wnode.Flags         = WNODE_FLAG_TRACED_GUID;
    props->Wnode.ClientContext = 1;
    props->LogFileMode         = EVENT_TRACE_REAL_TIME_MODE;
    props->LoggerNameOffset    = sizeof(EVENT_TRACE_PROPERTIES);

    ULONG ret = StartTraceA(&ctx->hsessao, SESSAO_NOME, props);
    if (ret == ERROR_ALREADY_EXISTS) {
        ControlTraceA(0, SESSAO_NOME, props, EVENT_TRACE_CONTROL_STOP);
        memset(props, 0, bufsz);
        props->Wnode.BufferSize    = bufsz;
        props->Wnode.Flags         = WNODE_FLAG_TRACED_GUID;
        props->Wnode.ClientContext = 1;
        props->LogFileMode         = EVENT_TRACE_REAL_TIME_MODE;
        props->LoggerNameOffset    = sizeof(EVENT_TRACE_PROPERTIES);
        ret = StartTraceA(&ctx->hsessao, SESSAO_NOME, props);
    }
    free(props);

    if (ret != ERROR_SUCCESS) {
        fprintf(stderr, R "[!] StartTrace: %lu\n" RST, ret);
        return 0;
    }

    ret = EnableTraceEx2(ctx->hsessao, &GUID_KERNEL_PROCESS,
                          EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                          TRACE_LEVEL_INFORMATION,
                          KP_KEYWORD_THREAD | KP_KEYWORD_IMAGE,
                          0, 0, NULL);
    if (ret != ERROR_SUCCESS)
        fprintf(stderr, Y "[!] EnableTraceEx2: %lu (pode ser permissao)\n" RST, ret);

    EVENT_TRACE_LOGFILEA logfile      = {0};
    logfile.LoggerName                = (LPSTR)SESSAO_NOME;
    logfile.ProcessTraceMode          = PROCESS_TRACE_MODE_REAL_TIME |
                                        PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.EventRecordCallback       = etw_callback;

    ctx->hconsumer = OpenTraceA(&logfile);
    if (ctx->hconsumer == (TRACEHANDLE)INVALID_HANDLE_VALUE) {
        fprintf(stderr, R "[!] OpenTrace: %lu\n" RST, GetLastError());
        return 0;
    }

    ctx->rodando = 1;
    ctx->thread_consume = CreateThread(NULL, 0, thread_consume_fn,
                                        &ctx->hconsumer, 0, NULL);
    if (!ctx->thread_consume) {
        CloseTrace(ctx->hconsumer);
        ctx->rodando = 0;
        return 0;
    }

    return 1;
}

void etw_parar(ETWCtx *ctx) {
    ctx->rodando = 0;

    CloseTrace(ctx->hconsumer);

    ULONG bufsz = sizeof(EVENT_TRACE_PROPERTIES) +
                  (ULONG)(strlen(SESSAO_NOME) + 1) * sizeof(WCHAR);
    EVENT_TRACE_PROPERTIES *props =
        (EVENT_TRACE_PROPERTIES *)calloc(1, bufsz);
    if (props) {
        props->Wnode.BufferSize = bufsz;
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
        ControlTraceA(0, SESSAO_NOME, props, EVENT_TRACE_CONTROL_STOP);
        free(props);
    }

    if (ctx->thread_consume) {
        WaitForSingleObject(ctx->thread_consume, 4000);
        CloseHandle(ctx->thread_consume);
        ctx->thread_consume = NULL;
    }
}
