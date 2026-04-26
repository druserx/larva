#include "relatorio.h"
#include <stdio.h>
#include <string.h>

const char *tipo_inj_str(TipoInjecao t) {
    switch (t) {
        case INJ_THREAD_REMOTO: return "thread-remoto";
        case INJ_APC:           return "apc-injection";
        case INJ_HOLLOWING:     return "pe-hollowing";
        case INJ_RWX_ANONIMO:   return "rwx-anonimo";
        case INJ_MOD_SUSPEITO:  return "modulo-suspeito";
        default:                return "desconhecido";
    }
}

const char *sev_str(Severidade s) {
    switch (s) {
        case SEV_INFO:    return "INFO";
        case SEV_BAIXO:   return "BAIXO";
        case SEV_MEDIO:   return "MEDIO";
        case SEV_ALTO:    return "ALTO";
        case SEV_CRITICO: return "CRITICO";
        default:          return "?";
    }
}

const char *sev_cor(Severidade s) {
    switch (s) {
        case SEV_INFO:    return DIM;
        case SEV_BAIXO:   return G;
        case SEV_MEDIO:   return Y;
        case SEV_ALTO:    return R;
        case SEV_CRITICO: return BOLD R;
        default:          return RST;
    }
}

void relatorio_alerta(const Alerta *a, int verbose) {
    SYSTEMTIME st;
    FileTimeToSystemTime(&a->quando, &st);

    printf("[%02d:%02d:%02d] %s[%-8s]%s  PID %-6lu  [%-15s]  %s\n",
           st.wHour, st.wMinute, st.wSecond,
           sev_cor(a->severidade),
           sev_str(a->severidade),
           RST,
           (unsigned long)a->pid,
           tipo_inj_str(a->tipo),
           a->descricao);

    if (verbose) {
        if (a->proc_nome[0])
            printf(DIM "                  processo : %s\n" RST, a->proc_nome);
        if (a->detalhe[0])
            printf(DIM "                  detalhe  : %s\n" RST, a->detalhe);
        if (a->pid_origem)
            printf(DIM "                  origem   : PID %lu (%s)\n" RST,
                   (unsigned long)a->pid_origem, a->proc_origem_nome);
    }
}

void relatorio_resumo(const Alerta *alertas, int n) {
    int cont[5] = {0};
    for (int i = 0; i < n; i++)
        if (alertas[i].severidade <= SEV_CRITICO)
            cont[alertas[i].severidade]++;

    printf(DIM
           "  critico: %d  alto: %d  medio: %d  baixo: %d  info: %d\n"
           RST,
           cont[SEV_CRITICO], cont[SEV_ALTO],
           cont[SEV_MEDIO],   cont[SEV_BAIXO],
           cont[SEV_INFO]);
}

void relatorio_salvar(const Alerta *alertas, int n, const char *caminho) {
    FILE *f = fopen(caminho, "a");
    if (!f) { fprintf(stderr, R "[!] nao abriu: %s\n" RST, caminho); return; }

    for (int i = 0; i < n; i++) {
        SYSTEMTIME st;
        FileTimeToSystemTime(&alertas[i].quando, &st);

        fprintf(f, "%04d-%02d-%02dT%02d:%02d:%02d [%-8s] PID=%-6lu tipo=%-15s %s",
                st.wYear, st.wMonth, st.wDay,
                st.wHour, st.wMinute, st.wSecond,
                sev_str(alertas[i].severidade),
                (unsigned long)alertas[i].pid,
                tipo_inj_str(alertas[i].tipo),
                alertas[i].descricao);

        if (alertas[i].detalhe[0])
            fprintf(f, " | %s", alertas[i].detalhe);
        fputc('\n', f);
    }

    fclose(f);
}
