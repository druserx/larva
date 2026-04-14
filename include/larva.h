#ifndef LARVA_H
#define LARVA_H

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>

#define LARVA_VERSAO "0.1.8"

#define R    "\x1b[31m"
#define G    "\x1b[32m"
#define Y    "\x1b[33m"
#define C    "\x1b[36m"
#define BOLD "\x1b[1m"
#define DIM  "\x1b[2m"
#define RST  "\x1b[0m"

typedef enum {
    SEV_INFO    = 0,
    SEV_BAIXO   = 1,
    SEV_MEDIO   = 2,
    SEV_ALTO    = 3,
    SEV_CRITICO = 4,
} Severidade;

typedef enum {
    INJ_THREAD_REMOTO = 0,  /* CreateRemoteThread classico */
    INJ_APC           = 1,  /* QueueUserAPC pra thread remota */
    INJ_HOLLOWING     = 2,  /* PE header em memoria difere do disco */
    INJ_RWX_ANONIMO   = 3,  /* regiao exec sem backing file */
    INJ_MOD_SUSPEITO  = 4,  /* modulo carregado de caminho anomalo */
    INJ_DESCONHECIDO  = 5,
} TipoInjecao;

typedef struct {
    DWORD       pid;
    DWORD       pid_origem;
    char        proc_nome[MAX_PATH];
    char        proc_origem_nome[MAX_PATH];
    TipoInjecao tipo;
    Severidade  severidade;
    char        descricao[256];
    char        detalhe[MAX_PATH];
    FILETIME    quando;
} Alerta;

#define MAX_ALERTAS 512

const char *tipo_inj_str(TipoInjecao t);
const char *sev_str(Severidade s);
const char *sev_cor(Severidade s);

#endif /* LARVA_H */
