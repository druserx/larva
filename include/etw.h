#ifndef ETW_H
#define ETW_H

#include "larva.h"
#include <evntrace.h>
#include <evntcons.h>

/* IDs de evento do provider Microsoft-Windows-Kernel-Process
 * {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} */
#define KP_EVT_PROCESS_START  1
#define KP_EVT_PROCESS_STOP   2
#define KP_EVT_THREAD_START   3
#define KP_EVT_THREAD_STOP    4
#define KP_EVT_IMAGE_LOAD     5

/* keywords pra EnableTraceEx2 */
#define KP_KEYWORD_THREAD 0x2
#define KP_KEYWORD_IMAGE  0x4

typedef struct {
    TRACEHANDLE  hsessao;
    TRACEHANDLE  hconsumer;
    HANDLE       thread_consume;
    Alerta       alertas[MAX_ALERTAS];
    int          num_alertas;
    volatile int rodando;
} ETWCtx;

int  etw_iniciar(ETWCtx *ctx);
void etw_parar(ETWCtx *ctx);

#endif /* ETW_H */
