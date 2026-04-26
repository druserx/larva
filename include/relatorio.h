#ifndef RELATORIO_H
#define RELATORIO_H

#include "larva.h"

void relatorio_alerta(const Alerta *a, int verbose);
void relatorio_resumo(const Alerta *alertas, int n);
void relatorio_salvar(const Alerta *alertas, int n, const char *caminho);

#endif /* RELATORIO_H */
