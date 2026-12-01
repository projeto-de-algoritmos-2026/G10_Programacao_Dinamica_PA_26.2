#include <stdint.h>

/*
 * ThreatAlign TA-10 — Programa benigno proprio v2 (aparentado a telemetry_v1.c).
 * Evolucao da rotina de telemetria: constante de mistura atualizada,
 * rotacao alterada de 3 para 5 bits, etapa adicional de incremento constante
 * e mascara final combinada com a chave de entrada (key) em vez de imediato fixo.
 */
uint32_t mix_telemetry(uint32_t acc, uint32_t sample, uint32_t key) {
    uint32_t mixed = (sample ^ key) + 0x85ebca6bu;
    acc += mixed;
    acc = (acc << 5) | (acc >> 27);
    acc += 0x10203040u;
    acc ^= key;
    return acc;
}
