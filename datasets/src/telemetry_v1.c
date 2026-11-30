#include <stdint.h>

/*
 * ThreatAlign TA-10 — Programa benigno proprio v1.
 * Mistura simples de telemetria de 32 bits (XOR, adicao modular, rotacao e mascara).
 */
uint32_t mix_telemetry(uint32_t acc, uint32_t sample, uint32_t key) {
    uint32_t mixed = (sample ^ key) + 0x9e3779b9u;
    acc += mixed;
    acc = (acc << 3) | (acc >> 29);
    acc ^= 0x55aa55aau;
    return acc;
}
