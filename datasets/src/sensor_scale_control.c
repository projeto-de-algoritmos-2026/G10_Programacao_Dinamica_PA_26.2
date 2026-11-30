#include <stdint.h>

/*
 * ThreatAlign TA-10 — Programa benigno de controle sem relacao funcional com telemetria.
 * Conversao linear de leitura de sensor em milivolts com ajuste de offset,
 * ganho multiplicativo, deslocamento aritmetico e compensacao de ponto fixo.
 */
uint32_t scale_sensor_reading(uint32_t raw_mv, uint32_t gain, uint32_t offset_mv) {
    uint32_t adjusted = raw_mv - offset_mv;
    uint32_t scaled = adjusted * gain;
    uint32_t celsius_q8 = scaled >> 4;
    return celsius_q8 + 27315u;
}
