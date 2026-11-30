#!/bin/sh
# Script de compilacao C benigna (-c, sem execucao) e desmontagem Intel x86-64 (TA-10).
# Cada linha encerra com comentario para tolerar checkout CRLF ou LF em qualquer SO.
set -eu ; #
apk add --no-cache gcc musl-dev binutils >/dev/null ; #
mkdir -p datasets/listings datasets/build ; #
FLAGS="-fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector -fcf-protection=none" ; #
gcc -O0 $FLAGS -c datasets/src/telemetry_v1.c -o datasets/build/telemetry_v1_o0.o ; #
gcc -O2 $FLAGS -c datasets/src/telemetry_v1.c -o datasets/build/telemetry_v1_o2.o ; #
gcc -O0 $FLAGS -c datasets/src/telemetry_v2.c -o datasets/build/telemetry_v2_o0.o ; #
gcc -O2 $FLAGS -c datasets/src/telemetry_v2.c -o datasets/build/telemetry_v2_o2.o ; #
gcc -O0 $FLAGS -c datasets/src/sensor_scale_control.c -o datasets/build/sensor_scale_control_o0.o ; #
gcc -O2 $FLAGS -c datasets/src/sensor_scale_control.c -o datasets/build/sensor_scale_control_o2.o ; #
for name in telemetry_v1_o0 telemetry_v1_o2 telemetry_v2_o0 telemetry_v2_o2 sensor_scale_control_o0 sensor_scale_control_o2 ; do #
    objdump -d -M intel --no-show-raw-insn "datasets/build/${name}.o" > "datasets/listings/${name}.objdump.txt" ; #
    sha256sum "datasets/build/${name}.o" ; #
done ; #
rm -rf datasets/build ; #
