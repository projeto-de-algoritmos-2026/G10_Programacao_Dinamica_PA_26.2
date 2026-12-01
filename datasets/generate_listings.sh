#!/bin/sh
set -eu
export LC_ALL=C

apk add --no-cache gcc musl-dev binutils >/dev/null
printf 'compiler\t%s\n' "$(gcc --version | sed -n '1p')"
printf 'target_triple\t%s\n' "$(gcc -dumpmachine)"
printf 'disassembler\t%s\n' "$(objdump --version | sed -n '1p')"

mkdir datasets/build
trap 'rm -f datasets/build/*.o; rmdir datasets/build' EXIT
mkdir -p datasets/listings

for name in telemetry_v1_o0 telemetry_v1_o2 telemetry_v2_o0 telemetry_v2_o2 sensor_scale_control_o0 sensor_scale_control_o2; do
    optimization="-O${name##*_o}"
    source="datasets/src/${name%_o*}.c"
    object="datasets/build/$name.o"
    listing="datasets/listings/$name.objdump.txt"

    set -- "$optimization" -fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector -fcf-protection=none -c
    gcc "$@" "$source" -o "$object"
    objdump -d -M intel --no-show-raw-insn "$object" > "$listing"

    printf 'optimization\t%s\t%s\n' "$name" "$optimization"
    printf 'compiler_flags\t%s\t%s\n' "$name" "$*"
    printf 'compile_command\t%s\tgcc %s %s -o %s\n' "$name" "$*" "$source" "$object"
    printf 'disassemble_command\t%s\tobjdump -d -M intel --no-show-raw-insn %s > %s\n' "$name" "$object" "$listing"
    sha256sum "$object"
done
