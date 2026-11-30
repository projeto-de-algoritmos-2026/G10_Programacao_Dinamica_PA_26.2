# ThreatAlign — Dataset e Experimentos de Utilidade (TA-10)

Este diretório contém o corpus versionado de fontes C benignas próprias, as listagens de desmontagem geradas por `gcc` + `objdump` em ambiente Linux x86-64, as fixtures em formato texto (`.txt`) e JSON (`.json`), o manifesto pré-registrado de origens, recortes, hashes e pares (`datasets/manifest.json`), o executor reproduzível (`datasets/run_experiments.py`) e os resultados brutos e tabulares (`datasets/results/`), conforme o protocolo da seção 4 do [Plano de Execução](../ThreatAlign-Plano.md#4-validação-e-reprodução).

---

## 1. Estrutura do diretório

```text
datasets/
├── __init__.py
├── README.md                                 # Protocolo, manifesto, tabelas e análise de limitações
├── manifest.json                             # Manifesto pré-registrado com origens, regiões, hashes e pares
├── run_experiments.py                        # Executor e verificador determinístico via compare_sequences
├── src/                                      # Fontes C benignas próprias
│   ├── telemetry_v1.c                        # Rotina mix_telemetry v1
│   ├── telemetry_v2.c                        # Rotina mix_telemetry v2 (aparentada à v1)
│   └── sensor_scale_control.c                # Rotina scale_sensor_reading (controle sem relação funcional)
├── listings/                                 # Saídas brutas do GNU objdump (-d -M intel --no-show-raw-insn)
│   ├── telemetry_v1_o0.objdump.txt
│   ├── telemetry_v1_o2.objdump.txt
│   ├── telemetry_v2_o0.objdump.txt
│   ├── telemetry_v2_o2.objdump.txt
│   ├── sensor_scale_control_o0.objdump.txt
│   └── sensor_scale_control_o2.objdump.txt
├── fixtures/                                 # Recortes x86-64 Intel equivalentes em texto (.txt) e JSON (.json)
│   ├── telemetry_v1_o0.{txt,json}
│   ├── telemetry_v1_o2.{txt,json}
│   ├── telemetry_v2_o0.{txt,json}
│   ├── telemetry_v2_o2.{txt,json}
│   ├── sensor_scale_control_o0.{txt,json}
│   ├── sensor_scale_control_o2.{txt,json}
│   ├── synthetic_prologue_base.{txt,json}
│   ├── synthetic_prologue_nop.{txt,json}
│   ├── synthetic_flank_a.{txt,json}
│   └── synthetic_flank_b.{txt,json}
└── results/                                  # Resultados brutos e tabulares gerados pelo serviço
    ├── raw_results.json                      # Respostas determinísticas completas de compare_sequences (48 execuções)
    └── summary_metrics.csv                   # Tabela CSV consolidada com parâmetros, escores, identidade e coberturas
```

---

## 2. Ambiente, toolchain e política de segurança

| Item | Especificação registrada |
|---|---|
| **SO hospedeiro** | Windows 11 Pro x86-64 (`10.0.26100`) |
| **Runtime Python** | CPython `3.12.10` (`AMD64`) |
| **Serviço avaliado** | `backend.analysis.service.compare_sequences` (`contract_version="1.0"`, `algorithm_version="1"`, `normalization_version="1"`) |
| **Parâmetros fixos** | `match = +2`, `mismatch = -1`, `gap = -2` (`DEFAULT_SCORING`) |
| **Ambiente de compilação Linux** | Docker Desktop `4.99.0` / Docker Engine `29.9.3` (`linux/amd64`), container Alpine Linux (`postgres:17-alpine`, ID `e5d2edd28b1f`) |
| **Compilador C** | `gcc (Alpine 15.2.0) 15.2.0` (`target: x86_64-alpine-linux-musl`) |
| **Desmontador** | `GNU objdump (GNU Binutils) 2.45.1` com `-d -M intel --no-show-raw-insn` |
| **Flags comuns de compilação** | `-fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector -fcf-protection=none -c` |
| **Política de segurança (`RNF-04`)** | As fontes C são compiladas apenas para objetos relocáveis ELF64 (`.o`, flag `-c`), desmontadas estaticamente com `objdump` e removidas após registro de hash. **Nenhum binário de amostra é vinculado ou executado.** |

---

## 3. Comandos de reprodução

### 3.1 Reproduzir e verificar as 48 comparações (requer apenas Python 3.11+)

Na raiz do repositório:

```sh
# Reexecuta os 8 pares nos 2 algoritmos e 3 modos e atualiza datasets/results/
python -m datasets.run_experiments

# Verifica todos os hashes SHA-256 do manifesto, a extração das listagens objdump,
# a equivalência estrita entre texto e JSON e a reprodução exata de datasets/results/
python -m datasets.run_experiments --check

# Reconstrói datasets/fixtures/*.{txt,json} e datasets/manifest.json a partir de datasets/listings/
python -m datasets.run_experiments --rebuild-fixtures
```

### 3.2 Regerar as listagens `objdump` a partir das fontes C via Docker Linux x86-64

Caso deseje repetir a etapa de compilação C (`-O0` e `-O2`) e desmontagem com `objdump`:

```sh
docker run --rm -v "${PWD}:/work" -w /work postgres:17-alpine sh -c "apk add --no-cache gcc musl-dev binutils >/dev/null && mkdir -p datasets/listings datasets/build && FLAGS='-fno-asynchronous-unwind-tables -fno-ident -fno-stack-protector -fcf-protection=none' && gcc -O0 \$FLAGS -c datasets/src/telemetry_v1.c -o datasets/build/telemetry_v1_o0.o && gcc -O2 \$FLAGS -c datasets/src/telemetry_v1.c -o datasets/build/telemetry_v1_o2.o && gcc -O0 \$FLAGS -c datasets/src/telemetry_v2.c -o datasets/build/telemetry_v2_o0.o && gcc -O2 \$FLAGS -c datasets/src/telemetry_v2.c -o datasets/build/telemetry_v2_o2.o && gcc -O0 \$FLAGS -c datasets/src/sensor_scale_control.c -o datasets/build/sensor_scale_control_o0.o && gcc -O2 \$FLAGS -c datasets/src/sensor_scale_control.c -o datasets/build/sensor_scale_control_o2.o && for n in telemetry_v1_o0 telemetry_v1_o2 telemetry_v2_o0 telemetry_v2_o2 sensor_scale_control_o0 sensor_scale_control_o2; do objdump -d -M intel --no-show-raw-insn datasets/build/\${n}.o > datasets/listings/\${n}.objdump.txt; done && rm -rf datasets/build"
```

---

## 4. Manifesto de fontes, fixtures, regiões e hashes SHA-256

### 4.1 Fontes C benignas (`datasets/src/`)

| Fonte C | Função / Símbolo | Descrição | SHA-256 do arquivo `.c` |
|---|---|---|---|
| `datasets/src/telemetry_v1.c` | `mix_telemetry` | Mistura de telemetria 32 bits v1: `(sample ^ key) + 0x9e3779b9u`, soma em `acc`, rotação `rol 3` e XOR com `0x55aa55aau`. | `5356f9fec68d62ea488caa4e5a4126f700792d9d885aed8467799b4a01560c6c` |
| `datasets/src/telemetry_v2.c` | `mix_telemetry` | Versão v2 aparentada à v1: constante `0x85ebca6bu`, rotação `rol 5`, incremento `+ 0x10203040u` e máscara final `acc ^= key`. | `f678bd04fe59d00e64731f7157bb0ab097664710f677db3ecf8e08dc5dba6a75` |
| `datasets/src/sensor_scale_control.c` | `scale_sensor_reading` | Controle não relacionado: conversão afim de leitura de sensor `(raw_mv - offset_mv) * gain`, shift `>> 4` e soma `+ 27315u`. | `65e1f108bd3000bf4c33e962aa7c9149d6f926314a069a2b10ff521d0dcf50ea` |

### 4.2 Objetos ELF64, listagens `objdump` e fixtures (`datasets/fixtures/`)

Regra de recorte pré-registrada: seção `.text`, símbolo completo da função compilada, removendo apenas o cabeçalho do `objdump` e o prefixo hexadecimal de endereço (`^\s*[0-9a-fA-F]+:\s+`), conforme [docs/contratos.md](../docs/contratos.md#instruções-posições-e-tokens).

| Fixture ID | Origem / Flag | Região e endereços | Tam. (`n`) | SHA-256 objeto `.o` | SHA-256 listagem `.objdump.txt` | SHA-256 canônico (`inputs.*.sha256`) | SHA-256 `.txt` / `.json` |
|---|---|---|---:|---|---|---|---|
| `telemetry_v1_o0` | `telemetry_v1.c` (`-O0`) | `.text` `<mix_telemetry>` `0x00..0x30` `[0..16)` | 16 | `c3df63a295173d15...` | `686394f28385b784...` | `4836d5a7fb263c91...` | `.txt`: `2ded705eb6fed8dd...`<br>`.json`: `2d7de3f5e456411d...` |
| `telemetry_v1_o2` | `telemetry_v1.c` (`-O2`) | `.text` `<mix_telemetry>` `0x00..0x11` `[0..5)` | 5 | `55ce90829994d41f...` | `817cc74763b6d8c7...` | `aec24aabe70e4913...` | `.txt`: `d2007ad4e187b08c...`<br>`.json`: `36bcf0da9773a647...` |
| `telemetry_v2_o0` | `telemetry_v2.c` (`-O0`) | `.text` `<mix_telemetry>` `0x00..0x36` `[0..18)` | 18 | `56e70bbc1894fd19...` | `e362e5f8d5879eee...` | `6bd06d489cdc6017...` | `.txt`: `8dbbf29433f808a9...`<br>`.json`: `487e9f439809b151...` |
| `telemetry_v2_o2` | `telemetry_v2.c` (`-O2`) | `.text` `<mix_telemetry>` `0x00..0x16` `[0..7)` | 7 | `d988c400dfed0c80...` | `28f28be2228fe596...` | `232a6a3b00c19faa...` | `.txt`: `9240224aa1e958c1...`<br>`.json`: `efaa2fd0da863b17...` |
| `sensor_scale_control_o0` | `sensor_scale_control.c` (`-O0`) | `.text` `<scale_sensor_reading>` `0x00..0x32` `[0..18)` | 18 | `9035d37dba9b9663...` | `5bce9bb5ccbfcbcc...` | `9dee007b278f3436...` | `.txt`: `71330957618f22a5...`<br>`.json`: `95eb5c7965d64a3e...` |
| `sensor_scale_control_o2` | `sensor_scale_control.c` (`-O2`) | `.text` `<scale_sensor_reading>` `0x00..0x0e` `[0..5)` | 5 | `b23a37e18a986118...` | `33bd010c2ed1652c...` | `6b545225ea660a33...` | `.txt`: `db5cee5a618ac237...`<br>`.json`: `47bef0d458101607...` |
| `synthetic_prologue_base` | Sintética (Proposta §3.3 / TA-01) | Recorte integral `[0..6)` | 6 | N/A | N/A | `073309205441895c...` | `.txt`: `447f7a33621bb97e...`<br>`.json`: `93a7616ef86b5b0a...` |
| `synthetic_prologue_nop` | Sintética (Proposta §3.3 / TA-01) | Recorte integral `[0..7)` | 7 | N/A | N/A | `790237ccd4df1843...` | `.txt`: `5ccd0635e295be59...`<br>`.json`: `a4fe7d0f06681df4...` |
| `synthetic_flank_a` | Sintética (Plano §4 / RF-04) | Recorte integral `[0..3)` (`PUSH, ADD, RET`) | 3 | N/A | N/A | `d03a92581e02f4d2...` | `.txt`: `4933600b6ed41a2c...`<br>`.json`: `ab609dc14a7720b6...` |
| `synthetic_flank_b` | Sintética (Plano §4 / RF-04) | Recorte integral `[0..3)` (`NOP, ADD, MOV`) | 3 | N/A | N/A | `79414bd9b9c92f37...` | `.txt`: `419d75d2dbc824e5...`<br>`.json`: `9eb95cd433b2d320...` |

*(Os hashes completos de 64 caracteres hexadecimais estão versionados em [`datasets/manifest.json`](manifest.json) e são verificados automaticamente por `python -m datasets.run_experiments --check`.)*

---

## 5. Resultados experimentais consolidados

Todas as 48 execuções abaixo foram medidas com `backend.analysis.service.compare_sequences` usando pontuação fixa `match = +2`, `mismatch = -1`, `gap = -2`. Conforme o protocolo (`ThreatAlign-Plano.md` §4), escores brutos só devem ser comparados diretamente quando os comprimentos dos recortes são comparáveis (`Comparável = Sim`); em pares assimétricos (`-O0` vs `-O2`), a análise deve priorizar **identidade**, **cobertura de A**, **cobertura de B** e as contagens de operações (`M / S / G`).

### 5.1 Alinhamento Global — Needleman–Wunsch (`needleman_wunsch`)

| Par (`pair_id`) | Lado A (`n`) vs Lado B (`m`) | Comp. | Modo | Escore | `M / S / G` | Colunas | Identidade | Cobertura A | Cobertura B | Intervalos |
|---|---|---|---|---:|---|---:|---:|---:|---:|---|
| `related_telemetry_o0` | `telemetry_v1_o0` (16) vs `telemetry_v2_o0` (18) | Sim | `literal` | **19** | `13 / 3 / 2` | 18 | **72,22%** | 100,00% | 100,00% | `A[0,16) B[0,18)` |
| `related_telemetry_o0` | `telemetry_v1_o0` (16) vs `telemetry_v2_o0` (18) | Sim | `operand_types` | **25** | `15 / 1 / 2` | 18 | **83,33%** | 100,00% | 100,00% | `A[0,16) B[0,18)` |
| `related_telemetry_o0` | `telemetry_v1_o0` (16) vs `telemetry_v2_o0` (18) | Sim | `opcode` | **28** | `16 / 0 / 2` | 18 | **88,89%** | 100,00% | 100,00% | `A[0,16) B[0,18)` |
| `related_telemetry_o2` | `telemetry_v1_o2` (5) vs `telemetry_v2_o2` (7) | Sim | `literal` | **-3** | `2 / 3 / 2` | 7 | **28,57%** | 100,00% | 100,00% | `A[0,5) B[0,7)` |
| `related_telemetry_o2` | `telemetry_v1_o2` (5) vs `telemetry_v2_o2` (7) | Sim | `operand_types` | **3** | `4 / 1 / 2` | 7 | **57,14%** | 100,00% | 100,00% | `A[0,5) B[0,7)` |
| `related_telemetry_o2` | `telemetry_v1_o2` (5) vs `telemetry_v2_o2` (7) | Sim | `opcode` | **6** | `5 / 0 / 2` | 7 | **71,43%** | 100,00% | 100,00% | `A[0,5) B[0,7)` |
| `same_source_telemetry_v1_o0_vs_o2` | `telemetry_v1_o0` (16) vs `telemetry_v1_o2` (5) | Não | `literal` | **-24** | `1 / 4 / 11` | 16 | **6,25%** | 100,00% | 100,00% | `A[0,16) B[0,5)` |
| `same_source_telemetry_v1_o0_vs_o2` | `telemetry_v1_o0` (16) vs `telemetry_v1_o2` (5) | Não | `operand_types` | **-24** | `1 / 4 / 11` | 16 | **6,25%** | 100,00% | 100,00% | `A[0,16) B[0,5)` |
| `same_source_telemetry_v1_o0_vs_o2` | `telemetry_v1_o0` (16) vs `telemetry_v1_o2` (5) | Não | `opcode` | **-15** | `4 / 1 / 11` | 16 | **25,00%** | 100,00% | 100,00% | `A[0,16) B[0,5)` |
| `same_source_telemetry_v2_o0_vs_o2` | `telemetry_v2_o0` (18) vs `telemetry_v2_o2` (7) | Não | `literal` | **-26** | `1 / 6 / 11` | 18 | **5,56%** | 100,00% | 100,00% | `A[0,18) B[0,7)` |
| `same_source_telemetry_v2_o0_vs_o2` | `telemetry_v2_o0` (18) vs `telemetry_v2_o2` (7) | Não | `operand_types` | **-23** | `2 / 5 / 11` | 18 | **11,11%** | 100,00% | 100,00% | `A[0,18) B[0,7)` |
| `same_source_telemetry_v2_o0_vs_o2` | `telemetry_v2_o0` (18) vs `telemetry_v2_o2` (7) | Não | `opcode` | **-11** | `6 / 1 / 11` | 18 | **33,33%** | 100,00% | 100,00% | `A[0,18) B[0,7)` |
| `control_unrelated_o0` | `telemetry_v1_o0` (16) vs `sensor_scale_control_o0` (18) | Sim | `literal` | **4** | `9 / 6 / 4` | 19 | **47,37%** | 100,00% | 100,00% | `A[0,16) B[0,18)` |
| `control_unrelated_o0` | `telemetry_v1_o0` (16) vs `sensor_scale_control_o0` (18) | Sim | `operand_types` | **10** | `10 / 6 / 2` | 18 | **55,56%** | 100,00% | 100,00% | `A[0,16) B[0,18)` |
| `control_unrelated_o0` | `telemetry_v1_o0` (16) vs `sensor_scale_control_o0` (18) | Sim | `opcode` | **13** | `11 / 5 / 2` | 18 | **61,11%** | 100,00% | 100,00% | `A[0,16) B[0,18)` |
| `control_unrelated_o2` | `telemetry_v1_o2` (5) vs `sensor_scale_control_o2` (5) | Sim | `literal` | **-2** | `1 / 4 / 0` | 5 | **20,00%** | 100,00% | 100,00% | `A[0,5) B[0,5)` |
| `control_unrelated_o2` | `telemetry_v1_o2` (5) vs `sensor_scale_control_o2` (5) | Sim | `operand_types` | **-2** | `1 / 4 / 0` | 5 | **20,00%** | 100,00% | 100,00% | `A[0,5) B[0,5)` |
| `control_unrelated_o2` | `telemetry_v1_o2` (5) vs `sensor_scale_control_o2` (5) | Sim | `opcode` | **-2** | `1 / 4 / 0` | 5 | **20,00%** | 100,00% | 100,00% | `A[0,5) B[0,5)` |
| `synthetic_nop_insertion` | `synthetic_prologue_base` (6) vs `synthetic_prologue_nop` (7) | Sim | `literal` | **10** | `6 / 0 / 1` | 7 | **85,71%** | 100,00% | 100,00% | `A[0,6) B[0,7)` |
| `synthetic_nop_insertion` | `synthetic_prologue_base` (6) vs `synthetic_prologue_nop` (7) | Sim | `operand_types` | **10** | `6 / 0 / 1` | 7 | **85,71%** | 100,00% | 100,00% | `A[0,6) B[0,7)` |
| `synthetic_nop_insertion` | `synthetic_prologue_base` (6) vs `synthetic_prologue_nop` (7) | Sim | `opcode` | **10** | `6 / 0 / 1` | 7 | **85,71%** | 100,00% | 100,00% | `A[0,6) B[0,7)` |
| `synthetic_shared_add_low_coverage` | `synthetic_flank_a` (3) vs `synthetic_flank_b` (3) | Sim | `literal` | **0** | `1 / 2 / 0` | 3 | **33,33%** | 100,00% | 100,00% | `A[0,3) B[0,3)` |
| `synthetic_shared_add_low_coverage` | `synthetic_flank_a` (3) vs `synthetic_flank_b` (3) | Sim | `operand_types` | **0** | `1 / 2 / 0` | 3 | **33,33%** | 100,00% | 100,00% | `A[0,3) B[0,3)` |
| `synthetic_shared_add_low_coverage` | `synthetic_flank_a` (3) vs `synthetic_flank_b` (3) | Sim | `opcode` | **0** | `1 / 2 / 0` | 3 | **33,33%** | 100,00% | 100,00% | `A[0,3) B[0,3)` |

### 5.2 Alinhamento Local — Smith–Waterman (`smith_waterman`)

| Par (`pair_id`) | Lado A (`n`) vs Lado B (`m`) | Comp. | Modo | Escore | `M / S / G` | Colunas | Identidade | Cobertura A | Cobertura B | Intervalos locais |
|---|---|---|---|---:|---|---:|---:|---:|---:|---|
| `related_telemetry_o0` | `telemetry_v1_o0` (16) vs `telemetry_v2_o0` (18) | Sim | `literal` | **19** | `10 / 1 / 0` | 11 | **90,91%** | **68,75%** | **61,11%** | `A[0,11) B[0,11)` |
| `related_telemetry_o0` | `telemetry_v1_o0` (16) vs `telemetry_v2_o0` (18) | Sim | `operand_types` | **25** | `13 / 1 / 0` | 14 | **92,86%** | **87,50%** | **77,78%** | `A[0,14) B[0,14)` |
| `related_telemetry_o0` | `telemetry_v1_o0` (16) vs `telemetry_v2_o0` (18) | Sim | `opcode` | **28** | `16 / 0 / 2` | 18 | **88,89%** | **100,00%** | **100,00%** | `A[0,16) B[0,18)` |
| `related_telemetry_o2` | `telemetry_v1_o2` (5) vs `telemetry_v2_o2` (7) | Sim | `literal` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **20,00%** | **14,29%** | `A[0,1) B[0,1)` |
| `related_telemetry_o2` | `telemetry_v1_o2` (5) vs `telemetry_v2_o2` (7) | Sim | `operand_types` | **4** | `2 / 0 / 0` | 2 | **100,00%** | **40,00%** | **28,57%** | `A[1,3) B[2,4)` |
| `related_telemetry_o2` | `telemetry_v1_o2` (5) vs `telemetry_v2_o2` (7) | Sim | `opcode` | **6** | `4 / 0 / 1` | 5 | **80,00%** | **80,00%** | **71,43%** | `A[1,5) B[2,7)` |
| `same_source_telemetry_v1_o0_vs_o2` | `telemetry_v1_o0` (16) vs `telemetry_v1_o2` (5) | Não | `literal` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **6,25%** | **20,00%** | `A[15,16) B[4,5)` |
| `same_source_telemetry_v1_o0_vs_o2` | `telemetry_v1_o0` (16) vs `telemetry_v1_o2` (5) | Não | `operand_types` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **6,25%** | **20,00%** | `A[15,16) B[4,5)` |
| `same_source_telemetry_v1_o0_vs_o2` | `telemetry_v1_o0` (16) vs `telemetry_v1_o2` (5) | Não | `opcode` | **4** | `2 / 0 / 0` | 2 | **100,00%** | **12,50%** | **40,00%** | `A[11,13) B[2,4)` |
| `same_source_telemetry_v2_o0_vs_o2` | `telemetry_v2_o0` (18) vs `telemetry_v2_o2` (7) | Não | `literal` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **5,56%** | **14,29%** | `A[17,18) B[6,7)` |
| `same_source_telemetry_v2_o0_vs_o2` | `telemetry_v2_o0` (18) vs `telemetry_v2_o2` (7) | Não | `operand_types` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **5,56%** | **14,29%** | `A[1,2) B[1,2)` |
| `same_source_telemetry_v2_o0_vs_o2` | `telemetry_v2_o0` (18) vs `telemetry_v2_o2` (7) | Não | `opcode` | **5** | `3 / 1 / 0` | 4 | **75,00%** | **22,22%** | **57,14%** | `A[9,13) B[1,5)` |
| `control_unrelated_o0` | `telemetry_v1_o0` (16) vs `sensor_scale_control_o0` (18) | Sim | `literal` | **10** | `5 / 0 / 0` | 5 | **100,00%** | **31,25%** | **27,78%** | `A[0,5) B[0,5)` |
| `control_unrelated_o0` | `telemetry_v1_o0` (16) vs `sensor_scale_control_o0` (18) | Sim | `operand_types` | **13** | `8 / 1 / 1` | 10 | **80,00%** | **62,50%** | **50,00%** | `A[0,10) B[0,9)` |
| `control_unrelated_o0` | `telemetry_v1_o0` (16) vs `sensor_scale_control_o0` (18) | Sim | `opcode` | **16** | `9 / 0 / 1` | 10 | **90,00%** | **62,50%** | **50,00%** | `A[0,10) B[0,9)` |
| `control_unrelated_o2` | `telemetry_v1_o2` (5) vs `sensor_scale_control_o2` (5) | Sim | `literal` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **20,00%** | **20,00%** | `A[4,5) B[4,5)` |
| `control_unrelated_o2` | `telemetry_v1_o2` (5) vs `sensor_scale_control_o2` (5) | Sim | `operand_types` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **20,00%** | **20,00%** | `A[1,2) B[3,4)` |
| `control_unrelated_o2` | `telemetry_v1_o2` (5) vs `sensor_scale_control_o2` (5) | Sim | `opcode` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **20,00%** | **20,00%** | `A[1,2) B[3,4)` |
| `synthetic_nop_insertion` | `synthetic_prologue_base` (6) vs `synthetic_prologue_nop` (7) | Sim | `literal` | **10** | `6 / 0 / 1` | 7 | **85,71%** | **100,00%** | **100,00%** | `A[0,6) B[0,7)` |
| `synthetic_nop_insertion` | `synthetic_prologue_base` (6) vs `synthetic_prologue_nop` (7) | Sim | `operand_types` | **10** | `6 / 0 / 1` | 7 | **85,71%** | **100,00%** | **100,00%** | `A[0,6) B[0,7)` |
| `synthetic_nop_insertion` | `synthetic_prologue_base` (6) vs `synthetic_prologue_nop` (7) | Sim | `opcode` | **10** | `6 / 0 / 1` | 7 | **85,71%** | **100,00%** | **100,00%** | `A[0,6) B[0,7)` |
| `synthetic_shared_add_low_coverage` | `synthetic_flank_a` (3) vs `synthetic_flank_b` (3) | Sim | `literal` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **33,33%** | **33,33%** | `A[1,2) B[1,2)` |
| `synthetic_shared_add_low_coverage` | `synthetic_flank_a` (3) vs `synthetic_flank_b` (3) | Sim | `operand_types` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **33,33%** | **33,33%** | `A[1,2) B[1,2)` |
| `synthetic_shared_add_low_coverage` | `synthetic_flank_a` (3) vs `synthetic_flank_b` (3) | Sim | `opcode` | **2** | `1 / 0 / 0` | 1 | **100,00%** | **33,33%** | **33,33%** | `A[1,2) B[1,2)` |

---

## 6. Discussão dos casos e demonstração das limitações observadas

### 6.1 Efeito progressivo dos três modos de normalização em versões relacionadas (`related_telemetry_o0` e `related_telemetry_o2`)

A comparação entre `telemetry_v1.c` e `telemetry_v2.c` mostra como cada nível de abstração recupera semelhança estrutural diante de três modificações típicas de evolução de código:
1. **Troca de constantes imediatas:** `sub eax,0x61c88647` $\to$ `sub eax,0x7a143595` e `rol DWORD PTR [rbp-0x14],0x3` $\to$ `rol DWORD PTR [rbp-0x14],0x5`. No modo `literal`, essas duas instruções são penalizadas como `substitution` (`-1`). No modo `operand_types`, ambas normalizam para `SUB REG, IMM` e `ROL MEM, IMM`, passando a `match` (`+2`).
2. **Inserção de instrução e carregamento de variável:** `v2` adiciona `add DWORD PTR [rbp-0x14],0x10203040` e carrega `key` (`mov eax,DWORD PTR [rbp-0x1c]`), que o alinhamento global absorve exatamente como **duas lacunas** (`gaps = 2`) sem perder o sincronismo do epílogo (`mov eax,DWORD PTR [rbp-0x14]`, `pop rbp`, `ret`).
3. **Troca de categoria de operando na máscara final:** `v1` executa `xor DWORD PTR [rbp-0x14],0x55aa55aa` (`XOR MEM, IMM`), enquanto `v2` executa `xor DWORD PTR [rbp-0x14],eax` (`XOR MEM, REG`). Essa diferença permanece como a única substituição no modo `operand_types` (`15/18 = 83,33%` de identidade global em `-O0`), mas desaparece no modo `opcode` (`XOR` = `XOR`, elevando a identidade global para `16/18 = 88,89%` em `-O0` e de `28,57%` $\to$ `57,14%` $\to$ `71,43%` em `-O2`).

---

### 6.2 Limitação observada 1: Inflação de identidade por boilerplate ABI e normalização agressiva no controle não relacionado (`control_unrelated_o0`)

O par de controle `control_unrelated_o0` compara `mix_telemetry` (`telemetry_v1_o0`, 16 instruções de mistura bitwise) com `scale_sensor_reading` (`sensor_scale_control_o0`, 18 instruções de conversão linear de temperatura). Embora as funções **não tenham relação funcional ou algorítmica**, ambas recebem três inteiros de 32 bits (`edi`, `esi`, `edx`) segundo a ABI System V x86-64 e foram compiladas com `-O0`.

#### Evidência coluna a coluna no modo `literal` (Smith–Waterman):
O compilador emite exatamente o mesmo prólogo de 5 instruções nos índices `[0..5)` de ambos os objetos ELF64:

```text
Índice 0: PUSH RBP                      == PUSH RBP                      (match, +2)
Índice 1: MOV RBP, RSP                  == MOV RBP, RSP                  (match, +2)
Índice 2: MOV DWORD PTR [RBP-0X14], EDI == MOV DWORD PTR [RBP-0X14], EDI (match, +2)
Índice 3: MOV DWORD PTR [RBP-0X18], ESI == MOV DWORD PTR [RBP-0X18], ESI (match, +2)
Índice 4: MOV DWORD PTR [RBP-0X1C], EDX == MOV DWORD PTR [RBP-0X1C], EDX (match, +2)
```

- **Resultado no alinhamento local (`literal`):** `score = 10` e **`identity = 100,00%` (`5/5`)**. Se um analista observasse apenas o escore ou a identidade local de `100%`, concluiria erroneamente que as amostras compartilham lógica específica. São as métricas de cobertura (**`coverage_a = 31,25%` e `coverage_b = 27,78%`**) e os intervalos (`A[0,5)` e `B[0,5)`) que revelam tratar-se apenas do prólogo padrão da função.
- **Agravamento nos modos `operand_types` e `opcode`:** em código `-O0`, quase toda operação aritmética é precedida e sucedida por *spills* `MOV REG, MEM` e `MOV MEM, REG` na pilha (`[rbp-0x4]`, `[rbp-0x8]`, `[rbp-0xc]`). Quando a normalização descarta deslocamentos e registradores (`operand_types`) ou todos os operandos (`opcode`), esses `MOV`s coincidem entre si. Como consequência:
  - No **alinhamento local (`smith_waterman`, `opcode`)**, o trecho alinhado salta para `A[0,10)` e `B[0,9)` (`coverage_a = 62,50%`, `coverage_b = 50,00%`) com **identidade de `90,00%` (`9/10` colunas)** e escore `16` — alinhando `SUB` de uma constante de hash (`sub eax,0x61c88647`) contra a subtração de offset de sensor (`sub eax,DWORD PTR [rbp-0x1c]`) apenas porque ambos têm mnemônico `SUB` cercado por `MOV`s!
  - No **alinhamento global (`needleman_wunsch`)**, a identidade entre duas funções sem relação sobe de **`47,37%` (`literal`) para `55,56%` (`operand_types`) e `61,11%` (`opcode`)**.
- **Contraprova em `-O2` (`control_unrelated_o2`):** ao compilar as mesmas duas funções com `-O2`, o compilador remove o frame `rbp` e todos os *spills* `MOV`. A identidade global cai imediatamente para **`20,00%` (`1/5`, escore `-2`)** nos três modos, restando apenas uma instrução comum (`RET` no modo `literal`, ou `LEA` nos modos `operand_types` e `opcode`).

---

### 6.3 Limitação observada 2: Sensibilidade severa à otimização do compilador na mesma fonte C (`same_source_telemetry_v1_o0_vs_o2`)

O par `same_source_telemetry_v1_o0_vs_o2` compara a **mesma função C** (`datasets/src/telemetry_v1.c`) compilada com `-O0` (`16` instruções) e com `-O2` (`5` instruções):

| `telemetry_v1_o0` (`-O0`, 16 instruções) | `telemetry_v1_o2` (`-O2`, 5 instruções) | Transformação aplicada pelo `gcc -O2` |
|---|---|---|
| `push rbp`, `mov rbp,rsp` + 6 `mov` de pilha `[rbp-*]` | *(eliminados)* | Omit frame pointer + alocação direta nos registradores da ABI (`edi`, `esi`, `edx`, `eax`) |
| `xor eax,DWORD PTR [rbp-0x1c]` (`XOR REG, MEM`) | `xor esi,edx` (`XOR REG, REG`) | Mesmo opcode `XOR`, mas operando direito muda de `MEM` para `REG` |
| `sub eax,0x61c88647` + `add DWORD PTR [rbp-0x14],eax` | `lea eax,[rsi+rdi*1-0x61c88647]` (`LEA REG, MEM`) | Instruction combining: soma com `acc` e subtração da constante fundidas em um único `LEA` |
| `rol DWORD PTR [rbp-0x14],0x3` (`ROL MEM, IMM`) | `rol eax,0x3` (`ROL REG, IMM`) | Mesmo opcode `ROL` e imediato `0x3`, mas operando alvo muda de `MEM` para `REG` |
| `xor DWORD PTR [rbp-0x14],0x55aa55aa` (`XOR MEM, IMM`) | `xor eax,0x55aa55aa` (`XOR REG, IMM`) | Mesmo opcode `XOR` e máscara `0x55aa55aa`, mas operando alvo muda de `MEM` para `REG` |
| `pop rbp`, `ret` | `ret` | Apenas `RET` permanece idêntico em `literal` e `operand_types` |

Essa transformação expõe duas limitações fundamentais do alinhamento puramente sintático sobre sequências de instruções:
1. **Colapso do alinhamento global por assimetria de comprimento e troca `MEM -> REG`:** como $n = 16$ e $m = 5$, qualquer alinhamento global em Needleman–Wunsch precisa introduzir pelo menos $16 - 5 = 11$ lacunas (penalidade de $-22$). Além disso, como `-O0` opera diretamente sobre posições de memória `[rbp-0x14]` (`MEM`) e `-O2` opera sobre `eax` (`REG`), nem o modo `literal` nem o modo `operand_types` reconhecem `rol DWORD PTR [rbp-0x14],0x3` e `rol eax,0x3` como equivalentes (`ROL MEM, IMM` $\ne$ `ROL REG, IMM`). O resultado global em `literal` e `operand_types` é **escore `-24` e identidade de apenas `6,25%` (`1/16`, apenas `RET`)**.
2. **Recuperação parcial restrita ao modo `opcode`:** somente ao descartar os operandos (`opcode`) o alinhamento global recupera `4` correspondências (`XOR`, `ROL`, `XOR`, `RET`, subindo a identidade para `25,00%`), e o alinhamento local (`smith_waterman` em `opcode`) isola o núcleo contíguo `ROL` + `XOR` (`A[11,13)` com `B[2,4)`, escore `4`, identidade `100,00%`, cobertura de `12,50%` em `-O0` e `40,00%` em `-O2`).

---

### 6.4 Limitação observada 3: Identidade local de 100% com cobertura mínima (`synthetic_shared_add_low_coverage` e `control_unrelated_o2`)

Nos pares `synthetic_shared_add_low_coverage` (`[PUSH, ADD, RET]` vs `[NOP, ADD, MOV]`) e `control_unrelated_o2` (`telemetry_v1_o2` vs `sensor_scale_control_o2`), o algoritmo de Smith–Waterman retorna **`identity = 100,00%`** com `score = 2` (uma única coluna `match`: `ADD` no par sintético, `RET` ou `LEA` no controle `-O2`). Entretanto, as coberturas são de apenas **`1/3 = 33,33%`** e **`1/5 = 20,00%`**, respectivamente. Isso comprova empiricamente a exigência do projeto (`ThreatAlign-Proposta.md` §5 e `ThreatAlign-Plano.md` §3/§4): **a identidade de um alinhamento local nunca deve ser reportada ou interpretada separadamente das coberturas `coverage_a` e `coverage_b` e dos intervalos consumidos**.
