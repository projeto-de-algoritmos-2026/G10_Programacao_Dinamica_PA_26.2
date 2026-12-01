# ThreatAlign — Dataset e Experimentos de Utilidade (TA-10)

Este diretório contém o corpus versionado de fontes C benignas próprias, o script portátil de compilação e desmontagem (`datasets/generate_listings.sh`), as listagens geradas por `gcc` + `objdump` em ambiente Linux x86-64, as fixtures em formato texto (`.txt`) e JSON (`.json`), o manifesto pré-registrado de origens, recortes, hashes LF/CRLF e pares (`datasets/manifest.json`), o executor reproduzível (`datasets/run_experiments.py`) e os resultados brutos e tabulares (`datasets/results/`), conforme o protocolo da seção 4 do [Plano de Execução](../ThreatAlign-Plano.md#4-validação-e-reprodução).

---

## 1. Estrutura do diretório

```text
datasets/
├── __init__.py
├── README.md                                 # Protocolo, manifesto, tabelas e análise de limitações
├── generate_listings.sh                      # Script POSIX sh executado no container Linux (gcc -c + objdump)
├── manifest.json                             # Fonte de verdade pré-registrada (origens, regiões, hashes LF/CRLF e pares)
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
| **SO hospedeiro** | Windows 11 Pro x86-64 (`10.0.26300` / `Windows-11-10.0.26300-SP0`) |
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

### 3.1 Reproduzir e verificar offline as 48 comparações (requer apenas Python 3.11+, sem Docker)

Na raiz do repositório (compatível com PowerShell, `cmd` e `bash`/`sh`):

```sh
# Reexecuta os 8 pares nos 2 algoritmos e 3 modos e atualiza datasets/results/
python -m datasets.run_experiments

# Verificação offline (--check): exige manifesto existente, valida hashes SHA-256 (LF e CRLF)
# das fontes C, listagens e fixtures, cabeçalhos ELF64, seções (.text), símbolos e fatias [início..fim),
# equivalência estrita entre texto e JSON e reprodução exata de datasets/results/
python -m datasets.run_experiments --check

# Reconstrói datasets/fixtures/*.{txt,json} a partir de datasets/listings/, preservando
# os hashes de proveniência do manifesto e recusando fontes C ou listagens alteradas
python -m datasets.run_experiments --rebuild-fixtures
```

### 3.2 Revalidar objetos `.o` e regerar listagens `objdump` via Docker Linux x86-64

O comando abaixo invoca explicitamente o script [`datasets/generate_listings.sh`](generate_listings.sh) dentro do container Linux e funciona sem alterações tanto em **PowerShell** quanto em **shells POSIX (`sh`/`bash`)**:

```sh
# Executa gcc -c e objdump dentro do container Linux e imprime o SHA-256 de cada objeto .o
docker run --rm -v .:/work -w /work postgres:17-alpine sh datasets/generate_listings.sh

# Ou via runner Python: recompila no container e verifica elf_object_sha256 (.o) e listing_sha256 contra o manifesto
python -m datasets.run_experiments --verify-docker

# Caso as fontes C sejam intencionalmente editadas: recompila no container e atualiza proveniência + fixtures
python -m datasets.run_experiments --compile-in-docker
```

> **Diferença entre `--check` e `--verify-docker`:** `--check` opera 100% offline sem Docker — valida que o manifesto existe, que as fontes C (`c_source_sha256`), listagens (`listing_sha256`) e fixtures (`.txt`/`.json`) batem com o manifesto, que cada listagem contém o cabeçalho `file format elf64-x86-64`, a seção `.text`, o símbolo e a fatia `[início..fim)` declarados, que `elf_object_sha256` tem formato SHA-256 válido e que as 48 chamadas a `compare_sequences` reproduzem `datasets/results/`. Já `--verify-docker` recompila as fontes C no container Linux para revalidar `elf_object_sha256` diretamente sobre os bytes dos objetos `.o` transitórios.

---

## 4. Manifesto de fontes, fixtures, regiões e hashes SHA-256 (LF e CRLF)

### Convenção de hashes SHA-256 para artefatos de texto (`LF` vs `CRLF`)

Em ambientes Windows com `git config core.autocrlf=true`, o Git converte quebras de linha `LF` (`\n`) para `CRLF` (`\r\n`) na working tree durante o checkout. Para garantir auditoria transparente em qualquer sistema operacional:
- **`sha256` (LF canônico):** calculado sobre os bytes UTF-8 com quebras `LF` (`\n`).
- **`sha256_crlf` (working tree Windows CRLF):** calculado sobre os bytes UTF-8 com quebras `CRLF` (`\r\n`), correspondente ao valor retornado por `Get-FileHash -Algorithm SHA256` ou `sha256sum` diretamente sobre um checkout Windows com `core.autocrlf=true`.
- **`canonical_originals_sha256` (`inputs.*.sha256`):** calculado por `backend.analysis.importer.compute_originals_sha256` sobre o array JSON compacto UTF-8 das instruções (`json.dumps(originals, ensure_ascii=False, separators=(",", ":"))`), invariante a `LF`/`CRLF`.
- O verificador `python -m datasets.run_experiments --check` valida simultaneamente `sha256` (LF), `sha256_crlf` (CRLF) e que os bytes brutos em disco correspondem a um dos dois (rejeitando quebras mistas).

### 4.1 Fontes C benignas (`datasets/src/`)

| Fonte C | Símbolo | Descrição | SHA-256 (`LF` canônico) | SHA-256 (`CRLF` Windows) |
|---|---|---|---|---|
| `datasets/src/telemetry_v1.c` | `mix_telemetry` | Mistura de telemetria 32 bits v1: `(sample ^ key) + 0x9e3779b9u`, soma em `acc`, rotação `rol 3` e XOR com `0x55aa55aau`. | `5356f9fec68d62ea488caa4e5a4126f700792d9d885aed8467799b4a01560c6c` | `addafb32d7ed1469be7e94e4133f9e422b41cf040d6c01322d10ffe357a25ab1` |
| `datasets/src/telemetry_v2.c` | `mix_telemetry` | Versão v2 aparentada à v1: constante `0x85ebca6bu`, rotação `rol 5`, incremento `+ 0x10203040u` e máscara final `acc ^= key`. | `f678bd04fe59d00e64731f7157bb0ab097664710f677db3ecf8e08dc5dba6a75` | `205de6c5bd05b074cb99972e805262f43c920ab5bbddb77da38318c30e6a2016` |
| `datasets/src/sensor_scale_control.c` | `scale_sensor_reading` | Controle não relacionado: conversão afim de leitura de sensor `(raw_mv - offset_mv) * gain`, shift `>> 4` e soma `+ 27315u`. | `65e1f108bd3000bf4c33e962aa7c9149d6f926314a069a2b10ff521d0dcf50ea` | `14b76b75ab9705329552cc087a7ff5d9072d93b5b4cf78b6c849544976bb3203` |

### 4.2 Objetos ELF64, listagens `objdump` e fixtures (`datasets/fixtures/`)

Regra de recorte pré-registrada: seção `.text`, símbolo completo da função compilada, removendo apenas o cabeçalho do `objdump` e o prefixo hexadecimal de endereço (`^\s*[0-9a-fA-F]+:\s+`), conforme [docs/contratos.md](../docs/contratos.md#instruções-posições-e-tokens).

| Fixture ID | Origem / Flag | Região e fatia | Tam. (`n`) | SHA-256 objeto `.o` (ELF64) | SHA-256 listagem `.objdump.txt` (`LF` / `CRLF`) | SHA-256 canônico (`inputs.*.sha256`) | SHA-256 `.txt` e `.json` (`LF` / `CRLF`) |
|---|---|---|---:|---|---|---|---|
| `telemetry_v1_o0` | `telemetry_v1.c` (`-O0`) | `.text` `<mix_telemetry>` `0x00..0x30` `[0..16)` | 16 | `c3df63a295173d15...` | LF: `686394f28385b784...`<br>CRLF: `5ca6ad8114021076...` | `4836d5a7fb263c91...` | `.txt` LF: `2ded705eb6fed8dd...` / CRLF: `71859df9696b5aea...`<br>`.json` LF: `2d7de3f5e456411d...` / CRLF: `52f041f68046e100...` |
| `telemetry_v1_o2` | `telemetry_v1.c` (`-O2`) | `.text` `<mix_telemetry>` `0x00..0x11` `[0..5)` | 5 | `55ce90829994d41f...` | LF: `817cc74763b6d8c7...`<br>CRLF: `2f3904449eeacab5...` | `aec24aabe70e4913...` | `.txt` LF: `d2007ad4e187b08c...` / CRLF: `8de8ea81fb88f123...`<br>`.json` LF: `36bcf0da9773a647...` / CRLF: `01fb872d2fb8a8a5...` |
| `telemetry_v2_o0` | `telemetry_v2.c` (`-O0`) | `.text` `<mix_telemetry>` `0x00..0x36` `[0..18)` | 18 | `56e70bbc1894fd19...` | LF: `e362e5f8d5879eee...`<br>CRLF: `109515b01b3059d5...` | `6bd06d489cdc6017...` | `.txt` LF: `8dbbf29433f808a9...` / CRLF: `09bb532dc2ac2c85...`<br>`.json` LF: `487e9f439809b151...` / CRLF: `7582f459e62fdc2e...` |
| `telemetry_v2_o2` | `telemetry_v2.c` (`-O2`) | `.text` `<mix_telemetry>` `0x00..0x16` `[0..7)` | 7 | `d988c400dfed0c80...` | LF: `28f28be2228fe596...`<br>CRLF: `cae2debe7e1198ba...` | `232a6a3b00c19faa...` | `.txt` LF: `9240224aa1e958c1...` / CRLF: `cf4594e144d119ac...`<br>`.json` LF: `efaa2fd0da863b17...` / CRLF: `e2b3f58a2e818188...` |
| `sensor_scale_control_o0` | `sensor_scale_control.c` (`-O0`) | `.text` `<scale_sensor_reading>` `0x00..0x32` `[0..18)` | 18 | `9035d37dba9b9663...` | LF: `5bce9bb5ccbfcbcc...`<br>CRLF: `a84d8136fe3f68eb...` | `9dee007b278f3436...` | `.txt` LF: `71330957618f22a5...` / CRLF: `b4932ba47d051d05...`<br>`.json` LF: `95eb5c7965d64a3e...` / CRLF: `980763a05854b504...` |
| `sensor_scale_control_o2` | `sensor_scale_control.c` (`-O2`) | `.text` `<scale_sensor_reading>` `0x00..0x0e` `[0..5)` | 5 | `b23a37e18a986118...` | LF: `33bd010c2ed1652c...`<br>CRLF: `64a1b61162f91bc8...` | `6b545225ea660a33...` | `.txt` LF: `db5cee5a618ac237...` / CRLF: `e754d07287f17ae4...`<br>`.json` LF: `47bef0d458101607...` / CRLF: `6fbb37c9792e44c2...` |
| `synthetic_prologue_base` | Sintética (Proposta §3.3 / TA-01) | Recorte integral `[0..6)` | 6 | N/A | N/A | `073309205441895c...` | `.txt` LF: `447f7a33621bb97e...` / CRLF: `08b1a62ff0d2ae18...`<br>`.json` LF: `93a7616ef86b5b0a...` / CRLF: `f92acf4152ef95c1...` |
| `synthetic_prologue_nop` | Sintética (Proposta §3.3 / TA-01) | Recorte integral `[0..7)` | 7 | N/A | N/A | `790237ccd4df1843...` | `.txt` LF: `5ccd0635e295be59...` / CRLF: `b40f11096a5d85e7...`<br>`.json` LF: `a4fe7d0f06681df4...` / CRLF: `4fb75f5118176e3c...` |
| `synthetic_flank_a` | Sintética (Plano §4 / RF-04) | Recorte integral `[0..3)` (`PUSH, ADD, RET`) | 3 | N/A | N/A | `d03a92581e02f4d2...` | `.txt` LF: `4933600b6ed41a2c...` / CRLF: `7e6e678d50e8a6cb...`<br>`.json` LF: `ab609dc14a7720b6...` / CRLF: `82740ffd2b73e3d1...` |
| `synthetic_flank_b` | Sintética (Plano §4 / RF-04) | Recorte integral `[0..3)` (`NOP, ADD, MOV`) | 3 | N/A | N/A | `79414bd9b9c92f37...` | `.txt` LF: `419d75d2dbc824e5...` / CRLF: `8147e6be63ea035a...`<br>`.json` LF: `9eb95cd433b2d320...` / CRLF: `eb0e85a7aa376a6c...` |

*(Todos os hashes completos de 64 caracteres hexadecimais, tanto `sha256` LF quanto `sha256_crlf` CRLF, estão versionados em [`datasets/manifest.json`](manifest.json) e são verificados automaticamente por `python -m datasets.run_experiments --check`.)*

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
1. **Troca de constantes imediatas:** `sub eax,0x61c88647` (`A[7]`) $\to$ `sub eax,0x7a143595` (`B[7]`) e `rol DWORD PTR [rbp-0x14],0x3` (`A[11]`) $\to$ `rol DWORD PTR [rbp-0x14],0x5` (`B[11]`). No modo `literal`, essas instruções têm tokens distintos.
2. **Realinhamento das duas lacunas globais entre `literal` e `operand_types`/`opcode`:**
   - No modo **`literal`** (`score = 19`, `13` matches, `3` substituições, `2` lacunas), como `ROL DWORD PTR [RBP-0X14], 0X3` (`A[11]`) difere de `ROL DWORD PTR [RBP-0X14], 0X5` (`B[11]`), qualquer distribuição de 2 lacunas e 2 substituições entre `A[11..13)` e `B[11..15)` produz o mesmo subescore (`2 * (-2) + 2 * (-1) = -6`). Pela regra determinística de desempate do traceback (`diagonal -> cima -> esquerda` partindo de `(16, 18)` até `(0, 0)`), o algoritmo prioriza passos diagonais nas colunas mais próximas do fim (`A[12] <=> B[14]` e `A[11] <=> B[13]`) e posiciona as **duas lacunas em `B[11]` (`rol DWORD PTR [rbp-0x14],0x5`) e `B[12]` (`add DWORD PTR [rbp-0x14],0x10203040`)**, alinhando `A[11]` (`rol ... 0x3`) e `A[12]` (`xor ... 0x55aa55aa`) como substituições contra `B[13]` (`mov eax,DWORD PTR [rbp-0x1c]`) e `B[14]` (`xor DWORD PTR [rbp-0x14],eax`).
   - Ao passar para **`operand_types`** (`score = 25`), `A[7] <=> B[7]` (`SUB REG, IMM`) e `A[11] <=> B[11]` (`ROL MEM, IMM`) tornam-se correspondências exatas (`+2`). Isso ancora a coluna 11 como `match` (`A[11] <=> B[11]`) e desloca as **duas lacunas exatamente para as duas instruções inseridas em `v2`**: `B[12]` (`add DWORD PTR [rbp-0x14],0x10203040`) e `B[13]` (`mov eax,DWORD PTR [rbp-0x1c]`).
3. **Troca de categoria de operando na máscara final:** `v1` executa `xor DWORD PTR [rbp-0x14],0x55aa55aa` (`A[12]`, `XOR MEM, IMM`), enquanto `v2` executa `xor DWORD PTR [rbp-0x14],eax` (`B[14]`, `XOR MEM, REG`). Essa diferença permanece como a única substituição no modo `operand_types` (`15/18 = 83,33%` de identidade global em `-O0`), mas torna-se `match` no modo `opcode` (`XOR` = `XOR`, elevando a identidade global para `16/18 = 88,89%` em `-O0` e de `28,57%` $\to$ `57,14%` $\to$ `71,43%` em `-O2`).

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
- **Contraprova em `-O2` (`control_unrelated_o2`):** ao compilar as mesmas duas funções com `-O2` (`5` instruções de cada lado), o compilador remove o frame `rbp` e todos os *spills* `MOV`. No **alinhamento global (`needleman_wunsch`)**, a identidade cai imediatamente para **`20,00%` (`1/5`, escore `-2`, `0` lacunas e `4` substituições) nos três modos**, sendo **`A[4] <=> B[4]` (`RET` = `RET`) o único `match` global nos três modos** (alinhar `A[1]` `LEA` com `B[3]` `LEA` globalmente exigiria introduzir duas lacunas em lados opostos com custo `-4`, pior que duas substituições com custo `-2`). Já no **alinhamento local (`smith_waterman`)**, o escore é `2` com `100,00%` de identidade (`1/1`) e `20,00%` de cobertura nos três modos: em `literal` o único `match` é `A[4] <=> B[4]` (`RET`), enquanto em `operand_types` (`LEA REG, MEM`) e `opcode` (`LEA`) há empate de escore máximo `2` entre `A[1] <=> B[3]` (`LEA`, célula `H[2,4] = 2`) e `A[4] <=> B[4]` (`RET`, célula `H[5,5] = 2`), e a escolha da primeira máxima em ordem de linhas seleciona `A[1] <=> B[3]` (`LEA`).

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

Nos pares `synthetic_shared_add_low_coverage` (`[PUSH, ADD, RET]` vs `[NOP, ADD, MOV]`) e `control_unrelated_o2` (`telemetry_v1_o2` vs `sensor_scale_control_o2`), o algoritmo de Smith–Waterman retorna **`identity = 100,00%`** com `score = 2` (uma única coluna `match`: `ADD` no par sintético; `RET` no modo `literal` ou `LEA` nos modos `operand_types` e `opcode` no controle `-O2`). Entretanto, as coberturas são de apenas **`1/3 = 33,33%`** e **`1/5 = 20,00%`**, respectivamente. Isso comprova empiricamente a exigência do projeto (`ThreatAlign-Proposta.md` §5 e `ThreatAlign-Plano.md` §3/§4): **a identidade de um alinhamento local nunca deve ser reportada ou interpretada separadamente das coberturas `coverage_a` e `coverage_b` e dos intervalos consumidos**.
