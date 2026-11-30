# ThreatAlign — registro da prova de conceito ELF x86-64 (TA-07)

**TA-07 · Prova de conceito condicional (P0).** Este documento registra a investigação do ambiente local, os comandos executados, as duas amostras ELF x86-64 benignas compiladas a partir de fontes C próprias, a comparação instrução a instrução com `GNU objdump`, os testes de isolamento, cotas, decodificação incompleta, encerramento/limpeza e o parecer explícito sobre a integração na aplicação P0 ([plano de execução](../ThreatAlign-Plano.md#5-prova-de-conceito-elf-e-segurança-local), [arquitetura](arquitetura.md#cotas-e-processo-elf), [contratos](contratos.md#exemplos-e-extensão-elf) e [requisitos](requisitos.md)).

---

## 1. Parecer executivo e decisão

- **Decisão da TA-07:** **ADIAR a integração da inspeção e comparação ELF na aplicação web (`TA-09`) para o pós-P0 (P1)**, mantendo o MVP P0 e o roteiro de demonstração no fluxo textual e JSON validado.
- **Evidências preservadas:** Todas as fontes C benignas, amostras ELF64 x86-64 conservadas como dados inertes (`modo 0644`, extensão `.elf.bin`), worker isolado (`LIEF` + `Capstone` com `rlimits` POSIX e usuário não privilegiado), arnês de verificação com `objdump` e resultados brutos medidos permanecem versionados em [`experiments/elf-poc/`](../experiments/elf-poc/) e [`experiments/elf-poc/results.json`](../experiments/elf-poc/results.json).

### Motivos comprováveis para o adiamento da TA-09 no P0

1. **Divergência entre o ambiente de referência da aplicação P0 (Windows 11 nativo) e o isolamento POSIX exigido no Critério 3:**
   - O ambiente de referência do projeto e da gravação (`Windows 11 Pro x86-64`, `CPython 3.12.10` em `.venv`, executado via `python -m backend.api.main`) não possui toolchain ELF nativa (`gcc`, `clang`, `objdump`, `readelf` ausentes no host), não possui `lief` ou `capstone` instalados no ambiente virtual do host nem em cache local de wheels, e não dispõe de distribuição Linux de uso geral no WSL2 (`wsl -l -v` lista exclusivamente a VM appliance `docker-desktop`, que encontrava-se parada no início da janela e precisou ser recuperada externamente).
   - No runtime CPython nativo do Windows, o módulo POSIX `resource` (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE`, `RLIMIT_NOFILE`), o rebaixamento de privilégios por UID/GID (`uid=65534` / `nobody`) e o isolamento de rede por namespace (`--network=none` / `unshare -n`) não existem.
   - A alternativa de o servidor FastAPI no Windows disparar um container `docker run --rm --network=none` a cada requisição HTTP acoplaria o funcionamento da aplicação local à disponibilidade do daemon do Docker Desktop e introduziria latência medida de **`1,68 s a 2,24 s` por invocação** quando há bind-mount via Plan9/9P do host Windows, consumindo sozinha o orçamento de referência de `2 s` do projeto antes mesmo da programação dinâmica.
2. **Dominância do boilerplate do CRT (`76,62%` de `.text`) e divergência sintática `objdump` vs. `Capstone` sem recorte por função (Critérios 1 e 2 / `TA-15`):**
   - No P0, o Critério 1 define seleção por seção executável inteira (`.text`), reservando fronteiras de função (`.symtab`) para o P1 (`TA-15`).
   - Em binários ELF64 x86-64 compilados com `gcc -O0` padrão (vinculados ao CRT da glibc, sem `-nostdlib`), a medição diagnóstica (`std_crt_diagnostic` em [`results.json`](../experiments/elf-poc/results.json)) demonstrou que **`59` das `77` instruções da seção `.text` (`76,62%`, `233` de `278` bytes)** pertencem ao código fixo de inicialização do CRT (`_start`, `deregister_tm_clones`, `register_tm_clones`, `__do_global_dtors_aux` e `frame_dummy`), restando apenas `18` instruções (`23,38%`, `45` bytes) das funções do programa. Comparar a seção `.text` inteira de dois programas C distintos sem recorte por função (`TA-15`) ou sem compilação freestanding (`-nostdlib`) infla artificialmente a identidade global pelo alinhamento do boilerplate do compilador.
   - Adicionalmente, em binários padrão com CRT e desvios relativos, o `GNU objdump -d -M intel` emite prefixo de segmento antes do mnemônico em NOPs multi-byte (`cs nop WORD PTR [rax+rax*1+0x0]` no endereço `0x1062`, enquanto o Capstone formata `nop word ptr cs:[rax + rax]`) e imprime alvos hexadecimais de salto/chamada sem prefixo `0x` (`jle 113e <f+0x15>`, enquanto o Capstone formata `jle 0x113e`). Na gramática textual estrita da TA-01/TA-04 (`ALLOWED_PREFIXES = {LOCK, REP, REPE, REPZ, REPNE, REPNZ}` e `_IMM_RE` exigindo `0x` para hexadecimais), a saída do Capstone é aceita integralmente nos três modos de normalização (`77/77` instruções válidas em `operand_types`), mas a colagem direta da listagem bruta do `objdump` falha no importador/normalizador sem pré-processamento.

---

## 2. Investigação do ambiente local, WSL2 e Docker

A sondagem inicial da sessão verificou o host Windows 11, o subsistema WSL2 e o motor Docker Desktop recuperado durante a janela da TA-07:

| Camada | Ambiente / Ferramenta | Estado observado |
|---|---|---|
| **Host (referência P0)** | Windows 11 Pro x86-64 · Ryzen 5 3550H · 21,9 GiB RAM | Ativo. Executa FastAPI e a suíte de 63 testes Pytest em `.venv` (`CPython 3.12.10`). |
| **Toolchain ELF no host** | `where.exe gcc clang objdump llvm-objdump ld.lld zig` | Ausente no Windows nativo (nenhum compilador C/ELF ou `objdump` instalado no PATH ou no Visual Studio). |
| **Bibliotecas ELF no host** | `python -c "import lief, capstone, elftools"` | Ausentes no CPython 3.12.10 global e no `.venv`; cache local do `pip` sem wheels para `lief` ou `capstone`. |
| **WSL2** | `wsl -l -v` | Apenas a distribuição interna `docker-desktop` (WSL2, kernel `6.6.87.2-microsoft-standard-WSL2`). Nenhuma distro Linux de usuário (Ubuntu/Debian) instalada. |
| **Docker Engine** | Docker Desktop `4.99.0` · Engine `29.9.3` (`linux/amd64`) | Recuperado e operacional durante a janela. Imagens locais em cache incluem base `Debian GNU/Linux 13 (trixie)` com `Python 3.12.16`. |
| **Container da PoC (`threatalign-elf-poc:ta07`)** | `Linux-6.6.87.2-microsoft-standard-WSL2-x86_64-with-glibc2.41` | Construído sem tocar no host a partir da imagem Debian 13 em cache local, com `Python 3.12.16`, `gcc (Debian 14.2.0-19) 14.2.0`, `GNU objdump (GNU Binutils for Debian) 2.44`, `lief 0.17.6-08dc3b7f` e `capstone 5.0.9` (núcleo C `5.0.7`). Executado com `--network=none`. |

### Comandos para reproduzir a PoC

No diretório raiz do repositório, com o Docker Engine ativo (`linux/amd64`):

```powershell
# 1. Construir a imagem local da PoC (usa python:3.12-slim-bookworm por padrão
#    ou uma base Debian 13 local via --build-arg BASE_IMAGE=...)
docker build -t threatalign-elf-poc:ta07 experiments/elf-poc

# 2. Executar o arnês completo da PoC sem acesso à rede (--network=none)
docker run --rm --network=none -v "${PWD}:/workspace" threatalign-elf-poc:ta07 experiments/elf-poc/run_poc.py
```

A execução recompila as duas amostras ELF a partir das fontes C, aplica permissão inerte `0644`, executa a comparação com `objdump`, roda o worker isolado nos casos positivos e nos 16 cenários negativos/cotas/isolamento e grava o relatório estruturado em [`experiments/elf-poc/results.json`](../experiments/elf-poc/results.json).

---

## 3. Amostras C benignas controladas e conservação como dados inertes

Para medir a extração da seção `.text` de forma determinística e sem interferência do código de inicialização do CRT, foram escritas duas fontes C próprias, benignas, puramente aritméticas e sem chamadas externas, syscalls, alocação dinâmica ou acesso a arquivos/rede:

- [`experiments/elf-poc/src/linear_fold_v1.c`](../experiments/elf-poc/src/linear_fold_v1.c): recebe três inteiros (`seed`, `step`, `scale`), calcula `acc = seed + 7`, `delta = step * scale`, acumula `acc ^= delta` e `acc += (step - 3)` e retorna `acc`.
- [`experiments/elf-poc/src/linear_fold_v2.c`](../experiments/elf-poc/src/linear_fold_v2.c): variante estruturalmente aparentada de `linear_fold_v1`, alterando a constante inicial (`seed + 11`) e inserindo uma subtração intermediária `acc -= (scale + 5)` antes de `acc += step`.

### Comandos de compilação e metadados das amostras inertes

As duas amostras foram compiladas dentro do ambiente Linux x86-64 com flags determinísticas (`-O0 -fno-pic -fno-pie -no-pie -nostdlib -fno-asynchronous-unwind-tables -fno-ident -fcf-protection=none -Wl,--build-id=none`) e imediatamente convertidas em dados inertes (`chmod 0644`, sem bit de execução e com sufixo `.elf.bin`):

```sh
gcc -O0 -fno-pic -fno-pie -no-pie -nostdlib -fno-asynchronous-unwind-tables -fno-ident -fcf-protection=none -Wl,--build-id=none -Wl,-e,linear_fold_v1 -o samples/linear_fold_v1.elf.bin src/linear_fold_v1.c
chmod 0644 samples/linear_fold_v1.elf.bin

gcc -O0 -fno-pic -fno-pie -no-pie -nostdlib -fno-asynchronous-unwind-tables -fno-ident -fcf-protection=none -Wl,--build-id=none -Wl,-e,linear_fold_v2 -o samples/linear_fold_v2.elf.bin src/linear_fold_v2.c
chmod 0644 samples/linear_fold_v2.elf.bin
```

| Propriedade | `linear_fold_v1.elf.bin` | `linear_fold_v2.elf.bin` |
|---|---|---|
| **Fonte C** | `experiments/elf-poc/src/linear_fold_v1.c` | `experiments/elf-poc/src/linear_fold_v2.c` |
| **SHA-256 da fonte C** | `fd2bdd21e5773bdcdb1dac1a06b0b87c6f227e704aba3cfb76293e6c422bfcc8` | `a40cc6979cc9d528c85eae4d31c12c2c9da1b2daa27af2407cc8bb648e35463f` |
| **Arquivo ELF inerte** | `experiments/elf-poc/samples/linear_fold_v1.elf.bin` | `experiments/elf-poc/samples/linear_fold_v2.elf.bin` |
| **SHA-256 do arquivo ELF** | `6709a823f983841507a17b23b8885593fca5659842e3fdbabffbf0a545c710e2` | `ceffa209a2614d5e0f4ab29fa367d10fec8c4d43d695418b28cd51aa4cb0ffc8` |
| **Tamanho do arquivo** | `4.712` bytes | `4.720` bytes |
| **Modo de permissão / bit executável** | `0o644` (`is_executable_bit_set = false`) | `0o644` (`is_executable_bit_set = false`) |
| **Formato e arquitetura validados** | `ELF64` LSB (`x86-64`, `EM_X86_64`) | `ELF64` LSB (`x86-64`, `EM_X86_64`) |
| **Seção selecionada e índice** | `.text` (índice `1`, flag `SHF_EXECINSTR`) | `.text` (índice `1`, flag `SHF_EXECINSTR`) |
| **Offset no arquivo e faixa VA** | offset `4096` (`0x1000`) · VA `0x401000..0x401034` | offset `4096` (`0x1000`) · VA `0x401000..0x40103a` |
| **SHA-256 dos bytes da seção `.text`** | `8c77e5dcbcc4736965e09b543179087a5a3ddd6451b5b0f1678b3d43e8403559` | `6fe31e5e8011487b03ce7b33cd17bc9f45d5f11f47de741a410a7a80d2341c86` |
| **SHA-256 canônico (`originals_sha256`)** | `86b82474d6d6b3e7f7d7ea99c018fa2eedb779f7ea7386297aa99102d02a24a4` | `e8d5390a3e6269ec09b2d0db2a7db1624f925fe8f77abc40ca29f15688abbc0d` |
| **Contagem de bytes e instruções** | `52` bytes · `19` instruções (`100%` consumidos) | `58` bytes · `21` instruções (`100%` consumidos) |

---

## 4. Comparação com `objdump` e paridade com o normalizador

As duas amostras foram inspecionadas com `objdump -d -M intel --section=.text` e comparadas à saída do worker isolado (`LIEF` + `Capstone`). Em ambas as amostras houve **100% de coincidência** na contagem de instruções (`19/19` e `21/21`), na contagem de bytes (`52/52` e `58/58`), em todos os endereços virtuais, nos tamanhos individuais de cada instrução e nos bytes hexadecimais, sem nenhuma divergência de mnemônico.

As diferenças entre a grafia textual do `objdump` e a do `Capstone` nas duas amostras restringiram-se a espaçamento, caixa de `DWORD PTR` versus `dword ptr` e formatação de pequenos imediatos (`0x7`/`0x3`/`0x5` no `objdump` contra `7`/`3`/`5` no `Capstone`, e `-0x4`/`-0x8` contra `- 4`/`- 8`). Quando importadas por `import_sequence` (`backend/analysis/importer.py`) e normalizadas por `normalize_sequence` (`backend/analysis/normalizer.py`), as instruções extraídas produziram exatamente o mesmo digest `originals_sha256` em `text` e `json` e os mesmos tokens nos modos `literal`, `operand_types` e `opcode`.

### 4.1. Seção `.text` de `linear_fold_v1.elf.bin` (`19` instruções, `52` bytes)

| Índice | Endereço | Tam. (B) | Bytes (hex) | `objdump -d -M intel` | Worker (`LIEF` + `Capstone`) | Token `operand_types` |
|---:|---|---:|---|---|---|---|
| 0 | `0x401000` | 1 | `55` | `push   rbp` | `push rbp` | `PUSH REG` |
| 1 | `0x401001` | 3 | `4889e5` | `mov    rbp,rsp` | `mov rbp, rsp` | `MOV REG, REG` |
| 2 | `0x401004` | 3 | `897dec` | `mov    DWORD PTR [rbp-0x14],edi` | `mov dword ptr [rbp - 0x14], edi` | `MOV MEM, REG` |
| 3 | `0x401007` | 3 | `8975e8` | `mov    DWORD PTR [rbp-0x18],esi` | `mov dword ptr [rbp - 0x18], esi` | `MOV MEM, REG` |
| 4 | `0x40100a` | 3 | `8955e4` | `mov    DWORD PTR [rbp-0x1c],edx` | `mov dword ptr [rbp - 0x1c], edx` | `MOV MEM, REG` |
| 5 | `0x40100d` | 3 | `8b45ec` | `mov    eax,DWORD PTR [rbp-0x14]` | `mov eax, dword ptr [rbp - 0x14]` | `MOV REG, MEM` |
| 6 | `0x401010` | 3 | `83c007` | `add    eax,0x7` | `add eax, 7` | `ADD REG, IMM` |
| 7 | `0x401013` | 3 | `8945fc` | `mov    DWORD PTR [rbp-0x4],eax` | `mov dword ptr [rbp - 4], eax` | `MOV MEM, REG` |
| 8 | `0x401016` | 3 | `8b45e8` | `mov    eax,DWORD PTR [rbp-0x18]` | `mov eax, dword ptr [rbp - 0x18]` | `MOV REG, MEM` |
| 9 | `0x401019` | 4 | `0faf45e4` | `imul   eax,DWORD PTR [rbp-0x1c]` | `imul eax, dword ptr [rbp - 0x1c]` | `IMUL REG, MEM` |
| 10 | `0x40101d` | 3 | `8945f8` | `mov    DWORD PTR [rbp-0x8],eax` | `mov dword ptr [rbp - 8], eax` | `MOV MEM, REG` |
| 11 | `0x401020` | 3 | `8b45f8` | `mov    eax,DWORD PTR [rbp-0x8]` | `mov eax, dword ptr [rbp - 8]` | `MOV REG, MEM` |
| 12 | `0x401023` | 3 | `3145fc` | `xor    DWORD PTR [rbp-0x4],eax` | `xor dword ptr [rbp - 4], eax` | `XOR MEM, REG` |
| 13 | `0x401026` | 3 | `8b45e8` | `mov    eax,DWORD PTR [rbp-0x18]` | `mov eax, dword ptr [rbp - 0x18]` | `MOV REG, MEM` |
| 14 | `0x401029` | 3 | `83e803` | `sub    eax,0x3` | `sub eax, 3` | `SUB REG, IMM` |
| 15 | `0x40102c` | 3 | `0145fc` | `add    DWORD PTR [rbp-0x4],eax` | `add dword ptr [rbp - 4], eax` | `ADD MEM, REG` |
| 16 | `0x40102f` | 3 | `8b45fc` | `mov    eax,DWORD PTR [rbp-0x4]` | `mov eax, dword ptr [rbp - 4]` | `MOV REG, MEM` |
| 17 | `0x401032` | 1 | `5d` | `pop    rbp` | `pop rbp` | `POP REG` |
| 18 | `0x401033` | 1 | `c3` | `ret` | `ret` | `RET` |

### 4.2. Seção `.text` de `linear_fold_v2.elf.bin` (`21` instruções, `58` bytes)

| Índice | Endereço | Tam. (B) | Bytes (hex) | `objdump -d -M intel` | Worker (`LIEF` + `Capstone`) | Token `operand_types` |
|---:|---|---:|---|---|---|---|
| 0 | `0x401000` | 1 | `55` | `push   rbp` | `push rbp` | `PUSH REG` |
| 1 | `0x401001` | 3 | `4889e5` | `mov    rbp,rsp` | `mov rbp, rsp` | `MOV REG, REG` |
| 2 | `0x401004` | 3 | `897dec` | `mov    DWORD PTR [rbp-0x14],edi` | `mov dword ptr [rbp - 0x14], edi` | `MOV MEM, REG` |
| 3 | `0x401007` | 3 | `8975e8` | `mov    DWORD PTR [rbp-0x18],esi` | `mov dword ptr [rbp - 0x18], esi` | `MOV MEM, REG` |
| 4 | `0x40100a` | 3 | `8955e4` | `mov    DWORD PTR [rbp-0x1c],edx` | `mov dword ptr [rbp - 0x1c], edx` | `MOV MEM, REG` |
| 5 | `0x40100d` | 3 | `8b45ec` | `mov    eax,DWORD PTR [rbp-0x14]` | `mov eax, dword ptr [rbp - 0x14]` | `MOV REG, MEM` |
| 6 | `0x401010` | 3 | `83c00b` | `add    eax,0xb` | `add eax, 0xb` | `ADD REG, IMM` |
| 7 | `0x401013` | 3 | `8945fc` | `mov    DWORD PTR [rbp-0x4],eax` | `mov dword ptr [rbp - 4], eax` | `MOV MEM, REG` |
| 8 | `0x401016` | 3 | `8b45e8` | `mov    eax,DWORD PTR [rbp-0x18]` | `mov eax, dword ptr [rbp - 0x18]` | `MOV REG, MEM` |
| 9 | `0x401019` | 4 | `0faf45e4` | `imul   eax,DWORD PTR [rbp-0x1c]` | `imul eax, dword ptr [rbp - 0x1c]` | `IMUL REG, MEM` |
| 10 | `0x40101d` | 3 | `8945f8` | `mov    DWORD PTR [rbp-0x8],eax` | `mov dword ptr [rbp - 8], eax` | `MOV MEM, REG` |
| 11 | `0x401020` | 3 | `8b45f8` | `mov    eax,DWORD PTR [rbp-0x8]` | `mov eax, dword ptr [rbp - 8]` | `MOV REG, MEM` |
| 12 | `0x401023` | 3 | `3145fc` | `xor    DWORD PTR [rbp-0x4],eax` | `xor dword ptr [rbp - 4], eax` | `XOR MEM, REG` |
| 13 | `0x401026` | 3 | `8b45e4` | `mov    eax,DWORD PTR [rbp-0x1c]` | `mov eax, dword ptr [rbp - 0x1c]` | `MOV REG, MEM` |
| 14 | `0x401029` | 3 | `83c005` | `add    eax,0x5` | `add eax, 5` | `ADD REG, IMM` |
| 15 | `0x40102c` | 3 | `2945fc` | `sub    DWORD PTR [rbp-0x4],eax` | `sub dword ptr [rbp - 4], eax` | `SUB MEM, REG` |
| 16 | `0x40102f` | 3 | `8b45e8` | `mov    eax,DWORD PTR [rbp-0x18]` | `mov eax, dword ptr [rbp - 0x18]` | `MOV REG, MEM` |
| 17 | `0x401032` | 3 | `0145fc` | `add    DWORD PTR [rbp-0x4],eax` | `add dword ptr [rbp - 4], eax` | `ADD MEM, REG` |
| 18 | `0x401035` | 3 | `8b45fc` | `mov    eax,DWORD PTR [rbp-0x4]` | `mov eax, dword ptr [rbp - 4]` | `MOV REG, MEM` |
| 19 | `0x401038` | 1 | `5d` | `pop    rbp` | `pop rbp` | `POP REG` |
| 20 | `0x401039` | 1 | `c3` | `ret` | `ret` | `RET` |

### 4.3. Alinhamento das duas seções `.text` pelo serviço `compare_sequences`

Passando as sequências extraídas das duas amostras ELF (`19` vs. `21` instruções) ao serviço `compare_sequences` (`backend/analysis/service.py`) com a pontuação padrão (`match = +2`, `mismatch = -1`, `gap = -2`):

| Algoritmo | Normalização | Escore | Colunas | Correspondências | Substituições | Lacunas | Identidade | Cobertura A | Cobertura B |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `needleman_wunsch` | `literal` | `25` | `21` | `16` | `3` | `2` | `76,19%` (`16/21`) | `100,0%` (`[0, 19)`) | `100,0%` (`[0, 21)`) |
| `needleman_wunsch` | `operand_types` | `31` | `21` | `18` | `1` | `2` | `85,71%` (`18/21`) | `100,0%` (`[0, 19)`) | `100,0%` (`[0, 21)`) |
| `needleman_wunsch` | `opcode` | `34` | `21` | `19` | `0` | `2` | `90,48%` (`19/21`) | `100,0%` (`[0, 19)`) | `100,0%` (`[0, 21)`) |
| `smith_waterman` | `literal` | `25` | `21` | `16` | `3` | `2` | `76,19%` (`16/21`) | `100,0%` (`[0, 19)`) | `100,0%` (`[0, 21)`) |
| `smith_waterman` | `operand_types` | `31` | `21` | `18` | `1` | `2` | `85,71%` (`18/21`) | `100,0%` (`[0, 19)`) | `100,0%` (`[0, 21)`) |
| `smith_waterman` | `opcode` | `34` | `21` | `19` | `0` | `2` | `90,48%` (`19/21`) | `100,0%` (`[0, 19)`) | `100,0%` (`[0, 21)`) |

---

## 5. Isolamento, cotas, entradas inválidas, decodificação incompleta e limpeza

O worker [`experiments/elf-poc/poc_worker.py`](../experiments/elf-poc/poc_worker.py) é invocado por [`experiments/elf-poc/run_poc.py`](../experiments/elf-poc/run_poc.py) em subprocesso separado (`python3 -I`) com:

- **Privilégios mínimos:** rebaixamento para o usuário e grupo `nobody` (`uid=65534`, `gid=65534`), operando sobre diretório temporário com permissão `0755` (somente leitura/travessia para `nobody`) e amostra ELF com permissão `0644`.
- **Rede desabilitada:** execução do container com `--network=none`, verificada empiricamente via tentativa de conexão externa (`1.1.1.1:53` recusada com `[Errno 101] Network is unreachable`).
- **Limites do kernel Linux (`resource.setrlimit`):**
  - `RLIMIT_CPU = 5 s` (tempo máximo de CPU do worker);
  - `RLIMIT_AS = 256 MiB` por padrão e `128 MiB` no teste de contenção de memória;
  - `RLIMIT_FSIZE = 0 B` com `SIGXFSZ` ignorado para retornar `EFBIG` (`Errno 27`) em qualquer tentativa de escrita mesmo em diretórios graváveis (`0777`);
  - `RLIMIT_NOFILE = 16` descritores de arquivo.
- **Limpeza de temporários:** cada execução cria um diretório `tempfile.TemporaryDirectory(prefix="threatalign_elf_poc_")` rastreado externamente; em todos os 16 cenários negativos/cotas e nos casos válidos confirmou-se `temp_dir_exists_after = false`.

### Resultados observados nos 16 cenários negativos, de cotas e de isolamento

| Caso de teste | Entrada / Condição exercitada | Código retornado | Resultado observado e evidência | Limpeza (`exists_after`) |
|---|---|---|---|---|
| `non_elf_fixture` | Texto Assembly (`15` bytes) sem magia `\x7fELF` | `invalid_elf_format` | Recusado antes do LIEF (`file_size = 15`). | `false` |
| `incompatible_arch_elf32` | Cabeçalho ELF mutado para `ELFCLASS32` / `ARCH.I386` | `unsupported_architecture` | Recusado (`ei_class = 1`, `machine_type = ARCH.I386`). | `false` |
| `incompatible_arch_arm64` | Cabeçalho ELF64 mutado para `ARCH.AARCH64` (`e_machine = 183`) | `unsupported_architecture` | Recusado (`ei_class = 2`, `machine_type = ARCH.AARCH64`). | `false` |
| `missing_section` | Solicitação da seção `.secao_inexistente` | `section_not_found` | Recusado, listando seções disponíveis (`.text`, `.symtab`, `.strtab`, `.shstrtab`). | `false` |
| `non_executable_section` | Solicitação da seção `.shstrtab` (`flags = 0`, sem `SHF_EXECINSTR`) | `section_not_executable` | Recusado por ausência de flag executável (`section_index = 4`). | `false` |
| `truncated_section_bounds` | Section header `.text` adulterado com `sh_size = 8808` em arquivo de `4712` bytes | `invalid_section_bounds` | Recusado (`offset = 4096`, `section_size = 8808 > file_size = 4712`). | `false` |
| `empty_executable_section` | Section header `.text` adulterado com `sh_size = 0` | `empty_section_region` | Recusado explícitamente por região executável vazia (`0` bytes). | `false` |
| `incomplete_disassembly_invalid_byte` | Últimos 2 bytes de `.text` substituídos por `\x06\x90` (`0x06` = `push es`, inválido em x86-64) | `incomplete_disassembly` | Recusado: Capstone decodificou `17` instruções (`50` de `52` bytes) e parou em `0x401032` (`unconsumed_bytes = 2`). | `false` |
| `file_size_quota_exceeded` | Amostra de `4712` bytes com `--max-file-bytes 512` | `file_size_limit_exceeded` | Recusado antes de ler/analisar o ELF (`requested = 4712`, `limit = 512`). | `false` |
| `region_byte_quota_exceeded` | Seção `.text` de `52` bytes com `--max-region-bytes 16` | `region_byte_limit_exceeded` | Recusado antes da desmontagem (`requested = 52`, `limit = 16`). | `false` |
| `instruction_count_quota_exceeded` | Seção `.text` de `19` instruções com `--max-instructions 5` | `instruction_count_limit_exceeded` | Recusado durante a desmontagem (`limit = 5`, `stopped_at_index = 5`). | `false` |
| `worker_response_quota_exceeded` | Resposta JSON de `3838` bytes com `--max-response-bytes 256` | `worker_response_limit_exceeded` | Recusado antes do envio da saída completa (`requested = 3838`, `limit = 256`). | `false` |
| `worker_memory_limit_rlimit_as` | Tentativa de alocar `256 MiB` sob `RLIMIT_AS = 128 MiB` | `worker_memory_limit_exceeded` | `MemoryError` capturado e reportado (`attempted_mb = 256`, `limit_mb = 128`). | `false` |
| `worker_disk_write_blocked` | Tentativa de criar arquivo no diretório de trabalho (`0755`) como `uid=65534` | `worker_disk_write_blocked` | Bloqueado por permissão POSIX (`errno = 13`, `Permission denied`). | `false` |
| `worker_disk_write_blocked_rlimit_fsize` | Tentativa de gravar bytes em subdiretório `0777` sob `RLIMIT_FSIZE = 0` | `worker_disk_write_blocked` | Bloqueado pelo kernel Linux (`errno = 27`, `File too large`). | `false` |
| `worker_timeout_and_cleanup` | Worker atrasado (`--simulate-delay-ms 1200`) com prazo de `0,25 s` | `worker_timeout` | Processo encerrado pelo supervisor em `260,76 ms`; temporários removidos. | `false` |
| `post_failure_recovery` | Extração válida de `linear_fold_v2.elf.bin` imediatamente após erros e timeout | `ok = true` | `21` instruções extraídas normalmente (`SHA-256 = ceffa209...`), serviço permanece utilizável. | `false` |

---

## 6. Avaliação dos cinco critérios do §5 do plano

| Critério (§5 de `ThreatAlign-Plano.md`) | Resultado na PoC | Situação para integração P0 (`TA-09`) |
|---|---|---|
| **1. Validação ELF x86-64, seção executável explícita, limites contidos no arquivo e região comparável** | **Validado no container Linux; limitação de escopo em binários CRT padrão.** O worker valida `\x7fELF`, `ELF64` LSB, `EM_X86_64`, flag `SHF_EXECINSTR` e limites `[offset, offset+size] <= file_size`. Em binários `-nostdlib` (`linear_fold_v1`/`v2`), `.text` contém apenas a função alvo. Em binários GCC padrão com CRT (`std_crt_diagnostic`), `.text` inclui `76,62%` (`59/77` instruções) de boilerplate da glibc porque o recorte por função pertence ao P1 (`TA-15`). | **Pendente de `TA-15` (P1)** para comparação direta de binários C gerais sem ruído dominante do CRT. |
| **2. Metadados completos, paridade de ordem/tipagem com importação textual e erro explícito em região vazia ou decodificação incompleta** | **Validado em amostras controladas; ressalva sintática `objdump` em saltos/prefixos CRT.** Metadados (`file_sha256`, `region_sha256`, `originals_sha256`, seção, índice, faixa VA e contagens) e paridade `100%` com `objdump` e com `import_sequence`/`normalize_sequence` confirmados em `linear_fold_v1` e `linear_fold_v2`. Região vazia (`empty_section_region`) e byte inválido/truncado (`incomplete_disassembly`, `50/52` bytes) recusados explicitamente. Em binários CRT com saltos, o Capstone mantém compatibilidade com `operand_types`, mas a saída bruta do `objdump` diverge em `cs nop` (`0x1062`) e alvos hex sem `0x`. | **Parcial para listagens brutas do `objdump`** fora de amostras lineares/pré-normalizadas. |
| **3. Cotas antes/durante o parsing e isolamento efetivo de processo (privilégios mínimos, rede, CPU/memória, prazo e limpeza no SO escolhido)** | **Validado no container Linux x86-64; indisponível nativamente no SO de referência do P0 (Windows 11).** No Linux containerizado (`--network=none`), `uid=65534`, `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE=0`, `RLIMIT_NOFILE=16`, timeout (`0,25 s`) e limpeza de temporários foram comprovados. No Windows 11 nativo onde roda a aplicação P0 (`.venv\Scripts\python.exe`), `resource.setrlimit`, `uid=65534` e namespaces de rede não existem, e disparar `docker run` por requisição HTTP acopla a aplicação ao Docker Desktop com sobrecarga de `~1,7–2,2 s` via bind-mount 9P. | **Bloqueador arquitetural no ambiente de referência Windows 11 do P0.** |
| **4. Rejeição de fixtures inválidas, arquiteturas incompatíveis, seções indisponíveis e excesso de limite com recuperação e amostras inertes** | **Cumprido integralmente.** Todos os códigos de erro (`invalid_elf_format`, `unsupported_architecture`, `section_not_found`, `section_not_executable`, `invalid_section_bounds`, `file_size_limit_exceeded`, `region_byte_limit_exceeded`, `instruction_count_limit_exceeded`, `worker_response_limit_exceeded`, `worker_timeout`) e a recuperação imediata (`post_failure_recovery`) foram verificados. Amostras salvas com modo `0644` (`.elf.bin`). | **Cumprido.** |
| **5. Reexecução documentada a partir do código-fonte e registro da decisão e motivo de eventual adiamento** | **Cumprido integralmente.** Procedimento automatizado em `experiments/elf-poc/Dockerfile`, `poc_worker.py` e `run_poc.py`, com resultados determinísticos registrados em `experiments/elf-poc/results.json` e neste documento. | **Cumprido — fecha a TA-07 com adiamento justificado da TA-09.** |

### Encaminhamento

Conforme previsto na seção 5 do [plano de execução](../ThreatAlign-Plano.md#5-prova-de-conceito-elf-e-segurança-local) e em `RF-07`/`RNF-04` dos [requisitos](requisitos.md), **a importação binária ELF (`TA-09`) fica formalmente adiada para o pós-P0 (P1)**, onde poderá ser integrada em conjunto com o recorte por fronteiras de função (`TA-15`) e com a execução do próprio serviço backend em ambiente Linux/containerizado (eliminando o salto Windows → Docker por requisição). O P0 segue integralmente pelo fluxo textual e JSON validado nas issues `TA-02` a `TA-06`, `TA-08`, `TA-10` e `TA-11`.
