# Prova de Conceito ELF x86-64 (TA-07)

Artefatos de verificação da issue **TA-07** documentados em [`docs/poc-elf.md`](../../docs/poc-elf.md).

Execute o roteiro de verificação com as amostras benignas de teste, tratadas como dados inertes. A configuração da PoC monta o checkout para o compilador, e o processo de desmontagem ainda consegue ler esse volume.

## Estrutura

- `src/linear_fold_v1.c` e `src/linear_fold_v2.c`: fontes C próprias, simples, benignas e determinísticas.
- `samples/linear_fold_v1.elf.bin` e `samples/linear_fold_v2.elf.bin`: binários ELF64 x86-64 compilados com `-nostdlib` e conservados como dados inertes (`modo 0644`, sem permissão de execução).
- `poc_worker.py`: worker isolado de validação e desmontagem ELF64 x86-64 (`LIEF` + `Capstone`) com limites de recursos POSIX (`RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_FSIZE = 0`, `RLIMIT_NOFILE = 16`).
- `run_poc.py`: arnês de compilação, comparação instrução a instrução com `GNU objdump`, verificação de paridade com o importador/normalizador/núcleo do ThreatAlign e bateria de 16 casos negativos, cotas, isolamento, timeout, limpeza e diagnóstico CRT.
- `results.json`: saída estruturada da rodada de referência. Os tempos e os metadados da plataforma podem variar.
- `Dockerfile`: definição do ambiente Linux x86-64 isolado (`gcc`, `binutils`, `lief==0.17.6`, `capstone==5.0.9`).

## Reprodução

Na raiz de uma cópia descartável do repositório, execute os comandos em PowerShell. O roteiro regrava as amostras e `results.json`.

```powershell
docker build --build-arg BASE_IMAGE='python:3.12.16-slim-trixie@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016' -t threatalign-elf-poc:ta07 experiments/elf-poc
docker run --rm --network=none -v "${PWD}:/workspace" threatalign-elf-poc:ta07 experiments/elf-poc/run_poc.py
```
