# Aceite técnico da entrega (TA-11)

A revisão de 07/12/2026 usou o commit [`4bf78cc7`](https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/commit/4bf78cc7b90aa19ed02c838f350870ab4b34e93e). A [CI desse commit](https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/actions/runs/47887205488) concluiu os jobs `pytest`, `pytest-pe` e `pytest-elf` com sucesso. Os resultados abaixo foram conferidos na mesma versão da aplicação. A trilha completa de requisitos permanece em [Requisitos](requisitos.md).

## Reprodução em ambiente limpo

| Verificação | Resultado |
|---|---|
| Suíte local em Windows 11 x86-64 | 201 passaram e 16 foram pulados. A worktree estava limpa, com CPython 3.12.10, ambiente virtual recém-criado e dependências fixadas. Os testes que exigem o worker Linux ficaram fora desta execução. |
| Suíte local em Linux x86-64 | 214 passaram e 3 foram pulados. O contêiner Debian 13 foi iniciado a partir de uma exportação do commit, com kernel Linux 6.6.87.2 via WSL2, CPython 3.12.16 e Capstone 5.0.9. O worker aplicou Landlock e seu próprio filtro seccomp. Dois testes de interface em Node e o caso de plataforma sem suporte ao worker foram pulados nessa execução. |
| Corpus TA-10 | `--check` e `--verify-docker` confirmaram as 10 fixtures em texto e JSON, os oito pares e as 48 comparações. A segunda execução recompilou seis objetos ELF64 e conferiu seus hashes e listagens. [Protocolo e arquivos](../datasets/README.md) |
| Benchmark TA-08, TA-16 e TA-17 | Quatro séries e 54 comparações matriz versus linhas rolantes. Escores, contagens de células e casos de fronteira coincidiram com as tabelas de referência. O experimento de pontuação também reproduziu as 52 linhas do CSV versionado. [Protocolo e dados brutos de referência](../benchmarks/README.md) |
| Exportador Ghidra | A execução headless de Ghidra 12.2 com JDK 25.0.5.1+2 reproduziu as 19 instruções de `linear_fold_v1` e o SHA-256 canônico registrado. [Manifesto](../integrations/ghidra/manifest.json) |
| Corpus AArch64 | `generate.py --check` reproduziu as duas fixtures, objetos relocáveis e hashes declarados com Zig 0.17.1, Capstone 5.0.9 e pyelftools 0.33. [Manifesto](../datasets/aarch64/manifest.json) |

### Benchmark e limites

O benchmark foi executado no Windows com CPython 3.12.10, uma rodada de aquecimento e cinco medições por cenário. A worktree permaneceu limpa e as saídas ficaram num diretório externo. Os campos determinísticos foram comparados com os [CSVs versionados](../benchmarks/ta17/). As séries `p0`, `square`, `rectangular` e `score_large` repetiram as 16 verificações de fronteira do serviço. Ambos os algoritmos aceitaram as três geometrias de 250.000 células e recusaram as entradas acima da cota.

| Série | Implementação | Maior mediana da rodada | Maior pico residente |
|---|---|---:|---:|
| `p0` | Matriz com traceback | 240,235 ms | 30,15 MiB |
| `p0` | Linhas rolantes | 188,322 ms | 20,06 MiB |
| `score_large` | Matriz com traceback | 874,873 ms | 61,12 MiB |
| `score_large` | Linhas rolantes | 693,537 ms | 20,23 MiB |

Os máximos de tempo e memória podem pertencer a casos diferentes. O pico residente inclui o interpretador e os tokens. A carga do host ficou sem controle, então a reprodução compara escores, contagens e decisões de fronteira com a referência. Os cenários `score_large` chamam o núcleo diretamente, acima do teto da API. As linhas rolantes economizam memória quando só é preciso o escore. Em `1.000 × 1.000`, por exemplo, a contagem caiu de 1.002.001 para 2.002 células e o escore global permaneceu em `−103`, enquanto a mediana global subiu de 642,32 para 693,54 ms nesta rodada.

Para repetir no PowerShell a partir de um checkout limpo do commit de referência:

```powershell
$threatAlignEvidence = Join-Path $env:TEMP "threatalign-evidencias-$([guid]::NewGuid())"
python -m benchmarks.run_alignment --output $threatAlignEvidence --warmups 1 --repeats 5 --compare-score --series all --series score_large
python -m benchmarks.scoring_experiment --output (Join-Path $threatAlignEvidence 'scoring.csv')
python -m datasets.run_experiments --check
python -m datasets.run_experiments --verify-docker
```

No Linux x86-64 com Landlock e seccomp ativos, instale as [dependências fixadas](../.github/requirements-test.txt) e `capstone==5.0.9`, depois rode:

```sh
THREATALIGN_REQUIRE_NATIVE_ELF=1 THREATALIGN_REQUIRE_NATIVE_PE=1 python -m pytest
```

## Rastreabilidade das expansões

| Entrega | Critério conferido | Evidência |
|---|---|---|
| TA-09 · ELF (RF-07, RNF-04) | As duas amostras da TA-07 são inspecionadas e comparadas pelo serviço canônico. A suíte confirma proveniência, releitura após erro, cota de resposta e bloqueio de arquivos e rede. | [Guia ELF](elf-x86-64.md) · [Suíte ELF](../backend/tests/test_elf_adapter.py) |
| TA-12 · Laboratório visual | A inserção de NOP produz sete passos na matriz `7 × 8`. A alternância local/global e o teto visual estão cobertos. | [Fixture do laboratório](../backend/tests/fixtures/ta12-visual-lab.json) · [Suíte visual](../backend/tests/test_visual_lab.py) |
| TA-13 · Relatório reproduzível | O JSON baixado no navegador passou no replay. Os testes conferem versão, escores, colunas, intervalos e inconsistências. | [Contrato](contratos.md) · [Suíte de relatórios](../backend/tests/test_report.py) |
| TA-14 · PE x86-64 | A inspeção lista `.text` e `.altcode` como executáveis. A comparação das duas seções `.text` por opcode retorna escore 34. Os testes conferem os limites e a paridade com GNU `objdump`. | [Guia PE](pe-x86-64.md) · [Suíte PE](../backend/tests/test_pe_adapter.py) |
| TA-15 · Funções ELF | A seleção usa endereço e tamanho declarados no símbolo. A auditoria mostra a origem da fronteira. A seção inteira permanece disponível quando faltam símbolos utilizáveis. | [Guia ELF](elf-x86-64.md) · [Testes de símbolos e recortes](../backend/tests/test_elf_adapter.py) |
| TA-16 · Matriz em lote | A matriz abre a comparação do par selecionado. As quatro séries do benchmark usam o mesmo formato de dados da TA-08. | [Testes de lote](../backend/tests/test_batch.py) · [Séries e comandos](../benchmarks/README.md) |
| TA-17 · Escalabilidade | As duas implementações concordam nas 54 comparações. O teste de pontuação separa a avaliação de lacuna afim do modo padrão da aplicação. | [Benchmark](../benchmarks/ta17/) · [Resultados](resultados.md#escalabilidade-e-pontuação-ta-17) |
| TA-18 · Integrações | O catálogo fornece as três fixtures do agrupamento. O grafo bate com os quatro blocos e cinco arestas anotados. AArch64 e Ghidra têm fixtures reproduzidas e testes de importação. | [Guia das integrações](integracoes.md) · [Suíte de integração](../backend/tests/test_ta18_expansions.py) |

## Corretude, interface e limites de interpretação

A revisão conferiu os casos-base, as recorrências e a reconstrução nas [provas](algoritmos.md). As matrizes resolvidas `7 × 8` e `4 × 4` coincidiram célula a célula com a execução do laboratório. No global, as bordas cobram uma lacuna por token e o traceback consome os dois recortes. No local, o piso zero encerra a reconstrução e a primeira célula de maior escore fixa o trecho. O [oráculo enumerativo](../backend/tests/oracle.py) confere o ótimo em entradas pequenas e a suíte reconta a pontuação das colunas.

No Chromium 145, a aplicação reproduziu o global com escore 10 e o local com escore 2, mostrou o erro de operando no modo tipado e recuperou após mudar para opcode. O ensaio também conferiu os passos do laboratório, o download e replay do JSON, a seleção de funções ELF com escore 34, o agrupamento e a abertura do par do lote, o grafo e a importação de AArch64 com escore global 48 por opcode. O [roteiro](demonstracao.md) indica as entradas e os resultados a mostrar no vídeo.

O alinhamento mede similaridade estrutural sob a normalização e a pontuação escolhidas. O controle do corpus atingiu 100% de identidade local com cobertura de 31,25% em A e 27,78% em B devido ao prólogo comum. Compilador e nível de otimização alteram a medida. Identidade, cobertura e intervalos devem ser lidos em conjunto. [Discussão dos resultados](resultados.md#utilidade-da-comparação-textual)

O histórico da `main` contém contribuições de Gustavo Xavier Evangelista e Lucas A. Zanetti. A gravação em dupla e a confirmação de entrega pelo Moodle seguem no [checklist acadêmico](demonstracao.md#fechamento-acadêmico).
