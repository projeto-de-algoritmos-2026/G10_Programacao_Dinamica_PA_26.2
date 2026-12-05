# Benchmark de alinhamento da TA-08

A [rodada de referência](ta08/metadata.json) mede Needleman–Wunsch e Smith–Waterman na máquina definida na [arquitetura](../docs/arquitetura.md#orçamento-de-referência) e verifica o [teto do serviço](../docs/contratos.md#limites-e-erros).

## Reproduzir

Na raiz do repositório, com Git e CPython 3.12.10, execute:

```sh
python -m benchmarks.run_alignment --output benchmarks/reproducao --warmups 1 --repeats 5
```

O benchmark usa a biblioteca padrão e roda em Windows e Linux. Use `--conditions` para registrar as condições da coleta. O programa grava o commit, o estado da worktree, o comando, o ambiente, a pontuação por cenário, a semente e as dimensões em `metadata.json`. Cada caso sintético pseudoaleatório reinicia o gerador com a semente `202608` e sorteia os tokens de A, depois os de B, a partir do mesmo alfabeto de oito mnemônicos. O caso `demo_nop` usa os tokens normalizados já versionados no exemplo da inserção de NOP da TA-01, o maior exemplo textual entregue para a demonstração. O caso `identical_high_scores` usa somente NOP e escores extremos do contrato para exercitar valores de matriz com magnitudes maiores.

- `samples.csv` contém cada aquecimento, cada tempo medido e uma rodada independente de memória para cada cenário e algoritmo. `summary.csv` agrega mediana, mínimo e máximo dos tempos após o aquecimento.
- A temporização usa `perf_counter_ns` em um processo dedicado por cenário e algoritmo. Cada intervalo cobre a chamada do núcleo com matriz e traceback. Imports, obtenção dos tokens, aquecimento e coleta de memória ficam fora dos tempos resumidos.
- A rodada de memória executa uma única chamada em um novo processo por cenário e algoritmo. A leitura anterior à chamada registra o pico acumulado após os imports e a preparação dos tokens. A leitura posterior é o pico absoluto do processo, que inclui o interpretador, os tokens e as páginas residentes usadas pelo núcleo. Em Windows, o contador é `PeakWorkingSetSize` em bytes. Em Linux, o benchmark lê `VmHWM` de `/proc/self/status` e converte KiB para bytes. Esse contador acompanha o espaço de memória do worker após o `exec`. [Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/psapi/ns-psapi-process_memory_counters) · [Documentação do kernel Linux](https://docs.kernel.org/filesystems/proc.html)
- `boundaries.csv` registra os resultados do serviço textual com as cotas padrão. O Pytest cobre também a rota HTTP e verifica que a recusa ocorre antes da normalização e da chamada ao núcleo.

## Séries automatizadas (TA-16)

`--series` coleta séries de crescimento nos mesmos quatro arquivos (`samples.csv`, `summary.csv`, `boundaries.csv` e `metadata.json`), com o nome da série registrado nos metadados:

```sh
python -m benchmarks.run_alignment --output benchmarks/series --series all
```

| Série | Cenários |
| --- | --- |
| `p0` (padrão) | Os cenários da rodada de referência da TA-08 |
| `square` | 32, 64, 128, 256, 384 e 499 tokens em cada lado |
| `rectangular` | 16 tokens contra 128, 256, 512, 1.024 e 2.000 |

Com mais de uma série, cada uma é gravada em um subdiretório de `--output`; com uma só, direto em `--output`. As séries medem o núcleo, não o endpoint de lote. A coleta cria os subdiretórios no repositório, então `git_status_at_start` das séries seguintes lista as anteriores.

## Escore com linhas rolantes (TA-17)

```sh
python -m benchmarks.run_alignment --output benchmarks/reproducao-ta17 --compare-score --series all --series score_large
python -m benchmarks.scoring_experiment --output benchmarks/reproducao-ta17/scoring.csv
```

`--compare-score` mede, para cada cenário e algoritmo, as implementações `traceback` e `rolling` com os mesmos tokens e parâmetros. A coleta verifica a igualdade do escore e identifica a implementação nos CSVs. `cells_allocated` conta as posições de programação dinâmica alocadas de uma vez: a matriz completa, duas linhas do tamanho do menor lado mais a borda, ou zero quando a função de escore resolve diretamente um lado vazio.

`score_large` acrescenta `1000 × 1000`, `128 × 8000` e `8000 × 128` em chamadas diretas ao núcleo. Para incluir a série, informe seu nome junto de `--compare-score`. A checagem de fronteira continua usando a cota do serviço, de 250.000 células.

O experimento de pontuação grava os escores dos dois algoritmos para o corpus TA-10 e para duas variantes sintéticas de inserção. O CSV inclui os parâmetros de cada esquema e a configuração afim equivalente à penalidade linear. Consulte a [coleta TA-17](ta17/) e a [análise dos resultados](../docs/resultados.md#escalabilidade-e-pontuação-ta-17).

## Rodada de referência

A coleta de 30/11/2026 usou o commit `4a5215af998d9628c7858a810f0ba9496b592229` em uma worktree limpa, Windows 11 Pro x86-64 (build 26300), Ryzen 5 3550H (4 núcleos, 8 CPUs lógicas), 21,9 GiB de RAM visível e CPython 3.12.10 x86-64. O host estava no plano de energia Alto desempenho, com Docker Desktop ativo. Duas observações pontuais de CPU global com `psutil.cpu_percent(interval=2)` indicaram 100,0% antes e 99,7% depois da rodada. Os metadados registram as leituras transcritas da saída do terminal, com `null` para os horários individuais. Os horários de início e fim registrados são os da rodada do benchmark. A coleta foi feita sem afinidade de CPU definida. [Metadados e comando](ta08/metadata.json)

Cada tempo abaixo é a mediana de cinco repetições, com mínimo e máximo entre colchetes. O pico residente é absoluto e medido em processo separado. [Amostras brutas](ta08/samples.csv) · [Resumo tabular](ta08/summary.csv)

| Cenário | Tokens A × B | Células | Global em ms | Global em MiB | Local em ms | Local em MiB |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Inserção de NOP | 6 × 7 | 56 | 0,040 [0,039–0,047] | 20,78 | 0,062 [0,059–0,121] | 20,67 |
| Quadrado pequeno | 64 × 64 | 4.225 | 2,249 [2,235–2,676] | 20,89 | 1,947 [1,878–2,226] | 20,63 |
| Quadrado médio | 256 × 256 | 66.049 | 33,400 [30,869–51,684] | 23,43 | 33,533 [31,749–35,323] | 21,32 |
| Quadrado no teto | 499 × 499 | 250.000 | 164,369 [154,668–220,176] | 30,66 | 145,052 [134,016–173,218] | 22,88 |
| Assimétrico pequeno | 16 × 256 | 4.369 | 2,643 [2,590–7,377] | 20,98 | 1,861 [1,835–2,219] | 20,81 |
| Assimétrico médio | 64 × 1.000 | 65.065 | 41,599 [35,947–45,590] | 23,64 | 38,406 [37,003–42,713] | 21,39 |
| Uma célula abaixo do teto | 498 × 500 | 249.999 | 139,301 [134,669–154,722] | 30,52 | 140,515 [134,535–160,186] | 22,92 |
| Mais linhas no teto | 1.999 × 124 | 250.000 | 131,072 [127,967–133,900] | 30,91 | 119,380 [116,919–121,940] | 23,02 |
| Mais colunas no teto | 124 × 1.999 | 250.000 | 154,796 [140,950–173,047] | 30,72 | 152,024 [120,737–158,276] | 22,70 |
| A vazio | 0 × 2.000 | 2.001 | 3,443 [3,288–4,158] | 21,22 | 0,007 [0,007–0,012] | 20,77 |
| B vazio | 2.000 × 0 | 2.001 | 5,781 [5,389–8,462] | 21,31 | 1,775 [1,476–2,124] | 21,02 |
| Ambos vazios | 0 × 0 | 1 | 0,009 [0,008–0,015] | 20,77 | 0,007 [0,006–0,015] | 20,64 |
| Idêntico com escores altos | 499 × 499 | 250.000 | 137,830 [130,741–138,972] | 30,54 | 157,560 [153,497–164,241] | 30,52 |

O maior valor de mediana foi 164,369 ms no global e 157,560 ms no local. Os maiores picos foram 30,91 MiB no global e 30,52 MiB no local. Os casos medidos atenderam às metas de 2 s e 128 MiB, o que sustenta manter o teto atual de 250.000 células. A medição se limita ao núcleo textual e aos perfis sintéticos registrados. No serviço, ambos os algoritmos aceitaram 249.999 células e as três geometrias de 250.000 células. Os quatro casos acima do teto foram recusados com `cell_limit_exceeded`, incluindo 250.002 células. [Verificações de fronteira](ta08/boundaries.csv)

## Testes

Em um ambiente virtual com CPython 3.12.10, instale as mesmas dependências fixadas usadas pelo workflow e execute:

```sh
python -m pip install -r .github/requirements-test.txt
python -m pip check
python -m pytest --junitxml=junit.xml
```

O workflow [Pytest](../.github/workflows/pytest.yml) publica o XML em um artefato identificado pelo SHA testado e pela tentativa da execução. Para revisar as evidências da TA-08, execute:

```sh
python -m pytest backend/tests/test_needleman_wunsch.py backend/tests/test_smith_waterman.py backend/tests/test_api.py
```
