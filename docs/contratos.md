# ThreatAlign — contratos de comparação

**TA-01 · Versão inicial `1.0`.** Este contrato orienta os [requisitos](requisitos.md), a [arquitetura](arquitetura.md) e a integração em TA-05 e TA-06. Alterações nos campos, nas regras de tokenização ou nos desempates exigem revisão conjunta e atualização dos exemplos.

## Requisição HTTP

`POST /align` recebe `Content-Type: application/json` em UTF-8, na mesma origem da interface. O objeto tem os campos abaixo. Campos desconhecidos geram erro. O arquivo JSON eventualmente escolhido na interface é convertido em um array antes do envio da requisição.

| Campo | Tipo e regra |
|---|---|
| `a`, `b` | Objetos independentes discriminados por `format`. Cada lado contém `format`, `content` e, opcionalmente, `dialect`. |
| `a.dialect`, `b.dialect` | `x86-64-intel` quando omitido. O outro valor aceito é `aarch64-gnu`. Os dois recortes precisam ter o mesmo dialeto. |
| `a.format`, `b.format` | `text` ou `json`. |
| `a.content`, `b.content` | Para `text`, uma string com instruções separadas por linhas LF ou CRLF. Para `json`, um array de strings, com uma instrução por elemento. `""` e `[]` são sequências vazias válidas. |
| `algorithm` | `needleman_wunsch` ou `smith_waterman`. Obrigatório. |
| `normalization` | `literal`, `operand_types` ou `opcode`. Obrigatório. |
| `scoring` | Objeto opcional. Quando omitido, aplica `{"match":2,"mismatch":-1,"gap":-2}`. Quando presente, exige os três campos, com inteiros JSON nos intervalos `match` de `1` a `100`, `mismatch` de `-100` a `0` e `gap` de `-100` a `-1`. |

### Instruções, posições e tokens

As regras abaixo descrevem o dialeto padrão `x86-64-intel`. Cada registro interno preserva índice no recorte, texto original da instrução, posição na fonte, mnemônico, tipos de operandos quando classificados e endereço quando disponível. O índice no recorte começa em zero e é contíguo após a importação. `source_position.line` começa em um para texto. `source_position.element_index` começa em zero para JSON.

- Texto ignora linhas vazias e linhas apenas com comentários. JSON exige uma instrução por elemento e recusa elementos vazios, compostos apenas por comentários ou com quebras de linha. Em ambos os formatos, `;` inicia comentário até o fim da linha. `original` preserva a linha ou o elemento exatamente como foi fornecido, excluindo o separador de linha no formato texto.
- O trecho antes do comentário tem um mnemônico formado por uma letra ASCII seguida por letras ou dígitos ASCII. Espaço ou tabulação separa o mnemônico dos operandos. Aceitar até um prefixo explícito da lista `LOCK`, `REP`, `REPE`, `REPZ`, `REPNE`, `REPNZ`, antes do mnemônico. Colagem de linhas de desmontagem com endereços, rótulos e diretivas exige remoção desses elementos antes da importação. A gramática descreve o recorte textual, sem validar se a instrução seria montável.
- As vírgulas em nível externo separam operandos, e os colchetes precisam estar balanceados. Operando vazio ou delimitadores desbalanceados geram `invalid_instruction`. Um mnemônico sozinho é válido, inclusive para fixtures educacionais compostas por opcodes.

| Modo | Regra para gerar o token |
|---|---|
| `literal` | Remover o comentário, aparar espaço e tabulação das extremidades, converter letras ASCII para maiúsculas e reduzir sequências internas de espaço ou tabulação a um espaço. Padronizar cada vírgula externa com um espaço depois e nenhum antes. Preservar o prefixo, os operandos e sua grafia restante. |
| `operand_types` | Converter o mnemônico para maiúsculas e acrescentar os tipos em ordem, separados por `, `. O prefixo explícito é descartado. Um operando fora das classes abaixo gera `unsupported_operand` com posição e índice de operando. |
| `opcode` | Produzir somente o mnemônico em maiúsculas, após reconhecer eventual prefixo. A classificação dos operandos é dispensada. |

#### Classes do modo tipado

- `REG` cobre os registradores de uso geral Intel, incluindo variantes de 8, 16, 32 e 64 bits, `R8` a `R15` com variantes `B`, `W` e `D`, `IP`/`EIP`/`RIP`, registradores de segmento (`CS`, `DS`, `ES`, `FS`, `GS`, `SS`) e vetoriais `XMM0` a `XMM31`, `YMM0` a `YMM31` e `ZMM0` a `ZMM31`. As grafias são reconhecidas sem distinção de caixa.
- `IMM` cobre inteiros decimais ou hexadecimais com prefixo `0x`, com sinal `+` ou `-` opcional junto do número.
- `MEM` cobre um par externo de colchetes com conteúdo não vazio, precedido opcionalmente por tamanho `BYTE`, `WORD`, `DWORD`, `QWORD`, `XMMWORD`, `YMMWORD` ou `ZMMWORD` seguido de `PTR`, e por um registrador de segmento seguido de `:`. A expressão interna preserva sua grafia no original. A classificação verifica a forma delimitada e a ausência de colchetes aninhados.
- Cada instrução válida gera um token. Em `MOV EAX, 10` e `MOV EBX, 20`, os tokens tipados são ambos `MOV REG, IMM`. Em `CALL alvo`, `alvo` é aceito como texto nos modos literal e opcode. No modo tipado produz `unsupported_operand`.

## Contrato do núcleo

O núcleo recebe duas sequências ordenadas de tokens e os três escores inteiros. O serviço escolhe o algoritmo e mede a chamada. O núcleo retorna o escore ótimo, o status, colunas em ordem de exibição, intervalos dos dois lados e contagens de células. Índices e intervalos se referem aos mesmos recortes usados pela API.

- Cada coluna é `match` (dois tokens iguais), `substitution` (dois diferentes) ou `gap` (um token presente). O `gap` tem exatamente um índice `null`. Índices presentes crescem estritamente em cada lado e são contíguos dentro do intervalo consumido.
- Usar a formulação do [plano](../ThreatAlign-Plano.md#3-fundamento-matemático-e-critérios-do-núcleo). Desempatar predecessores ótimos pela ordem diagonal, cima e esquerda. O global parte do canto final e chega à origem. O local começa no primeiro máximo positivo em ordem de linhas e encerra antes de emitir coluna de uma célula zero.
- No global, o status é `aligned` mesmo com escore zero, negativo ou ambos os lados vazios. Um recorte consumido vazio tem intervalo `{ "start": 0, "end": 0 }`. No local com máximo zero, o status é `no_positive_alignment`, com escore zero, intervalos `null` e zero colunas.

## Resposta de comparação

HTTP `200` com `application/json` nos dois status de alinhamento. Os campos abaixo são obrigatórios.

| Campo | Tipo e regra |
|---|---|
| `contract_version`, `algorithm_version`, `normalization_version` | Strings. Versões iniciais `"1.0"`, `"1"` e `"1"`. |
| `algorithm`, `normalization`, `scoring` | Configuração efetivamente aplicada, incluindo os defaults de pontuação. |
| `status`, `score` | `aligned` ou `no_positive_alignment`, com escore inteiro. |
| `inputs.a`, `inputs.b` | Cada lado contém `format`, `dialect`, `sha256`, `length` e `instructions`. O digest usa SHA-256 do array JSON compacto dos valores `original` na ordem do recorte, em UTF-8, sem escape adicional de caracteres não ASCII. Usar separadores `,` e `:` sem espaços e sem newline final. Representar o digest como 64 caracteres hexadecimais minúsculos. `length` é o número de registros. |
| `inputs.*.instructions[]` | Objeto com `index` inteiro, `original` e `token` strings, `source_position` com uma única coordenada textual, e `address` igual a `null` no fluxo textual. |
| `columns[]` | Objeto com `operation`, `a_index` e `b_index`. Índices presentes apontam para `inputs.a.instructions` e `inputs.b.instructions`. |
| `intervals.a`, `intervals.b` | Objeto `{ "start": inteiro, "end": inteiro }` com início inclusivo e fim exclusivo, ou `null` nos casos sem alinhamento local positivo. |
| `metrics` | `matches`, `substitutions` e `gaps` são contagens por operação. `identity` é correspondências divididas por todas as colunas. `coverage_a` e `coverage_b` são tokens consumidos divididos pelo tamanho original de cada recorte. Razões ficam entre `0` e `1`. Denominador zero produz `null`. |
| `algorithm_stats` | `cells_evaluated = n*m` conta estados internos. `cells_allocated = (n+1)*(m+1)` inclui bordas. `elapsed_ms` é número finito e não negativo e mede a execução do núcleo, incluindo o traceback. |

O serviço calcula contagens e razões a partir das colunas. A interface exibe identidade e coberturas como porcentagens e usa os índices para mostrar os originais. Para auditoria, o resultado mantém os dois recortes completos, inclusive flancos fora de um alinhamento local.

## Limites e erros

Cotas iniciais configuráveis para o fluxo textual. A TA-08 calibra os valores usando o [ambiente e as metas de tempo e memória](arquitetura.md#orçamento-de-referência).

| Limite | Valor inicial | Verificação |
|---|---|---|
| Corpo HTTP | `262144` bytes (`256 KiB`) | Antes da decodificação de JSON, contando bytes efetivamente recebidos. |
| Instruções por lado | `2000` | Durante a importação. |
| Bytes por instrução | `256` em UTF-8 | Antes de normalizar, sobre o original de uma instrução aceita sintaticamente como candidata, incluindo espaços e comentário. |
| Células de matriz | `250000` | Antes de executar o núcleo. A fronteira é inclusiva. Por exemplo, `499 × 499` tokens usam `250000` células e `500 × 499` usam `250500`. |
| Comparações ativas | `1` | Admissão pelo serviço HTTP antes de executar o trabalho de comparação. |

Falhas de transporte, validação e execução usam `{ "error": { "code": string, "message": string, "field": string ou null, "source_position": objeto ou null, "details": objeto } }`. A mensagem é em português. `field` usa um caminho como `a.content` ou `scoring.gap`. Clientes podem decidir o tratamento usando `code`.

| HTTP | Código | Quando ocorre |
|---|---|---|
| `400` | `invalid_json` | Corpo JSON ou codificação UTF-8 inválidos. |
| `413` | `body_limit_exceeded` | Corpo acima do teto. `details` contém `limit`. |
| `415` | `unsupported_media_type` | Corpo com tipo diferente de JSON. |
| `422` | `invalid_request`, `invalid_scoring`, `invalid_instruction`, `unsupported_operand` | Envelope, pontuação, instrução ou operando fora do contrato. Para `unsupported_operand`, `details.operand_index` começa em zero. |
| `422` | `instruction_count_limit_exceeded`, `instruction_size_limit_exceeded`, `cell_limit_exceeded` | Recorte acima de uma cota após aceitar o envelope. `details` contém `requested` e `limit`. No excesso de células, inclui também `n` e `m`. A mensagem indica como reduzir o recorte. |
| `503` | `comparison_busy` | Já existe uma comparação ativa. A interface pode tentar novamente depois. |
| `500` | `internal_error` | Falha inesperada, sem detalhes internos na resposta. |

## Exemplos e extensão ELF

A [fixture JSON da TA-01](../backend/tests/fixtures/ta01-align.json) tem requisição, código HTTP e corpo esperado para a inserção global de `NOP`, ausência de alinhamento local e operando tipado inválido. As respostas de sucesso omitem `algorithm_stats.elapsed_ms` das comparações exatas. O teste deve verificar seu tipo e intervalo separadamente.

`POST /inspect/elf` recebe `{"content_base64": string}` e retorna formato, arquitetura, dialeto, SHA-256 e tamanho do arquivo, metadados de `sections` e os nomes em `executable_sections` que podem ser selecionados.

`POST /align/elf` recebe `a` e `b` com `{"content_base64": string, "section": string}`, além de `algorithm`, `normalization` e `scoring` opcional. O nome de cada seção é obrigatório. A comparação usa o serviço canônico de `POST /align`. Cada lado retorna `format: "elf"`, `source_position: null`, endereços em hexadecimal minúsculo com prefixo `0x` e proveniência com arquitetura, SHA-256 do arquivo, da região e das instruções originais, nome e índice da seção, offset, flags, intervalo virtual semiaberto e contagens de bytes e instruções.

Para comparar funções (TA-15), use `functions` da inspeção e forneça o `id` como `function_id` opcional no lado correspondente da comparação, junto com o nome da seção indicada por `section_index`. O identificador combina o índice da tabela de símbolos e o índice do símbolo dentro dela. Ele pertence ao arquivo inspecionado. A inspeção informa nome, intervalo semiaberto, quantidade de bytes e `boundary_source` com tipo e índices da tabela e do símbolo. O alinhamento de uma função retorna esses mesmos dados em `inputs.<lado>.provenance.function`, com os endereços, a contagem e o hash da região limitados à função. Omitir `function_id` seleciona a seção inteira. Um ID malformado retorna `422 invalid_request`. Um ID sem limites verificáveis na seção indicada retorna `422 function_not_found`. `functions_truncated` indica que a inspeção atingiu seu limite de listagem.

Ambos os endpoints aplicam o limite de corpo JSON e a trava de admissão da API. Arquivo inválido, arquitetura incompatível, seção inexistente, ambígua, não executável, vazia ou fora de limites, desmontagem incompleta e excesso de cota retornam HTTP `422`. Ausência do isolamento exigido ou do desmontador retorna `503`. Falha de subprocesso ou protocolo retorna `502`, e prazo excedido retorna `504`. O worker só lê a amostra após impor Landlock, seccomp e limites de processo. O [guia ELF](elf-x86-64.md) descreve o ambiente e os comandos de aceite.

## Laboratório visual (`POST /align/trace` — TA-12)

`POST /align/trace` aceita exatamente o mesmo envelope de `POST /align` e aplica as mesmas validações de transporte (`415`, `413`, `400`) e trava de admissão (`503`). As cotas de comparação configuradas na aplicação (instruções, bytes por instrução e células) valem também aqui, com os mesmos códigos de erro de `POST /align`; para cada recurso prevalece a mais restritiva. Para manter a exibição interativa legível, o laboratório visual aplica um orçamento próprio antes da normalização e da alocação da matriz: até `16` instruções por lado e `289` células alocadas (`(16 + 1) × (16 + 1)`). Entradas acima desse teto retornam HTTP `422` com `code: "visual_lab_limit_exceeded"` e `details` contendo `requested_cells`, `max_cells`, `max_instructions_per_side`, `n` e `m`.

A resposta de sucesso retorna todos os campos de `POST /align` acrescidos do objeto `visual_lab`, com `limits`, dimensões (`rows`, `cols`), rótulos (`row_labels`, `col_labels`), a matriz real `matrix`, `start_cell`, `stop_cell`, `path_cells` e `traceback_steps` (em ordem real de reconstrução do traceback, cada passo vinculado a `columns[column_index]`). A [fixture da TA-12](../backend/tests/fixtures/ta12-visual-lab.json) verifica a matriz e os passos contra a execução do núcleo e contrasta global e local sobre a mesma entrada.

## Relatório exportável e reexecução (`POST /align/report` — TA-13)

`POST /align/report` aceita o mesmo corpo JSON de `POST /align` (com as mesmas cotas e trava de admissão) e exporta um relatório versionado (`schema: "threatalign.comparison_report"`, `report_version: "1.0"`, cabeçalho `X-ThreatAlign-Report-Version: 1.0`). O documento registra `generated_at`, `versions`, `parameters`, `regions` (digests, totais, intervalos alinhados e coberturas), `reproduction` (requisição completa e referências por SHA-256), `inputs`, `result` (status, escore, intervalos, métricas, colunas e estatísticas) e `limitations`. O parâmetro opcional `?format=markdown` gera uma síntese legível em Markdown.

`POST /align/report/replay` recebe um relatório JSON exportado, reexecuta a comparação a partir dos dados reproduzíveis e verifica a igualdade de todas as seções determinísticas (versões, parâmetros, regiões, referências, entradas, resultado, contagens da matriz e limitações), retornando `reproducible` e eventuais `mismatches`. Apenas `generated_at` e `result.algorithm_stats.elapsed_ms` não têm o valor comparado. Relatórios fora do esquema, inclusive com seção ou campo obrigatório ausente, retornam HTTP `422` com `code: "invalid_report"`. `reproduction.request` é opcional; sem ele, a entrada é reconstruída das instruções canônicas, o `format` declarado só é conferido entre as seções e `source_position` não é comparado.

O corpo do replay aceita até 8 vezes o limite de entrada (`2 MiB` com o padrão de `256 KiB`). A exportação JSON recusa com HTTP `413` e `code: "report_limit_exceeded"` um relatório que, indentado, ultrapasse esse teto.

## Extensão PE x86-64 (`POST /inspect/pe` e `POST /align/pe` — TA-14)

- `POST /inspect/pe` recebe `{"content_base64": string}` (sujeito às mesmas travas de transporte `415`, `413`, `400` e admissão `503`), valida o binário PE32+ x86-64 em subprocesso isolado (recebendo os bytes apenas via `stdin`) e retorna `format: "pe"`, `architecture: "x86-64"`, `dialect: "x86-64-intel"`, `file_sha256`, `file_size`, `image_base`, `sections` e `executable_sections`.
- `POST /align/pe` recebe `a` e `b` com `{"content_base64": string, "section": string}` (padrão `".text"`), além de `algorithm`, `normalization` e `scoring` opcionais. Cada região executável é extraída em worker isolado e comparada pelo mesmo serviço canônico (`compare_canonical_sequences`). Na resposta, cada lado usa `format: "pe"`, `source_position: null`, `address` em hexadecimal minúsculo (`0x...`) e `provenance` com `file_sha256`, `file_size`, `image_base`, `region_sha256`, `originals_sha256`, `section_name`, `section_index`, `file_offset`, `virtual_address_start`, `virtual_address_end`, `byte_count`, `instruction_count` e `characteristics`.
- Códigos de erro de validação, cota e isolamento: `invalid_pe_format`, `unsupported_architecture`, `section_not_found`, `section_not_executable`, `invalid_section_bounds`, `empty_section_region`, `incomplete_disassembly`, `file_size_limit_exceeded`, `region_byte_limit_exceeded`, `instruction_count_limit_exceeded`, `worker_response_limit_exceeded`, `worker_memory_limit_exceeded`, `worker_disk_write_blocked` (HTTP `422`), `native_disassembler_unavailable` (HTTP `503`), `worker_timeout` (HTTP `504`) e `worker_protocol_error` / `worker_process_failed` (HTTP `502`). Veja detalhes em [PE x86-64](pe-x86-64.md).
- O processamento PE exige Linux x86-64 com Landlock e seccomp; fora desse ambiente os dois endpoints respondem HTTP `503` com `code: "isolation_unavailable"` sem analisar o arquivo ([detalhes](pe-x86-64.md#ambiente-suportado-e-limites-do-isolamento)).

## Matriz de similaridade em lote (`POST /align/batch` — TA-16)

Corpo: `{"sequences": [{"label", "format", "content"}, ...], "algorithm", "normalization", "scoring"?}`. `format`, `content`, `algorithm`, `normalization` e `scoring` seguem `POST /align`; `label` é único, não vazio e tem até 64 caracteres. Transporte (`415`, `413`, `400`) e trava de admissão (`503`) são os mesmos.

Cada sequência também aceita `dialect`; todos os itens precisam usar o mesmo dialeto. Um lote AArch64 declara `dialect` na resposta. O parâmetro opcional `cluster_threshold` acrescenta `clustering` à resposta e usa a matriz já calculada.

Cada par `i < j` é comparado nessa ordem pelo mesmo serviço. A diagonal não é calculada (`null`) e a metade inferior espelha a superior.

**Métrica (`match_dice`):** `2 × matches / (n + m)`, a fração das instruções das duas sequências em colunas de correspondência, de 0 a 1 (`null` se ambas forem vazias). A identidade sozinha daria 100% a um trecho local mínimo; esta métrica também penaliza a baixa cobertura. Ela mede similaridade estrutural de tokens, não equivalência semântica.

| Cota | Padrão | Código de erro (HTTP `422`) |
|---|---:|---|
| Sequências por lote | 2 a 8 | `batch_size_limit_exceeded` (acima do teto) |
| Instruções e bytes por sequência | iguais a `POST /align` | `instruction_count_limit_exceeded`, `instruction_size_limit_exceeded` |
| Células por par | `250000` | `cell_limit_exceeded`, com `details.pair` |
| Células somadas do lote | `1000000` | `batch_cell_limit_exceeded` |

Todas as cotas e a normalização são verificadas antes do primeiro alinhamento. A resposta traz `metric`, `limits`, `total_cells`, `sequences` (rótulo, formato, comprimento e SHA-256), `pairs` (índices, status, escore, similaridade, identidade, coberturas e células) e `matrix`. Para inspecionar as colunas de um par, envie as duas sequências a `POST /align` na ordem `a`, `b` informada.

Os contratos complementares de [catálogo, agrupamento, AArch64 e grafo](integracoes.md) fazem parte da TA-18.
