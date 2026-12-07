# Demonstração do ThreatAlign

O vídeo de cinco minutos apresenta o alinhamento de instruções e as expansões de P1 e P2. Abra a aplicação conforme o [README](../README.md) e deixe os exemplos preparados em abas separadas. Para mostrar ELF e PE ao vivo, use o servidor em Linux x86-64 com Landlock, seccomp e Capstone. O [registro do aceite técnico](aceite-tecnico.md) vincula as evidências ao commit validado.

O [roteiro falado de aproximadamente nove minutos](roteiro-apresentacao.md) traz as falas e indica o que fica na tela. Lucas apresenta a teoria, a validação e o encerramento. Gustavo conduz toda a demonstração.

## Roteiro de cinco minutos

| Tempo | Pessoa | Demonstração |
|---|---|---|
| 0:00–1:00 | Lucas | Apresentar o problema, a normalização e a [matriz resolvida](algoritmos.md). Explicar as escolhas da recorrência e o que muda no alinhamento local. |
| 1:00–2:05 | Gustavo | Rodar **Global · Inserção NOP** e mostrar escore 10, cobertura total e a lacuna no laboratório visual. Comparar com **Local · Trecho ADD**, que consome 33,3% de cada recorte. Mostrar o JSON exportado e `reproducible: true` na resposta de replay preparada. |
| 2:05–2:55 | Gustavo | Mostrar as funções `linear_fold_v1` e `linear_fold_v2` nas amostras ELF, apontar `SHT_SYMTAB` na auditoria e indicar a opção de seção inteira. Mostrar a resposta preparada de inspeção PE. |
| 2:55–3:50 | Gustavo | Mostrar os dois grupos do lote com limiar `0,45`, abrir um par no mapa de calor e apontar o grafo de exemplo. Mostrar as abas preparadas com a comparação AArch64 e o JSON do Ghidra. |
| 3:50–4:40 | Lucas | Explicar a prova e o oráculo. Mostrar por que o controle do corpus obteve 100% de identidade local apesar da baixa cobertura. Na [tabela de desempenho](resultados.md#escalabilidade-e-pontuação-ta-17), comparar 250.000 células na matriz com 1.000 em duas linhas para `499 × 499`, com o mesmo escore. |
| 4:40–5:00 | Lucas | Encerrar com o índice de artefatos e o alcance da comparação estrutural. |

## Verificação da interface no ensaio

1. **Comparação e recuperação.** Em `http://127.0.0.1:8000/`, rode os exemplos global e local da tabela. Em **Local · Sem positivo**, confirme escore zero e nenhuma coluna. Em **Erro · Operando inválido**, confira a posição do erro e repita com a normalização **Somente opcode** para recuperar. Para demonstrar as três normalizações, use `MOV EAX, 10` e `MOV EBX, 20` em modo global. Elas produzem substituição em literal e correspondência por tipos e por opcode.
2. **Laboratório e relatório.** No exemplo de inserção, confirme a matriz de 7 linhas por 8 colunas e os sete passos do traceback. Exporte o JSON e envie o arquivo como `application/json` para `POST /align/report/replay`. Confira `reproducible: true`. As cotas do laboratório são menores que as da comparação comum. [Contrato da API](contratos.md)
3. **Seções e funções ELF.** Abra **Comparar seções de binários ELF x86-64** e carregue `linear_fold_v1.elf.bin` e `linear_fold_v2.elf.bin` de [`experiments/elf-poc/samples/`](../experiments/elf-poc/samples/). Inspecione cada arquivo, escolha `.text` e depois a função pelo nome. Selecione global e somente opcode no formulário principal. O escore esperado é 34. Confirme SHA-256, endereços da região e tipo da tabela de símbolos na auditoria. [Guia ELF](elf-x86-64.md)
4. **PE pela API.** Prepare `POST /inspect/pe` para `linear_fold_v1.pe.bin` e `POST /align/pe` para o par `linear_fold_v1.pe.bin` e `linear_fold_v2.pe.bin` de [`backend/tests/fixtures/pe/`](../backend/tests/fixtures/pe/). Use as seções `.text`, algoritmo global e somente opcode. A inspeção lista `.text` e `.altcode` como executáveis. O escore da comparação é 34. [Guia PE](pe-x86-64.md) · [Envelopes da API](contratos.md)
5. **Lote, catálogo e grafo.** Com global e somente opcode, adicione `telemetry_v1_o2`, `telemetry_v2_o2` e `sensor_scale_control_o2` pelo catálogo. Em **Comparar lote**, use limiar `0,45` e confira que o controle fica em grupo próprio. Abra a célula entre as duas versões de telemetria e confira escore 6. No painel **Fluxo de controle x86-64**, carregue o exemplo e gere o grafo. [Guia das integrações](integracoes.md)
6. **P2 e limites.** Prepare a tabela de linhas rolantes, o JSON da função `linear_fold_v1` exportado pelo Ghidra e a comparação GNU AArch64. Para esta última, carregue `telemetry_v1.json` e `telemetry_v2.json` de [`datasets/aarch64/`](../datasets/aarch64/) e compare em global por opcode. O escore esperado é 48. Em outra aba, compare [telemetria](../datasets/fixtures/telemetry_v1_o0.txt) e [controle](../datasets/fixtures/sensor_scale_control_o0.txt) em Smith–Waterman literal. Confirme a cobertura baixa do prólogo comum. [Resultados](resultados.md) · [AArch64 e Ghidra](integracoes.md)

## Fechamento acadêmico

- [x] Reproduzir a suíte, o benchmark e a série de utilidade no commit de referência e registrar as evidências da revisão técnica. [Aceite técnico](aceite-tecnico.md)
- [x] Conferir no histórico do repositório as contribuições de ambos os integrantes.
- [ ] Ensaiar e gravar o vídeo de cinco minutos com participação dos dois integrantes.
- [ ] Confirmar no Moodle o horário e as instruções do T4. A data no calendário é **07/12/2026**.
- [ ] Enviar o link do repositório da organização na atividade e conferir o registro da entrega.
