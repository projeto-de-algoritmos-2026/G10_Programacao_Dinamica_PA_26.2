# Demonstração do ThreatAlign

O vídeo de cinco minutos apresenta o alinhamento de instruções e as expansões de P1 e P2. Abra a aplicação conforme o [README](../README.md) e deixe os exemplos preparados em abas separadas. Para mostrar ELF e PE ao vivo, use o servidor em Linux x86-64 com Landlock, seccomp e Capstone. O [registro do aceite técnico](aceite-tecnico.md) vincula as evidências ao commit validado.

## Roteiro de cinco minutos

| Tempo | Pessoa | Demonstração |
|---|---|---|
| 0:00–0:20 | Integrante A | Apresentar o problema e mostrar como a normalização transforma cada instrução em um token comparável. |
| 0:20–1:20 | Integrante A | Em **Global · Inserção NOP**, mostrar a [recorrência e a matriz resolvida](algoritmos.md). Explicar diagonal, lacunas e consumo dos dois recortes. O escore é 10, a identidade é 85,7% e ambas as coberturas são 100%. Comparar com **Local · Trecho ADD**, que obtém escore 2 e identidade 100% sobre apenas 33,3% de cada recorte. |
| 1:20–1:55 | Integrante A | Voltar ao exemplo global. No laboratório visual, avançar para o passo que corresponde à lacuna de `NOP`. Mostrar o JSON exportado e o resultado `reproducible: true` da reexecução preparada. |
| 1:55–2:40 | Integrante B | Mostrar os dois binários benignos da TA-07 em `.text`. Selecionar `linear_fold_v1` e `linear_fold_v2`, apontar `SHT_SYMTAB` na trilha de auditoria e mostrar que a seção inteira também pode ser selecionada. Mostrar uma resposta já preparada de inspeção PE com `.text` e `.altcode`. |
| 2:40–3:25 | Integrante B | No mapa de calor, abrir o par das versões de telemetria. Mostrar os dois grupos do lote com limiar `0,45` e o grafo de exemplo, que tem quatro blocos e cinco arestas. |
| 3:25–4:10 | Integrante B | Mostrar na [tabela de desempenho](resultados.md#escalabilidade-e-pontuação-ta-17) que o escore é preservado com duas linhas e que as células alocadas caem de 250.000 para 1.000 no caso `499 × 499`. Apontar a comparação AArch64 e o JSON exportado do Ghidra nas abas preparadas. |
| 4:10–5:00 | Ambos | A explica o papel da prova e do oráculo. B mostra o controle de telemetria versus leitura de sensor, com identidade local de 100% e cobertura de 31,3% e 27,8%. Encerrar apontando o índice de artefatos e as limitações da similaridade estrutural. |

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
