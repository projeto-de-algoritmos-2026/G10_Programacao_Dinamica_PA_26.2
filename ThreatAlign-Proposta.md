# ThreatAlign — Binary Similarity & Malware Analysis Engine

> Different binaries. Hidden similarities.

**Proposta de projeto — Projeto de Algoritmos | Programação Dinâmica**

## 1. Visão geral

O ThreatAlign é uma ferramenta local de análise estática de similaridade entre executáveis. Seu objetivo é identificar correspondências estruturais entre sequências de instruções de máquina, mesmo quando os arquivos possuem hashes distintos, por meio de algoritmos de alinhamento de sequência implementados com programação dinâmica.

A pergunta central é: **dois executáveis diferentes compartilham regiões de código semelhantes, e quais evidências sustentam essa conclusão?**

A ferramenta terá aplicações em engenharia reversa, comparação de versões compiladas, investigação de malware e auditoria de software. Não será um antivírus, não executará amostras e não classificará automaticamente um programa como malicioso.

A proposta preserva a identidade dos trabalhos anteriores do grupo: aplicação concreta (Simulador de Colapso de Internet), interatividade (DeepSpace: Mission Control) e auditabilidade (RankLab).

## 2. Objetivos

- Implementar e explicar o alinhamento de sequência iterativo por programação dinâmica.
- Comparar sequências de instruções extraídas de executáveis ou importadas diretamente.
- Identificar correspondências, substituições e lacunas, com reconstrução do alinhamento ótimo.
- Oferecer diferentes níveis de normalização de instruções e demonstrar seus efeitos.
- Produzir resultados reproduzíveis, com parâmetros explícitos e limitações documentadas.
- Avaliar corretude, complexidade, desempenho e utilidade em um conjunto de dados controlado.

## 3. Fluxo da aplicação

```mermaid
flowchart TD
    A[Amostra A] --> C[Extração estática de instruções]
    B[Amostra B] --> C
    I[Sequências importadas diretamente] --> D[Normalização]
    C --> D
    D --> E[Seleção do algoritmo e pontuação]
    E --> F[Programação dinâmica]
    F --> G[Reconstrução do alinhamento]
    G --> H[Métricas, evidências e relatório]
```

### 3.1 Importação e extração

O usuário poderá importar dois executáveis suportados ou fornecer sequências Assembly em texto/JSON. O caminho direto por sequências deve funcionar independentemente do suporte a binários.

Para o MVP, priorizar ELF x86-64 simples e benignos. Usar LIEF para interpretar seções executáveis e Capstone para desmontar instruções. Não interpretar indiscriminadamente todo o arquivo como código. Quando não houver fronteiras de funções confiáveis, identificar explicitamente a análise como sendo de uma região ou seção, sem alegar recuperação completa das funções.

Registrar arquitetura, formato, hash SHA-256, seção/região analisada, endereço e quantidade de instruções. Rejeitar entradas inválidas, arquiteturas incompatíveis e arquivos que excedam os limites configurados.

### 3.2 Normalização

A normalização permite comparar instruções em diferentes níveis de abstração:

| Instrução original | Opcode e tipos de operandos | Apenas opcode |
|---|---|---|
| `MOV EAX, 10` | `MOV REG, IMM` | `MOV` |
| `MOV EBX, 20` | `MOV REG, IMM` | `MOV` |
| `ADD ECX, 5` | `ADD REG, IMM` | `ADD` |
| `PUSH RBP` | `PUSH REG` | `PUSH` |

Modos sugeridos: literal, opcode + tipos de operandos e somente opcode. Preservar referências às instruções originais para auditoria. Normalizações agressivas podem aumentar falsos positivos e não estabelecem equivalência semântica.

### 3.3 Alinhamento

Exemplo de entrada:

```text
A = PUSH MOV MOV ADD POP RET
B = PUSH MOV MOV ADD NOP POP RET
```

Resultado possível:

```text
A: PUSH MOV MOV ADD  —  POP RET
   |    |   |   |       |   |
B: PUSH MOV MOV ADD NOP POP RET
```

Há seis correspondências e uma lacuna, com identidade de 6/7 = 85,7%. A comparação por posição seria prejudicada pelo deslocamento após a inserção; o alinhamento permite recuperar a correspondência.

## 4. Algoritmos centrais

Implementar os algoritmos abaixo manualmente, de forma iterativa, sem delegar o cálculo de alinhamento a bibliotecas externas. LIEF e Capstone são ferramentas auxiliares de extração, não implementações do algoritmo acadêmico.

### 4.1 Needleman–Wunsch — alinhamento global

Compara integralmente as duas sequências. É adequado para versões de uma mesma função ou regiões de tamanho limitado.

Sejam A e B sequências de tamanhos n e m. Para uma pontuação de correspondência/substituição s(a,b) e penalidade de lacuna g < 0:

```text
D[0][0] = 0
D[i][0] = i * g
D[0][j] = j * g
D[i][j] = max(
    D[i-1][j-1] + s(A[i-1], B[j-1]),
    D[i-1][j] + g,
    D[i][j-1] + g
)
```

O resultado ótimo é D[n][m]. Reconstruir o alinhamento por traceback até a origem, usando uma política determinística de desempate documentada.

### 4.2 Smith–Waterman — alinhamento local

Identifica uma região de alta similaridade dentro de sequências maiores. É útil para investigar trechos compartilhados entre programas distintos.

```text
D[i][0] = D[0][j] = 0
D[i][j] = max(
    0,
    D[i-1][j-1] + s(A[i-1], B[j-1]),
    D[i-1][j] + g,
    D[i][j-1] + g
)
```

O resultado é o maior valor da matriz. Reconstruir a partir da célula máxima até uma célula de valor zero. Se o melhor valor for zero, retornar ausência de alinhamento local positivo.

### 4.3 Pontuação e complexidade

Configuração inicial sugerida: correspondência +2, substituição -1, lacuna -2. Permitir ajustes validados pelo usuário. Ambos os algoritmos têm tempo O(nm) e espaço O(nm) na implementação convencional com matriz completa e traceback. Uma versão de pontuação sem reconstrução pode usar O(min(n,m)) de espaço como expansão opcional.

Explicar a recorrência, casos-base, subestrutura ótima, preenchimento iterativo e prova de corretude. A definição de alinhamento global deve ser conferida com o material da disciplina; Smith–Waterman é uma extensão proposta, não uma exigência confirmada do professor.

## 5. Métricas e interpretação

| Métrica | Definição |
|---|---|
| Pontuação ótima | Valor obtido pela recorrência, dependente dos parâmetros |
| Identidade | Correspondências exatas / colunas do alinhamento, incluindo lacunas |
| Substituições | Colunas com dois tokens diferentes |
| Lacunas | Colunas com token em apenas uma sequência |
| Cobertura A/B | Tokens de cada sequência presentes no alinhamento / tamanho da sequência original |
| Tempo | Duração medida da execução do algoritmo |
| Células processadas | Quantidade de estados avaliados |

Para alinhamentos vazios, documentar a convenção de métricas indefinidas. Exibir identidade junto à cobertura, sobretudo no alinhamento local: um trecho minúsculo com 100% de identidade não implica que dois arquivos sejam iguais. Pontuações brutas não devem ser comparadas diretamente entre pares de tamanhos diferentes sem uma regra explícita de normalização. Similaridade não é probabilidade de malware nem prova de autoria ou equivalência funcional.

## 6. Interface proposta

### Sample Inspector
- Importação local, metadados, hashes, arquitetura, seções e instruções disponíveis.
- Seleção de regiões para comparação.

### Binary Comparison
- Comparação lado a lado, destaque de correspondências, substituições e lacunas.
- Escolha entre alinhamento global e local, normalização e parâmetros de pontuação.
- Métricas, cobertura e referências às instruções originais.

### DP Laboratory
- Entrada manual de pequenas sequências, visualização da matriz de programação dinâmica, preenchimento e traceback.
- Comparação do comportamento global e local.
- Limitar o rastreamento visual a entradas pequenas para não comprometer desempenho.

### Similarity Matrix (expansão)
- Comparação de várias amostras ou funções, com mapa de calor e acesso aos alinhamentos individuais.
- Identificação exploratória de grupos semelhantes; sem classificação conclusiva de famílias.

### Investigation Report
- Exportação JSON com metadados, parâmetros, versões dos algoritmos, métricas, alinhamento, regiões analisadas e limitações.
- Exportação HTML/Markdown opcional para compartilhamento.

## 7. Arquitetura sugerida

| Camada | Tecnologia proposta |
|---|---|
| Backend e algoritmos | Python |
| API local | FastAPI |
| Parsing de binários | LIEF |
| Desmontagem | Capstone |
| Frontend | React + TypeScript (ou HTML/CSS/JS se reduzir o escopo) |
| Testes | Pytest; testes de frontend conforme a stack |
| CI | GitHub Actions |

```text
threatalign/
├── backend/
│   ├── algorithms/
│   │   ├── needleman_wunsch.py
│   │   ├── smith_waterman.py
│   │   └── scoring.py
│   ├── analysis/
│   │   ├── extractor.py
│   │   ├── disassembler.py
│   │   ├── normalizer.py
│   │   └── similarity.py
│   ├── reports/
│   ├── api/
│   └── tests/
├── frontend/
├── datasets/
├── benchmarks/
├── docs/
└── README.md
```

Separar funções algorítmicas puras das bibliotecas de parsing, API e interface. Definir contratos de entrada/saída antes de integrar as camadas. A estrutura é uma proposta, não uma obrigação de criar todos os módulos antecipadamente.

## 8. Escopo e prioridades

### P0 — MVP acadêmico
- [ ] Contratos de sequências, pontuação e resultados.
- [ ] Needleman–Wunsch e Smith–Waterman iterativos, com traceback.
- [ ] Testes unitários e validação de entradas.
- [ ] Importação textual/JSON e normalização.
- [ ] Extração estática de regiões de ELF x86-64 benignos, se viável após uma prova de conceito.
- [ ] Interface local de comparação e métricas.
- [ ] Dataset benigno e experimentos reproduzíveis.
- [ ] Documentação de corretude, complexidade e limitações.

### P1 — Projeto completo
- [ ] Laboratório visual de programação dinâmica.
- [ ] Exportação de relatórios auditáveis.
- [ ] Suporte a PE x86-64.
- [ ] Comparação por funções quando houver fronteiras confiáveis.
- [ ] Matriz de similaridade entre amostras e benchmarks automatizados.

### P2 — Expansões futuras
- [ ] Integração com Ghidra e outras arquiteturas.
- [ ] Catálogo de sequências de referência previamente extraídas.
- [ ] Agrupamento exploratório de amostras e análise de grafos de fluxo de controle.
- [ ] Otimizações de memória, avaliação de pontuações alternativas e escalabilidade.

Não implementar P2 antes de validar P0. Caso a extração binária comprometa a entrega, manter a comparação de sequências importadas como núcleo funcional e documentar a limitação.

## 9. Validação experimental

Criar pequenos programas benignos em C, com fontes e comandos de compilação versionados. Usar fixtures sintéticas para verificar casos matemáticos conhecidos. Não depender de malwares reais.

| Experimento | Objetivo |
|---|---|
| Sequências idênticas | Verificar identidade de 100% para entradas não vazias |
| Inserções, remoções e substituições | Validar traceback e pontuação |
| Sequências vazias e empates | Validar casos-base e determinismo |
| Trecho comum em sequências diferentes | Demonstrar alinhamento local e cobertura |
| Mesma fonte com pequenas alterações | Avaliar sensibilidade às mudanças |
| Mesma fonte com compiladores/otimizações diferentes | Investigar limitações frente à compilação (-O0, -O2) |
| Programas sem relação conhecida | Investigar falsos positivos e padrões comuns |
| Tamanhos crescentes | Medir tempo, células e memória, relacionando à complexidade O(nm) |

Para entradas pequenas, comparar pontuações com um oráculo independente por enumeração de alinhamentos ou implementação de referência usada exclusivamente nos testes. Verificar que o traceback reproduz a pontuação ótima e preserva a ordem dos tokens. Separar corretude algorítmica de eficácia em similaridade de binários. Registrar versões, parâmetros, sementes quando aplicáveis e ambiente dos benchmarks. Não inventar resultados antes dos experimentos.

## 10. Segurança e limitações

- Operar localmente, sem executar amostras nem enviá-las a serviços externos.
- Tratar binários como dados não confiáveis: processamento isolado com privilégios mínimos, limites de tamanho/tempo/memória e limpeza de temporários; manter bibliotecas atualizadas.
- Estabelecer limites de células da matriz antes de alocar memória. Para entradas grandes, pedir seleção de região ou recusar com mensagem clara; não truncar silenciosamente.
- Não prometer detecção de malware, equivalência semântica ou recuperação completa de funções.
- Compiladores, otimizações, bibliotecas compartilhadas e instruções comuns podem alterar ou inflar a similaridade.
- Restringir o MVP a arquiteturas comparáveis e amostras benignas controladas; qualquer catálogo futuro deve usar dados de origem e licença documentadas.

## 11. Roteiro sugerido de implementação e divisão de trabalho

| Etapa | Entrega | Responsabilidade sugerida |
|---|---|---|
| 1 | Definição de contratos, escopo e fixtures | Dupla |
| 2 | Algoritmos, traceback, testes e prova de corretude | Integrante A |
| 3 | Importação, normalização e prova de conceito de extração ELF | Integrante B |
| 4 | API, integração e interface de comparação | Dupla, com tarefas paralelas |
| 5 | Dataset, benchmarks, relatórios e laboratório visual conforme prioridade | Dupla |
| 6 | Revisão cruzada, documentação, demonstração e entrega | Dupla |

Os integrantes e prazos devem ser definidos em conjunto. Recomenda-se trabalhar com issues pequenas, critérios de aceite explícitos, PRs revisados e CI, seguindo o padrão dos trabalhos anteriores.

## 12. Roteiro de demonstração

1. Comparar duas sequências manualmente e mostrar o efeito de uma inserção.
2. Demonstrar o preenchimento da matriz e o traceback do algoritmo iterativo.
3. Comparar dois executáveis benignos compilados a partir de versões relacionadas.
4. Alternar entre alinhamento global e local e níveis de normalização.
5. Mostrar um caso de alta identidade local com baixa cobertura e discutir a limitação.
6. Apresentar testes, análise assintótica, resultados experimentais e relatório exportado, se implementado.

## 13. Referências iniciais

- Needleman, S. B.; Wunsch, C. D. (1970). *A general method applicable to the search for similarities in the amino acid sequence of two proteins*. https://doi.org/10.1016/0022-2836(70)90057-4
- Smith, T. F.; Waterman, M. S. (1981). *Identification of common molecular subsequences*. https://doi.org/10.1016/0022-2836(81)90087-5
- [LIEF](https://github.com/lief-project/LIEF) — parsing de executáveis.
- [Capstone](https://github.com/capstone-engine/capstone) — disassembler.
- [BinDiff](https://github.com/google/bindiff), [Diaphora](https://github.com/joxeankoret/diaphora) e [Ghidra](https://github.com/NationalSecurityAgency/ghidra) — ferramentas relacionadas, não equivalentes à proposta.
- Trabalhos anteriores: [Grafos](https://github.com/projeto-de-algoritmos-2026/G10_Grafos_PA-26.2), [Greedy](https://github.com/projeto-de-algoritmos-2026/G10_Greedy_PA-26.2), [Dividir e Conquistar](https://github.com/projeto-de-algoritmos-2026/G10_Dividir-e-Conquistar_PA-26.2).

## 14. Instruções para o Codex — fase de planejamento

Utilize este documento como proposta inicial e fonte de requisitos para planejar a execução. **Nesta fase, não implemente o projeto nem instale dependências sem autorização.**

1. Inspecione o repositório atual, arquivos de instruções e eventuais requisitos oficiais da disciplina. Não suponha que o repositório esteja vazio ou que requisitos ausentes estejam confirmados.
2. Identifique ambiguidades, dependências, riscos e decisões arquiteturais pendentes, sobretudo a definição acadêmica de alinhamento, limites da matriz e extração de regiões de código.
3. Proponha uma arquitetura mínima e contratos de dados para o MVP. Compare alternativas de frontend e justifique a escolhida.
4. Organize um backlog por prioridade (P0/P1/P2), com dependências, entregáveis, critérios de aceite, testes e estimativa relativa de esforço. Indique o caminho crítico e tarefas paralelizáveis entre dois integrantes.
5. Proponha uma prova de conceito pequena para LIEF/Capstone usando binários benignos e uma alternativa caso a extração seja inviável.
6. Elabore um plano de validação algorítmica, benchmarks, segurança local e demonstração acadêmica.
7. Use um processo de revisão: agente planejador elabora a proposta, revisor verifica aderência ao algoritmo, riscos e escopo, aprovador consolida e registra ressalvas. Se a infraestrutura não oferecer agentes separados, execute essas etapas como revisões explícitas e não alegue que houve execução multiagente independente.
8. Entregue o plano consolidado em Markdown, incluindo decisões propostas, issues sugeridas e perguntas essenciais para a dupla. Aguarde aprovação antes de iniciar implementação ou publicar issues/PRs.

**Critério de sucesso:** uma aplicação funcional e reproduzível em que programação dinâmica seja o núcleo do problema, com evidências claras de corretude e limitações honestas, e não apenas um visualizador de matrizes ou um wrapper de ferramentas existentes.
