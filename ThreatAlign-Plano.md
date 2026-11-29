# ThreatAlign — plano de execução

**Status:** plano aprovado por Lucas, com execução autorizada e decisões da TA-01 registradas.

O P0 entrega uma aplicação local que compara dois recortes de instruções Assembly por alinhamento global e local. A entrega inclui traceback auditável, testes com um oráculo independente, fundamentação matemática e experimentos reproduzíveis. A comparação por texto e JSON é o caminho principal. A comparação de ELF x86-64 benignos entra no P0 se a prova de conceito cumprir os critérios da seção 5.

O planejamento parte das 14 seções da [proposta](ThreatAlign-Proposta.md). Na TA-01, o plano de ensino e o calendário assinados de Projeto de Algoritmos (FGA0124), do professor Maurício Serrano, confirmaram o alinhamento de sequências no módulo de programação dinâmica e o **T4 em 7 de dezembro de 2026**. O trabalho exige vídeo de cinco minutos com ambos os integrantes, entrega do link do repositório no Moodle e contribuições graduais dos dois no histórico. [Requisitos acadêmicos](docs/requisitos.md#requisitos-da-entrega-acadêmica) · [SIGAA da UnB](https://sigaa.unb.br/sigaa/public/docente/disciplinas.jsf?siape=1984262)

## 1. Decisões arquiteturais propostas

| Decisão | Aplicação no P0 |
|---|---|
| Núcleo em Python puro | Funções iterativas para Needleman–Wunsch e Smith–Waterman, com matriz completa e traceback. Recebem tokens e pontuação. Podem ser executadas em testes e benchmarks sem API, navegador ou bibliotecas nativas. |
| Serviço de comparação | Converte as entradas em uma sequência canônica, normaliza, verifica orçamento, chama o núcleo e calcula métricas a partir das colunas retornadas. O serviço é compartilhado pelos adaptadores. |
| FastAPI local | Um endpoint `POST /align` e uma página servida na mesma origem, em loopback. Sem banco de dados ou persistência de amostras entre comparações. A interface começa com exemplos JSON do contrato. |
| HTML, CSS e JavaScript | A tela principal tem dois campos de entrada, configurações e resultado lado a lado. A alternativa React + TypeScript oferece tipagem e componentes para fluxos com mais estado, com custo adicional de Node, build e integração. A página estática atende ao fluxo P0 com uma única execução local. |
| Adaptador ELF opcional | LIEF para identificar seções, Capstone para desmontar a região selecionada, em processo isolado. As dependências nativas ficam em um extra de instalação. O núcleo textual é testado sem esse extra. |
| Estrutura mínima | `backend/algorithms/` para o núcleo, `backend/analysis/` para importação, normalização e métricas, `backend/api/` para a aplicação, `frontend/` para a tela, `backend/tests/` para testes, `datasets/`, `benchmarks/` e `docs/` para reprodução e fundamentação. Criar os diretórios conforme as issues avancem. |

**Decisão acadêmica da TA-01.** A formulação do projeto segue a proposta, com maximização e penalidade linear por coluna de lacuna, incluindo lacunas terminais no global. Needleman–Wunsch é a entrega acadêmica central. Smith–Waterman permanece no P0 por decisão do projeto. A modelagem exata vista em aula e as instruções complementares da atividade Moodle permanecem como ressalva acadêmica. [Needleman e Wunsch](https://pubmed.ncbi.nlm.nih.gov/5420325/) · [Smith e Waterman](https://pubmed.ncbi.nlm.nih.gov/7265238/)

## 2. Contrato entre núcleo, adaptadores e interface

| Dado | Convenção proposta |
|---|---|
| Entrada da API | Dois lados independentes, com formato discriminado `text` ou `json`, além de algoritmo, modo de normalização e pontuação. Texto UTF-8 com uma instrução por linha ou JSON com array de strings, uma instrução por elemento. Ignorar linhas vazias em texto e aceitar entradas vazias intencionais. JSON malformado ou elemento fora do esquema produz erro de validação. |
| Sequência canônica | Origem, dialeto, recorte e lista ordenada de instruções. Cada instrução preserva índice no recorte, texto original, mnemônico, tipos de operandos quando disponíveis e endereço opcional. Endereços ELF em string hexadecimal. Identificar cada lado por origem e digest dos dados analisados e, para ELF, registrar também SHA-256 do arquivo, formato, arquitetura, seção, faixa e contagens. |
| Normalização | Uma instrução gera um token. **Literal** aplica a regra documentada de caixa e espaços. **Opcode + tipos** produz mnemônico e tipos em ordem, como `MOV REG, IMM`. **Opcode** mantém só o mnemônico. Definir em TA-01 a gramática Intel x86-64, incluindo comentários, prefixos suportados, registradores, imediatos, memória entre colchetes e separação de operandos. O modo tipado sinaliza a linha/elemento e o operando não reconhecido. Tipo desconhecido produz erro, em vez de correspondência artificial. |
| Núcleo | Recebe duas listas de tokens e três escores inteiros. Default `+2, -1, -2` para correspondência, substituição e lacuna. Limites iniciais `1..100`, `-100..0` e `-100..-1`, respectivamente. Parâmetros fora dessas faixas são recusados. |
| Resultado | Versões do contrato, algoritmo e normalizador, parâmetros, referências aos dois recortes, comprimentos, escore, status, métricas e colunas ordenadas. Cada coluna indica operação e os índices de A/B, com `null` do lado da lacuna. Intervalos `[início, fim)` são baseados em zero sobre os recortes. As colunas apontam para as instruções originais de cada lado. O tempo informado mede apenas a execução do núcleo, incluindo traceback. |
| Erros | Código estável, mensagem em português e campo/posição quando aplicável. Cobrir formato inválido, operando não suportado, escore inválido, arquitetura incompatível, região inválida e orçamento excedido. O erro de orçamento informa tamanhos, teto e como reduzir ou selecionar o recorte. |

Dois exemplos JSON versionados servem de contrato de integração. Um tem alinhamento global com lacuna e outro tem ausência de alinhamento local. Alterações de contrato passam pela dupla com atualização das fixtures e dos testes de consumo. A resposta de comparação já contém a evidência mínima para reproduzir o cálculo. A exportação de um relatório com as entradas e metadados em um arquivo auditável fica no P1.

## 3. Fundamento matemático e critérios do núcleo

Sejam `A` e `B` sequências de tamanhos `n` e `m`. Cada coluna é uma diagonal com `s(a,b)` ou uma lacuna com `g < 0`. O estado `D[i,j]` usa os prefixos de comprimentos `i` e `j`. A lacuna é cobrada por coluna, inclusive nas extremidades do alinhamento global.

| | Needleman–Wunsch | Smith–Waterman |
|---|---|---|
| Interpretação do estado | Melhor escore alinhando integralmente os prefixos | Melhor escore de um alinhamento local terminando nas fronteiras `i,j`, incluindo o alinhamento vazio |
| Bordas | `D[0,0]=0`, `D[i,0]=i·g`, `D[0,j]=j·g` | Primeira linha e coluna zeradas |
| Transição | `max(diagonal + s, cima + g, esquerda + g)` | `max(0, diagonal + s, cima + g, esquerda + g)` |
| Escore e início do traceback | `D[n,m]`, começando em `(n,m)` | Máximo da matriz. Entre máximos positivos, primeira célula em ordem de linhas |
| Fim do traceback | `(0,0)`, inclusive quando passar por escores zero ou negativos | Primeira célula de valor zero, antes de emitir uma coluna nessa célula |

O preenchimento de cada célula consulta apenas predecessores já preenchidos. Entre predecessores ótimos, a ordem é diagonal, cima e esquerda. Para máximo local zero, retornar `no_positive_alignment`, escore `0`, zero colunas e intervalos `null`. Um escore global zero é válido. Se um global possui um lado vazio, os tokens do outro lado viram lacunas e o lado vazio consome `[0,0)`. Se a substituição custar mais que duas lacunas, o modelo pode escolher duas lacunas consecutivas em lados opostos. O teste dedicado deve verificar esse comportamento.

**Prova esperada em TA-02 e TA-03.** Fixar o significado do estado, provar as bordas e usar indução em `i+j`. Toda última coluna válida corresponde a uma das três transições, cada uma estendendo um predecessor viável. No local, o zero permite iniciar um trecho novo e o máximo sobre todos os fins cobre todos os pares de trechos. No traceback, cada passo segue uma igualdade da recorrência, reduz `i+j` e emite uma coluna válida. A soma das colunas reconstruídas devolve o escore ótimo e os índices mantêm a ordem. A formulação de escore linear está detalhada na [proposta](ThreatAlign-Proposta.md#4-algoritmos-centrais).

**Complexidade.** A matriz ocupa `Θ((n+1)(m+1))` posições, incluindo bordas, e o preenchimento tem trabalho proporcional a esse tamanho com comparação de tokens de tamanho limitado. A forma habitual é `Θ(nm)` para lados não vazios. O traceback custa `O(n+m)`. A resposta registra `n·m` células internas avaliadas e a dimensão total alocada separadamente. A matriz completa fica fora da resposta normal.

| Métrica | Regra de aceite |
|---|---|
| Identidade | Número de correspondências de tokens normalizados dividido por todas as colunas, inclusive lacunas. Zero colunas gera `null`. |
| Cobertura de A e B | Tokens consumidos em cada lado divididos pelo tamanho do respectivo recorte antes do alinhamento. Lado vazio gera `null`. Ausência de alinhamento local dá cobertura `0` para lado não vazio. |
| Contagens e escore | Correspondências, substituições e lacunas somam o número de colunas. Recalcular escore a partir dessas operações deve reproduzir o ótimo. |
| Interpretação | Exibir escore junto dos parâmetros, identidade junto das duas coberturas e limites do recorte. Interpretar o resultado como similaridade de instruções naquele modo de normalização. Equivalência semântica, autoria e classificação de malware ficam fora do objetivo. |

## 4. Validação e reprodução

### Corretude algorítmica

- Implementar em testes um oráculo que enumera todos os alinhamentos válidos de entradas pequenas, sem usar o preenchimento ou o traceback do núcleo. Para o global, enumerar caminhos até consumir os dois lados. Para o local, enumerar os alinhamentos globais de todos os pares de fatias contíguas e incluir a solução vazia. Usar um alfabeto de dois tokens, comprimentos de `0` a `4` e pontuações que incluam empates e substituições mais caras que duas lacunas.
- Comparar o escore ótimo ao oráculo. Validar separadamente o desempate, as faixas e os índices crescentes, a ausência de colunas com duas lacunas, o consumo completo dos lados no global e o consumo das fatias retornadas no local. Verificar a simetria do escore com pontuação simétrica. A própria sequência de colunas pode mudar ao trocar os lados.
- Usar fixtures dirigidas para entradas idênticas, inserção, remoção, substituição, lados vazios, entradas sem correspondência e entradas inválidas. Na inserção de `NOP` da proposta, aceitar escore global `10`, seis correspondências, uma lacuna, identidade `6/7` e cobertura de `100%` em ambos os lados. Em `[PUSH, ADD, RET]` e `[NOP, ADD, MOV]`, aceitar escore local `2`, identidade `100%` e cobertura `1/3` por lado.
- Testar em Pytest a passagem de texto e JSON equivalentes pelos três modos. Validar igualdade das colunas quando a entrada for a mesma, preservação dos originais, erros por linha/elemento e recusa pelo orçamento. Fazer teste de integração HTTP e um roteiro manual no navegador com ambos os modos, cobertura, visualização de lacunas e mensagens de erro.

### Experimentos de utilidade

Versionar fixtures sintéticas e programas benignos em C com suas origens, comandos de compilação e manifesto de pares. Usar pelo menos um par de versões aparentadas, uma mesma fonte com `-O0` e `-O2` e um par de programas sem relação conhecida como controle. Definir pares e regiões antes de medir. Contrastar os três modos de normalização, relatar identidade e cobertura e investigar padrões comuns que aparecem no controle. Comparar escores brutos apenas quando parâmetros e comprimentos forem comparáveis. Registrar o ambiente, versões, hashes e resultados obtidos.

Se a PoC de ELF não for aprovada, o protocolo principal usa fixtures Assembly versionadas. Quando houver toolchain para preparar o dataset, usar também listagens de instruções geradas por ferramenta de compilação ou desmontagem fora da aplicação, com comandos e recortes registrados. Atribuir cada conclusão ao tipo de dado efetivamente medido.

### Benchmark e orçamento

- Medir o núcleo isolado para ambos os algoritmos com tamanhos quadrados e retangulares crescentes. Incluir um formato perto do teto, um lado vazio, um caso aceito exatamente no limite e um caso acima dele. Manter escores e regras fixos por série, fazer aquecimento e ao menos cinco repetições, reportar mediana e faixa observada. Medir pico de memória em rodada separada e registrar o método usado e o que ele contabiliza. Publicar comandos e resultados brutos com commit, hardware, SO, versões, sementes e dimensões.
- Usar provisoriamente `250.000` células **alocadas** por comparação, incluindo bordas. Verificar `(n+1)(m+1)` antes de alocar. Para a entrada textual, iniciar com `256 KiB` de corpo, `2.000` instruções por lado e `256` bytes por instrução. Os limites de instruções também limitam as colunas a `n+m`. Limitar a uma comparação ativa no MVP. Recusar excesso com mensagem clara e nunca cortar dados silenciosamente.
- Calibrar o teto na máquina local de referência com o maior caso planejado e séries adversas de dimensões. Metas iniciais de mediana de até `2 s` para o núcleo e pico de memória residente de até `128 MiB` no benchmark. A TA-08 mede e ajusta as cotas. [Ambiente e protocolo de medição](docs/arquitetura.md#orçamento-de-referência)

## 5. Prova de conceito ELF e segurança local

**Janela proposta:** uma sessão reservada do integrante B depois de fechar os contratos. A TA-07 valida o ambiente de compilação e isolamento Linux x86-64, inclusive via WSL2 se disponível e se as cotas forem verificadas. A prova de conceito usa dois ELFs próprios, de fontes C pequenas versionadas, compilados com comandos fixos. Comparar uma seção executável pequena de cada arquivo com `objdump` nos mesmos limites e verificar endereços e tamanhos de instrução, considerando que a grafia do mnemônico pode variar. [Documentação ELF do LIEF](https://lief.re/doc/latest/formats/elf/index.html) · [Tutorial Python do Capstone](https://www.capstone-engine.org/lang_python.html)

O adaptador precisa passar pelos cinco critérios abaixo para entrar na aplicação.

1. Validar ELF x86-64, seção executável selecionada explicitamente, limites da seção contidos no arquivo e região comparável nos dois lados. O resultado identifica uma região ou seção. Fronteiras de função ficam para P1.
2. Registrar SHA-256, arquitetura, formato, nome e índice da seção, endereços e contagens de bytes e instruções. Confirmar a mesma ordem e tipagem em uma amostra de instruções importadas por texto e desmontadas. Reportar região vazia, decodificação interrompida ou consumo incompleto de bytes como erro explícito no P0.
3. Limitar tamanho de arquivo antes do parsing, além de bytes de região, quantidade de instruções e volume de resposta do worker. Executar o parsing e a desmontagem em processo isolado com privilégios mínimos e acesso restrito a arquivos e rede. Demonstrar limites efetivos de CPU/memória e prazo no SO escolhido, encerramento e limpeza dos temporários. O teste de prazo pode usar um worker de teste atrasado.
4. Rejeitar fixture inválida, arquitetura incompatível, seção indisponível e arquivo fora do limite, mantendo a aplicação utilizável após erro ou timeout. Renderizar entradas como texto e manter os arquivos locais como dados inertes.
5. Reexecutar o procedimento a partir do código-fonte e do manifesto em um ambiente documentado. Registrar a decisão da dupla, os dados medidos e o motivo de eventual adiamento.

Se algum critério seguir pendente ao fim da janela, adiar importação binária para depois do P0 e concluir a demonstração com texto e JSON. Na aplicação textual, servir pelo loopback, usar validação de entradas e limites de corpo e de comparação. Toda a demonstração usa amostras benignas controladas, que são apenas lidas como dados.

## 6. Issues propostas

Os identificadores são rascunhos para aprovação. Esforço relativo por integrante. **P** é uma tarefa curta, **M** exige uma ou mais sessões focadas e **G** deve ser quebrada em PRs pequenos. As dependências indicam condições para concluir a issue. Onde indicado, a preparação pode começar antes.

| Issue | Dono · esforço | Depende de | Entrega, teste e aceite |
|---|---|---|---|
| **TA-01 · P0 · Fechar requisitos, arquitetura e contratos** | Dupla · M | Aprovação da dupla | Versionar a primeira versão dos documentos de requisitos, arquitetura e contrato. Registrar a formulação confirmada ou ressalva acadêmica, recortes, gramática, erros, orçamentos provisórios e plataforma. A e B conseguem usar os mesmos exemplos de requisição/resposta para iniciar suas frentes. |
| **TA-02 · P0 · Needleman–Wunsch e prova global** | A · M | TA-01 | Implementar estados, bordas e traceback em núcleo puro. Passar casos vazios, inserção, remoção, substituição, score zero e desempate. Escrever prova e calcular uma matriz pequena à mão para a apresentação. |
| **TA-03 · P0 · Smith–Waterman e prova local** | A · M | TA-01 | Implementar reset, busca da primeira máxima, faixas e traceback. Passar casos com trechos internos, empate de máximos, célula zero e ausência de local positivo. Documentar a prova local e as diferenças para o global. |
| **TA-04 · P0 · Importação e normalização** | B · M | TA-01 | Ler ambos os formatos, preservar originais e produzir os três modos. Testar a equivalência texto/JSON, o exemplo `MOV EAX, 10` e `MOV EBX, 20`, operandos de memória e erros por instrução. |
| **TA-05 · P0 · Serviço e API de comparação** | A · M | TA-02 a TA-04 | Unir as camadas em `POST /align`. Testar a matriz de combinações de algoritmos, formatos e modos, as cotas antes da alocação, métricas, formato dos erros e disponibilidade sem extra ELF. |
| **TA-06 · P0 · Interface de comparação** | B · M | TA-01 para começar, TA-05 para concluir | Desenvolver com os exemplos do contrato. Integrar dois campos, parâmetros, métricas, operações lado a lado, recortes e mensagem de erro. Aceite por roteiro no navegador usando os dois formatos e algoritmos. |
| **TA-07 · P0 condicional · Prova de conceito ELF** | B · M com janela fixa | TA-01 | Preparar dois ELFs benignos e registrar comparação com `objdump`, casos recusados, limites, isolamento e reprodução. A issue termina com resultado documentado, seja integração aprovada ou adiamento. |
| **TA-08 · P0 · Oráculo, CI e benchmark** | A · G | TA-01 para preparar, TA-02, TA-03 e TA-05 para fechar | Consolidar a suíte Pytest, o oráculo e a execução em GitHub Actions com dependências fixadas. Gerar relatório de testes em formato JUnit XML. Registrar dados brutos e resumo do benchmark no ambiente de referência e confirmar o teto com testes perto da fronteira. Medições de tempo ficam fora de asserções frágeis de CI. |
| **TA-09 · P0 condicional · Inspeção e comparação ELF** | B · M | TA-05, TA-06 e TA-07 aprovada | Integrar inspeção, seleção da região e normalização pelo mesmo serviço. Testar dois ELFs do manifesto, equivalência de adaptação e recuperação após erros do worker. Ativar a suíte ELF apenas no ambiente validado. |
| **TA-10 · P0 · Dataset e experimentos de utilidade** | B · M | TA-01 para preparar, TA-05 para medir, TA-09 apenas para a série via aplicação ELF | Versionar corpus, comandos e pares. Executar o protocolo em fixtures e registrar tabelas com os três modos. Reexecutar com ELF se disponível. Explicar pelo menos um caso que ilustre a limitação da normalização ou cobertura. |
| **TA-11 · P0 · Revisão cruzada e entrega** | Dupla · M | TA-06, TA-08, TA-10 e decisão TA-07 | Conferir a relação dos requisitos com testes e demais evidências. Publicar no README o índice dos artefatos da versão entregue. Reproduzir em ambiente limpo, revisar provas, testar a interface e validar resultados. Gravar o vídeo de cinco minutos com ambos, conferir os commits da dupla e entregar o link do repositório da organização na atividade do Moodle. Se TA-09 entrar na apresentação, exigir seu aceite antes do ensaio final. |
| **TA-12 · P1 · Laboratório visual** | A · M | P0 aceito | Exibir matriz pequena e passos do traceback da execução real. Uma fixture compara os passos exibidos ao resultado do núcleo. Fixar orçamento visual próprio. |
| **TA-13 · P1 · Relatório JSON exportável** | B · M | P0 aceito | Exportar entradas ou referências suficientes para reproduzir, recortes, parâmetros, versões, métricas, colunas e limitações em esquema versionado. Uma reexecução a partir do relatório reproduz os campos determinísticos. HTML/Markdown fica opcional. |
| **TA-14 · P1 · PE x86-64** | B · M | P0 aceito e adaptador nativo validado | Adicionar PE com fixture benigna, testes de região e os mesmos critérios de isolamento e metadados aplicados ao ELF. |
| **TA-15 · P1 · Comparação por funções** | B · M | P0 aceito e TA-09 | Usar fronteiras justificadas por fontes como símbolos, verificadas em binários de teste. Mostrar a origem das fronteiras e manter seleção de seção quando elas estiverem indisponíveis. |
| **TA-16 · P1 · Matriz de similaridade e séries automatizadas** | Dupla · G | P0 aceito e TA-08 | Comparar lote limitado, abrir cada alinhamento e testar limites por par e por lote. Escolher e documentar a métrica visual. Automatizar a coleta de séries para gerar os mesmos formatos do benchmark P0. |
| **TA-17 · P2 · Escalabilidade do alinhamento** | A · G | P0 aceito e TA-08 | Avaliar linhas rolantes para escore sem traceback e outros esquemas de pontuação. Justificar a mudança com métricas e verificar scores na interseção com o núcleo de referência. |
| **TA-18 · P2 · Integrações e análise exploratória** | Dupla · G | P0 aceito, dependências conforme expansão | Abrir issues específicas para Ghidra, arquiteturas adicionais, catálogo com origem/licença, agrupamento ou grafos de fluxo de controle, cada uma com fixture, utilidade e limites próprios. |

### Sequência de execução da dupla

| Marco | A | B | Ponto de integração |
|---|---|---|---|
| 1. Contrato e escopo | Fechar a formulação e as fixtures em conjunto | Fechar o formato de instruções e os exemplos da API em conjunto | Contrato legível por ambos, exemplos com resultado esperado e itens da rubrica registrados |
| 2. Frentes paralelas | Algoritmos, provas e esqueleto do oráculo | Importação, normalização e primeira tela com fixtures | Intercâmbio de entradas e resposta de exemplo, seguido de uma primeira chamada da interface à API |
| 3. Integração e evidências | Serviço, testes integrados, CI e benchmark | Fechar interface, preparar dataset e reservar a janela da PoC ELF | Comparação de ponta a ponta por texto/JSON e decisão ELF em item próprio |
| 4. Entrega | Conferir provas e medir limites finais | Reproduzir experimentos e caso de demonstração | Revisar o PR do outro, rodar a partir de instalação limpa e ensaiar |

**Caminho crítico P0:** TA-01 → núcleo TA-02/03 e importação TA-04 → TA-05 → conclusão de TA-06, TA-08 e TA-10 → TA-11. A inicia TA-02 e TA-03 com o mesmo contrato. B pode trabalhar em TA-06 com respostas pré-gravadas e preparar TA-10 antes da integração. A janela de TA-07 precisa terminar antes do ensaio e sua decisão fecha o roteiro. A integração nativa TA-09 depende dessa decisão e fica fora do caminho crítico textual.

A mantém `algorithms/`, `api/` e `benchmarks/`. B mantém `analysis/` para adaptadores e normalização, `frontend/` e `datasets/`. Combinar na TA-01 a responsabilidade por métricas e tipos comuns para evitar edição concorrente. Cada integrante abre PRs curtos por issue e revisa o PR do outro. Dividir as provas, exemplos, instruções e resultados em documentos com donos claros, deixando a edição do README final para um único PR.

## 7. Artefatos do projeto

Os artefatos P0 são produzidos junto das issues que geram a informação ou evidência. Os caminhos abaixo são propostos para a fase de execução. Os responsáveis escrevem ou geram os artefatos e fazem revisão cruzada antes de fechar a issue.

| Artefato e local proposto | Geração e responsável | Critério de aceite |
|---|---|---|
| **Documento de requisitos** · `docs/requisitos.md` | B redige e A revisa na TA-01. A dupla atualiza quando houver decisão de escopo. | Registra escopo e prioridades, requisitos funcionais e não funcionais com IDs, critérios observáveis e itens da rubrica confirmados ou pendentes. Cada requisito P0 aponta para sua issue e para o teste ou evidência que o verifica. |
| **Documento de arquitetura** · `docs/arquitetura.md` | A redige e B revisa na TA-01. Atualizar o fluxo integrado em TA-05/06 e registrar a decisão ELF em TA-07/09. | Apresenta um diagrama de componentes e fluxo de dados, responsabilidades entre camadas, pontos onde se aplicam as cotas e decisões justificadas sobre frontend e extração. A dupla consegue identificar os pontos de integração a partir do documento. |
| **Contrato e exemplos de API** · `docs/contratos.md`, `backend/tests/fixtures/` e esquema OpenAPI gerado | Dupla define formato e exemplos na TA-01. A confere o esquema e os exemplos contra o endpoint na TA-05. | Exemplos de sucesso e erro correspondem ao contrato usado pela interface. Incluem lacuna global e ausência local. Tipos, coordenadas, métricas e versões são verificáveis no teste de integração. |
| **Fundamentação algorítmica** · `docs/algoritmos.md` | A elabora em TA-02/03. B revisa a explicação e refaz o exemplo. | Documenta recorrências, bordas, prova de corretude, desempates, traceback, complexidade e um exemplo resolvido com matriz pequena. O exemplo coincide com o resultado de uma fixture. |
| **Suíte de testes e relatório de execução** · `backend/tests/`, workflow de CI e JUnit XML da execução | A mantém testes do núcleo e API. B escreve testes de importação e o roteiro de interface. TA-08 consolida as suítes e gera o relatório de CI. | Testes unitários e de integração, oráculo e casos de fronteira rodam com comando documentado e em CI. O relatório de CI tem referência ao commit e resultados por teste. A execução da suíte ELF depende do aceite da TA-09 e do ambiente validado. |
| **Registro da prova de conceito ELF** · `docs/poc-elf.md` | B produz ao encerrar TA-07. A confere a evidência. | Registra comandos, ambiente, seções testadas, resultado da comparação independente, cotas e decisão de integrar ou adiar. O registro inclui o motivo de eventual adiamento. |
| **Dataset e manifesto de reprodução** · `datasets/` | B prepara na TA-10, com fontes C benignas, fixtures, comandos e manifesto. | Cada par identifica origem, região, configuração de compilação e hashes dos arquivos usados. A dupla consegue localizar ou regenerar os dados usados nos experimentos. |
| **Resultados experimentais e benchmarks** · `docs/resultados.md` e dados brutos em formato tabular | A gera benchmark e metadados de ambiente na TA-08. B gera os resultados de utilidade na TA-10. | Tabelas e gráficos podem ser rastreados aos dados brutos, ao commit e aos parâmetros. O documento registra os resultados observados e as limitações. |
| **Documentação de uso e demonstração** · `README.md` e `docs/demonstracao.md` | B monta o guia e o roteiro. A valida instalação, testes e reprodução em ambiente limpo na TA-11. | O README indica como instalar, executar, testar e repetir os experimentos. O roteiro do vídeo de cinco minutos prevê a participação dos dois integrantes, entradas e resultados esperados e o fluxo alternativo se ELF for adiado. |

Na TA-11, o README referencia os documentos, os comandos de geração e a execução de CI que validou o commit entregue. A revisão segue o caminho **requisito → issue → teste ou evidência**, usando o próprio documento de requisitos. A exportação JSON de uma comparação para o usuário segue como artefato do produto em P1, na TA-13.

## 8. Aceite da entrega e demonstração

O P0 está pronto para a entrega quando todos os itens abaixo tiverem evidência registrada.

- A dupla consegue instalar e iniciar o projeto localmente a partir de um clone limpo, executar a suíte textual e repetir os comandos de benchmark e do dataset documentados.
- A interface aceita texto e JSON, os três modos de normalização e ambos os algoritmos pelo mesmo fluxo. Identidade, coberturas, escore, recortes, operações e originais permitem identificar a evidência por coluna. Repetir as mesmas entradas e parâmetros reproduz escore, métricas de alinhamento, colunas e intervalos. A latência pode variar.
- O núcleo passa no oráculo independente, nos testes de reconstrução e nos casos-base e de desempate. A documentação apresenta estados, recorrências, invariantes do traceback e complexidade.
- O sistema recusa entradas inválidas ou acima dos limites configurados com mensagem utilizável e prova que o teto foi aplicado antes da alocação. O benchmark e o experimento de utilidade apresentam resultados medidos, comandos e ambiente.
- A dupla registra o parecer da PoC e consegue demonstrar o caminho textual em qualquer caso. Quando a interface oferecer ELF, TA-09 está aceita no ambiente de referência.
- O README referencia os artefatos P0. A partir dos IDs do documento de requisitos, a dupla consegue localizar os testes ou evidências correspondentes e a execução de CI do commit entregue.
- O fechamento acadêmico inclui vídeo de cinco minutos com os dois integrantes, histórico com contribuições graduais de ambos e envio do link do repositório na atividade T4 do Moodle. O calendário marca o T4 para **07/12/2026**.

**Roteiro de cinco minutos.** A apresenta o problema e mostra a programação dinâmica com uma matriz pequena até `1:45`. Usa a inserção de `NOP` para explicar o escore 10, a identidade de 85,7% e a cobertura total. B demonstra global e local até `3:15` com o caso em que apenas `ADD` coincide e explica por que os 100% de identidade aparecem junto de cobertura de 1/3. Até `4:30`, B mostra o efeito da normalização em um par benigno e os resultados medidos. Se ELF tiver sido aceito, as duas seções podem ser o par dessa etapa. Até `5:00`, a dupla resume a evidência de corretude e a principal limitação observada.

## 9. Riscos e decisões pendentes

| Risco | Efeito | Tratamento e responsável |
|---|---|---|
| Divergência da formulação ensinada | A atividade pode especificar variante diferente | Preservar a ressalva da TA-01. Se o material da turma exigir outra variante, revisar recorrência, prova e fixtures em conjunto. **Dupla** |
| Traceback ou métrica incorreta em empates e vazios | Escore aparentemente correto com evidência inconsistente | Oráculo independente, reexecução do escore, testes de ordem e intervalos e fixtures de empate. **A** |
| Estouro de memória ou resposta grande | Runtime instável perto do limite ou com entradas muito assimétricas | Cotas combinadas, validação pré-alocação, benchmark de borda e teste de recuperação. **A** |
| Parsing nativo instável, parcial ou indisponível | Extração imprecisa, falha de demonstração ou uso excessivo de recursos | Janela fixa, comparação independente, isolamento verificável e caminho textual preparado desde o início. **B** |
| Normalização e código comum elevam identidade | Interpretação excessiva da evidência de um trecho | Exibir cobertura, recortes e parâmetros, incluir pares de controle e testar manual/ELF quando aplicável. **B** |
| Compilação e ambiente mudam os dados | Experimentos difíceis de reproduzir ou comparar | Manifesto com versões, parâmetros de compilação, regiões e hashes. Fixar versões usadas no ambiente de referência. **B** |
| Acoplamento e carga desequilibrada | Atraso por espera da API ou por disputa de arquivos | Interface começa com fixtures, A prepara CI e oráculo, B reserva janela ELF, revisão cruzada desde o primeiro PR. Se a janela apertar, preservar as evidências P0 antes de puxar P1. **Dupla** |

## 10. Parecer dos três papéis e fechamento da TA-01

- **Planejador.** Definiu o fluxo mínimo, contratos de integração, condições da PoC, backlog e duas frentes de trabalho.
- **Revisor.** Conferiu a formulação e o traceback. Pediu distinção entre zero global e ausência local, oráculo enumerativo, limites para entradas assimétricas e evidência de isolamento e cobertura da região ELF. Os ajustes estão incorporados nas seções 2 a 5.
- **Aprovador.** Consolidou o P0 textual com auditoria pela própria resposta da aplicação, a exportação em P1 e o aceite separado do adaptador ELF. O parecer é favorável à submissão do plano para decisão da dupla.

Lucas aprovou o plano e a execução da TA-01 foi autorizada. Os [requisitos](docs/requisitos.md), a [arquitetura](docs/arquitetura.md), o [contrato](docs/contratos.md) e a [fixture de referência](backend/tests/fixtures/ta01-align.json) formam a base das próximas issues. A TA-01 registra as regras acadêmicas verificadas, as ressalvas sobre a formulação de aula e a atividade Moodle e as metas iniciais do ambiente de gravação. A validação ELF segue na TA-07 e as medições na TA-08.
