# ThreatAlign — requisitos

**TA-01 · Revisão 1.** Base para desenvolvimento e revisão cruzada da dupla após a aprovação do plano por Lucas e a autorização de execução. A [proposta](../ThreatAlign-Proposta.md) define o problema e o [plano de execução](../ThreatAlign-Plano.md) define as prioridades e as issues.

## Objetivo e escopo

Uma pessoa fornece dois recortes de instruções e escolhe como compará-los. O sistema mostra quais instruções se correspondem, onde aparecem substituições ou lacunas e quanto de cada recorte o alinhamento cobre. A análise serve para comparar a estrutura das instruções segundo a normalização e a pontuação escolhidas. Classificação de malware, equivalência funcional e atribuição de autoria estão fora do escopo.

- **P0 obrigatório.** Comparação local por texto e JSON, Needleman–Wunsch e Smith–Waterman iterativos, traceback, três modos de normalização, interface de comparação e evidências acadêmicas e experimentais. O P0 termina na TA-11.
- **P0 condicional.** Inspeção e análise de regiões de ELF x86-64 benignos na TA-09, após a prova de conceito da TA-07. Texto e JSON permitem concluir o P0 caso a extração seja adiada.
- **P1 e P2.** Laboratório visual, exportação de relatórios, PE, funções e comparação em lote são expansões P1. Escalabilidade, novas arquiteturas e integrações ficam em P2, conforme o plano.

## Requisitos funcionais

| ID | Requisito | Critério observável | Issue e evidência planejada |
|---|---|---|---|
| **RF-01** | Importar dois recortes independentemente em texto UTF-8 ou JSON de strings no dialeto Intel x86-64. | Texto e JSON equivalentes produzem os mesmos tokens e alinhamentos. `[]` e texto vazio são entradas intencionais válidas. A posição de origem é preservada. | TA-04 e TA-05 · testes de formatos, vazios e equivalência |
| **RF-02** | Oferecer normalização literal, opcode com tipos de operandos e somente opcode. | `MOV EAX, 10` e `MOV EBX, 20` se distinguem no modo literal e coincidem como `MOV REG, IMM` no tipado e `MOV` no modo opcode. Tipos fora da gramática têm diagnóstico posicional. | TA-04 · testes de tokens, operandos e gramática |
| **RF-03** | Alinhar globalmente com Needleman–Wunsch, usando pontuação configurável. | O traceback consome os dois recortes. A inserção de `NOP` no exemplo da proposta gera escore `10`, identidade `6/7` e cobertura total com os escores padrão. Escores globais zero ou negativos continuam válidos. | TA-02 e TA-08 · prova, fixture global e oráculo |
| **RF-04** | Alinhar localmente com Smith–Waterman, usando pontuação configurável. | Um máximo positivo fornece os intervalos alinhados. Um máximo zero produz `no_positive_alignment`, escore zero e nenhuma coluna. Um trecho com apenas `ADD` em dois recortes de três tokens produz identidade `100%` e coberturas `1/3`. | TA-03 e TA-08 · prova, fixtures locais e oráculo |
| **RF-05** | Mostrar o alinhamento e a evidência por coluna. | A interface apresenta originais, correspondências, substituições e lacunas lado a lado, mais parâmetros, escore, identidade, coberturas, intervalos e tempo do núcleo. Identidade e cobertura indefinidas aparecem como indisponíveis. | TA-05 e TA-06 · integração HTTP e roteiro no navegador |
| **RF-06** | Informar erros tratados e permitir nova comparação. | Entrada, parâmetro ou orçamento inválido produz erro com código estável, mensagem em português e posição quando aplicável. Uma entrada válida subsequente pode ser comparada normalmente. | TA-04 a TA-06 · casos negativos e recuperação |
| **RF-07** | Inspecionar e alinhar uma região executável escolhida em ELF x86-64 benigno. **Condicional.** | A interface identifica seção, região, arquitetura, SHA-256 e endereços. O adaptador rejeita arquivo, arquitetura, região e desmontagem inválidos e passa pelos critérios da PoC. | TA-07 e TA-09 · evidência da PoC e testes com ELFs benignos |

## Requisitos não funcionais e acadêmicos

| ID | Requisito | Critério observável | Issue e evidência planejada |
|---|---|---|---|
| **RNF-01** | Programação dinâmica implementada manualmente, com núcleo independente da API e de bibliotecas nativas. | Testes executam ambos os algoritmos isoladamente. Oráculo enumerativo e recálculo da pontuação validam o ótimo e o traceback. A documentação justifica recorrência, casos-base, corretude e complexidade. | TA-02, TA-03 e TA-08 · testes, provas e matriz resolvida |
| **RNF-02** | Resultados determinísticos e auditáveis. | Repetir o mesmo recorte, algoritmo, normalização e pontuação produz os mesmos escores, intervalos, operações e métricas de alinhamento. A resposta registra versões e origem dos dados. O tempo é uma medida variável. | TA-02, TA-03, TA-05 e TA-08 · testes de empate, contrato e reexecução |
| **RNF-03** | Controlar o custo das comparações. | Rejeitar excesso de corpo, instruções, tamanho por instrução e células antes de alocar matriz. Aceitar a fronteira configurada, limitar a uma comparação ativa e medir matrizes quadradas e assimétricas. | TA-05 e TA-08 · testes de fronteira, concorrência e benchmark |
| **RNF-04** | Operar localmente com amostras tratadas como dados. | Aplicação vinculada ao loopback, sem execução de amostras ou envio a serviços externos. O modo textual funciona sem dependências ELF. Se o extra for ativado, isolamento e cotas do worker são demonstrados. | TA-05, TA-07 e TA-09 · teste local textual e evidência condicional do worker |
| **RNF-05** | Reproduzir testes, benchmarks e experimentos. | Em ambiente limpo, a dupla executa os comandos documentados. CI gera relatório por commit. Corpus, manifesto, versões, parâmetros, métodos e dados brutos permitem conferir os resultados relatados. | TA-08, TA-10 e TA-11 · CI, manifesto, dados e reprodução |
| **RNF-06** | Documentar requisitos, arquitetura, contrato, uso e demonstração. | O README da entrega referencia os artefatos P0. Cada ID deste documento aponta para sua issue e a evidência gerada pode ser localizada na revisão final. | TA-01 e TA-11 · documentos, índice e ensaio |

## Requisitos da entrega acadêmica

O plano de ensino assinado de **Projeto de Algoritmos (FGA0124), 2026/2**, do professor Maurício Serrano, inclui alinhamento de sequências no item 4.5 de programação dinâmica. A seção **Regras para os trabalhos** define a entrega em dupla. O calendário assinado lista o **T4 de Programação Dinâmica em 7 de dezembro de 2026**. [Oferta da disciplina no SIGAA](https://sigaa.unb.br/sigaa/public/docente/disciplinas.jsf?siape=1984262)

| ID | Requisito acadêmico | Evidência planejada |
|---|---|---|
| **RA-01** | Apresentar o trabalho em vídeo de cinco minutos com os dois integrantes. | TA-11 · roteiro cronometrado, ensaio e vídeo com participação de ambos |
| **RA-02** | Entregar o link do repositório na organização da disciplina pela atividade do Moodle, conforme o prazo da atividade. | TA-11 · repositório da organização e registro da entrega no Moodle. Usar 07/12/2026 como marco de calendário e conferir o horário na atividade. |
| **RA-03** | Desenvolver o trabalho por commits graduais, com a participação dos dois integrantes visível no histórico. | TA-02 a TA-11 · commits incrementais de ambos e conferência do histórico antes da entrega |
| **RA-04** | Apresentar implementação própria de programação dinâmica aplicada a um problema prático. | TA-02, TA-03, TA-06 e TA-11 · núcleo, fundamentação e demonstração da comparação de instruções |

Fontes locais consultadas. `Plano_de_Ensino_-_Projeto_de_Algoritmos_2026-2_assinado.pdf`, item 4.5 e seção **Regras para os trabalhos**. `Calendario_PAlg_2026-2_assinado.pdf`, seção **Trabalhos**.

## Decisões da TA-01

| Ponto | Decisão para avançar |
|---|---|
| **Formulação de alinhamento** | Adotar maximização com lacuna linear por coluna, incluindo as lacunas terminais no global. O plano de ensino confirma o tema, e a formulação específica da aula e as instruções complementares do Moodle seguem sem verificação. Needleman–Wunsch é o núcleo acadêmico do projeto. Smith–Waterman permanece no P0 por decisão do projeto. Se o enunciado exigir outra formulação, registrar a diferença e ajustar a prova, a recorrência aplicável e as fixtures em conjunto. |
| **Ambiente de referência da gravação** | Usar a máquina local disponível para testar e gravar a demonstração textual. Windows 11 Pro x86-64, Ryzen 5 3550H, 21,9 GiB de memória visível e CPython 3.12.10 x86-64. Os [orçamentos iniciais](arquitetura.md#orçamento-de-referência) são metas para medição na TA-08. |
| **Extração ELF** | O ambiente textual está definido. A TA-07 valida separadamente um Linux x86-64 adequado ao isolamento e às cotas do worker. Somente após esse aceite a TA-09 habilita o fluxo ELF. |

As responsabilidades entre camadas estão na [arquitetura](arquitetura.md). As regras de dados, erros e exemplos verificáveis estão no [contrato](contratos.md).

## Evidências da entrega

| Requisitos | Issues | Onde conferir |
|---|---|---|
| RF-01 e RF-02 | [TA-04], [TA-05] | [Testes de importação e normalização](../backend/tests/test_import_normalization.py), [integração HTTP](../backend/tests/test_api.py) e [exemplos do contrato](../backend/tests/fixtures/ta01-align.json). |
| RF-03, RF-04 e RNF-01 | [TA-02], [TA-03], [TA-08] | [Provas e matrizes resolvidas](algoritmos.md) e testes de [Needleman–Wunsch](../backend/tests/test_needleman_wunsch.py) e [Smith–Waterman](../backend/tests/test_smith_waterman.py), incluindo o oráculo. |
| RF-05 e RF-06 | [TA-04], [TA-05], [TA-06] | [Testes HTTP](../backend/tests/test_api.py), [testes dos arquivos da interface](../backend/tests/test_frontend.py) e [roteiro no navegador](demonstracao.md#verificação-da-interface-no-ensaio). |
| RF-07 | [TA-07], [TA-09] | [Prova de conceito](poc-elf.md), [guia ELF](elf-x86-64.md) e [testes da integração](../backend/tests/test_elf_adapter.py). |
| RNF-02 | [TA-02], [TA-03], [TA-05], [TA-08] | [Regras de desempate](algoritmos.md), [fixtures de referência](../backend/tests/fixtures/ta01-align.json) e [verificação de repetição na interface](demonstracao.md#verificação-da-interface-no-ensaio). |
| RNF-03 | [TA-04], [TA-05], [TA-08] | [Testes de quantidade e bytes por instrução](../backend/tests/test_import_normalization.py), [testes de cotas e admissão HTTP](../backend/tests/test_api.py), [contrato de limites](contratos.md#limites-e-erros) e [resultados do benchmark](resultados.md). |
| RNF-04 | [TA-05], [TA-07], [TA-09] | [Ponto de entrada local](../backend/api/main.py), [testes do fluxo textual](../backend/tests/test_api.py) e [testes de bloqueio de arquivos, rede e cotas do worker](../backend/tests/test_elf_adapter.py). |
| RNF-05 e RNF-06 | [TA-01], [TA-08], [TA-10], [TA-11] | [Índice e comandos de reprodução](../README.md), [resultados experimentais](resultados.md) e [registro da reprodução da versão final](aceite-tecnico.md). |
| RA-01 a RA-04 | [TA-02], [TA-03], [TA-06], [TA-11] | [Roteiro e checklist acadêmico](demonstracao.md), [fundamentação algorítmica](algoritmos.md) e histórico do repositório da organização. |

As expansões têm seus critérios e testes vinculados no [aceite técnico de P1 e P2](aceite-tecnico.md#rastreabilidade-das-expansões).

[TA-01]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/1
[TA-02]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/2
[TA-03]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/3
[TA-04]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/4
[TA-05]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/5
[TA-06]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/6
[TA-07]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/7
[TA-08]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/8
[TA-09]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/9
[TA-10]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/10
[TA-11]: https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues/11
