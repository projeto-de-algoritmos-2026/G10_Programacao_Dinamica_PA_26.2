# ThreatAlign — arquitetura do MVP

**TA-01 · Revisão 1.** A arquitetura atende aos [requisitos](requisitos.md) e usa o [contrato](contratos.md) como limite entre adaptadores, serviço, núcleo e interface.

## Componentes e fluxo

```mermaid
flowchart LR
    UI[Interface local HTML, CSS e JavaScript] --> API[FastAPI em loopback]
    API --> IMPORT[Importação de texto ou JSON]
    IMPORT --> SERVICE[Serviço de comparação]
    API -. TA-09 condicional .-> ELF[Worker ELF isolado]
    ELF -. Sequência canônica .-> SERVICE
    SERVICE --> NORMAL[Normalizador]
    NORMAL --> SERVICE
    SERVICE --> CORE[Núcleo de programação dinâmica]
    CORE --> SERVICE
    SERVICE --> API
    API --> UI
```

| Componente | Local previsto | Responsabilidade |
|---|---|---|
| Interface | `frontend/` | Ler ou colar os dois recortes, montar o JSON, enviar uma comparação e mostrar resultado e erros. Renderizar instruções como texto. Iniciar com os exemplos da TA-01 e trocar pela API durante a integração. |
| API e arquivos estáticos | `backend/api/` | Servir a página e `POST /align` na mesma origem. Verificar tamanho do corpo e admissão de uma comparação ativa. Mapear erros de transporte e domínio para o contrato HTTP. |
| Adaptadores de entrada e normalizador | `backend/analysis/` | Interpretar o dialeto contratado, preservar origem e converter cada instrução aceita em um registro canônico. Normalizar um token por instrução. B mantém estes adaptadores e suas fixtures de entrada. |
| Serviço de comparação | `backend/analysis/` | A mantém o caso de uso e a derivação das métricas. O serviço verifica os limites dos recortes, chama a normalização e o núcleo, mede a execução do núcleo e vincula o traceback aos registros de origem. |
| Núcleo | `backend/algorithms/` | A mantém Needleman–Wunsch e Smith–Waterman iterativos. Funções recebem duas sequências de tokens imutáveis por convenção e escores. Retornam escore, colunas, intervalos e contagem da matriz. |
| Extração ELF condicional | `backend/analysis/` e API de inspeção definida na TA-09 | B usa LIEF para validação de formato e seção e Capstone para desmontar a região em worker isolado. O worker devolve os mesmos registros canônicos usados pelo fluxo textual. |

## Fluxo de uma comparação

1. A interface envia duas entradas independentes, algoritmo, normalização e pontuação. A API limita o corpo recebido e valida o envelope.
2. O adaptador interpreta o conteúdo de cada lado e preserva texto original, posição e índice. O serviço aplica limites de comprimento e calcula `(n+1)(m+1)`, incluindo as bordas. O núcleo só aloca a matriz após a validação do orçamento.
3. A normalização gera um token para cada registro. O serviço mede o tempo do núcleo. O núcleo escolhe o alinhamento ótimo e devolve colunas por índice e intervalos.
4. O serviço calcula as métricas e reúne parâmetros, versões e origem das instruções. A resposta contém os dados necessários para montar a visualização e reproduzir a comparação.

O núcleo depende apenas de Python e de seus tipos de entrada e saída. A API conhece o serviço, e os adaptadores ELF e textual se encontram no formato canônico. A folha de comparação tem uma única fonte para escore, operações e métricas. A integração testa o mesmo JSON que a interface usa durante o desenvolvimento.

## Decisões e consequências

| Decisão | Justificativa e consequência |
|---|---|
| **Python puro e matriz completa limitada** | Preserva o preenchimento iterativo e facilita acompanhar o traceback na disciplina. O custo de tempo e memória cresce com o produto dos comprimentos. O serviço valida esse produto antes da alocação. O laboratório visual P1 recebe orçamento próprio. |
| **FastAPI e página estática na mesma origem** | Um formulário e um painel de resultado atendem ao P0 com um processo de serviço e sem etapa de build do frontend. React e TypeScript seriam úteis com mais telas e estado compartilhado. Podem ser reavaliados quando esse custo se justificar. |
| **Execução local e dados transitórios** | O servidor escuta no loopback. O fluxo textual usa dados da própria requisição e uma comparação ativa. A resposta carrega a trilha de auditoria. A exportação de arquivo auditável entra na TA-13. |
| **Adaptação ELF após prova de conceito** | O caminho textual mantém instalação e testes independentes de LIEF e Capstone. A funcionalidade opcional depende de precisão da região e isolamento reproduzível. |
| **Contratos estáveis e validação nas fronteiras** | O contrato define tokens, coordenadas, parâmetros e erros antes da implementação. Cada integrante desenvolve com os mesmos exemplos e revisa mudanças que afetem a fronteira entre suas camadas. |

## Cotas e processo ELF

- Corpo HTTP é limitado antes de decodificar JSON. O adaptador limita tamanho e contagem das instruções. O serviço faz a checagem de células antes da execução e a API admite apenas uma comparação ativa.
- O extra ELF só é habilitado em ambiente validado na TA-07. Entrada e resposta do worker são limitadas. O processo recebe apenas o dado necessário, opera com privilégios mínimos e sem acesso de rede. Timeout, falha, encerramento e limpeza de temporários fazem parte do aceite da TA-09.
- LIEF localiza a seção executável selecionada, e Capstone desmonta somente a faixa de bytes validada naquela seção. Desmontagem vazia, interrompida ou parcial produz erro no P0. As amostras são lidas como dados inertes.

### Orçamento de referência

A máquina local para a demonstração textual usa Windows 11 Pro x86-64, Ryzen 5 3550H, 21,9 GiB de memória visível e CPython 3.12.10 x86-64. A TA-08 mede cada algoritmo com entradas quadradas e assimétricas próximas ao limite de 250 mil células do [contrato](contratos.md#limites-e-erros).

| Medida | Meta inicial e verificação |
|---|---|
| Tempo do núcleo com traceback | Mediana de até `2 s` por cenário, após aquecimento e pelo menos cinco repetições. |
| Memória do benchmark | Pico de memória residente de até `128 MiB` no processo isolado do benchmark. Em Windows, medir o pico do *working set* em rodada separada. |

Esses valores são metas iniciais de engenharia, pendentes de medição. A TA-08 registra os resultados e ajusta o teto de células se necessário, incluindo o maior recorte previsto para o vídeo. Para ELF, a inspeção local encontrou somente a distribuição WSL do Docker Desktop. O ambiente Linux a ser usado para a PoC será validado na TA-07.

## Integração e evolução

A inicia núcleo e provas nas TA-02/03. B inicia importação e normalização na TA-04 e a interface na TA-06 com os exemplos do contrato. A TA-05 implementa a API real e valida os exemplos. A TA-08 automatiza os testes e mede os limites. A TA-07 pode evoluir em paralelo com fontes benignas, sem dependência do núcleo nem da interface.

A e B revisam juntos alterações de tipos e contratos. A primeira implementação valida o esquema OpenAPI gerado contra os exemplos da TA-01. A dupla registra o resultado da PoC e os limites calibrados quando houver evidência nas issues correspondentes.
