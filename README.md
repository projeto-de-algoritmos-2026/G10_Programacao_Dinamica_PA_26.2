# ThreatAlign

Projeto de Algoritmos, UnB, 2026/2 — Grupo 10. O ThreatAlign propõe uma ferramenta local de análise estática que compara sequências de instruções Assembly e mostra as correspondências, substituições e lacunas que sustentam o resultado.

## Programação dinâmica

O núcleo será implementado em Python com matriz completa e traceback. **Needleman–Wunsch** alinha os recortes de ponta a ponta. **Smith–Waterman** encontra o trecho com melhor escore local. O MVP vai aceitar texto e JSON, com comparação literal, por opcode e tipos de operandos ou por opcode apenas. A interface apresentará a identidade junto da cobertura de cada recorte.

No exemplo abaixo, a inserção de `NOP` produz seis correspondências e uma lacuna. Com os parâmetros `+2` por correspondência, `−1` por substituição e `−2` por lacuna, o resultado global esperado é escore **10**, identidade **6/7** e cobertura **100%** em ambos os lados. [Exemplos do contrato](backend/tests/fixtures/ta01-align.json)

```text
A: PUSH MOV MOV ADD  —  POP RET
B: PUSH MOV MOV ADD NOP POP RET
```

## Estado do projeto

A TA-01 documentou os requisitos, a arquitetura e o contrato da API. A implementação dos algoritmos, dos adaptadores e da interface está planejada até a TA-11. A extração de regiões de ELF x86-64 benignos depende de uma prova de conceito e de um ambiente em que seja possível validar as cotas e o isolamento. A aplicação é projetada para ler as amostras como dados e interpretar o resultado no nível das instruções comparadas.

## Documentação

| Documento | Conteúdo |
|---|---|
| [Proposta](ThreatAlign-Proposta.md) | Problema, motivação, algoritmos e validação experimental |
| [Plano de execução](ThreatAlign-Plano.md) | Escopo do MVP, dependências, backlog e roteiro de demonstração |
| [Requisitos](docs/requisitos.md) | Requisitos técnicos e acadêmicos, critérios de aceite e evidências |
| [Arquitetura](docs/arquitetura.md) | Componentes, fluxo de dados e orçamento inicial |
| [Contrato da API](docs/contratos.md) | Entradas, normalização, respostas, limites e erros de `POST /align` |
| [Issues](https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues) | Trabalho planejado e prioridades |

## Licença

O projeto é disponibilizado sob a [licença MIT](LICENSE).
