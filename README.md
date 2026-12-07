# ThreatAlign

Projeto de Algoritmos, UnB, 2026/2 — Grupo 10. O ThreatAlign propõe uma ferramenta local de análise estática que compara sequências de instruções Assembly e mostra as correspondências, substituições e lacunas que sustentam o resultado.

## Programação dinâmica

O núcleo usa Python com matriz completa e traceback. **Needleman–Wunsch** alinha os recortes de ponta a ponta. **Smith–Waterman** encontra o trecho com melhor escore local. A interface aceita texto e JSON e compara instruções em modo literal, por opcode e tipos de operandos ou apenas por opcode. O resultado mostra a identidade junto da cobertura de cada recorte.

No exemplo abaixo, a inserção de `NOP` produz seis correspondências e uma lacuna. Com os parâmetros `+2` por correspondência, `−1` por substituição e `−2` por lacuna, o resultado global esperado é escore **10**, identidade **6/7** e cobertura **100%** em ambos os lados. [Exemplos do contrato](backend/tests/fixtures/ta01-align.json)

```text
A: PUSH MOV MOV ADD  —  POP RET
B: PUSH MOV MOV ADD NOP POP RET
```

## Executar localmente

Com Python 3.12, execute na raiz do repositório. No PowerShell, use os comandos abaixo.

```powershell
python -m venv .venv
& .\.venv\Scripts\python.exe -m pip install -r .github/requirements-test.txt
& .\.venv\Scripts\python.exe -m backend.api.main
```

No Linux ou macOS, use `.venv/bin/python` para executar os mesmos módulos. A interface fica em `http://127.0.0.1:8000/`. Selecione **Global · Inserção NOP** e clique em **Comparar recortes** para reproduzir o exemplo. O [roteiro de demonstração](docs/demonstracao.md) mostra também os exemplos locais e a recuperação após erro.

Para rodar a suíte e gerar o relatório JUnit, execute `python -m pytest --junitxml=junit.xml` com o Python do ambiente virtual. A [CI Pytest](https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/actions/workflows/pytest.yml) publica o relatório por commit e tentativa.

O [roteiro de cinco minutos](docs/demonstracao.md) cobre o núcleo textual e as expansões de P1 e P2. Os fluxos nativos com amostras benignas exigem Linux x86-64 com isolamento ativo. Consulte os guias [ELF](docs/elf-x86-64.md) e [PE](docs/pe-x86-64.md).

## Índice de artefatos da entrega

O aceite técnico usa o commit `4bf78cc`, com os três jobs aprovados na [execução da CI de referência](https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/actions/runs/47887205488).

| Documento | Conteúdo |
|---|---|
| [Proposta](ThreatAlign-Proposta.md) | Problema, motivação, algoritmos e validação experimental |
| [Plano de execução](ThreatAlign-Plano.md) | Escopo do MVP, dependências, backlog e roteiro de demonstração |
| [Requisitos](docs/requisitos.md) | Requisitos técnicos e acadêmicos, critérios de aceite e evidências |
| [Aceite técnico](docs/aceite-tecnico.md) | Commit conferido, ambiente limpo, resultados reproduzidos e evidências de P0, P1 e P2 |
| [Arquitetura](docs/arquitetura.md) | Componentes, fluxo de dados e orçamento inicial |
| [Contrato da API](docs/contratos.md) | Entradas, normalização, respostas, limites e erros de `POST /align` |
| [Fundamentação algorítmica](docs/algoritmos.md) | Recorrências, provas de corretude, complexidade e matrizes resolvidas |
| [Suíte de testes](backend/tests/) | Oráculo enumerativo, testes de integração e exemplos do contrato |
| [Benchmark](benchmarks/README.md) | Comandos, ambiente, limites, amostras brutas e resumo da medição |
| [Corpus e experimentos](datasets/README.md) | Fontes C, manifesto, recortes e reprodução das comparações |
| [Prova de conceito ELF](docs/poc-elf.md) | Procedimento, evidências e decisão sobre a integração |
| [Inspeção e comparação ELF](docs/elf-x86-64.md) | Seleção de seções, ambiente suportado e comandos de aceite |
| [Inspeção e comparação PE](docs/pe-x86-64.md) | Fixtures benignas, seleção de seções e critérios do isolamento |
| [Resultados](docs/resultados.md) | Corretude, desempenho e experimentos com o corpus |
| [Demonstração](docs/demonstracao.md) | Roteiro de cinco minutos e verificações no navegador |
| [Integrações e análise exploratória](docs/integracoes.md) | Catálogo, agrupamento, Ghidra, AArch64 e grafo de fluxo de controle |
| [Issues](https://github.com/projeto-de-algoritmos-2026/G10_Programacao_Dinamica_PA_26.2/issues) | Trabalho planejado e prioridades |

## Licença

O projeto é disponibilizado sob a [licença MIT](LICENSE).
