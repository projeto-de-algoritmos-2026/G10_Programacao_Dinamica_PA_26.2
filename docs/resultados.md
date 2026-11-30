# Resultados do ThreatAlign

## Corretude e orçamento

Os testes enumeram alinhamentos válidos de sequências de até quatro tokens e comparam o escore ótimo com cada algoritmo. Outros testes verificam as colunas, o desempate, a simetria, a pontuação do traceback e a recusa de comparações acima da cota. As [provas e matrizes resolvidas](algoritmos.md) mostram por que as recorrências e o traceback produzem o resultado esperado.

Na [máquina de referência](../benchmarks/ta08/metadata.json), a maior mediana observada foi **164,369 ms** para Needleman–Wunsch e **157,560 ms** para Smith–Waterman. Os maiores picos residentes foram **30,91 MiB** e **30,52 MiB**, respectivamente. O protocolo usou cinco repetições por cenário após aquecimento, uma rodada separada de memória e matrizes quadradas, assimétricas e com lados vazios. As medições ocorreram sob carga elevada do host. As metas de 2 s e 128 MiB foram atendidas nesses cenários.

O serviço aceitou três geometrias de **250.000 células** e recusou as entradas acima da cota antes de chamar o núcleo. A cota inclui as bordas da matriz. O resultado sustenta manter o teto operacional atual.

Consulte o [protocolo e a tabela completa](../benchmarks/README.md), as [amostras brutas](../benchmarks/ta08/samples.csv), o [resumo](../benchmarks/ta08/summary.csv) e os [casos de fronteira](../benchmarks/ta08/boundaries.csv).

## Utilidade da comparação textual

O [corpus](../datasets/) cobre oito pares, com versões relacionadas, níveis de otimização da mesma fonte, controles e exemplos sintéticos. A série usa os dois algoritmos e três normalizações, com pontuação `(+2, -1, -2)` para correspondência, substituição e lacuna. Os recortes do corpus C foram extraídos de listagens do GNU `objdump`.

No alinhamento global, a cobertura é de 100% nos dois lados para estes recortes. A identidade mudou com o modo de normalização.

| Par | Literal | Opcode + tipos | Somente opcode |
|---|---:|---:|---:|
| Versões relacionadas em `-O0` | 72,22% | 83,33% | 88,89% |
| Versões relacionadas em `-O2` | 28,57% | 57,14% | 71,43% |
| Controle sem relação em `-O0` | 47,37% | 55,56% | 61,11% |
| Mesma fonte em `-O0` e `-O2` | 6,25% | 6,25% | 25,00% |

O alinhamento local em modo literal encontrou **100% de identidade** no controle sem relação em `-O0`, com **31,25% e 27,78%** de cobertura. As cinco instruções coincidentes pertencem ao prólogo emitido pelo compilador. A comparação da mesma fonte em `-O0` e `-O2` também mostra a sensibilidade à compilação. O recorte caiu de 16 para 5 instruções, o que exige pelo menos 11 lacunas no global. Os resultados descrevem a semelhança dos recortes no modo escolhido.

O [protocolo do corpus](../datasets/README.md), o [manifesto](../datasets/manifest.json), o [CSV com os 48 resultados](../datasets/results/summary_metrics.csv) e os [dados brutos](../datasets/results/raw_results.json) permitem conferir as tabelas e reproduzir as comparações.

## Escopo da prova de conceito ELF

A [TA-07](poc-elf.md) confirmou 19 instruções em 52 bytes e 21 instruções em 58 bytes nas duas seções de teste, em concordância com `objdump`. A integração na aplicação foi adiada porque a configuração do worker ainda permitia ler o workspace e o supervisor não impunha a cota de resposta durante a leitura. A série de utilidade do P0 usa os recortes textuais do corpus.
