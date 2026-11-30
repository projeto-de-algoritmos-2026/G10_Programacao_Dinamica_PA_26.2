# Demonstração do ThreatAlign

O vídeo de cinco minutos mostra como a programação dinâmica compara sequências curtas de instruções x86-64. Os exemplos integrados fornecem entradas e resultados conhecidos para o ensaio. A dupla pode usar esta página como roteiro e repetir o checklist em um checkout limpo.

## Roteiro de cinco minutos

| Tempo | Pessoa | Demonstração |
|---|---|---|
| 0:00–0:35 | Integrante A | Apresentar o problema e explicar o que representa um token de instrução. |
| 0:35–1:45 | Integrante A | Mostrar uma [matriz resolvida](algoritmos.md), a escolha entre diagonal e lacunas e o traceback. Abrir **Global · Inserção NOP**, comparar e conferir escore 10, identidade de 85,7% e cobertura de 100% nos dois lados. |
| 1:45–3:15 | Integrante B | Abrir **Local · Trecho ADD** e comparar. Mostrar onde o alinhamento começa e termina. A única coluna coincide, com escore 2, identidade de 100% e cobertura de 33,3% de cada recorte. |
| 3:15–4:30 | Integrante B | Carregar os recortes de [telemetria](../datasets/fixtures/telemetry_v1_o0.txt) e [controle](../datasets/fixtures/sensor_scale_control_o0.txt). No alinhamento local em literal, conferir 100% de identidade, 31,3% de cobertura em A e 27,8% em B na interface. Alternar para opcode e mostrar como o conjunto de colunas muda. |
| 4:30–5:00 | Ambos | Resumir o papel do oráculo, o custo da matriz e o alcance da evidência sobre similaridade de instruções. |

## Verificação da interface no ensaio

1. Instalar e iniciar o servidor conforme o [README](../README.md) e abrir `http://127.0.0.1:8000/`.
2. Rodar **Global · Inserção NOP**. Conferir a coluna de lacuna e as métricas do roteiro. Repetir com os mesmos parâmetros e comparar escore, colunas e intervalos. O tempo do núcleo pode variar.
3. Rodar **Local · Trecho ADD** e **Local · Sem positivo**. Conferir as métricas do primeiro. No segundo, esperar escore zero, cobertura zero para os recortes não vazios e identidade indisponível.
4. Rodar **Erro · Operando inválido** e conferir a mensagem com posição. Alterar a normalização para opcode e repetir para testar a recuperação. Depois rodar novamente o exemplo global.
5. Selecionar o algoritmo global e o formato **Texto (Assembly)** para os dois recortes. Colar `MOV EAX, 10` e `MOV EBX, 20`, respectivamente. Conferir substituição no modo literal e correspondência nos modos tipado e opcode. Conferir no painel os tokens e os originais.
6. Se a TA-09 estiver aceita, repetir uma comparação de seções no ambiente validado e conferir nome da seção, endereços e SHA-256.

## Fechamento acadêmico

- [ ] Reproduzir a suíte, o benchmark e a série de utilidade no commit escolhido. Referenciar a execução da CI no índice do README.
- [ ] Conferir o histórico do repositório da organização e as contribuições de ambos os integrantes.
- [ ] Ensaiar e gravar o vídeo de cinco minutos com participação dos dois integrantes.
- [ ] Confirmar no Moodle o horário e as instruções do T4. A data no calendário é **07/12/2026**.
- [ ] Enviar o link do repositório da organização na atividade e conferir o registro da entrega.
