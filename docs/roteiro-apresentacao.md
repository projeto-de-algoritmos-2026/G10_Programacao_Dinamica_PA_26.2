# Roteiro de apresentação do ThreatAlign

**Duração estimada de 9 minutos.** Lucas Zanetti apresenta o problema, a programação dinâmica e as evidências de validação, e faz o encerramento. Gustavo Xavier Evangelista conduz toda a demonstração. O [roteiro de cinco minutos](demonstracao.md#roteiro-de-cinco-minutos) traz o corte para a gravação curta.

## Preparação

- **Lucas** deixa abertas a matriz resolvida da inserção de `NOP` e a tabela que compara a matriz completa com as linhas rolantes. [Fundamentação algorítmica](algoritmos.md) · [Resultados](resultados.md#escalabilidade-e-pontuação-ta-17)
- **Gustavo** deixa a aplicação aberta no exemplo global e prepara as abas de comparação ELF, lote com catálogo, grafo e AArch64. Deixa também um JSON exportado e a resposta do replay, a inspeção PE e o recorte do Ghidra disponíveis para mostrar. Para a demonstração nativa ao vivo, o servidor roda em Linux x86-64 com Landlock, seccomp e Capstone. [Passos e arquivos do ensaio](demonstracao.md#verificação-da-interface-no-ensaio)

## 0:00–0:50 · Lucas · Problema e entrada

**Na tela.** Título do projeto e duas sequências curtas de instruções, com uma linha extra em uma delas.

> Somos o Grupo 10 e este é o ThreatAlign. A pergunta do projeto é como comparar dois trechos de Assembly quando uma versão ganhou instruções ou mudou alguns operandos. Se compararmos linha por linha, uma instrução inserida no meio desloca tudo que vem depois. Com o alinhamento, conseguimos mostrar quais instruções correspondem, onde há substituições e onde um lado precisa de uma lacuna.
>
> A entrada são recortes de instruções. Podemos comparar o texto da instrução, o opcode com os tipos de operandos ou só o opcode. A escolha muda o que conta como correspondência. Com isso, a aplicação devolve o alinhamento e as métricas com que podemos interpretá-lo.

## 0:50–2:15 · Lucas · Como a programação dinâmica resolve o alinhamento

**Na tela.** Matriz resolvida do exemplo `NOP`. Aponte uma transição diagonal, uma transição de lacuna e a última célula.

> No alinhamento global, cada célula guarda o melhor escore para os prefixos correspondentes dos dois recortes. Para preenchê-la, temos três escolhas. A diagonal consome uma instrução de cada lado. Vir de cima ou da esquerda consome apenas uma instrução e acrescenta uma lacuna. Com a pontuação padrão, a correspondência vale mais dois, a substituição vale menos um e a lacuna vale menos dois.
>
> Needleman–Wunsch usa a última célula para obter o escore de ponta a ponta. Depois voltamos pela matriz, seguindo as escolhas que produziram esse escore. É esse percurso, o traceback, que monta as colunas do resultado. Quando há empate, a implementação segue uma ordem fixa de desempate.
>
> Smith–Waterman resolve outra pergunta. Ele encontra o trecho com maior escore local. Um valor negativo pode voltar a zero, que permite começar um trecho novo. O traceback começa na célula de maior escore e para quando chega a zero. Agora o Gustavo vai mostrar a diferença desses dois resultados na aplicação.

## 2:15–3:30 · Gustavo · Comparação global, local e laboratório visual

**Na tela.** Em **Global · Inserção NOP**, clique em **Comparar recortes**. Mostre o escore, a coluna de lacuna e o terceiro passo do traceback. Em outra aba, execute **Local · Trecho ADD**.

> Aqui eu tenho duas sequências que diferem pela inserção de um `NOP`. Vou comparar com Needleman–Wunsch. O resultado tem seis correspondências e uma lacuna, então o escore é seis vezes dois menos dois, que dá dez. A identidade é de 85,7%, e a cobertura é de 100% nos dois lados porque o alinhamento global consome os dois recortes inteiros.
>
> No laboratório visual, esta é a matriz preenchida pela execução. Ao avançar até este passo, a célula destacada corresponde à lacuna que aparece na tabela de colunas. Dá para conferir como a escolha do algoritmo virou uma decisão visível.
>
> No exemplo local, o trecho comum é só a instrução `ADD`. O escore é dois, a identidade é de 100% e a cobertura é de 33,3% em cada lado. As três medidas juntas mostram que as instruções coincidem perfeitamente dentro de um recorte pequeno.

## 3:30–4:15 · Gustavo · Relatório reproduzível

**Na tela.** Volte à aba do exemplo global. Clique em **Exportar JSON**. Alterne para uma resposta já preparada de `POST /align/report/replay`.

> Posso registrar essa comparação num relatório JSON. Ele contém as entradas, os parâmetros e o resultado, incluindo o escore, os intervalos e as colunas. Na resposta de replay, `reproducible: true` indica que a aplicação reexecutou a comparação e conferiu os campos determinísticos. Assim outra pessoa consegue verificar de onde veio o escore que eu acabei de mostrar.

## 4:15–5:25 · Gustavo · Seleção de seções e funções em binários

**Na tela.** Na aba ELF, deixe os dois arquivos `linear_fold_v1.elf.bin` e `linear_fold_v2.elf.bin` inspecionados. Selecione `.text` e as duas funções. Confira **Needleman–Wunsch** e **Somente opcode**, clique em **Comparar recortes ELF** e mostre a auditoria. Depois, mostre a resposta preparada de `POST /inspect/pe`.

> Agora vou comparar as funções de dois arquivos ELF benignos. A inspeção mostra as seções executáveis. Em cada arquivo escolho `.text` e seleciono a função. Também posso manter a seção inteira quando o arquivo não tem símbolos com limites verificáveis.
>
> O escore global por opcode é 34. Na trilha de auditoria, temos os endereços, o hash SHA-256 do arquivo e a origem das fronteiras. Aqui elas vieram da tabela de símbolos ELF. A aplicação analisa os bytes das amostras e passa as instruções para o mesmo serviço de alinhamento do exemplo textual.
>
> A inspeção de PE está disponível pela API. Neste exemplo, ela lista `.text` e `.altcode` como seções executáveis.

## 5:25–6:40 · Gustavo · Lote, agrupamento e grafo

**Na tela.** Abra a matriz preparada com `telemetry_v1_o2`, `telemetry_v2_o2` e `sensor_scale_control_o2`, no global por opcode e limiar `0,45`. Abra a célula entre as duas versões de telemetria. Depois carregue e gere o exemplo do painel **Fluxo de controle x86-64**.

> Quando há mais de dois recortes, posso compará-los em lote. Aqui usei o catálogo para carregar duas versões de uma função de telemetria e uma função de leitura de sensor como controle. Com o limiar de 0,45, as duas versões de telemetria ficaram no mesmo grupo. O controle ficou separado.
>
> A célula da matriz mostra a similaridade do par, calculada pelo dobro do número de correspondências dividido pelo tamanho combinado das sequências. Clicando nela, eu volto ao alinhamento detalhado e consigo ver quais instruções sustentam aquele valor.
>
> Também temos uma visualização do fluxo de controle de um recorte em JSON. Neste exemplo, o grafo tem quatro blocos e cinco arestas. A partir deste salto condicional, dá para seguir os dois ramos até o retorno.

## 6:40–7:25 · Gustavo · AArch64 e importação do Ghidra

**Na tela.** Na aba AArch64, deixe o dialeto **GNU AArch64** selecionado e as duas fixtures de telemetria carregadas. Compare no global por opcode e mostre o escore 48. Na aba seguinte, mostre o JSON com as 19 instruções de `linear_fold_v1` exportadas pelo Ghidra.

> O comparador também aceita recortes no dialeto GNU AArch64. Com essas duas versões de telemetria, o alinhamento global por opcode dá 48. Já a integração com o Ghidra exporta as instruções de uma função x86-64 num JSON que a aplicação consegue importar. Aqui temos as 19 instruções de `linear_fold_v1`. Passo para o Lucas, que vai mostrar como verificamos o núcleo e o custo dessas comparações.

## 7:25–8:35 · Lucas · Validação e custo

**Na tela.** Mostre a tabela de resultados da TA-17 e o índice de evidências da entrega. [Resultados](resultados.md#escalabilidade-e-pontuação-ta-17) · [Aceite técnico](aceite-tecnico.md)

> A validação tem duas partes. Primeiro, usamos um oráculo independente que enumera alinhamentos pequenos e confere o melhor escore. Segundo, rodamos um corpus de funções benignas e controles. As 48 comparações do corpus foram reproduzidas. Um controle chegou a 100% de identidade local porque o compilador emitiu um prólogo comum, mas cobriu apenas 31,25% de um lado e 27,78% do outro. Esse caso mostra por que lemos identidade junto de cobertura e dos intervalos.
>
> Na parte de desempenho, a matriz completa permite reconstruir o caminho. Quando queremos somente o escore, podemos guardar duas linhas. No cenário de 499 por 499 instruções, a matriz aloca 250 mil células e a versão de escore aloca mil. Os escores coincidiram nas 54 comparações do benchmark. Essa redução é de memória. O tempo depende do cenário.

## 8:35–9:00 · Lucas · Encerramento

**Na tela.** Mostre o repositório e o índice de artefatos no README.

> O ThreatAlign aplica programação dinâmica para comparar a estrutura dos recortes e deixar o resultado verificável, da matriz de alinhamento ao relatório. O resultado descreve a semelhança das instruções com a normalização escolhida. O repositório reúne a aplicação, os testes, as amostras e os comandos para reproduzir os exemplos. Obrigado.
