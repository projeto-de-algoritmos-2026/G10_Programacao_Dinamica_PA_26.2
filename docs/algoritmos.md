# ThreatAlign — fundamentação algorítmica

Este documento apresenta a definição formal, as condições de borda, a recorrência, a prova de corretude, o desempate determinístico, a análise de complexidade e matrizes resolvidas à mão para os algoritmos de programação dinâmica do núcleo do ThreatAlign.

## 1. Formulação comum

Sejam $A = (a_0, a_1, \dots, a_{n-1})$ e $B = (b_0, b_1, \dots, b_{m-1})$ duas sequências ordenadas de tokens normalizados, com comprimentos $n = |A| \ge 0$ e $m = |B| \ge 0$.

Adotamos maximização com penalidade linear por coluna de lacuna, parametrizada por três inteiros:

- $\text{match} \in [1, 100]$ (padrão $+2$);
- $\text{mismatch} \in [-100, 0]$ (padrão $-1$);
- $g = \text{gap} \in [-100, -1]$ (padrão $-2$).

A função de pontuação diagonal para dois tokens $x, y$ é:

$$
s(x, y) = \begin{cases}
\text{match} & \text{se } x = y \\
\text{mismatch} & \text{se } x \ne y
\end{cases}
$$

Cada coluna de um alinhamento válido é exatamente um dos três casos:

1. **Diagonal** $(a_p, b_q)$: contribui com $s(a_p, b_q)$, classificada como `match` se $a_p = b_q$ ou `substitution` caso contrário.
2. **Lacuna em $B$ (cima)** $(a_p, -)$: contribui com $g$, classificada como `gap` com `a_index = p` e `b_index = null`.
3. **Lacuna em $A$ (esquerda)** $(-, b_q)$: contribui com $g$, classificada como `gap` com `a_index = null` e `b_index = q`.

Colunas com duas lacunas $(-, -)$ são proibidas. Os índices presentes em cada lado crescem estritamente de forma contígua dentro do intervalo consumido $[ \text{start}, \text{end} )$.

---

## 2. Alinhamento global — Needleman–Wunsch (TA-02)

### 2.1 Definição de estado e casos-base

Para $0 \le i \le n$ e $0 \le j \le m$, definimos $D[i, j]$ como o **maior escore possível entre todos os alinhamentos globais válidos** dos prefixos $A[0..i)$ e $B[0..j)$.

As condições de borda correspondem a alinhar um prefixo contra a sequência vazia, onde cada token restante gera obrigatoriamente uma lacuna:

$$
D[0, 0] = 0
$$

$$
D[i, 0] = i \cdot g \quad (1 \le i \le n)
$$

$$
D[0, j] = j \cdot g \quad (1 \le j \le m)
$$

### 2.2 Recorrência

Para $1 \le i \le n$ e $1 \le j \le m$:

$$
D[i, j] = \max \begin{cases}
D[i - 1, j - 1] + s(a_{i-1}, b_{j-1}) & \text{(diagonal)} \\
D[i - 1, j] + g & \text{(cima: lacuna em } B\text{)} \\
D[i, j - 1] + g & \text{(esquerda: lacuna em } A\text{)}
\end{cases}
$$

O escore ótimo do alinhamento global é $D[n, m]$.

### 2.3 Prova de corretude

**Teorema 1 (Otimalidade de $D[i, j]$).** Para todos $0 \le i \le n$ e $0 \le j \le m$, o valor $D[i, j]$ calculado pelas bordas e pela recorrência acima é igual ao escore máximo dentre todos os alinhamentos globais válidos de $A[0..i)$ e $B[0..j)$.

*Demonstração por indução forte em $k = i + j$.*

- **Base ($k = 0$, isto é, $i = 0$ e $j = 0$).** O único alinhamento global válido de duas sequências vazias tem $0$ colunas e escore $0 = D[0, 0]$.
- **Bordas ($i > 0, j = 0$ ou $i = 0, j > 0$).** Se $j = 0$, nenhum token de $B$ está disponível, portanto o único alinhamento válido consiste em $i$ colunas $(a_0, -), \dots, (a_{i-1}, -)$, com escore $i \cdot g = D[i, 0]$. O caso $i = 0, j > 0$ é simétrico e tem escore $j \cdot g = D[0, j]$.
- **Passo indutivo ($i \ge 1$ e $j \ge 1$).** Suponha que a afirmação valha para todos os pares $(i', j')$ com $i' + j' < i + j$. Em particular, vale para $(i-1, j-1)$, $(i-1, j)$ e $(i, j-1)$.
  1. *Limite superior ($\text{ótimo} \le D[i, j]$):* considere qualquer alinhamento global ótimo $\mathcal{A}^*$ de $A[0..i)$ e $B[0..j)$. Como $i \ge 1$ e $j \ge 1$, $\mathcal{A}^*$ tem ao menos uma coluna; sua última coluna não pode ser $(-, -)$, logo deve ser uma das três formas:
     - $(a_{i-1}, b_{j-1})$: removendo-a, resta um alinhamento válido de $A[0..i-1)$ e $B[0..j-1)$, cujo escore é no máximo $D[i-1, j-1]$ pela hipótese de indução. Logo $\text{escore}(\mathcal{A}^*) \le D[i-1, j-1] + s(a_{i-1}, b_{j-1}) \le D[i, j]$.
     - $(a_{i-1}, -)$: removendo-a, resta um alinhamento válido de $A[0..i-1)$ e $B[0..j)$, cujo escore é no máximo $D[i-1, j]$. Logo $\text{escore}(\mathcal{A}^*) \le D[i-1, j] + g \le D[i, j]$.
     - $(-, b_{j-1})$: removendo-a, resta um alinhamento válido de $A[0..i)$ e $B[0..j-1)$, cujo escore é no máximo $D[i, j-1]$. Logo $\text{escore}(\mathcal{A}^*) \le D[i, j-1] + g \le D[i, j]$.
  2. *Viabilidade ($D[i, j] \le \text{ótimo}$):* o máximo na recorrência é atingido por ao menos um dos três termos. Pela hipótese de indução, existe um alinhamento válido do subproblema correspondente com escore exatamente igual ao valor de $D$ no predecessor. Anexar a coluna correspondente produz um alinhamento global válido de $A[0..i)$ e $B[0..j)$ com escore exatamente igual a $D[i, j]$.

Logo, $D[i, j]$ é exatamente o escore ótimo. $\blacksquare$

### 2.4 Traceback e desempate determinístico

O traceback parte de $(i, j) = (n, m)$ e prossegue até $(0, 0)$. Quando $i > 0$ e $j > 0$, testamos a igualdade da recorrência na **ordem fixa**:

1. **Diagonal:** $D[i, j] = D[i - 1, j - 1] + s(a_{i-1}, b_{j-1})$;
2. **Cima:** $D[i, j] = D[i - 1, j] + g$;
3. **Esquerda:** $D[i, j] = D[i, j - 1] + g$.

Nas bordas ($j = 0$ com $i > 0$, ou $i = 0$ com $j > 0$), o único movimento possível é cima ou esquerda, respectivamente.

**Invariantes do traceback global:**

- **Terminação:** cada iteração reduz $i + j$ em $1$ (cima/esquerda) ou $2$ (diagonal), portanto termina em no máximo $n + m$ passos em $(0, 0)$.
- **Conservação de escore:** a cada passo, $D[i, j] - D[i_{\text{prox}}, j_{\text{prox}}]$ é exatamente a pontuação da coluna emitida. Somando ao longo do caminho (soma telescópica), a soma das pontuações das colunas emitidas iguala $D[n, m] - D[0, 0] = D[n, m]$.
- **Consumo completo e ordem:** ao inverter as colunas coletadas, os índices de $A$ percorrem $0, 1, \dots, n-1$ e os de $B$ percorrem $0, 1, \dots, m-1$, resultando nos intervalos $[0, n)$ e $[0, m)$. O status é sempre `aligned`, inclusive quando $D[n, m] \le 0$ ou quando um ou ambos os recortes são vazios.

### 2.5 Complexidade

- **Tempo de preenchimento:** a matriz possui $(n + 1)(m + 1)$ células; inicializar as bordas custa $\Theta(n + m)$ e avaliar as $n \cdot m$ células internas custa $\Theta(nm)$ (com comparação de tokens de tamanho limitado por cota), totalizando $\Theta((n + 1)(m + 1))$.
- **Tempo de traceback:** no máximo $n + m$ iterações, portanto $O(n + m)$.
- **Espaço:** a matriz completa ocupa $\Theta((n + 1)(m + 1))$ inteiros, e a lista de colunas ocupa $O(n + m)$.

### 2.6 Matriz resolvida à mão para a apresentação

Exemplo da fixture `global_with_insertion` (`backend/tests/fixtures/ta01-align.json`), com normalização `operand_types` e pontuação padrão ($\text{match}=+2$, $\text{mismatch}=-1$, $\text{gap}=-2$):

- $A$ ($n = 6$): `T0 = PUSH REG`, `T1 = MOV REG, REG`, `T2 = MOV REG, IMM`, `T3 = ADD REG, IMM`, `T4 = POP REG`, `T5 = RET`
- $B$ ($m = 7$): `T0 = PUSH REG`, `T1 = MOV REG, REG`, `T2 = MOV REG, IMM`, `T3 = ADD REG, IMM`, `NOP`, `T4 = POP REG`, `T5 = RET`

Células em **negrito** marcam o caminho ótimo reconstruído pelo traceback de $(6, 7)$ até $(0, 0)$:

| $i \backslash j$ | $\varepsilon$ (0) | `T0` (1) | `T1` (2) | `T2` (3) | `T3` (4) | `NOP` (5) | `T4` (6) | `T5` (7) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| $\varepsilon$ (0) | **0** | -2 | -4 | -6 | -8 | -10 | -12 | -14 |
| `T0` (1) | -2 | **2** | 0 | -2 | -4 | -6 | -8 | -10 |
| `T1` (2) | -4 | 0 | **4** | 2 | 0 | -2 | -4 | -6 |
| `T2` (3) | -6 | -2 | 2 | **6** | 4 | 2 | 0 | -2 |
| `T3` (4) | -8 | -4 | 0 | 4 | **8** | **6** | 4 | 2 |
| `T4` (5) | -10 | -6 | -2 | 2 | 6 | 7 | **8** | 6 |
| `T5` (6) | -12 | -8 | -4 | 0 | 4 | 5 | 6 | **10** |

**Leitura do traceback:**

1. $(6,7) \to (5,6)$: diagonal `match` (`RET` = `RET`, $+2$)
2. $(5,6) \to (4,5)$: diagonal `match` (`POP REG` = `POP REG`, $+2$)
3. $(4,5) \to (4,4)$: esquerda `gap` (`-` / `NOP`, $-2$)
4. $(4,4) \to (3,3)$: diagonal `match` (`ADD REG, IMM`, $+2$)
5. $(3,3) \to (2,2)$: diagonal `match` (`MOV REG, IMM`, $+2$)
6. $(2,2) \to (1,1)$: diagonal `match` (`MOV REG, REG`, $+2$)
7. $(1,1) \to (0,0)$: diagonal `match` (`PUSH REG`, $+2$)

**Resumo verificado:**

- Escore ótimo: $6 \times (+2) + 1 \times (-2) = 10$
- Colunas: $7$ ($6$ correspondências, $0$ substituições, $1$ lacuna)
- Identidade: $6 / 7 \approx 85{,}71\%$
- Cobertura: $6 / 6 = 100\%$ em $A$, $7 / 7 = 100\%$ em $B$
- Células avaliadas: $n \cdot m = 42$; células alocadas: $(n + 1)(m + 1) = 56$

---

## 3. Alinhamento local — Smith–Waterman (TA-03)

### 3.1 Definição de estado e casos-base

Para $0 \le i \le n$ e $0 \le j \le m$, definimos $H[i, j]$ como o **maior escore possível entre todos os alinhamentos globais de sufixos** de $A[0..i)$ e $B[0..j)$, incluindo o alinhamento vazio de escore $0$. Equivalentemente, $H[i, j]$ é o maior escore de um alinhamento entre subtrechos contíguos $A[p..i)$ e $B[q..j)$ com $0 \le p \le i$ e $0 \le q \le j$.

Como qualquer alinhamento pode iniciar vazio sem penalidade de flancos:

$$
H[i, 0] = 0 \quad (0 \le i \le n), \qquad H[0, j] = 0 \quad (0 \le j \le m)
$$

### 3.2 Recorrência e critério de máximo

Para $1 \le i \le n$ e $1 \le j \le m$:

$$
H[i, j] = \max \begin{cases}
0 & \text{(reinício / alinhamento vazio)} \\
H[i - 1, j - 1] + s(a_{i-1}, b_{j-1}) & \text{(diagonal)} \\
H[i - 1, j] + g & \text{(cima: lacuna em } B\text{)} \\
H[i, j - 1] + g & \text{(esquerda: lacuna em } A\text{)}
\end{cases}
$$

O escore ótimo local é:

$$
M^* = \max_{0 \le i \le n,\, 0 \le j \le m} H[i, j]
$$

- Se $M^* = 0$, não existe par de subtrechos com escore positivo: o algoritmo retorna `status = "no_positive_alignment"`, `score = 0`, `columns = []` e `intervals = {a: null, b: null}`.
- Se $M^* > 0$, o ponto de partida $(i^*, j^*)$ do traceback é a **primeira célula em ordem de linhas** (menor $i$, e em empate menor $j$) tal que $H[i^*, j^*] = M^*$.

### 3.3 Prova de corretude

**Teorema 2 (Otimalidade de $H[i, j]$ e de $M^*$).** Para todos $0 \le i \le n$ e $0 \le j \le m$, $H[i, j]$ iguala o maior escore dentre todos os alinhamentos de subtrechos $A[p..i)$ e $B[q..j)$ ($0 \le p \le i, 0 \le q \le j$). Consequentemente, $M^* = \max_{i,j} H[i, j]$ iguala o maior escore dentre todos os pares de subtrechos contíguos de $A$ e $B$ (incluindo o vazio).

*Demonstração por indução forte em $k = i + j$.*

- **Bordas ($i = 0$ ou $j = 0$).** Como $g < 0$, qualquer coluna em um alinhamento onde um dos lados é vazio tem escore negativo. Assim, o alinhamento ótimo terminando em $(i, 0)$ ou $(0, j)$ é o alinhamento vazio de $A[i..i)$ com $B[0..0)$ (ou simetricamente), cujo escore é $0 = H[i, 0] = H[0, j]$.
- **Passo indutivo ($i \ge 1$ e $j \ge 1$).** Suponha a afirmação válida para $(i-1, j-1)$, $(i-1, j)$ e $(i, j-1)$.
  1. *Limite superior:* seja $\mathcal{L}^*$ um alinhamento ótimo terminando nas fronteiras $i$ e $j$. Se $\mathcal{L}^*$ for vazio, seu escore é $0 \le H[i, j]$. Caso contrário, sua última coluna é $(a_{i-1}, b_{j-1})$, $(a_{i-1}, -)$ ou $(-, b_{j-1})$, estendendo um alinhamento de subtrechos que termina em $(i-1, j-1)$, $(i-1, j)$ ou $(i, j-1)$, respectivamente. Pela hipótese de indução, o escore do prefixo desse alinhamento é limitado pelo respectivo valor de $H$, logo $\text{escore}(\mathcal{L}^*) \le H[i, j]$.
  2. *Viabilidade:* se $H[i, j] = 0$, o alinhamento vazio atinge esse valor. Se $H[i, j] > 0$, o máximo é atingido por uma das três transições não nulas, que anexa uma coluna válida a um alinhamento ótimo do subproblema predecessor, produzindo um alinhamento de subtrechos terminando em $(i, j)$ com escore exatamente igual a $H[i, j]$.
- **Cobertura global dos subtrechos:** todo par de subtrechos contíguos $(A[p..i), B[q..j))$ termina em alguma fronteira $(i, j)$ com $0 \le i \le n, 0 \le j \le m$. Logo, tomar o máximo de $H[i, j]$ sobre toda a matriz cobre todos os pares de subtrechos possíveis. $\blacksquare$

### 3.4 Traceback local e diferenças para o global

Partindo de $(i^*, j^*)$ com $H[i^*, j^*] = M^* > 0$, o traceback repete enquanto $i > 0$, $j > 0$ e $H[i, j] > 0$, escolhendo o predecessor na mesma ordem determinística (**diagonal $\to$ cima $\to$ esquerda**). Como $H[i, j] > 0$, o valor não pode ter vindo do termo $0$ da recorrência, garantindo que ao menos uma das três igualdades seja satisfeita. Ao alcançar uma célula com $H[i_0, j_0] = 0$, o laço encerra **sem emitir coluna a partir da célula zero**.

A soma telescópica das colunas emitidas é $H[i^*, j^*] - H[i_0, j_0] = M^* - 0 = M^*$, e os intervalos retornados são $[i_0, i^*)$ em $A$ e $[j_0, j^*)$ em $B$.

| Aspecto | Needleman–Wunsch (global) | Smith–Waterman (local) |
|---|---|---|
| Bordas | $D[i,0]=i\cdot g,\; D[0,j]=j\cdot g$ | $H[i,0]=0,\; H[0,j]=0$ |
| Piso na recorrência | Sem piso (escores podem ser negativos) | Piso em $0$ ($\max(0, \dots)$) |
| Início do traceback | Sempre $(n, m)$ | Primeira célula máxima positiva $(i^*, j^*)$ em ordem de linhas |
| Parada do traceback | Sempre $(0, 0)$ | Primeira célula com valor $0$ |
| Sem correspondência positiva | `status = "aligned"` (escore $\le 0$) | `status = "no_positive_alignment"`, escore $0$, intervalos `null` |

### 3.5 Complexidade

- **Tempo:** preenchimento da matriz em $\Theta((n + 1)(m + 1))$ (com $n \cdot m$ células internas avaliadas); busca do máximo integrada ao preenchimento sem passo extra; traceback em $O(n + m)$.
- **Espaço:** $\Theta((n + 1)(m + 1))$ para a matriz completa e $O(n + m)$ para as colunas reconstruídas.

### 3.6 Exemplo local resolvido à mão

Exemplo citado nos requisitos (`RF-04`) e no roteiro de demonstração: $A = [\text{PUSH}, \text{ADD}, \text{RET}]$ e $B = [\text{NOP}, \text{ADD}, \text{MOV}]$, com pontuação padrão ($\text{match}=+2$, $\text{mismatch}=-1$, $\text{gap}=-2$):

| $i \backslash j$ | $\varepsilon$ (0) | `NOP` (1) | `ADD` (2) | `MOV` (3) |
|---|---:|---:|---:|---:|
| $\varepsilon$ (0) | 0 | 0 | 0 | 0 |
| `PUSH` (1) | 0 | **0** | 0 | 0 |
| `ADD` (2) | 0 | 0 | **2** | 0 |
| `RET` (3) | 0 | 0 | 0 | 1 |

- Máximo positivo: $H[2, 2] = 2$.
- Traceback: $(2, 2) \to (1, 1)$ via diagonal `match` (`ADD` = `ADD`, $+2$); em $(1, 1)$, $H[1, 1] = 0$, encerrando o laço.
- Intervalos: $A[1..2)$ e $B[1..2)$; $1$ correspondência, identidade $100\%$, cobertura $1/3 \approx 33{,}3\%$ em cada lado.
