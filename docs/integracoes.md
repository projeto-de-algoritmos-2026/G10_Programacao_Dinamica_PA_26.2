# Integrações e análise exploratória

## Catálogo e agrupamento

Em **Matriz de similaridade em lote**, abra o catálogo e adicione `telemetry_v1_o2`, `telemetry_v2_o2` e `sensor_scale_control_o2`. Selecione o algoritmo global, normalização por opcode e pontuação padrão. Informe **0,45** no limiar e compare o lote. As versões de telemetria ficam juntas e o controle fica em um grupo próprio. Abra uma célula da matriz para inspecionar o par.

- `GET /catalog` lista os metadados do [manifesto 1.1](../datasets/manifest.json). O manifesto declara a origem, a região e a licença MIT das fixtures.
- `GET /catalog/{id}` retorna os metadados e o recorte JSON, com verificação do hash de arquivo, do hash canônico e da contagem. O servidor resolve caminhos sob o diretório local do catálogo. IDs inexistentes geram `404 fixture_not_found`; metadados, arquivos ou hashes inválidos geram `422 invalid_catalog`.
- `POST /align/batch` aceita `cluster_threshold` de 0 a 1. A ligação média combina os dois grupos cuja distância média entre os membros é menor, desde que seja menor ou igual ao limiar. Empates seguem a ordem original do lote. O resultado tem `status: "clustered"` e os grupos por rótulo. Um valor ausente fora da diagonal gera `status: "missing_similarity"` e identifica o par; a matriz continua disponível. A ordem dos grupos e seus membros segue a ordem dos recortes. A demonstração usa a [origem e reprodução do corpus](../datasets/README.md).

## Exportador Ghidra

Adicione `integrations/ghidra` aos diretórios de scripts do Ghidra, posicione o cursor dentro de uma função x86‑64 e execute `ExportThreatAlign.java`. Escolha um novo arquivo JSON. Carregue-o em qualquer recorte da interface usando Intel x86‑64. A exportação percorre o corpo da função em ordem de endereço e aplica as cotas de instruções do importador.

Para reproduzir a fixture da [PoC ELF](../experiments/elf-poc/README.md) com Ghidra 12.2 e JDK 25, execute na raiz do repositório. No Windows, use `analyzeHeadless.bat` e substitua os caminhos em `/tmp` por caminhos no diretório temporário do usuário.

```sh
analyzeHeadless /tmp ta18-ghidra -import experiments/elf-poc/samples/linear_fold_v1.elf.bin \
  -scriptPath integrations/ghidra -postScript ExportThreatAlign.java linear_fold_v1 /tmp/linear_fold_v1.json \
  -deleteProject
```

O [manifesto da exportação](../integrations/ghidra/manifest.json) registra símbolo, região, versão, hashes e licença. A referência estática da PoC e a exportação coincidem nas 19 instruções nos modos de opcode e tipos de operandos. As grafias dos operandos variam entre desmontadores e afetam o modo literal. Usar `-noanalysis` com a amostra original exercita a recusa de uma função sem instruções. Um objeto AArch64 pode ser usado para exercitar a recusa de arquitetura incompatível.

## AArch64

Selecione **GNU AArch64** no formulário e carregue os recortes de [telemetria](../datasets/aarch64/). Na API, use `"dialect": "aarch64-gnu"` em cada lado de `/align`, `/align/trace` e `/align/report`, ou em cada item de `/align/batch`. O relatório salva o dialeto para replay. Um valor desconhecido gera `unsupported_dialect`, e recortes de dialetos diferentes geram `mixed_architectures`. As cotas da comparação textual continuam valendo.

O piloto aceita mnemônicos com sufixo de condição e reconhece comentários com `;` ou `//`. O modo tipado cobre registradores gerais W/X, SP/WSP e os registradores zero, imediatos com `#`, modificadores de deslocamento imediato como `lsl #16` e formas de memória entre colchetes com registrador-base. A classificação de memória verifica a forma textual e o registrador-base. O modo literal preserva a grafia dos operandos. A importação de binários PE continua usando x86‑64.

Para reproduzir as listagens, instale as ferramentas de fixture em um ambiente Python separado. O gerador compila as fontes MIT em objetos relocáveis, seleciona o símbolo `mix_telemetry` e desmonta seus bytes estaticamente. O [manifesto AArch64](../datasets/aarch64/manifest.json) registra versões, parâmetros e hashes.

```sh
python -m pip install ziglang==0.17.1 capstone==5.0.9 pyelftools==0.33
python datasets/aarch64/generate.py --check
```

## Grafo de fluxo de controle

Em **Fluxo de controle x86-64**, carregue o exemplo e gere o grafo. As linhas tracejadas mostram continuidade. A lista de blocos inclui as instruções e destinos externos, indiretos e retornos.

`POST /inspect/control-flow` recebe `start`, `end` exclusivo e `instructions`, conforme a [fixture sintética MIT](../frontend/examples/flow.json). Cada instrução informa `address` hexadecimal, `size` em bytes e `instruction` em sintaxe Intel. As instruções devem estar ordenadas, sem sobreposição e iniciar em `start`. Saltos diretos usam endereços hexadecimais e destinos internos coincidem com o início de uma instrução. Uma lacuna nos endereços interrompe a continuidade. Chamadas são tratadas como instruções ordinárias para o fluxo intraprocedural. Os limites padrão são 256 instruções, 64 blocos e 128 arestas.

O [grafo esperado](../backend/tests/fixtures/ta18-flow-expected.json) foi anotado manualmente a partir da bifurcação `JZ`, da reconvergência no `RET` e dos endereços da fixture. Estas duas fixtures originais seguem a [licença MIT](../LICENSE).
