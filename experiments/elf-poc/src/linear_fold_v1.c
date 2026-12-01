/* Amostra C benigna e controlada v1 para a PoC ELF da TA-07.
 * Opera apenas sobre argumentos inteiros e variáveis locais, sem chamadas
 * externas, syscalls, alocação dinâmica ou acesso a arquivos e rede.
 */
int linear_fold_v1(int seed, int step, int scale) {
    int acc = seed + 7;
    int delta = step * scale;
    acc = acc ^ delta;
    acc = acc + (step - 3);
    return acc;
}
