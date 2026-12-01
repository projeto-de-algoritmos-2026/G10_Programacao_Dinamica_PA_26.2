/* Amostra C benigna e controlada v2 para a PoC ELF da TA-07.
 * Variante estruturalmente próxima de linear_fold_v1 com passo adicional,
 * sem chamadas externas, syscalls, alocação dinâmica ou acesso a arquivos e rede.
 */
int linear_fold_v2(int seed, int step, int scale) {
    int acc = seed + 11;
    int delta = step * scale;
    acc = acc ^ delta;
    acc = acc - (scale + 5);
    acc = acc + step;
    return acc;
}
