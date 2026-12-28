# RT Patcher

Faz binários x86-64 compilados para `x86-64-v2/v3/v4` rodarem numa CPU
mais simples **sem QEMU** — por exemplo o `rt-v13` (RT Lab) num Pentium
Dual-Core E5300 (nível baseline, só até SSSE3).

## Por quê

Esses binários trazem na nota ELF `.note.gnu.property` a exigência
`x86 ISA needed: x86-64-v3`. O glibc então recusa o programa com
`CPU ISA level is lower than required`, mesmo quando o código gerado
não usa nenhuma instrução v2/v3 de verdade.

## O que ele faz

1. Lê a nota do ELF e o nível de ISA exigido.
2. Detecta o nível da sua CPU (`/proc/cpuinfo`).
3. Escaneia o código com `objdump` atrás de instruções que a sua CPU
   não tem (AVX/AVX-512/SSE4.1/POPCNT/BMI/FMA/AES/...).
4. **Traduz** as instruções VEX (AVX) de 128 bits que têm equivalente
   legado SSE no mesmo espaço — `vmovsd→movsd`, `vaddps→addps`,
   `vmulps→mulps`, `vpxor→pxor`, `vcvtss2sd→cvtss2sd`,
   `vmovq→movq`, `vzeroupper→nop`, etc. — preenchendo o restante com
   NOPs. Algumas traduções escalares são *aproximadas*: zeram os bits
   altos do registrador em vez de mesclar o operando-fonte (exatas
   para uso escalar, que é o caso dos cálculos do programa).
5. Baixa a exigência na nota para o nível da sua CPU, verifica o
   candidato (re-escanear o resultado) e só então grava a cópia
   `<nome>-cpu` (o original fica intacto).
6. Se restarem instruções sem tradução segura, **recusa** patchear
   (daria `Illegal instruction`) e sugere recompilar com
   `-march=x86-64`. Use `--no-translate` para desligar a tradução e
   `--force` para aplicar mesmo assim, por sua conta e risco.

## Uso

### Janela (app)

```bash
rt-patcher --gui                 # ou pelo menu de apps: "RT Patcher"
rt-patcher --gui ~/Downloads/rt-v14
```

Também dá para abrir pelo gerenciador de arquivos: botão direito no
binário → *Abrir com* → **RT Patcher**.

### Terminal

```bash
rt-patcher ~/Downloads/rt-v14            # cria rt-v14-cpu
rt-patcher --dry-run ~/Downloads/rt-v14  # só analisa, não escreve nada
rt-patcher -o ~/Downloads/rt-v14-cpu ~/Downloads/rt-v14
rt-patcher --inplace ~/Downloads/rt-v14  # no lugar, com backup .bak
rt-patcher --force ~/Downloads/rt-v14    # ignora o scan (por sua conta e risco)
```

Vários arquivos de uma vez também funcionam. Códigos de saída:
`0` ok/compatível/patcheado, `2` bloqueado por instruções
incompatíveis, `1` outro erro.

## Requisitos

- Python 3
- `objdump` (pacote `binutils`) para o scan de segurança
- GTK4 e PyGObject opcionais, apenas para a interface gráfica

O código pode ser executado diretamente com `python rt-patcher.py`. Para
instalação no PATH, crie um link simbólico chamado `rt-patcher` apontando
para `rt-patcher.py` em um diretório presente no seu PATH.

## Limitações

- Apenas ELF 64 bits little-endian x86-64 (a nota citada é desse formato).
- O scan é heurística por mnemônica do `objdump` — não é um verificador
  formal. Binários com instruções realmente incompatíveis precisam ser
  recompilados com `-march=x86-64` (baseline) ou `-march=x86-64-v2`
  conforme a CPU alvo.
## v2.0: tradução com trampolins (cave RX + sombras no BSS)

Quando alguma instrução VEX/AVX não cabe no mesmo espaço do original, o
patcher entra em **modo trampolim**: cria uma cave executável (RX) no fim
do arquivo, reaproveitando o `PT_NOTE` de build-id (`NT_GNU_BUILD_ID`,
20 bytes) como novo `PT_LOAD`, e estende o BSS do segmento RW para
guardar as metades altas (128 bits) de cada `ymm` ("sombras"). Cada
instrução original vira `jmp rel32` para o trampolim; quando ela tem
menos de 5 bytes, a instrução seguinte é "roubada" e executada no fim do
trampolim.

Cobre AVX/AVX2 de 128 e 256 bits: moves, operações binárias/unárias,
escalares com merge exato, shuffles/permutas (inclusive variáveis),
broadcasts, insert/extract de 128 bits, maskload/maskstore, FMA e
equivalências SSE2 para SSE4.1 sem forma legada (`vpinsr*`, `vpmuldq`,
`vpmulld`, `vpmulhrsw`). Instruções fora do escopo (ex.: AVX-512) são
recusadas com mensagem honesta, sem gerar binário com SIGILL.

Validado contra oráculo QEMU (`-cpu max`) nos 35 exemplos de
Triple-Z/AVX-AVX2-Example-Code: 35/35 com saída idêntica em Pentium
E5300 (SSE2/SSSE3). Limitações conhecidas: requer ELF com `PT_NOTE` de
build-id reaproveitável; `vpmulhrsw` emulado via SSE2 pode divergir no
caso extremo `-32768 * -32768`.
