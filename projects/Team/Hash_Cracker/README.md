# Hash Cracker

![Mode](https://img.shields.io/badge/Mode-Team-402)
![Difficulty](https://img.shields.io/badge/Difficulty-N4_Avan%C3%A7ado-orange)
![Stack](https://img.shields.io/badge/Stack-C%2B%2B-00599C)

> Ferramenta multi-threaded de quebra de hash com ataques de dicionário, força bruta e mutação baseada em regras.

> [!NOTE]
> **Sucessor de:** [`Hash_ID`](../../Individual/Hash_ID/README.md) — identifique hashes primeiro, depois quebre-os.

_Esta é uma visão geral rápida — teoria de segurança, arquitetura e orientações completas estão nos [/learn](./learn/00-OVERVIEW.md)._

## 🎯 Objective

Construir uma ferramenta multi-threaded de quebra de hashes que suporta ataques de dicionário, força bruta e mutação baseada em regras, com detecção automática do algoritmo e exibição de progresso em tempo real.

## 🧠 Learning Outcomes

- Como funciona a quebra de hashes (dicionário, brute force, regras)
- C++ moderno (C++23): concorrência, threads, particionamento de trabalho
- CMake e build systems
- Wordlists mapeadas em memória (zero-copy para arquivos grandes)
- Otimização de busca e particionamento de keyspace
- Medição do custo real de quebrar um hash

## � Caso tenha dificuldades com a base do projeto

> [!NOTE]
> Este projeto exige conforto com C++ e concorrência. Os módulos `learn/` cobrem o essencial, mas estes recursos ajudam a recuperar a base rapidamente.

- [C++ Multithreading Tutorial — freeCodeCamp.org](https://youtu.be/gvQGKRlgop4?si=wtGQfEuwxbX5bIoT) — explicação prática de threads e sincronização
- [C++ Build System Tutorial | CMake — The Cherno](https://youtu.be/5glH8dGoeCA?si=tCf6lnGwIYWTp1qx) — introdução rápida ao CMake
- [Hash Cracking Basics — Null Byte](https://youtu.be/1yaHe7zWg1k?si=qGC1LDWNtKH-5aN2) — conceitos práticos sobre ataques de dicionário e força bruta

## 🛠️ Scope

### MVP

- Concluir os **Desafios 1–3 (fáceis)** em `learn/04-CHALLENGES.md`: suporte a SHA3, quebra em lote e exibição colorida do tipo de hash.
- Manter funcionando a quebra por dicionário, a detecção automática, o particionamento de trabalho e a execução multi-threaded que sustentam a base do projeto.
- Demonstrar cada desafio com testes automatizados e uma execução usando as wordlists de demonstração.

### Stretch

- **Desafios 4–6 (intermediários):** arquivo de regras personalizado, retomada por arquivo de progresso e ataque de máscara.

### Conquer

- **Desafios 7–9 (avançados/especialista):** rainbow table, aceleração por GPU e quebra distribuída.
- **Desafio 10 (desempenho):** suíte de benchmark comparando algoritmos, ataques e configurações de threads.

## ✅ Definition of Done

- [ ] Compila com CMake e CCache sem erros
- [ ] `hashcracker --hash <hash> --wordlist <file>` quebra hashes de demonstração
- [ ] Ataques de dicionário, brute force e regras funcionam
- [ ] Multi-threading com particionamento de trabalho sem contenção
- [ ] Testes automatizados passam
- [ ] Completar os desafios definidos no MVP (Desafios 1–3) em `learn/04-CHALLENGES.md`

## 🧪 Validation

```bash
hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --wordlist wordlists/10k-most-common.txt
# ✔ QUEBRADO: password
```

Teste com os [hashes de demonstração](#hashes-de-demonstração) abaixo.

O banner identifica quando o algoritmo foi **especificado** com `--type` e
quando é apenas uma **hipótese automática pelo comprimento** do hash. Para
digests de 64 ou 128 caracteres, o programa pede `--type`, pois SHA2 e SHA3
compartilham esses comprimentos. Em saídas redirecionadas, a indicação aparece
em `stderr` antes da busca.

### Quebra em lote

Crie um arquivo com um hash por linha e escolha um único algoritmo para a execução:

```bash
./build/debug/hashcracker --hash-file hashes.txt --type sha3-256 \
  --wordlist tests/data/small_wordlist.txt --threads 2
```

O programa percorre a wordlist uma vez, calcula cada hash candidato uma vez e
compara o resultado com todos os alvos. Ele informa `FOUND`, `NOT FOUND` ou
`INVALID` para cada linha, incluindo linhas repetidas. Um hash inválido deve ser
hexadecimal e ter o comprimento do algoritmo escolhido. `--type` é obrigatório
no modo em lote; `--hash` e `--output` não podem ser usados com `--hash-file`.
O código de saída é 0 somente quando todos os alvos são encontrados e não há
linhas inválidas. Os modos `--bruteforce` e `--rules` também podem ser usados.

### Retomar força bruta

Use `--checkpoint` para salvar o progresso a cada segundo. Interrompa com
`Ctrl+C` depois que o arquivo aparecer; para continuar, repita os mesmos
parâmetros e troque `--checkpoint` por `--resume`:

```bash
./build/debug/hashcracker --hash HASH --type sha256 --bruteforce \
  --charset lower,digits --max-length 6 --threads 2 --checkpoint busca.chk

./build/debug/hashcracker --hash HASH --type sha256 --bruteforce \
  --charset lower,digits --max-length 6 --threads 2 --resume busca.chk
```

O arquivo registra alvo, algoritmo, charset, salt, comprimento máximo,
quantidade de threads, tempo, candidatos concluídos e a próxima posição segura
de cada thread. A retomada exige os mesmos parâmetros e rejeita arquivos
corrompidos ou incompatíveis. O checkpoint é removido quando o hash é
encontrado; se a busca esgotar os candidatos, ele permanece com as posições
finais. Uma nova busca não substitui um checkpoint existente: use `--resume`
ou outro caminho. O recurso é exclusivo da força bruta com um único alvo.

### Benchmark reproduzível

Na raiz do projeto, execute:

```bash
./build/debug/hashcracker --benchmark --benchmark-output resultados.csv
```

O modo usa a wordlist incluída de 10.000 palavras (10 passagens) e força bruta
com letras minúsculas e dígitos até comprimento 3 (5 passagens). Ele mede MD5
e SHA-256 nos dois ataques, com 1 e 2 threads. Cada configuração tem um
aquecimento e cinco medições completas: nenhum hash alvo encerra a busca cedo.
O terminal mostra tempo mediano, intervalo mínimo–máximo e taxa mediana em
hashes por segundo. O CSV guarda cada medição (`sample`) e cada resumo
(`summary`), incluindo operações realizadas, modelo da CPU e CPUs lógicas.

Ao final, uma carga fixa maior de SHA-256 por força bruta (até comprimento 4,
2 threads) compara a mesma busca sem e com checkpoint. O custo informado é a
diferença entre as medianas. O CSV registra quantas gravações ocorreram e
quantos candidatos já estavam em um checkpoint periódico; se a busca terminar
antes do primeiro intervalo de um segundo, esse último valor será zero. Para
uma demonstração de trabalho realmente recuperado após interrupção, use
`--checkpoint` e `--resume` na mesma busca, como descrito acima. Os resultados
dependem da CPU, da carga da máquina e do ambiente de execução; compare as
configurações medidas na mesma máquina.

## 🎬 Demo

Execute a ferramenta com os hashes de demonstração e explique:

- Como o ataque de dicionário funciona e por que wordlists importam
- Como o brute force particiona o keyspace entre threads
- Como as regras geram mutações de candidatos
- Como o particionamento de trabalho evita contenção entre threads

## 👥 Suggested Team Breakdown

| Workstream    | Responsabilidade                                                        |
| ------------- | ----------------------------------------------------------------------- |
| **Hash**      | Detecção de algoritmo, interface de hashing (MD5, SHA1, SHA256, SHA512) |
| **Attack**    | Dicionário, brute force, particionamento de keyspace                    |
| **Rules**     | Sistema de mutação baseada em regras                                    |
| **IO**        | Carregamento de wordlists, mapeamento em memória, entrada/saída         |
| **Threading** | Particionamento de trabalho, sincronização, progresso                   |
| **Display**   | Interface de terminal, barra de progresso, ETA                          |

> **Dica:** cada workstream pode ser desenvolvido em paralelo se as interfaces forem definidas primeiro. Combine os módulos na fase de integração.

## Milestones

| Milestone            | Prazo estimado | Entregável (referência `learn/`)                                                                         |
| -------------------- | -------------- | -------------------------------------------------------------------------------------------------------- |
| M1 — Fundação        | Semana 1       | CMake setup, detecção de hash, interface de hashing (ver `learn/00-OVERVIEW.md`, `learn/01-CONCEPTS.md`) |
| M2 — Ataques básicos | Semana 2       | Dicionário + brute force em single-thread (ver `learn/03-IMPLEMENTATION.md`)                             |
| M3 — Regras          | Semana 3       | Sistema de mutação baseada em regras (ver `learn/03-IMPLEMENTATION.md`, `learn/04-CHALLENGES.md`)        |
| M4 — Concorrência    | Semana 4       | Multi-threading com particionamento de trabalho (ver `learn/03-IMPLEMENTATION.md`)                       |
| M5 — Integração      | Semana 5       | Integração de todos os módulos, testes, demo (ver `learn/04-CHALLENGES.md`)                              |

## 🚀 Getting Started

```
bash
./install.sh
hashcracker --hash 5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8 \
  --wordlist wordlists/10k-most-common.txt
# ✔ QUEBRADO: password
```

> [!TIP]
> Este projeto usa o [`just`](https://github.com/casey/just) como executor de comandos. Digite `just` para ver todos os comandos disponíveis.
>
> Instalação: `curl -sSf https://just.systems/install.sh | bash -s -- --to ~/.local/bin`

## Hashes de Demonstração

| Hash                                                               | Tipo   | Texto simples |
| ------------------------------------------------------------------ | ------ | ------------- |
| `5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8` | SHA256 | password      |
| `8621ffdbc5698829397d97767ac13db3`                                 | MD5    | dragon        |
| `ed9d3d832af899035363a69fd53cd3be8f71501c`                         | SHA1   | shadow        |

## 📚 Learning Resources

| Módulo                                           | Tópico                                        |
| ------------------------------------------------ | --------------------------------------------- |
| [00 - Visão Geral](learn/00-OVERVIEW.md)         | Pré-requisitos e início rápido                |
| [01 - Conceitos](learn/01-CONCEPTS.md)           | Teoria de segurança e violações do mundo real |
| [02 - Arquitetura](learn/02-ARCHITECTURE.md)     | Design do sistema e fluxo de dados            |
| [03 - Implementação](learn/03-IMPLEMENTATION.md) | Passo a passo do código                       |
| [04 - Desafios](learn/04-CHALLENGES.md)          | Ideias de extensão e exercícios               |

## 🔗 Referências externas

- learncpp.com — https://www.learncpp.com/
- Crypto 101 — https://www.crypto101.io/
- C++ Concurrency patterns — artigos e capítulos relevantes (ver links indicados nos módulos `learn/`)

---

@CarterPerez-dev | Copyright (C) 2026 Murilo Miacci
