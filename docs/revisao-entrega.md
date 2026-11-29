# Revisão do relatório da Parte 2: alterações sugeridas antes da entrega

Revisão só de leitura: **nada foi alterado no relatório**. Base: `report/parte2/` no commit
`fc13376` (`develop`, depois do PR #16), campanhas `pi5-20261113` e `desktop-20261115`. Os
números de linha referem-se a esse commit.

Como foi feita:
1. os números do texto foram conferidos com `report/parte2/gerado/{pi5,desktop}/*` e com os
   CSV em `results/` (cerca de 60 afirmações numéricas);
2. as remissões para a Parte 1 foram conferidas com `report/seccoes/*.tex`;
3. foi conferido o que ficou por resolver da revisão anterior
   ([`revisao_jjr/REVISAO.md`](revisao_jjr/REVISAO.md)).

**Não verificado:** não havia TeX na máquina da revisão, por isso o PDF não foi compilado nem
visto. A paginação, as caixas a transbordar e a posição das figuras e tabelas ficam por
verificar depois de compilar.

Legenda:
- **[crítico]**: tem de ser corrigido antes da entrega;
- **[importante]**: erro factual ou afirmação que os dados não sustentam;
- **[menor]**: acabamento.

---

## Resumo

| # | Gravidade | Onde | Problema |
|---|---|---|---|
| E1 | crítico | `main.tex:37` | o modo de revisão está ligado: realces amarelos e notas "[secção nova]" no PDF |
| E2 | importante | `04-custo.tex:226-229` | na plataforma de referência, o p50 e o p99 estão trocados |
| E3 | importante | `02-prototipo.tex:76` | a legenda da Figura 1 remete para a Secção 6.1 da Parte 1, que é a dos princípios de desenho |
| E4 | importante | `03-metodo.tex:157`, `:202` | as duas frases sobre o papel dos pilotos contradizem-se; não se diz que L_max teve em conta os pilotos |
| E5 | importante | `07-hipoteses.tex:52`, `:58` | as afirmações sobre o débito vão além do que os dados sustentam |
| E6 | importante | falta uma subsecção | não há comparação com os trabalhos relacionados (já estava na revisão anterior, R1) |
| E7 | importante | entrega | não há vídeo (critério "Relatório / vídeo", 2 valores) |
| E8–E15 | menor | vários | ver abaixo |

Está bem, e não precisa de alteração:
- o resumo e as Secções 4.1 a 4.5;
- o custo marginal, as interações e as razões entre ChaCha20 e AES (Pi e computador de
  secretária);
- a Tabela 11 (comparação entre plataformas);
- o critério, a fronteira de Pareto, c\* e o +2 % de K11;
- H1 a H5, incluindo os pontos de equilíbrio de 430 e 620 mensagens;
- a calibração de Δa e Δs e os 16 ppm;
- os 427 patamares e as 7 de 33 subidas com o salto a 300 mensagens/s por sensor;
- a contagem dos testes (93 em C++; 54 de 61 em Python);
- todas as chaves `\cite` existem em `referencias.bib`;
- o código de medição em `2f5f62c` é igual ao de `79c4878`: só muda
  `tools/analysis/analyze.py`, e o `manifest.json` regista `"dirty": false`.

---

## E1 [crítico] Desligar o modo de revisão

`main.tex:37` tem `\revisaotrue`. Com ele ligado, o PDF sai com o texto alterado realçado a
amarelo e com as notas `\marcaNovo`, que aparecem como texto:
- `glossario.tex:3`: [secção nova];
- `03-metodo.tex:165`: [equação nova];
- `04-custo.tex:91`: [Tabela … gerada a partir dos dados e Figura … novas];
- `04-custo.tex:154`: [subsecção nova];
- `06-criterio.tex:7`: [equações novas].

O realce também se aplica à data na capa.

**Correção:**
```latex
\revisaofalse
```
Depois, compilar (`make` em `report/parte2/`) e voltar a guardar `report/parte2/main.pdf`. O
`main.pdf` guardado no repositório foi compilado com o modo de revisão ligado.

---

## E2 [importante] Plataforma de referência: p50 e p99 trocados

`04-custo.tex:226-229`. Hoje:
> O salto de latência da Secção 4.3 também aparece aqui, sem rede física no caminho, um patamar
> mais acima: a 500 mensagens/s por sensor, o **p50** de K0 e de K8 passa de 0,2 ms para cerca
> de 28 ms, com o gateway a 43 e 55 %. Também em K9 o **p50** da subida fica em 3 a 4 ms desde o
> primeiro patamar, contra um p99 de 0,47 ms nas execuções de custo.

O que diz `results/desktop-20261115/saturation.csv` (p50 / p99, em µs):

| Config. | 400 msg/s por sensor | 500 | 600 |
|---|---|---|---|
| K0 (3 subidas) | 63–74 / 137–167 | 59–70 / 28 081–28 101 | 8 656–8 665 / 28 419–28 424 |
| K8 (3 subidas) | 115–125 / 198–254 | 106–125 / 28 131–28 159 | 8 693–8 744 / 28 458–28 471 |

Em K9, do patamar de 10 ao de 125 mensagens/s por sensor: p50 entre 0,86 e 1,84 ms e p99 entre
2,6 e 4,9 ms.

Ou seja:
- a 500 mensagens/s por sensor, é o **p99** que salta para cerca de 28 ms; o p50 mantém-se
  abaixo de 0,13 ms e só salta a 600, para cerca de 8,7 ms;
- em K9, os 3 a 4 ms são o **p99** da subida; o p50 fica entre 0,9 e 1,8 ms.

Os valores do processador do gateway (43 e 55 %) estão corretos.

**Texto proposto:**
> O salto de latência da Secção~\ref{sec:saturacao} também aparece aqui, sem rede física no
> caminho, um patamar mais acima: a 500~mensagens/s por sensor, o p99 de K0 e de K8 passa de
> 0,1--0,25~ms para cerca de 28~ms, com o \emph{gateway} a 43 e 55\,\%, e o p50 sobe no patamar
> seguinte, para cerca de 8,7~ms. Também em K9 o p99 da subida fica entre 2,6 e 4,9~ms desde o
> primeiro patamar (p50 de 0,9 a 1,8~ms), contra 0,47~ms nas execuções de custo. Nos dois casos,
> a origem continua por determinar.

Sobre a origem do salto, ver E15.

---

## E3 [importante] Remissão errada na legenda da Figura 1

`02-prototipo.tex:76`: "A cadeia de camadas da Parte 1 (\PUm{Secção~6.1})". Na Parte 1, a
6.1 é "Princípios de desenho" (`report/seccoes/06-proposta.tex:9`). A arquitetura em camadas, e
a figura que a mostra, estão na **6.2**, "Arquitetura em camadas" (`06-proposta.tex:28`).

**Correção:**
```latex
da Parte~1 (\PUm{Secção~6.2}) está no \emph{gateway} de ensaio.
```

As outras remissões para a Parte 1 foram conferidas e estão certas: Secções 5.2.6, 6, 6.3 a
6.9, 6.11, 7, 7.5 e 8.1.

---

## E4 [importante] O papel dos pilotos, e L_max

Há duas frases contraditórias:
- `03-metodo.tex:156-157`: os pilotos "serviram para fixar os patamares de carga e
  $R_{\text{alvo}}$";
- `03-metodo.tex:202-204`: "Os pilotos serviram **apenas** para confirmar que nenhum dos
  valores coincide com o limite de uma configuração".

O `params.toml` guardado na campanha (`results/pi5-20261113/params.toml`) diz que:
- R_alvo e L_max vêm do cenário de aplicação e foram acordados pelo grupo depois dos três
  pilotos;
- L_max = 50 ms foi escolhido também para que o débito máximo dependa da perda e não do salto
  de latência dos pilotos ("p99 reaches 20–27 ms at 300–400 msg/s per sensor, so 10 ms would
  make it depend on that noisy knee").

Nada disto é um problema: os parâmetros foram fixados antes da campanha, e isso fica provado
pelo resumo SHA-256 no `manifest.json`. Mas o texto deve dizê-lo de uma só forma, e mencionar a
razão de L_max. Um avaliador que abra o `params.toml` vai encontrá-la lá.

**Texto proposto**, `03-metodo.tex:156-157`:
> A campanha foi precedida de três pilotos (quatro configurações, três repetições, 15~s), que
> serviram para fixar os patamares de carga, para confirmar os parâmetros do critério
> (Secção~\ref{sec:parametros}) e para validar o próprio instrumento: […]

**Texto proposto**, `03-metodo.tex:200-204`, a partir de "com $L_{\max} = 50$~ms":
> […] com $L_{\max} = 50$~ms, um limite de tempo real não estrito adequado à supervisão e ao
> controlo. Os pilotos serviram para confirmar que nenhum dos valores coincide com o limite de
> uma configuração, onde o veredicto mudaria de uma repetição para outra, e que $L_{\max}$ fica
> acima do salto de latência que neles apareceu a 300--400~mensagens/s por sensor (p99 de 20 a
> 27~ms): com um limite mais apertado, o débito máximo dependeria desse salto, e não da perda.

---

## E5 [importante] Afirmações sobre o débito

### E5.1 H4: "é o que mais reduz o débito máximo"

`07-hipoteses.tex:56-58`: o TLS "é o que mais reduz o débito máximo (de 60 000 para 40 000
mensagens/s)". Isto só é verdade na passagem K0→K1. O envelope sem TLS (K10) sustenta 25 000,
menos do que K1 (40 000) e do que K3 (30 000), que tem TLS e envelope. Comparado com K0, quem
mais reduz o débito é o envelope sozinho.

**Texto proposto:**
> […] mas o TLS custa também 7,9~$\mu$s por mensagem, tanto como o envelope inteiro
> (7,2~$\mu$s), e reduz o débito máximo de 60\,000 para 40\,000~mensagens/s (K0$\to$K1).

### E5.2 H1: "reduz o débito máximo em 25 %"

`07-hipoteses.tex:52`. A redução de 40 000 para 30 000 (K1→K3) são dois patamares da subida,
mas as subidas sobrepõem-se:
- K1 sustentou 35 000 / 40 000 / 40 000;
- K3 sustentou 30 000 / 30 000 / 35 000.

No computador de secretária, K1 e K3 sustentam o mesmo patamar, e a Secção 7 já o diz. A
Secção 4.3 diz que um patamar de diferença está dentro da resolução da subida, e isto está
próximo desse limite. A ressalva de H1 mantém-se, mas deve ser dita com a incerteza.

**Texto proposto:**
> Mas, nesta rede local cablada, a latência é tão baixa que o envelope representa 17\,\% do p50
> de K1, e o débito máximo desce de 40\,000 para 30\,000~mensagens/s (dois patamares da subida;
> numa das subidas, K1 e K3 sustentaram ambos 35\,000, e no computador de secretária a diferença
> não se observa). A hipótese vale para a latência; para o débito, o envelope pode não ser
> desprezável num processador como o do Raspberry~Pi.

As conclusões (`10-conclusoes.tex:44`, "H1, com uma ressalva quanto ao débito") continuam
certas.

---

## E6 [importante] Comparação com os trabalhos relacionados

Isto já estava na revisão anterior (R1), e só foi resolvido em parte. Os outros trabalhos são
citados na introdução, mas a Parte 2 só os discute num ponto: Prantl et al., em H4. Spielvogel,
Segarra, Malina, Sadio, Javadi e Dahlmanns aparecem só na lista da `01-introducao.tex:8-10`. O
critério "Testes e comparativos práticos de resultados" vale 6 valores, e é este o seu ponto mais
fraco.

**Proposta:** uma subsecção curta no fim da Secção 7, ou antes das conclusões, "Comparação com
os trabalhos relacionados", com três ou quatro parágrafos:
1. **O que só este trabalho mede.** Retomar a lacuna L5 e a Tabela 13 da Parte 1
   (posicionamento da proposta). Nenhum dos estudos mede, no mesmo ensaio, o custo de cada
   mecanismo e os ataques que ele impede (`report/seccoes/05-resultados.tex:372-373`).
2. **Custo do TLS.** Comparar o 7,9 µs por mensagem e o 3,4 ms por negociação com os valores de
   Prantl et al. e de Spielvogel et al. no ESP8266. Notar que a plataforma é outra, um
   microcontrolador contra um Cortex-A76, e por isso só a ordem de grandeza e a razão entre o
   custo da negociação e o custo por mensagem são comparáveis.
3. **Custo da proteção da mensagem.** Comparar o custo do envelope com o de Sadio et al.
   (ChaCha20-Poly1305 no Arduino UNO) e com a análise de Malina et al. (Schnorr, só por contagem
   de operações). A assinatura Ed25519 de K9 é o ponto de comparação natural para os esquemas
   com não repúdio.
4. **Broker não confiável.** Segarra et al. (*broker* em TrustZone) protegem o conteúdo no
   *broker* com *hardware*. Aqui, o envelope dá a mesma confidencialidade sem confiar no
   *broker*, e os cenários com *broker* ativo mostram o limite: o atraso e a supressão não são
   detetados.

**Atenção:** os valores dos outros trabalhos têm de vir dos artigos (ou da extração no Anexo B da
Parte 1), com a página ou a tabela. Esta revisão não os confirmou. Se um artigo não der um número
comparável, dizê-lo, em vez de estimar.

---

## E7 [importante] Vídeo

O critério "Relatório / vídeo" vale 2 valores, e o repositório não tem vídeo nem *link*. Se for
entregue um vídeo, pôr o *link* no anexo de reprodução (`anexo-a-reproducao.tex`) e no
`README.md`. A revisão anterior sugeriu um guião de 5 minutos:
1. o problema;
2. a arquitetura;
3. uma demonstração com o *preset* `hardened` contra o ataque;
4. K8 e K9;
5. H4 e H5.

---

## E8 [menor] Razões abaixo do valor real

- `04-custo.tex:25-26`: "cinquenta vezes menos do que $L_{\max}$". 50 ms / 0,726 ms = 69.
  Escrever "cerca de setenta vezes menos".
- `07-hipoteses.tex:49`: "mil vezes menos do que $L_{\max}$". 50 ms / 25 µs = 2 000. Escrever
  "duas mil vezes menos".

## E9 [menor] "K8 não é pior do que K11 em nenhuma métrica de custo"

`06-criterio.tex:74-75`. Nos octetos por mensagem, K8 tem 177,85 e K11 177,80
(`gerado/pi5/summary.csv`). A diferença é irrelevante, mas a frase, tal como está, é falsa.

**Texto proposto:**
> […] porque K8 não é pior do que K11 em nenhuma métrica de custo para além do ruído, e K9 é a
> mais cara em processador, latência, octetos e débito.

## E10 [menor] Processador do broker no patamar seguinte

`04-custo.tex:83`: "enquanto o \emph{broker} fica entre 15 e 80\,\%". No patamar que satura,
os dados dão entre 14,0 e 82,8 % (e, para o *gateway*, entre 94,2 e 100,1 %, o que bate com o
"93–100 %" do texto). Escrever "entre 14 e 83\,\%".

## E11 [menor] "Admissíveis" na telemetria

`06-criterio.tex:46-50`: "As configurações admissíveis são as mesmas nos dois casos (K5 a K8, K10
e K11 […])". Mas a frase seguinte diz que K9 cumpre os requisitos da telemetria não sensível, e
por isso também é admissível nesse caso. Só fica de fora por não ser exequível.

**Texto proposto:**
> As configurações admissíveis e exequíveis são as mesmas nos dois casos (K5 a K8, K10 e K11;
> […]).

## E12 [menor] Incerteza residual: 0,21 ou 0,20 ms

Isto já estava na revisão anterior (R10), e continua igual:
- `08-validacao.tex:58` e `09-ameacas.tex:39` dão 0,21 ms;
- `gerado/pi5/calibration.md`, de onde vem a calibração, dá 0,200 ms.

Os dois valores estão certos, mas medem conjuntos diferentes:

| Conjunto | Incerteza máxima |
|---|---|
| execuções de custo (`runs.csv`) | 0,178 ms |
| patamares sustentados da subida (os usados na calibração) | 0,200 ms |
| todos os patamares da subida, incluindo os que saturam | 0,208 ms |

**Correção** em `08-validacao.tex:58`, que é o valor que entra na calibração:
> […] a incerteza residual foi no máximo de 0,20~ms nas execuções usadas na calibração
> (Secção~\ref{sec:ameacas}).

Em `09-ameacas.tex:38-40`:
> […] no máximo 0,21~ms na campanha, contando os patamares em sobrecarga (0,20~ms nos usados
> na calibração e 0,18~ms nas execuções de custo).

## E13 [menor] Legenda da tabela de saturação

`tools/analysis/analyze.py:473` gera "mediana e máximo de cada uma das subidas de carga". A
tabela não tem uma coluna de máximo: dá a mediana e o valor de cada subida.

**Correção** em `analyze.py`:
```python
f"{lmax_txt}): mediana das três subidas de carga e valor de cada uma, e "
```
Depois, `make dados` e `make`.

## E14 [menor] Tabelas do anexo sem a plataforma na legenda

O anexo inclui `desktop/summary` e `desktop/criterion`. As legendas são iguais às das tabelas do
Raspberry Pi nas Secções 4.1 e 6 ("Custo por configuração (processador, latência) […]"), e quem
folheia o PDF não as distingue. A tabela de saturação já inclui o processador
(`{where}`, `analyze.py:470-472`).

**Correção:** acrescentar a mesma informação às legendas geradas em `analyze.py:313` (resumo) e
`analyze.py:630` (critério). Por exemplo: "Custo por configuração no Raspberry~Pi~5
(processador, latência) […]" e "[…] no AMD Ryzen 7 3700X […]".

## E15 [menor] O salto de latência: uma hipótese a registar

Nas Secções 4.3, 4.6 e 9, o salto de latência fica como "origem não determinada". Os dados têm
um padrão que vale a pena registar, como hipótese, no trabalho futuro:
- o p99 fica em cerca de 20–35 ms nas duas máquinas;
- o padrão é o mesmo em todas as configurações, incluindo K0;
- o p99 **desce** à medida que a carga sobe: no Pi, em K0, 35 ms a 400, 28 ms a 500, 21 ms a
  800 mensagens/s por sensor; no computador de secretária, 28 → 17 ms entre 500 e 1 000.

É o comportamento de um temporizador ou de agrupamento de envios, que se esvazia mais depressa
quando há mais tráfego, e não o de uma fila de processamento. Candidatos a verificar:
- a interação entre o algoritmo de Nagle e o ACK atrasado do TCP;
- agrupamento de envios nos agentes de sensores em Python.

**Não confirmado:** é só uma hipótese. Se entrar no relatório, deve ser como hipótese, em
"Trabalho futuro" (`10-conclusoes.tex:60-64`), e não como explicação.

---

## O que ficou da revisão anterior

| Item | Estado |
|---|---|
| R1 Referências | resolvido em parte; falta a comparação com outros trabalhos (E6) |
| R2 Glossário, R3 H4 e Prantl, R4 K10, R5 contagem de testes, R6, R7 equações, R9 estrutura | resolvidos |
| R8 Tabelas escritas à mão | a de saturação já é gerada; a de cenários (`05-protecao.tex`) continua escrita à mão (conferida com `scenarios.md`: bate) |
| R10 Pequenas imprecisões | resolvidas, exceto a incerteza de 0,21 / 0,200 ms (E12) |
| R12 "(—)" nas legendas, R13 inglês e ponto decimal, R14, R15, R18 | resolvidos |
| T1 Retirar o Wireshark do código | não feito (`tools/wireshark/` continua); o relatório usa a redação neutra (b), que está certa nesse caso |

## Ordem sugerida

1. E2, E3, E4, E5, E8 a E12 (texto, `seccoes/*.tex`).
2. E13 e E14 (`analyze.py`), depois `make dados PI=pi5-20261113 DESKTOP=desktop-20261115`.
3. E6 (subsecção nova) e, se for o caso, o *link* do vídeo (E7).
4. E1 por último: `\revisaofalse`, `make`, ver o PDF inteiro e guardar o `main.pdf`.
