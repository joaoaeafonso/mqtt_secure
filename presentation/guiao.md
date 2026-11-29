# Guião da apresentação em vídeo — Projeto SRSI, Parte 2

Duração-alvo: **cerca de 14 min**, com 1 min de folga para o máximo de 15.

Ficheiros nesta pasta:

| Ficheiro | O que é |
|---|---|
| `apresentacao.pdf` | os 15 diapositivos (16:9) |
| `guiao.md` | este guião: quem diz o quê, e o que se mostra na demonstração |
| `slides.html` | a fonte dos diapositivos (editar aqui, não no PDF) |
| `build.sh` | gera o PDF a partir de `slides.html` (ver o fim deste guião) |

Todos os números dos diapositivos vêm do relatório da Parte 2 (`report/parte2/gerado/`,
campanha `pi5-20261113`). As falas abaixo usam os mesmos números; **não mudem um sem mudar o
outro**.

A distribuição por pessoas é uma proposta. Para trocar quem apresenta um diapositivo, mudem o
nome aqui e o atributo `data-speaker` da `<section>` correspondente em `slides.html`, e voltem a
gerar o PDF.

---

## Distribuição

| Quem | Diapositivos | Partes | Tempo |
|---|---|---|---|
| **Rodrigo Gorjão** | 1–4 e 15 | abertura, problema, Parte 1, arquitetura; conclusões | 2:45 + 0:40 |
| **João Tendeiro** | 5–7 | protótipo, configurações, método | 2:10 |
| **João Afonso** | 8, demonstração, 9 | demonstração ao vivo e resultados de proteção | 5:05 |
| **Jossivalter Leal** | 10–14 | custo, débito, critério, hipóteses, validação | 3:30 |
| | | **Total** | **≈ 14:10** |

Ritmo de referência: cerca de 130 palavras por minuto. As falas foram escritas para esse ritmo.
Se, num ensaio, alguém passar mais de 10 s do seu tempo, cortem uma frase, não acelerem.

---

## Antes de gravar

### Preparar a demonstração (João Afonso, 15 min antes)

O laboratório corre na máquina de quem faz a demonstração. Estes comandos **iniciam serviços
locais** (broker, gateway, sensores, atacante e o painel em `http://127.0.0.1:8088/`, só
acessível a partir dessa máquina).

1. Lançar o laboratório, por uma de duas formas:
   ```bash
   ./run.sh                          # compila o que faltar, 100 sensores, abre o painel
   # ou, só com Docker:
   docker compose up -d --build      # painel em http://127.0.0.1:8088/
   ```
2. Esperar **pelo menos 1 minuto**, para os gráficos terem histórico e o tráfego estabilizar.
3. No browser:
   - zoom a 80–90 %, de forma a ver de uma vez as duas filas de botões, os três quadros de cima
     e a tabela dos ataques;
   - fechar os outros separadores e esconder a barra de favoritos.
4. Pôr o laboratório no estado inicial: clicar **Stop everything** e depois **D0** (na fila
   *Defence ladder*).
5. Fazer **um ensaio completo** da demonstração (ver abaixo) e voltar ao estado inicial do passo 4.
6. Plano B pronto (ver o fim da secção da demonstração).

### Gravação

- Uma chamada (Teams, Zoom) com gravação, ou o OBS, a 1920×1080. Quem tem a vez partilha o
  ecrã. Em alternativa, cada pessoa grava a sua parte e junta-se no fim.
- O PDF em ecrã inteiro (modo de apresentação). Na demonstração, o João Afonso partilha a janela
  do browser e, no fim, volta ao PDF no diapositivo 9.
- Notificações desligadas; microfone testado; uma frase de passagem no fim de cada bloco
  ("Passo ao …"), já incluída nas falas.

---

## Guião por diapositivo

### 1 · Título — Rodrigo Gorjão — 0:20

> Olá. Somos o Rodrigo Gorjão, o João Afonso, o João Tendeiro e o Jossivalter Leal. Vamos
> apresentar a segunda parte do projeto de Segurança em Redes e Sistemas de Informação: a
> implementação e a avaliação de uma arquitetura de segurança em camadas para o MQTT.

### 2 · O problema — Rodrigo Gorjão — 0:45

**Mostrar:** o diagrama, da esquerda para a direita; depois as três caixas vermelhas.

> O MQTT liga sensores e atuadores através de um *broker*. O protocolo, por si, não protege as
> mensagens: deixa a segurança ao TLS e ao *broker*. Mas o TLS protege cada ligação, não a
> mensagem. O *broker* recebe tudo em claro, e pode ler, alterar, atrasar ou suprimir. Há ainda
> mais dois adversários: um estranho na rede, que escuta, injeta e repete mensagens, e um
> dispositivo comprometido, que tem chaves e certificado válidos e passa por todas as barreiras
> do perímetro. A nossa pergunta é: que proteção dá cada mecanismo, quanto custa, e que
> combinação compensa num dispositivo modesto?

### 3 · Da revisão ao plano — Rodrigo Gorjão — 0:40

> Na primeira parte fizemos uma revisão sistemática da literatura: de 3 706 registos chegámos a
> 17 estudos e 5 revisões. A lacuna que nos interessa é a L5: nenhum estudo mede, no mesmo
> ensaio, quanto custa cada mecanismo e que ataques impede, sozinho e em combinação. Por isso, a
> Parte 1 terminou com um plano experimental: cinco perguntas, sobre o custo, a proteção, a
> saturação, a aceleração por *hardware* e a escolha da configuração, e cinco hipóteses, que
> verificamos no fim.

### 4 · Arquitetura — Rodrigo Gorjão — 1:00

**Mostrar:** a coluna da esquerda e, depois, a sequência da direita, de cima para baixo.

> A arquitetura tem duas partes. No perímetro, o *broker*: TLS 1.3 com autenticação mútua,
> palavras-passe, ACL por cliente e limites de ligações. Por cima, um envelope fim-a-fim, que
> viaja dentro da mensagem MQTT. Tem um cabeçalho de 25 octetos e põe o tópico e o modo nos dados
> associados. Pode autenticar com GMAC, cifrar com AES-GCM ou ChaCha20, ou assinar com Ed25519.
>
> À direita, o que o recetor faz a cada mensagem. Primeiro, a limitação de tráfego, antes de
> qualquer criptografia. Depois, as verificações baratas, formato e modo. A seguir, a validade
> temporal, a verificação criptográfica, a restrição chave–tópico e, por fim, a janela
> anti-repetição. Cada camada liga e desliga sozinha, e é isso que nos permite medi-las uma a uma.
>
> Passo ao João Tendeiro, que apresenta o protótipo.

### 5 · O protótipo — João Tendeiro — 0:50

> O protótipo tem três partes. Uma biblioteca em C++23, em que cada camada é um elemento de uma
> cadeia que se liga e desliga em execução. Um *gateway* de ensaio, que liga essa cadeia a um
> *broker* Mosquitto real e mede entregas, rejeições, latência e processador. E um laboratório de
> carga em Python, que lança o *broker*, os sensores e o atacante, e aplica as configurações e os
> ataques. Há 93 testes em C++, com *sanitizers* e verificados por mutação, e três alvos de
> *fuzzing*. Uma decisão nova desta parte: depois de um reinício, o recetor só aceita uma época
> de chaves posterior, para que as mensagens capturadas antes não voltem a ser aceites.

### 6 · Doze configurações — João Tendeiro — 0:30

**Mostrar:** a tabela, de cima para baixo; destacar K8 e K9.

> Medimos as doze configurações definidas na Parte 1, de K0, sem proteção, a K11. Cada uma
> acrescenta uma camada à anterior, e a diferença entre vizinhas dá o custo marginal dessa camada.
> K8 tem tudo, com AES-GCM. K9 troca-o por assinaturas, e K11 por ChaCha20. K10 é o envelope
> sem TLS, para ver o que o transporte acrescenta.

### 7 · Bancada e campanha — João Tendeiro — 0:50

> A bancada: o *broker* e o *gateway* num Raspberry Pi 5, e os 50 sensores e o atacante num
> computador de secretária, ligados por Ethernet. A campanha correu quase cinco horas sem
> intervenção: 120 execuções de custo, dez por configuração, em ordem aleatória; três subidas de
> carga por configuração, até 80 000 mensagens por segundo; 468 ataques; e 39 cenários, cada um
> com um controlo negativo, isto é, o mesmo ataque sem a defesa, que tem de ter sucesso. Os pesos
> e os limites do critério foram fixados antes da campanha. Corrigimos a deriva dos relógios
> entre as duas máquinas e repetimos tudo num computador de secretária, como referência.
>
> Agora, o João Afonso mostra o laboratório a funcionar.

### 8 · Demonstração — João Afonso — 0:25 de introdução, depois a demonstração (≈ 3:45)

**Mostrar:** o diapositivo 8, só durante a introdução.

> Antes de partilhar o ecrã, um aviso: o laboratório corre num portátil, com 100 sensores, por
> isso os números no ecrã só ilustram o comportamento. Os resultados são os da campanha no Pi,
> que vêm a seguir. Vou usar a escada de defesas do painel, que acrescenta as camadas por uma
> ordem pensada para mostrar o que cada uma trava.

**Partilhar a janela do browser.** O passo a passo da demonstração está na secção seguinte.

### 9 · Proteção — João Afonso — 0:55

**Voltar ao PDF.**

> Esta é a matriz medida no Pi: treze ataques contra doze configurações, três repetições, e as
> repetições concordaram em todas as células. O transporte e o envelope sozinhos dão a mesma
> proteção, 0,64, mas contra ataques diferentes. Só o envelope protege perante o *broker*, e só o
> transporte trava a usurpação; por isso, são precisos os dois. Os ataques de um dispositivo
> comprometido, nas colunas da direita, só caem com a combinação de camadas: só K8, K9 e K11
> impedem os treze. E K5 tem menos proteção do que K4, porque a janela sozinha aceita uma
> mensagem antiga que nunca viu. O que não detetamos é um *broker* ativo que atrase ou suprima
> mensagens.
>
> Passo ao Jossivalter, com o custo.

### 10 · Custo por mensagem — Jossivalter Leal — 0:35

> A mil mensagens por segundo, o processador do *gateway* por mensagem forma quatro grupos. Sem
> proteção, 24 microssegundos. O transporte e o envelope custam quase o mesmo, cerca de 8 e 7. As
> verificações baratas, validade, janela, chave–tópico e limitação, custam juntas cerca de 2. As
> assinaturas Ed25519 são outra ordem de grandeza: mais 151 microssegundos. Mesmo assim, a
> latência p99 fica abaixo de um milissegundo em todas: 0,26 em K8.

### 11 · Débito e aceleração — Jossivalter Leal — 0:45

> O que separa as configurações é o débito máximo, e o limite é sempre o processador do
> *gateway*. Sem proteção, 60 000 mensagens por segundo; com o transporte, 40 000; com o
> envelope, entre 25 e 35 000. K9 fica em 5 000, metade do que a telemetria do nosso cenário
> exige: é a linha vermelha. Quanto à aceleração: o Pi tem AES em *hardware*, e aí o AES-GCM é o
> mais barato. Sem essas instruções, o AES fica sete vezes mais caro a 4 KiB, e o ChaCha20 passa a
> custar quatro vezes menos. A regra é a mesma no computador de secretária.

### 12 · Critério e recomendação — Jossivalter Leal — 0:50

**Mostrar:** a linha tracejada no gráfico, de K10 a K8; depois a caixa azul.

> Juntamos a proteção e o custo com o critério da Parte 1. Para a telemetria, a fronteira de
> Pareto tem três pontos: K10, K5 e K8. De K5 para K8, a proteção sobe 27 pontos quase sem custo.
> Por isso recomendamos K8 para a telemetria: proteção máxima, 30 000 mensagens por segundo e p99
> de 0,26 milissegundos. Para as ordens a atuadores, só K9 dá prova de origem, e aguenta cinco
> vezes o débito necessário. Num processador sem AES em *hardware*, K11. A escolha não muda com
> outros pesos nem na outra plataforma, e confirma a recomendação da Parte 1.

### 13 · Hipóteses — Jossivalter Leal — 0:45

> As hipóteses. H1, H2 e H3 confirmam-se: o envelope custa pouco, com uma ressalva no débito; as
> verificações baratas quase não custam; e as assinaturas custam muito mais. H4 é refutada para
> ligações duradouras. A negociação TLS custa 3,4 milissegundos, o equivalente a cerca de 430
> mensagens; depois disso, o custo do TLS está nas mensagens. A hipótese só se mantém para
> dispositivos que ligam, publicam e desligam. H5 não se confirma: com AES em *hardware*,
> descartar a inundação antes da criptografia poupa só 0,2 % de um núcleo. Mas continua a
> proteger a aplicação.

### 14 · Validação — Jossivalter Leal — 0:35

> Na validação, os 93 testes passaram no Pi, no *commit* da campanha, e os 39 cenários deram o
> resultado previsto. A rotação de chaves com tráfego não causou rejeições, e a revogação de um
> sensor deixou os outros a funcionar. Os pilotos validaram também o próprio instrumento, que
> tinha dois defeitos, corrigidos antes da campanha. E calibrámos a validade temporal: com
> relógios sincronizados, 100 milissegundos em vez de 60 segundos.
>
> Passo ao Rodrigo, para concluir.

### 15 · Conclusões — Rodrigo Gorjão — 0:40

> Em resumo: as camadas baratas são as que travam um dispositivo comprometido, e custam cerca de
> 2 microssegundos por mensagem. O transporte e o envelope custam o mesmo e protegem de coisas
> diferentes; por isso, são precisos os dois. Recomendamos K8 para a telemetria e K9 para as
> ordens. Ficam por fazer a deteção de um *broker* que atrasa ou suprime, a cifra seguida de
> assinatura e a medição num microcontrolador real. O código, os dados e o relatório estão no
> repositório. Obrigado.

---

## Demonstração, passo a passo (João Afonso, ≈ 3:45)

O painel está em inglês. A coluna **Esperado** usa as palavras que aparecem no ecrã, para ser
fácil confirmar. Depois de cada clique, **esperar 4 a 5 s**: o painel só dá o veredicto 4 s
depois de cada mudança. Nos passos que reiniciam ou recarregam o *broker* (D7, D8, D9 e D10)
aparece uma faixa de aviso; esperar que desapareça.

Este passo a passo segue a ordem sugerida em `docs/loadgen/dashboard-and-api.md` ("Suggested run
for a video"). Os veredictos esperados vêm dessa documentação e do código do painel
(`tools/loadgen/dashboard.html`). Confirmem-nos no ensaio: o painel ainda não foi revisto num
browser depois das últimas alterações (`docs/loadgen/dashboard-test-findings.md`).

| Tempo | Ação no painel | Esperado no ecrã | Dizer |
|---|---|---|---|
| 0:00–0:25 | Nenhuma: percorrer o painel com o rato | As duas filas de botões; os três quadros *Is traffic flowing?*, *Is it secure?*, *What does it cost?*; os gráficos | "Em cima, as configurações K0 a K11 do relatório e, por baixo, a escada de defesas, D0 a D10, que usamos para demonstrar. Os três quadros respondem a três perguntas: o tráfego está a passar, está seguro, e quanto custa." |
| 0:25–0:45 | **D0**, depois **Start all outsider attacks** | Quatro linhas a vermelho, *succeeds*: Eavesdrop "reads … msg/s in clear", Impersonate "the broker accepted the name without a password", Inject "the gateway accepts … forged msg/s", Replay "accepts … replays/s" | "Sem nenhuma defesa, um estranho lê tudo, faz-se passar pelo *gateway*, injeta leituras falsas e repete mensagens." |
| 0:45–1:00 | **D1** (+ Authentication) | Inject passa a *blocked*; Eavesdrop continua *succeeds* | "Com autenticação no envelope, as leituras forjadas são rejeitadas. Mas o conteúdo continua legível: integridade não é confidencialidade." |
| 1:00–1:15 | **D2** (+ Encryption) | Eavesdrop *blocked*: "encryption: it gets … msg/s of ciphertext"; Replay continua *succeeds* | "Com cifra, o atacante só vê texto cifrado, mesmo no *broker*. Mas uma cópia de uma mensagem autêntica continua autêntica." |
| 1:15–1:30 | **D3** (+ Timestamp) | Replay continua *succeeds*: "the timestamp check alone lets copies younger than 60 s through" | "A validade temporal sozinha não chega: aceita cópias com menos de 60 segundos." |
| 1:30–1:45 | **D4** (+ Replay window) | Replay *blocked* (ReplayDetected) | "Com a janela anti-repetição, as cópias são rejeitadas pelo número de sequência." |
| 1:45–2:05 | **D6** (+ Rate limit), depois **Start** na linha *Flood a topic* | Flood *blocked*: "rate limit drops … msg/s before any crypto" | "Salto o D5, que só trava um dispositivo comprometido; já lá volto. Com a limitação, a inundação é descartada antes de qualquer criptografia." |
| 2:05–2:25 | **D7** (+ ACL), depois **D8** (+ Passwords) | D7: os motivos passam a ser a ACL do *broker*; Impersonate continua *succeeds*. D8: tudo *blocked* no *broker* | "Uma ACL sem autenticação confia em qualquer nome. Com palavras-passe, o estranho fica à porta." |
| 2:25–2:40 | **D9** (+ Mutual TLS) | Faixa de reinício do *broker*; tudo *blocked*; o quadro *What does it cost?* muda | "Com TLS mútuo, cada ligação é cifrada e a identidade fica presa a um certificado. O preço aparece no quadro do custo." |
| 2:40–2:55 | **D10** (Breach) | Só Impersonate volta a *succeeds*; o resto continua *blocked* | "Agora simulamos uma brecha: tiramos o perímetro todo. A usurpação volta a passar, mas as camadas interiores continuam a travar o resto. É a defesa em profundidade." |
| 2:55–3:10 | **Stop everything**, **D2**, depois **Start** em *Old message, never seen before* | *succeeds*: "the gateway accepts … old msg/s" | "Agora o atacante tem as chaves e o certificado do sensor 1. Envia mensagens válidas de há dois minutos, com números de sequência novos, e são aceites." |
| 3:10–3:20 | **D3** | Old message *blocked* (MessageExpired) | "A validade temporal trava-as. É por isto que K5, só com a janela, protege menos do que K4." |
| 3:20–3:30 | **D4**, depois **Start** em *Stolen key on another device's topic* | *succeeds*: aceite como leituras do sensor 2 | "Com a chave do sensor 1, publica no tópico do sensor 2, e é aceite." |
| 3:30–3:38 | **D5** (+ Key–topic) | *blocked* pela restrição chave–tópico | "A restrição chave–tópico trava-o: cada chave só publica nos tópicos do dono." |
| 3:38–3:45 | **Stop everything**, **K8** e, depois, **K9** (fila de cima) | Quadro *What does it cost?*: em K8, +53 B por mensagem; em K9, +89 B e o processador por mensagem sobe várias vezes | "Por fim, o custo: K8 acrescenta 53 octetos por mensagem; K9, com assinaturas, 89, e o processador sobe muito. Volto aos diapositivos." |

Se a demonstração estiver a passar do tempo, cortem por esta ordem:
1. a chave roubada (as linhas de 3:20 a 3:38);
2. o D7, passando de D6 diretamente para D8.

### Plano B, se o laboratório não arrancar ou se comportar mal

1. **Melhor opção:** gravar a demonstração antes, num ensaio que corra bem, e inserir esse vídeo
   no lugar da demonstração ao vivo.
2. **Demonstração em consola** (30 s, sem rede nem *broker* externo): mostra a cifra, a
   rejeição de uma repetição, de uma adulteração e de uma injeção, e a ACL.
   ```bash
   cmake --preset dev && cmake --build --preset dev
   ./build/dev/apps/gateway/msec_gateway_demo
   ```
   O resultado esperado está em `docs/apps/gateway-demo.md`.
3. **Mostrar os resultados da campanha:** abrir `results/pi5-20261113/scenarios.md` (39 cenários,
   todos PASS) e comentar duas ou três linhas.

---

## Regenerar o PDF

```bash
presentation/build.sh              # Chromium/Chrome local; se não houver, usa o Docker
presentation/build.sh --png 7      # pré-visualização de um diapositivo, em /tmp/diapositivo-7.png
```

- Sem Chrome local, o script constrói uma imagem Docker com o Chromium e as fontes Noto
  (`msec-slides-render`). A imagem não abre portas.
- Abrir `slides.html#7` no browser mostra só o diapositivo 7.
- Para editar o texto, mudem `slides.html`. Os gráficos estão no `<script>` do fim do ficheiro,
  com os valores da campanha.
