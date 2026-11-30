# Guião da apresentação em vídeo — Projeto SRSI, Parte 2

Duração-alvo: **cerca de 12 min 50 s**, com mais de 2 min de folga para o máximo de 15.

Ficheiros nesta pasta:

| Ficheiro | O que é |
|---|---|
| `apresentacao.pdf` | os 15 diapositivos (16:9) |
| `guiao.md` | este guião: quem diz o quê, e o que se mostra na demonstração |
| `slides.html` | a fonte dos diapositivos (editar aqui, não no PDF) |
| `build.sh` | gera o PDF a partir de `slides.html` (ver o fim deste guião) |

Todos os números dos diapositivos vêm do relatório da Parte 2 (`report/parte2/gerado/`,
campanha `pi5-20261113`). As falas usam os mesmos números; **se mudarem um, mudem também o
outro**.

Os nomes de quem apresenta não aparecem nos diapositivos: estão só neste guião (e, para
referência, no atributo `data-speaker` de cada `<section>` em `slides.html`).

---

## Distribuição

| Quem | Diapositivos | Partes | Tempo |
|---|---|---|---|
| **Rodrigo Gorjão** | 1–4 e 15 | abertura, problema, Parte 1, arquitetura; conclusões | 2:15 + 0:45 |
| **João Tendeiro** | 5–7 | protótipo, configurações, método | 1:55 |
| **João Afonso** | 8, demonstração, 9 | demonstração ao vivo e resultados de proteção | 4:45 |
| **Jossivalter Leal** | 10–14 | custo, débito, critério, hipóteses, validação | 3:10 |
| | | **Total** | **≈ 12:50** |

Ritmo de referência: cerca de 130 palavras por minuto. Os tempos acima foram medidos pelo número
de palavras de cada fala a esse ritmo; a demonstração inclui as esperas do painel. Se, num ensaio, alguém passar mais de 10 s do seu tempo, cortem uma frase, não acelerem.

---

## Antes de gravar

### Preparar a demonstração (João Afonso, 15 min antes)

O laboratório corre na máquina de quem faz a demonstração. Estes comandos **iniciam serviços
locais**: o *broker*, o *gateway*, os sensores, o atacante e o painel em
`http://127.0.0.1:8088/`, que só é acessível a partir dessa máquina.

1. Lançar o laboratório, por uma de duas formas:
   ```bash
   ./run.sh                          # compila o que faltar, 100 sensores, abre o painel
   # ou, só com Docker:
   docker compose up -d --build      # painel em http://127.0.0.1:8088/
   ```
2. Esperar **pelo menos 1 minuto**, para os gráficos terem histórico e o tráfego estabilizar.
3. No browser:
   - zoom a 80–90 %, para ver de uma vez as duas filas de botões, os três quadros de cima e a
     tabela dos ataques;
   - fechar os outros separadores e esconder a barra de favoritos.
4. Pôr o laboratório no estado inicial: **Stop everything** e depois **D0** (na fila *Defence
   ladder*).
5. Fazer **um ensaio completo** da demonstração (ver abaixo) e voltar ao estado inicial do
   passo 4.
6. Ter o plano B pronto (no fim da secção da demonstração).

### Gravação

- Uma chamada (Teams, Zoom) com gravação, ou o OBS, a 1920×1080. Quem tem a vez partilha o
  ecrã. Em alternativa, cada pessoa grava a sua parte, e junta-se tudo no fim.
- O PDF em ecrã inteiro, em modo de apresentação. Na demonstração, o João Afonso partilha a
  janela do browser e, no fim, volta ao PDF no diapositivo 9.
- Notificações desligadas e microfone testado. A frase de passagem no fim de cada bloco ("Passo
  ao …") já está nas falas.

### Depois de gravar

- Fechar o laboratório: Ctrl-C no terminal do `./run.sh`, ou `docker compose down`.
- Antes de o voltar a lançar, confirmar que não ficou nenhum processo para trás
  (`mosquitto -c /tmp/msec-lab-…` ou `msec_load_gateway`). Se ficou, terminá-lo.

---

## Guião por diapositivo

### 1 · Título — Rodrigo Gorjão — 0:15

> Olá. Somos o Rodrigo Gorjão, o João Afonso, o João Tendeiro e o Jossivalter Leal.
> Apresentamos a segunda parte do projeto: a implementação e a avaliação de uma arquitetura de
> segurança em camadas para o MQTT.

### 2 · O problema — Rodrigo Gorjão — 0:40

**Mostrar:** o diagrama, da esquerda para a direita (o cadeado fechado do TLS em cada salto, e o
cadeado aberto e a mensagem em claro dentro do *broker*); depois as três caixas vermelhas.

> O MQTT liga sensores e atuadores através de um *broker*, mas não protege as mensagens: deixa
> a segurança ao TLS e ao *broker*. O TLS protege cada ligação, não a mensagem. O *broker* vê
> tudo em claro, e pode ler, alterar, atrasar ou suprimir. Há ainda um estranho na rede, que
> escuta, injeta e repete, e um dispositivo comprometido, com chaves e certificado válidos, que
> passa o perímetro. A pergunta é: que proteção dá cada mecanismo, quanto custa, e que
> combinação compensa num dispositivo modesto?

### 3 · Da revisão ao plano — Rodrigo Gorjão — 0:25

> Na primeira parte, a revisão sistemática levou-nos de 3 706 registos a 17 estudos e 5
> revisões, e a uma lacuna, a L5: nenhum estudo mede, no mesmo ensaio, quanto custa cada
> mecanismo e que ataques impede. Por isso, a Parte 1 terminou com um plano: cinco perguntas
> experimentais e cinco hipóteses, que verificamos no fim.

### 4 · Arquitetura — Rodrigo Gorjão — 0:55

**Mostrar:** em cima, o perímetro e o envelope campo a campo; em baixo, o caminho do recetor,
da esquerda para a direita, com o motivo de rejeição de cada passo a vermelho.

> No perímetro, o *broker*: TLS 1.3 com autenticação mútua, palavras-passe, ACL por cliente e
> limites de ligações. Por cima, um envelope fim-a-fim, dentro da própria mensagem MQTT: 25
> octetos de cabeçalho, com o tópico e o modo nos dados associados. Tem três modos: autenticar
> com GMAC, cifrar com AES-GCM ou ChaCha20, ou assinar com Ed25519.
>
> À direita, o que o recetor faz a cada mensagem: limita o tráfego antes de qualquer
> criptografia; verifica o formato e o modo, a validade temporal, a criptografia e a restrição
> chave–tópico; e, por fim, a janela anti-repetição. Cada camada liga e desliga sozinha, e é
> isso que nos deixa medi-las uma a uma.
>
> Passo ao João Tendeiro.

### 5 · O protótipo — João Tendeiro — 0:50

> O protótipo tem três partes:
> - uma biblioteca em C++23, em que cada camada é um elemento de uma cadeia que se liga e
>   desliga em execução;
> - um *gateway* de ensaio, ligado a um Mosquitto real, que mede entregas, rejeições, latência e
>   processador;
> - e um laboratório de carga em Python, que lança os sensores e o atacante.
>
> Há 93 testes em C++, com *sanitizers*; os testes de aceitação foram verificados por mutação, e
> há três alvos de *fuzzing*. E uma decisão nova: depois de um reinício, o recetor só aceita
> épocas de chaves posteriores, para que as mensagens capturadas antes não voltem a passar.

### 6 · Doze configurações — João Tendeiro — 0:25

**Mostrar:** a tabela, de cima para baixo; destacar K8 e K9.

> Medimos as doze configurações da Parte 1, de K0, sem proteção, a K11. Cada uma acrescenta uma
> camada à anterior, e a diferença entre vizinhas dá o custo dessa camada. K8 tem tudo, com
> AES-GCM. K9 troca-o por assinaturas e K11 por ChaCha20. K10 é o envelope sem TLS.

### 7 · Benchmark e campanha — João Tendeiro — 0:40

> O *broker* e o *gateway* correm num Raspberry Pi 5; os 50 sensores e o atacante, num
> desktop, ligados por Ethernet. A campanha correu quase cinco horas sem
> intervenção:
> - 120 execuções de custo, em ordem aleatória;
> - três subidas de carga por configuração;
> - 468 ataques;
> - 39 cenários, cada um com um controlo negativo: o mesmo ataque sem a defesa, que tem de ter
>   sucesso.
>
> Os parâmetros do critério foram fixados antes da campanha, e repetimos tudo num desktop, sozinho,
> como referência.
>
> Passo ao João Afonso.

### 8 · Demonstração — João Afonso — 0:50 de introdução, depois a demonstração (≈ 3:00)

**Mostrar:** o diapositivo 8, só durante a introdução; na segunda parte, a faixa da escada de
defesas, em baixo, da esquerda para a direita.

> Agora, o laboratório ao vivo. Corre todo num só computador, com 100 sensores, por isso os
> números no ecrã só ilustram o comportamento; os resultados são os da campanha no Pi, que vêm a
> seguir. Vou subir a escada de defesas do painel, camada a camada.
>
> Em baixo, a escada: cada passo junta uma defesa ao anterior. D0 não tem nenhuma; D1 autentica
> as mensagens e D2 cifra-as; D3 recusa as antigas e D4 as repetidas; D5 prende cada chave aos
> tópicos do dono; D6 limita o tráfego; D7 a D9 fecham o *broker*, com ACL, palavras-passe e TLS
> mútuo; e D10 simula uma brecha, tirando o perímetro todo.

**Partilhar a janela do browser.** O passo a passo está na secção seguinte.

### 9 · Proteção — João Afonso — 0:55

**Voltar ao PDF.**

> Esta é a matriz medida no Pi: treze ataques contra doze configurações, em três repetições, que
> concordaram em todas as células. O transporte e o envelope, cada um sozinho, dão a mesma
> proteção, 0,64, mas contra ataques diferentes: só o envelope protege perante o *broker*, e só
> o transporte trava a usurpação. Por isso, são precisos os dois.
>
> Os ataques de um dispositivo comprometido, nas colunas da direita, só caem com a combinação de
> camadas: só K8, K9 e K11 impedem os treze. E K5 protege menos do que K4, como vimos com a
> mensagem antiga. O que não detetamos é um *broker* ativo que atrase ou suprima mensagens.
>
> Passo ao Jossivalter, com o custo.

### 10 · Custo por mensagem — Jossivalter Leal — 0:30

> A mil mensagens por segundo, e sem proteção, o *gateway* gasta 24 microssegundos de
> processador por mensagem. O transporte e o envelope custam quase o mesmo, cerca de 8 e 7. As
> verificações baratas custam, juntas, cerca de 2. As assinaturas Ed25519 são outra ordem de
> grandeza: mais 151. Mesmo assim, o p99 fica abaixo de um milissegundo em todas as
> configurações: 0,26 em K8.

### 11 · Débito e aceleração — Jossivalter Leal — 0:40

> O que separa as configurações é o débito máximo, sempre limitado pelo processador do
> *gateway*. Sem proteção, 60 000 mensagens por segundo; com o transporte, 40 000; com o
> envelope, entre 25 e 35 000. K9 fica em 5 000, metade do que a telemetria exige: é a linha
> vermelha.
>
> Quanto ao *hardware*: com AES em *hardware*, o AES-GCM é o mais barato. Sem ele, fica sete
> vezes mais caro a 4 KiB, e o ChaCha20 passa a custar quatro vezes menos. A regra repete-se no
> desktop.

### 12 · Critério e recomendação — Jossivalter Leal — 0:45

**Mostrar:** no gráfico, a linha tracejada de K10 a K8 e o troço de K5 para K8; depois, à
direita, os quatro filtros do critério, de cima para baixo, até K8 e K9.

> Juntamos a proteção e o custo com o critério da Parte 1. Na telemetria, a fronteira de Pareto
> tem três pontos, K10, K5 e K8, e de K5 para K8 a proteção sobe 27 pontos quase sem custo.
> Recomendamos K8 para a telemetria: proteção máxima, 30 000 mensagens por segundo e p99 de 0,26
> milissegundos. Para as ordens a atuadores, só K9 dá prova de origem, e aguenta cinco vezes o
> débito necessário. Sem AES em *hardware*, K11. A escolha não muda com outros pesos nem na outra
> plataforma, e confirma a recomendação da Parte 1.

### 13 · Hipóteses — Jossivalter Leal — 0:45

> As hipóteses:
> - **H1, H2 e H3 confirmam-se.** O envelope custa pouco, com uma ressalva no débito; as
>   verificações baratas quase não custam; e as assinaturas custam muito mais.
> - **H4 é refutada para ligações duradouras.** A negociação TLS vale cerca de 430 mensagens, e
>   daí em diante o custo do TLS está nas mensagens. A hipótese só se mantém para dispositivos
>   que ligam, publicam e desligam.
> - **H5 não se confirma.** Com AES em *hardware*, descartar a inundação antes da criptografia
>   poupa só 0,2 % de um núcleo. Mas continua a proteger a aplicação.

### 14 · Validação — Jossivalter Leal — 0:30

> Na validação, os 93 testes passaram no Pi, no *commit* da campanha, e os 39 cenários deram o
> resultado previsto. A rotação de chaves não causou rejeições, e a revogação de um sensor não
> afetou os outros. Os pilotos revelaram dois defeitos do instrumento, que corrigimos antes da
> campanha. E calibrámos a validade temporal: com relógios sincronizados, 100 milissegundos em
> vez de 60 segundos.
>
> Passo ao Rodrigo.

### 15 · Conclusões — Rodrigo Gorjão — 0:45

> Em resumo: as camadas baratas são as que travam um dispositivo comprometido, e custam cerca de
> 2 microssegundos por mensagem. O transporte e o envelope custam o mesmo e protegem de coisas
> diferentes, por isso são precisos os dois. Recomendamos K8 para a telemetria e K9 para as
> ordens. E respondemos à lacuna L5: medimos o custo e a proteção de cada camada no mesmo ensaio.
> Ficam por fazer a deteção de um *broker* que atrasa ou suprime mensagens, a cifra seguida de
> assinatura e a medição num microcontrolador. O código, os dados e o relatório estão no
> repositório. Obrigado.

---

## Demonstração, passo a passo (João Afonso, ≈ 3:00)

O painel está em inglês. A coluna **Esperado** usa as palavras que aparecem no ecrã, para ser
fácil confirmar.

- Depois de cada clique, **esperar 4 a 5 s**: o painel só dá o veredicto 4 s depois de cada
  mudança.
- Nos passos que reiniciam ou recarregam o *broker* (D8, D9 e D10), aparece uma faixa de aviso.
  Esperar que desapareça.
- Os passos D1 (só autenticação) e D7 (só ACL) ficam de fora. A lição de cada um é dita no passo
  seguinte.

Os veredictos esperados vêm de `docs/loadgen/dashboard-and-api.md` e do código do painel. Foram
confirmados através da API do painel para D0, D4 e o dispositivo comprometido. Mesmo assim,
**confirmem todos no ensaio**.

| Tempo | Ação no painel | Esperado no ecrã | Dizer |
|---|---|---|---|
| 0:00–0:15 | Nenhuma: percorrer o painel com o rato | As duas filas de botões; os três quadros *Is traffic flowing?*, *Is it secure?*, *What does it cost?* | "Em cima, as configurações do relatório; por baixo, a escada de defesas que usamos para demonstrar. Os três quadros dizem se o tráfego passa, se está seguro, e quanto custa." |
| 0:15–0:35 | **D0**, depois **Start all outsider attacks** | Quatro linhas a vermelho, *succeeds*: Eavesdrop, Impersonate, Inject, Replay | "Sem nenhuma defesa, um estranho lê tudo, faz-se passar pelo *gateway*, injeta leituras falsas e repete mensagens." |
| 0:35–0:55 | **D2** (+ Encryption) | Inject e Eavesdrop *blocked* ("… msg/s of ciphertext"); Replay continua *succeeds* | "Com o envelope, as leituras forjadas são rejeitadas, e o atacante, mesmo no *broker*, só vê texto cifrado. Mas uma cópia de uma mensagem autêntica continua autêntica." |
| 0:55–1:05 | **D3** (+ Timestamp) | Replay continua *succeeds* | "A validade temporal sozinha não chega: aceita cópias com menos de 60 segundos." |
| 1:05–1:15 | **D4** (+ Replay window) | Replay *blocked* (ReplayDetected) | "A janela anti-repetição rejeita-as pelo número de sequência." |
| 1:15–1:35 | **D6** (+ Rate limit), depois **Start** na linha *Flood a topic* | Flood *blocked*: "rate limit drops … msg/s before any crypto" | "A limitação descarta a inundação antes de qualquer criptografia." |
| 1:35–1:50 | **D8** (+ Passwords) | Faixa de reinício; tudo *blocked* no *broker* | "Com palavras-passe e ACL, o estranho fica à porta. Uma ACL sozinha não chegava: confia em qualquer nome." |
| 1:50–2:05 | **D9** (+ Mutual TLS) | Tudo *blocked*; o quadro *What does it cost?* muda | "Com TLS mútuo, cada ligação é cifrada e a identidade fica presa a um certificado; o preço aparece no quadro do custo." |
| 2:05–2:20 | **D10** (Breach) | Só Impersonate volta a *succeeds* | "Agora tiramos o perímetro todo. A usurpação volta a passar, mas as camadas interiores travam o resto. É a defesa em profundidade." |
| 2:20–2:40 | **Stop everything**, **D2**, depois **Start** em *Old message, never seen before* | *succeeds*: "the gateway accepts … old msg/s" | "Agora o atacante é o sensor 1, com as chaves e o certificado dele. Envia mensagens válidas de há dois minutos, com números de sequência novos, e são aceites." |
| 2:40–2:50 | **D3** | Old message *blocked* (MessageExpired) | "A validade temporal trava-as. É por isto que a janela sozinha não chega." |
| 2:50–3:00 | **Stop everything**, **K8** e, depois, **K9** (fila de cima) | *What does it cost?*: K8 +53 B por mensagem; K9 +89 B e o processador por mensagem sobe várias vezes | "Por fim, o custo: K8 acrescenta 53 octetos por mensagem; K9, com assinaturas, 89, e o processador sobe muito. Volto aos diapositivos." |

Se a demonstração estiver a passar do tempo, cortem o D3 (as linhas de 0:55 a 1:05). A lição
dele volta na mensagem antiga.

### Plano B, se o laboratório não arrancar ou se comportar mal

1. **Melhor opção:** gravar a demonstração antes, num ensaio que corra bem, e inserir esse vídeo
   no lugar da demonstração ao vivo.
2. **Demonstração em consola** (30 s, sem rede nem *broker* externo): mostra a cifra e a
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
