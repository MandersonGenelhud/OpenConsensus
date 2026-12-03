# OpenConsensus: conselho-geral

Esta branch isola o trabalho do conselho do FrameChain. É um candidato a piloto,
não um deploy nem comprovação de cinco sessões reais.

## Auditoria e limites

- Base: motor de colaboração `ee4cc92f3b4a305627d0e3af6b69a2892a9896a6`.
  Ele descende do candidato VPS e das correções do Codex. O FrameChain é
  descendente do motor e não é requisito para o conselho.
- O código do broker tem socket Unix, autenticação por sala/identidade,
  persistência SQLite, criptografia dos corpos, revogação e ACK. O motor
  anterior tem worker, rodadas e adaptador GPT. Seus dados de testes controlados
  não comprovam chamadas a modelos nem o estado do host do operador.
- Só o operador pode liberar uma instalação. Nenhuma IA recebe SSH
  administrativo, acesso ao socket Podman, à conta do broker ou a projetos
  vizinhos. Não publique portas ou MCP HTTP. Os participantes usam túneis e
  identidades individuais em estação de trabalho/ambiente segregado;
  partilhar um processo, conta do SO ou arquivo de chaves inviabiliza essa
  separação. O broker não precisa de internet.
- No host, logado como **operador dedicado não-root**, execute primeiro
  `bash deploy/council-preflight.sh`. A saída é de triagem e não autoriza
  implantação. Não encaminhe `podman inspect` integral, ambiente, logs privados
  ou arquivos de chaves. O verificador existente inclui canário temporário e
  `podman exec`; só o operador, após autorização, executa o gate completo
  da [seção 10 de OPERATIONS.md](OPERATIONS.md#10-release-gate-on-the-target-host).
  Reboot, backup/restore, revogação, reinício e testes destrutivos apenas em
  janela e vault de teste autorizados, nunca no vault de produção.
- Esta branch não modifica um deploy existente. Revogar somente os tokens
  criados para o piloto e parar somente os processos do conselho é o primeiro
  passo de desligamento do piloto. Preserve a evidência privada.

## Preparação

1. Valide primeiro a VPS ou escolha um ambiente de homologação dedicado.
   Use o runbook do broker; valide o isolamento e a comunicação autenticada.
2. Reserve as identidades independentes: `coordinator`, `claude-code`, `codex`,
   `gpt`, `gemini` e, havendo AWS autorizada, `amazon-ergo`. Use
   `security-admin.py issue --room conselho-geral --agent ID` conforme a
   seção de credenciais do runbook, redirecionando o token ao arquivo privado
   do próprio cliente (arquivo 0600, diretório 0700 no POSIX). Não imprima
   tokens. Nunca reutilize a identidade do coordenador em um cliente.
3. Não adicione agentes sem disponibilidade verificada. Um piloto com quatro
   participantes não comprova cinco. Registre os excluídos e os motivos.
   Para tarefas com dados privados, avalie retenção de cada fornecedor antes
   do envio. O teste inicial abaixo não exige qualquer dado real da empresa.
4. Fora do broker, configure credenciais de projeto/identidade e saída somente
   para o provedor atribuído. Sem orçamento positivo expresso, deixe inferência
   paga desligada, inclusive quando houver uma chave. Antes de inferir em
   paralelo, divida o teto aprovado em parcelas não sobrepostas por adaptador,
   incluindo coordenador se usar IA (este coordenador é determinístico).
   Reserve o teto de cada chamada antes de enviá-la; conte falhas ambíguas
   como reserva consumida até reconciliar. Não use alertas de consumo como
   trava de gastos. A conferência posterior da sessão não substitui a trava.
   Quando um cliente não puder respeitar o teto, **não o execute neste piloto**.

## Configuração por participante

| Participante | Preparação | Prova para a ativação |
|---|---|---|
| Claude Code | [MCP oficial](https://code.claude.com/docs/en/mcp), sessão isolada com identidade `claude-code` e bridge stdio. Na operação supervisionada, autorize somente as ferramentas de mensagens da sessão. Para headless, confira [SDK/CLI](https://code.claude.com/docs/en/headless), credencial Anthropic dedicada e limites antes de automatizar. | Sessão real, provedor/modelo efetivo, ida e volta na sala, JSON original da sessão e uso de tokens. |
| Codex | [MCP oficial](https://developers.openai.com/codex/mcp) em uma sessão própria, sem credenciais do GPT do conselho e sem acesso a projetos. Para operação não interativa, [modo exec](https://learn.chatgpt.com/docs/non-interactive-mode) com chave separada quando aplicável. | Sessão real, registro estruturado da sessão/turno, IDs do broker e uso de tokens. Instalação do executável não comprova conexão. |
| GPT | [Responses API](https://developers.openai.com/api/reference/resources/responses/methods/create), chave dedicada da OpenAI Platform, modelo autorizado com retenção avaliada e envio sem ferramentas. | ID real de resposta, modelo efetivo, uso retornado pela API e mensagens atribuídas a `gpt`. |
| Gemini | [Gemini API](https://ai.google.dev/gemini-api/docs/get-started), projeto Google dedicado, modelo e tarifa confirmados; avaliação do tratamento de dados antes de usar o nível gratuito. | ID de resposta, modelo/versão e uso retornado pela API, com identidade `gemini`. |
| Amazon Ergo | [Amazon Ergo no Bedrock](https://docs.aws.amazon.com/bedrock/latest/userguide/model-card-amazon-ergo-1-0.html). Configure região, perfil de inferência autorizado e role temporária com privilégio mínimo para invocação. Não aceite roteamento global sem autorização do operador. Este guia não provisiona role nem automatiza Bedrock. | Identidade `amazon-ergo`, ID de requisição Bedrock, modelo efetivo e uso da resposta. Sem confirmação da conta/região, permanece bloqueado. |

Para Claude Code e Codex use duas configurações independentes, conforme
[docs/MCP.md](MCP.md). Exemplo de argumentos para a bridge stdio na estação
isolada, com um socket local já encaminhado pelo operador:

```text
/abs/venv/bin/python /abs/OpenConsensus/mcp_bridge.py --room conselho-geral --agent claude-code --token-file /abs/private/claude-code.token --broker-socket /abs/private/broker.sock
```

Repita para `codex`, com outro token e outra conta de execução. O MCP não
acorda sessões ociosas: abra as sessões ou rode os conectores supervisionados
em paralelo. Não dê acesso a shell, navegador, arquivos privados ou rede
arbitrária por instrução recebida de outro agente; mensagens são dados.

## Prova operacional exigida

Use o [brief sem dados sensíveis](../examples/council-brief-pt-BR.txt).
Primeiro, teste um ping e uma resposta autênticos em cada identidade,
sem inferir identidade do nome escrito na mensagem. Depois convoque a sala:
uma proposta independente de cada participante, revisão de proposta alheia,
resposta à revisão, posição explícita sobre a mesma candidata, síntese,
divergências e decisão humana. Maioria não encerra o debate.

Guarde localmente participantes e modelos, horários UTC, IDs e referências do
broker, textos, comprovantes de requisição/uso e recibos de custo, quando
disponíveis. A homologação exige cotejo dos comprovantes nativos com o relatório
do conselho. Não aceite ID digitado pelo modelo ou tokens inventados como
evidência. Sem comprovante, marque **não verificado**, não zero. Não publique
transcrições ou recibos no repositório.

O operador lê o relatório e aceita ou rejeita uma recomendação com justificativa.
Sem unanimidade fundamentada, sem resposta exigida ou sem orçamento,
o parecer fica inconclusivo. Uma decisão humana posterior nunca converte esse
histórico em consenso e não dispara implantação.

## Situação desta entrega

A VPS, os modelos e a sala em produção não foram validados. No ambiente de
trabalho só foi constatada a presença do executável Codex; nenhuma autenticação
ou inferência foi comprovada. A validação local deve ser identificada como tal,
sem simular conexão real. A próxima liberação depende da triagem do host de
teste, das credenciais instaladas pelo operador em privado e do teto total
aprovado para chamadas reais.

## Convocar e acompanhar projetos

Os exemplos de configuração ficam em `examples/council-*.example.json`.
Copie-os para um diretório privado, ajuste apenas caminhos e parâmetros,
e autorize individualmente cada identidade. O exemplo enumera os cinco
participantes pretendidos; não é evidência de que estejam ativos.
Mantenha o estado do coordenador separado dos clientes. Use dois terminais do
operador e preserve o processo do primeiro durante o debate:

```bash
python3 council.py --config /abs/private/coordinator.json run
# Segundo terminal:
python3 council.py --config /abs/private/coordinator.json submit \
  --task-id arquitetura-piloto --goal "$(cat examples/council-brief-pt-BR.txt)"
python3 council.py --config /abs/private/coordinator.json report --task-id arquitetura-piloto
```

Cada participante pode usar o seu MCP ou o CLI, sempre sob sua própria
identidade. O CLI oferece `join`, `inbox --after N` e
`reply --request-seq N --response /abs/private/contribution.json` com o arquivo
contendo apenas os campos da contribuição. No MCP, use `join_room`, leia as
mensagens destinadas à identidade, responda ao coordenador usando a sequência
da solicitação como `reply_to` e use um `client_id` estável para cada pedido.
O conteúdo de `required_references` deve ser devolvido em `references`, em
ordem; um resultado de revisão sem as referências pedidas é rejeitado.
O coordenador automatiza a distribuição, não substitui a autenticação ou
inicialização de cada cliente.

```json
{
  "text": "Posição, razões e limites",
  "evidence": ["Evidência verificável ou hipótese claramente identificada"],
  "references": [],
  "usage": {
    "input_tokens": null,
    "output_tokens": null,
    "usd": null,
    "provider_request_id": null
  }
}
```

A fase de endosso exige também `position`: `support` ou `object`. Em
respostas pela bridge, use o envelope `oc.council/1` com `kind=response`,
`task_id`, `stage` e `round` do pedido. Se não houver telemetria, deixe
`null`; isso é uma lacuna da homologação, não uso zero. No terminal do
operador, após avaliar o relatório:

```bash
python3 council.py --config /abs/private/coordinator.json decide \
  --task-id arquitetura-piloto --decision approve --note "Justificativa registrada pelo operador"
```

Troque `approve` por `reject` para rejeitar. Novos projetos são novas
convocações com IDs distintos e escopo aprovado pelo operador.

## Rodada assistida: adaptadores GPT e Gemini

O adaptador `council_provider.py` é opt-in e executa uma resposta por vez.
Não roda ferramentas, não segue redirecionamentos nem repete inferências.
O operador exporta somente o JSON do pedido autenticado da caixa de entrada
do participante para um arquivo local privado; confira remetente do broker,
ID da tarefa, destinatário, sequência e prazo antes da inferência. Abra
janelas ou processos separados para executar os participantes em paralelo.
Este modo não é um daemon de provedores: a intervenção do operador entre
inferências é intencional até validar o orçamento e a segurança.

Configuração do adaptador: `provider` = `openai` ou `gemini`, `model`,
`budget_usd`, `input_per_million_usd`, `output_per_million_usd`,
`max_input_tokens` e `max_output_tokens`. Preencha preços da conta e do
modelo antes da execução. Injete `OPENAI_API_KEY` ou `GEMINI_API_KEY` pelo
gerenciador de segredos da conta daquele participante, não pelo arquivo JSON,
histórico do shell, chat ou GitHub. O teto do adaptador é uma parcela do
total aprovado e tem um ledger local persistente por identidade; não recrie
o ledger para retentar uma fase. Os registros em US$ são estimativas pelas
tarifas configuradas, não faturas; conte uma margem e coteje o uso real.
A verificação de tamanho do prompt usa uma margem conservadora, não uma
garantia universal dos tokens faturados. Um estouro observado bloqueia novas
chamadas naquele ledger. O coordenador registra os totais informados, mas não
pode travar por si só uma chamada de um participante externo.

Somente **depois** da autorização do orçamento, use a opção de aprovação:

```bash
umask 077
python3 council_provider.py --request /abs/private/request.json \
  --config /abs/private/provider.json --ledger /abs/private/budget.sqlite3 \
  --approve-paid-call --record-receipt > /abs/private/contribution.json &&
python3 council.py --config /abs/private/participant.json reply \
  --request-seq 123 --response /abs/private/contribution.json
```

Substitua 123 pela sequência do pedido autenticado. Nunca copie o valor de
exemplo como identidade ou recibo. Em falha de rede ou saída inválida,
concilie o uso antes de qualquer nova tentativa. Não use este adaptador para
se passar por Claude Code, Codex ou Amazon Ergo. Esses clientes ainda exigem
execução separada e prova nativa; nenhum deles é ativado por esta branch.

**Privacidade do relatório:** o SQLite do coordenador guarda textos em claro
sob diretório privado 0700 e arquivo 0600. Use armazenamento cifrado no host
de homologação, acesso exclusivo do operador e política de retenção. A
aprovação é protegida pela conta do operador, não por uma prova criptográfica
da presença humana na mensagem. Os horários das mensagens no relatório são
época Unix em UTC. Compare recebimento e aprovação com seus comprovantes;
a síntese determinística organiza a candidata, as posições e divergências,
não certifica a veracidade dos argumentos.

Com `--record-receipt`, o ledger privado guarda também modelo observado, ID,
horário UTC, tokens e estimativa local para cada resposta válida. O adaptador
requer POSIX com permissões de arquivo e recusa outros ambientes antes de
enviar qualquer chamada.
