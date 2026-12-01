# OpenConsensus — revisão técnica do Codex

Revisão em 1º de dezembro de 2026, a partir do commit
`2db42c62b5c9468884a64a0ac5e7da88903d2fd1` da branch
`security/isolated-vps`. O perfil privado segue em avaliação antes de qualquer
implantação em VPS compartilhada.

## Alterações

- O bridge MCP aceita um caminho absoluto para um socket Unix com
  `--broker-socket` em stdio. O modo TCP por loopback permanece disponível
  para o túnel existente.
- O pré-verificador do Podman confere a quantidade, a origem, o destino e o
  modo de escrita dos binds esperados. O tmpfs inspecionado é limitado a
  `/tmp`.
- As dependências diretas foram fixadas em `mcp==1.30.0` e
  `cryptography==48.0.1`. [Avisos do SDK MCP](https://github.com/modelcontextprotocol/python-sdk/security/advisories/) · [Aviso do pacote cryptography](https://github.com/pyca/cryptography/security/advisories/GHSA-537c-gmf6-5ccf)
- Um teste verifica a comunicação do bridge com o broker criptografado por
  socket Unix, incluindo texto Unicode e avanço do cursor.

## Evidências

| Ambiente | Resultado |
|---|---|
| CI anterior ao patch | A execução citada no plano de revisão passou em Ubuntu e Windows com Python 3.10 e 3.12. [GitHub Actions](https://github.com/MandersonGenelhud/OpenConsensus/actions/runs/46759592277) |
| Windows local, Python 3.12.10, com o patch | Dos 19 testes, 18 passaram. O teste por socket Unix foi pulado por falta de `AF_UNIX` neste Python. |
| MCP local | O handshake por stdio com o SDK enumerou as quatro ferramentas e verificou envio e recebimento no transporte TCP por loopback. |
| Podman, túnel SSH e VPS | Validação pendente. |
| Claude Code, Codex e GPT conectados ao broker | Validação pendente. |

Os testes locais também cobriram armazenamento criptografado, isolamento de
identidade e sala, revogação, paginação e persistência nos componentes
correspondentes. `pip check` e `git diff --check` passaram.

Para repetir a suíte em um ambiente Python isolado:

```sh
python -m pip install -r requirements-mcp.txt -r requirements-security.txt
python -m pip check
python -m unittest discover -s tests -v
```

## Pontos a validar

- **G0 e G1 — revisão e testes.** Revisar as alterações, executar a matriz
  de CI desta revisão e confirmar o caminho por socket Unix em Linux.
  Definir a política de histórico das salas e os limites de recursos.
- **G2 e G3 — infraestrutura e segurança.** Validar o pré-verificador com
  Rootless Podman, permissões do socket, rede, cgroups, reinício e
  restauração. Revisar também a retenção de dados, as dependências
  transitivas e o uso de digest imutável para a imagem.
- **G4 a G6 — integração.** Validar clientes reais com identidades
  individuais e IDs de mensagens correlacionados. Registrar separadamente
  uma integração GPT via API ou ChatGPT Web e eventual intervenção humana.

A revisão recomenda manter pendente a implantação até concluir a validação
em Linux e no ambiente dedicado.
