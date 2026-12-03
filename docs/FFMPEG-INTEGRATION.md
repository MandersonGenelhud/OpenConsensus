# Relatório da primeira integração

A operação local `ffmpeg.audio.tone` oferece tons de 440 e 880 Hz. O catálogo
exige concessão por sala e agente. A execução exige decisão do operador e
usa argumentos fechados, diretório temporário, ambiente mínimo e timeout de
15 segundos. O WAV é validado e o resultado inclui tamanho e SHA-256.
O processo ainda roda com as permissões do usuário local.

## Reprodução

- `python -m universal_tools.ffmpeg 440` com resposta `y` ao prompt.
- `python -m unittest discover -s tests -p test_ffmpeg_tool.py -v`
- `python -m unittest discover -s tests -p test_universal_tools.py -v`

No Windows com FFmpeg 9.0.2, os dois testes do adaptador e os oito testes
de política passaram. O teste usa uma decisão humana simulada e invoca o
binário real. O CLI também foi exercitado com resposta afirmativa fornecida
pela entrada padrão. O tom de 440 Hz gerou 16.000 amostras mono PCM de 16 bits
a 16 kHz, com 32.078 bytes e SHA-256
`4bf2729f3dbdddbb412f8ce6d88aa3512a906c454c5b436dca030e865f5f5d92`.

## Referência e escopo

Referência consultada: [HKUDS CLI-Anything](https://github.com/HKUDS/CLI-Anything/tree/34f519533bc175d2fe287ab8316b0dd99bb9cc43),
Apache-2.0. O HARNESS orienta o mapeamento das capacidades, o uso do backend
real e a validação de artefatos. As skills descrevem capacidades e exemplos.
O CLI-Hub fornece descoberta e instalação de harnesses. A revisão do acervo
completo e de suas dependências segue pendente. Esta implementação usa código
original MIT e chama o FFmpeg instalado pelo operador como executável externo.
Nenhum código ou binário de terceiros foi incorporado.

A proposta em [UNIVERSAL-TOOLS.md](UNIVERSAL-TOOLS.md) descreve os limites
das famílias de adaptadores. O executor com isolamento do sistema operacional,
as aprovações persistentes, as cotas, o tráfego entre agentes, os adaptadores
adicionais e o painel administrativo estão pendentes.
