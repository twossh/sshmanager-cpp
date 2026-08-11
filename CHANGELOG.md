# Changelog

## 2.5.0 - 2026-08-10

- confirma v2.4.5 com CI Ubuntu 24.04 totalmente verde;
- adiciona `BackupManager` ao TUI e CLI;
- cria snapshots root-only em `/var/backups/sshmanager/snapshots/` com `.tar.gz` + `.sha256`;
- inclui `/etc/sshmanager`, drop-in OpenSSH, configuracao/CRL OpenVPN e units proprias quando existentes;
- adiciona inventario de usuarios sem `/etc/shadow`, hashes ou senhas;
- rejeita path traversal, links e tipos especiais de tar antes da restauracao;
- restauracao usa whitelist de destinos, staging e rollback transacional;
- `sshd -t` e `systemd-analyze verify` funcionam como gates pos-restauracao;
- servicos nao sao reiniciados automaticamente apos restore;
- adiciona teste unitario do BackupManager e integracao real de create/verify/restore ao CI.

## 2.4.5 - 2026-08-10

- confirma v2.4.4 com CI Ubuntu 24.04 totalmente verde, incluindo OpenVPN, stunnel e BadVPN reais;
- centraliza utilitarios repetidos de texto, arquivos atomicos, backup e rollback em `common`;
- reorganiza CMake com biblioteca de suporte compartilhada e reduz recompilacao duplicada nos testes;
- adiciona validacao segura do protocolo de entrada do `chpasswd` e confirmacao de senha no TUI;
- otimiza contagem de sessoes SSH para uma unica leitura de `utmp`;
- corrige robustez de pipes/processos para `EINTR`, falha de `dup2` e `SIGPIPE`;
- endurece validacao de `MaxStartups` e tratamento de erros/rollback do OpenSSH;
- dashboard passa a usar `MemAvailable` e calculo de disco mais fiel;
- instaladores evitam `apt-get update` redundante e limitam compilacao a dois jobs por padrao;
- organiza documentacao em `docs/` e remove arquivos `UPDATE_*` redundantes;
- amplia testes unitarios para utilitarios, processos, usuarios, OpenSSH e system info.

## 2.4.4 - 2026-08-10

- corrige verificacoes de permissao no CI: `stat` agora executa com `sudo` antes de comparar modos 0600/0640;
- adiciona verificacao explicita dos diretorios protegidos de clientes OpenVPN e stunnel;
- centraliza a versao do binario no CMake via `SSHMANAGER_VERSION`, removendo numero duplicado de `main.cpp`/TUI;
- mantem OpenVPN real, CRL, stunnel e BadVPN como gate para avancar a proxima etapa;
- CI imprime `systemctl status` e `journalctl` quando OpenVPN, stunnel ou BadVPN falharem ao iniciar;
- instalador chama o helper Easy-RSA via `bash` tambem apos copia para `/usr/local/lib/sshmanager`.

## 2.4.3 - 2026-08-10

- remove uso incorreto de `openvpn --test-crypto` como validador de `server.conf` TLS;
- valida CA, certificado do servidor, chave privada, cadeia CA, CRL e chave `tls-crypt` diretamente;
- mantem rollback quando material criptografico estiver inconsistente e restart com rollback para servico ja ativo;
- CI verifica explicitamente certificado/chave/CRL/tls-crypt, inicia o servico OpenVPN real e proibe regressao de `--test-crypto`.

## 2.4.2 - 2026-08-10

- aplica sobre Easy-RSA 3.2.6 somente o fix upstream assinado `9d34430bd2b5fea60c8b3d9a8577cc1d507a138e`;
- corrige bug de `verify_working_env()` que limpava `require_pki/require_ca` e quebrava o fluxo `gen-crl`;
- `gen-crl` recebe `--days=180` explicitamente;
- revogacao passa de `revoke` (deprecated) para `revoke-issued`;
- CI valida a presenca do patch e exibe a saida completa do `openvpn init` antes de falhar.

## 2.4.1 - 2026-08-10

- corrige CI da v2.4.0 quando scripts `.sh` chegam ao GitHub sem bit executavel pelo fluxo Windows/GitHub Desktop;
- todos os instaladores auxiliares chamados pelo C++ usam `bash <script>` explicitamente;
- CI reproduz o problema removendo `+x` de `install.sh`/`extras/*.sh` antes das integracoes;
- mantem Easy-RSA 3.2.6 verificado, OpenVPN, stunnel, SlowDNS e BadVPN da v2.4.0.

## 2.4.0 - 2026-08-10

### OpenVPN / Easy-RSA
- PKI passa a usar Easy-RSA oficial `3.2.6`, fixado pelo projeto.
- arquivo oficial `EasyRSA-3.2.6.tgz` verificado por SHA-256 antes da instalacao.
- Easy-RSA instalado em `/usr/local/lib/sshmanager/easy-rsa`, independente do pacote antigo do Ubuntu.
- `vars` da PKI gerenciado com CA/certificados de 3650 dias, CRL de 180 dias e SHA-256.
- recuperacao automatica de PKI que tenha CA/servidor integros, mas CRL ou tls-crypt ausentes.
- CRL validada com OpenSSL antes de ser publicada para o daemon.
- CI passa a validar CRL real na inicializacao e depois da revogacao.

### BadVPN UDPGW
- modulo nativo integrado ao TUI e CLI.
- instalacao/atualizacao a partir do commit pinado `d0f9183af394648e482789765e8b9d96dfa76501`.
- listener limitado a `127.0.0.1` por projeto.
- porta, maximo de clientes, conexoes por cliente e loglevel validados.
- unit systemd gerado pelo manager com `DynamicUser` e hardening.
- backup, `systemd-analyze verify`, restart seguro e rollback.
- CI compila, configura e inicia UDPGW real em Ubuntu 24.04.

## 2.3.0 - 2026-08-10

### SSL/TLS / stunnel
- stunnel integrado ao TUI e CLI.
- listener TLS encaminhado exclusivamente para `127.0.0.1:<porta SSH>`.
- certificado autoassinado RSA 3072/SHA-256 com SAN DNS ou IP.
- importacao de certificado/chave PEM existente.
- verificacao de validade e correspondencia entre certificado e chave privada.
- fingerprint SHA-256 e informacoes X.509 pelo manager.
- TLS minimo 1.2.
- usuario dedicado `sshmanager-stunnel` e capability minima `CAP_NET_BIND_SERVICE`.
- hardening systemd, `systemd-analyze verify`, backup e rollback.
- teste real de inicializacao do stunnel no CI Ubuntu 24.04.

### OpenVPN / CI
- tentativa inicial de separar a validade da CRL em 180 dias; o CI revelou incompatibilidade persistente com Easy-RSA 3.1.7 do Ubuntu 24.04, isolada na v2.4.x e corrigida na v2.4.2 com o patch upstream `9d34430`.
- testes C++ agora recebem `-UNDEBUG`, mantendo `assert()` ativo mesmo com build Release.

## 2.2.0 - 2026-08-10

- OpenVPN 2.6+ integrado ao TUI e CLI.
- PKI Easy-RSA dedicada e root-only.
- CA, servidor e clientes com validade configurada para 3650 dias.
- `tls-crypt` gerado pelo OpenVPN.
- servidor via `openvpn-server@server.service`.
- perfis `.ovpn` autocontidos e protegidos por modo 0600.
- criacao, listagem e revogacao de clientes.
- CRL publicada separadamente para leitura apos drop de privilegios.
- suporte UDP e TCP.
- validacao de endpoint, porta, rede RFC1918 /24 e nomes de clientes.
- sem compressao legada e sem autenticacao de cliente desabilitada.
- sem NAT/firewall automatico.
- CI com integracao real de PKI, perfil e revogacao no Ubuntu 24.04.

## 2.1.0 - 2026-08-10

### SlowDNS / dnstt
- Integracao completa do SlowDNS ao TUI e CLI.
- `dnstt-server` fixado na versao oficial `v1.20260501.0`.
- Configuracao persistente em `/etc/sshmanager/dnstt/server.conf`.
- Dominio, porta UDP, porta SSH local e MTU validados antes de aplicar.
- Encaminhamento restrito a `127.0.0.1:<porta SSH>`.
- Unit `sshmanager-dnstt.service` gerado pelo manager.
- Usuario de sistema dedicado `sshmanager-dnstt` sem login.
- Capability minima `CAP_NET_BIND_SERVICE` para permitir porta 53 sem executar dnstt como root.
- Hardening de systemd: `NoNewPrivileges`, `ProtectSystem`, `ProtectHome`, `PrivateTmp`, `PrivateDevices` e restricoes adicionais.
- `systemd-analyze verify`, backup e rollback automaticos.
- Start/stop/restart, enable/disable e journal logs.
- Exibicao segura da chave publica.
- Regeneracao de chaves com backup e confirmacao.
- Assistente textual para registros A/AAAA/NS.
- Teste unitario de validacao e renderizacao do unit file.

## 2.0.0 - 2026-08-10

Reinicio arquitetural do projeto para gerenciamento **local** da propria VPS.

### Adicionado
- Dashboard local de sistema.
- CRUD operacional de contas SSH/Linux.
- Alteracao de senha por STDIN, sem senha em argv.
- Validade, bloqueio/desbloqueio e sessoes online.
- Gerenciamento seguro de OpenSSH por drop-in.
- Validacao `sshd -t`, backup e rollback.
- Status/controle/logs de SSH, OpenVPN, stunnel, dnstt e BadVPN.
- Instalador auxiliar do BadVPN UDPGW compilado da fonte.
- Instalador auxiliar do dnstt-server compilado da fonte oficial.

### Removido
- Cadastro de servidores externos.
- Armazenamento de credenciais de VPS externas.
- Diagnostico remoto via SSH.
- Grupos/favoritos de servidores externos.
