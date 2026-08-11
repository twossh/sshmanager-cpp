# SSH Manager

Gerenciador local de VPS Linux escrito em C++20 para Ubuntu 24.04 LTS ou superior. O programa roda **na propria VPS**, acessada pelo administrador via SSH. Ele nao cadastra, armazena credenciais nem administra servidores externos.

## Instalacao

```bash
curl -sSL https://raw.githubusercontent.com/twossh/sshmanager-cpp/main/install.sh | bash
sudo sshmanager
```

Para limitar o uso de CPU/RAM durante a compilacao:

```bash
curl -sSL https://raw.githubusercontent.com/twossh/sshmanager-cpp/main/install.sh | SSHMANAGER_BUILD_JOBS=1 bash
```

O instalador aceita Ubuntu 24.04+, instala as dependencias da base, compila o binario e grava:

```text
/usr/local/bin/sshmanager
/usr/local/lib/sshmanager/
```

## Modulos

- **Dashboard local:** sistema, kernel, CPU, RAM, disco, uptime e servicos.
- **Contas SSH/Linux:** criar/remover, senha, validade, bloqueio e sessoes online.
- **OpenSSH:** drop-in em `/etc/ssh/sshd_config.d/99-sshmanager.conf`, `sshd -t`, backup e rollback.
- **SlowDNS / dnstt:** servidor dnstt pinado, chaves locais, systemd e destino restrito ao OpenSSH local.
- **OpenVPN:** PKI Easy-RSA, CRL, `tls-crypt`, clientes individuais e perfis `.ovpn`.
- **SSL/TLS / stunnel:** certificado autoassinado ou PEM existente e encaminhamento para `127.0.0.1:<SSH>`.
- **BadVPN UDPGW:** compilacao pinada, listener local, systemd e parametros validados.
- **Servicos:** status, start/stop/restart, enable/disable e logs.
- **Backup/restauracao:** snapshot local com SHA-256, PKI/chaves protegidas, inventario de usuarios e rollback transacional.

## Comandos principais

```text
sshmanager
sshmanager dashboard
sshmanager users
sshmanager services
sshmanager ssh-validate

sshmanager dnstt ...
sshmanager openvpn ...
sshmanager tls ...
sshmanager badvpn ...
sudo sshmanager backup list
sudo sshmanager backup create antes-upgrade
sshmanager backup verify /var/backups/sshmanager/snapshots/ARQUIVO.tar.gz
sshmanager backup restore /var/backups/sshmanager/snapshots/ARQUIVO.tar.gz

sshmanager --version
sshmanager --help
```

Use `sshmanager --help` para os subcomandos e argumentos atuais.

## OpenVPN

```bash
sudo sshmanager openvpn init vpn.exemplo.com 1194 udp 10.8.0.0
sudo sshmanager openvpn add-client cliente1
sudo sshmanager openvpn profile cliente1
sudo sshmanager openvpn revoke-client cliente1
```

Arquivos sensiveis ficam sob `/etc/sshmanager/openvpn/`; perfis de clientes usam modo `0600`. O projeto nao ativa compressao legada e nao cria NAT/firewall automaticamente.

## SSL/TLS

```bash
sudo sshmanager tls self-signed vpn.exemplo.com 365
sudo sshmanager tls configure 443 22
sudo sshmanager tls enable
sudo sshmanager tls start
```

Tambem e possivel importar certificado e chave PEM existentes:

```bash
sudo sshmanager tls use-cert /caminho/fullchain.pem /caminho/privkey.pem
```

O destino e sempre o OpenSSH local em `127.0.0.1`.

## SlowDNS / dnstt

```bash
sudo sshmanager dnstt install
sudo sshmanager dnstt configure t.exemplo.com 5300 22 1232
sudo sshmanager dnstt pubkey
sudo sshmanager dnstt enable
sudo sshmanager dnstt start
```

O tunnel encaminha exclusivamente para `127.0.0.1:<porta SSH>`.

## BadVPN UDPGW

```bash
sudo sshmanager badvpn install
sudo sshmanager badvpn configure 7300 512 256 warning
sudo sshmanager badvpn enable
sudo sshmanager badvpn start
```

O listener e fixado pelo manager em `127.0.0.1:<porta>`. O backend e compilado de uma revisao pinada e nao altera firewall.

## Backup e restauracao

```bash
sudo sshmanager backup create antes-upgrade
sudo sshmanager backup list
sudo sshmanager backup verify /var/backups/sshmanager/snapshots/ARQUIVO.tar.gz
sudo sshmanager backup restore /var/backups/sshmanager/snapshots/ARQUIVO.tar.gz
```

Os snapshots ficam em `/var/backups/sshmanager/snapshots/`, com arquivo `.tar.gz` e sidecar `.sha256` em modo `0600`. O conteudo inclui `/etc/sshmanager` (portanto PKI/chaves privadas), o drop-in OpenSSH, configuracao do OpenVPN e units proprias. `/etc/shadow`, hashes de senha e bancos globais de contas Linux **nao** sao incluidos; existe apenas `metadata/users.tsv` informativo.

Antes de restaurar, o manager valida SHA-256, layout do tar e tipos de entrada; a aplicacao usa rollback temporario, `sshd -t` e `systemd-analyze verify`. Servicos nao sao reiniciados automaticamente. Detalhes: [`docs/BACKUP.md`](docs/BACKUP.md).

## Seguranca

Principios obrigatorios do projeto:

- sem `system()` para executar comandos;
- sem `bash -c`/`sh -c` com dados de usuario;
- sem senha em argv;
- sem `chmod 777`;
- sem `iptables -F` ou limpeza global de firewall;
- sem apagar historico ou crontab;
- sem substituir o `sshd_config` inteiro;
- configuracoes criticas usam validacao, backup e rollback;
- chaves privadas e perfis permanecem com permissoes restritas.

Detalhes: [`docs/SECURITY.md`](docs/SECURITY.md).

## Estrutura

```text
include/     interfaces C++
src/         implementacao
tests/       testes unitarios
extras/      instaladores pinados de componentes
docs/        arquitetura, seguranca e migracao
.github/     CI Ubuntu 24.04
```

Detalhes: [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

## Qualidade e CI

O workflow Ubuntu 24.04 executa:

- `bash -n` e ShellCheck;
- build C++20 com warnings tratados como erro;
- testes unitarios;
- smoke tests do binario;
- integracao real OpenVPN/CRL/cliente/revogacao;
- integracao real stunnel;
- criacao, verificacao, mutacao e restauracao real de backup;
- compilacao e inicializacao real do BadVPN UDPGW;
- auditoria de padroes perigosos.

Historico completo: [`CHANGELOG.md`](CHANGELOG.md).

## Atualizacao pelo GitHub Desktop

1. Extraia o ZIP da nova versao.
2. Copie o conteudo para a pasta clonada de `twossh/sshmanager-cpp`.
3. Preserve `.git/`.
4. Revise `Changes`.
5. Commit e `Push origin`.
6. Confirme o GitHub Actions verde antes de atualizar producao.

## Licenca

MIT. Consulte `LICENSE`.
