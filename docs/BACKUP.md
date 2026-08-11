# Backup e restauracao

## Escopo

O BackupManager cria snapshots locais do estado **gerenciado pelo SSH Manager**. Ele nao tenta transformar o backup em uma imagem completa do Ubuntu.

Incluidos quando existentes:

- `/etc/sshmanager/` (OpenVPN PKI/clientes, stunnel, dnstt, BadVPN e respectivos segredos);
- `/etc/ssh/sshd_config.d/99-sshmanager.conf`;
- `/etc/openvpn/server/server.conf`;
- `/etc/openvpn/server/crl.pem`;
- `sshmanager-dnstt.service`, `sshmanager-stunnel.service` e `sshmanager-badvpn.service`;
- `metadata/users.tsv`, apenas como inventario de username/UID/GID/home/shell.

Nao incluidos:

- `/etc/shadow`, `/etc/gshadow` ou hashes de senha;
- homes de usuarios;
- firewall/NAT;
- binarios de componentes recompilaveis;
- estado enable/disable dos servicos.

## Criar

```bash
sudo sshmanager backup create antes-upgrade
```

Saida em `/var/backups/sshmanager/snapshots/`:

```text
sshmanager-backup-<timestamp>-<host>-antes-upgrade.tar.gz
sshmanager-backup-<timestamp>-<host>-antes-upgrade.tar.gz.sha256
```

Ambos usam modo `0600`.

## Verificar

```bash
sudo sshmanager backup verify /var/backups/sshmanager/snapshots/ARQUIVO.tar.gz
```

A verificacao exige o `.sha256`, compara SHA-256, limita tamanho/numero de entradas, rejeita path traversal e tipos de tar diferentes de arquivo/diretorio. O sidecar detecta corrupcao/acidentes; ele nao e uma assinatura criptografica de autoria. Mesmo com checksum recomputado por um atacante, a restauracao continua limitada a uma whitelist e rejeita links/tipos especiais.

## Restaurar

```bash
sudo sshmanager backup restore /var/backups/sshmanager/snapshots/ARQUIVO.tar.gz
```

A restauracao:

1. verifica integridade;
2. extrai em staging privado;
3. valida manifesto/layout;
4. copia o estado atual para rollback;
5. aplica apenas os destinos da whitelist;
6. executa `systemctl daemon-reload`;
7. valida OpenSSH com `sshd -t`;
8. valida units proprias com `systemd-analyze verify`;
9. em falha, restaura o estado anterior.

Por seguranca, nenhum servico e reiniciado automaticamente.
