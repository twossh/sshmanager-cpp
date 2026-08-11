# Seguranca

## Modelo

O SSH Manager e uma ferramenta administrativa local. Operacoes de alteracao exigem root; consultas que o sistema permitir podem funcionar sem root.

## Credenciais

- Senhas de contas Linux sao enviadas ao `chpasswd` por STDIN.
- Senhas nao sao colocadas em argumentos de processo ou variaveis de ambiente.
- O manager rejeita `:`, CR/LF, NUL e entradas excessivamente grandes no campo de senha usado pelo protocolo do `chpasswd`.
- O TUI desabilita echo durante digitacao de senha e exige confirmacao.

## OpenSSH

O arquivo principal `/etc/ssh/sshd_config` nao e substituido. Alteracoes ficam em `/etc/ssh/sshd_config.d/99-sshmanager.conf`, passam por `sshd -t` e possuem rollback.

## Chaves e certificados

Chaves privadas e perfis de cliente sao criados localmente. O repositorio e os ZIPs de distribuicao nao devem conter `.key`, `.pem`, `.crt` ou `.ovpn` gerados em producao.

## Rede

O projeto nao limpa firewall e nao cria NAT global automaticamente. SlowDNS, stunnel e BadVPN usam destinos/listeners locais definidos pelo modulo para reduzir exposicao acidental.

## Padroes proibidos

```text
system()
popen()
bash -c / sh -c com dados do usuario
chmod 777
iptables -F
crontab -r
history -c
UserKnownHostsFile=/dev/null
StrictHostKeyChecking=no
```


## Backups

- snapshots sao root-only (`0700` no diretorio e `0600` em `.tar.gz`/`.sha256`);
- `/etc/sshmanager` pode conter CA, chaves privadas e perfis, portanto todo snapshot deve ser tratado como segredo;
- `/etc/shadow`, `/etc/gshadow` e hashes de senha nao entram no backup;
- arquivo restaurado precisa de sidecar SHA-256 valido;
- entradas absolutas, `..`, links simbolicos/hardlinks, devices e pipes sao rejeitados;
- somente uma whitelist de destinos gerenciados pode ser sobrescrita;
- falha em `sshd -t`/`systemd-analyze verify` dispara rollback;
- restauracao nunca reinicia automaticamente SSH/OpenVPN/stunnel/dnstt/BadVPN.
