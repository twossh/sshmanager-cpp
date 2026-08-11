# Arquitetura

## Objetivo

O SSH Manager administra somente o host Linux em que esta instalado. A interface principal e um TUI local, com CLI para automacao e diagnostico.

## Camadas

```text
main.cpp / TUI
      |
      +-- UserManager
      +-- SSHDManager
      +-- DNSTTManager
      +-- OpenVPNManager
      +-- StunnelManager
      +-- BadVPNManager
      +-- ServiceManager
      +-- BackupManager
      |
      +-- process     -> fork/execvp, sem shell intermediario
      +-- common      -> arquivos atomicos, backup/restore e utilitarios
      +-- system_info -> metricas locais
```

## Estado persistente

Configuracoes gerenciadas ficam em `/etc/sshmanager/<modulo>/`. Units proprios ficam em `/etc/systemd/system/`. Snapshots ficam em `/var/backups/sshmanager/snapshots/`, com `.tar.gz` + `.sha256` em modo 0600. Staging/rollback temporarios usam `/var/backups/sshmanager/.<tipo>-XXXXXX` em modo 0700.

## Regras de projeto

1. Entradas de usuario nunca viram fragmentos de shell.
2. Subprocessos recebem argv estruturado via `execvp`.
3. Alteracoes criticas sao validadas antes de ativacao.
4. Quando existe configuracao anterior, ela e preservada para rollback.
5. Servicos auxiliares usam privilegios minimos e hardening systemd sempre que possivel.
6. Nenhum modulo administra outra VPS.

## BackupManager

O backup copia somente uma whitelist de caminhos gerenciados para um staging privado, cria manifesto e inventario de usuarios sem hashes de senha, compacta o payload e grava SHA-256 separado. A restauracao rejeita paths absolutos, `..`, links e tipos especiais antes de aplicar. Cada destino atual e copiado para rollback temporario; apos a restauracao, `sshd -t` e `systemd-analyze verify` funcionam como gate. Nenhum servico e reiniciado automaticamente.
