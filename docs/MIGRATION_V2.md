# Migracao 1.x -> 2.0

A serie 2.x substitui a arquitetura anterior. Para atualizar pelo GitHub Desktop sem deixar arquivos orfaos da 1.x:

1. Abra a pasta local do repositorio `twossh/sshmanager-cpp`.
2. **Nao apague a pasta oculta `.git`.**
3. Apague os demais arquivos e pastas do projeto local.
4. Copie todo o conteudo deste pacote para a raiz do repositorio.
5. Abra o GitHub Desktop e revise a aba Changes: ele deve mostrar arquivos antigos removidos e a nova estrutura adicionada/modificada.
6. Commit sugerido: `v2.0.0 - gerenciamento local da VPS`.
7. Clique em `Push origin`.

A configuracao antiga `~/.ssh_manager/config.json` da serie 1.x deixa de ser usada. Ela nao e removida automaticamente.
