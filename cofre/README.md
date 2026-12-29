# Cofre (WSL + Python)

## Instalação

Coloque `main.py` numa pasta dentro do Linux (ex.: `~/projetos/cofre`), não em `/mnt/c`.

```bash
sudo apt update && sudo apt install -y python3-venv
cd ~/projetos/cofre
python3 -m venv .venv
.venv/bin/pip install typer cryptography
echo "alias cofre='$PWD/.venv/bin/python $PWD/main.py'" >> ~/.bashrc
source ~/.bashrc
```

## Uso

```bash
cofre init               # cria o cofre
cofre add github
cofre ls
cofre show github        # -r revela a senha
cofre copy github        # copia e limpa em 30s
cofre edit github
cofre rm github
cofre gen -t 24
cofre backup             # ou: cofre backup /mnt/c/Users/SEU_USUARIO/Backups
cofre restore ARQUIVO
cofre stats
cofre help
```

## Cuidados

- Não existe recuperação da senha mestra.
- Os backups em `~/.cofre/backups` somem se o WSL for apagado. Guarde uma cópia fora dele.
- O histórico da área de transferência do Windows (Win+V) pode guardar a senha copiada mesmo após a limpeza. Desative-o se for usar `copy`.
- É um projeto de estudo, sem auditoria de segurança.
