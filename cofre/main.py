#!/usr/bin/env python3
"""Cofre: gerenciador de senhas de terminal (AES-256-GCM + scrypt)."""
import base64
import json
import os
import secrets
import shutil
import string
import subprocess
import time
from datetime import datetime
from pathlib import Path

import typer
import typer.rich_utils
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

typer.rich_utils.STYLE_COMMANDS_TABLE_FIRST_COLUMN = "bold red"

PASTA = Path(os.environ.get("COFRE_DIR", Path.home() / ".cofre"))
COFRE = PASTA / "cofre.json"
CABECALHO = b"cofre-v1"  # autenticado junto com os dados
MINIMO_MESTRA = 12

app = typer.Typer(help="Cofre de senhas no terminal.", no_args_is_help=True,
                  add_completion=False, pretty_exceptions_show_locals=False)


def erro(msg: str):
    typer.secho(msg, fg="red", err=True)
    raise typer.Exit(1)


def derivar(mestra: str, sal: bytes) -> bytes:
    return Scrypt(salt=sal, length=32, n=2**17, r=8, p=1).derive(mestra.encode())


def gravar(caminho: Path, conteudo: bytes):
    """Gravação atômica e legível só pelo dono."""
    temp = caminho.with_name(caminho.name + ".tmp")
    temp.unlink(missing_ok=True)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(conteudo)
        f.flush()
        os.fsync(f.fileno())
    os.replace(temp, caminho)


def salvar(entradas: dict, chave: bytes, sal: bytes):
    nonce = secrets.token_bytes(12)
    cifrado = AESGCM(chave).encrypt(nonce, json.dumps(entradas).encode(), CABECALHO)
    b64 = lambda b: base64.b64encode(b).decode()
    gravar(COFRE, json.dumps({"sal": b64(sal), "nonce": b64(nonce), "dados": b64(cifrado)}).encode())


def decifrar(caminho: Path, mestra: str):
    try:
        bruto = json.loads(caminho.read_bytes())
        sal, nonce, dados = (base64.b64decode(bruto[k]) for k in ("sal", "nonce", "dados"))
        chave = derivar(mestra, sal)
        entradas = json.loads(AESGCM(chave).decrypt(nonce, dados, CABECALHO))
    except InvalidTag:
        erro("Senha mestra incorreta ou arquivo alterado.")
    except (ValueError, KeyError, TypeError):
        erro("Arquivo do cofre inválido ou corrompido.")
    return entradas, chave, sal


def abrir():
    if not COFRE.exists():
        erro("Nenhum cofre encontrado. Rode: cofre init")
    return decifrar(COFRE, typer.prompt("Senha mestra", hide_input=True))


def buscar(entradas: dict, nome: str) -> dict:
    if nome not in entradas:
        erro(f"Registro '{nome}' não encontrado.")
    return entradas[nome]


def gerar_senha(tamanho: int, simbolos: bool = True) -> str:
    grupos = [string.ascii_lowercase, string.ascii_uppercase, string.digits]
    if simbolos:
        grupos.append("!@#$%&*()-_=+?")
    alfabeto = "".join(grupos)
    while True:
        senha = "".join(secrets.choice(alfabeto) for _ in range(tamanho))
        if all(any(c in g for c in senha) for g in grupos):
            return senha


def pedir_senha_registro() -> str:
    senha = typer.prompt("Senha (Enter para gerar)", default="", show_default=False, hide_input=True)
    return senha or gerar_senha(20)


def area_de_transferencia(texto: str):
    if shutil.which("powershell.exe"):  # WSL: usa a área de transferência do Windows
        script = ("$b=[Console]::In.ReadToEnd().Trim();"
                  "if($b){Set-Clipboard -Value ([Text.Encoding]::UTF8.GetString("
                  "[Convert]::FromBase64String($b)))}else{Set-Clipboard -Value $null}")
        subprocess.run(["powershell.exe", "-NoProfile", "-Command", script],
                       input=base64.b64encode(texto.encode()), check=True)
    elif shutil.which("xclip"):
        subprocess.run(["xclip", "-selection", "clipboard"], input=texto.encode(), check=True)
    else:
        erro("Não encontrei área de transferência. Use: cofre show NOME --revelar")


@app.command()
def init():
    """Cria um cofre novo."""
    if COFRE.exists():
        erro("Já existe um cofre.")
    mestra = typer.prompt("Crie a senha mestra", hide_input=True, confirmation_prompt=True)
    if len(mestra) < MINIMO_MESTRA:
        erro(f"Use pelo menos {MINIMO_MESTRA} caracteres.")
    PASTA.mkdir(mode=0o700, parents=True, exist_ok=True)
    PASTA.chmod(0o700)
    sal = secrets.token_bytes(16)
    salvar({}, derivar(mestra, sal), sal)
    typer.secho("Cofre criado. Sem a senha mestra não há recuperação.", fg="green")


@app.command()
def add(nome: str):
    """Adiciona um registro."""
    entradas, chave, sal = abrir()
    if nome in entradas:
        erro("Já existe um registro com esse nome. Use edit.")
    usuario = typer.prompt("Usuário", default="", show_default=False)
    url = typer.prompt("Site", default="", show_default=False)
    entradas[nome] = {"usuario": usuario, "url": url, "senha": pedir_senha_registro()}
    salvar(entradas, chave, sal)
    typer.secho("Registro salvo.", fg="green")


@app.command()
def ls():
    """Lista os registros."""
    entradas, _, _ = abrir()
    if not entradas:
        typer.echo("Cofre vazio.")
    for nome in sorted(entradas):
        typer.echo(f"- {nome}  {entradas[nome]['usuario']}")


@app.command()
def show(nome: str, revelar: bool = typer.Option(False, "--revelar", "-r", help="Mostra a senha na tela.")):
    """Mostra um registro."""
    entradas, _, _ = abrir()
    r = buscar(entradas, nome)
    typer.echo(f"Usuário: {r['usuario']}\nSite:    {r['url']}")
    typer.echo(f"Senha:   {r['senha'] if revelar else '********'}")


@app.command()
def copy(nome: str, segundos: int = typer.Option(30, min=5, help="Tempo até limpar.")):
    """Copia a senha e limpa depois."""
    entradas, _, _ = abrir()
    area_de_transferencia(buscar(entradas, nome)["senha"])
    typer.echo(f"Senha copiada. Limpando em {segundos}s (Ctrl+C limpa já).")
    try:
        time.sleep(segundos)
    except KeyboardInterrupt:
        pass
    finally:
        area_de_transferencia("")
        typer.echo("Área de transferência limpa.")


@app.command()
def edit(nome: str):
    """Edita um registro."""
    entradas, chave, sal = abrir()
    r = buscar(entradas, nome)
    r["usuario"] = typer.prompt("Usuário", default=r["usuario"])
    r["url"] = typer.prompt("Site", default=r["url"])
    if typer.confirm("Trocar a senha?"):
        r["senha"] = pedir_senha_registro()
    salvar(entradas, chave, sal)
    typer.secho("Registro atualizado.", fg="green")


@app.command()
def rm(nome: str):
    """Remove um registro."""
    entradas, chave, sal = abrir()
    buscar(entradas, nome)
    typer.confirm(f"Remover '{nome}'?", abort=True)
    del entradas[nome]
    salvar(entradas, chave, sal)
    typer.secho("Registro removido.", fg="green")


@app.command()
def gen(tamanho: int = typer.Option(20, "--tamanho", "-t", min=8, max=128),
        simbolos: bool = typer.Option(True, help="Inclui símbolos.")):
    """Gera uma senha aleatória."""
    typer.echo(gerar_senha(tamanho, simbolos))


@app.command()
def backup(destino: Path = typer.Argument(None, help="Pasta de destino.")):
    """Cria um backup criptografado."""
    if not COFRE.exists():
        erro("Nenhum cofre encontrado.")
    destino = destino or PASTA / "backups"
    destino.mkdir(mode=0o700, parents=True, exist_ok=True)
    arquivo = destino / f"cofre-{datetime.now():%Y%m%d-%H%M%S-%f}.json"
    gravar(arquivo, COFRE.read_bytes())
    typer.secho(f"Backup salvo em {arquivo}", fg="green")


@app.command()
def restore(arquivo: Path):
    """Restaura um backup."""
    if not arquivo.is_file():
        erro("Arquivo não encontrado.")
    decifrar(arquivo, typer.prompt("Senha mestra do backup", hide_input=True))
    PASTA.mkdir(mode=0o700, parents=True, exist_ok=True)
    if COFRE.exists():
        typer.confirm("Substituir o cofre atual?", abort=True)
        gravar(PASTA / "cofre-anterior.json", COFRE.read_bytes())
    gravar(COFRE, arquivo.read_bytes())
    typer.secho("Cofre restaurado.", fg="green")


@app.command()
def stats():
    """Mostra estatísticas do cofre."""
    entradas, _, _ = abrir()
    senhas = [r["senha"] for r in entradas.values()]
    typer.echo(f"Registros: {len(senhas)}")
    typer.echo(f"Senhas repetidas: {sum(senhas.count(s) > 1 for s in senhas)}")
    typer.echo(f"Senhas curtas (menos de 12): {sum(len(s) < 12 for s in senhas)}")


@app.command("help")
def ajuda(ctx: typer.Context):
    """Mostra esta ajuda."""
    typer.echo(ctx.parent.get_help())


if __name__ == "__main__":
    app()
