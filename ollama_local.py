"""
SecAudit AI v3 - preparo do Ollama Local.

Cuida de detectar se o Ollama está instalado e rodando, instalar pelo
caminho oficial de cada sistema quando o usuário confirma, iniciar o
serviço e baixar o modelo mostrando o andamento.

Tudo roda no computador do usuário e não pede chave nenhuma. O único
download e o do próprio Ollama e do modelo, direto do site oficial.
"""

import json
import os
import platform
import shutil
import subprocess
import tempfile
import time
import urllib.request
import webbrowser

OLLAMA_URL = "http://localhost:11434"
MODELO_PADRAO = "mistral"
# O mistral (7B) tem cerca de 4,1 GB. E bom avisar antes de baixar.
TAMANHO_MODELO = "cerca de 4,1 GB"

SITE_OFICIAL = "https://ollama.com"
URL_DOWNLOAD = SITE_OFICIAL + "/download"
URL_WINDOWS = URL_DOWNLOAD + "/OllamaSetup.exe"
URL_MACOS = URL_DOWNLOAD + "/Ollama.dmg"
URL_SCRIPT_LINUX = SITE_OFICIAL + "/install.sh"


class ErroOllama(Exception):
    """Erro amigável para mostrar na tela. O relatório base continua valendo."""


def sistema_atual():
    nome = platform.system().lower()
    if nome.startswith("win"):
        return "windows"
    if nome == "darwin":
        return "macos"
    return "linux"


def _get_json(url, timeout=2):
    with urllib.request.urlopen(url, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _executavel(sistema=None, which=None):
    """Procura o programa ollama no PATH e nos lugares padrão de instalação."""
    which = which or shutil.which
    caminho = which("ollama")
    if caminho:
        return caminho
    sistema = sistema or sistema_atual()
    candidatos = []
    if sistema == "windows":
        local = os.environ.get("LOCALAPPDATA", "")
        if local:
            candidatos.append(os.path.join(local, "Programs", "Ollama", "ollama.exe"))
    elif sistema == "macos":
        candidatos.append("/Applications/Ollama.app/Contents/Resources/ollama")
        candidatos.append(os.path.expanduser(
            "~/Applications/Ollama.app/Contents/Resources/ollama"))
    else:
        candidatos += ["/usr/local/bin/ollama", "/usr/bin/ollama"]
    for c in candidatos:
        if os.path.exists(c):
            return c
    return None


def _modelo_na_lista(modelos, modelo):
    modelo = (modelo or MODELO_PADRAO).strip().lower()
    for nome in modelos:
        nome = (nome or "").strip().lower()
        if nome == modelo or nome.startswith(modelo + ":"):
            return True
    return False


def detectar(modelo=MODELO_PADRAO, timeout=2, _get=None, _which=None, sistema=None):
    """Ve em que pé o Ollama esta. Nao instala nem baixa nada.

    Retorna um dicionário com o estado:
    - "pronto": rodando e com o modelo baixado, dá pra gerar direto.
    - "sem_modelo": rodando, mas o modelo ainda não foi baixado.
    - "parado": instalado, mas o serviço não está respondendo.
    - "nao_instalado": nao achei o programa neste computador.
    """
    sistema = sistema or sistema_atual()
    get = _get or _get_json
    try:
        dados = get(OLLAMA_URL + "/api/tags", timeout=timeout)
    except Exception:
        exe = _executavel(sistema=sistema, which=_which)
        if exe:
            return {"estado": "parado", "modelos": [], "executavel": exe,
                    "sistema": sistema,
                    "mensagem": "O Ollama está instalado, mas não está rodando."}
        return {"estado": "nao_instalado", "modelos": [], "executavel": None,
                "sistema": sistema,
                "mensagem": "O Ollama nao está instalado neste computador."}
    modelos = [m.get("name", "") for m in (dados or {}).get("models", [])]
    exe = _executavel(sistema=sistema, which=_which)
    if _modelo_na_lista(modelos, modelo):
        return {"estado": "pronto", "modelos": modelos, "executavel": exe,
                "sistema": sistema,
                "mensagem": f"Ollama rodando com o modelo {modelo} pronto."}
    return {"estado": "sem_modelo", "modelos": modelos, "executavel": exe,
            "sistema": sistema,
            "mensagem": f"O Ollama esta rodando, mas o modelo {modelo} "
                        "ainda não foi baixado."}


def abrir_pagina_oficial(_open=None):
    (_open or webbrowser.open)(URL_DOWNLOAD)


def _baixar_arquivo(url, destino, on_progresso=None, _open=None):
    """Baixa um arquivo mostrando o andamento (bytes baixados e total)."""
    abrir = _open or (lambda u: urllib.request.urlopen(u, timeout=60))
    with abrir(url) as resp:
        try:
            total = int(resp.headers.get("Content-Length") or 0)
        except Exception:
            total = 0
        baixado = 0
        with open(destino, "wb") as f:
            while True:
                pedaco = resp.read(1024 * 256)
                if not pedaco:
                    break
                f.write(pedaco)
                baixado += len(pedaco)
                if on_progresso:
                    on_progresso(baixado, total)
    return destino


def _rodar(comando, on_log=None, _run=None):
    """Roda um comando e devolve o código de saída, jogando a saída no log."""
    if _run is not None:
        return _run(comando, on_log)
    proc = subprocess.Popen(comando, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True,
                            errors="replace")
    if proc.stdout:
        for linha in proc.stdout:
            if on_log and linha.strip():
                on_log(linha.rstrip())
    return proc.wait()


def instalar(on_log=None, on_progresso=None, sistema=None,
             _download=None, _run=None, _pasta_temp=None):
    """Instala o Ollama pelo caminho oficial de cada sistema.

    on_log(texto) recebe as etapas e on_progresso(baixado, total) o
    andamento do download do instalador. Levanta ErroOllama se nao der
    pra instalar sozinho, com o passo a passo manual na mensagem.
    """
    sistema = sistema or sistema_atual()
    log = on_log or (lambda texto: None)
    baixar = _download or _baixar_arquivo
    pasta = _pasta_temp or tempfile.mkdtemp(prefix="secaudit-ollama-")

    try:
        if sistema == "windows":
            destino = os.path.join(pasta, "OllamaSetup.exe")
            log("Baixando o instalador oficial do Ollama para Windows...")
            baixar(URL_WINDOWS, destino, on_progresso)
            log("Instalador baixado. Abrindo a instalação, é só seguir "
                "a janela que abrir.")
            codigo = _rodar([destino], on_log, _run)
            if codigo != 0:
                raise ErroOllama(
                    "O instalador do Ollama não concluiu. Voce pode instalar "
                    f"na mão em {URL_DOWNLOAD} e depois clicar em Tentar de novo.")
        elif sistema == "macos":
            destino = os.path.join(pasta, "Ollama.dmg")
            log("Baixando o Ollama oficial para Mac...")
            baixar(URL_MACOS, destino, on_progresso)
            log("Download pronto. Instalando em Aplicativos...")
            ponto = os.path.join(pasta, "montagem")
            os.makedirs(ponto, exist_ok=True)
            codigo = _rodar(["hdiutil", "attach", destino, "-nobrowse",
                             "-mountpoint", ponto], on_log, _run)
            if codigo != 0:
                raise ErroOllama(
                    "Não consegui abrir o arquivo de instalação. Baixe em "
                    f"{URL_DOWNLOAD}, arraste o Ollama para Aplicativos e "
                    "clique em Tentar de novo.")
            try:
                origem = os.path.join(ponto, "Ollama.app")
                codigo = _rodar(["cp", "-R", origem, "/Applications/"],
                                on_log, _run)
            finally:
                _rodar(["hdiutil", "detach", ponto], on_log, _run)
            if codigo != 0:
                raise ErroOllama(
                    "Não consegui copiar o Ollama para Aplicativos. Baixe em "
                    f"{URL_DOWNLOAD}, arraste o Ollama para Aplicativos e "
                    "clique em Tentar de novo.")
            log("Ollama copiado para Aplicativos. Abrindo o aplicativo...")
            _rodar(["open", "/Applications/Ollama.app"], on_log, _run)
        else:
            destino = os.path.join(pasta, "install.sh")
            log("Baixando o script oficial de instalação do Ollama para Linux...")
            baixar(URL_SCRIPT_LINUX, destino, on_progresso)
            log("Rodando o script oficial. Ele pode pedir sua senha de "
                "administrador (sudo) para instalar o serviço.")
            codigo = _rodar(["sh", destino], on_log, _run)
            if codigo != 0:
                raise ErroOllama(
                    "A instalação automática não concluiu, provavelmente por "
                    "causa da senha de administrador. Abra um terminal e rode:\n"
                    f"curl -fsSL {URL_SCRIPT_LINUX} | sh\n"
                    "Depois clique em Tentar de novo.")
    except ErroOllama:
        raise
    except Exception as e:
        raise ErroOllama(
            "Não consegui instalar o Ollama sozinho. Voce pode instalar na "
            f"mão em {URL_DOWNLOAD} e depois clicar em Tentar de novo.\n\n"
            f"Detalhe: {e}")
    log("Instalação do Ollama concluida.")
    return True


def iniciar_servico(executavel=None, on_log=None, sistema=None,
                    _popen=None, _detectar=None, espera_segundos=30,
                    _sleep=None):
    """Sobe o serviço do Ollama e espera ele responder."""
    log = on_log or (lambda texto: None)
    sistema = sistema or sistema_atual()
    exe = executavel or _executavel(sistema=sistema)
    if not exe and sistema != "macos":
        raise ErroOllama("Não achei o programa do Ollama para iniciar.")
    log("Iniciando o Ollama...")
    popen = _popen or subprocess.Popen
    try:
        if sistema == "macos" and os.path.exists("/Applications/Ollama.app"):
            popen(["open", "/Applications/Ollama.app"])
        else:
            kwargs = {"stdout": subprocess.DEVNULL,
                      "stderr": subprocess.DEVNULL}
            if sistema == "windows":
                kwargs["creationflags"] = getattr(
                    subprocess, "CREATE_NO_WINDOW", 0)
            else:
                kwargs["start_new_session"] = True
            popen([exe, "serve"], **kwargs)
    except Exception as e:
        raise ErroOllama(f"Não consegui iniciar o Ollama. Detalhe: {e}")

    detectar_fn = _detectar or (lambda: detectar(sistema=sistema))
    dormir = _sleep or time.sleep
    tentativas = max(1, int(espera_segundos))
    for _ in range(tentativas):
        estado = detectar_fn()["estado"]
        if estado in ("pronto", "sem_modelo"):
            log("Ollama rodando.")
            return estado
        dormir(1)
    raise ErroOllama(
        "O Ollama foi iniciado, mas não respondeu a tempo. Abra o Ollama "
        "na mão (ou rode ollama serve num terminal) e clique em Tentar de novo.")


def baixar_modelo(modelo=MODELO_PADRAO, on_progresso=None, on_log=None,
                  _open=None):
    """Baixa o modelo pelo próprio Ollama, mostrando o andamento.

    on_progresso(fração, texto) recebe fração de 0 a 1 (ou None quando o
    Ollama ainda não informou o tamanho) e um texto curto da etapa.
    """
    log = on_log or (lambda texto: None)
    log(f"Baixando o modelo {modelo} ({TAMANHO_MODELO}). "
        "Pode demorar um pouco.")
    corpo = json.dumps({"name": modelo, "stream": True}).encode("utf-8")
    pedido = urllib.request.Request(
        OLLAMA_URL + "/api/pull", data=corpo,
        headers={"Content-Type": "application/json"}, method="POST")
    abrir = _open or (lambda req: urllib.request.urlopen(req, timeout=3600))
    try:
        with abrir(pedido) as resp:
            for linha in resp:
                if isinstance(linha, bytes):
                    linha = linha.decode("utf-8", "replace")
                linha = linha.strip()
                if not linha:
                    continue
                try:
                    evento = json.loads(linha)
                except ValueError:
                    continue
                if evento.get("error"):
                    raise ErroOllama(
                        "O Ollama recusou baixar o modelo: "
                        f"{evento['error']}")
                status = evento.get("status", "")
                total = evento.get("total") or 0
                feito = evento.get("completed") or 0
                if on_progresso:
                    if total:
                        pct = feito * 100 // total
                        on_progresso(
                            feito / total,
                            f"Baixando {modelo}: {pct}% "
                            f"({feito / 1e9:.1f} de {total / 1e9:.1f} GB)")
                    elif status:
                        on_progresso(None, status)
    except ErroOllama:
        raise
    except Exception as e:
        raise ErroOllama(
            "Não consegui baixar o modelo. Confira sua internet e se o "
            f"Ollama continua rodando, ou baixe na mão com: "
            f"ollama pull {modelo}\n\nDetalhe: {e}")
    log(f"Modelo {modelo} baixado.")
    return True
