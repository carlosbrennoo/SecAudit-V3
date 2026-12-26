"""
SecAudit AI v3 - configurações e chave de IA.

Regras de privacidade:
- A chave de IA, por padrão, vive SO na sessão (memória) e some ao fechar.
- Salvar e opcional e fica no cofre de credenciais do sistema operacional
  (keyring: Gerenciador de Credenciais no Windows, Keychain no macOS,
  Secret Service no Linux). Nunca em arquivo dentro do projeto, nunca no
  código, nunca commitada.
- Provedor e modelo escolhidos ficam num config.json na pasta do usuário,
  fora do repositorio. A chave NAO vai para esse arquivo.
- Variavel de ambiente, se existir, tem prioridade (para quem já usa assim).
"""

import json
import os

SERVICO_KEYRING = "SecAudit"

# Chave guardada só nesta sessão (memória). Não vai para disco.
_chave_sessao = {}
_provedor_sessao = None
_modelo_sessao = None


def _pasta_config():
    if os.name == "nt":
        base = os.environ.get("APPDATA") or os.path.expanduser("~")
        return os.path.join(base, "SecAudit")
    return os.path.join(os.path.expanduser("~"), ".config", "secaudit")


def _arquivo_config():
    return os.path.join(_pasta_config(), "config.json")


def carregar_preferencias():
    """Le provedor/modelo salvos (sem chave). Retorna dict, possivelmente vazio."""
    global _provedor_sessao, _modelo_sessao
    prefs = {}
    try:
        with open(_arquivo_config(), encoding="utf-8") as f:
            prefs = json.load(f)
    except (OSError, ValueError):
        prefs = {}
    if _provedor_sessao:
        prefs["provedor"] = _provedor_sessao
    if _modelo_sessao:
        prefs["modelo"] = _modelo_sessao
    return prefs


def salvar_preferencias(provedor, modelo):
    """Salva provedor e modelo (nunca a chave) na pasta do usuário."""
    global _provedor_sessao, _modelo_sessao
    _provedor_sessao = provedor
    _modelo_sessao = modelo
    try:
        os.makedirs(_pasta_config(), exist_ok=True)
        with open(_arquivo_config(), "w", encoding="utf-8") as f:
            json.dump({"provedor": provedor, "modelo": modelo}, f, indent=2)
        if os.name != "nt":
            os.chmod(_arquivo_config(), 0o600)
        return True
    except OSError:
        return False


def definir_chave_sessao(provedor, chave):
    """Guarda a chave só na memória, para está sessão."""
    if chave:
        _chave_sessao[provedor] = chave
    else:
        _chave_sessao.pop(provedor, None)


def _keyring():
    try:
        import keyring
        return keyring
    except Exception:
        return None


def salvar_chave(provedor, chave):
    """Salva a chave no cofre do sistema operacional. Retorna True se conseguiu."""
    kr = _keyring()
    if kr is None:
        return False
    try:
        kr.set_password(SERVICO_KEYRING, provedor, chave)
        return True
    except Exception:
        return False


def apagar_chave_salva(provedor):
    """Apaga a chave do cofre do SO e da sessão."""
    _chave_sessao.pop(provedor, None)
    kr = _keyring()
    if kr is None:
        return False
    try:
        kr.delete_password(SERVICO_KEYRING, provedor)
        return True
    except Exception:
        return False


def obter_chave(provedor, variavel_ambiente=None):
    """Ordem de busca: sessão -> variável de ambiente -> cofre do SO."""
    if _chave_sessao.get(provedor):
        return _chave_sessao[provedor]
    if variavel_ambiente and os.environ.get(variavel_ambiente):
        return os.environ[variavel_ambiente]
    kr = _keyring()
    if kr is not None:
        try:
            return kr.get_password(SERVICO_KEYRING, provedor)
        except Exception:
            return None
    return None


def chave_salva_mascarada(provedor, variavel_ambiente=None):
    """Versao mascarada da chave conhecida (só os últimos 4), ou None."""
    chave = obter_chave(provedor, variavel_ambiente)
    if not chave:
        return None
    return "••••" + chave[-4:] if len(chave) > 4 else "••••"
