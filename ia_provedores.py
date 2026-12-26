"""
SecAudit AI v3 - camada 3: relatório detalhado COM IA (opcional).

Todos os provedores abaixo falam o formato Chat Completions compatível com
OpenAI, entao um unico cliente atende todos: muda só o endereço (base_url),
a chave é o nome do modelo. O modelo e editavel na tela, porque nome de
modelo muda com o tempo.

Privacidade:
- Ollama Local roda no próprio PC, não pede chave e nada sai da máquina.
- Provedor em nuvem recebe SO o texto dos achados, com a chave do próprio
  usuário. As credenciais AWS nunca entram no prompt.
- A interface pede confirmacao antes de enviar e oferece anonimizar.
"""

import re

PROVEDORES = {
    "ollama": {
        "nome": "Ollama Local (sem chave, tudo no PC)",
        "base_url": "http://localhost:11434/v1",
        "modelo_padrao": "mistral",
        "env": None,
        "precisa_chave": False,
        "onde_pegar_chave": "Não precisa de chave. Se o Ollama ainda não estiver instalado ou rodando, o programa avisa e pergunta se você quer preparar agora.",
    },
    "openai": {
        "nome": "OpenAI (ChatGPT)",
        "base_url": None,
        "modelo_padrao": "gpt-4o-mini",
        "env": "OPENAI_API_KEY",
        "precisa_chave": True,
        "onde_pegar_chave": "platform.openai.com -> API keys",
    },
    "anthropic": {
        "nome": "Anthropic (Claude)",
        "base_url": "https://api.anthropic.com/v1/",
        "modelo_padrao": "claude-sonnet-4-5",
        "env": "ANTHROPIC_API_KEY",
        "precisa_chave": True,
        "onde_pegar_chave": "console.anthropic.com -> API Keys",
    },
    "gemini": {
        "nome": "Google (Gemini)",
        "base_url": "https://generativelanguage.googleapis.com/v1beta/openai/",
        "modelo_padrao": "gemini-2.5-flash",
        "env": "GEMINI_API_KEY",
        "precisa_chave": True,
        "onde_pegar_chave": "aistudio.google.com -> Get API key",
    },
    "xai": {
        "nome": "xAI (Grok)",
        "base_url": "https://api.x.ai/v1",
        "modelo_padrao": "grok-4",
        "env": "XAI_API_KEY",
        "precisa_chave": True,
        "onde_pegar_chave": "console.x.ai -> API Keys",
    },
    "mangaba": {
        "nome": "Mangaba (Brasil)",
        "base_url": "https://router.mangaba.ia.br/v1",
        "modelo_padrao": "mangaba-auto",
        "env": "MANGABA_API_KEY",
        "precisa_chave": True,
        "onde_pegar_chave": "mangaba.ia.br (console do Mangaba Router)",
    },
    "custom": {
        "nome": "Outro (compatível com OpenAI)",
        "base_url": "",
        "modelo_padrao": "",
        "env": None,
        "precisa_chave": True,
        "onde_pegar_chave": "No provedor que você escolher; informe a base_url nas configurações.",
    },
}


class ErroIA(Exception):
    """Erro amigável para mostrar na tela (o relatório base continua valendo)."""


def anonimizar(texto):
    """Mascara identificadores óbvios antes de enviar para IA em nuvem.

    Troca IDs de conta AWS (12 digitos), IPs e ARNs por marcadores.
    Nomes de recursos continuam no texto; a tela de confirmacao avisa isso.
    """
    texto = re.sub(r"arn:aws:[^\s'\"]+", "[arn]", texto)
    texto = re.sub(r"\b\d{12}\b", "[conta]", texto)
    texto = re.sub(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", "[ip]", texto)
    return texto


def _instrucao(dados_finais, modo):
    if modo == "resumido":
        return (
            "Você é um analista de segurança cloud brasileiro com 10 anos de experiência. "
            "Escreva APENAS em português do Brasil, com linguagem clara e profissional. "
            "Você recebeu resultados de uma auditoria AWS. "
            "Escreva um resumo executivo CURTO (máximo 300 palavras) com:\n"
            "1. Total de problemas por severidade\n"
            "2. Os 3 riscos mais críticos\n"
            "3. Ação imediata mais urgente\n\n"
            f"{dados_finais}"
        )
    return (
        "Você é um analista de segurança cloud brasileiro com 10 anos de experiência. "
        "Escreva APENAS em português do Brasil, com linguagem clara e profissional. "
        "Você recebeu os resultados de uma auditoria de segurança AWS organizados por seção. "
        "Escreva um relatório completo com as seguintes partes:\n"
        "1. Resumo executivo (visão geral dos problemas)\n"
        "2. Detalhamento por seção: explique cada problema encontrado e o risco associado\n"
        "3. Ações corretivas recomendadas: objetivas e ordenadas por prioridade\n"
        "Quando fizer sentido, relacione os achados aos controles do CIS AWS Benchmark e do OWASP.\n"
        "Não omita nenhum item. Use os prefixos [CRITICO], [PERIGO], [ALERTA], [MEDIO], [BAIXO] e [OK] "
        "para referenciar cada item.\n\n"
        f"{dados_finais}"
    )


def gerar_relatorio_detalhado(provedor, chave, modelo, dados_finais,
                              modo="detalhado", base_url=None):
    """Gera o relatório detalhado no provedor escolhido.

    Levanta ErroIA com mensagem amigável se algo falhar; quem chama mantem
    o relatório base na tela.
    """
    info = PROVEDORES.get(provedor)
    if info is None:
        raise ErroIA(f"Provedor desconhecido: {provedor}")

    modelo = (modelo or info["modelo_padrao"] or "").strip()
    if not modelo:
        raise ErroIA("Informe o nome do modelo nas configurações.")
    url = base_url if base_url is not None else info["base_url"]
    if provedor == "custom" and not url:
        raise ErroIA("Informe a base_url do provedor personalizado nas configurações.")
    if info["precisa_chave"] and not chave:
        raise ErroIA(
            f"Falta a chave de API do {info['nome']}. "
            f"Onde pegar: {info['onde_pegar_chave']}"
        )

    try:
        from openai import OpenAI
    except ImportError:
        raise ErroIA("Biblioteca 'openai' não instalada. Rode: pip install -r requirements.txt")

    try:
        client = OpenAI(base_url=url, api_key=chave or "ollama")
        response = client.chat.completions.create(
            model=modelo,
            messages=[{"role": "user", "content": _instrucao(dados_finais, modo)}],
            max_tokens=4096,
        )
        texto = response.choices[0].message.content
    except Exception as e:
        detalhe = str(e)
        if provedor == "ollama":
            raise ErroIA(
                "Não consegui falar com o Ollama local. Clique em Detalhar "
                "com IA e em Gerar relatório de novo que o programa confere "
                "a instalação e pergunta se você quer preparar o Ollama e "
                f"o modelo {modelo}.\n\nDetalhe: {detalhe}"
            )
        raise ErroIA(
            f"O provedor {info['nome']} recusou ou não respondeu. Confira a "
            f"chave, o modelo ({modelo}) e se há saldo/créditos na sua conta lá. "
            f"O relatório base continua valendo.\n\nDetalhe: {detalhe}"
        )

    if not texto:
        raise ErroIA("O provedor respondeu vazio. Tente de novo ou use o relatório base.")

    return (
        texto
        + "\n\n---\nGerado por IA a partir dos achados da auditoria. "
          "Confira antes de aplicar correções em produção."
    )
