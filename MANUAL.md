# Manual do SecAudit AI v3

Passo a passo pra instalar, rodar a auditoria e, se quiser, usar o relatório detalhado com IA.

## 1. Instalação

Você precisa de Python 3.8 ou mais novo. Pra conferir se já tem:

```bash
python --version
```

Se não tiver, baixe em python.org e, no Windows, marque a opção "Add Python to PATH" durante a instalação.

Baixe o projeto (botão Code, Download ZIP, ou `git clone`), entre na pasta e instale as dependências:

```bash
pip install -r requirements.txt
```

Isso instala boto3, customtkinter, openai e keyring. Não precisa de Ollama pra usar o programa. Ele só entra se você quiser a IA local, que é opcional.

## 2. Preparando a chave da AWS

O SecAudit só lê a sua conta, nunca altera nada. Mesmo assim, o certo é usar uma chave só de leitura, não a do seu usuário principal.

1. Entre no console da AWS e abra o IAM.
2. Crie um usuário (ex.: `secaudit`) ou use um que já exista pra isso.
3. Anexe a policy gerenciada `SecurityAudit`. Se preferir, `ReadOnlyAccess` também funciona.
4. Em Security credentials, crie uma access key e guarde o par Access Key ID + Secret Access Key.

Se faltar alguma permissão, o módulo afetado aparece como não auditável no relatório e o resto roda normal.

## 3. Rodando a auditoria

```bash
python app.py
```

Cole as duas chaves na tela de login e clique em Iniciar Auditoria. Os cards vão acendendo conforme cada um dos 19 módulos termina. A varredura passa por todas as regiões habilitadas da conta, então pode levar alguns minutos em conta grande.

Quando termina:

- Aba **Achados**: a lista crua, agrupada por módulo, com a severidade de cada item.
- Aba **Relatório**: o relatório base completo, já explicado. Resumo executivo com o score, o que está ruim e por quê, plano de ação em ordem de prioridade com o passo a passo de correção, e o que está certo.
- Rodapé: score de risco, contagem por severidade, botões de copiar e salvar em TXT ou HTML.

As chaves da AWS ficam só na memória enquanto o programa roda e são apagadas quando a auditoria termina. Fechou o programa, sumiu. Na próxima vez é só colar de novo.

## 4. Relatório detalhado com IA (opcional)

O relatório base já é completo. O botão "Detalhar com IA" serve pra quem quer uma descrição mais rica, escrita por um modelo de linguagem a partir dos mesmos achados. Você escolhe o provedor e usa a sua própria chave. Se der erro, o relatório base continua na tela.

### Ollama Local (sem chave, tudo no PC)

É a opção pra quem não quer nada saindo do computador.

1. No SecAudit, clique em Detalhar com IA, deixe "Ollama Local" e modelo `mistral`, e clique em Gerar relatório.
2. Se o Ollama já estiver instalado, rodando e com o modelo baixado, o relatório gera direto.
3. Se faltar alguma coisa, o programa avisa o que é e pergunta se você quer preparar agora. Clicando em Sim, ele mostra o andamento de cada etapa: instala o Ollama pelo caminho oficial do seu sistema (instalador oficial no Windows, aplicativo oficial no Mac, script oficial no Linux, que pode pedir sua senha de administrador), inicia o Ollama e baixa o modelo `mistral`, que tem cerca de 4,1 GB e só baixa uma vez.
4. Quando terminar, aparece "Ollama instalado e modelo mistral pronto" e o botão Gerar relatório fica disponível. É só clicar nele.
5. Se clicar em Não, nada é instalado e o relatório base continua na aba Relatório.

Não pede chave porque não tem chave: o programa conversa com o Ollama rodando na sua máquina. Se a instalação automática não der certo no seu sistema, o programa mostra o passo a passo manual e o botão vira Tentar de novo pra você continuar depois de instalar na mão em [ollama.com](https://ollama.com), com `ollama pull mistral` pra baixar o modelo.

### ChatGPT (OpenAI)

1. Entre em platform.openai.com, faça login e abra API keys.
2. Crie uma chave nova e copie. Ela só aparece uma vez.
3. Precisa ter crédito na conta da API, que é separado da assinatura do ChatGPT.
4. No SecAudit, escolha "OpenAI (ChatGPT)", cole a chave e gere. Modelo padrão: `gpt-4o-mini`, que é barato e dá conta.

### Claude (Anthropic)

1. Entre em console.anthropic.com e abra API Keys.
2. Crie a chave e copie.
3. No SecAudit, escolha "Anthropic (Claude)" e cole a chave. Modelo padrão: `claude-sonnet-4-5`.

### Gemini (Google)

1. Entre em aistudio.google.com e clique em Get API key.
2. Crie a chave no projeto que ele sugerir.
3. No SecAudit, escolha "Google (Gemini)" e cole a chave. Modelo padrão: `gemini-2.5-flash`.

### Grok (xAI)

1. Entre em console.x.ai e abra API Keys.
2. Crie a chave e copie.
3. No SecAudit, escolha "xAI (Grok)" e cole a chave. Modelo padrão: `grok-4`.

### Mangaba (Brasil)

1. Entre em mangaba.ia.br e crie sua conta/chave no console do Mangaba Router.
2. No SecAudit, escolha "Mangaba (Brasil)" e cole a chave. Modelo padrão: `mangaba-auto`.

### Outro provedor

Se o provedor que você usa aceita o formato compatível com OpenAI, escolha "Outro (compatível com OpenAI)", informe o endereço base (base_url), o modelo e a sua chave.

### Sobre a chave de IA

Por padrão, a chave fica só na sessão: fechou o programa, ela some. Se marcar "Lembrar minha chave neste computador", ela é salva no cofre de credenciais do sistema operacional (Gerenciador de Credenciais no Windows, Keychain no Mac, Secret Service no Linux). Ela nunca é salva em arquivo dentro da pasta do projeto.

Na tela de configurações dá pra ver se já existe chave conhecida (mostra só os últimos 4 caracteres) e apagar a chave salva a qualquer momento.

Se você já usa variável de ambiente (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GEMINI_API_KEY`, `XAI_API_KEY`, `MANGABA_API_KEY`), o programa enxerga e usa ela.

O provedor e o modelo escolhidos ficam guardados num `config.json` na sua pasta de usuário (`%APPDATA%\SecAudit` no Windows, `~/.config/secaudit` no Linux/Mac). A chave não vai pra esse arquivo.

### O que sai do computador

Relatório base e Ollama Local: nada. Tudo local.

IA em nuvem: vai só o texto dos achados, enviado pro provedor que você escolheu, com a sua chave. Isso consome créditos da sua conta lá, geralmente centavos por relatório. Suas credenciais AWS nunca são enviadas, nem entram no texto.

Antes de gerar, a tela avisa isso. A opção de anonimizar já vem marcada: ela troca ID de conta, IP e ARN por marcadores antes do envio. Nome de bucket, usuário e recurso continua no texto, porque é isso que a IA usa pra explicar. Se não quiser nem isso saindo, usa o relatório base ou o Ollama Local.

Um aviso honesto: relatório de IA pode exagerar ou inventar detalhe. O relatório base é template, então é sempre o mesmo texto pra o mesmo achado. Confira antes de aplicar correção em produção.

## 5. Problemas comuns

**"audit.py não encontrado" ou erro de import**
Você abriu o `app.py` de fora da pasta do projeto ou faltou instalar dependência. Entre na pasta e rode `pip install -r requirements.txt` de novo.

**A auditoria termina mas vários módulos vêm como não auditáveis**
A chave da AWS não tem permissão de leitura naqueles serviços. Use a policy `SecurityAudit` no usuário da chave.

**Erro de credencial inválida da AWS**
Confira se colou Access Key e Secret sem espaço sobrando e se a chave está ativa no IAM. Chave de root funciona, mas não use: crie um usuário só de leitura.

**O Ollama não está instalado, não está rodando ou falta o modelo**
Clique em Detalhar com IA, deixe "Ollama Local" e clique em Gerar relatório. O programa detecta o que falta e pergunta se você quer preparar agora, mostrando o andamento da instalação e do download do modelo. Se preferir fazer na mão: instale em [ollama.com](https://ollama.com), rode `ollama pull mistral` e deixe o Ollama aberto. O relatório base continua valendo enquanto isso.

**Provedor recusou a chave**
Chave copiada errada, sem crédito na conta da API ou modelo que não existe mais com aquele nome. Confira a chave no console do provedor e, se o modelo mudou de nome, edite o campo Modelo na tela. Não precisa atualizar o programa pra isso.

**O relatório detalhado veio cortado**
Conta muito grande gera achado demais pro tamanho que o modelo aceita. Use o modo Resumido no seletor "Tipo de relatório" ou um modelo com janela maior.

**Quero apagar minha chave de IA salva**
Abra Configurações, escolha o provedor e clique em "Apagar chave salva". Se ela veio de variável de ambiente, apague a variável no seu sistema.

## 6. Resumo de privacidade

Credencial AWS: só na memória durante a auditoria, apagada em seguida, nunca salva, nunca enviada pra IA.

Chave de IA: só na sessão por padrão. Salvar no cofre do sistema é escolha sua, com botão pra apagar.

Relatório base e Ollama Local: 100% no seu computador.

IA em nuvem: só o texto dos achados, pro provedor que você escolheu, com a sua chave, com aviso antes e anonimização opcional.
