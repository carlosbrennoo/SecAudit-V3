# SecAudit AI v3

> Versões anteriores: [v2, com tela](https://github.com/carlosbrennoo/SecAudit-AI-V2-Telinha) e [v1, em terminal](https://github.com/carlosbrennoo/SecAudit-AI)

Ferramenta de auditoria de segurança AWS com interface gráfica. Você coloca suas chaves AWS, ele varre a conta inteira procurando problema de segurança e entrega um relatório explicado em português: o que está ruim, qual o risco e como corrigir.

A novidade da v3 é que o relatório não depende mais do Ollama. Na v2, sem Ollama instalado o relatório não saía. Agora o relatório base é gerado pelo próprio programa, com templates e uma base de conhecimento que eu escrevi para cada tipo de achado. Basta a aplicação.

Quem quiser uma descrição mais rica pode clicar em "Detalhar com IA" e escolher um provedor: Ollama Local (Mistral, sem chave, tudo no PC), ChatGPT, Claude, Gemini, Grok, Mangaba ou outro compatível. Nesse caso a chave é a sua, do seu provedor. É opcional, o programa funciona completo sem isso.

## O que mudou da v2 pra v3

**Relatório sem IA**
O relatório base sai na hora que a auditoria termina, offline e de graça. Resumo executivo, achados por severidade com explicação e risco, plano de ação em ordem de prioridade e o que está certo.

**IA virou opcional e com escolha de provedor**
Antes era Ollama ou nada. Agora tem botão "Detalhar com IA" com lista de provedores. Todos falam o mesmo formato de API, então por baixo é um cliente só mudando endereço, chave e modelo. O modelo é editável na tela, porque nome de modelo muda com o tempo.

**Chave de IA do seu jeito**
Por padrão a chave fica só na sessão e some quando fecha o programa. Se quiser, marca "lembrar neste computador" e ela fica salva no cofre de credenciais do sistema (Gerenciador de Credenciais no Windows, Keychain no Mac). Nunca em arquivo do projeto. Tem botão pra apagar quando quiser.

**Privacidade**
Credencial AWS continua só na memória durante a análise e é apagada em seguida. Relatório base não envia nada pra lugar nenhum. Se usar IA em nuvem, vai só o texto dos achados, com a sua chave, e o programa avisa antes e oferece anonimizar ID de conta, IP e ARN. Credencial AWS nunca vai pra IA.

## O que ele verifica

A auditoria roda em todas as regiões habilitadas da conta, 19 módulos, com severidade padronizada (`CRITICO`, `PERIGO`, `ALERTA`, `MEDIO`, `BAIXO`, `OK`) e referência a CIS AWS Benchmark e OWASP quando faz sentido.

**Buckets S3 (CIS 2.1)**
Public Access Block, bucket policy/ACL pública, criptografia, versionamento, log de acesso e política exigindo HTTPS.

**Permissões IAM e Roles (CIS 1)**
Conta root (MFA e access keys), política de senha, `AdministratorAccess` (gerenciada, inline com `Action:* Resource:*` ou herdada de grupo) e trust policies de roles que confiam em `*` ou em contas externas.

**Autenticação e Chaves (OWASP A07 / CIS 1)**
MFA, chaves com mais de 90 dias sem rotação, chaves nunca usadas, múltiplas chaves ativas e idade da senha de console.

**Security Groups (CIS 5)**
Portas abertas para a internet em IPv4 e IPv6, destacando SSH/RDP/bancos como crítico.

**Logs CloudTrail (OWASP A09 / CIS 3)**
Configuração do trail (multi-região e validação de log) e eventos suspeitos das últimas 24h, com filtro anti-ruído.

**EC2**
IMDSv2 obrigatório (anti-SSRF), IP público, volumes EBS sem criptografia e monitoramento.

**RDS (CIS 2.3)**: acesso público, criptografia, backup, deletion protection e snapshots públicos.

**Snapshots e AMIs**: snapshots EBS e AMIs expostos publicamente.

**Lambda**: runtime sem suporte, segredos em variáveis de ambiente e Function URL sem autenticação.

**KMS (CIS 3.8)**: rotação automática de chave.

**GuardDuty**: detecção de ameaças ativa.

**VPC Flow Logs (CIS 3.9)**: VPCs sem registro de tráfego.

**Segredos**: Secrets Manager sem rotação e parâmetros SSM sensíveis em texto puro.

**Mensageria**: tópicos SNS e filas SQS com política pública.

**Containers (ECR)**: repositórios sem scan de imagem ou com política pública.

**Balanceadores e CDN**: ELB/ALB com listener HTTP, CloudFront permitindo HTTP e certificados ACM expirando.

**Bancos**: Redshift público/sem criptografia e ElastiCache sem criptografia.

**Postura da Conta**: Security Hub, AWS Config, criptografia padrão de EBS e IAM Access Analyzer.

**Rede**: Elastic IPs alocados e não associados.

No fim ele calcula um score de risco ponderado e o relatório pode ser salvo em TXT ou HTML.

## Como rodar

### 1. Pré-requisitos

Python 3.8 ou superior e uma conta AWS (Free Tier funciona). Só isso. Ollama não é mais pré-requisito.

### 2. Instale as dependências

```bash
pip install -r requirements.txt
```

### 3. Abra o programa

```bash
python app.py
```

Cole sua Access Key e sua Secret Access Key da AWS na tela de login e clique em Iniciar Auditoria. As chaves ficam só na memória durante a análise, não são salvas em lugar nenhum. Quando terminar, o relatório já aparece na aba Relatório.

Não precisa criar arquivo de configuração nem `.env`.

### 4. Se quiser o relatório detalhado com IA (opcional)

Clique em "Detalhar com IA" e escolha:

- **Ollama Local**: não pede chave e nada sai do PC. Se o Ollama já estiver instalado, rodando e com o modelo `mistral` baixado, o relatório gera direto. Se faltar alguma coisa, o programa avisa e pergunta se você quer preparar agora: ele instala pelo caminho oficial do seu sistema mostrando o andamento, inicia o Ollama, baixa o modelo (cerca de 4,1 GB, uma vez só) e no fim o botão Gerar relatório fica disponível. Se preferir, dá pra instalar na mão em [ollama.com](https://ollama.com) e rodar `ollama pull mistral`.
- **ChatGPT, Claude, Gemini, Grok, Mangaba ou outro**: cole a sua chave de API do provedor. Onde pegar cada uma está no [MANUAL.md](MANUAL.md).

Se der qualquer erro (chave errada, sem saldo, sem internet), o relatório base continua na tela. Nada se perde.

O passo a passo completo, com solução de problemas, está no [MANUAL.md](MANUAL.md).

## Que permissões a chave AWS precisa?

Apenas leitura. O ideal é usar uma chave com a policy gerenciada `SecurityAudit` (ou `ReadOnlyAccess`). Se faltar alguma permissão específica, o módulo afetado é marcado como não auditável e o resto continua normalmente.

A ferramenta nunca altera nada na sua conta: só lê configurações para apontar os riscos.

## Como funciona por baixo

São seis arquivos:

**`audit.py`**: a auditoria em si. Roda as 19 verificações em paralelo com `ThreadPoolExecutor`, varre todas as regiões e monta achados, severidades e score. Não usa IA.

**`relatorio_base.py`**: o relatório sem IA. Tem uma base de conhecimento em português com um verbete pra cada tipo de achado (o que é, risco, como corrigir) e monta o texto por template.

**`ia_provedores.py`**: a parte opcional de IA. Como todos os provedores aceitam o formato compatível com OpenAI, é um cliente só:

```python
client = OpenAI(base_url=endereco_do_provedor, api_key=sua_chave)
```

Pro Ollama Local o endereço é `http://localhost:11434/v1` e o modelo padrão é o `mistral`.

**`ollama_local.py`**: o preparo do Ollama Local. Detecta se ele está instalado, rodando e com o modelo baixado; se você confirmar, instala pelo caminho oficial de cada sistema mostrando o andamento, inicia o serviço e baixa o modelo. Sem chave, tudo no PC.

**`config.py`**: cuida da chave de IA. Sessão por padrão, cofre do sistema se você pedir pra lembrar, variável de ambiente se já existir. Provedor e modelo ficam num `config.json` na sua pasta de usuário, fora do projeto. A chave não vai pra esse arquivo.

**`app.py`**: a interface em CustomTkinter. Tela de login, cards de progresso, abas de achados e relatório, botão de detalhar com IA e configurações.

## Tecnologias

Python, boto3 (SDK da AWS), CustomTkinter (interface), ThreadPoolExecutor (paralelismo), openai (cliente compatível com todos os provedores) e keyring (cofre de credenciais do sistema).

## Próximas melhorias

Exportar em PDF, histórico de auditorias pra comparar evolução, supressão de falso-positivo, códigos estáveis por achado no lugar de casamento por texto e empacotar como executável pra nem precisar de Python.

## Autor

Desenvolvido por Carlos como parte da jornada pra se tornar Security AI Engineer.

Use a vontade, fiote
