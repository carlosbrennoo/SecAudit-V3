"""
SecAudit AI v3 - camada 2: relatório SEM IA.

Monta o relatório completo em português a partir dos achados da auditoria,
usando templates e uma base de conhecimento local (o que é / qual o risco /
como corrigir). Funciona 100% offline, sem instalar nada alem da aplicação
e sem enviar dado algum para fora do computador.

O casamento achado -> verbete e feito por padrão de texto (regex) sobre as
strings que audit.py já produz. Achado sem verbete nunca some: entra com o
texto original e uma orientacao generica.
"""

import re
from datetime import datetime

SEVERIDADES = ["CRITICO", "PERIGO", "ALERTA", "MEDIO", "BAIXO"]
ROTULOS = {
    "CRITICO": "Crítico",
    "PERIGO": "Perigo",
    "ALERTA": "Alerta",
    "MEDIO": "Médio",
    "BAIXO": "Baixo",
}

# ---------------------------------------------------------------------------
# Base de conhecimento: um verbete por tipo de achado.
# "padrão" e uma regex aplicada ao texto do achado (sem a tag de severidade).
# A ordem importa: o primeiro padrão que casar vence, entao os mais
# especificos vem antes dos genericos.
# ---------------------------------------------------------------------------

BASE_CONHECIMENTO = [
    {
        "código": "ROOT_SEM_MFA",
        "padrão": r"ROOT sem MFA",
        "titulo": "Conta root sem MFA",
        "o_que_e": "O usuário root (o dono da conta, com poder total) não tem "
                   "autenticação multifator ativada.",
        "risco": "Se a senha do root vazar, o invasor assume a conta inteira: "
                 "pode apagar tudo, minerar criptomoedas e gerar uma fatura enorme.",
        "como_corrigir": [
            "Console AWS -> IAM -> Security credentials (do root) -> Assign MFA device.",
            "Use um app autenticador (Google Authenticator, Authy) ou chave fisica.",
            "Guarde os códigos de recuperacao em local seguro, fora do computador.",
        ],
        "referencia": "CIS AWS Benchmark 1.5",
    },
    {
        "código": "ROOT_ACCESS_KEYS",
        "padrão": r"ROOT possui access keys",
        "titulo": "Conta root com access keys ativas",
        "o_que_e": "Existem chaves de acesso (Access Key + Secret) ativas para o usuário root.",
        "risco": "Chave de root vazada é o pior cenario possível: acesso total e "
                 "irrestrito a conta, sem nenhuma barreira.",
        "como_corrigir": [
            "Console AWS -> IAM -> Security credentials (do root) -> Access keys -> Delete.",
            "Crie usuários IAM individuais (ou use IAM Identity Center) para o dia a dia.",
            "O root deve ser usado raramente, só para tarefas que exigem ele.",
        ],
        "referencia": "CIS AWS Benchmark 1.4",
    },
    {
        "código": "S3_PUBLIC_ACCESS_BLOCK",
        "padrão": r"sem Public Access Block completo",
        "titulo": "Bucket S3 sem Public Access Block completo",
        "o_que_e": "O bloqueio de acesso público do bucket está desligado ou incompleto.",
        "risco": "O bucket pode ficar acessível a qualquer pessoa na internet, "
                 "expondo arquivos e dados (vazamento clássico de S3).",
        "como_corrigir": [
            "Console AWS -> S3 -> bucket -> Permissions -> Block public access -> Edit.",
            "Marque as 4 opções e salve.",
            "Se algo precisar ser público, sirva via CloudFront, não pelo bucket.",
        ],
        "referencia": "CIS AWS Benchmark 2.1.4",
    },
    {
        "código": "S3_POLICY_PUBLICA",
        "padrão": r"bucket policy PÚBLICA",
        "titulo": "Bucket S3 com policy pública",
        "o_que_e": "A política do bucket concede acesso a qualquer pessoa (Principal: *).",
        "risco": "Qualquer pessoa na internet pode ler (e as vezes escrever) os "
                 "objetos do bucket, sem precisar de conta AWS.",
        "como_corrigir": [
            "Console AWS -> S3 -> bucket -> Permissions -> Bucket policy.",
            "Remova statements com Principal \"*\" ou restrinja por conta/condicao.",
            "Ative o Public Access Block para impedir que isso volte.",
        ],
        "referencia": "CIS AWS Benchmark 2.1.5",
    },
    {
        "código": "S3_ACL_PUBLICA",
        "padrão": r"ACL pública",
        "titulo": "Bucket S3 com ACL pública",
        "o_que_e": "A ACL (lista de controle de acesso) do bucket concede permissão pública.",
        "risco": "Objetos podem ser lidos por qualquer pessoa na internet.",
        "como_corrigir": [
            "Console AWS -> S3 -> bucket -> Permissions -> Object Ownership -> Bucket owner enforced.",
            "Isso desativa ACLs e deixa o controle só pelas policies.",
            "Ative também o Public Access Block.",
        ],
        "referencia": "CIS AWS Benchmark 2.1.5",
    },
    {
        "código": "S3_SEM_CRIPTOGRAFIA",
        "padrão": r"sem criptografia ativada$",
        "titulo": "Bucket S3 sem criptografia padrão",
        "o_que_e": "O bucket não criptografa os objetos automaticamente ao gravar.",
        "risco": "Se alguem acessar o armazenamento por baixo, os dados estao legíveis.",
        "como_corrigir": [
            "Console AWS -> S3 -> bucket -> Properties -> Default encryption -> Edit.",
            "Ative SSE-S3 (gratis) ou SSE-KMS (controle maior, pode custar).",
        ],
        "referencia": "CIS AWS Benchmark 2.1.1",
    },
    {
        "código": "S3_SEM_HTTPS",
        "padrão": r"sem política exigindo HTTPS",
        "titulo": "Bucket S3 aceita HTTP (sem exigir HTTPS)",
        "o_que_e": "Não ha política exigindo conexão segura (aws:SecureTransport).",
        "risco": "Dados podem trafegar sem criptografia e ser interceptados no caminho.",
        "como_corrigir": [
            "Adicione na bucket policy um Deny quando aws:SecureTransport for false.",
            "Teste as aplicações que acessam o bucket depois da mudanca.",
        ],
        "referencia": "CIS AWS Benchmark 2.1.2",
    },
    {
        "código": "IAM_ADMIN",
        "padrão": r"AdministratorAccess|admin disfar.ado",
        "titulo": "Usuário/role com poder de administrador",
        "o_que_e": "A identidade tem AdministratorAccess (gerenciada, inline com "
                   "Action:* Resource:* ou herdada de grupo).",
        "risco": "Se essa credencial vazar, o invasor pode fazer qualquer coisa na conta.",
        "como_corrigir": [
            "Console AWS -> IAM -> Users/Roles -> Permissions: remova AdministratorAccess.",
            "Conceda só as permissões que a pessoa/serviço realmente usa (menor privilegio).",
            "Use o IAM Access Analyzer para gerar policy a partir do uso real.",
        ],
        "referencia": "CIS AWS Benchmark 1.16 / OWASP A01",
    },
    {
        "código": "IAM_SEM_MFA",
        "padrão": r"sem MFA ativado",
        "titulo": "Usuário IAM sem MFA",
        "o_que_e": "O usuário de console não tem autenticação multifator.",
        "risco": "Senha vazada ou reutilizada vira acesso direto a conta.",
        "como_corrigir": [
            "Console AWS -> IAM -> Users -> usuário -> Security credentials -> Assign MFA device.",
            "Considere uma policy que obrigue MFA para todos os usuários.",
        ],
        "referencia": "CIS AWS Benchmark 1.10",
    },
    {
        "código": "ROLE_PRINCIPAL_PUBLICO",
        "padrão": r"pode ser assumida por QUALQUER UM|pode ser assumida por qualquer um",
        "titulo": "Role que qualquer um pode assumir",
        "o_que_e": "A trust policy da role aceita Principal \"*\" (sem Condition, ou com Condition fraca).",
        "risco": "Qualquer conta AWS do mundo pode assumir essa role e usar as permissões dela.",
        "como_corrigir": [
            "Console AWS -> IAM -> Roles -> role -> Trust relationships -> Edit.",
            "Restrinja o Principal a sua conta/serviço e adicione Condition (ExternalId, aws:PrincipalOrgID).",
        ],
        "referencia": "CIS AWS Benchmark 1.16",
    },
    {
        "código": "ROLE_CONTA_EXTERNA",
        "padrão": r"confia em conta externa",
        "titulo": "Role confia em conta externa",
        "o_que_e": "A role pode ser assumida por uma conta AWS de fora da sua.",
        "risco": "Se aquela conta for comprometida (ou não for mais parceira), "
                 "o acesso a sua conta continua aberto.",
        "como_corrigir": [
            "Confirme se a conta externa e conhecida e ainda precisa do acesso.",
            "Exija ExternalId na trust policy e revise as permissões da role.",
        ],
        "referencia": "CIS AWS Benchmark 1.16",
    },
    {
        "código": "SENHA_SEM_POLITICA",
        "padrão": r"sem política de senha definida",
        "titulo": "Conta sem política de senha",
        "o_que_e": "Não ha regras minimas para senhas de console dos usuários IAM.",
        "risco": "Senhas fracas e reutilizadas facilitam invasão por força bruta/credential stuffing.",
        "como_corrigir": [
            "Console AWS -> IAM -> Account settings -> Password policy -> Edit.",
            "Minimo de 14 caracteres, maiusculas, minusculas, números e simbolos.",
        ],
        "referencia": "CIS AWS Benchmark 1.8",
    },
    {
        "código": "SENHA_FRACA",
        "padrão": r"Pol.tica de senha fraca",
        "titulo": "Política de senha fraca",
        "o_que_e": "O tamanho mínimo exigido para senhas está abaixo do recomendado (14).",
        "risco": "Senhas curtas sao quebradas com muito mais facilidade.",
        "como_corrigir": [
            "Console AWS -> IAM -> Account settings -> Password policy: mínimo de 14 caracteres.",
            "Ative expiração e bloqueio de reutilizacao se fizer sentido para o time.",
        ],
        "referencia": "CIS AWS Benchmark 1.8",
    },
    {
        "código": "SENHA_SEM_EXPIRACAO",
        "padrão": r"Senhas sem expira",
        "titulo": "Senhas sem expiração configurada",
        "o_que_e": "As senhas de console nunca expiram.",
        "risco": "Uma senha vazada continua valida para sempre ate alguem perceber.",
        "como_corrigir": [
            "Defina expiração na política de senha (ex.: 90 dias) ou migre para SSO com MFA.",
        ],
        "referencia": "CIS AWS Benchmark 1.9",
    },
    {
        "código": "CHAVE_VELHA",
        "padrão": r"chave ativa com \d+ dias sem rota",
        "titulo": "Chave de acesso antiga sem rotação",
        "o_que_e": "A access key está ativa ha muito tempo sem ser trocada.",
        "risco": "Quanto mais velha a chave, maior a chance de ela ter vazado em algum "
                 "lugar (repo, backup, e-mail) sem você saber.",
        "como_corrigir": [
            "Crie uma chave nova, atualize onde ela e usada, desative a antiga e depois exclua.",
            "Ideal: trocar a cada 90 dias no máximo; prefira roles temporárias a chaves fixas.",
        ],
        "referencia": "CIS AWS Benchmark 1.14",
    },
    {
        "código": "CHAVE_NUNCA_USADA",
        "padrão": r"chave ativa NUNCA utilizada",
        "titulo": "Chave de acesso nunca utilizada",
        "o_que_e": "A chave existe, está ativa, mas nunca foi usada.",
        "risco": "E uma porta aberta sem dono: se vazar, ninguem percebe o uso estranho.",
        "como_corrigir": [
            "Console AWS -> IAM -> Users -> usuário -> Security credentials: desative e exclua a chave.",
        ],
        "referencia": "CIS AWS Benchmark 1.12",
    },
    {
        "código": "CHAVES_MULTIPLAS",
        "padrão": r"chaves ativas simult",
        "titulo": "Multiplas chaves ativas ao mesmo tempo",
        "o_que_e": "O usuário tem mais de uma access key ativa.",
        "risco": "Dobra a superficie de vazamento e dificulta saber qual chave está onde.",
        "como_corrigir": [
            "Mantenha uma chave por usuário; na rotação, apague a antiga assim que a nova entrar.",
        ],
        "referencia": "CIS AWS Benchmark 1.13",
    },
    {
        "código": "SG_TODO_TRAFEGO",
        "padrão": r"libera TODO o tr.fego",
        "titulo": "Security Group libera todo o tráfego para a internet",
        "o_que_e": "Todas as portas e protocolos estao abertos para 0.0.0.0/0 (e/ou ::/0).",
        "risco": "O recurso fica exposto a varreduras e ataques automatizados em qualquer serviço.",
        "como_corrigir": [
            "Console AWS -> EC2 -> Security Groups -> grupo -> Inbound rules: apague a regra ampla.",
            "Libere só as portas necessárias, para as origens necessárias.",
        ],
        "referencia": "CIS AWS Benchmark 5.2",
    },
    {
        "código": "SG_PORTA_CRITICA",
        "padrão": r"exp.e .*\(porta .*\) para a internet",
        "titulo": "Porta sensível aberta para a internet",
        "o_que_e": "Porta de administração ou banco de dados (SSH, RDP, MySQL etc.) "
                   "acessível de qualquer IP.",
        "risco": "Bots tentam login nessas portas o tempo todo; uma senha fraca vira invasão.",
        "como_corrigir": [
            "Restrinja a origem ao seu IP (/32) ou a uma VPN/bastion.",
            "Para banco de dados, nunca exponha direto: use rede privada + aplicação no meio.",
        ],
        "referencia": "CIS AWS Benchmark 5.2 / 5.3",
    },
    {
        "código": "SG_PORTA_ABERTA",
        "padrão": r"com porta .* aberta para a internet",
        "titulo": "Porta aberta para a internet",
        "o_que_e": "Uma porta está acessível de qualquer IP da internet.",
        "risco": "Se o serviço nessa porta tiver falha ou senha fraca, vira porta de entrada.",
        "como_corrigir": [
            "Confirme se a porta precisa ser pública; se não, restrinja a origem.",
            "Mantenha o serviço atualizado e com autenticação forte.",
        ],
        "referencia": "CIS AWS Benchmark 5.2",
    },
    {
        "código": "CLOUDTRAIL_AUSENTE",
        "padrão": r"Nenhum trail do CloudTrail",
        "titulo": "CloudTrail não configurado",
        "o_que_e": "Não ha registro das chamadas de API feitas na conta.",
        "risco": "Sem log, você não sabe quem fez o que, nem consegue investigar um incidente.",
        "como_corrigir": [
            "Console AWS -> CloudTrail -> Create trail: multi-região, com log file validation.",
            "Guarde os logs num bucket S3 separado, com acesso restrito.",
        ],
        "referencia": "CIS AWS Benchmark 3.1 / OWASP A09",
    },
    {
        "código": "CLOUDTRAIL_NAO_MULTI",
        "padrão": r"Nenhum trail multi-regi",
        "titulo": "CloudTrail não cobre todas as regiões",
        "o_que_e": "O trail registra eventos de uma região só.",
        "risco": "Atividade (inclusive de invasor) em outras regiões fica invisivel.",
        "como_corrigir": [
            "Edite o trail e ative 'Apply trail to all Regions'.",
        ],
        "referencia": "CIS AWS Benchmark 3.1",
    },
    {
        "código": "CLOUDTRAIL_SEM_VALIDACAO",
        "padrão": r"integridade de log desativada",
        "titulo": "Validacao de integridade do CloudTrail desativada",
        "o_que_e": "Os arquivos de log não tem assinatura para detectar adulteracao.",
        "risco": "Um invasor pode apagar/alterar logs para esconder o rastro.",
        "como_corrigir": [
            "CloudTrail -> trail -> Edit: ative 'Log file validation'.",
        ],
        "referencia": "CIS AWS Benchmark 3.2",
    },
    {
        "código": "EVENTO_SUSPEITO",
        "padrão": r"hor.rio suspeito|executado pelo usu.rio root|pelo root|Evento sens.vel|Tentativa de login falhada|Acesso de IP público",
        "titulo": "Evento suspeito recente no CloudTrail",
        "o_que_e": "Nas últimas 24h houve atividade incomum: uso do root, horário estranho, "
                   "evento sensível ou falhas de login.",
        "risco": "Pode ser só você trabalhando fora de hora - ou pode ser alguem testando acesso.",
        "como_corrigir": [
            "Console AWS -> CloudTrail -> Event history: confira quem, de onde é o que foi feito.",
            "Se não reconhecer, troque senhas/chaves e ative MFA imediatamente.",
        ],
        "referencia": "OWASP A09",
    },
    {
        "código": "EC2_IMDS",
        "padrão": r"sem IMDSv2 obrigat.rio",
        "titulo": "EC2 sem IMDSv2 obrigatório",
        "o_que_e": "A instancia aceita o serviço de metadados antigo (IMDSv1).",
        "risco": "Falha de SSRF na aplicação pode roubar as credenciais da instancia "
                 "(foi assim em vazamentos famosos).",
        "como_corrigir": [
            "EC2 -> instancia -> Actions -> Instance settings -> Modify instance metadata options.",
            "Defina IMDSv2 como Required (HttpTokens = required).",
        ],
        "referencia": "CIS AWS Benchmark 5.6",
    },
    {
        "código": "EC2_IP_PUBLICO",
        "padrão": r"com IP público",
        "titulo": "EC2 com IP público",
        "o_que_e": "A instancia está acessível diretamente pela internet.",
        "risco": "Qualquer serviço aberto nela vira alvo de varredura e ataque.",
        "como_corrigir": [
            "Se não precisa ser pública, mova para subnet privada e exponha via load balancer.",
            "Se precisa, feche o Security Group ao mínimo necessário.",
        ],
        "referencia": "CIS AWS Benchmark 5.2",
    },
    {
        "código": "EBS_SEM_CRIPTOGRAFIA",
        "padrão": r"Volume EBS .* sem criptografia",
        "titulo": "Volume EBS sem criptografia",
        "o_que_e": "O disco da instancia não está criptografado em repouso.",
        "risco": "Snapshot ou copia do volume expoe os dados legíveis.",
        "como_corrigir": [
            "Ative 'EBS encryption by default' na região (EC2 -> Settings).",
            "Para o volume atual: snapshot -> copia criptografada -> novo volume.",
        ],
        "referencia": "CIS AWS Benchmark 2.2.1",
    },
    {
        "código": "EC2_SEM_MONITORAMENTO",
        "padrão": r"monitoramento detalhado desativado",
        "titulo": "EC2 sem monitoramento detalhado",
        "o_que_e": "As metricas da instancia sao coletadas só a cada 5 minutos.",
        "risco": "Demora mais para perceber comportamento anormal (ex.: mineracao).",
        "como_corrigir": [
            "EC2 -> instancia -> Actions -> Monitor and troubleshoot -> Manage detailed monitoring.",
        ],
        "referencia": "Boa prática operacional",
    },
    {
        "código": "RDS_PUBLICO",
        "padrão": r"Banco RDS .* acess.vel publicamente",
        "titulo": "Banco RDS acessível publicamente",
        "o_que_e": "O banco de dados aceita conexão vinda da internet.",
        "risco": "Banco exposto e alvo constante de força bruta e exploracao de falhas.",
        "como_corrigir": [
            "RDS -> banco -> Modify -> Public access: No.",
            "Acesse via aplicação/VPN/bastion, nunca direto da internet.",
        ],
        "referencia": "CIS AWS Benchmark 2.3.3",
    },
    {
        "código": "RDS_SEM_CRIPTOGRAFIA",
        "padrão": r"Banco RDS .* sem criptografia",
        "titulo": "Banco RDS sem criptografia em repouso",
        "o_que_e": "Os dados do banco não estao criptografados no disco.",
        "risco": "Snapshot vazado ou acesso ao armazenamento expoe a base inteira.",
        "como_corrigir": [
            "Criptografia só ativa na criação: snapshot -> Restore com criptografia -> migre a aplicação.",
        ],
        "referencia": "CIS AWS Benchmark 2.3.1",
    },
    {
        "código": "RDS_SEM_BACKUP",
        "padrão": r"Banco RDS .* sem backup autom",
        "titulo": "Banco RDS sem backup automático",
        "o_que_e": "Não ha backup automático configurado para o banco.",
        "risco": "Erro, exclusão ou ransomware = perda definitiva dos dados.",
        "como_corrigir": [
            "RDS -> banco -> Modify -> Backup retention period: pelo menos 7 dias.",
        ],
        "referencia": "Boa prática de resiliencia",
    },
    {
        "código": "RDS_SEM_PROTECAO_DELECAO",
        "padrão": r"sem prote..o contra dele",
        "titulo": "Banco RDS sem proteção contra deleção",
        "o_que_e": "O banco pode ser excluido com um clique (ou uma chamada de API).",
        "risco": "Exclusao acidental ou maliciosa apaga a base de produção.",
        "como_corrigir": [
            "RDS -> banco -> Modify -> Deletion protection: Enable.",
        ],
        "referencia": "Boa prática operacional",
    },
    {
        "código": "SNAPSHOT_PUBLICO",
        "padrão": r"Snapshot (RDS|EBS) .* est. PÚBLICO|AMI .* est. PÚBLICA",
        "titulo": "Snapshot/AMI público",
        "o_que_e": "Uma copia de disco/banco/imagem está compartilhada com todo mundo.",
        "risco": "Qualquer pessoa pode copiar e ler os dados que estavam no disco.",
        "como_corrigir": [
            "EC2/RDS -> Snapshots -> Modify permissions: remova o acesso público.",
            "Se já ficou público por um tempo, trate os dados como vazados (troque segredos).",
        ],
        "referencia": "CIS AWS Benchmark 2.2.1",
    },
    {
        "código": "LAMBDA_RUNTIME_EOL",
        "padrão": r"runtime sem suporte",
        "titulo": "Lambda com runtime sem suporte",
        "o_que_e": "A função usa uma versão de linguagem que não recebe mais correções de segurança.",
        "risco": "Falhas conhecidas não serao corrigidas; a AWS pode bloquear updates da função.",
        "como_corrigir": [
            "Lambda -> função -> Runtime settings: atualize para a versão suportada mais recente.",
            "Teste a função depois da troca.",
        ],
        "referencia": "Boa prática de manutencao",
    },
    {
        "código": "LAMBDA_URL_PUBLICA",
        "padrão": r"Function URL pública SEM autentica",
        "titulo": "Lambda com URL pública sem autenticação",
        "o_que_e": "Qualquer pessoa na internet pode chamar a função pela URL dela.",
        "risco": "Abuso, custo inesperado e acesso a dados que a função alcanca.",
        "como_corrigir": [
            "Lambda -> função -> Configuration -> Function URL: Auth type = AWS_IAM.",
            "Ou coloque API Gateway na frente com autenticação.",
        ],
        "referencia": "OWASP A01",
    },
    {
        "código": "LAMBDA_SEGREDOS_ENV",
        "padrão": r"segredos em env vars",
        "titulo": "Possiveis segredos em variáveis de ambiente do Lambda",
        "o_que_e": "Variaveis de ambiente da função parecem guardar senha/chave/token em texto puro.",
        "risco": "Quem tiver leitura da configuração da função le o segredo.",
        "como_corrigir": [
            "Mova segredos para o AWS Secrets Manager ou SSM Parameter Store (SecureString).",
            "A função le o segredo em tempo de execucao usando a role dela.",
        ],
        "referencia": "OWASP A02",
    },
    {
        "código": "KMS_SEM_ROTACAO",
        "padrão": r"Chave KMS .* sem rota",
        "titulo": "Chave KMS sem rotação automática",
        "o_que_e": "A chave de criptografia do cliente nunca é trocada automaticamente.",
        "risco": "Se o material da chave vazar, tudo que ela protege fica exposto para sempre.",
        "como_corrigir": [
            "KMS -> Customer managed keys -> chave -> Key rotation: Enable.",
        ],
        "referencia": "CIS AWS Benchmark 3.8",
    },
    {
        "código": "GUARDDUTY_OFF",
        "padrão": r"GuardDuty desativado",
        "titulo": "GuardDuty desativado",
        "o_que_e": "A deteccao de ameacas da AWS não está ativa na região.",
        "risco": "Comportamento malicioso (mineracao, exfiltracao, credencial vazada) "
                 "passa despercebido.",
        "como_corrigir": [
            "Console AWS -> GuardDuty -> Enable (em todas as regiões que você usa).",
        ],
        "referencia": "CIS AWS Benchmark 3.10",
    },
    {
        "código": "FLOW_LOGS_OFF",
        "padrão": r"sem Flow Logs",
        "titulo": "VPC sem Flow Logs",
        "o_que_e": "O tráfego de rede da VPC não e registrado.",
        "risco": "Sem registro, investigar vazamento ou invasão vira chute.",
        "como_corrigir": [
            "VPC -> sua VPC -> Flow logs -> Create flow log (para CloudWatch Logs ou S3).",
        ],
        "referencia": "CIS AWS Benchmark 3.9",
    },
    {
        "código": "SECRET_SEM_ROTACAO",
        "padrão": r"Secret .* sem rota",
        "titulo": "Segredo sem rotação automática",
        "o_que_e": "O segredo no Secrets Manager nunca e trocado sozinho.",
        "risco": "Segredo velho tem mais chance de já ter vazado em algum lugar.",
        "como_corrigir": [
            "Secrets Manager -> segredo -> Rotation: configure a rotação automática.",
        ],
        "referencia": "OWASP A02",
    },
    {
        "código": "SSM_TEXTO_PURO",
        "padrão": r"guarda dado sens.vel em texto puro",
        "titulo": "Parametro SSM sensível em texto puro",
        "o_que_e": "Um parametro que parece segredo está guardado sem criptografia (String comum).",
        "risco": "Qualquer identidade com leitura no SSM le o valor.",
        "como_corrigir": [
            "Recrie o parametro como SecureString (criptografado com KMS) e apague o antigo.",
        ],
        "referencia": "OWASP A02",
    },
    {
        "código": "MENSAGERIA_PUBLICA",
        "padrão": r"(T.pico SNS|Fila SQS) .* política PÚBLICA",
        "titulo": "Fila/tópico com política pública",
        "o_que_e": "Qualquer pessoa pode publicar ou ler mensagens da fila/tópico.",
        "risco": "Spam, injecao de mensagens falsas e vazamento do conteúdo das mensagens.",
        "como_corrigir": [
            "SQS/SNS -> recurso -> Access policy: restrinja o Principal a sua conta.",
        ],
        "referencia": "OWASP A01",
    },
    {
        "código": "ECR_PUBLICO",
        "padrão": r"Reposit.rio ECR .* política PÚBLICA",
        "titulo": "Repositorio ECR com política pública",
        "o_que_e": "Qualquer pessoa pode baixar (e talvez enviar) imagens do repositorio.",
        "risco": "Codigo e segredos embutidos na imagem ficam expostos; imagem adulterada pode ser plantada.",
        "como_corrigir": [
            "ECR -> repositorio -> Permissions: remova o acesso público.",
        ],
        "referencia": "OWASP A01",
    },
    {
        "código": "ECR_SEM_SCAN",
        "padrão": r"sem scan de imagem",
        "titulo": "Repositorio ECR sem scan de imagem",
        "o_que_e": "As imagens não sao verificadas em busca de vulnerabilidades ao subir.",
        "risco": "Bibliotecas com falha conhecida vao para produção sem ninguem saber.",
        "como_corrigir": [
            "ECR -> repositorio -> Edit: ative 'Scan on push' (ou o enhanced scanning).",
        ],
        "referencia": "Boa prática de supply chain",
    },
    {
        "código": "LB_HTTP",
        "padrão": r"listener .*\(sem TLS\)|listener HTTP",
        "titulo": "Load balancer aceitando HTTP sem TLS",
        "o_que_e": "O balanceador recebe tráfego não criptografado.",
        "risco": "Dados e sessoes podem ser interceptados entre o usuário é o balanceador.",
        "como_corrigir": [
            "Crie listener HTTPS (443) com certificado ACM e redirecione HTTP -> HTTPS.",
        ],
        "referencia": "OWASP A02",
    },
    {
        "código": "CLOUDFRONT_HTTP",
        "padrão": r"CloudFront .* permite HTTP",
        "titulo": "CloudFront permite HTTP",
        "o_que_e": "A distribuicao aceita acesso sem criptografia (allow-all).",
        "risco": "Conteudo e cookies trafegam legíveis entre usuário e CDN.",
        "como_corrigir": [
            "CloudFront -> distribuicao -> Behavior: Viewer protocol policy = Redirect HTTP to HTTPS.",
        ],
        "referencia": "OWASP A02",
    },
    {
        "código": "CERT_EXPIRADO",
        "padrão": r"Certificado .* EXPIRADO",
        "titulo": "Certificado TLS expirado",
        "o_que_e": "O certificado do dominio já venceu.",
        "risco": "Navegadores mostram alerta de segurança e usuários fogem (ou aprendem a ignorar alertas).",
        "como_corrigir": [
            "ACM -> certificado: emita um novo e associe ao balanceador/CloudFront.",
            "Com validação por DNS, o ACM renova sozinho nas proximas vezes.",
        ],
        "referencia": "Boa prática operacional",
    },
    {
        "código": "CERT_EXPIRANDO",
        "padrão": r"Certificado .* expira em \d+ dias",
        "titulo": "Certificado TLS perto de expirar",
        "o_que_e": "O certificado vence em poucos dias.",
        "risco": "Se vencer, o site passa a mostrar erro de segurança para todo mundo.",
        "como_corrigir": [
            "Confira a renovacao automática no ACM (validação DNS) ou renove manualmente já.",
        ],
        "referencia": "Boa prática operacional",
    },
    {
        "código": "REDSHIFT_PUBLICO",
        "padrão": r"Cluster Redshift .* acess.vel publicamente",
        "titulo": "Redshift acessível publicamente",
        "o_que_e": "O data warehouse aceita conexão da internet.",
        "risco": "Base analitica inteira exposta a força bruta e exploracao.",
        "como_corrigir": [
            "Redshift -> cluster -> Properties: Publicly accessible = No.",
        ],
        "referencia": "CIS AWS Benchmark 2.3",
    },
    {
        "código": "REDSHIFT_SEM_CRIPTOGRAFIA",
        "padrão": r"Cluster Redshift .* sem criptografia",
        "titulo": "Redshift sem criptografia",
        "o_que_e": "Os dados do cluster não estao criptografados em repouso.",
        "risco": "Copia/snapshot do cluster expoe os dados legíveis.",
        "como_corrigir": [
            "Ative a criptografia do cluster (KMS) - pode exigir snapshot e restore.",
        ],
        "referencia": "CIS AWS Benchmark 2.3",
    },
    {
        "código": "ELASTICACHE_SEM_CRIPTOGRAFIA",
        "padrão": r"ElastiCache .* sem criptografia",
        "titulo": "ElastiCache sem criptografia",
        "o_que_e": "O cache (Redis/Memcached) não criptografa dados em repouso e/ou em transito.",
        "risco": "Dados de sessão e cache podem ser lidos por quem alcancar a rede/armazenamento.",
        "como_corrigir": [
            "Recrie o cluster com encryption at rest e in transit (Redis com AUTH/TLS).",
        ],
        "referencia": "OWASP A02",
    },
    {
        "código": "EIP_ORFAO",
        "padrão": r"Elastic IP .* n.o associado",
        "titulo": "Elastic IP órfão",
        "o_que_e": "Um IP fixo está alocado mas não está ligado a nenhum recurso.",
        "risco": "Custa dinheiro parado e e resíduo esquecido da conta.",
        "como_corrigir": [
            "EC2 -> Elastic IPs: libere (Release) os que não estao em uso.",
        ],
        "referencia": "Higiene da conta",
    },
]

GENERICO = {
    "código": "GENERICO",
    "titulo": "Item para revisar",
    "o_que_e": "A auditoria encontrou está configuração fora do esperado.",
    "risco": "Depende do contexto do recurso; trate pela severidade indicada.",
    "como_corrigir": [
        "Abra o recurso no console AWS e revise a configuração citada.",
        "Compare com as boas práticas do CIS AWS Benchmark para esse serviço.",
    ],
    "referencia": "CIS AWS Benchmark",
}


def _verbete(texto):
    for v in BASE_CONHECIMENTO:
        if re.search(v["padrão"], texto, flags=re.IGNORECASE):
            return v
    return GENERICO


def _severidade(item):
    m = re.match(r"\s*\[(CRITICO|PERIGO|ALERTA|MEDIO|BAIXO|OK|INFO|ERRO)\]", item)
    return m.group(1) if m else None


def _texto_limpo(item):
    return re.sub(r"^\s*\[[A-Z]+\]\s*", "", item).strip()


def _leitura_score(score):
    if score == 0:
        return "Seguro"
    if score <= 30:
        return "Risco Baixo"
    if score <= 80:
        return "Risco Médio"
    return "Risco Alto"


def gerar_relatorio_base(seções, contagens):
    """Monta o relatório completo sem IA.

    seções: dict seção -> lista de strings com tag de severidade (saida de
            audit.rodar_auditoria).
    contagens: dict com críticos/perigos/alertas/médios/baixos/score.
    """
    problemas = []   # (severidade, seção, texto)
    oks = []
    infos = []
    for seção, itens in seções.items():
        for item in itens:
            sev = _severidade(item)
            if sev in SEVERIDADES:
                problemas.append((sev, seção, _texto_limpo(item)))
            elif sev == "OK":
                oks.append(_texto_limpo(item))
            elif sev in ("INFO", "ERRO"):
                infos.append((seção, item.strip()))

    ordem = {s: i for i, s in enumerate(SEVERIDADES)}
    problemas.sort(key=lambda p: ordem[p[0]])

    score = contagens.get("score", 0)
    linhas = []
    linhas.append("=" * 70)
    linhas.append("SecAudit AI v3 - Relatório de Auditoria AWS (sem IA)")
    linhas.append(f"Gerado em {datetime.now().strftime('%d/%m/%Y %H:%M')} - 100% local")
    linhas.append("=" * 70)
    linhas.append("")

    # 1. Resumo executivo
    linhas.append("1. RESUMO EXECUTIVO")
    linhas.append("-" * 70)
    linhas.append(f"Score de risco: {score} ({_leitura_score(score)})")
    linhas.append(
        f"Críticos: {contagens.get('criticos', 0)} | "
        f"Perigos: {contagens.get('perigos', 0)} | "
        f"Alertas: {contagens.get('alertas', 0)} | "
        f"Médios: {contagens.get('medios', 0)} | "
        f"Baixos: {contagens.get('baixos', 0)}"
    )
    linhas.append("")
    if not problemas:
        linhas.append("Nenhum problema encontrado nas verificações. Conta bem cuidada!")
    else:
        linhas.append("Os pontos mais graves (comece por eles):")
        for sev, seção, texto in problemas[:3]:
            linhas.append(f"  [{sev}] ({seção}) {texto}")
    linhas.append("")

    # 2. O que está ruim
    linhas.append("2. O QUE ESTÁ RUIM (por severidade, pior primeiro)")
    linhas.append("-" * 70)
    if not problemas:
        linhas.append("Nada a corrigir.")
        linhas.append("")
    for sev, seção, texto in problemas:
        v = _verbete(texto)
        linhas.append(f"[{sev}] {v['titulo']}  ({seção})")
        linhas.append(f"  Achado: {texto}")
        linhas.append(f"  O que é: {v['o_que_e']}")
        linhas.append(f"  Risco: {v['risco']}")
        linhas.append("")

    # 3. Plano de ação deduplicado por tipo de problema
    linhas.append("3. O QUE MELHORAR, EM ORDEM (plano de ação)")
    linhas.append("-" * 70)
    if not problemas:
        linhas.append("Nenhuma ação necessária.")
        linhas.append("")
    grupos = {}
    for sev, seção, texto in problemas:
        v = _verbete(texto)
        g = grupos.setdefault(v["código"], {"verbete": v, "sev": sev, "itens": []})
        if ordem[sev] < ordem[g["sev"]]:
            g["sev"] = sev
        g["itens"].append(texto)
    for i, g in enumerate(
        sorted(grupos.values(), key=lambda g: ordem[g["sev"]]), start=1
    ):
        v = g["verbete"]
        linhas.append(f"{i}. [{g['sev']}] {v['titulo']} ({len(g['itens'])} ocorrência(s))")
        for texto in g["itens"]:
            linhas.append(f"   - {texto}")
        linhas.append("   Como corrigir:")
        for passo in v["como_corrigir"]:
            linhas.append(f"     * {passo}")
        linhas.append(f"   Referencia: {v['referencia']}")
        linhas.append("")

    # 4. O que está certo
    linhas.append("4. O QUE ESTÁ CERTO")
    linhas.append("-" * 70)
    if oks:
        for ok in oks:
            linhas.append(f"  [OK] {ok}")
    else:
        linhas.append("  Nenhum item OK registrado nesta varredura.")
    linhas.append("")

    if infos:
        linhas.append("5. ITENS NÃO AUDITÁVEIS / ERROS DE LEITURA")
        linhas.append("-" * 70)
        linhas.append("Estes itens não puderam ser verificados (geralmente falta de")
        linhas.append("permissão da chave usada). Não significam inseguranca, mas vale")
        linhas.append("rodar de novo com a policy SecurityAudit para cobertura total.")
        for seção, item in infos:
            linhas.append(f"  ({seção}) {item}")
        linhas.append("")

    linhas.append("-" * 70)
    linhas.append("Relatório gerado localmente, sem IA: nenhum dado saiu deste computador.")
    linhas.append("Quer descrições mais ricas? Use o botao 'Detalhar com IA' e escolha")
    linhas.append("um provedor (Ollama Local não pede chave e também não envia nada).")
    return "\n".join(linhas)
