# DefectMy

Plataforma interna de gestão de vulnerabilidades baseada no DefectDojo Community **3.5.400**, commit `e124099062ddb7fc91d2121071cac15875eace69`. A instalação carrega a extensão Django em `zenvi/`. A importação, a deduplicação, a triagem, as avaliações, a aceitação de risco e os SLAs usam os modelos e serviços nativos do DefectDojo.

## Implantação em uma VPS Linux

Com a VPS preparada e o `.env` configurado, execute na **raiz do DefectMy**:

```bash
docker compose up -d
```

O `compose.yaml` da raiz combina a base DefectDojo com a configuração do DefectMy. O Compose constrói as imagens, executa as migrações e inicia os serviços. Abra `https://SEU_DOMINIO/painel/` com o domínio de `ZENVI_DOMAIN`. O Okta é o modo padrão de login.

### Preparar a VPS pela primeira vez

Use Docker Engine com Docker Compose v2.24.4 ou superior. Clone o repositório privado com uma conta autorizada:

```bash
git clone URL_DO_REPOSITORIO defectmy
cd defectmy
git clone --depth 1 --branch 3.5.400 https://github.com/DefectDojo/django-DefectDojo.git defectdojo
cp .env.example .env
cp deploy/auth.env.example deploy/auth.env
chmod 600 .env deploy/auth.env
```

Preencha `ZENVI_DOMAIN` com o DNS da VPS. Em uma instalação nova, gere valores independentes para `DD_DATABASE_PASSWORD` e `DD_SECRET_KEY` com `openssl rand -hex 32`. Use `openssl rand -hex 16` para `DD_CREDENTIAL_AES_256_KEY`, que precisa ter exatamente 32 caracteres. Guarde os três valores junto aos backups. Preencha `deploy/auth.env` se usar Okta. Cadastre as integrações pela Administração depois do primeiro acesso.

Aponte o DNS para a VPS e libere as portas 80 e 443 para o Caddy obter e renovar o TLS. Para acesso pela rede corporativa, configure o proxy ou a VPN conforme o DNS e os certificados da empresa. `ZENVI_BIND_IP` permite vincular as portas a uma interface específica.

Execute `docker compose up -d` e vincule o Super Admin ao Okta conforme a seção de login. Para uma demonstração em rede restrita sem Okta, configure `ZENVI_AUTH_MODE=local` no `.env` antes de subir. O usuário inicial vem de `DD_ADMIN_USER` e a senha gerada na primeira inicialização aparece em `docker compose logs initializer | grep -F 'Admin password:'`.

### Acessar pelo IP privado em uma porta HTTPS específica

No `.env`, informe o IP da VPS, sem `https://` e sem a porta. Se o IP estiver configurado em uma interface dessa própria VPS, use-o também em `ZENVI_BIND_IP`. Para uma demonstração com login por senha, use `ZENVI_AUTH_MODE=local`.

```dotenv
ZENVI_DOMAIN=192.0.2.10
ZENVI_BIND_IP=192.0.2.10
ZENVI_HTTPS_PORT=8080
ZENVI_AUTH_MODE=local
```

Substitua o IP de exemplo pelo IP que você usa no navegador. Rode `docker compose up -d` e abra `https://192.0.2.10:8080/painel/` com o endereço real. O Compose publica a porta HTTPS selecionada e usa a mesma porta nos links e na origem de login. Quando `ZENVI_HTTPS_PORT` fica vazia, o acesso usa a porta 443.

Para um IP privado, o Caddy emite um certificado pela sua CA interna. O navegador precisa confiar nessa CA ou receber um certificado confiável da infraestrutura corporativa. [HTTPS local do Caddy](https://caddyserver.com/docs/automatic-https#local-https)

Se o navegador mostrar `ERR_SSL_PROTOCOL_ERROR`, confira o IP efetivo no Caddy com `docker compose exec -T caddy printenv ZENVI_DOMAIN`. Depois de atualizar o projeto, aplique o Caddyfile com `docker compose up -d --no-deps --force-recreate caddy`. Esse comando recria apenas o proxy. Consulte `docker compose logs --no-color --tail=60 caddy` se o erro continuar.

### Atualizar uma instalação existente

Na raiz do repositório:

```bash
git pull --ff-only
docker compose up -d --force-recreate
```

O nome padrão do projeto Compose é `defectdojo`, o mesmo da instalação anterior pelo arquivo em `defectdojo/`. Se você já usava outro nome com `-p` ou `COMPOSE_PROJECT_NAME`, continue usando o mesmo nome para manter seus volumes. Preserve a senha atual do banco, as chaves e o `.env`. O comando recria os contêineres para carregar o código atualizado. Faça backup do PostgreSQL, da mídia e das chaves antes de migrar uma instalação com dados.

## Host e diagnóstico na VPS

Entre como **Super Admin** e abra **Host**. A página atualiza CPU, memória RAM, disco da instalação e o estado dos serviços a cada cinco segundos enquanto está aberta. A CPU e a RAM são do Linux que executa o Docker. O disco corresponde ao sistema de arquivos do diretório do projeto, como em `df -h .` na VPS.

O painel verifica conexões internas para Caddy, Nginx, Django/uWSGI, PostgreSQL e Valkey. O worker Celery precisa responder ao ping da fila e pode ficar sem resposta enquanto executa uma tarefa longa. O agendador Celery Beat publica um sinal próprio. O `initializer` registra o código da última execução. **Concluído · código 0** é o estado esperado. Use o terminal para confirmar o estado dos contêineres ou investigar quando o painel não estiver acessível.

Na raiz do projeto, execute:

```bash
top                                                   # CPU, RAM e processos
watch -n 2 'free -h; df -h / .'                        # RAM e espaço em disco
watch -n 2 docker compose ps --all                     # Estado de todos os contêineres
docker compose stats                                  # CPU e RAM por contêiner
systemctl --failed                                    # Serviços Linux que falharam (systemd)
docker compose logs -f --tail=100 initializer uwsgi   # Logs da inicialização e do Django
```

### Atualizar o monitoramento em uma VPS existente

Execute `git pull --ff-only origin main` e `docker compose up -d` na raiz. Isso aplica a configuração do Compose que registra os estados. Depois confira `docker compose ps --all`. O painel faz somente leitura e usa verificações internas, sem acesso ao socket do Docker.

## Login corporativo e logo

Defina o nome exibido com `ZENVI_APP_NAME` e o caminho do painel com `ZENVI_URL_PREFIX` no `.env` da instalação. No painel, em **Administração → Aparência do login**, envie um PNG, JPEG ou WebP para personalizar o logo. O aplicativo normaliza o arquivo para PNG e o armazena no PostgreSQL.

1. No Okta, crie uma integração **OIDC / Web Application** com o fluxo **Authorization Code** e atribua o aplicativo aos grupos autorizados. Registre exatamente `https://SEU_DOMINIO/login/okta/callback` como *Sign-in redirect URI*. O aplicativo usa Authorization Code com PKCE. [Authorization Code](https://developer.okta.com/docs/guides/implement-grant-type/authcode/main/) · [PKCE](https://developer.okta.com/docs/guides/implement-grant-type/authcodepkce/main/)
2. Em `deploy/auth.env`, informe o issuer da sua organização (sem barra final), o Client ID e o Client Secret. O issuer pode ser o servidor da organização ou um servidor de autorização personalizado. Mantenha `ZENVI_AUTH_MODE=okta` no `.env`. [Servidores de autorização do Okta](https://developer.okta.com/docs/concepts/auth-servers/)
3. Após iniciar o Compose, associe o identificador OIDC `sub` do seu usuário Okta ao Super Admin criado pelo inicializador. Substitua os dois valores do exemplo.

```bash
docker compose exec -T uwsgi python manage.py zenvi_link_okta --username admin --subject SUB_DO_USUARIO
```

Para atribuir um perfil manualmente, o Super Admin pode criar a conta, atribuir o perfil e os squads, e adicionar a identidade em **Administração → Identidades Okta**. A associação usa o issuer e o `sub` do Okta. Em modo Okta, a tela só oferece o login corporativo e as sessões locais anteriores deixam de ser válidas. O botão **Sair** encerra a sessão do DefectMy. O modo `local` permite testar o aplicativo sem um tenant Okta.

## Perfis e fluxo de trabalho

| Perfil | Acesso |
| --- | --- |
| Super Admin | Plataforma completa, gestão de usuários e perfis, triagem e SLAs no DefectDojo nativo |
| Admin | Visão completa dos achados cadastrados no DefectMy e configuração de APIs, ativos, fontes de relatórios e vínculos |
| Gerente | Painel executivo e exportação dos indicadores agregados |
| Product Manager / Tech Leader | Repositórios dos squads atribuídos |
| SRE | Achados classificados como infraestrutura/IaC, relatórios de ativos de rede e achados em arquivos `.yaml` ou `.yml` |
| DEV | Repositórios dos squads, repositórios explícitos e caminhos de grupo ou organização atribuídos |

O Super Admin cria a conta no DefectDojo em `/user/add` e associa um perfil pelo menu **Administração**. Para DEV, um grupo por linha usa o formato `nome-da-conexao:empresa/grupo` e cobre os subgrupos dessa conexão. A extensão aplica o mesmo escopo na consulta, no acesso direto a achados e na exportação. As rotas nativas de triagem ficam disponíveis para o Super Admin. Cadastre os ativos na extensão para incluir produtos nativos que já tenham histórico.

Em **Administração**, atribua o squad, o tipo interno ou externo e as tags de ambiente ao ativo. Informe tecnologias e tags como texto, por exemplo `produção, stage, homologação`. Linguagens vêm da API do GitLab. Em **Painel**, escolha os filtros e as colunas, aplique e salve o painel com um nome. No DefectDojo, crie os prazos em `/sla_config` e associe a configuração ao produto correspondente. O painel usa o prazo nativo, a data de mitigação e a idade desde a detecção para achados abertos.

### Squads e grupos de acesso

1. Abra **Squads → Novo squad** como Super Admin. Cadastre Tech Lead, PM, PO, Coordenador e Gerente. O cadastro de responsáveis registra quem exerce cada função. Os perfis de acesso são administrados em **Administração → Perfis**. Admin pode consultar a lista de squads.
2. Escolha a **Conexão GitLab** e informe o **Grupo GitLab**, como `empresa/plataforma`. A próxima sincronização vincula os repositórios aos grupos por caminho. Se mais de um grupo corresponder, vence o mais específico. As atribuições manuais existentes são preservadas.
3. Para provisionamento opcional, atribua o aplicativo OIDC aos grupos autorizados no Okta e configure a claim `groups` para incluir os nomes permitidos no **ID token** com o escopo `groups`. Informe no squad o nome exato emitido pelo Okta. A integração passa a solicitar o escopo quando existe um squad vinculado. [Configurar a claim de grupos no Okta](https://developer.okta.com/docs/guides/customize-tokens-groups-claim/main/)

No primeiro login com um grupo vinculado, o DefectMy cria uma conta **DEV** limitada aos squads correspondentes. Os vínculos são atualizados no próximo login e a sessão dessas contas dura até uma hora. Cargos GitLab, como Maintainer, continuam valendo no GitLab. Para atribuir um perfil especial a uma conta já provisionada, o Super Admin desmarca **Provisionada pelo grupo Okta** em **Identidades Okta** e gerencia o perfil e os squads em **Perfis**.

### Ver como

O Super Admin pode abrir **Ver como** no topo do painel e selecionar uma conta ativa com perfil cadastrado. O painel usa as mesmas permissões, squads e repositórios dessa conta. Durante a visualização, as alterações ficam bloqueadas. Use **Voltar ao Super Admin** para sair da visualização, mantendo sua sessão.

## Calendário, avaliações e avisos

Na aba **Avaliações**, consulte os antigos Engagements por ativo e squad. Super Admin, Admin e líderes de squad podem cadastrar uma avaliação pelo formulário curto. O Super Admin pode abrir a avaliação correspondente no DefectDojo.

Na aba **Calendário**, filtre por mês, dia, squad e evento. Os prazos vêm do SLA nativo, e o evento de CVE crítico usa a data de detecção do achado. Para criar um plano, use o link no evento ou na página da vulnerabilidade. Informe responsável, prazo, etapas e status. Ao concluir o plano, o DefectMy registra a data de conclusão.

### Destinatários e criação de regras

1. Cadastre o e-mail dos usuários e selecione **Responsáveis pelos avisos** na administração do squad. Quando a lista está vazia, o sistema usa os líderes do squad com e-mail cadastrado. Responsáveis por planos abertos do achado também recebem o aviso se ainda estiverem no escopo do ativo.
2. Abra **Avisos → Nova regra** e selecione um squad, um evento e a severidade mínima. As opções são SLA a vencer, SLA vencido, novo achado e CVE crítico detectado. Ajuste a data inicial e a antecedência conforme o período de interesse.
3. Escolha um destino do **Google Chat** e/ou marque o envio por e-mail. Para o chat, crie o webhook no espaço em **Apps e integrações**, depois salve a URL em **Conexões → Outros → Google Chat**. Vincule essa conexão à regra do squad e ative a regra. Use uma regra por destino quando houver mais de um. [Webhooks de entrada do Google Chat](https://developers.google.com/workspace/chat/quickstart/webhooks)
4. Edite o assunto e o corpo da mensagem. As variáveis disponíveis são `{nome}`, `{email}`, `{squad}`, `{ativo}`, `{achado}`, `{severidade}`, `{cves}`, `{prazo}`, `{dias}`, `{evento}` e `{link}`. Nos e-mails, nome e endereço são preenchidos por destinatário. No chat, o texto inclui os nomes e omite os endereços.
5. Use **Prévia dos avisos** para conferir os achados elegíveis e o texto. A prévia pode ser usada com a regra pausada e não efetua envios.

### Aviso manual

Super Admin e Admin podem usar **Alertar time** na lista de **Repositórios** ou na página de um achado, inclusive de infraestrutura. O ativo precisa pertencer a um squad. Selecione um espaço do Google Chat, e-mail aos responsáveis, ou ambos. Revise a prévia com o nome do projeto ou ativo, a quantidade de achados em aberto e o link do painel, e confirme o envio. O histórico em **Avisos** mostra quem solicitou a mensagem e o resultado. O horário das entregas aceitas aparece no calendário.

O Google Chat oferece os espaços ativos associados ao squad em **Avisos**, inclusive os de regras pausadas. Para e-mail, habilite o SMTP e cadastre os responsáveis com os endereços no squad. O link abre a lista de achados em aberto do projeto ou ativo. Para um risco do Vanta, abra o achado vinculado e envie por ali.

### Envio e histórico

Com o worker e o Celery Beat em execução, as regras ativas com destino do Google Chat são avaliadas a cada dez minutos. O webhook fica criptografado na conexão e pertence ao espaço ou à conversa em que foi criado. Na conexão salva, use **Enviar mensagem de teste** para confirmar a entrega com uma mensagem fixa. Os nomes usados nas mensagens vêm dos responsáveis cadastrados no painel. Em **Avisos**, o histórico registra o evento, o destino e o estado. Quando o Google Chat aceita a mensagem, o horário aparece no calendário.

Para habilitar também e-mail, copie `deploy/notifications.env.example` para `deploy/notifications.env`, limite a leitura do arquivo e configure `DD_EMAIL_URL` e `ZENVI_ALERT_FROM`. Defina `ZENVI_ALERTS_ENABLED=true` no `.env` e recrie os serviços da aplicação. Entregas sem confirmação ficam registradas para evitar duplicidade.

Para consultar a prévia pelo terminal, execute o comando abaixo. A opção `--send` é reservada para disparo explícito. Para repetir somente falhas definitivas de uma regra elegível, use `--rule ID --send --retry-failed`.

```bash
docker compose exec -T celeryworker python manage.py zenvi_alerts
```

## Configuração das integrações

Abra **Conexões** no menu do painel, escolha a ferramenta e preencha o formulário. Admins e Super Admins podem manter conexões. Os segredos ficam criptografados no PostgreSQL e a tela mostra seus cinco últimos caracteres. Credenciais de até cinco caracteres ficam totalmente ocultas. Identificadores como o Client ID do Vanta permanecem visíveis. Deixe o campo de senha ou token em branco ao editar para manter o valor atual. A chave de criptografia do servidor deve acompanhar os backups.

- **GitLab** usa o endereço HTTPS e um token de leitura. Informe grupos ou projetos, um caminho por linha. Depois de sincronizar, use **Adicionar artefato do GitLab CI** para selecionar o ativo, o job, o arquivo e o parser. O job precisa publicar o arquivo em `artifacts:paths`.
- **GitHub.com** usa um token fine-grained e uma organização ou caminhos `dono/repositorio`. Use permissões de leitura em **Metadata**, **Contents** e **Pull requests**. A sincronização lê inventário, commits, PRs e linguagens. [Permissões de tokens GitHub](https://docs.github.com/en/rest/authentication/permissions-required-for-fine-grained-personal-access-tokens)
- **OpenASM** usa o endereço HTTPS e a chave do workspace obtida em **Settings → API keys**. O Super Admin autoriza o endereço na primeira configuração. A instância precisa expor `/api/mcp` com transporte SSE e a ferramenta de leitura `query_attack_surface`. A sincronização importa achados abertos já registrados e seus CVEs. [Documentação do OpenASM](https://docs.oasm.io/settings/mcp)
- **Tenable Cloud** usa Access Key e Secret Key. Na conexão salva, adicione uma fonte de rede pelo ID do scan ou uma fonte WAS pelo UUID do ativo.
- **Vanta**, **Movidesk**, **Claude** e **Gemini** têm formulários próprios. Os provedores de IA são usados nos resumos executivos.
- Em **Conexões → Outros → Datadog**, escolha o site e preencha API Key e Application Key com acesso de leitura a achados (`security_monitoring_findings_read`). A consulta padrão traz achados abertos. O filtro opcional aceita a sintaxe de busca do Datadog. [Listagem de achados do Datadog](https://docs.datadoghq.com/api/latest/security-monitoring/list-security-findings/)
- Em **Conexões → Outros → AWS Security Hub**, informe a região e as chaves de uma identidade com `securityhub:GetFindings`. O token de sessão é necessário para credenciais temporárias. O ID da conta é opcional e restringe a consulta àquela conta. [GetFindings do AWS Security Hub CSPM](https://docs.aws.amazon.com/securityhub/1.0/APIReference/API_GetFindings.html)
- Para scanners com relatórios compatíveis, use **Adicionar fonte de relatório**, escolha o ativo e selecione o formato. A lista vem dos parsers instalados na base DefectDojo.

O botão **Sincronizar agora** aparece ao lado da última execução nas conexões que importam dados. A tela acompanha se o pedido está na fila, em execução, concluído ou com falha. Durante a fila e a execução, o botão fica desabilitado.

Na PoC com um único projeto, informe o caminho completo em **Projetos GitLab**. Se estiver migrando uma configuração legada em JSON, o equivalente é o exemplo a seguir.

```json
{"base_url": "https://gitlab.com", "projects": ["empresa/grupo/meu-projeto"]}
```

Para sincronizar os projetos ativos de um grupo e seus subgrupos, preencha **Grupos GitLab** com o caminho completo. Cadastre um token do grupo com papel **Reporter** e escopos `read_api` e `read_repository`. Guarde o token na conexão e use nomes fictícios nos exemplos versionados. [Tokens de grupo do GitLab](https://docs.gitlab.com/user/group/settings/group_access_tokens/) Para um GitLab próprio, o Super Admin autoriza primeiro a origem HTTPS em **Administração → Origens autorizadas de integração**. Depois, abra a conexão e clique em **Sincronizar agora**. Confira a última execução e abra **Repositórios**. Os Cards são issues GitLab identificadas pelo IID no projeto.

A consulta percorre as páginas do grupo e de seus subgrupos. Repositórios arquivados ou que aparecem no grupo apenas por compartilhamento ficam fora da descoberta. A capacidade de uma execução depende do acesso do token, dos limites da API e do volume de chamadas de metadados e relatórios. Se **Conexões** indicar HTTP 429 ou se a execução atingir o limite da tarefa, divida o inventário por subgrupos sem sobreposição. Respostas 401, 403 ou 404 pedem conferência de validade, permissões e escopos do token. [API de projetos por grupo](https://docs.gitlab.com/api/groups/#list-projects) · [Paginação da API](https://docs.gitlab.com/api/rest/#pagination)

| Conexão | Campos no DefectMy | Configuração |
| --- | --- | --- |
| Tenable Cloud | Identificador ou chave de acesso, chave secreta | Em fontes de **Redes**, informe o ID do scan e o parser `Tenable Scan`. Em fontes **WAS**, informe o UUID do ativo e o parser `Generic Findings Import`. |
| Vanta | Identificador ou chave de acesso, chave secreta | Informe o Client ID e o Client Secret de uma aplicação com escopo de leitura. Crie um vínculo de risco com o ID do cenário e seu link. |
| Movidesk | Token ou chave de API | Crie um vínculo com o ID e o link do ticket. |
| Claude e Gemini | Token ou chave de API | Informe `{"model":"ID_DO_MODELO"}` nas opções. O resumo usa contagens agregadas. |

### Organizar o inventário de repositórios

Em **Repositórios → Grupos**, expanda o grupo raiz e os subgrupos para ver os projetos. Repositórios com nomes como `docs`, `wiki` ou `documentacao` ficam agrupados em **Documentação** dentro da pasta correspondente. Use **Lista** para os detalhes e a ordenação por coluna.

Admin e Super Admin podem abrir **Organizar inventário** para atribuir projetos a um squad, retirá-los do inventário ou restaurá-los. Em **Grupo GitLab**, busque pelo nome ou pelo caminho completo do grupo. A busca inclui os projetos dos subgrupos. O filtro **Situação** começa em **Todos** para reunir ativos, excluídos e descontinuados. Escolha um squad de destino e clique em **Adicionar ao squad**. Para aplicar a todos os resultados em várias páginas, filtre por grupo GitLab, conexão ou squad atual e marque a opção de aplicar ao filtro inteiro. A atribuição manual é preservada nas próximas sincronizações. O histórico fica guardado. Projetos excluídos deixam de aparecer no painel operacional e permanecem excluídos nas próximas sincronizações.

Cadastre os caminhos em **Conexões → GitLab → Grupos de projetos descontinuados**, um por linha. Projetos vistos nesses grupos, inclusive os arquivados, aparecem em **Repositórios → Descontinuados** sem voltar para o monitoramento. A data indica quando o DefectMy viu o projeto nesse grupo pela primeira vez. O inventário é salvo antes de consultar metadados e relatórios. A sincronização também verifica subgrupos visíveis que não trouxeram projetos na listagem principal. [API de grupos e subgrupos do GitLab](https://docs.gitlab.com/api/groups/#list-descendant-groups)

### GitLab, CVEs e cobertura

Na conexão GitLab, preencha **Job de dependências do GitLab CI** com o nome real do job e **Arquivo do relatório de dependências** com o caminho publicado, por exemplo `gl-dependency-scanning-report.json`. Para configuração legada por JSON, use o exemplo abaixo.

```json
{
  "base_url": "https://gitlab.com",
  "groups": ["empresa/produtos", "empresa/plataforma"],
  "reports": [
    {
      "name": "dependencias",
      "job": "dependency-scanning",
      "path": "gl-dependency-scanning-report.json",
      "parser": "GitLab Dependency Scanning Report",
      "category": "sca"
    }
  ]
}
```

O inventário inclui a branch principal, o autor e a data do último commit dessa branch, a última atualização de MR de qualquer status e os membros com acesso Owner, além das referências declaradas no `CODEOWNERS`. A configuração pode criar fontes automaticamente nos projetos em que o job aparecer. Para configurações específicas por repositório, cadastre uma fonte manualmente na administração.

O job precisa gerar o relatório GitLab correspondente e expor o arquivo em `artifacts:paths`. Para cada job configurado, a sincronização da branch principal procura um job bem-sucedido em até cinco pipelines concluídas dentre as dez execuções mais recentes, inclusive pipelines que falharam em outro job. [Dependency Scanning do GitLab](https://docs.gitlab.com/user/application_security/dependency_scanning/dependency_scanning_sbom/)

Em **Repositórios**, **Vulnerabilidades** conta os achados importados que continuam abertos. Duplicados, arquivados, falsos positivos, achados fora de escopo, mitigados e riscos aceitos ficam fora. Um achado pode ter vários CVEs ou nenhum. **SCA** mostra somente os achados abertos de dependências e indica se há relatório importado para o último commit. Os filtros por squad, ambiente, linguagem e presença de achados podem ser combinados. Clique no cabeçalho de uma coluna para alternar a ordem. A cobertura de CVEs depende das dependências e versões identificadas pela pipeline e da base usada pelo scanner. Para importar um relatório de outra execução, use **Enviar arquivo** na fonte. O encerramento por ausência é opcional por fonte e deve ser habilitado em relatórios completos. Uma exportação WAS sem achados para o UUID configurado exige conferência antes do encerramento em lote.

### Evidências do CI por commit e merge request

Em **Conexões → GitLab**, informe os nomes dos jobs e os caminhos de artefato de **SCA**, **SAST** e **Segredos**, além do nome exato do **job SecurityGate**. Depois da sincronização, abra **Repositórios → Evidências do CI** no repositório desejado. Escolha a branch e, se precisar, o número interno do MR. Cada consulta lê até cinco commits da página escolhida. O histórico de um achado pode mostrar os commits que registraram detecção, encerramento e reabertura nas importações.

A tela mostra a pipeline mais recente encontrada para cada SHA nessa branch e a pipeline que o GitLab vincula ao SHA atual do MR. Exibe os resultados dos jobs, falhas permitidas e alguns estados de aprovação reportados pelo GitLab. Jobs de pipelines filhas e decisões de serviços externos ao GitLab precisam ser verificados na origem. [Pipelines e commits](https://docs.gitlab.com/api/pipelines/) · [Merge requests](https://docs.gitlab.com/api/merge_requests/) · [Jobs e artefatos](https://docs.gitlab.com/api/job_artifacts/)

A comparação exige relatórios completos do mesmo scanner em commits consecutivos da mesma branch. Se um achado deixa de aparecer, a tela marca o primeiro commit observado sem ele. Um commit sem pipeline visível, um job ignorado ou um artefato que expirou gera uma lacuna de evidência. Ausência de evidência, falha do gate e bloqueio do MR são situações distintas. Os relatórios de segredos exibem somente contagens nesta tela.

### Vínculos e dados de avaliação

- Registre os vínculos GitLab, Movidesk e Vanta junto aos achados. No Vanta e no Movidesk, a sincronização atualiza título e status. Informe o link do sistema para navegação direta.
- Exporte o painel em `.xlsx` ou importe vínculos em **Importar vínculos**. A primeira aba deve começar, nesta ordem, com `finding_id`, `asset_id`, `tipo`, `titulo`, `url`, `conexao`, `id_externo`. Preencha exatamente um dos IDs internos. Use `gitlab`, `vanta`, `movidesk`, `scorecard`, `claude`, `excel` ou `other` na coluna de tipo.
- Para OpenSSF Scorecard, crie uma fonte manual com o parser `OpenSSF Scorecard` e envie o JSON. Para outros scorecards e artefatos do Claude, registre um link privado no ativo ou no achado. O link preserva os controles de acesso do provedor.

### Sincronização

O botão **Sincronizar agora** do GitLab grava o progresso no banco. A descoberta percorre páginas e subgrupos em pequenos lotes e publica os repositórios à medida que os encontra. A etapa seguinte atualiza metadados e importa artefatos existentes do CI. A execução guarda o ponto de retomada e aguarda em caso de limite de API. Abra **Conexões → GitLab → Ver detalhes da sincronização** para ver a etapa, as contagens e as primeiras pendências. Uma descoberta incompleta mantém os projetos que já estavam no inventário.

Em **Repositórios**, o total de projetos e grupos segue seu escopo e os filtros aplicados. Em inventários grandes, selecione um grupo ou subgrupo para carregar seus projetos em páginas de 50. Os contadores de cada grupo incluem seus subgrupos.

Na página da conexão, use **Sincronizar agora** para executar pelo site. O comando de terminal continua disponível para agendamento. Substitua `admin` pelo usuário Super Admin definido na VPS. O argumento `--connection` permite escolher uma conexão. Para atualização periódica, agende este comando no cron ou no systemd da VPS.

```bash
docker compose exec -T uwsgi python manage.py zenvi_sync --actor admin
```

O comando usa um bloqueio do PostgreSQL para impedir duas sincronizações paralelas e registra o estado em **Conexões**. A sincronização coleta relatórios e referências existentes.

Em **Conexões**, Admin e Super Admin podem clicar em **Parar sincronização** na conexão selecionada. Se estiver na fila, ela é retirada imediatamente. Se estiver em andamento, aparece **Parando…** até o worker encerrar no próximo ponto seguro. Importações já concluídas ficam gravadas e a última sincronização bem-sucedida continua registrada. A parada vale para a importação no DefectMy. Um scan ou uma exportação iniciados no provedor podem continuar lá. Após **Cancelada**, use **Sincronizar agora** para iniciar outra execução.

No Tenable WAS, a importação aguarda uma exportação completa. Se um lote JSON estiver inválido ou faltar, o DefectMy preserva os relatórios WAS anteriores e mostra o erro em **Conexões**. A janela do WAS pode omitir achados antigos, então a ausência no JSON não encerra achados. Em Tenable Redes, o programa valida o arquivo **.nessus** antes de importar. [Documentação de exportação do Tenable](https://developer.tenable.com/docs/vm-and-was-integrations)

## Dashboard Central e segurança dos provedores

Para organizar o inventário, cadastre a BU em **Squads** e vincule cada squad aos grupos do GitLab que ele cuida. Na sincronização, o caminho do grupo organiza os repositórios em **Repositórios → Grupos**. Cada projeto mostra a data e o link do último commit da branch padrão e da última atualização de merge request, quando disponíveis.

Em **Dashboard Central**, filtre por BU, caminho de grupo ou CVE aberta. Em **Repositórios**, a opção **Somente projetos com CVE aberta** mostra todos os projetos com pelo menos uma CVE em aberto no escopo. Abra **Segurança e CVEs** no projeto para ver os alertas do provedor e os achados importados ao DefectDojo, com a localização do arquivo ou o pacote quando informado. O **Catálogo de CVEs** lista os projetos com registros e exibe as possíveis correspondências da NVD em uma seção própria. O painel **Executivo** conta os projetos GitLab por BU e mostra a cobertura da coleta.

A leitura do relatório GitLab Ultimate usa consultas GraphQL com um token `read_api` cuja identidade tem acesso ao relatório de vulnerabilidades. No GitLab, o papel padrão **Reporter** serve para o inventário e os artefatos permitidos. Para o relatório nativo, use uma identidade de integração com acesso a **Vulnerability report**, como um usuário de serviço com papel personalizado e permissão `read_vulnerability`. Mantenha os escopos do token em leitura. [Permissões dos projetos GitLab](https://docs.gitlab.com/user/permissions/#project-application-security) [Permissões personalizadas](https://docs.gitlab.com/user/custom_roles/abilities/#vulnerability-management)

Os alertas do GitHub usam Dependabot e Code Scanning, com leitura habilitada no token. Use **Atualizar relatório do provedor** para adiantar um projeto. A coleta automática roda em lotes e preserva o último relatório completo em caso de erro. Os números por origem ficam separados para evitar somar o mesmo achado do painel e do CI. [GraphQL do GitLab](https://docs.gitlab.com/api/graphql/) [Dependabot API](https://docs.github.com/en/rest/dependabot/alerts)

A consulta de CVEs cruza os registros de GitLab e GitHub com os achados importados, incluindo Datadog e Tenable, dentro do escopo de cada perfil. O **Dashboard Central** filtra por frontend, backend, infraestrutura, linguagem, provedor e exposição. Os vínculos Argo CD usam o repositório declarado em `spec.source` ou `spec.sources`. Os vínculos Tenable usam o host publicado igual ao hostname do relatório de redes. As versões .NET mostram os frameworks alvo em projetos e YAMLs e as imagens declaradas quando identificadas. [Argo CD Application](https://argo-cd.readthedocs.io/en/stable/user-guide/application-specification/) [Frameworks alvo .NET](https://learn.microsoft.com/en-us/dotnet/standard/frameworks/)

Em **Conexões → Tenable**, os botões **Testar Redes** e **Testar WAS** consultam a API com o par gravado, sem mostrar as chaves e sem disparar scans. Para HTTP 401, confira se a Access Key e a Secret Key foram geradas juntas para a conta Tenable Cloud utilizada. Gerar outro par invalida o anterior. Testes de listagem bem-sucedidos não substituem as permissões exigidas para exportar uma fonte específica. [Autenticação do Tenable](https://developer.tenable.com/docs/api-access)

## Tecnologias, CVEs e endpoints

**Tecnologias** agrupa projetos pela linguagem e permite filtrar a versão declarada em arquivos de configuração. As evidências dos repositórios descobertos são coletadas em lotes de até 30, a cada cinco minutos. Para adiantar um lote, execute `docker compose exec -T uwsgi python manage.py zenvi_refresh_inventory`. O painel mostra o arquivo de origem e sinaliza versões de commits anteriores. **Busca de código** agrupa somente os repositórios com trechos encontrados.

**Buscar endpoints** pesquisa os endereços declarados em ambientes GitLab, na página inicial do GitHub e em arquivos de ingresso conhecidos na raiz. Em **Repositórios → Tecnologias e endpoints**, administradores podem confirmar ou cadastrar URLs. A aplicação conserva a URL sem credenciais, parâmetros ou fragmentos e não consulta o endereço de destino.

**CVEs** mantém as atualizações da última semana da NVD em um catálogo local, atualizado a cada seis horas. Uma consulta direta busca registros históricos ausentes no catálogo. A tela mostra achados importados e possíveis projetos afetados pela tecnologia e versão declaradas. O cruzamento usa CPEs de runtimes e dependências conhecidas, sem enviar dados dos projetos à NVD. Para carregar a lista na primeira implantação, execute `docker compose exec -T uwsgi python manage.py zenvi_refresh_cves`. [API de vulnerabilidades da NVD](https://nvd.nist.gov/developers/vulnerabilities)

**Infraestrutura** mostra os hosts, sistemas operacionais detectados e vulnerabilidades das fontes Tenable. Ao cadastrar uma fonte, use o ID do scan de Redes ou o UUID do ativo WAS e escolha um ativo existente ou crie um ativo independente. Em **Conexões → Tenable → Editar escopo**, pause uma fonte por ID ou UUID. Em Redes, também é possível excluir hosts das novas importações por IP, nome ou UUID entregue no relatório. Achados históricos permanecem disponíveis. [Formato de relatórios Nessus](https://developer.tenable.com/docs/export-file-formats)

## Busca de código e vazamentos

**Busca de código** procura palavras ou frases literais, sem distinção de maiúsculas e minúsculas, na branch principal dos repositórios GitLab. Cada ocorrência mostra projeto, arquivo, linha e uma prévia com valores reconhecidos como sensíveis mascarados. O link abre o local no GitLab, sujeito às permissões do GitLab. A consulta segue os projetos e grupos configurados na conexão e o escopo de repositórios do usuário.

- Use a **busca indexada** para consultar vários repositórios em lotes de até oito. Ela requer busca avançada ou exata habilitada no GitLab. O texto normal de contexto é enviado à API GitLab. [GitLab Search API](https://docs.gitlab.com/api/search/#scope-blobs)
- Use a **busca direta** em um repositório quando a busca indexada estiver indisponível ou quando o termo for um possível segredo. Nesse modo, a frase fica no DefectMy e só o arquivo da branch é solicitado ao GitLab. A busca lê arquivos UTF-8 de até 256 KiB em um ZIP de até 12 MiB, sem extrair arquivos em disco. Resultados parciais ficam identificados. [GitLab Repositories API](https://docs.gitlab.com/api/repositories/)
- A tela **Vazamentos** mostra os achados já importados de `Gitleaks Scan`, `GitLab Secret Detection Report` e `Trufflehog Scan`, com filtros para AWS e achados abertos. Uma fonte GitLab pode importar um artefato existente. Para importação manual, cadastre uma fonte com o parser correspondente e envie o relatório. Nas novas importações, esses parsers descartam credenciais, trechos brutos e mensagens de commit. O armazenamento conserva a localização e dados úteis para triagem. No Gitleaks, gere um relatório JSON e mantenha o acesso a esse artefato restrito. [Documentação do Gitleaks](https://github.com/gitleaks/gitleaks)

A busca consulta a versão atual da branch principal. Para uma exposição removida da branch, consulte o relatório histórico do scanner, que pode incluir o commit de origem. O DefectMy analisa os relatórios informados e mantém as permissões por repositório.

## Referências

- [Release do DefectDojo Community](https://github.com/DefectDojo/django-DefectDojo/releases/tag/3.5.400)
- [API de artefatos GitLab](https://docs.gitlab.com/api/job_artifacts/)
- [APIs de exportação Tenable VM e WAS](https://developer.tenable.com/docs/vm-and-was-integrations)
- [Autenticação Vanta](https://developer.vanta.com/docs/quickstart/manage-vanta)
- [API de tickets Movidesk](https://atendimento.movidesk.com/kb/pt-br/article/256/movidesk-ticket-api)
