# home-network-dns-monitor

Monitor de rede doméstica que mostra **quais sites e serviços os aparelhos de casa consultam**, usando um servidor DNS local (AdGuard Home), um banco SQLite e um dashboard HTML que roda só no seu computador.

Projeto pessoal, feito como estudo de redes e privacidade. Usa apenas a biblioteca padrão do Python.

![Dashboard com dados fictícios](docs/dashboard.png)

> A imagem usa dados fictícios gerados por `demo.py`.

## O que faz

- **Registra as consultas DNS** de todos os aparelhos que usam o seu servidor DNS: aparelho, horário, domínio, IPs de destino, cadeia de CNAMEs, tempo de resposta e se a consulta foi bloqueada.
- **Classifica o que viu**: mapeia ~200 domínios para app e categoria (streaming, redes sociais, jogos, trabalho...) e separa o **tráfego automático** (telemetria, atualizações, certificados, DNS) do **acesso humano**.
- **Inventário de aparelhos** por varredura da rede (ping + tabela ARP): IP, MAC, fabricante (pela lista IEEE), se o MAC é aleatório, quando foi visto. Funciona também para aparelhos que não usam o seu DNS.
- **Nomes por MAC**: o nome acompanha o aparelho quando o roteador troca o IP dele.
- **Alertas** (sinais para investigar, não veredito): nomes de domínio com aparência aleatória, consultas em intervalo regular, muitas consultas falhando, domínios novos, atividade de madrugada, rastreamento de TV (ACR), telemetria de fabricante e "pontos cegos" (aparelho na rede que não aparece no DNS).
- **Dashboard** com horários de uso, mapa de calor por dia e hora, ranking de apps e categorias, aparelhos e alertas. Os filtros são aplicados no navegador.

## Como funciona

```
 aparelhos ──DNS──► AdGuard Home (PC, serviço do Windows) ──► DNS público (DoH)
                          │ API local (127.0.0.1:3000)
                          ▼
                    dnslog.py sync ──► dnslog.db (SQLite) ◄── netscan.py (ping + ARP)
                                              │
                                              ▼
                                     dashboard.py ──► dashboard.html (local)
```

O roteador entrega o IP do PC como servidor DNS aos aparelhos. O AdGuard Home responde, bloqueia anúncios e rastreadores, e guarda o histórico. O `dnslog.py` importa esse histórico para o SQLite, e o `dashboard.py` gera uma página estática com os dados embutidos.

## Limites (leia antes de usar)

- **Só enxerga DNS**: o domínio e o IP de destino. Não vê páginas, caminhos de URL nem conteúdo. Com HTTPS isso não é possível sem interceptar o tráfego, e este projeto **não** faz isso.
- **Aparelhos com DNS privado** (DoT/DoH, comum em Android) ou DNS fixo **não aparecem no log**. O inventário os mostra como presentes, com 0 consultas.
- O PC precisa ficar **ligado** para a casa ter DNS. Configure um DNS secundário no roteador se quiser que a internet continue sem ele (o que reduz o que é registrado).
- Classificações de "automático" e "humano" são **estimativas** por lista de domínios e palavras-chave.
- Os MACs aleatórios dos celulares são **por nome de rede Wi-Fi**: o mesmo aparelho pode aparecer com dois MACs se as redes 2.4 GHz e 5 GHz tiverem nomes diferentes.

## Requisitos

- Windows 10/11 (o inventário usa `ping`, `arp` e PowerShell)
- Python 3.11+ (sem dependências externas)
- [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome/releases) para Windows (amd64)
- Acesso ao painel do roteador para trocar o DNS entregue por DHCP

## Instalação

**1. Baixar o AdGuard Home** da página de releases, conferir o checksum (`checksums.txt` da mesma release) e extrair para `adguard\` dentro desta pasta, de modo que exista `adguard\AdGuardHome.exe`.

**2. Instalar como serviço** (PowerShell **como administrador**):

```powershell
powershell -ExecutionPolicy Bypass -File .\install-adguard.ps1
```

O script instala e inicia o serviço, deixa o painel **apenas em `127.0.0.1:3000`**, abre a porta 53 no firewall **só para a rede local** e gera uma senha aleatória em `adguard-admin-password.txt`.

> Não execute o `AdGuardHome.exe` antes como usuário comum: ele restringe as permissões das próprias pastas a administradores e você perde acesso a elas.

**3. Apontar o roteador para o PC.** No painel do roteador, mude o DNS entregue por DHCP para o IP do PC. Se possível, reserve esse IP para o PC no roteador. Depois reconecte os aparelhos.

**4. Baixar a lista de fabricantes (uma vez):**

```powershell
python fetch_oui.py
```

**5. Primeira coleta:**

```powershell
python dnslog.py sync
python netscan.py
python dashboard.py        # gera dashboard.html; abra no navegador
```

**6. Agendar (opcional)**, para manter tudo atualizado enquanto o PC estiver ligado e logado:

```powershell
schtasks /Create /TN "DnsMonitor-Sync" /SC HOURLY /TR "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"C:\caminho\sync-task.ps1\""
schtasks /Create /TN "DnsMonitor-Scan" /SC MINUTE /MO 15 /TR "powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -File \"C:\caminho\scan-task.ps1\""
```

## Uso

```powershell
python dnslog.py top --by app --human            # o que mais se acessa, sem tráfego automático
python dnslog.py top --device "Celular" --days 1 # ranking de um aparelho (nome, IP ou MAC)
python dnslog.py hours --device "Notebook"       # uso por hora do dia
python dnslog.py devices                         # aparelhos, MACs e volume
python dnslog.py name AA-BB-CC-DD-EE-FF "Celular da sala" --kind celular
python dnslog.py ip 203.0.113.10                 # a que domínio um IP de destino correspondeu
```

Variáveis de ambiente opcionais: `ADGUARD_URL`, `ADGUARD_USER`, `ADGUARD_PASSWORD` (se não houver, usa `adguard-admin-password.txt`).

Para adicionar serviços ao mapeamento, edite a lista `SEED` em `dnslog.py`: `(domínio, app, categoria, 1 = automático | 0 = acesso humano)`.

## Teste sem instalar nada

```powershell
python fetch_oui.py   # opcional, só para a varredura real
python demo.py        # gera dados FICTÍCIOS e o dashboard.html
```

O `demo.py` se recusa a sobrescrever um `dnslog.db` existente, a não ser com `--force`.

Testes (sem dependências) e o que o CI roda em Ubuntu e Windows:

```powershell
python -m unittest discover -s tests -v
```

## Privacidade e uso responsável

Estes dados mostram a **rotina de cada pessoa da casa**. Use só na **sua própria rede**, **avise quem mora com você** que o registro existe e mantenha o banco e o dashboard apenas no seu computador (eles estão no `.gitignore` por isso). Este projeto não contorna o DNS privado dos aparelhos nem desvia o tráfego deles (sem ARP spoofing, sem interceptação de HTTPS). Apague os dados quando o estudo terminar.

## Remover

Volte o DNS do roteador ao padrão **primeiro**, depois rode como administrador:

```powershell
powershell -ExecutionPolicy Bypass -File .\uninstall-adguard.ps1
```

Ele remove o serviço, as regras de firewall e a pasta `adguard\`. O banco e o dashboard ficam para você apagar.

## Arquivos

| Arquivo | Função |
|---|---|
| `dnslog.py` | Importa do AdGuard para o SQLite, classifica domínios e responde consultas pela linha de comando |
| `netscan.py` | Inventário da rede (ping + ARP), fabricante pelo MAC |
| `dashboard.py` / `dashboard.template.html` | Gera o dashboard e calcula os alertas |
| `fetch_oui.py` | Baixa a lista de fabricantes do IEEE |
| `demo.py` | Dados fictícios para testar |
| `install-adguard.ps1` / `uninstall-adguard.ps1` | Instala e remove o AdGuard Home (administrador) |
| `sync-task.ps1` / `scan-task.ps1` | Scripts para as tarefas agendadas |

## Status

Experimento concluído. Desenvolvido e testado no Windows 11 com Python 3.13 e AdGuard Home (versão estável de dezembro de 2026). Os scripts `.ps1` foram ajustados para este repositório (caminhos relativos, senha gerada na instalação) depois do uso real e **não foram reexecutados de ponta a ponta**; revise antes de rodar como administrador.

Não há licença definida. Adicione uma, se quiser permitir o reuso.
