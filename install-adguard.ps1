# Instala o AdGuard Home como servico do Windows e faz a configuracao inicial.
# Pre-requisito: o AdGuardHome.exe ja deve estar em .\adguard\ (veja o README, passo 1).
# EXECUTE COMO ADMINISTRADOR:
#   powershell -ExecutionPolicy Bypass -File .\install-adguard.ps1

$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$dir  = Join-Path $root 'adguard'
$exe  = Join-Path $dir 'AdGuardHome.exe'
$pwFile = Join-Path $root 'adguard-admin-password.txt'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Abra o PowerShell como Administrador e rode de novo.'
}
if (-not (Test-Path $exe)) {
    throw "AdGuardHome.exe nao encontrado em $dir. Baixe e extraia primeiro (README, passo 1)."
}

# Senha do painel: gera uma aleatoria na primeira vez e guarda em arquivo (ignorado pelo git).
if (-not (Test-Path $pwFile)) {
    $bytes = New-Object byte[] 12
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    [Convert]::ToBase64String($bytes).Replace('+','A').Replace('/','b').TrimEnd('=') | Set-Content -NoNewline $pwFile
}
$pw = (Get-Content $pwFile -Raw).Trim()

# 1. Instala e inicia como servico (sobe junto com o Windows).
#    Importante: rode como servico/administrador. Se o AdGuard for executado antes como usuario comum,
#    ele restringe as permissoes das pastas dele a administradores.
& $exe -s install
& $exe -s start
Start-Sleep -Seconds 5

# 2. Configuracao inicial: painel so em localhost:3000, DNS na porta 53 para a rede.
$body = @{
    web      = @{ ip = '127.0.0.1'; port = 3000 }
    dns      = @{ ip = '0.0.0.0';   port = 53 }
    username = 'admin'
    password = $pw
} | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri 'http://127.0.0.1:3000/control/install/configure' -Body $body -ContentType 'application/json'

# 3. Libera a porta 53 no firewall apenas para a rede local.
New-NetFirewallRule -DisplayName 'AdGuard Home DNS (UDP)' -Direction Inbound -Protocol UDP -LocalPort 53 -RemoteAddress LocalSubnet -Action Allow -ErrorAction SilentlyContinue | Out-Null
New-NetFirewallRule -DisplayName 'AdGuard Home DNS (TCP)' -Direction Inbound -Protocol TCP -LocalPort 53 -RemoteAddress LocalSubnet -Action Allow -ErrorAction SilentlyContinue | Out-Null

Write-Host "`nPronto. Painel: http://127.0.0.1:3000  usuario: admin  senha em: $pwFile"
Write-Host 'Proximo passo: apontar o DNS do roteador para o IP deste PC (README, passo 3).'
