# Remove o AdGuard Home deste PC: servico, regras de firewall e a pasta .\adguard (inclui o log bruto).
# NAO apaga o banco (dnslog.db) nem o dashboard: apague voce, se quiser.
# ANTES: volte o DNS do roteador para o padrao, senao a rede fica sem resolucao de nomes.
# EXECUTE COMO ADMINISTRADOR:
#   powershell -ExecutionPolicy Bypass -File .\uninstall-adguard.ps1

$root = $PSScriptRoot
$dir  = Join-Path $root 'adguard'
$exe  = Join-Path $dir 'AdGuardHome.exe'

if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Abra o PowerShell como Administrador e rode de novo.'
}

# 1. Para e remove o servico
if (Test-Path $exe) {
    & $exe -s stop
    & $exe -s uninstall
}
Get-Process AdGuardHome -ErrorAction SilentlyContinue | Stop-Process -Force

# 2. Remove as regras de firewall (as do script e as que o Windows cria sozinho para o executavel)
foreach ($n in 'AdGuard Home DNS (UDP)', 'AdGuard Home DNS (TCP)', 'adguardhome.exe') {
    Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}

# 3. Apaga a pasta do programa (o AdGuard trava as permissoes dela; toma posse pelo SID, independe do idioma)
if (Test-Path $dir) {
    icacls $dir /setowner '*S-1-5-32-544' /T /C | Out-Null
    icacls $dir /reset /T /C | Out-Null
    Remove-Item $dir -Recurse -Force
}

Write-Host "`nAdGuard removido (servico, firewall e pasta)."
