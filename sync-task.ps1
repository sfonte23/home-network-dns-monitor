# Importa o historico do AdGuard Home para o banco e regenera o dashboard. Feito para rodar agendado (ver README).
Set-Location $PSScriptRoot
$py = (Get-Command python -ErrorAction Stop).Source
"$(Get-Date -Format s)  $(& $py dnslog.py sync 2>&1)" | Add-Content sync.log
"$(Get-Date -Format s)  $(& $py dashboard.py 2>&1)" | Add-Content sync.log
