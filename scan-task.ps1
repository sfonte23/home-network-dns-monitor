# Varre a rede local (inventario de aparelhos por MAC) e regenera o dashboard. Feito para rodar agendado (ver README).
Set-Location $PSScriptRoot
$py = (Get-Command python -ErrorAction Stop).Source
"$(Get-Date -Format s)  $(& $py netscan.py 2>&1)" | Add-Content scan.log
& $py dashboard.py *> $null
