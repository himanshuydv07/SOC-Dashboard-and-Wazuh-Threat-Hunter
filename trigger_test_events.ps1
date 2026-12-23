# Generates harmless, REAL security events on the monitored Windows endpoint
# so the live dashboard has fresh alerts to show.  Run PowerShell AS ADMINISTRATOR
# on the machine that runs the Wazuh agent (your own lab PC only).
#   1) failed logons  -> Windows event 4625 -> Wazuh "Logon failure" alerts (brute-force TTP)
#   2) file add/change/delete in a monitored folder -> File Integrity Monitoring alerts
# Exact rule IDs depend on your Wazuh ruleset; expect alerts within ~1-2 minutes.
Write-Host "Generating failed logon attempts..."
1..6 | ForEach-Object { net use \\localhost\IPC$ /user:wazuh_demo_fake_user "WrongPass$_!" 2>$null | Out-Null; Start-Sleep -Milliseconds 400 }

$dir = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp"
$f   = Join-Path $dir "wazuh_demo_test.txt"
Write-Host "File integrity test in $dir"
"created $(Get-Date)" | Out-File $f; Start-Sleep -Seconds 2
"modified $(Get-Date)" | Out-File $f -Append; Start-Sleep -Seconds 2
Remove-Item $f -Force
Write-Host "Done. Watch the dashboard (refresh) for new alerts. Syscheck may report within the scan/realtime delay."
