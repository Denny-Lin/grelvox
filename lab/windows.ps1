# Turns on the usual services of a Windows server and writes down the exact versions.
$ErrorActionPreference = 'Continue'
New-Item -ItemType Directory -Force work | Out-Null
Install-WindowsFeature Web-Server, Web-Ftp-Server, DNS | Out-Null
Set-ItemProperty 'HKLM:\System\CurrentControlSet\Control\Terminal Server' fDenyTSConnections 0
Set-Service TermService -StartupType Manual
Start-Service TermService, W3SVC, DNS, LanmanServer
Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
Import-Module WebAdministration
New-WebFtpSite -Name lab -Port 21 -PhysicalPath C:\inetpub -Force | Out-Null
Get-Service ssh*, sshd*, MSSQL*, MySQL*, postgres* | Format-Table Name, Status -AutoSize
Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null
Start-Service sshd
choco install nmap -y --no-progress | Select-Object -Last 3
choco install sql-server-express -y --no-progress | Select-Object -Last 5
$key = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server' | Where-Object PSChildName -Match '^MSSQL\d+\.' | Select-Object -First 1
if ($key) {
    $tcp = "Registry::$($key.Name)\MSSQLServer\SuperSocketNetLib\Tcp"
    Set-ItemProperty $tcp Enabled 1
    Set-ItemProperty "$tcp\IPAll" TcpPort 1433
    Set-ItemProperty "$tcp\IPAll" TcpDynamicPorts ''
    Get-Service 'MSSQL$*' | Restart-Service -Force
}
New-NetFirewallRule -DisplayName lab -Direction Inbound -Action Allow -Protocol TCP -LocalPort Any | Out-Null
$v = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$ip = (Get-NetIPAddress -AddressFamily IPv4 | Where-Object IPAddress -NotLike '127.*' | Select-Object -First 1).IPAddress
"$ip $($v.ProductName -replace ' ', '-')" | Out-File -Encoding ascii work/hosts
$files = 'C:\Windows\System32\drivers\http.sys', 'C:\Windows\System32\dns.exe', 'C:\Windows\System32\termsrv.dll', 'C:\Windows\System32\drivers\srv2.sys', 'C:\Windows\System32\OpenSSH\sshd.exe'
$files += (Get-ChildItem 'C:\Program Files\Microsoft SQL Server\MSSQL*\MSSQL\Binn\sqlservr.exe' -ErrorAction SilentlyContinue).FullName
$(
    "$($v.ProductName) $($v.CurrentBuild).$($v.UBR)"
    foreach ($f in $files) { if ($f -and (Test-Path $f)) { "$f $((Get-Item $f).VersionInfo.FileVersionRaw)" } }
    Get-HotFix | Format-Table HotFixID, InstalledOn -AutoSize | Out-String
    'Lockout:'; net accounts
    Get-NetTCPConnection -State Listen | Sort-Object LocalPort -Unique | ForEach-Object { "$($_.LocalPort) $((Get-Process -Id $_.OwningProcess).ProcessName)" }
) | Tee-Object work/truth.txt
