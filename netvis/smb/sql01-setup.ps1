# Phase 13.4 SQL01: SQL Server 2022 Express (free) as LAB\svc_sql on TCP 1433 (matches svc_sql's SPN
# MSSQLSvc/SQL01:1433), Windows authentication only, login auditing of failed and successful logins (Application log
# and ERRORLOG), and a made-up database Fabrikam_Ops with Customers and Payroll. The svc_sql password is read from SSM
# into memory only. Undo: uninstall "Microsoft SQL Server 2022" from Programs and Features.
$ErrorActionPreference = 'Stop'
$w = 'C:\ProgramData\Cylon\sql'; New-Item -ItemType Directory -Force $w | Out-Null
$inst = 'SQLEXPRESS'
if (-not (Get-Service "MSSQL`$$inst" -EA 0)) {
  [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
  Invoke-WebRequest 'https://go.microsoft.com/fwlink/p/?linkid=2216019' -OutFile "$w\SQL2022-SSEI-Expr.exe" -UseBasicParsing
  "bootstrapper sha256 $((Get-FileHash "$w\SQL2022-SSEI-Expr.exe").Hash) signer $((Get-AuthenticodeSignature "$w\SQL2022-SSEI-Expr.exe").SignerCertificate.Subject)"
  if ((Get-AuthenticodeSignature "$w\SQL2022-SSEI-Expr.exe").Status -ne 'Valid') { throw 'bootstrapper signature not valid' }
  Start-Process "$w\SQL2022-SSEI-Expr.exe" -ArgumentList '/ACTION=Download', "/MEDIAPATH=$w\media", '/MEDIATYPE=Core', '/QUIET' -Wait
  $pkg = Get-ChildItem "$w\media" -Filter 'SQLEXPR*.exe' | Select-Object -First 1
  if ((Get-AuthenticodeSignature $pkg.FullName).Status -ne 'Valid') { throw 'package signature not valid' }
  Start-Process $pkg.FullName -ArgumentList "/x:$w\setup", '/q' -Wait
  $pw = (Get-SSMParameter -Name /cylon-lab/ad/svc_sql -WithDecryption $true -Region us-east-2).Value
  $p = Start-Process "$w\setup\SETUP.EXE" -PassThru -Wait -ArgumentList @('/Q', '/ACTION=Install', '/FEATURES=SQLEngine',
    "/INSTANCENAME=$inst", '/SQLSVCACCOUNT=LAB\svc_sql', "/SQLSVCPASSWORD=`"$pw`"", '/SQLSVCSTARTUPTYPE=Automatic',
    '/SQLSYSADMINACCOUNTS="LAB\SQL-Admins" "BUILTIN\Administrators"', '/TCPENABLED=1', '/IACCEPTSQLSERVERLICENSETERMS',
    '/UPDATEENABLED=0')
  $pw = $null
  "setup exit $($p.ExitCode)"
}
# TCP 1433 static, login auditing = failed and successful (AuditLevel 3)
$key = (Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server' | ? { $_.PSChildName -like "MSSQL*.$inst" }).PSPath
Set-ItemProperty "$key\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" TcpDynamicPorts ''
Set-ItemProperty "$key\MSSQLServer\SuperSocketNetLib\Tcp\IPAll" TcpPort '1433'
Set-ItemProperty "$key\MSSQLServer" AuditLevel 3 -Type DWord
Restart-Service "MSSQL`$$inst" -Force
if (-not (Get-NetFirewallRule -DisplayName 'SQL Server 1433' -EA 0)) {
  New-NetFirewallRule -DisplayName 'SQL Server 1433' -Direction Inbound -Protocol TCP -LocalPort 1433 -Action Allow | Out-Null }
Start-Sleep 10
$cn = New-Object Data.SqlClient.SqlConnection 'Server=localhost,1433;Integrated Security=SSPI;Database=master;Connect Timeout=30'
$cn.Open()
function Q($sql) { $c = $cn.CreateCommand(); $c.CommandText = $sql; $c.CommandTimeout = 120; [void]$c.ExecuteNonQuery() }
Q "IF DB_ID('Fabrikam_Ops') IS NULL CREATE DATABASE Fabrikam_Ops"
$cn.ChangeDatabase('Fabrikam_Ops')
Q @"
IF OBJECT_ID('dbo.Customers') IS NULL CREATE TABLE dbo.Customers (CustomerID int IDENTITY PRIMARY KEY, Company nvarchar(100),
  Contact nvarchar(100), Phone varchar(20), City nvarchar(50), State char(2), AccountManager nvarchar(100), CreditLimit money, Note nvarchar(200));
IF OBJECT_ID('dbo.Payroll') IS NULL CREATE TABLE dbo.Payroll (EmployeeID int IDENTITY PRIMARY KEY, FullName nvarchar(100), Department nvarchar(50),
  Title nvarchar(100), AnnualSalary money, BankLast4 char(4), PayGroup varchar(10), Note nvarchar(200));
"@
$c = $cn.CreateCommand(); $c.CommandText = 'SELECT COUNT(*) FROM dbo.Customers'; if ([int]$c.ExecuteScalar() -eq 0) {
  $r = New-Object Random 41
  $co = 'Contoso','Northwind','Tailspin','Litware','Adventure Works','Wide World','Proseware','Lucerne','Alpine','Coho','Fourth Coffee','Margie Travel','Trey Research','Woodgrove','Wingtip','Humongous'
  $kind = 'Supply','Logistics','Foods','Manufacturing','Retail','Partners','Labs','Group'
  $fn = 'James','Mary','Robert','Linda','Michael','Susan','William','Karen','Thomas','Lisa','Daniel','Sarah','Paul','Laura'
  $ln = 'Miller','Moore','Taylor','Anderson','Thomas','Jackson','Martin','Thompson','Garcia','Martinez','Robinson','Lewis'
  $city = @(('Columbus','OH'),('Austin','TX'),('Denver','CO'),('Raleigh','NC'),('Portland','OR'),('Madison','WI'),('Tampa','FL'),('Omaha','NE'))
  $am = 'Joseph Clark','Jennifer Smith','Kenneth Taylor','Amanda Davis'
  for ($i = 1; $i -le 200; $i++) {
    $ct = $city[$r.Next($city.Count)]
    Q ("INSERT dbo.Customers (Company,Contact,Phone,City,State,AccountManager,CreditLimit,Note) VALUES (N'{0} {1}',N'{2} {3}','555-01{4:00}',N'{5}','{6}',N'{7}',{8},N'Fictional sample data')" -f $co[$r.Next($co.Count)], $kind[$r.Next($kind.Count)], $fn[$r.Next($fn.Count)], $ln[$r.Next($ln.Count)], $r.Next(100), $ct[0], $ct[1], $am[$r.Next($am.Count)], (1000 * $r.Next(5, 250)))
  }
  $depts = 'Executive','Finance','HR','IT','Sales','Marketing','Operations','Engineering'
  for ($i = 1; $i -le 80; $i++) {
    Q ("INSERT dbo.Payroll (FullName,Department,Title,AnnualSalary,BankLast4,PayGroup,Note) VALUES (N'{0} {1}',N'{2}',N'Staff',{3},'{4:0000}','{5}',N'Fictional sample data')" -f $fn[$r.Next($fn.Count)], $ln[$r.Next($ln.Count)], $depts[$r.Next($depts.Count)], (1000 * $r.Next(38, 190)), $r.Next(10000), @('BIWEEKLY','MONTHLY')[$r.Next(2)])
  }
}
Q "IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'LAB\GG_Finance') CREATE LOGIN [LAB\GG_Finance] FROM WINDOWS"
Q "IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'LAB\GG_Finance') BEGIN CREATE USER [LAB\GG_Finance] FOR LOGIN [LAB\GG_Finance]; ALTER ROLE db_datareader ADD MEMBER [LAB\GG_Finance] END"
Q "IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name = 'LAB\GG_Sales') CREATE LOGIN [LAB\GG_Sales] FROM WINDOWS"
Q "IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'LAB\GG_Sales') CREATE USER [LAB\GG_Sales] FOR LOGIN [LAB\GG_Sales]"
Q "GRANT SELECT ON dbo.Customers TO [LAB\GG_Sales]"
$c = $cn.CreateCommand(); $c.CommandText = "SELECT (SELECT COUNT(*) FROM dbo.Customers), (SELECT COUNT(*) FROM dbo.Payroll), SERVERPROPERTY('ProductVersion'), (SELECT service_account FROM sys.dm_server_services WHERE servicename LIKE 'SQL Server (%')"
$rd = $c.ExecuteReader(); [void]$rd.Read(); "customers $($rd[0]) payroll $($rd[1]) version $($rd[2]) runs as $($rd[3])"; $rd.Close(); $cn.Close()
