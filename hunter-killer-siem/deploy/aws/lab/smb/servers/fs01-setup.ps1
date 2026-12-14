# Phase 13.4 FS01: department shares for the made-up company Fabrikam, NTFS rights from the AD groups made by
# seed-ad.ps1 (DL_Share_<Dept>_RW), and about 200 fictional documents. Matches the Drive Maps GPO
# (\\FS01\<Dept> as S:, \\FS01\Public as P:). Safe to run again. Undo: Remove-SmbShare each share, delete C:\Shares.
$ErrorActionPreference = 'Stop'
Install-WindowsFeature FS-FileServer | Out-Null
$depts = 'Executive','Finance','HR','IT','Sales','Marketing','Operations','Engineering'
$root = 'C:\Shares'; New-Item -ItemType Directory -Force $root | Out-Null
function Share($name, $path, $grant) {
  New-Item -ItemType Directory -Force $path | Out-Null
  & icacls $path /inheritance:r /grant:r 'SYSTEM:(OI)(CI)F' 'BUILTIN\Administrators:(OI)(CI)F' 'LAB\IT-ServerAdmins:(OI)(CI)F' "${grant}:(OI)(CI)M" | Out-Null
  if (-not (Get-SmbShare -Name $name -EA 0)) { New-SmbShare -Name $name -Path $path -FullAccess 'Everyone' -FolderEnumerationMode AccessBased | Out-Null }
  "share $name -> $path ($grant modify)"
}
foreach ($d in $depts) { Share $d "$root\$d" "LAB\DL_Share_${d}_RW" }
Share 'Public' "$root\Public" 'LAB\Domain Users'

Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
function Zip($file, $parts) {
  if (Test-Path $file) { return }
  $z = [IO.Compression.ZipFile]::Open($file, 'Create')
  foreach ($k in $parts.Keys) { $e = $z.CreateEntry($k); $w = New-Object IO.StreamWriter($e.Open()); $w.Write($parts[$k]); $w.Close() }
  $z.Dispose()
}
$ct = '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
function Docx($file, [string[]]$lines) {
  $body = ($lines | % { '<w:p><w:r><w:t xml:space="preserve">' + [Security.SecurityElement]::Escape($_) + '</w:t></w:r></w:p>' }) -join ''
  Zip $file @{
    '[Content_Types].xml' = $ct + '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
    '_rels/.rels' = '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>'
    'word/document.xml' = '<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>' + $body + '</w:body></w:document>' }
}
function Xlsx($file, $rows) {
  $sd = ''; for ($r = 0; $r -lt $rows.Count; $r++) { $sd += '<row r="' + ($r + 1) + '">' + (($rows[$r] | % { '<c t="inlineStr"><is><t>' + [Security.SecurityElement]::Escape([string]$_) + '</t></is></c>' }) -join '') + '</row>' }
  Zip $file @{
    '[Content_Types].xml' = $ct + '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'
    '_rels/.rels' = '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    'xl/workbook.xml' = '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    'xl/_rels/workbook.xml.rels' = '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'
    'xl/worksheets/sheet1.xml' = '<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>' + $sd + '</sheetData></worksheet>' }
}
$rnd = New-Object Random 13
$topics = @{
  Executive = 'Board minutes','Strategy plan','Acquisition notes','Quarterly review'
  Finance = 'Budget','Invoice register','Expense report','Forecast'
  HR = 'Onboarding checklist','Benefits summary','Interview notes','Policy update'
  IT = 'Server inventory','Change request','Backup report','Network notes'
  Sales = 'Pipeline','Customer proposal','Price list','Call notes'
  Marketing = 'Campaign brief','Brand guide','Event plan','Content calendar'
  Operations = 'Shipping schedule','Vendor list','Inventory count','Warehouse SOP'
  Engineering = 'Design spec','Test report','Bill of materials','Change notice'
}
$n = 0
foreach ($d in $depts + 'Public') {
  $t = if ($d -eq 'Public') { 'Company holiday list','Office map','Lunch menu','Welcome guide' } else { $topics[$d] }
  for ($i = 1; $i -le 22; $i++) {
    $title = $t[$i % $t.Count]; $q = 'Q' + (1 + $i % 4); $y = 2025 + ($i % 2)
    $base = "$root\$d\$title $y $q v$i"
    $note = "Fabrikam (fictional company, Cylon lab sample data). $d - $title, $q $y."
    switch ($i % 3) {
      0 { Docx "$base.docx" @($note, "Owner: $d team.", "Status: draft $i.", 'Nothing in this document is real.') }
      1 { Xlsx "$base.xlsx" (@(,@('Item','Amount','Owner')) + (1..8 | % { ,@("Line $_", ($rnd.Next(100, 99999)), $d) })) }
      2 { if (-not (Test-Path "$base.txt")) { Set-Content "$base.txt" "$note`r`nItem count: $($rnd.Next(5,400))`r`nPrepared by the $d team." } }
    }
    $n++
  }
}
"documents: $n"
Get-SmbShare | ? { $_.Path -like 'C:\Shares*' } | % { "$($_.Name) $((Get-ChildItem $_.Path).Count) files" }
