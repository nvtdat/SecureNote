# Kiem thu end-to-end cho CLI client (upload, list, download, delete) voi server THAT.
#
# Dieu kien:
#   1. Server dang chay (go run ./server) va da co API notes.
#   2. Chay tu thu muc goc repo (thu muc chua project_02_src):
#        powershell -ExecutionPolicy Bypass -File .\project_02_test\test_client_notes.ps1
#   3. Tuy chon:
#        -Server "http://localhost:8080"
#        -DbPath ".\project_02_src\data.db"   (file DB cua server, de kiem tra khong lo noi dung)
#
# Script build client ra file tam va dung thu muc session rieng (SN_HOME),
# nen KHONG dong vao session that cua ban. Script chi kiem tra ma thoat (exit code),
# noi dung file (SHA-256) va du lieu trong DB, khong phu thuoc cau chu in ra cua client.

param(
  [string]$Server = "http://localhost:8080",
  [string]$DbPath = ".\project_02_src\data.db"
)

$ErrorActionPreference = "Stop"
$global:pass = 0; $global:fail = 0

function Assert($name, $cond, $detail = "") {
  if ($cond) { Write-Host "PASS  $name" -ForegroundColor Green; $global:pass++ }
  else       { Write-Host "FAIL  $name  $detail" -ForegroundColor Red; $global:fail++ }
}

if (-not (Test-Path ".\project_02_src\go.mod")) {
  Write-Host "Khong thay project_02_src\go.mod. Hay chay script tu thu muc goc repo." -ForegroundColor Red
  exit 1
}
try { $null = Invoke-WebRequest "$Server/ping" -UseBasicParsing -TimeoutSec 5 }
catch {
  Write-Host "Khong ket noi duoc server $Server. Hay chay: go run ./server" -ForegroundColor Red
  exit 1
}

$n      = Get-Random -Minimum 10000 -Maximum 99999
$work   = Join-Path $env:TEMP "sn-notes-test-$n"
$exe    = Join-Path $work "client.exe"
$homeA  = Join-Path $work "home-alice"
$homeB  = Join-Path $work "home-bob"
New-Item -ItemType Directory -Force -Path $work, $homeA, $homeB | Out-Null

Write-Host "Build client..." -ForegroundColor Cyan
go -C project_02_src build -o $exe ./client
if ($LASTEXITCODE -ne 0) { Write-Host "Build that bai." -ForegroundColor Red; exit 1 }
Assert "Build client thanh cong" (Test-Path $exe)

$env:SN_SERVER = $Server

# Chay client; $stdin la chuoi gui vao stdin (mat khau), hoac $null.
function Run($stdin, [string[]]$cmdArgs) {
  $old = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  if ($null -ne $stdin) { $out = $stdin | & $exe @cmdArgs 2>&1 | Out-String }
  else                  { $out = & $exe @cmdArgs 2>&1 | Out-String }
  $code = $LASTEXITCODE
  $ErrorActionPreference = $old
  return @{ Code = $code; Out = $out }
}

# Lay danh sach ghi chu truc tiep tu server (dung token trong session cua client).
function ServerNotes($homeDir) {
  $sess = Get-Content (Join-Path $homeDir "session.json") -Raw | ConvertFrom-Json
  $r = Invoke-RestMethod "$Server/notes" -Headers @{ Authorization = "Bearer $($sess.token)" }
  if ($null -eq $r.notes) { return ,@() }
  return ,@($r.notes)
}

function Sha($path) { (Get-FileHash -Algorithm SHA256 -Path $path).Hash }

$pw    = "matkhau12345"
$pwTwo = "$pw`n$pw"            # gui 2 dong cho an toan (neu client hoi xac nhan)
$alice = "alice$n"; $bob = "bob$n"

# --- file mau ---
$marker  = "BI-MAT-SO-MOT-$n"
$textF   = Join-Path $work "ghichu-$n.txt"
[IO.File]::WriteAllText($textF, "Day la noi dung rat bi mat: $marker. Khong ai duoc doc.", [Text.Encoding]::ASCII)
$binF    = Join-Path $work "nhiphan-$n.bin"
$bytes   = New-Object byte[] 5000
(New-Object Random).NextBytes($bytes)
[IO.File]::WriteAllBytes($binF, $bytes)
$textHash = Sha $textF
$binHash  = Sha $binF

Write-Host "`n== TAO TAI KHOAN ==" -ForegroundColor Cyan
$env:SN_HOME = $homeA
$r = Run $pwTwo @("register", $alice)
Assert "Dang ky alice" ($r.Code -eq 0) $r.Out
$r = Run $pw @("login", $alice)
Assert "Dang nhap alice" ($r.Code -eq 0) $r.Out
if ($r.Code -ne 0) { Write-Host "Khong dang nhap duoc, dung lai." -ForegroundColor Red; exit 1 }

Write-Host "`n== UPLOAD / LIST ==" -ForegroundColor Cyan
$r = Run $pwTwo @("upload", $textF)
Assert "Upload file van ban -> exit 0" ($r.Code -eq 0) $r.Out
$notes = ServerNotes $homeA
Assert "Server co dung 1 ghi chu" ($notes.Count -eq 1)
$textId = $notes[0].note_id
Assert "Ten file tren server khop" ($notes.Count -ge 1 -and $notes[0].filename -eq (Split-Path $textF -Leaf)) ($notes[0].filename)
$r = Run $null @("list")
Assert "client list -> exit 0 va co ten file" ($r.Code -eq 0 -and $r.Out -match [regex]::Escape((Split-Path $textF -Leaf))) $r.Out

Write-Host "`n== SERVER KHONG THAY NOI DUNG ==" -ForegroundColor Cyan
if (Test-Path $DbPath) {
  $fs = [IO.File]::Open((Resolve-Path $DbPath), [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
  $ms = New-Object IO.MemoryStream
  $fs.CopyTo($ms); $fs.Close()
  $dbText = [Text.Encoding]::GetEncoding(28591).GetString($ms.ToArray())
  Assert "Cau bi mat trong file KHONG xuat hien trong data.db" (-not $dbText.Contains($marker))
  Assert "Mat khau KHONG xuat hien trong data.db" (-not $dbText.Contains($pw))
} else {
  Write-Host "SKIP  khong thay $DbPath (dung -DbPath de chi dung duong dan file DB)" -ForegroundColor Yellow
}

Write-Host "`n== DOWNLOAD ==" -ForegroundColor Cyan
$out1 = Join-Path $work "tai-ve-1.txt"
$r = Run $pwTwo @("download", "-o", $out1, $textId)
Assert "Download dung mat khau -> exit 0" ($r.Code -eq 0) $r.Out
Assert "Noi dung tai ve giong het file goc (SHA-256)" ((Test-Path $out1) -and (Sha $out1) -eq $textHash)

$out2 = Join-Path $work "tai-ve-sai-mk.txt"
$r = Run "sai-mat-khau-1`nsai-mat-khau-1" @("download", "-o", $out2, $textId)
Assert "Download SAI mat khau -> exit 1" ($r.Code -eq 1) $r.Out
Assert "Download sai mat khau khong tao file ra dia" (-not (Test-Path $out2))

$r = Run $pwTwo @("download", "-o", $out1, $textId)
Assert "Download de len file co san, khong co -f -> exit 1" ($r.Code -eq 1) $r.Out
$r = Run $pwTwo @("download", "-f", "-o", $out1, $textId)
Assert "Download co -f de len duoc" ($r.Code -eq 0 -and (Sha $out1) -eq $textHash) $r.Out

Write-Host "`n== FILE NHI PHAN ==" -ForegroundColor Cyan
$r = Run $pwTwo @("upload", $binF)
Assert "Upload file nhi phan 5000 byte" ($r.Code -eq 0) $r.Out
$notes = ServerNotes $homeA
$binId = ($notes | Where-Object { $_.filename -eq (Split-Path $binF -Leaf) } | Select-Object -First 1).note_id
Assert "Server co 2 ghi chu" ($notes.Count -eq 2)
$out3 = Join-Path $work "tai-ve-bin.bin"
$r = Run $pwTwo @("download", "-o", $out3, $binId)
Assert "Tai file nhi phan ve giong het (SHA-256)" ($r.Code -eq 0 -and (Test-Path $out3) -and (Sha $out3) -eq $binHash) $r.Out

Write-Host "`n== NGUOI KHAC KHONG DOC DUOC ==" -ForegroundColor Cyan
$env:SN_HOME = $homeB
$r = Run $pwTwo @("register", $bob)
Assert "Dang ky bob" ($r.Code -eq 0) $r.Out
$r = Run $pw @("login", $bob)
Assert "Dang nhap bob" ($r.Code -eq 0) $r.Out
$out4 = Join-Path $work "bob-tai.txt"
$r = Run $pwTwo @("download", "-o", $out4, $textId)
Assert "Bob tai ghi chu cua alice -> exit 1" ($r.Code -eq 1) $r.Out
Assert "Bob khong co file nao ra dia" (-not (Test-Path $out4))
$r = Run $null @("delete", "-y", $textId)
Assert "Bob xoa ghi chu cua alice -> exit 1" ($r.Code -eq 1) $r.Out

Write-Host "`n== XOA ==" -ForegroundColor Cyan
$env:SN_HOME = $homeA
$r = Run $null @("delete", "-y", $textId)
Assert "Alice xoa ghi chu van ban -> exit 0" ($r.Code -eq 0) $r.Out
Assert "Server con 1 ghi chu" ((ServerNotes $homeA).Count -eq 1)
$r = Run $null @("delete", "-y", $textId)
Assert "Xoa ghi chu da xoa -> exit 1" ($r.Code -eq 1) $r.Out
$r = Run $null @("delete", "-y", $binId)
Assert "Alice xoa ghi chu nhi phan -> exit 0" ($r.Code -eq 0) $r.Out
Assert "Server khong con ghi chu nao" ((ServerNotes $homeA).Count -eq 0)

Write-Host "`n== LOI DAU VAO ==" -ForegroundColor Cyan
$r = Run $pwTwo @("upload", (Join-Path $work "khong-co-file.txt"))
Assert "Upload file khong ton tai -> exit 1" ($r.Code -eq 1) $r.Out

$bigF = Join-Path $work "lon.bin"
[IO.File]::WriteAllBytes($bigF, (New-Object byte[] (11MB)))
$r = Run $pwTwo @("upload", $bigF)
Assert "Upload file 11 MB (qua gioi han 10 MB) -> exit 1" ($r.Code -eq 1) $r.Out
Assert "Ghi chu qua lon khong duoc luu tren server" ((ServerNotes $homeA).Count -eq 0)

Write-Host "`n== CHUA DANG NHAP ==" -ForegroundColor Cyan
$r = Run $null @("logout")
Assert "Dang xuat" ($r.Code -eq 0) $r.Out
$r = Run $null @("list")
Assert "list khi chua dang nhap -> exit 1" ($r.Code -eq 1) $r.Out
$r = Run $pwTwo @("upload", $textF)
Assert "upload khi chua dang nhap -> exit 1" ($r.Code -eq 1) $r.Out

# Don dep
Remove-Item $work -Recurse -Force -ErrorAction SilentlyContinue

Write-Host ""
$color = "Green"; if ($global:fail -gt 0) { $color = "Red" }
Write-Host ("TONG KET: {0} PASS, {1} FAIL" -f $global:pass, $global:fail) -ForegroundColor $color
if ($global:fail -gt 0) { exit 1 }