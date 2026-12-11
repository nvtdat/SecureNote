# Kiem thu thu cong API ghi chu (notes) cua SecureNote voi server THAT.
#
# Dieu kien: server dang chay (go run ./server).
# Chay:  powershell -ExecutionPolicy Bypass -File .\test-notes.ps1
# Doi dia chi server:  $env:SN_URL = "http://localhost:8080"
#
# Luu y: dung ten tham so (-Token, -Obj) de khong bi nham thu tu.

$base = "http://localhost:8080"
if ($env:SN_URL) { $base = $env:SN_URL }
$global:pass = 0; $global:fail = 0

function B64($len) { [Convert]::ToBase64String([byte[]](1..$len)) }

function Api([string]$Method, [string]$Path, $Obj = $null, [string]$Token = "") {
  $p = @{ Method = $Method; Uri = "$base$Path"; UseBasicParsing = $true }
  if ($Token) { $p.Headers = @{ Authorization = "Bearer $Token" } }
  if ($null -ne $Obj) { $p.Body = ($Obj | ConvertTo-Json); $p.ContentType = "application/json" }
  try {
    $r = Invoke-WebRequest @p
    return @{ Code = [int]$r.StatusCode; Body = $r.Content }
  } catch {
    $code = 0; $body = $_.Exception.Message
    if ($_.Exception.Response) {
      $code = [int]$_.Exception.Response.StatusCode
      if ($_.ErrorDetails) { $body = $_.ErrorDetails.Message }
    }
    return @{ Code = $code; Body = $body }
  }
}

function Check($name, $cond, $detail = "") {
  if ($cond) { Write-Host "PASS  $name" -ForegroundColor Green; $global:pass++ }
  else       { Write-Host "FAIL  $name  $detail" -ForegroundColor Red; $global:fail++ }
}

function NewNote($filename) {
  @{ filename = $filename; ciphertext = (B64 32); nonce = (B64 12); wrapped_key = (B64 48); wrap_nonce = (B64 12) }
}

function ParseJson($text) {
  try { return ($text | ConvertFrom-Json) } catch { return $null }
}

# Server co dang chay khong?
$ping = Api GET "/ping"
if ($ping.Code -ne 200) {
  Write-Host "Khong ket noi duoc server $base. Hay chay: go run ./server" -ForegroundColor Red
  exit 1
}

$n  = Get-Random -Minimum 10000 -Maximum 99999
$pw = "matkhau12345"
$a  = "alice$n"; $b = "bob$n"

# --- chuan bi 2 nguoi dung ---
$null = Api POST "/register" -Obj @{ username = $a; password = $pw }
$null = Api POST "/register" -Obj @{ username = $b; password = $pw }
$ta = (ParseJson (Api POST "/login" -Obj @{ username = $a; password = $pw }).Body).token
$tb = (ParseJson (Api POST "/login" -Obj @{ username = $b; password = $pw }).Body).token
Check "Co token cua alice va bob" ($ta -and $tb)
if (-not ($ta -and $tb)) { Write-Host "Khong dang nhap duoc, dung lai." -ForegroundColor Red; exit 1 }

Write-Host "`n== AUTH ==" -ForegroundColor Cyan
Check "POST /notes khong token -> 401" ((Api POST "/notes" -Obj (NewNote "a.txt")).Code -eq 401)
Check "GET /notes khong token -> 401"  ((Api GET "/notes").Code -eq 401)

Write-Host "`n== UPLOAD ==" -ForegroundColor Cyan
$up = Api POST "/notes" -Obj (NewNote "ghichu.txt") -Token $ta
Check "Upload hop le -> 201" ($up.Code -eq 201) $up.Body
$id = (ParseJson $up.Body).note_id
Check "Co note_id" ([bool]$id)
Check "Filename co dau / -> 400" ((Api POST "/notes" -Obj (NewNote "a/b.txt") -Token $ta).Code -eq 400)
$bad = NewNote "x.txt"; $bad.nonce = (B64 11)
Check "Nonce 11 byte -> 400" ((Api POST "/notes" -Obj $bad -Token $ta).Code -eq 400)
$bad = NewNote "x.txt"; $bad.ciphertext = "!!!"
Check "Ciphertext khong phai base64 -> 400" ((Api POST "/notes" -Obj $bad -Token $ta).Code -eq 400)

Write-Host "`n== LIST / GET ==" -ForegroundColor Cyan
$l = Api GET "/notes" -Token $ta
$notes = @((ParseJson $l.Body).notes)
Check "List alice -> 200, 1 ghi chu" ($l.Code -eq 200 -and $notes.Count -eq 1) $l.Body
Check "size = 32, share_count = 0" ($notes.Count -ge 1 -and $notes[0].size -eq 32 -and $notes[0].share_count -eq 0)
$g = Api GET "/notes/$id" -Token $ta
$gj = ParseJson $g.Body
Check "Get ghi chu cua minh -> 200" ($g.Code -eq 200) $g.Body
Check "Du lieu tai ve khop du lieu da gui" ($gj -and $gj.ciphertext -eq (B64 32) -and $gj.nonce -eq (B64 12) -and $gj.wrapped_key -eq (B64 48) -and $gj.wrap_nonce -eq (B64 12) -and $gj.filename -eq "ghichu.txt")

Write-Host "`n== PHAN QUYEN ==" -ForegroundColor Cyan
Check "Bob GET ghi chu cua alice -> 404"    ((Api GET "/notes/$id" -Token $tb).Code -eq 404)
Check "Bob DELETE ghi chu cua alice -> 404" ((Api DELETE "/notes/$id" -Token $tb).Code -eq 404)
Check "Bob list -> rong" (@((ParseJson (Api GET "/notes" -Token $tb).Body).notes).Count -eq 0)
Check "Alice van doc duoc ghi chu cua minh sau khi Bob thu xoa" ((Api GET "/notes/$id" -Token $ta).Code -eq 200)

Write-Host "`n== XOA ==" -ForegroundColor Cyan
Check "Alice DELETE -> 204" ((Api DELETE "/notes/$id" -Token $ta).Code -eq 204)
Check "GET sau khi xoa -> 404" ((Api GET "/notes/$id" -Token $ta).Code -eq 404)
Check "DELETE lan hai -> 404" ((Api DELETE "/notes/$id" -Token $ta).Code -eq 404)
Check "List sau khi xoa -> rong" (@((ParseJson (Api GET "/notes" -Token $ta).Body).notes).Count -eq 0)

Write-Host ""
$color = "Green"; if ($global:fail -gt 0) { $color = "Red" }
Write-Host ("TONG KET: {0} PASS, {1} FAIL" -f $global:pass, $global:fail) -ForegroundColor $color
if ($global:fail -gt 0) { exit 1 }