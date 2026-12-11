# Kiem thu nhanh API xac thuc cua SecureNote (can server dang chay).
# Chay:  powershell -ExecutionPolicy Bypass -File .\test-auth.ps1
# Doi dia chi server:  $env:SN_URL = "http://localhost:8080"

$base = "http://localhost:8080"
if ($env:SN_URL) { $base = $env:SN_URL }
$global:pass = 0; $global:fail = 0

function Call($method, $path, $obj = $null, $token = $null, $raw = $null) {
  $p = @{ Method = $method; Uri = "$base$path"; UseBasicParsing = $true }
  if ($token) { $p.Headers = @{ Authorization = "Bearer $token" } }
  if ($obj)   { $p.Body = ($obj | ConvertTo-Json); $p.ContentType = "application/json" }
  if ($raw)   { $p.Body = $raw; $p.ContentType = "application/json" }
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

function Check($name, $res, $expected) {
  if ($res.Code -eq $expected) {
    Write-Host ("PASS  {0} -> {1}" -f $name, $res.Code) -ForegroundColor Green
    $global:pass++
  } else {
    Write-Host ("FAIL  {0} -> {1} (mong doi {2}) {3}" -f $name, $res.Code, $expected, $res.Body) -ForegroundColor Red
    $global:fail++
  }
}

function Assert($name, $cond) {
  if ($cond) { Write-Host "PASS  $name" -ForegroundColor Green; $global:pass++ }
  else       { Write-Host "FAIL  $name" -ForegroundColor Red;   $global:fail++ }
}

$n  = Get-Random -Minimum 10000 -Maximum 99999
$u  = "tester$n"
$pw = "matkhau12345"

Write-Host "`n== PING ==" -ForegroundColor Cyan
Check "GET /ping" (Call GET "/ping") 200

Write-Host "`n== DANG KY: truong hop hop le ==" -ForegroundColor Cyan
Check "Dang ky username viet hoa" (Call POST "/register" @{ username = $u.ToUpper(); password = $pw }) 201
Check "Password 8 ky tu toan ky hieu" (Call POST "/register" @{ username = "sym$n"; password = "!!!!!!!!" }) 201
Check "Password 64 ky tu (bien tren)" (Call POST "/register" @{ username = "max$n"; password = ('x' * 64) }) 201
Check "Username 3 ky tu (bien duoi)" (Call POST "/register" @{ username = "a$($n % 10)b"; password = $pw }) 201

Write-Host "`n== DANG KY: trung username ==" -ForegroundColor Cyan
Check "Trung username (chu thuong)" (Call POST "/register" @{ username = $u; password = $pw }) 409
Check "Trung username (viet hoa)"   (Call POST "/register" @{ username = $u.ToUpper(); password = $pw }) 409

Write-Host "`n== DANG KY: username khong hop le ==" -ForegroundColor Cyan
Check "Username 2 ky tu"         (Call POST "/register" @{ username = "ab"; password = $pw }) 400
Check "Username 33 ky tu"        (Call POST "/register" @{ username = ('a' * 33); password = $pw }) 400
Check "Username co khoang trang" (Call POST "/register" @{ username = "ab cd$n"; password = $pw }) 400
Check "Username rong"            (Call POST "/register" @{ username = ""; password = $pw }) 400

Write-Host "`n== DANG KY: password khong hop le ==" -ForegroundColor Cyan
Check "Password 7 ky tu"         (Call POST "/register" @{ username = "p7$n"; password = "1234567" }) 400
Check "Password 65 ky tu"        (Call POST "/register" @{ username = "p65$n"; password = ('x' * 65) }) 400
Check "Password co khoang trang" (Call POST "/register" @{ username = "psp$n"; password = "mat khau 123" }) 400
Check "Password rong"            (Call POST "/register" @{ username = "pem$n"; password = "" }) 400
$same = "same$n"
Check "Password giong username"  (Call POST "/register" @{ username = $same; password = $same }) 400
Check "Body khong phai JSON"     (Call POST "/register" $null $null "khong phai json") 400

Write-Host "`n== DANG NHAP ==" -ForegroundColor Cyan
Check "Login sai mat khau"           (Call POST "/login" @{ username = $u; password = "sai-mat-khau-1" }) 401
Check "Login username khong ton tai" (Call POST "/login" @{ username = "khongtontai$n"; password = $pw }) 401
Check "Login thieu mat khau"         (Call POST "/login" @{ username = $u; password = "" }) 401
Check "Login body khong phai JSON"   (Call POST "/login" $null $null "abc") 400

$login = Call POST "/login" @{ username = $u.ToUpper(); password = $pw }
Check "Login dung (username viet hoa)" $login 200
$j = $null
try { $j = $login.Body | ConvertFrom-Json } catch {}
Assert "Co truong token"      ($j -and $j.token)
Assert "Co truong expires_at" ($j -and $j.expires_at)
Assert "kdf_salt la base64 16 byte" ($j -and $j.kdf_salt -and ([Convert]::FromBase64String($j.kdf_salt).Length -eq 16))
$token = $j.token

Write-Host "`n== MIDDLEWARE / TOKEN ==" -ForegroundColor Cyan
Check "GET /me khong co token"  (Call GET "/me") 401
Check "GET /me token bia (abc)" (Call GET "/me" $null "abc") 401
$bad = $token.Substring(0, $token.Length - 3) + "xxx"
Check "GET /me token bi sua"    (Call GET "/me" $null $bad) 401
$me = Call GET "/me" $null $token
Check "GET /me token dung" $me 200
$mj = $null
try { $mj = $me.Body | ConvertFrom-Json } catch {}
Assert "/me tra ve dung username (chu thuong)" ($mj -and $mj.username -eq $u)

Write-Host ""
$color = "Green"; if ($global:fail -gt 0) { $color = "Red" }
Write-Host ("TONG KET: {0} PASS, {1} FAIL" -f $global:pass, $global:fail) -ForegroundColor $color
if ($global:fail -gt 0) { exit 1 }