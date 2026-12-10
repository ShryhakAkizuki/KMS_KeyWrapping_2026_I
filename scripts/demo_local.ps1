# =============================================================================
# demo_local.ps1 — Demo local con Docker (puerto a puerto de
# scripts/demo_local.sh, fase D4 del plan .env/PLAN_DESPLIEGUE_DOCKER.md).
#
# Sustituye a demo_local.sh en Windows: levanta el stack completo
# (Mini-KMS, Provisión, AP WPA2 y proxy atacante), ejecuta los 9 checks de
# F13 y termina con una LIMPIEZA TOTAL (docker compose down -v), que es el
# equivalente al `rm -rf $TMP` del original: destruye kms-data y prov-data.
#
# Uso:  powershell -ExecutionPolicy Bypass -File scripts/demo_local.ps1
#
# Requisitos: Docker Desktop en marcha y config/secrets.env existente.
# =============================================================================
param()

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

if (-not (Test-Path "config/secrets.env")) {
    Write-Host "No existe config/secrets.env (copia config/secrets.example.env y rellenalo)." -ForegroundColor Red
    exit 1
}

$script:Compose = @("compose", "--env-file", "config/secrets.env")

function Ok($msg)  { Write-Host "  [OK] $msg" -ForegroundColor Green }
function Fail($msg) {
    Write-Host "  [FALLO] $msg" -ForegroundColor Red
    Write-Host ""
    Write-Host "DEMO LOCAL (DOCKER): FALLO en: $msg" -ForegroundColor Red
    exit 1
}

# Ejecuta "docker compose --env-file config/secrets.env <cmd...>" y devuelve
# @{ Code = <codigo>; Out = <stdout+stderr> }. No lanza excepciones (docker
# escribe progreso por stderr y con Stop se convertiria en excepcion).
function Invoke-Compose {
    param([string[]]$CmdArgs)
    $all = @($script:Compose) + @($CmdArgs)
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = "docker"
    $psi.Arguments = ($all | ForEach-Object { '"' + ($_ -replace '"', '\"') + '"' }) -join " "
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.WorkingDirectory = $Root
    $p = [System.Diagnostics.Process]::Start($psi)
    $out = $p.StandardOutput.ReadToEnd() + $p.StandardError.ReadToEnd()
    $p.WaitForExit()
    $out = ($out -split "`n" | Where-Object { $_ -notmatch '^\s*(Container|Image|Network|Volume)\s+\S+\s+(Running|Waiting|Healthy|Created|Started|Built)' }) -join "`n"
    return @{ Code = $p.ExitCode; Out = $out }
}

function Compose-Code { param([string[]]$CmdArgs); (Invoke-Compose -CmdArgs $CmdArgs).Code }
function Compose-Out  { param([string[]]$CmdArgs); (Invoke-Compose -CmdArgs $CmdArgs).Out }

# -----------------------------------------------------------------------------
# 0) Limpieza previa: la demo es desechable (down -v destruye los volumenes).
# -----------------------------------------------------------------------------
Write-Host "== Limpieza previa (down -v) =="
Compose-Code @("down", "-v") | Out-Null
Ok "stack detenido y volumenes eliminados"

# -----------------------------------------------------------------------------
# 1) Levantar el stack y esperar el healthcheck de kms.
# -----------------------------------------------------------------------------
Write-Host "== Arrancando servicios =="
$code = Compose-Code @("up", "-d", "--build")
if ($code -ne 0) { Fail "docker compose up -d --build (codigo $code)" }
Ok "servicios levantados"

$deadline = (Get-Date).AddSeconds(60)
$healthy = $false
while ((Get-Date) -lt $deadline) {
    $ps = Compose-Out @("ps", "--format", "{{.Service}} {{.Health}}")
    if ($ps -match "(?m)^kms\s+healthy") { $healthy = $true; break }
    Start-Sleep -Seconds 2
}
if (-not $healthy) { Fail "el healthcheck de kms no paso en 60 s" }
Ok "kms healthy (healthcheck de socket OK)"

# -----------------------------------------------------------------------------
# 2) Registrar cliente temporal c1.
#    OJO: el registro se hace desde el contenedor 'client' (usuario no root)
#    para que los archivos del registro envelope queden con propiedad de
#    kmssuite; un 'docker compose exec' los escribiria como root y el servidor
#    (que corre como kmssuite) no podria leerlos (PermissionError).
# -----------------------------------------------------------------------------
Write-Host "== Registro de cliente temporal =="
# El registro se ejecuta en un contenedor efímero (image 'client') que monta
# el volumen prov-data y escribe la KEK dentro del propio volumen
# (/var/lib/kmssuite/c1.kek), de modo que sea visible desde 'prov' sin
# depender de docker compose cp. El CLI corre como kmssuite: no hay root.
$res = Invoke-Compose -CmdArgs @("run", "--rm", "-e", "PROV_DATA_DIR=/var/lib/kmssuite/prov", "-e", "REGISTRY_BACKEND=envelope", "-v", "kmssuite_prov-data:/var/lib/kmssuite", "client", "python", "-m", "kmssuite.prov.registry_cli", "register", "c1", "--out", "/var/lib/kmssuite/c1.kek")
if ($res.Code -ne 0) { Fail "registro de c1 (codigo $($res.Code)): $($res.Out.Trim())" }
Ok "cliente c1 registrado (KEK en el volumen prov-data)"

# -----------------------------------------------------------------------------
# 3) Mini-KMS: put cifrado, rotación a v2, get idéntico, disco cifrado.
# -----------------------------------------------------------------------------
Write-Host "== Mini-KMS: cifrado por sobres y rotación =="
$Tmp = Join-Path $env:TEMP ("kmssuite-demo-" + (Get-Date -Format "yyyyMMddHHmmss"))
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$InFile  = Join-Path $Tmp "in.txt"
$OutFile = Join-Path $Tmp "out.txt"
Set-Content -Path $OutFile -Value "" -Encoding ascii
"contenido secreto $(Get-Date -UFormat %s)" | Out-File -Encoding ascii -FilePath $InFile -NoNewline

$code = Compose-Code @("run", "--rm", "-v", "${InFile}:/tmp/in.txt", "client", "python", "-m", "kmssuite.kms.cli", "put", "in.txt", "/tmp/in.txt")
if ($code -ne 0) { Fail "put del Mini-KMS (codigo $code)" }
Ok "put (cifrado)"

$code = Compose-Code @("run", "--rm", "client", "python", "-m", "kmssuite.kms.cli", "rotate")
if ($code -ne 0) { Fail "rotate (codigo $code)" }

$status = Compose-Out @("run", "--rm", "client", "python", "-m", "kmssuite.kms.cli", "status")
if ($status -match "'active_version':\s*2") { Ok "rotación de KEK a v2" }
else { Fail "la KEK no llegó a la versión 2 (status: $($status.Trim()))" }

$code = Compose-Code @("run", "--rm", "-v", "${OutFile}:/tmp/out.txt", "client", "python", "-m", "kmssuite.kms.cli", "get", "in.txt", "/tmp/out.txt")
if ($code -ne 0) { Fail "get (codigo $code)" }
if ((Get-FileHash $InFile).Hash -eq (Get-FileHash $OutFile).Hash) {
    Ok "get tras rotar devuelve el original"
} else {
    Fail "get tras rotar no devolvió el original"
}

# El archivo en disco está cifrado: se inspecciona dentro del contenedor.
$disk = Compose-Out @("exec", "kms", "sh", "-c", "grep -c 'contenido secreto' /var/lib/kmssuite/kms/objects/in.txt.bin 2>/dev/null; ls /var/lib/kmssuite/kms/objects/")
if ($disk -match "in\.txt\.bin" -and $disk -notmatch "^[1-9]") {
    Ok "el archivo en disco está cifrado"
} else {
    Fail "el archivo en disco no está cifrado"
}

# -----------------------------------------------------------------------------
# 4) Provisión: sesión directa ECO: y rechazo por proxy flip (código 3).
# -----------------------------------------------------------------------------
Write-Host "== Provisión de claves =="
# La KEK se extrae del volumen prov-data (donde la escribió el registro)
# directamente al directorio temporal del host, que se monta en el contenedor.
# El montaje -v usa ruta absoluta con barras POSIX (en Windows el daemon
# resuelve las rutas relativas contra el propio contenedor).
$kekVol = "kmssuite_prov-data"
$kekHost = Join-Path $Tmp "c1.kek"
$code = Compose-Code @("run", "--rm", "-v", "${kekVol}:/data", "-v", "${Tmp}:/host", "client", "sh", "-c", "cp /data/c1.kek /host/c1.kek")
if ($code -ne 0) { Fail "extraccion de la KEK al host (codigo $code)" }
if (-not (Test-Path $kekHost)) { Fail "la KEK no aparece en el host: $kekHost" }
$kekMount = ($kekHost -replace '\\', '/') + ":/tmp/c1.kek"

$o = Compose-Out @("run", "--rm", "-v", $kekMount, "client",
    "python", "-m", "kmssuite.prov.client", "--host", "prov", "--port", "9002",
    "--client-id", "c1", "--kek-file", "/tmp/c1.kek", "--msg", "hola")
if ($o -match "ECO: hola") { Ok "sesión AES-GCM directa" }
else { Fail "sesión directa (salida: $($o.Trim()))" }

$code = Compose-Code @("up", "-d", "tamper-proxy")
if ($code -ne 0) { Fail "arranque de tamper-proxy (codigo $code)" }
Start-Sleep -Seconds 1
$code = Compose-Code @("run", "--rm", "-v", $kekMount, "client",
    "python", "-m", "kmssuite.prov.client", "--host", "tamper-proxy", "--port", "9102",
    "--client-id", "c1", "--kek-file", "/tmp/c1.kek", "--msg", "hola")
if ($code -eq 3) { Ok "clave alterada => RECHAZADA (código 3)" }
else { Fail "la alteración no se rechazó (código $code)" }

# -----------------------------------------------------------------------------
# 5) Handshake WPA2: correcto y con passphrase incorrecta (código 3).
# -----------------------------------------------------------------------------
Write-Host "== Handshake tipo WPA2 =="
$o = Compose-Out @("run", "--rm", "client", "python", "-m", "kmssuite.wpa.supplicant")
if ($o -match "HANDSHAKE OK") { Ok "handshake con la passphrase correcta" }
else { Fail "handshake con la passphrase correcta (salida: $($o.Trim()))" }

$code = Compose-Code @("run", "--rm", "-e", "WPA_PASSPHRASE=otra frase distinta", "client", "python", "-m", "kmssuite.wpa.supplicant")
if ($code -eq 3) { Ok "passphrase incorrecta => handshake FALLIDO (código 3)" }
else { Fail "passphrase incorrecta no falló (código $code)" }

# -----------------------------------------------------------------------------
# 6) Limpieza total (equivalente al rm -rf $TMP del original).
# -----------------------------------------------------------------------------
Write-Host "== Limpieza total (down -v) =="
$code = Compose-Code @("down", "-v")
if ($code -ne 0) { Fail "docker compose down -v (codigo $code)" }
Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
Ok "contenedores, red y volumenes eliminados; temporales borrados"

Write-Host ""
Write-Host "DEMO LOCAL (DOCKER): TODO OK" -ForegroundColor Green
exit 0