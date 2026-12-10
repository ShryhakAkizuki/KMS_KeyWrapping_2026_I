# =============================================================================
# smoke_docker.ps1 — Prueba de humo del stack Docker (réplica de
# deploy/smoke_test.sh para Windows, fase D3 paso 4.6 del plan
# .env/PLAN_DESPLIEGUE_DOCKER.md).
#
# Uso:  powershell -ExecutionPolicy Bypass -File scripts/smoke_docker.ps1
#       (opcional) -IdCliente c9   -> registra/usa un cliente distinto de c1
#
# Requiere: Docker Desktop en marcha y el stack levantado con
#           docker compose --env-file config/secrets.env up -d --build
# =============================================================================
param(
    [string]$IdCliente = "c1"
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root

$script:Compose = @("compose", "--env-file", "config/secrets.env")
$script:Pass = 0
$script:Fail = 0
$script:Skip = 0

function Ok($msg)   { Write-Host "  [OK] $msg" -ForegroundColor Green;  $script:Pass++ }
function Bad($msg)  { Write-Host "  [FALLO] $msg" -ForegroundColor Red; $script:Fail++ }
function Skip($msg) { Write-Host "  [OMITIDO] $msg" -ForegroundColor Yellow; $script:Skip++ }

# Ejecuta "docker compose --env-file config/secrets.env <cmd...>" y devuelve
# un hashtable @{ Code = <codigo>; Out = <stdout+stderr> }. No lanza excepciones.
function Invoke-Compose {
    param([string[]]$CmdArgs)
    $all = @($script:Compose) + @($CmdArgs)
    # docker escribe progreso ("Container ... Running") por stderr; con
    # $ErrorActionPreference=Stop eso se convierte en excepcion. Se captura
    # con redirection manual y se limpia la linea de progreso.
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
    $out = ($out -split "`n" | Where-Object { $_ -notmatch '^\s*Container\s+\S+\s+(Running|Waiting|Healthy|Created|Started)' }) -join "`n"
    return @{ Code = $p.ExitCode; Out = $out }
}

# Código de salida de un comando compose.
function Compose-Code {
    param([string[]]$CmdArgs)
    return (Invoke-Compose -CmdArgs $CmdArgs).Code
}

# Salida combinada (stdout+stderr) de un comando compose.
function Compose-Out {
    param([string[]]$CmdArgs)
    return (Invoke-Compose -CmdArgs $CmdArgs).Out
}

function Check($name, [scriptblock]$block) {
    try {
        if (& $block) { Ok $name } else { Bad $name }
    } catch {
        Bad "$name (excepcion: $_)"
    }
}

function Expect-Code($name, [int]$want, [scriptblock]$block) {
    $got = & $block
    if ($got -eq $want) { Ok $name }
    else { Bad "$name (codigo $got, esperado $want)" }
}

# -----------------------------------------------------------------------------
Write-Host "== Conectividad =="
foreach ($svc in @("kms", "prov", "wpa-ap")) {
    Check "servicio $svc en ejecucion" {
        $ps = Compose-Out @("ps", "--format", "{{.Service}} {{.State}}")
        $ps -match "(?m)^$svc\s+running"
    }
}

# -----------------------------------------------------------------------------
Write-Host "== Registro de cliente =="
if (-not (Test-Path "c1.kek")) {
    $res = Invoke-Compose -CmdArgs @("exec", "prov", "python", "-m", "kmssuite.prov.registry_cli", "register", $IdCliente, "--out", "/tmp/c1.kek")
    if ($res.Code -eq 0) {
        Compose-Code @("cp", "prov:/tmp/c1.kek", "c1.kek") | Out-Null
        Ok "cliente $IdCliente registrado (KEK en c1.kek)"
    } elseif ($res.Out -match "ya est[aá] registrado") {
        Ok "cliente $IdCliente ya estaba registrado"
    } else {
        Bad "registro de $IdCliente (codigo $($res.Code))"
    }
} else {
    Ok "KEK ya presente en el host (c1.kek)"
}

# -----------------------------------------------------------------------------
Write-Host "== Mini-KMS (cifrar, rotar, descifrar) =="
$Tmp = Join-Path $env:TEMP ("kmssuite-smoke-" + (Get-Date -Format "yyyyMMddHHmmss"))
New-Item -ItemType Directory -Path $Tmp -Force | Out-Null
$InFile  = Join-Path $Tmp "in.txt"
$OutFile = Join-Path $Tmp "out.txt"
Set-Content -Path $OutFile -Value "" -Encoding ascii
"datos de prueba $(Get-Random)" | Out-File -Encoding ascii -FilePath $InFile -NoNewline

Check "put + rotate + get devuelve el original" {
    $r1 = Compose-Code @("run", "--rm", "-v", "${InFile}:/tmp/in.txt", "client", "python", "-m", "kmssuite.kms.cli", "put", "smoke", "/tmp/in.txt", "--overwrite")
    $r2 = Compose-Code @("run", "--rm", "client", "python", "-m", "kmssuite.kms.cli", "rotate")
    $r3 = Compose-Code @("run", "--rm", "-v", "${OutFile}:/tmp/out.txt", "client", "python", "-m", "kmssuite.kms.cli", "get", "smoke", "/tmp/out.txt")
    ($r1 -eq 0) -and ($r2 -eq 0) -and ($r3 -eq 0) -and
        ((Get-FileHash $InFile).Hash -eq (Get-FileHash $OutFile).Hash)
}

# -----------------------------------------------------------------------------
Write-Host "== Provisión de claves =="
Check "sesion AES-GCM con clave envuelta" {
    $kekAbs = (Resolve-Path "c1.kek").Path
    $o = Compose-Out @("run", "--rm", "-v", "${kekAbs}:/tmp/c1.kek", "client",
        "python", "-m", "kmssuite.prov.client", "--host", "prov", "--port", "9002",
        "--client-id", $IdCliente, "--kek-file", "/tmp/c1.kek", "--msg", "hola")
    ($o -match "ECO: hola") -and ($o -match "OK: clave de")
}

# -----------------------------------------------------------------------------
Write-Host "== Handshake tipo WPA2 =="
Check "handshake con la passphrase correcta" {
    $o = Compose-Out @("run", "--rm", "client", "python", "-m", "kmssuite.wpa.supplicant")
    $o -match "HANDSHAKE OK"
}
Expect-Code "passphrase incorrecta => falla (codigo 3)" 3 {
    Compose-Code @("run", "--rm", "-e", "WPA_PASSPHRASE=frase-equivocada-123", "client", "python", "-m", "kmssuite.wpa.supplicant")
}

# -----------------------------------------------------------------------------
Write-Host "== Proxy de prueba (alteración de la clave envuelta) =="
Compose-Code @("up", "-d", "tamper-proxy") | Out-Null
Start-Sleep -Seconds 1
Check "proxy de prueba escuchando" {
    $ps = Compose-Out @("ps", "--format", "{{.Service}} {{.State}}")
    $ps -match "(?m)^tamper-proxy\s+running"
}
Expect-Code "clave alterada => RECHAZADA (codigo 3)" 3 {
    $kekAbs = (Resolve-Path "c1.kek").Path
    $o = Compose-Out @("run", "--rm", "-v", "${kekAbs}:/tmp/c1.kek", "client",
        "python", "-m", "kmssuite.prov.client", "--host", "tamper-proxy", "--port", "9102",
        "--client-id", $IdCliente, "--kek-file", "/tmp/c1.kek", "--msg", "hola")
    if ($o -notmatch "RECHAZADA") {
        Bad "el cliente no reporto RECHAZADA"
        return 99
    }
    Compose-Code @("run", "--rm", "-v", "${kekAbs}:/tmp/c1.kek", "client",
        "python", "-m", "kmssuite.prov.client", "--host", "tamper-proxy", "--port", "9102",
        "--client-id", $IdCliente, "--kek-file", "/tmp/c1.kek", "--msg", "hola")
}
Compose-Code @("stop", "tamper-proxy") | Out-Null

# -----------------------------------------------------------------------------
Write-Host "== Captura de red =="
Skip "tcpdump no existe en python:3.12-slim; la captura se hace en el host (ver plan, seccion 8)"

# -----------------------------------------------------------------------------
Remove-Item -Recurse -Force $Tmp -ErrorAction SilentlyContinue
Write-Host ""
Write-Host "SMOKE: $Pass OK, $Fail FALLOS, $Skip OMITIDAS"
if ($Fail -gt 0) { exit 1 }
exit 0