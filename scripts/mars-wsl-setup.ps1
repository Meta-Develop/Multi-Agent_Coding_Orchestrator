#requires -Version 5.1
<## Explicit prerequisite setup for one selected WSL distribution. ##>
[CmdletBinding()]
param(
    [string]$Distro,
    [switch]$Check,
    [switch]$Apply,
    [switch]$InstallUbuntu,
    [string]$RuntimeClosureDir,
    [Alias('MacoBinary')]
    [string]$MarsBinary,
    [Alias('MacoSha256')]
    [string]$MarsSha256,
    [Alias('ReplaceExistingMaco')]
    [switch]$ReplaceExistingMars,
    [switch]$Json
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Assert-SetupMode([hashtable]$Parameters) {
    if ($Parameters['Check'] -and $Parameters['InstallUbuntu']) {
        throw '-Check and -InstallUbuntu cannot be combined.'
    }
    if ($Parameters['Check'] -and $Parameters['Apply']) {
        throw 'Choose either -Check or -Apply.'
    }
    if (!$Parameters.ContainsKey('Check') -and !$Parameters.ContainsKey('Apply') -and
        !$Parameters.ContainsKey('InstallUbuntu')) { return $true }
    return [bool]$Parameters['Check']
}

function Quote-NativeArgument([string]$Value) {
    # ProcessStartInfo.ArgumentList is unavailable in Windows PowerShell 5.1.
    if ($Value.Length -gt 0 -and $Value -notmatch '[\s"]') { return $Value }
    $escaped = [regex]::Replace($Value, '(\\*)"', '$1$1\"')
    $escaped = [regex]::Replace($escaped, '(\\+)$', '$1$1')
    return '"' + $escaped + '"'
}

function ConvertFrom-WslBytes(
    [byte[]]$Bytes,
    [ValidateSet('Utf8','Utf16Le','Auto')][string]$OutputEncodingMode = 'Auto'
) {
    if ($Bytes.Length -eq 0) { return '' }
    $bom = $Bytes.Length -ge 2 -and $Bytes[0] -eq 255 -and $Bytes[1] -eq 254
    # Distro lists use UTF-16LE even without a BOM; Linux output uses UTF-8.
    # A UTF-16LE BOM also identifies diagnostics emitted by wsl.exe itself.
    if ($OutputEncodingMode -eq 'Utf16Le' -or ($OutputEncodingMode -eq 'Auto' -and $bom)) {
        if ($Bytes.Length % 2 -ne 0) { throw 'Odd-length UTF-16LE output from wsl.exe' }
        $offset = if ($bom) { 2 } else { 0 }
        $text = [System.Text.UnicodeEncoding]::new($false, $false, $true).GetString($Bytes, $offset, $Bytes.Length - $offset)
    } else {
        $offset = if ($Bytes.Length -ge 3 -and $Bytes[0] -eq 239 -and $Bytes[1] -eq 187 -and $Bytes[2] -eq 191) { 3 } else { 0 }
        $text = [System.Text.UTF8Encoding]::new($false, $true).GetString($Bytes, $offset, $Bytes.Length - $offset)
    }
    if ($text.IndexOf([char]0) -ge 0) { throw 'NUL character in wsl.exe output' }
    return $text
}

function Resolve-WslExecutable {
    $systemWsl = Join-Path ([Environment]::GetFolderPath('System')) 'wsl.exe'
    if (Test-Path -LiteralPath $systemWsl -PathType Leaf) { return $systemWsl }
    $wslExe = @(Get-Command wsl.exe -CommandType Application -ErrorAction Stop)[0].Source
    if (!(Test-Path -LiteralPath $wslExe -PathType Leaf)) { throw 'Resolved wsl.exe is not a file' }
    return $wslExe
}

function ConvertFrom-WslDiagnosticBytes(
    [byte[]]$Bytes,
    [ValidateSet('Utf8','Utf16Le')][string]$OutputEncodingMode
) {
    if ($OutputEncodingMode -eq 'Utf16Le') {
        return ConvertFrom-WslBytes $Bytes -OutputEncodingMode 'Utf16Le'
    }
    try {
        return ConvertFrom-WslBytes $Bytes -OutputEncodingMode 'Utf8'
    } catch {
        # Windows-side failures may precede guest launch. Both decoders are
        # strict, including rejection of NULs in otherwise valid UTF-8 bytes.
        return ConvertFrom-WslBytes $Bytes -OutputEncodingMode 'Utf16Le'
    }
}

function New-WslStartInfo(
    [string[]]$Arguments,
    [ValidateSet('Utf8','Utf16Le')][string]$OutputEncodingMode = 'Utf8'
) {
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $script:WslExe
    $info.Arguments = (($Arguments | ForEach-Object { Quote-NativeArgument $_ }) -join ' ')
    $info.UseShellExecute = $false
    $info.EnvironmentVariables['WSL_UTF8'] = if ($OutputEncodingMode -eq 'Utf16Le') { '0' } else { '1' }
    $info.CreateNoWindow = $true
    $info.RedirectStandardInput = $true
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    return $info
}

function Invoke-WslText(
    [string[]]$Arguments,
    [int]$TimeoutSeconds = 90,
    [ValidateSet('Utf8','Utf16Le')][string]$OutputEncodingMode = 'Utf8'
) {
    $info = New-WslStartInfo -Arguments $Arguments -OutputEncodingMode $OutputEncodingMode
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $info
    $output = New-Object System.IO.MemoryStream
    $errors = New-Object System.IO.MemoryStream
    try {
        if (!$process.Start()) { throw 'Could not start wsl.exe' }
        $process.StandardInput.Close()
        $outTask = $process.StandardOutput.BaseStream.CopyToAsync($output)
        $errTask = $process.StandardError.BaseStream.CopyToAsync($errors)
        if (!$process.WaitForExit($TimeoutSeconds * 1000)) {
            $process.Kill()
            $process.WaitForExit()
            throw "wsl.exe timed out after $TimeoutSeconds seconds"
        }
        $null = $outTask.GetAwaiter().GetResult()
        $null = $errTask.GetAwaiter().GetResult()
        $errorText = ConvertFrom-WslDiagnosticBytes $errors.ToArray() -OutputEncodingMode $OutputEncodingMode
        if ($process.ExitCode -ne 0) {
            $text = ConvertFrom-WslDiagnosticBytes $output.ToArray() -OutputEncodingMode $OutputEncodingMode
            throw "wsl.exe failed ($($process.ExitCode)): $errorText $text"
        }
        $text = ConvertFrom-WslBytes $output.ToArray() -OutputEncodingMode $OutputEncodingMode
        return $text
    } finally {
        $output.Dispose()
        $errors.Dispose()
        $process.Dispose()
    }
}

function ConvertFrom-DistroList([string]$Text) {
    foreach ($line in ($Text -split '\r?\n')) {
        # Check before Trim(), which would otherwise hide tabs and controls.
        if ($line -match '\p{Cc}') { throw 'Control character in wsl.exe distro name' }
        $name = $line.Trim()
        if (!$name) { continue }
        # --quiet must contain names only, never a verbose table or diagnostics.
        if ($name -match '[\x00-\x1f]' -or $name.StartsWith('*') -or
            $name -match '\s{2,}' -or $name -match '^(NAME|Windows Subsystem)\b') {
            throw "Unexpected wsl.exe --list --quiet output: $name"
        }
        $name
    }
}

function ConvertTo-LinuxPath([string]$WindowsPath) {
    $resolved = (Resolve-Path -LiteralPath $WindowsPath).ProviderPath
    $converted = (Invoke-WslText -Arguments @('-d', $Distro, '--exec', 'wslpath', '-a', $resolved) -OutputEncodingMode 'Utf8').TrimEnd([char[]]"`r`n")
    if (!$converted.StartsWith('/') -or $converted -match '[\r\n\x00]') {
        throw "wslpath did not return one absolute Linux path for $WindowsPath"
    }
    return $converted
}

function Invoke-Bootstrap([string[]]$BootstrapArguments, [switch]$Root, [int]$TimeoutSeconds = 1500) {
    $arguments = @('-d', $Distro)
    if ($Root) { $arguments += @('-u', 'root') }
    $arguments += @('--exec', '/usr/bin/python3', '-I', $script:LinuxBootstrap)
    $arguments += $BootstrapArguments
    $text = Invoke-WslText -Arguments $arguments -TimeoutSeconds $TimeoutSeconds -OutputEncodingMode 'Utf8'
    try { $result = $text | ConvertFrom-Json } catch { throw "Bootstrap did not return strict JSON: $text" }
    if ($null -eq $result -or $result.schema -ne 1) { throw 'Unsupported bootstrap response schema' }
    if ($result.PSObject.Properties['error']) { throw ([string]$result.error) }
    return $result
}

try {
    $Check = Assert-SetupMode -Parameters $PSBoundParameters
    if (!$Apply -and ($RuntimeClosureDir -or $MarsBinary -or $MarsSha256 -or $ReplaceExistingMars)) {
        throw 'Installation options require -Apply.'
    }
    if ($MarsBinary -and $MarsSha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw '-MacoBinary requires -MacoSha256 with exactly 64 hexadecimal characters.'
    }
    if (!$MarsBinary -and ($MarsSha256 -or $ReplaceExistingMars)) {
        throw '-MacoSha256 and -ReplaceExistingMaco require -MacoBinary.'
    }
    $script:WslExe = Resolve-WslExecutable
    $distros = @(ConvertFrom-DistroList (Invoke-WslText -Arguments @('--list', '--quiet') -OutputEncodingMode 'Utf16Le'))
    if ($InstallUbuntu) {
        if ($distros -contains 'Ubuntu') { throw 'Ubuntu already exists; use -Distro Ubuntu without -InstallUbuntu.' }
        if ($Distro -and $Distro -ine 'Ubuntu') { throw '-InstallUbuntu can only select -Distro Ubuntu.' }
        # No interactive first-login prompts or overwrite. Complete initial user
        # creation in Ubuntu before running this helper again.
        $installOutput = Invoke-WslText -Arguments @('--install', '-d', 'Ubuntu', '--no-launch') -TimeoutSeconds 900 -OutputEncodingMode 'Utf16Le'
        throw "Ubuntu installation requested. Complete any required reboot and Ubuntu first-user setup, then rerun with -Distro Ubuntu. $installOutput"
    }
    if (!$Distro) {
        if ($distros.Count -eq 0) {
            throw 'No WSL distribution exists. Rerun with -InstallUbuntu (wsl.exe --install -d Ubuntu), then complete Ubuntu first-user setup.'
        }
        if ($distros.Count -ge 2) { throw "Multiple WSL distributions exist: $($distros -join ', '). Pass -Distro explicitly." }
        $Distro = $distros[0]
    }
    if ($distros -notcontains $Distro) { throw "Unknown WSL distribution '$Distro'. Available: $($distros -join ', ')" }
    $bootstrap = Join-Path $PSScriptRoot 'mars-wsl-bootstrap.py'
    if (!(Test-Path -LiteralPath $bootstrap -PathType Leaf)) { throw "Missing adjacent bootstrap: $bootstrap" }
    $script:LinuxBootstrap = ConvertTo-LinuxPath $bootstrap
    # Inspection also proves that the distro's default user is non-root.
    $status = Invoke-Bootstrap -BootstrapArguments @('--check')
    if ($Apply) {
        $applyArguments = @('--apply-root', '--user', [string]$status.username)
        if ($RuntimeClosureDir) { $applyArguments += @('--runtime-closure', (ConvertTo-LinuxPath $RuntimeClosureDir)) }
        if ($MarsBinary) { $applyArguments += @('--mars-binary', (ConvertTo-LinuxPath $MarsBinary), '--mars-sha256', $MarsSha256) }
        if ($ReplaceExistingMars) { $applyArguments += '--replace-existing-mars' }
        $applied = Invoke-Bootstrap -BootstrapArguments $applyArguments -Root
        if ($applied.restart_required -eq $true) {
            $null = Invoke-WslText -Arguments @('--terminate', $Distro) -OutputEncodingMode 'Utf16Le'
            # Finish linger activation if systemd was unavailable before reboot.
            $applied = Invoke-Bootstrap -BootstrapArguments $applyArguments -Root
        }
        $deadline = [DateTime]::UtcNow.AddSeconds(20)
        do {
            try {
                # The bootstrap validates the private bus and systemctl before probing.
                $remaining = [Math]::Max(1, [int][Math]::Ceiling(($deadline - [DateTime]::UtcNow).TotalSeconds))
                $readiness = Invoke-Bootstrap -BootstrapArguments @('--probe-user-manager') -TimeoutSeconds $remaining
                if ($readiness.ready -eq $true) { break }
            } catch { $readiness = $null }
            if ([DateTime]::UtcNow -lt $deadline) { Start-Sleep -Milliseconds 500 }
        } while ([DateTime]::UtcNow -lt $deadline)
        $status = Invoke-Bootstrap -BootstrapArguments @('--check')
    }
    if ($Json) {
        $status | ConvertTo-Json -Depth 16 -Compress
    } else {
        Write-Output "WSL distribution: $Distro"
        Write-Output "Prerequisites ready: $($status.ready)"
        if ($status.missing.Count) { Write-Output "Missing: $($status.missing -join ', ')" }
        Write-Output "Recommended MARS: $($status.recommended_maco)"
        Write-Output "Workbench prepared: $($status.workbench_prepared)"
        if ($status.machine_global.tmpfs_warning) { Write-Output 'Warning: machine-global state/root uses /run/user and is not persistent.' }
    }
    if (!$status.ready) { exit 1 }
} catch {
    if ($Json) {
        [ordered]@{ schema = 1; ready = $false; error = $_.Exception.Message } | ConvertTo-Json -Compress
    } else {
        Write-Error $_.Exception.Message -ErrorAction Continue
    }
    exit 1
}
