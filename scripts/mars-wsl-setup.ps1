#requires -Version 5.1
<## Explicit prerequisite setup for one selected WSL distribution. ##>
[CmdletBinding()]
param(
    [string]$Distro,
    [string]$Repo,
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
    [ValidateSet('Utf8','Utf16Le')][string]$OutputEncodingMode = 'Utf8',
    [string]$RequireRunningDistribution = ''
) {
    $info = New-WslStartInfo -Arguments $Arguments -OutputEncodingMode $OutputEncodingMode
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $info
    $output = New-Object System.IO.MemoryStream
    $errors = New-Object System.IO.MemoryStream
    try {
        if ($RequireRunningDistribution) {
            # wsl.exe has no kernel attach-only flag. Check immediately before
            # exec; no attach lock is held and a concurrent stop can still race.
            $running = @(ConvertFrom-DistroList (Invoke-WslText -Arguments @('--list', '--running', '--quiet') -OutputEncodingMode 'Utf16Le'))
            if ($running -cnotcontains $RequireRunningDistribution) {
                throw 'Selected distribution is stopped or its running state is unknown; guest readiness was not invoked.'
            }
        }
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

function Resolve-SelectedDistribution([string[]]$Distributions, [string]$Selected) {
    $selectedNames = @($Distributions | Where-Object { $_ -ieq $Selected })
    if ($selectedNames.Count -ne 1) { throw 'Selected distribution is unavailable or ambiguous' }
    return $selectedNames[0]
}

function ConvertTo-LinuxPath([string]$WindowsPath, [switch]$RequireRunning) {
    $resolved = (Resolve-Path -LiteralPath $WindowsPath).ProviderPath
    $guardDistribution = if ($RequireRunning) { $Distro } else { '' }
    $converted = (Invoke-WslText -Arguments @('-d', $Distro, '--exec', 'wslpath', '-a', $resolved) -OutputEncodingMode 'Utf8' -RequireRunningDistribution $guardDistribution).TrimEnd([char[]]"`r`n")
    if (!$converted.StartsWith('/') -or $converted -match '[\r\n\x00]') {
        throw "wslpath did not return one absolute Linux path for $WindowsPath"
    }
    return $converted
}

function Invoke-Bootstrap([string[]]$BootstrapArguments, [switch]$Root, [int]$TimeoutSeconds = 1500, [switch]$RequireRunning) {
    $arguments = @('-d', $Distro)
    if ($Root) { $arguments += @('-u', 'root') }
    $arguments += @('--exec', '/usr/bin/python3', '-I', $script:LinuxBootstrap)
    $arguments += $BootstrapArguments
    $guardDistribution = if ($RequireRunning) { $Distro } else { '' }
    $text = Invoke-WslText -Arguments $arguments -TimeoutSeconds $TimeoutSeconds -OutputEncodingMode 'Utf8' -RequireRunningDistribution $guardDistribution
    try { $result = $text | ConvertFrom-Json } catch { throw "Bootstrap did not return strict JSON: $text" }
    if ($null -eq $result -or $result.schema -ne 1) { throw 'Unsupported bootstrap response schema' }
    if ($result.PSObject.Properties['error']) { throw ([string]$result.error) }
    return $result
}

function Get-WslVhdFileInfo([string]$Path) {
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.PSIsContainer) { throw 'Registered VHD is not a file' }
    $allocated = $null
    try {
        if ($null -eq (Get-Variable -Name WslStorageQueryType -Scope Script -ErrorAction SilentlyContinue)) {
            # Emit the read-only Win32 signature in memory. Unlike Add-Type on
            # Windows PowerShell, this needs no compiler or temporary files.
            $assemblyName = [Reflection.AssemblyName]::new('WslStorageFileQuery')
            if ($PSVersionTable.PSEdition -eq 'Desktop') {
                $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly($assemblyName, [Reflection.Emit.AssemblyBuilderAccess]::Run)
            } else {
                $assembly = [Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($assemblyName, [Reflection.Emit.AssemblyBuilderAccess]::Run)
            }
            $module = $assembly.DefineDynamicModule('WslStorageFileQuery')
            $type = $module.DefineType('WslStorageFileQuery', [Reflection.TypeAttributes]'Public, Sealed, Abstract')
            $method = $type.DefinePInvokeMethod('GetCompressedFileSizeW', 'kernel32.dll',
                [Reflection.MethodAttributes]'Public, Static, PinvokeImpl', [Reflection.CallingConventions]::Standard,
                [uint32], [type[]]@([string], [uint32].MakeByRefType()),
                [Runtime.InteropServices.CallingConvention]::Winapi, [Runtime.InteropServices.CharSet]::Unicode)
            $method.SetImplementationFlags([Reflection.MethodImplAttributes]::PreserveSig)
            $script:WslStorageQueryType = $type.CreateType()
        }
        [uint32]$high = 0
        $query = $script:WslStorageQueryType
        [uint32]$low = $query::GetCompressedFileSizeW($file.FullName, [ref]$high)
        # Fail closed even for the ambiguous valid 0xffffffff return value.
        if ($low -ne [uint32]::MaxValue) { $allocated = ([uint64]$high * 4294967296) + $low }
    } catch { $allocated = $null }
    return @{ file_bytes = [uint64]$file.Length; allocated_bytes = $allocated
        sparse = [bool]($file.Attributes -band [IO.FileAttributes]::SparseFile) }
}

function Get-WslVhdFootprint([string]$Distribution) {
    $result = [ordered]@{ distribution = $Distribution; status = 'unknown'; file_bytes = $null
        allocated_bytes = $null; sparse = $null; reason = 'registered VHD unavailable' }
    try {
        $registrations = @(Get-ChildItem -LiteralPath 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss' -ErrorAction Stop |
            ForEach-Object { Get-ItemProperty -LiteralPath $_.PSPath -ErrorAction Stop } |
            Where-Object { $_.DistributionName -ceq $Distribution })
        if ($registrations.Count -ne 1) { return [pscustomobject]$result }
        $base = [string]$registrations[0].BasePath
        if (![IO.Path]::IsPathRooted($base)) { return [pscustomobject]$result }
        $vhdFileName = 'ext4.vhdx'
        $registeredName = $registrations[0].PSObject.Properties['VhdFileName']
        if ($null -ne $registeredName) {
            # Only an absent value permits the legacy default. Invalid REG_SZ
            # values must not silently query a different disk.
            if ($registeredName.Value -isnot [string] -or [string]::IsNullOrWhiteSpace($registeredName.Value)) {
                return [pscustomobject]$result
            }
            $vhdFileName = $registeredName.Value
        }
        if ([IO.Path]::IsPathRooted($vhdFileName) -or $vhdFileName -match '[\x00-\x1f<>:"|?*]' -or
            $vhdFileName -match '(^|[\\/])\.{1,2}([\\/]|$)' -or $vhdFileName -match '[. ]([\\/]|$)') {
            return [pscustomobject]$result
        }
        $basePath = [IO.Path]::GetFullPath($base).TrimEnd([char[]]'\/') + [IO.Path]::DirectorySeparatorChar
        $vhdPath = [IO.Path]::GetFullPath((Join-Path $basePath $vhdFileName))
        if (!$vhdPath.StartsWith($basePath, [StringComparison]::OrdinalIgnoreCase)) { return [pscustomobject]$result }
        $info = Get-WslVhdFileInfo $vhdPath
        $result.file_bytes = $info.file_bytes
        $result.allocated_bytes = $info.allocated_bytes
        $result.sparse = $info.sparse
        if ($null -ne $info.allocated_bytes) {
            $result.status = 'complete'
            $result.reason = 'host file size and allocated size; guest df measures different usage'
        } else { $result.reason = 'allocated size unavailable; file size only' }
    } catch { $result.reason = 'registered VHD missing, inaccessible or incomplete' }
    return [pscustomobject]$result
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
    $Distro = Resolve-SelectedDistribution $distros $Distro
    if (!$Apply) {
        $running = @(ConvertFrom-DistroList (Invoke-WslText -Arguments @('--list', '--running', '--quiet') -OutputEncodingMode 'Utf16Le'))
        if ($running -cnotcontains $Distro) {
            $footprint = Get-WslVhdFootprint $Distro
            $status = [pscustomobject]@{ schema = 1; ready = $false; missing = @('distribution_not_running')
                storage = $null; doctor_checks = $null
                live_execution = @{ status = 'unknown'; reason = 'not tested by read-only readiness' }
                wsl_vhd_footprint = $footprint }
            if ($Json) { $status | ConvertTo-Json -Depth 32 -Compress }
            else { Write-Output 'Host prerequisites unknown: selected distribution is stopped; nothing was started.'; $footprint | ConvertTo-Json -Compress }
            exit 1
        }
    }
    $bootstrap = Join-Path $PSScriptRoot 'mars-wsl-bootstrap.py'
    if (!(Test-Path -LiteralPath $bootstrap -PathType Leaf)) { throw "Missing adjacent bootstrap: $bootstrap" }
    $script:LinuxBootstrap = ConvertTo-LinuxPath $bootstrap -RequireRunning:(!$Apply)
    # Inspection also proves that the distro's default user is non-root.
    $checkArguments = @('--check')
    if ($Repo) { $checkArguments += @('--repo', $Repo) }
    $status = Invoke-Bootstrap -BootstrapArguments $checkArguments -RequireRunning:(!$Apply)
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
        $status = Invoke-Bootstrap -BootstrapArguments $checkArguments
    }
    # Independent host storage evidence must never delay a running guard -> exec.
    $footprint = Get-WslVhdFootprint $Distro
    if (!$Apply) {
        $status | Add-Member -NotePropertyName running_state_guard -NotePropertyValue 'Immediate pre-exec --list --running guard; wsl.exe has no kernel attach-only flag and no attach lock is held; a concurrent stop can still race guest launch.' -Force
    }
    if ($Json) {
        $status | Add-Member -NotePropertyName wsl_vhd_footprint -NotePropertyValue $footprint -Force
        $status | ConvertTo-Json -Depth 32 -Compress
    } else {
        Write-Output "WSL distribution: $Distro"
        Write-Output "Prerequisites ready: $($status.ready)"
        if ($status.missing.Count) { Write-Output "Missing: $($status.missing -join ', ')" }
        Write-Output "Recommended MARS: $($status.recommended_maco)"
        Write-Output "Workbench prepared: $($status.workbench_prepared)"
        Write-Output "Storage-policy compliance: $(if ($null -eq $status.storage) { 'unknown / not reported by binary' } elseif ($status.storage.has_failures) { 'failures observed' } else { 'see storage checks and warnings' })"
        $status.storage | ConvertTo-Json -Depth 32
        Write-Output 'Live execution qualification: unknown / not tested by read-only readiness'
        $footprint | ConvertTo-Json -Compress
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
