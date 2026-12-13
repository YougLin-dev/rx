#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Pre-Cargo bootstrap entrypoint for `cargo xtask check-arch`.
# Audits ambient environment variables, symlink/junction safety, `CARGO_HOME`, `RUSTUP_HOME`,
# `RUSTUP_TOOLCHAIN`, `rust-toolchain{,.toml}` overrides, repo `.cargo/config.toml`,
# `$CARGO_HOME/config{,.toml}`, and every ancestor `<dir>/.cargo/config{,.toml}`
# BEFORE invoking `cargo` at all, preventing hostile Cargo/Rustup config keys or
# in-repo/symlinked toolchains from affecting `xtask` compilation or execution.

$IsWindowsPlatform = ([System.IO.Path]::DirectorySeparatorChar -eq '\')
$PathComparison = if ($IsWindowsPlatform) {
    [System.StringComparison]::OrdinalIgnoreCase
} else {
    [System.StringComparison]::Ordinal
}
$PathComparer = if ($IsWindowsPlatform) {
    [System.StringComparer]::OrdinalIgnoreCase
} else {
    [System.StringComparer]::Ordinal
}

$RepoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$RepoRootNorm = $RepoRoot.TrimEnd('\', '/')
$Violations = New-Object System.Collections.Generic.List[string]

function Add-Violation([string]$Msg) {
    $Violations.Add($Msg)
}

function Test-HasWindowsVerbatimOrDevicePrefix([string]$PathStr) {
    if (-not $IsWindowsPlatform -or [string]::IsNullOrEmpty($PathStr)) {
        return $false
    }
    $norm = $PathStr.Replace('/', '\')
    return ($norm.StartsWith('\\?\') -or $norm.StartsWith('\\.\') -or $norm.StartsWith('\??\'))
}

function Test-HasParentDirSegment([string]$PathStr) {
    if ([string]::IsNullOrEmpty($PathStr)) {
        return $false
    }
    $parts = if ($IsWindowsPlatform) { $PathStr -split '[\\/]' } else { $PathStr -split '/' }
    foreach ($seg in $parts) {
        if ($seg -eq '..') {
            return $true
        }
    }
    return $false
}

function Remove-WindowsVerbatimPrefix([string]$PathStr) {
    if (-not $IsWindowsPlatform -or [string]::IsNullOrEmpty($PathStr)) {
        return $PathStr
    }
    $norm = $PathStr.Replace('/', '\')
    $lower = $norm.ToLowerInvariant()
    foreach ($uncPfx in @('\\?\unc\', '\\.\unc\', '\??\unc\')) {
        if ($lower.StartsWith($uncPfx)) {
            return ('\\' + $norm.Substring($uncPfx.Length))
        }
    }
    foreach ($devPfx in @('\\?\', '\\.\', '\??\')) {
        if ($lower.StartsWith($devPfx)) {
            return $norm.Substring($devPfx.Length)
        }
    }
    return $PathStr
}

function Test-IsStrictAbsolutePath([string]$PathStr) {
    if ([string]::IsNullOrWhiteSpace($PathStr)) {
        return $false
    }
    if (Test-HasParentDirSegment $PathStr) {
        return $false
    }
    if ($IsWindowsPlatform) {
        if (Test-HasWindowsVerbatimOrDevicePrefix $PathStr) {
            return $false
        }
        # Reject relative paths, Windows drive-relative paths (`\foo`, `/foo`, `C:foo`),
        # and Windows verbatim/device paths (`\\?\`, `\\.\`, `\??\`, `//?/`, `//./`, `/??/`).
        return ($PathStr -match '^[A-Za-z]:[\\/]' -or $PathStr -match '^\\\\[^\\?.][^\\]*[\\/][^\\]+')
    }
    return $PathStr.StartsWith('/')
}

function Test-IsSafeSinglePathSegment([string]$Name) {
    if ([string]::IsNullOrEmpty($Name)) {
        return $false
    }
    return ($Name -cmatch '^[A-Za-z0-9_][A-Za-z0-9._-]*$')
}

function Get-ReparseItemOrNull([string]$PathToCheck) {
    # Uses `Get-Item` directly (NOT `Test-Path`), so broken symlinks/junctions are still detected.
    return (Get-Item -LiteralPath $PathToCheck -Force -ErrorAction SilentlyContinue)
}

function Test-IsReparseOrSymlink([string]$PathToCheck) {
    $item = Get-ReparseItemOrNull $PathToCheck
    if ($null -eq $item) {
        return $false
    }
    return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Get-ReparseTargetString($Item) {
    if ($Item.PSObject.Properties['LinkTarget'] -and -not [string]::IsNullOrEmpty([string]$Item.LinkTarget)) {
        return [string]$Item.LinkTarget
    }
    if ($Item.PSObject.Properties['Target'] -and $null -ne $Item.Target) {
        $arr = @($Item.Target)
        if ($arr.Count -gt 0 -and -not [string]::IsNullOrEmpty([string]$arr[0])) {
            return [string]$arr[0]
        }
    }
    return $null
}

function Resolve-CanonicalPath([string]$InputPath) {
    # Resolves every existing symlink/junction component from root downward (works on PS 5.1 & 7+),
    # normalizing Windows verbatim/device prefixes and preserving any nonexistent tail segments so
    # `<junction_to_repo>\nonexistent_sub` resolves inside `$RepoRootCanonNorm`. Fails closed on
    # unresolvable reparse points or hop cycles.
    $stripped = Remove-WindowsVerbatimPrefix $InputPath
    $cur = [System.IO.Path]::GetFullPath($stripped)
    for ($hop = 0; $hop -lt 32; $hop++) {
        $root = [System.IO.Path]::GetPathRoot($cur)
        if ([string]::IsNullOrEmpty($root)) {
            return $cur
        }
        $rest = $cur.Substring($root.Length)
        $parts = @($rest -split '[\\/]' | Where-Object { -not [string]::IsNullOrEmpty($_) })
        $prefix = $root
        $redirected = $false
        for ($i = 0; $i -lt $parts.Count; $i++) {
            $prefix = Join-Path $prefix $parts[$i]
            $item = Get-ReparseItemOrNull $prefix
            if ($null -eq $item) {
                for ($j = $i + 1; $j -lt $parts.Count; $j++) {
                    $prefix = Join-Path $prefix $parts[$j]
                }
                return [System.IO.Path]::GetFullPath($prefix)
            }
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                $target = Get-ReparseTargetString $item
                if ([string]::IsNullOrEmpty($target)) {
                    throw "unable to resolve reparse point target for '$prefix'"
                }
                $target = Remove-WindowsVerbatimPrefix $target
                if ($IsWindowsPlatform -and ($target.StartsWith('\') -or $target.StartsWith('/')) -and (-not $target.StartsWith('\\')) -and (-not $target.StartsWith('//'))) {
                    # Windows single-slash drive-rooted path (`\code\rx` or `/code/rx`):
                    # anchor to the same drive root as `$prefix`, NOT `$parentDir`.
                    $prefixRoot = [System.IO.Path]::GetPathRoot($prefix)
                    if ([string]::IsNullOrEmpty($prefixRoot)) {
                        throw "unable to determine drive root for '$prefix' when resolving drive-rooted target '$target'"
                    }
                    $target = Join-Path $prefixRoot ($target.TrimStart('\', '/'))
                } elseif ($IsWindowsPlatform -and ($target -match '^[A-Za-z]:(?![\\/])')) {
                    # Windows drive-relative path (`C:foo`): fail closed.
                    throw "reparse point target '$target' for '$prefix' uses forbidden Windows drive-relative path"
                } elseif (
                    ($IsWindowsPlatform -and ($target -match '^[A-Za-z]:[\\/]' -or $target -match '^\\\\[^\\?.][^\\]*[\\/][^\\]+' -or $target -match '^//[^/?.][^/]*[\\/][^/]+')) -or
                    ((-not $IsWindowsPlatform) -and $target.StartsWith('/'))
                ) {
                    # Already fully rooted (including rooted paths containing internal `..` segments):
                    # keep `$target` directly so `GetFullPath` collapses internal `..`.
                    if ($IsWindowsPlatform -and $target.StartsWith('//')) {
                        $target = $target.Replace('/', '\')
                    }
                } else {
                    $parentDir = [System.IO.Path]::GetDirectoryName($prefix)
                    $target = Join-Path $parentDir $target
                }
                $rebuilt = [System.IO.Path]::GetFullPath($target)
                for ($j = $i + 1; $j -lt $parts.Count; $j++) {
                    $rebuilt = Join-Path $rebuilt $parts[$j]
                }
                $cur = [System.IO.Path]::GetFullPath($rebuilt)
                $redirected = $true
                break
            }
        }
        if (-not $redirected) {
            return $cur
        }
    }
    throw "symlink/junction resolution exceeded 32 hops for '$InputPath'"
}

$RepoRootCanon = $RepoRoot
try {
    $RepoRootCanon = Resolve-CanonicalPath $RepoRoot
} catch {
    Add-Violation "failed to canonicalize workspace root '$RepoRoot': $_"
}
$RepoRootCanonNorm = $RepoRootCanon.TrimEnd('\', '/')

function Test-PathEqualsOrUnder([string]$NormPath, [string]$BaseNorm) {
    if ($NormPath.Equals($BaseNorm, $PathComparison)) {
        return $true
    }
    $sep = [System.IO.Path]::DirectorySeparatorChar
    return $NormPath.StartsWith($BaseNorm + $sep, $PathComparison)
}

function Test-PathIsWithinOrEqualRepo([string]$Candidate) {
    $stripped = Remove-WindowsVerbatimPrefix $Candidate
    $lexNorm = [System.IO.Path]::GetFullPath($stripped).TrimEnd('\', '/')
    if ((Test-PathEqualsOrUnder $lexNorm $RepoRootNorm) -or (Test-PathEqualsOrUnder $lexNorm $RepoRootCanonNorm)) {
        return $true
    }
    try {
        $canonNorm = (Resolve-CanonicalPath $stripped).TrimEnd('\', '/')
    } catch {
        Add-Violation "failed to canonicalize path '$Candidate' (broken or cyclic symlink/junction?): $_"
        return $true
    }
    return ((Test-PathEqualsOrUnder $canonNorm $RepoRootNorm) -or (Test-PathEqualsOrUnder $canonNorm $RepoRootCanonNorm))
}

function Test-ForbiddenNativeToolEnvVar([string]$UpperKey, $ValStr) {
    # Exempt ambient `LD_LIBRARY_PATH` in runtime env (still blocked in Cargo `[env]` configs).
    if ($UpperKey -ceq 'LD_LIBRARY_PATH') {
        return $false
    }
    if ($UpperKey -ceq 'CC_KNOWN_WRAPPER_CUSTOM') {
        if ($null -eq $ValStr) {
            return $true
        }
        $t = ([string]$ValStr).Trim()
        return (-not ($t -ceq '' -or $t -ceq 'kache' -or $t -ceq 'sccache' -or $t -ceq 'ccache'))
    }
    $stems = @(
        'CC', 'CXX', 'AR', 'LD', 'AS', 'RANLIB', 'NM', 'STRIP', 'OBJCOPY', 'DLLTOOL',
        'NVCC', 'CC_MASM_ASM', 'CXXSTDLIB',
        'CFLAGS', 'CXXFLAGS', 'CPPFLAGS', 'ARFLAGS', 'RANLIBFLAGS', 'LDFLAGS', 'ASFLAGS'
    )
    $exactExtra = @(
        'LINK', '_LINK_', 'CROSS_COMPILE', 'RUSTC_LINKER', 'CRATE_CC_NO_DEFAULTS', 'COMPILER_PATH',
        'GCC_EXEC_PREFIX', 'CCC_OVERRIDE_OPTIONS', 'CL', '_CL_'
    )
    if (($stems -ccontains $UpperKey) -or ($exactExtra -ccontains $UpperKey)) {
        return $true
    }
    if ($UpperKey.StartsWith('HOST_') -and ($stems -ccontains $UpperKey.Substring(5))) {
        return $true
    }
    if ($UpperKey.StartsWith('TARGET_') -and ($stems -ccontains $UpperKey.Substring(7))) {
        return $true
    }
    foreach ($pfx in @(
            'CC_', 'CXX_', 'CXXSTDLIB_', 'AR_', 'LD_', 'AS_', 'RANLIB_', 'NM_', 'STRIP_',
            'NVCC_', 'DLLTOOL_', 'OBJCOPY_',
            'CFLAGS_', 'CXXFLAGS_', 'CPPFLAGS_', 'ARFLAGS_', 'RANLIBFLAGS_', 'LDFLAGS_', 'ASFLAGS_'
        )) {
        if ($UpperKey.StartsWith($pfx)) {
            return $true
        }
    }
    return $false
}

function Test-ForbiddenRuntimeEnvVar([string]$UpperKey, [string]$ValStr) {
    if ([string]::IsNullOrWhiteSpace($ValStr)) {
        return $false
    }
    if (Test-ForbiddenNativeToolEnvVar -UpperKey $UpperKey -ValStr $ValStr) {
        return $true
    }
    $exactForbidden = @(
        'RUSTC_WRAPPER',
        'RUSTC_WORKSPACE_WRAPPER',
        'CARGO_BUILD_RUSTC_WRAPPER',
        'CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER',
        'RUSTC',
        'CARGO_BUILD_RUSTC',
        'RUSTDOC',
        'CARGO_BUILD_RUSTDOC',
        'RUSTFLAGS',
        'CARGO_BUILD_RUSTFLAGS',
        'CARGO_ENCODED_RUSTFLAGS',
        'RUSTDOCFLAGS',
        'CARGO_BUILD_RUSTDOCFLAGS',
        'CARGO_ENCODED_RUSTDOCFLAGS',
        'RUSTC_BOOTSTRAP',
        'CLIPPY_CONF_DIR',
        'CARGO_BUILD_TARGET',
        'CARGO_REGISTRY_DEFAULT',
        'CARGO_REGISTRY_CREDENTIAL_PROVIDER',
        'CARGO_REGISTRY_GLOBAL_CREDENTIAL_PROVIDERS',
        'LD_PRELOAD',
        'DYLD_INSERT_LIBRARIES',
        'DYLD_FORCE_FLAT_NAMESPACE'
    )
    if ($exactForbidden -ccontains $UpperKey) {
        return $true
    }
    if ($UpperKey.StartsWith('CARGO_TARGET_') -and ($UpperKey -cne 'CARGO_TARGET_DIR')) {
        return $true
    }
    foreach ($prefix in @(
            'CARGO_ALIAS_',
            'CARGO_PATCH_',
            'CARGO_SOURCE_',
            'CARGO_ENV_',
            'CARGO_UNSTABLE_',
            'CARGO_PROFILE_',
            'CARGO_CREDENTIAL_ALIAS_',
            'LOOM_',
            'XTASK_BUILD_'
        )) {
        if ($UpperKey.StartsWith($prefix)) {
            return $true
        }
    }
    if ($UpperKey.StartsWith('CARGO_REGISTRIES_')) {
        $trimmed = $ValStr.Trim()
        $benign = ($UpperKey -ceq 'CARGO_REGISTRIES_CRATES_IO_PROTOCOL') -and (
            $trimmed -ceq 'sparse' -or $trimmed -ceq 'git'
        )
        return (-not $benign)
    }
    return $false
}

function Resolve-PlatformHomeDir([string]$Purpose) {
    # Matches Cargo & Rustup platform-exact default home resolution:
    # - Windows: `USERPROFILE` ONLY (never fall back to `HOME`, which Windows Cargo/Rustup ignore)
    # - Unix: `HOME` ONLY
    if ($IsWindowsPlatform) {
        if ([string]::IsNullOrEmpty($env:USERPROFILE)) {
            Add-Violation "unable to resolve $Purpose (neither $Purpose nor USERPROFILE is set on Windows)"
            return $null
        }
        if (-not (Test-IsStrictAbsolutePath $env:USERPROFILE)) {
            Add-Violation "USERPROFILE '$($env:USERPROFILE)' must be an absolute path to resolve $Purpose"
            return $null
        }
        return [System.IO.Path]::GetFullPath($env:USERPROFILE)
    }
    if ([string]::IsNullOrEmpty($env:HOME)) {
        Add-Violation "unable to resolve $Purpose (neither $Purpose nor HOME is set)"
        return $null
    }
    if (-not (Test-IsStrictAbsolutePath $env:HOME)) {
        Add-Violation "HOME '$($env:HOME)' must be an absolute path to resolve $Purpose"
        return $null
    }
    return [System.IO.Path]::GetFullPath($env:HOME)
}

function Resolve-ValidatedCargoHome {
    if (-not [string]::IsNullOrEmpty($env:CARGO_HOME)) {
        if (-not (Test-IsStrictAbsolutePath $env:CARGO_HOME)) {
            Add-Violation "CARGO_HOME '$($env:CARGO_HOME)' must be an absolute path (relative or drive-relative CARGO_HOME is forbidden)"
            return $null
        }
        return [System.IO.Path]::GetFullPath($env:CARGO_HOME)
    }
    $homeDir = Resolve-PlatformHomeDir 'CARGO_HOME'
    if ($null -eq $homeDir) {
        return $null
    }
    return [System.IO.Path]::GetFullPath((Join-Path $homeDir '.cargo'))
}

function Resolve-ValidatedRustupHome {
    if (-not [string]::IsNullOrEmpty($env:RUSTUP_HOME)) {
        if (-not (Test-IsStrictAbsolutePath $env:RUSTUP_HOME)) {
            Add-Violation "RUSTUP_HOME '$($env:RUSTUP_HOME)' must be an absolute path (relative or drive-relative RUSTUP_HOME is forbidden)"
            return $null
        }
        return [System.IO.Path]::GetFullPath($env:RUSTUP_HOME)
    }
    $homeDir = Resolve-PlatformHomeDir 'RUSTUP_HOME'
    if ($null -eq $homeDir) {
        return $null
    }
    return [System.IO.Path]::GetFullPath((Join-Path $homeDir '.rustup'))
}

function Test-CargoBinDir([string]$CargoDir, [string]$SourceLabel) {
    $binDir = Join-Path $CargoDir 'bin'
    if (Test-IsReparseOrSymlink $binDir) {
        Add-Violation "$SourceLabel bin directory '$binDir' must not be a symlink or junction"
        return
    }
    if (Test-PathIsWithinOrEqualRepo $binDir) {
        Add-Violation "$SourceLabel bin directory '$binDir' must not resolve inside workspace root '$RepoRoot'"
        return
    }
    $binItem = Get-ReparseItemOrNull $binDir
    if ($null -eq $binItem) {
        return
    }
    if (-not $binItem.PSIsContainer) {
        Add-Violation "$SourceLabel bin path '$binDir' must be a directory"
        return
    }
    $binCanonNorm = $null
    try {
        $binCanonNorm = (Resolve-CanonicalPath $binDir).TrimEnd('\', '/')
    } catch {
        Add-Violation "failed to canonicalize $SourceLabel bin directory '$binDir': $_"
        return
    }
    if ((Test-PathEqualsOrUnder $binCanonNorm $RepoRootNorm) -or (Test-PathEqualsOrUnder $binCanonNorm $RepoRootCanonNorm)) {
        Add-Violation "$SourceLabel bin directory '$binDir' must not resolve inside workspace root '$RepoRoot'"
        return
    }

    # `rustup[.exe]` itself MUST be a regular non-symlink file outside repo directly inside `bin/`.
    $rustupNames = if ($IsWindowsPlatform) { @('rustup.exe', 'rustup') } else { @('rustup') }
    foreach ($rn in $rustupNames) {
        $rp = Join-Path $binDir $rn
        if (Test-IsReparseOrSymlink $rp) {
            Add-Violation "$SourceLabel binary '$rp' must not be a symlink or junction"
            continue
        }
        $rItem = Get-ReparseItemOrNull $rp
        if ($null -ne $rItem) {
            if ($rItem.PSIsContainer) {
                Add-Violation "$SourceLabel binary '$rp' must be a regular file"
            } elseif (Test-PathIsWithinOrEqualRepo $rp) {
                Add-Violation "$SourceLabel binary '$rp' must not resolve inside workspace root '$RepoRoot'"
            }
        }
    }

    # `cargo[.exe]` and `rustc[.exe]` proxies inside `<CARGO_HOME>/bin`:
    # Real rustup installs frequently symlink `cargo.exe -> rustup.exe`. Allow symlinks ONLY
    # when their canonical target is an existing regular non-symlink file directly inside the
    # SAME canonical `<CARGO_HOME>/bin` directory and outside the workspace root.
    $proxyNames = if ($IsWindowsPlatform) { @('cargo.exe', 'cargo', 'rustc.exe', 'rustc') } else { @('cargo', 'rustc') }
    foreach ($pn in $proxyNames) {
        $pp = Join-Path $binDir $pn
        $pItem = Get-ReparseItemOrNull $pp
        if ($null -eq $pItem) {
            continue
        }
        if (($pItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $canonTarget = $null
            try {
                $canonTarget = (Resolve-CanonicalPath $pp).TrimEnd('\', '/')
            } catch {
                Add-Violation "$SourceLabel proxy '$pp' is an unresolvable symlink/junction: $_"
                continue
            }
            if ((Test-PathEqualsOrUnder $canonTarget $RepoRootNorm) -or (Test-PathEqualsOrUnder $canonTarget $RepoRootCanonNorm)) {
                Add-Violation "$SourceLabel proxy '$pp' must not resolve inside workspace root '$RepoRoot'"
                continue
            }
            $targetItem = Get-ReparseItemOrNull $canonTarget
            if ($null -eq $targetItem -or $targetItem.PSIsContainer -or (($targetItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)) {
                Add-Violation "$SourceLabel proxy '$pp' symlink target '$canonTarget' must be an existing regular non-symlink file"
                continue
            }
            $targetParent = ([System.IO.Path]::GetDirectoryName($canonTarget)).TrimEnd('\', '/')
            if (-not $targetParent.Equals($binCanonNorm, $PathComparison)) {
                Add-Violation "$SourceLabel proxy '$pp' symlink escapes '$binDir' (resolves to '$canonTarget')"
            }
        } else {
            if ($pItem.PSIsContainer) {
                Add-Violation "$SourceLabel proxy '$pp' must be a regular file"
            } elseif (Test-PathIsWithinOrEqualRepo $pp) {
                Add-Violation "$SourceLabel proxy '$pp' must not resolve inside workspace root '$RepoRoot'"
            }
        }
    }
}

function Test-RustupToolchainSingleDir([string]$TcEntry, [string]$SourceLabel) {
    if (Test-IsReparseOrSymlink $TcEntry) {
        Add-Violation "rustup toolchain entry '$TcEntry' (from $SourceLabel) must not be a symlink or junction"
        return
    }
    if (Test-PathIsWithinOrEqualRepo $TcEntry) {
        Add-Violation "rustup toolchain entry '$TcEntry' (from $SourceLabel) must not resolve inside workspace root '$RepoRoot'"
        return
    }
    $entryItem = Get-ReparseItemOrNull $TcEntry
    if ($null -eq $entryItem) {
        return
    }
    if (-not $entryItem.PSIsContainer) {
        Add-Violation "rustup toolchain entry '$TcEntry' (from $SourceLabel) must be a directory"
        return
    }
    $binDir = Join-Path $TcEntry 'bin'
    if (Test-IsReparseOrSymlink $binDir) {
        Add-Violation "rustup toolchain bin directory '$binDir' (from $SourceLabel) must not be a symlink or junction"
        return
    }
    if (Test-PathIsWithinOrEqualRepo $binDir) {
        Add-Violation "rustup toolchain bin directory '$binDir' (from $SourceLabel) must not resolve inside workspace root '$RepoRoot'"
        return
    }
    $binItem = Get-ReparseItemOrNull $binDir
    if ($null -eq $binItem) {
        return
    }
    if (-not $binItem.PSIsContainer) {
        Add-Violation "rustup toolchain bin path '$binDir' (from $SourceLabel) must be a directory"
        return
    }
    $binNames = if ($IsWindowsPlatform) { @('cargo.exe', 'cargo', 'rustc.exe', 'rustc') } else { @('cargo', 'rustc') }
    foreach ($bn in $binNames) {
        $binPath = Join-Path $binDir $bn
        if (Test-IsReparseOrSymlink $binPath) {
            Add-Violation "rustup toolchain binary '$binPath' (from $SourceLabel) must not be a symlink or junction"
            continue
        }
        $bItem = Get-ReparseItemOrNull $binPath
        if ($null -ne $bItem) {
            if ($bItem.PSIsContainer) {
                Add-Violation "rustup toolchain binary '$binPath' (from $SourceLabel) must be a regular file"
            } elseif (Test-PathIsWithinOrEqualRepo $binPath) {
                Add-Violation "rustup toolchain binary '$binPath' (from $SourceLabel) must not resolve inside workspace root '$RepoRoot'"
            }
        }
    }
}

function Test-RustupToolchainEntry([string]$TcDir, [string]$TcName, [string]$SourceLabel) {
    $trimmed = $TcName.Trim()
    if (-not (Test-IsSafeSinglePathSegment $trimmed)) {
        Add-Violation "$SourceLabel '$TcName' must be a safe single toolchain name (paths and directory separators are forbidden)"
        return
    }
    $candidates = New-Object System.Collections.Generic.List[string]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ($PathComparer)
    $exact = Join-Path $TcDir $trimmed
    if ($seen.Add($exact)) {
        $candidates.Add($exact)
    }
    if (Test-Path -LiteralPath $TcDir -PathType Container) {
        $dashPfx = "$trimmed-"
        $dotPfx = "$trimmed."
        foreach ($child in Get-ChildItem -LiteralPath $TcDir -Force -ErrorAction SilentlyContinue) {
            $nm = $child.Name
            if ($nm.Equals($trimmed, $PathComparison) -or $nm.StartsWith($dashPfx, $PathComparison) -or $nm.StartsWith($dotPfx, $PathComparison)) {
                $full = Join-Path $TcDir $nm
                if ($seen.Add($full)) {
                    $candidates.Add($full)
                }
            }
        }
    }
    foreach ($cand in $candidates) {
        Test-RustupToolchainSingleDir -TcEntry $cand -SourceLabel $SourceLabel
    }
}

function Inspect-RustToolchainOverrideDir([string]$DirPath, [string]$ScopeLabel) {
    foreach ($name in @('rust-toolchain', 'rust-toolchain.toml')) {
        $cand = Join-Path $DirPath $name
        if ($null -ne (Get-ReparseItemOrNull $cand)) {
            Add-Violation "$ScopeLabel '$DirPath' contains forbidden rustup override file '$name'"
        }
    }
}

function Find-Python311 {
    $prevEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        foreach ($candidate in @(@('python3'), @('python'), @('py', '-3'))) {
            $cmd = Get-Command $candidate[0] -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($null -eq $cmd) {
                continue
            }
            if ($cmd.Source -and ($cmd.Source -like '*\WindowsApps\*')) {
                continue
            }
            if ($cmd.Source -and (Test-PathIsWithinOrEqualRepo $cmd.Source)) {
                Add-Violation "resolved Python executable '$($cmd.Source)' must not reside inside workspace root '$RepoRoot'"
                return $null
            }
            $probeArgs = New-Object System.Collections.Generic.List[string]
            if ($candidate.Count -gt 1) {
                for ($i = 1; $i -lt $candidate.Count; $i++) {
                    $probeArgs.Add($candidate[$i])
                }
            }
            # `-I` (isolated mode) ignores CWD, `PYTHONPATH`, user site-packages, and `PYTHON*` env vars.
            $probeArgs.Add('-I')
            $probeArgs.Add('-c')
            $probeArgs.Add('import sys, tomllib; assert sys.version_info >= (3, 11)')
            try {
                & $cmd.Source @probeArgs 2>$null | Out-Null
                if ($LASTEXITCODE -eq 0) {
                    $found = New-Object System.Collections.Generic.List[string]
                    $found.Add($cmd.Source)
                    if ($candidate.Count -gt 1) {
                        for ($i = 1; $i -lt $candidate.Count; $i++) {
                            $found.Add($candidate[$i])
                        }
                    }
                    return ,($found.ToArray())
                }
            } catch {
                continue
            }
        }
        return $null
    } finally {
        $ErrorActionPreference = $prevEap
    }
}

Push-Location -LiteralPath $RepoRoot
try {
    # 1. Pre-Cargo ambient environment audit.
    foreach ($entry in Get-ChildItem Env:) {
        $upper = $entry.Name.ToUpperInvariant()
        if (Test-ForbiddenRuntimeEnvVar -UpperKey $upper -ValStr ([string]$entry.Value)) {
            Add-Violation "forbidden ambient environment variable '$($entry.Name)' is set before invoking Cargo"
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($env:RUSTUP_TOOLCHAIN)) {
        if (-not (Test-IsSafeSinglePathSegment $env:RUSTUP_TOOLCHAIN.Trim())) {
            Add-Violation "RUSTUP_TOOLCHAIN '$($env:RUSTUP_TOOLCHAIN)' must be a safe single toolchain name (paths and directory separators are forbidden)"
        }
    }

    # 2. Resolve and validate CARGO_HOME & RUSTUP_HOME (strict abs, non-symlink/junction, non-in-repo).
    $CargoHome = Resolve-ValidatedCargoHome
    $CargoHomeNorm = $null
    $CargoHomeCanonNorm = $null
    if ($null -ne $CargoHome) {
        $CargoHomeNorm = $CargoHome.TrimEnd('\', '/')
        if (Test-IsReparseOrSymlink $CargoHome) {
            Add-Violation "CARGO_HOME '$CargoHome' must not be a symlink or junction"
        } else {
            $chItem = Get-ReparseItemOrNull $CargoHome
            if ($null -ne $chItem -and -not $chItem.PSIsContainer) {
                Add-Violation "CARGO_HOME '$CargoHome' is not a directory"
            }
        }
        if (Test-PathIsWithinOrEqualRepo $CargoHome) {
            Add-Violation "CARGO_HOME '$CargoHome' must not reside inside workspace root '$RepoRoot'"
        } else {
            try {
                $CargoHomeCanonNorm = (Resolve-CanonicalPath $CargoHome).TrimEnd('\', '/')
            } catch {
                Add-Violation "failed to canonicalize CARGO_HOME '$CargoHome': $_"
            }
            $chItem = Get-ReparseItemOrNull $CargoHome
            if ($null -ne $chItem -and $chItem.PSIsContainer -and -not (Test-IsReparseOrSymlink $CargoHome)) {
                Test-CargoBinDir -CargoDir $CargoHome -SourceLabel 'CARGO_HOME'
            }
        }
    }

    # Whenever platform home (`USERPROFILE` on Windows, `HOME` on Unix) is set, validate it
    # and `<home>/.cargo/bin` unconditionally even when `CARGO_HOME` and `RUSTUP_HOME` are explicit,
    # because `xtask` probes `<home>/.cargo/bin/rustup` as a fallback if `<CARGO_HOME>/bin` lacks rustup.
    $PlatformHomeVarName = if ($IsWindowsPlatform) { 'USERPROFILE' } else { 'HOME' }
    $PlatformHomeRaw = if ($IsWindowsPlatform) { $env:USERPROFILE } else { $env:HOME }
    if (-not [string]::IsNullOrEmpty($PlatformHomeRaw)) {
        if (-not (Test-IsStrictAbsolutePath $PlatformHomeRaw)) {
            Add-Violation "$PlatformHomeVarName '$PlatformHomeRaw' must be an absolute path (relative, '..' or verbatim/device paths are forbidden)"
        } else {
            $platformHomeFull = [System.IO.Path]::GetFullPath($PlatformHomeRaw)
            if (Test-IsReparseOrSymlink $platformHomeFull) {
                Add-Violation "$PlatformHomeVarName '$platformHomeFull' must not be a symlink or junction"
            } elseif (Test-PathIsWithinOrEqualRepo $platformHomeFull) {
                Add-Violation "$PlatformHomeVarName '$platformHomeFull' must not reside inside workspace root '$RepoRoot'"
            } else {
                $phItem = Get-ReparseItemOrNull $platformHomeFull
                if ($null -ne $phItem -and -not $phItem.PSIsContainer) {
                    Add-Violation "$PlatformHomeVarName '$platformHomeFull' is not a directory"
                } elseif ($null -ne $phItem -and $phItem.PSIsContainer) {
                    $homeDotCargo = [System.IO.Path]::GetFullPath((Join-Path $platformHomeFull '.cargo'))
                    $homeDotCargoNorm = $homeDotCargo.TrimEnd('\', '/')
                    $sameAsCargoHome = ($null -ne $CargoHomeNorm -and $homeDotCargoNorm.Equals($CargoHomeNorm, $PathComparison))
                    if (-not $sameAsCargoHome) {
                        if (Test-IsReparseOrSymlink $homeDotCargo) {
                            Add-Violation "$PlatformHomeVarName fallback Cargo directory '$homeDotCargo' must not be a symlink or junction"
                        } elseif (Test-PathIsWithinOrEqualRepo $homeDotCargo) {
                            Add-Violation "$PlatformHomeVarName fallback Cargo directory '$homeDotCargo' must not reside inside workspace root '$RepoRoot'"
                        } else {
                            $hdcItem = Get-ReparseItemOrNull $homeDotCargo
                            if ($null -ne $hdcItem -and -not $hdcItem.PSIsContainer) {
                                Add-Violation "$PlatformHomeVarName fallback Cargo path '$homeDotCargo' is not a directory"
                            } elseif ($null -ne $hdcItem -and $hdcItem.PSIsContainer) {
                                Test-CargoBinDir -CargoDir $homeDotCargo -SourceLabel "$PlatformHomeVarName fallback .cargo"
                            }
                        }
                    }
                }
            }
        }
    }

    $RustupHome = Resolve-ValidatedRustupHome
    $RustupSettingsFile = $null
    $RustupToolchainsDir = $null
    if ($null -ne $RustupHome) {
        if (Test-IsReparseOrSymlink $RustupHome) {
            Add-Violation "RUSTUP_HOME '$RustupHome' must not be a symlink or junction"
        } else {
            $rhItem = Get-ReparseItemOrNull $RustupHome
            if ($null -ne $rhItem -and -not $rhItem.PSIsContainer) {
                Add-Violation "RUSTUP_HOME '$RustupHome' is not a directory"
            }
        }
        if (Test-PathIsWithinOrEqualRepo $RustupHome) {
            Add-Violation "RUSTUP_HOME '$RustupHome' must not reside inside workspace root '$RepoRoot'"
        } else {
            $rhItem = Get-ReparseItemOrNull $RustupHome
            if ($null -ne $rhItem -and $rhItem.PSIsContainer -and -not (Test-IsReparseOrSymlink $RustupHome)) {
                $tcDir = Join-Path $RustupHome 'toolchains'
                if (Test-IsReparseOrSymlink $tcDir) {
                    Add-Violation "rustup toolchains directory '$tcDir' must not be a symlink or junction"
                } else {
                    $tcItem = Get-ReparseItemOrNull $tcDir
                    if ($null -ne $tcItem -and -not $tcItem.PSIsContainer) {
                        Add-Violation "rustup toolchains path '$tcDir' is not a directory"
                    } elseif ($null -ne $tcItem -and $tcItem.PSIsContainer) {
                        $RustupToolchainsDir = $tcDir
                        if (-not [string]::IsNullOrWhiteSpace($env:RUSTUP_TOOLCHAIN)) {
                            Test-RustupToolchainEntry -TcDir $tcDir -TcName $env:RUSTUP_TOOLCHAIN.Trim() -SourceLabel 'RUSTUP_TOOLCHAIN'
                        }
                    }
                }
                $settingsPath = Join-Path $RustupHome 'settings.toml'
                if (Test-IsReparseOrSymlink $settingsPath) {
                    Add-Violation "rustup settings file '$settingsPath' must not be a symlink"
                } else {
                    $stItem = Get-ReparseItemOrNull $settingsPath
                    if ($null -ne $stItem) {
                        if ($stItem.PSIsContainer) {
                            Add-Violation "rustup settings path '$settingsPath' must be a regular file"
                        } else {
                            $RustupSettingsFile = $settingsPath
                        }
                    }
                }
            }
        }
    }

    # 3. Validate repo `.cargo` directory, exact single entry `config.toml`, symlink safety,
    #    and forbid `rust-toolchain` / `rust-toolchain.toml` in repo root and all ancestors.
    Inspect-RustToolchainOverrideDir -DirPath $RepoRoot -ScopeLabel 'workspace root'
    if (-not $RepoRootCanonNorm.Equals($RepoRootNorm, $PathComparison)) {
        Inspect-RustToolchainOverrideDir -DirPath $RepoRootCanon -ScopeLabel 'canonical workspace root'
    }

    $RepoCargoDir = Join-Path $RepoRoot '.cargo'
    $RepoCargoCfg = Join-Path $RepoCargoDir 'config.toml'
    $RepoLegacyCfg = Join-Path $RepoCargoDir 'config'
    if (Test-IsReparseOrSymlink $RepoCargoDir) {
        Add-Violation "repo Cargo config directory '$RepoCargoDir' must not be a symlink"
    } elseif (Test-Path -LiteralPath $RepoCargoDir -PathType Container) {
        foreach ($item in Get-ChildItem -LiteralPath $RepoCargoDir -Force -ErrorAction Stop) {
            if ($item.Name -cne 'config.toml') {
                Add-Violation "repo Cargo config directory '$RepoCargoDir' contains unexpected or shadowing entry '$($item.Name)' (only exact 'config.toml' is permitted)"
            }
        }
    }
    if ($null -ne (Get-ReparseItemOrNull $RepoLegacyCfg)) {
        Add-Violation "legacy repo Cargo config '$RepoLegacyCfg' is forbidden"
    }
    if (Test-IsReparseOrSymlink $RepoCargoCfg) {
        Add-Violation "repo Cargo config '$RepoCargoCfg' must not be a symlink"
    } elseif (-not (Test-Path -LiteralPath $RepoCargoCfg -PathType Leaf)) {
        Add-Violation "missing required repo Cargo config '$RepoCargoCfg'"
    }

    # 4. Discover `$CARGO_HOME/config{,.toml}` and ancestor `<dir>/.cargo/config{,.toml}` files,
    #    and reject `rust-toolchain{,.toml}` in every ancestor directory above `$RepoRoot`.
    $AmbientConfigs = New-Object System.Collections.Generic.List[object]
    $SeenPaths = New-Object 'System.Collections.Generic.HashSet[string]' ($PathComparer)

    function Collect-AmbientConfigs([string]$DirPath, [bool]$IsAncestor) {
        $dirItem = Get-ReparseItemOrNull $DirPath
        if ($null -eq $dirItem) {
            return
        }
        if (($dirItem.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            $kind = if ($IsAncestor) { 'ancestor Cargo config directory' } else { 'CARGO_HOME' }
            Add-Violation "$kind '$DirPath' must not be a symlink"
            return
        }
        if (-not $dirItem.PSIsContainer) {
            return
        }
        foreach ($item in Get-ChildItem -LiteralPath $DirPath -Force -ErrorAction Stop) {
            $lower = $item.Name.ToLowerInvariant()
            if ($lower -ne 'config.toml' -and $lower -ne 'config') {
                continue
            }
            $full = [System.IO.Path]::GetFullPath($item.FullName)
            if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                Add-Violation "ambient Cargo config '$full' must not be a symlink"
                continue
            }
            if ($item.PSIsContainer) {
                continue
            }
            if ($SeenPaths.Add($full)) {
                $AmbientConfigs.Add([PSCustomObject]@{
                    Path = $full
                    IsAncestor = $IsAncestor
                })
            }
        }
    }

    if ($null -ne $CargoHome -and -not (Test-IsReparseOrSymlink $CargoHome)) {
        Collect-AmbientConfigs -DirPath $CargoHome -IsAncestor $false
    }

    $SeenAncestorDirs = New-Object 'System.Collections.Generic.HashSet[string]' ($PathComparer)
    foreach ($startRoot in @($RepoRoot, $RepoRootCanon)) {
        $Cursor = [System.IO.Path]::GetDirectoryName($startRoot)
        while (-not [string]::IsNullOrEmpty($Cursor)) {
            if ($SeenAncestorDirs.Add($Cursor)) {
                Inspect-RustToolchainOverrideDir -DirPath $Cursor -ScopeLabel 'ancestor directory'
                $DotCargo = [System.IO.Path]::GetFullPath((Join-Path $Cursor '.cargo'))
                $DotCargoNorm = $DotCargo.TrimEnd('\', '/')
                $IsCargoHome = ($null -ne $CargoHomeNorm -and $DotCargoNorm.Equals($CargoHomeNorm, $PathComparison))
                if (-not $IsCargoHome -and $null -ne $CargoHomeCanonNorm) {
                    try {
                        $dcCanon = (Resolve-CanonicalPath $DotCargo).TrimEnd('\', '/')
                        if ($dcCanon.Equals($CargoHomeCanonNorm, $PathComparison)) {
                            $IsCargoHome = $true
                        }
                    } catch {
                        # Caught below by Collect-AmbientConfigs if reparse point.
                    }
                }
                if (-not $IsCargoHome) {
                    Collect-AmbientConfigs -DirPath $DotCargo -IsAncestor $true
                }
            }
            $Parent = [System.IO.Path]::GetDirectoryName($Cursor)
            if ($null -ne $Parent -and $Parent.Equals($Cursor, $PathComparison)) {
                break
            }
            $Cursor = $Parent
        }
    }

    # 5. Locate Python 3.11+ (`tomllib`, isolated `-I` mode) for exact RFC-compliant TOML validation;
    #    otherwise enforce the strict 3-form positive closed grammar in native PowerShell.
    $PyCmd = Find-Python311

    if ($null -ne $PyCmd) {
        $PyValidator = @'
import json, os, re, sys, tomllib

REQUIRED_XTASK_ALIAS = "run --locked --package xtask --"
FORBIDDEN_SECTIONS = {
    "include", "source", "patch", "replace", "registries", "unstable", "profile", "target",
    "credential-alias",
}
FORBIDDEN_ALIASES = {
    "clippy", "cargo-clippy", "check", "test", "metadata", "tree", "xtask",
    "build", "run", "rustc", "fmt", "c", "t", "b", "r",
}
FORBIDDEN_BUILD_KEYS = {
    "rustflags", "rustdocflags", "rustc", "rustdoc", "rustc-workspace-wrapper", "target",
}
ALLOWED_WRAPPERS = {"", "kache", "sccache", "ccache"}
FORBIDDEN_ENV_EXACT = {
    "PATH", "RUSTUP_HOME", "CARGO_HOME", "RUSTFLAGS", "RUSTDOCFLAGS", "RUSTC", "RUSTDOC",
    "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "RUSTC_BOOTSTRAP", "RUSTUP_TOOLCHAIN",
    "CLIPPY_CONF_DIR", "CARGO", "RX_MSRV_TOOLCHAIN",
    "LD_PRELOAD", "LD_LIBRARY_PATH", "DYLD_INSERT_LIBRARIES", "DYLD_LIBRARY_PATH",
    "DYLD_FORCE_FLAT_NAMESPACE",
}
NATIVE_TOOL_STEMS = {
    "CC", "CXX", "AR", "LD", "AS", "RANLIB", "NM", "STRIP", "OBJCOPY", "DLLTOOL",
    "NVCC", "CC_MASM_ASM", "CXXSTDLIB",
    "CFLAGS", "CXXFLAGS", "CPPFLAGS", "ARFLAGS", "RANLIBFLAGS", "LDFLAGS", "ASFLAGS",
}
NATIVE_TOOL_EXACT_EXTRA = {
    "LINK", "_LINK_", "CROSS_COMPILE", "RUSTC_LINKER", "CRATE_CC_NO_DEFAULTS", "COMPILER_PATH",
    "GCC_EXEC_PREFIX", "CCC_OVERRIDE_OPTIONS", "CL", "_CL_",
}
NATIVE_TOOL_PREFIXES = (
    "CC_", "CXX_", "CXXSTDLIB_", "AR_", "LD_", "AS_", "RANLIB_", "NM_", "STRIP_",
    "NVCC_", "DLLTOOL_", "OBJCOPY_",
    "CFLAGS_", "CXXFLAGS_", "CPPFLAGS_", "ARFLAGS_", "RANLIBFLAGS_", "LDFLAGS_", "ASFLAGS_",
)

def is_safe_segment(name):
    return isinstance(name, str) and bool(re.match(r"^[A-Za-z0-9_][A-Za-z0-9._-]*$", name))

def strip_win_verbatim_prefix(path_str):
    if os.name != "nt" or not isinstance(path_str, str):
        return path_str
    norm = path_str.replace("/", "\\")
    low = norm.lower()
    for unc_pfx in ("\\\\?\\unc\\", "\\\\.\\unc\\", "\\??\\unc\\"):
        if low.startswith(unc_pfx):
            return "\\\\" + norm[len(unc_pfx):]
    for dev_pfx in ("\\\\?\\", "\\\\.\\", "\\??\\"):
        if low.startswith(dev_pfx):
            return norm[len(dev_pfx):]
    return path_str

def is_reparse_or_symlink(p):
    if not os.path.lexists(p):
        return False
    if os.path.islink(p):
        return True
    isj = getattr(os.path, "isjunction", None)
    if isj is not None and isj(p):
        return True
    if os.name == "nt":
        try:
            st = os.lstat(p)
            if getattr(st, "st_file_attributes", 0) & 0x400:
                return True
        except OSError:
            return True
    return False

def canonicalize_with_nonexistent_tail(path_str):
    cleaned = strip_win_verbatim_prefix(path_str)
    real = os.path.realpath(cleaned)
    real = strip_win_verbatim_prefix(real)
    return os.path.normcase(real).rstrip("\\/")

def is_within_repo(candidate, repo_norms):
    stripped = strip_win_verbatim_prefix(candidate)
    lex = os.path.normcase(os.path.abspath(stripped)).rstrip("\\/")
    real = canonicalize_with_nonexistent_tail(stripped)
    for base in repo_norms:
        for p in (lex, real):
            if p == base or p.startswith(base + os.sep):
                return True
    return False

def extract_env_str(val):
    if isinstance(val, str):
        return val
    if isinstance(val, dict):
        if val.get("relative", False):
            return None
        v = val.get("value")
        return v if isinstance(v, str) else None
    return None

def is_forbidden_native_tool_env(upper_key, val_str):
    if upper_key == "LD_LIBRARY_PATH":
        return False
    if upper_key == "CC_KNOWN_WRAPPER_CUSTOM":
        return not (isinstance(val_str, str) and val_str.strip() in ALLOWED_WRAPPERS)
    if upper_key in NATIVE_TOOL_STEMS or upper_key in NATIVE_TOOL_EXACT_EXTRA:
        return True
    if upper_key.startswith("HOST_") and upper_key[5:] in NATIVE_TOOL_STEMS:
        return True
    if upper_key.startswith("TARGET_") and upper_key[7:] in NATIVE_TOOL_STEMS:
        return True
    for pfx in NATIVE_TOOL_PREFIXES:
        if upper_key.startswith(pfx):
            return True
    return False

def is_forbidden_env_key(key, val):
    u = key.upper()
    if is_forbidden_native_tool_env(u, extract_env_str(val)):
        return True
    return (
        u in FORBIDDEN_ENV_EXACT
        or u.startswith("CARGO_")
        or u.startswith("LOOM_")
        or u.startswith("RUSTC_")
        or u.startswith("RUSTUP_")
        or u.startswith("XTASK_BUILD_")
    )

def validate_repo_cfg(path):
    errs = []
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except Exception as e:
        return [f"invalid TOML in repo Cargo config `{path}`: {e}"]
    if not isinstance(doc, dict):
        return [f"repo Cargo config `{path}` must be a TOML table"]
    for k in doc.keys():
        if k not in ("alias", "build", "target"):
            errs.append(f"repo Cargo config `{path}` contains forbidden top-level section `[{k}]`")
    alias = doc.get("alias")
    if not isinstance(alias, dict):
        errs.append(f"repo Cargo config `{path}` must define `[alias]` table")
    else:
        for k in alias.keys():
            if k != "xtask":
                errs.append(f"repo Cargo config `{path}` `[alias]` must only define `xtask` (found `{k}`)")
        if alias.get("xtask") != REQUIRED_XTASK_ALIAS:
            errs.append(f"repo Cargo config `{path}` must set exact `[alias].xtask = \"{REQUIRED_XTASK_ALIAS}\"`")
    build = doc.get("build")
    if not isinstance(build, dict):
        errs.append(f"repo Cargo config `{path}` must define `[build]` table")
    else:
        req = {"rustc-wrapper", "rustc-workspace-wrapper", "rustflags", "rustdocflags"}
        for k in build.keys():
            if k not in req:
                errs.append(f"repo Cargo config `{path}` `[build]` has unexpected key `{k}`")
        for k in sorted(req):
            if build.get(k) != "":
                errs.append(f"repo Cargo config `{path}` must set exact `[build].{k} = \"\"`")
    target = doc.get("target")
    if not isinstance(target, dict):
        errs.append(f"repo Cargo config `{path}` must define `[target.'cfg(all())']`")
    else:
        for k in target.keys():
            if k != "cfg(all())":
                errs.append(f"repo Cargo config `{path}` `[target]` has forbidden target table `{k}`")
        all_tbl = target.get("cfg(all())")
        if not isinstance(all_tbl, dict):
            errs.append(f"repo Cargo config `{path}` must define `[target.'cfg(all())']` table")
        else:
            for k in all_tbl.keys():
                if k != "rustflags":
                    errs.append(f"repo Cargo config `{path}` `[target.'cfg(all())']` has unexpected key `{k}`")
            if all_tbl.get("rustflags") != "":
                errs.append(f"repo Cargo config `{path}` must set exact `[target.'cfg(all())'].rustflags = \"\"`")
    return errs

def validate_ambient_cfg(path, is_ancestor):
    errs = []
    try:
        with open(path, "rb") as f:
            doc = tomllib.load(f)
    except Exception as e:
        return [f"invalid TOML in ambient Cargo config `{path}`: {e}"]
    if not isinstance(doc, dict):
        return [f"ambient Cargo config `{path}` must be a TOML table"]
    for k in doc.keys():
        if k in FORBIDDEN_SECTIONS:
            errs.append(f"ambient Cargo config `{path}` contains forbidden section `[{k}]`")
    if "registry" in doc:
        if is_ancestor:
            errs.append(f"ancestor Cargo config `{path}` must not define `[registry]`")
        elif isinstance(doc["registry"], dict):
            for k in ("default", "credential-provider", "global-credential-providers"):
                if k in doc["registry"]:
                    errs.append(f"ambient Cargo config `{path}` `[registry].{k}` is forbidden")
        else:
            errs.append(f"ambient Cargo config `{path}` `[registry]` must be a table")
    if "alias" in doc:
        if is_ancestor:
            errs.append(f"ancestor Cargo config `{path}` must not define `[alias]`")
        elif isinstance(doc["alias"], dict):
            for k in doc["alias"].keys():
                if k.lower() in FORBIDDEN_ALIASES:
                    errs.append(f"ambient Cargo config `{path}` `[alias].{k}` shadows protected Cargo subcommand")
        else:
            errs.append(f"ambient Cargo config `{path}` `[alias]` must be a table")
    if "build" in doc:
        if isinstance(doc["build"], dict):
            for k, v in doc["build"].items():
                if k in FORBIDDEN_BUILD_KEYS:
                    errs.append(f"ambient Cargo config `{path}` `[build].{k}` is forbidden")
                elif k == "rustc-wrapper":
                    if is_ancestor:
                        errs.append(f"ancestor Cargo config `{path}` must not define `[build].rustc-wrapper`")
                    elif not (isinstance(v, str) and v in ALLOWED_WRAPPERS):
                        errs.append(f"ambient Cargo config `{path}` `[build].rustc-wrapper` `{v}` is not allowlisted")
        else:
            errs.append(f"ambient Cargo config `{path}` `[build]` must be a table")
    if "env" in doc:
        if is_ancestor:
            errs.append(f"ancestor Cargo config `{path}` must not define `[env]`")
        elif isinstance(doc["env"], dict):
            for k, v in doc["env"].items():
                if is_forbidden_env_key(k, v):
                    errs.append(f"ambient Cargo config `{path}` `[env].{k}` is forbidden")
        else:
            errs.append(f"ambient Cargo config `{path}` `[env]` must be a table")
    return errs

def validate_rustup_settings(settings_path, tc_dir, repo_norms):
    errs = []
    try:
        with open(settings_path, "rb") as f:
            doc = tomllib.load(f)
    except Exception as e:
        return [f"invalid TOML in rustup settings `{settings_path}`: {e}"]
    if not isinstance(doc, dict):
        return [f"rustup settings `{settings_path}` must be a TOML table"]

    def check_single_tc_dir(entry, label):
        if is_reparse_or_symlink(entry):
            errs.append(f"rustup toolchain entry `{entry}` (from {label}) must not be a symlink or junction")
            return
        if is_within_repo(entry, repo_norms):
            errs.append(f"rustup toolchain entry `{entry}` (from {label}) must not resolve inside workspace root")
            return
        if not os.path.lexists(entry):
            return
        if not os.path.isdir(entry):
            errs.append(f"rustup toolchain entry `{entry}` (from {label}) must be a directory")
            return
        bin_dir = os.path.join(entry, "bin")
        if is_reparse_or_symlink(bin_dir):
            errs.append(f"rustup toolchain bin directory `{bin_dir}` (from {label}) must not be a symlink or junction")
            return
        if is_within_repo(bin_dir, repo_norms):
            errs.append(f"rustup toolchain bin directory `{bin_dir}` (from {label}) must not resolve inside workspace root")
            return
        if not os.path.lexists(bin_dir):
            return
        if not os.path.isdir(bin_dir):
            errs.append(f"rustup toolchain bin path `{bin_dir}` (from {label}) must be a directory")
            return
        bin_names = ("cargo.exe", "cargo", "rustc.exe", "rustc") if os.name == "nt" else ("cargo", "rustc")
        for bn in bin_names:
            bp = os.path.join(bin_dir, bn)
            if is_reparse_or_symlink(bp):
                errs.append(f"rustup toolchain binary `{bp}` (from {label}) must not be a symlink or junction")
            elif os.path.lexists(bp):
                if not os.path.isfile(bp):
                    errs.append(f"rustup toolchain binary `{bp}` (from {label}) must be a regular file")
                elif is_within_repo(bp, repo_norms):
                    errs.append(f"rustup toolchain binary `{bp}` (from {label}) must not resolve inside workspace root")

    def check_tc(val, label):
        if not is_safe_segment(val):
            errs.append(f"rustup settings `{settings_path}` {label} `{val}` must be a safe single toolchain name")
            return
        if tc_dir:
            seen_entries = set()
            candidates = []
            exact = os.path.join(tc_dir, val)
            seen_entries.add(os.path.normcase(exact))
            candidates.append(exact)
            if os.path.isdir(tc_dir):
                val_cmp = val.lower() if os.name == "nt" else val
                dash_cmp = val_cmp + "-"
                dot_cmp = val_cmp + "."
                for child in sorted(os.listdir(tc_dir)):
                    c_cmp = child.lower() if os.name == "nt" else child
                    if c_cmp == val_cmp or c_cmp.startswith(dash_cmp) or c_cmp.startswith(dot_cmp):
                        full = os.path.join(tc_dir, child)
                        k = os.path.normcase(full)
                        if k not in seen_entries:
                            seen_entries.add(k)
                            candidates.append(full)
            for cand in candidates:
                check_single_tc_dir(cand, label)

    default_host = doc.get("default_host_triple")
    if default_host is not None:
        if not isinstance(default_host, str) or (default_host.strip() and not is_safe_segment(default_host.strip())):
            errs.append(f"rustup settings `{settings_path}` `default_host_triple` must be a safe single triple name")

    default_tc = doc.get("default_toolchain")
    if default_tc is not None:
        if not isinstance(default_tc, str):
            errs.append(f"rustup settings `{settings_path}` `default_toolchain` must be a string")
        elif default_tc.strip():
            check_tc(default_tc.strip(), "default_toolchain")

    overrides = doc.get("overrides")
    if overrides is not None:
        if not isinstance(overrides, dict):
            errs.append(f"rustup settings `{settings_path}` `[overrides]` must be a table")
        else:
            for ov_path, ov_tc in overrides.items():
                ov_stripped = strip_win_verbatim_prefix(ov_path)
                ov_lex = os.path.normcase(os.path.abspath(ov_stripped)).rstrip("\\/")
                ov_real = canonicalize_with_nonexistent_tail(ov_path)
                applies = any(
                    r == ov_p or r.startswith(ov_p + os.sep)
                    for r in repo_norms
                    for ov_p in (ov_lex, ov_real)
                )
                if applies:
                    if not isinstance(ov_tc, str):
                        errs.append(f"rustup settings `{settings_path}` `[overrides]` for `{ov_path}` must be a string")
                    else:
                        check_tc(ov_tc.strip(), f"[overrides] `{ov_path}`")
    return errs

payload = json.loads(sys.stdin.buffer.read().decode("utf-8-sig"))
violations = []
repo_root = payload.get("repo_root") or ""
repo_norms = set()
if repo_root:
    rr_stripped = strip_win_verbatim_prefix(repo_root)
    repo_norms.add(os.path.normcase(os.path.abspath(rr_stripped)).rstrip("\\/"))
    repo_norms.add(canonicalize_with_nonexistent_tail(rr_stripped))

for label, key in (("CARGO_HOME", "cargo_home"), ("RUSTUP_HOME", "rustup_home")):
    p = payload.get(key)
    if p and repo_norms and is_within_repo(p, repo_norms):
        violations.append(f"{label} `{p}` resolves inside workspace root `{repo_root}`")

if payload.get("repo_cfg"):
    violations.extend(validate_repo_cfg(payload["repo_cfg"]))
for item in payload.get("ambient", []):
    violations.extend(validate_ambient_cfg(item["path"], bool(item["is_ancestor"])))
if payload.get("rustup_settings"):
    violations.extend(
        validate_rustup_settings(
            payload["rustup_settings"],
            payload.get("rustup_toolchains"),
            repo_norms,
        )
    )
for v in violations:
    print(v)
sys.exit(1 if violations else 0)
'@

        $PayloadObj = @{
            repo_root         = $RepoRoot
            cargo_home        = $CargoHome
            rustup_home       = $RustupHome
            rustup_settings   = $RustupSettingsFile
            rustup_toolchains = $RustupToolchainsDir
            repo_cfg          = if ((Test-Path -LiteralPath $RepoCargoCfg -PathType Leaf) -and -not (Test-IsReparseOrSymlink $RepoCargoCfg)) { $RepoCargoCfg } else { $null }
            ambient           = @($AmbientConfigs | ForEach-Object { @{ path = $_.Path; is_ancestor = $_.IsAncestor } })
        }
        $PayloadJson = $PayloadObj | ConvertTo-Json -Depth 4 -Compress
        $PyValidatorB64 = [Convert]::ToBase64String([System.Text.Encoding]::UTF8.GetBytes($PyValidator))
        $PyArgs = New-Object System.Collections.Generic.List[string]
        if ($PyCmd.Count -gt 1) {
            for ($i = 1; $i -lt $PyCmd.Count; $i++) {
                $PyArgs.Add($PyCmd[$i])
            }
        }
        $PyArgs.Add('-I')
        $PyArgs.Add('-c')
        $PyArgs.Add('import base64,sys;exec(base64.b64decode(sys.argv[1]))')
        $PyArgs.Add($PyValidatorB64)
        $prevEap = $ErrorActionPreference
        $prevOutEnc = $OutputEncoding
        $ErrorActionPreference = 'Continue'
        $OutputEncoding = New-Object System.Text.UTF8Encoding($false)
        try {
            $PyOut = $PayloadJson | & $PyCmd[0] @PyArgs 2>&1
            $pyExit = $LASTEXITCODE
        } finally {
            $OutputEncoding = $prevOutEnc
            $ErrorActionPreference = $prevEap
        }
        if ($pyExit -ne 0) {
            $added = $false
            foreach ($line in $PyOut) {
                if (-not [string]::IsNullOrWhiteSpace([string]$line)) {
                    Add-Violation ([string]$line)
                    $added = $true
                }
            }
            if (-not $added) {
                Add-Violation "pre-Cargo TOML validator exited with code $pyExit"
            }
        }
    } else {
        # Strict fail-closed 3-form positive closed grammar when Python 3.11+ is unavailable.
        function Get-MatchedQuotedValue($MatchTable) {
            if ($MatchTable.ContainsKey(1) -and $null -ne $MatchTable[1]) {
                return [string]$MatchTable[1]
            }
            if ($MatchTable.ContainsKey(2) -and $null -ne $MatchTable[2]) {
                return [string]$MatchTable[2]
            }
            return ''
        }

        function Test-ForbiddenAmbientEnvKeyNative([string]$Key, [string]$RawQuotedVal) {
            $u = $Key.ToUpperInvariant()
            $unquoted = $null
            if ($RawQuotedVal.Length -ge 2 -and (
                    ($RawQuotedVal.StartsWith('"') -and $RawQuotedVal.EndsWith('"')) -or
                    ($RawQuotedVal.StartsWith("'") -and $RawQuotedVal.EndsWith("'"))
                )) {
                $unquoted = $RawQuotedVal.Substring(1, $RawQuotedVal.Length - 2)
            }
            if (Test-ForbiddenNativeToolEnvVar -UpperKey $u -ValStr $unquoted) {
                return $true
            }
            $exact = @(
                'PATH', 'RUSTUP_HOME', 'CARGO_HOME', 'RUSTFLAGS', 'RUSTDOCFLAGS', 'RUSTC', 'RUSTDOC',
                'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'RUSTC_BOOTSTRAP', 'RUSTUP_TOOLCHAIN',
                'CLIPPY_CONF_DIR', 'CARGO', 'RX_MSRV_TOOLCHAIN',
                'LD_PRELOAD', 'LD_LIBRARY_PATH', 'DYLD_INSERT_LIBRARIES', 'DYLD_LIBRARY_PATH',
                'DYLD_FORCE_FLAT_NAMESPACE'
            )
            return ($exact -ccontains $u) -or $u.StartsWith('CARGO_') -or $u.StartsWith('LOOM_') -or $u.StartsWith('RUSTC_') -or $u.StartsWith('RUSTUP_') -or $u.StartsWith('XTASK_BUILD_')
        }

        if ((Test-Path -LiteralPath $RepoCargoCfg -PathType Leaf) -and -not (Test-IsReparseOrSymlink $RepoCargoCfg)) {
            $rawRepo = Get-Content -LiteralPath $RepoCargoCfg -Raw
            $normRepo = ($rawRepo -replace "`r`n", "`n").Trim()
            $expectedRepo = @(
                '[alias]',
                'xtask = "run --locked --package xtask --"',
                '',
                '[build]',
                'rustc-wrapper = ""',
                'rustc-workspace-wrapper = ""',
                'rustflags = ""',
                'rustdocflags = ""',
                '',
                "[target.'cfg(all())']",
                'rustflags = ""'
            ) -join "`n"
            if ($normRepo -cne $expectedRepo) {
                Add-Violation "repo Cargo config '$RepoCargoCfg' does not match required lock template (install Python 3.11+ or restore exact '.cargo/config.toml')"
            }
        }

        # Strict fail-closed positive closed grammar for rustup `settings.toml` under no-Python fallback.
        if ($null -ne $RustupSettingsFile) {
            $stSection = ''
            $stLines = @(Get-Content -LiteralPath $RustupSettingsFile)
            foreach ($rawLine in $stLines) {
                if ($null -eq $rawLine) { continue }
                $line = ([string]$rawLine).Trim()
                if ($line -ceq '' -or $line.StartsWith('#')) { continue }
                if ($line -cmatch '^\[\s*(overrides|telemetry)\s*\](?:\s*#.*)?$') {
                    $stSection = $Matches[1]
                    continue
                }
                if ($stSection -ceq '') {
                    if ($line -cmatch '^default_toolchain\s*=\s*(?:"([^"\\#]*)"|''([^''#]*)'')(?:\s*#.*)?$') {
                        $dt = Get-MatchedQuotedValue $Matches
                        if (-not [string]::IsNullOrWhiteSpace($dt) -and $null -ne $RustupToolchainsDir) {
                            Test-RustupToolchainEntry -TcDir $RustupToolchainsDir -TcName $dt -SourceLabel 'settings.toml default_toolchain'
                        } elseif (-not [string]::IsNullOrWhiteSpace($dt) -and -not (Test-IsSafeSinglePathSegment $dt.Trim())) {
                            Add-Violation "rustup settings '$RustupSettingsFile' default_toolchain '$dt' must be a safe single toolchain name"
                        }
                        continue
                    }
                    if ($line -cmatch '^default_host_triple\s*=\s*(?:"([^"\\#]*)"|''([^''#]*)'')(?:\s*#.*)?$') {
                        $ht = Get-MatchedQuotedValue $Matches
                        if (-not [string]::IsNullOrWhiteSpace($ht) -and -not (Test-IsSafeSinglePathSegment $ht.Trim())) {
                            Add-Violation "rustup settings '$RustupSettingsFile' default_host_triple '$ht' must be a safe single triple name"
                        }
                        continue
                    }
                    if ($line -cmatch '^(?:version|profile|auto_self_update)\s*=\s*(?:"[^"\\#]*"|''[^''#]*'')(?:\s*#.*)?$') {
                        continue
                    }
                    if ($line -cmatch '^telemetry\s*=\s*(?:true|false)(?:\s*#.*)?$') {
                        continue
                    }
                } elseif ($stSection -ceq 'overrides') {
                    if ($line -cmatch '^(?:''[^'']+''|"(?:[^"\\]|\\\\)+")\s*=\s*(?:"([^"\\#]*)"|''([^''#]*)'')(?:\s*#.*)?$') {
                        $ovTc = Get-MatchedQuotedValue $Matches
                        if ($null -ne $RustupToolchainsDir) {
                            Test-RustupToolchainEntry -TcDir $RustupToolchainsDir -TcName $ovTc -SourceLabel 'settings.toml [overrides]'
                        } elseif (-not (Test-IsSafeSinglePathSegment $ovTc.Trim())) {
                            Add-Violation "rustup settings '$RustupSettingsFile' [overrides] value '$ovTc' must be a safe single toolchain name"
                        }
                        continue
                    }
                } elseif ($stSection -ceq 'telemetry') {
                    if ($line -cmatch '^[A-Za-z0-9_-]+\s*=\s*(?:"[^"\\#]*"|''[^''#]*''|true|false|[0-9]+)(?:\s*#.*)?$') {
                        continue
                    }
                }
                Add-Violation "rustup settings '$RustupSettingsFile' contains forbidden or unsupported TOML syntax under no-Python fallback (install Python 3.11+ for full TOML parsing): '$line'"
                break
            }
        }

        $allowedFallbackSections = @('build', 'env', 'net', 'term', 'http', 'alias')
        $allowedWrappers = @('""', '"kache"', '"sccache"', '"ccache"', "''", "'kache'", "'sccache'", "'ccache'")
        $forbiddenAliases = @('clippy', 'cargo-clippy', 'check', 'test', 'metadata', 'tree', 'xtask', 'build', 'run', 'rustc', 'fmt', 'c', 't', 'b', 'r')

        foreach ($cfg in $AmbientConfigs) {
            if ($cfg.IsAncestor) {
                Add-Violation "ancestor Cargo config '$($cfg.Path)' is forbidden (native fallback rejects all ancestor Cargo configs)"
                continue
            }
            $section = ''
            $lines = @(Get-Content -LiteralPath $cfg.Path)
            foreach ($rawLine in $lines) {
                if ($null -eq $rawLine) {
                    continue
                }
                $line = ([string]$rawLine).Trim()
                if ($line -ceq '' -or $line.StartsWith('#')) {
                    continue
                }
                if ($line -cmatch '^\[\s*([A-Za-z0-9_-]+)\s*\](?:\s*#.*)?$') {
                    $sec = $Matches[1]
                    if (-not ($allowedFallbackSections -ccontains $sec)) {
                        Add-Violation "ambient Cargo config '$($cfg.Path)' contains forbidden or unsupported section '[$sec]' under no-Python fallback"
                        break
                    }
                    $section = $sec
                    continue
                }
                if ($section -cne '' -and $line -cmatch '^([A-Za-z0-9_-]+)\s*=\s*("[^"\\#]*"|''[^''#]*''|true|false|[0-9]+)(?:\s*#.*)?$') {
                    $k = $Matches[1]
                    $v = $Matches[2]
                    if ($section -ceq 'build') {
                        if ($k -ceq 'rustc-wrapper') {
                            if (-not ($allowedWrappers -ccontains $v)) {
                                Add-Violation "ambient Cargo config '$($cfg.Path)' '[build].rustc-wrapper' value '$v' is not allowlisted"
                            }
                        } elseif ($k -ceq 'jobs' -and $v -cmatch '^[0-9]+$') {
                            # benign
                        } elseif (($k -ceq 'incremental' -or $k -ceq 'pipelining') -and ($v -ceq 'true' -or $v -ceq 'false')) {
                            # benign
                        } elseif ($k -ceq 'target-dir' -and ($v.StartsWith('"') -or $v.StartsWith("'"))) {
                            # benign
                        } else {
                            Add-Violation "ambient Cargo config '$($cfg.Path)' '[build].$k' is forbidden or unsupported under no-Python fallback"
                        }
                    } elseif ($section -ceq 'env') {
                        if (-not ($v.StartsWith('"') -or $v.StartsWith("'"))) {
                            Add-Violation "ambient Cargo config '$($cfg.Path)' '[env].$k' must be a simple string under no-Python fallback"
                        } elseif (Test-ForbiddenAmbientEnvKeyNative -Key $k -RawQuotedVal $v) {
                            Add-Violation "ambient Cargo config '$($cfg.Path)' '[env].$k' is forbidden"
                        }
                    } elseif ($section -ceq 'alias') {
                        if (-not ($v.StartsWith('"') -or $v.StartsWith("'"))) {
                            Add-Violation "ambient Cargo config '$($cfg.Path)' '[alias].$k' must be a simple string under no-Python fallback"
                        } elseif ($forbiddenAliases -ccontains $k.ToLowerInvariant()) {
                            Add-Violation "ambient Cargo config '$($cfg.Path)' '[alias].$k' shadows protected Cargo subcommand"
                        }
                    }
                    # `net`, `term`, `http` simple scalar lines are benign.
                    continue
                }
                Add-Violation "ambient Cargo config '$($cfg.Path)' contains forbidden or unsupported TOML syntax under no-Python fallback (install Python 3.11+ for full TOML parsing): '$line'"
                break
            }
        }
    }

    # 6. Locate `cargo` executable and verify it does not reside inside the workspace root.
    $CargoApp = Get-Command cargo -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $CargoApp) {
        Add-Violation 'unable to locate `cargo` executable on PATH'
    } elseif (Test-PathIsWithinOrEqualRepo $CargoApp.Source) {
        Add-Violation "resolved cargo executable '$($CargoApp.Source)' must not reside inside workspace root '$RepoRoot'"
    }

    if ($Violations.Count -gt 0) {
        [Console]::Error.WriteLine("FAIL: pre-Cargo bootstrap gate aborted with $($Violations.Count) violation(s) (ZERO cargo/rustc invocations):")
        for ($i = 0; $i -lt $Violations.Count; $i++) {
            [Console]::Error.WriteLine("  $($i + 1). $($Violations[$i])")
        }
        exit 1
    }

    $ErrorActionPreference = 'Continue'
    & $CargoApp.Source run --locked --package xtask -- check-arch
    exit $LASTEXITCODE
} finally {
    Pop-Location
}
