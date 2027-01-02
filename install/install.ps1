# Installs csci for the user who runs this, on Windows, without administrator rights:
#
#   powershell -ExecutionPolicy Bypass -c "irm https://github.com/faalbane/citizen-scientific/releases/latest/download/install.ps1 | iex"
#
# Run it again to get a newer version. To remove csci:  uv tool uninstall citizen-scientific
#
# It downloads the latest release from GitHub, compares it with the release's checksums, and hands it to uv, which keeps it
# apart from everything else that uses Python. If there is no uv, it installs that as well, from uv's own release on GitHub.
#
#   $env:CSCI_VERSION = "0.1.0"    install this version instead of the latest
#   $env:CSCI_EXTRAS = "hub"       also install what running a hub takes
#   $env:CSCI_DOWNLOAD = "URL"     take the files from somewhere else

# Everything is in one function, so that half a script, from a connection that broke, does nothing.
function Install-Csci {
    $ErrorActionPreference = "Stop"
    $ProgressPreference = "SilentlyContinue" # drawing it takes longer than the download
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

    $project = "https://github.com/faalbane/citizen-scientific"
    $python = "3.13" # uv finds it or downloads it
    # This version of uv, and the digest of its archive. See uv's releases on GitHub. Windows on ARM emulates Intel processors.
    $uvVersion, $uvSystem = "0.14.0", "x86_64-pc-windows-msvc"
    $uvDigest = "4599e5fcab7f4eb1c1524c2ead0a95f825971b5d32015cdc22477193b4b7e27f"

    if ($env:CSCI_DOWNLOAD) { $from = $env:CSCI_DOWNLOAD.TrimEnd("/") }
    elseif ($env:CSCI_VERSION) { $from = "$project/releases/download/v" + $env:CSCI_VERSION.TrimStart("v") }
    else { $from = "$project/releases/latest/download" }

    function Get-File($url, $file) {
        try { Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $file }
        catch { throw "$url could not be downloaded: $($_.Exception.Message)" }
    }
    function Test-Digest($file, $digest, $name) {
        if (-not $digest -or (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash -ne $digest) {
            throw "$name is not what its publisher says it should be. Nothing was changed."
        }
    }
    function Invoke-Uv {
        & $uv @args
        if ($LASTEXITCODE -ne 0) { throw "uv could not install it, see above. An old one may not know how: uv self update" }
    }

    $scratch = Join-Path ([IO.Path]::GetTempPath()) ("csci-" + [Guid]::NewGuid().ToString("n"))
    New-Item -ItemType Directory -Path $scratch | Out-Null
    try {
        Get-File "$from/SHA256SUMS" "$scratch\SHA256SUMS"
        $digests = @{}
        foreach ($line in Get-Content "$scratch\SHA256SUMS") {
            if ($line -cmatch "^([0-9a-f]{64})  ([0-9A-Za-z._-]+)$") { $digests[$Matches[2]] = $Matches[1] }
        }
        $wheel = $digests.Keys | Where-Object { $_ -cmatch "^citizen_scientific-[0-9A-Za-z.]+-py3-none-any\.whl$" }
        if (-not $wheel) { throw "$from is not a release of csci." }
        foreach ($name in $wheel, "constraints.txt") {
            Write-Host "Downloading $name"
            Get-File "$from/$name" "$scratch\$name"
            Test-Digest "$scratch\$name" $digests[$name] $name
        }

        $programs = if ($env:UV_TOOL_BIN_DIR) { $env:UV_TOOL_BIN_DIR } else { Join-Path $env:USERPROFILE ".local\bin" }
        if (Get-Command uv -ErrorAction SilentlyContinue) { $uv = "uv" }
        elseif (Test-Path "$programs\uv.exe") { $uv = "$programs\uv.exe" }
        else {
            Write-Host "Installing uv $uvVersion, which csci needs, in $programs"
            Get-File "https://github.com/astral-sh/uv/releases/download/$uvVersion/uv-$uvSystem.zip" "$scratch\uv.zip"
            Test-Digest "$scratch\uv.zip" $uvDigest "the archive of uv"
            Expand-Archive -LiteralPath "$scratch\uv.zip" -DestinationPath "$scratch\uv"
            New-Item -ItemType Directory -Force -Path $programs | Out-Null
            foreach ($name in "uv.exe", "uvx.exe") { Move-Item -Force "$scratch\uv\$name" "$programs\$name" }
            $uv = "$programs\uv.exe"
        }

        # The versions of other packages are those with which this release was tested.
        $extras = if ($env:CSCI_EXTRAS) { "[$env:CSCI_EXTRAS]" } else { "" }
        Invoke-Uv tool install --quiet --force --python $python --constraints "$scratch\constraints.txt" "$scratch\$wheel$extras"
        $programs = (Invoke-Uv tool dir --bin | Out-String).Trim()
        $version = (& "$programs\csci.exe" --version | Out-String).Trim()
        if ($LASTEXITCODE -ne 0) { throw "it is there, but it does not start." }
        Write-Host "Installed $version in $programs"
        if (($env:Path -split ";") -contains $programs) { Write-Host "Next:  csci doctor" }
        else {
            & $uv tool update-shell --quiet 2>$null
            Write-Host "Windows finds it after you open a new terminal. Until then:  $programs\csci doctor"
        }
    }
    finally { Remove-Item -Recurse -Force $scratch -ErrorAction SilentlyContinue }
}

# "exit" would close the window of somebody who pasted the line into it.
try { Install-Csci }
catch {
    Write-Host "csci was not installed: $($_.Exception.Message)" -ForegroundColor Red
    if ($MyInvocation.MyCommand.Path) { exit 1 } # started as a file, by a script that wants to know
    $global:LASTEXITCODE = 1
}
