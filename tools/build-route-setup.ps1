[CmdletBinding()]
param(
    [switch] $BinariesOnly,
    [switch] $Offline
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Split-Path -Parent $PSScriptRoot
$build = Join-Path $root 'target\startup-route-build'
$output = Join-Path $root 'target\startup-route-setup'
$archive = Join-Path $output 'campus-network-guardian-startup-routes-windows-x64.zip'
$target = 'x86_64-pc-windows-msvc'
$compiled = Join-Path $build "$target\release\campus-route-setup.exe"
$runtime = Join-Path $output 'campus-route-runtime.exe'
$setup = Join-Path $output 'campus-route-setup.exe'
$instructions = Join-Path $output '安装说明.txt'
$license = Join-Path $root 'LICENSE'
$thirdPartyNotices = Join-Path $root 'THIRD-PARTY-NOTICES.md'
$previousPin = [Environment]::GetEnvironmentVariable('CNG_ROUTE_RUNTIME_SHA256', 'Process')
$buildArguments = @('build', '--locked', '--release', '--target', $target, '--target-dir', $build, '--bin', 'campus-route-setup')
if ($Offline) { $buildArguments += '--offline' }

Push-Location -LiteralPath $root
try {
    [Environment]::SetEnvironmentVariable('CNG_ROUTE_RUNTIME_SHA256', $null, 'Process')
    & cargo.exe @buildArguments
    if ($LASTEXITCODE -ne 0) { throw 'Building the route runtime failed.' }
    New-Item -Path $output -ItemType Directory -Force | Out-Null
    Copy-Item -LiteralPath $compiled -Destination $runtime -Force
    $pin = (Get-FileHash -LiteralPath $runtime -Algorithm SHA256).Hash.ToLowerInvariant()

    [Environment]::SetEnvironmentVariable('CNG_ROUTE_RUNTIME_SHA256', $pin, 'Process')
    & cargo.exe @buildArguments
    if ($LASTEXITCODE -ne 0) { throw 'Building the route setup launcher failed.' }
    Copy-Item -LiteralPath $compiled -Destination $setup -Force
    $launcherBytes = [IO.File]::ReadAllBytes($setup)
    if (-not [Text.Encoding]::ASCII.GetString($launcherBytes).Contains($pin)) {
        throw 'The built setup launcher does not contain the runtime integrity pin.'
    }
    if ($BinariesOnly) {
        Get-Item -LiteralPath $setup, $runtime
        return
    }

    $helpText = @'
校园网守护 · 登录后自动选路

保留原有校园网守护，并确保已经保存 WHUT-ISP 和以太网两条线路。
将压缩包完整解压，再双击 campus-route-setup.exe，用当前 Windows 账号同意一次管理员授权。
授权成功只登记任务。下次登录 Windows 后，后台组件才会独立确认两条线路并调整 IPv4 出口。
两个 EXE 请留在同一目录。campus-route-runtime.exe 是安装时使用的运行组件。
要取消以后登录时启动，在此目录运行 campus-route-setup.exe --remove。当前运行的组件继续到注销。
'@
    [IO.File]::WriteAllText($instructions, $helpText, [Text.UTF8Encoding]::new($true))
    Compress-Archive -LiteralPath @($setup, $runtime, $instructions, $license, $thirdPartyNotices) -DestinationPath $archive -Force
    Get-Item -LiteralPath $archive
} finally {
    [Environment]::SetEnvironmentVariable('CNG_ROUTE_RUNTIME_SHA256', $previousPin, 'Process')
    Pop-Location
}
