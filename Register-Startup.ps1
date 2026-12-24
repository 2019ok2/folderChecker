#requires -Version 5.1
<#
.SYNOPSIS
    FolderChecker を Windows のスタートアップに登録し、（再）起動します。

.DESCRIPTION
    スタートアップ フォルダにショートカットを作るだけで、管理者権限は不要です。
    すでに起動している場合は止めてから起動し直すので、設定を変えた後の再起動にも使えます。

.PARAMETER Remove
    スタートアップから外し、起動中のものを停止します。

.PARAMETER NoStart
    登録だけ行い、今は起動しません。
#>
[CmdletBinding()]
param(
    [switch]$Remove,
    [switch]$NoStart
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$main     = Join-Path $PSScriptRoot 'FolderChecker.ps1'
$shortcut = Join-Path ([Environment]::GetFolderPath('Startup')) 'FolderChecker.lnk'

function Stop-Running {
    & $main -Stop 6>$null
    for ($i = 0; $i -lt 60; $i++) {
        $mutex = $null
        if (-not [System.Threading.Mutex]::TryOpenExisting('Local\FolderChecker.Instance', [ref]$mutex)) { return }
        $mutex.Dispose()
        Start-Sleep -Milliseconds 500
    }
    Write-Warning '停止を確認できませんでした。大きなファイルを確認中の可能性があります。少し待ってからやり直してください。'
}

if ($Remove) {
    Stop-Running
    if (Test-Path -LiteralPath $shortcut) { Remove-Item -LiteralPath $shortcut }
    Write-Host 'スタートアップから外し、FolderChecker を停止しました。'
    return
}

# PowerShell 7 があればそれを、なければ Windows 標準の PowerShell を使う
$engine = Get-Command pwsh.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $engine) { $engine = Get-Command powershell.exe -CommandType Application | Select-Object -First 1 }

# conhost --headless 経由で起動すると、コンソール ウィンドウを一切出さずに常駐できる
$shell = New-Object -ComObject WScript.Shell
$link = $shell.CreateShortcut($shortcut)
$link.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
$link.Arguments = '--headless "{0}" -NoProfile -ExecutionPolicy Bypass -File "{1}"' -f $engine.Source, $main
$link.WorkingDirectory = $PSScriptRoot
$link.WindowStyle = 7
$link.Description = 'FolderChecker - 重複ファイルの監視'
$link.Save()
Write-Host "スタートアップに登録しました: $shortcut"

if (-not $NoStart) {
    Stop-Running
    Start-Process -FilePath $shortcut
    Write-Host 'FolderChecker を起動しました。タスクトレイ（^ の中）のアイコンを確認してください。'
}
