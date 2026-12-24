#requires -Version 5.1
<#
.SYNOPSIS
    FolderChecker - 指定フォルダを監視し、内容が同じファイル（重複）をごみ箱へ移動し、
    同じ名前で内容が違うファイルを警告する常駐スクリプト。

.DESCRIPTION
    設定ファイル (config.psd1) の Folders に書いたフォルダを監視します。
    このスクリプトは設定の読み込み・ポップアップ・トレイ アイコンを受け持ち、
    監視と照合の本体は FolderChecker.Engine.cs にあります（起動時に読み込みます）。
    設定を変えたら再起動してください。

.PARAMETER ConfigPath
    設定ファイルのパス（既定: このスクリプトと同じフォルダの config.psd1）。
    ログ・一覧・確認結果の保存先は、設定ファイルのあるフォルダの下に作られます。

.PARAMETER Stop
    起動中の FolderChecker を停止します。

.EXAMPLE
    .\FolderChecker.ps1          # コンソールで起動（ログが画面にも出る。Ctrl+C で終了）
    .\FolderChecker.ps1 -Stop    # 常駐中のものを停止
#>
[CmdletBinding()]
param(
    [string]$ConfigPath,
    [switch]$Stop
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

# Windows PowerShell 5.1 を -File で起動すると、param の既定値の中では $PSScriptRoot が空になるため、ここで決める
if (-not $ConfigPath) { $ConfigPath = Join-Path $PSScriptRoot 'config.psd1' }

$AppName       = 'FolderChecker'
$MutexName     = 'Local\FolderChecker.Instance'
$StopEventName = 'Local\FolderChecker.Stop'

# ---- 停止要求 (-Stop) ----
if ($Stop) {
    $signal = $null
    if ([System.Threading.EventWaitHandle]::TryOpenExisting($StopEventName, [ref]$signal)) {
        [void]$signal.Set()
        $signal.Dispose()
        Write-Host "$AppName に停止を要求しました。"
    } else {
        Write-Host "$AppName は起動していません。"
    }
    return
}

Add-Type -AssemblyName System.Windows.Forms, System.Drawing

function Show-Message([string]$Text, [System.Windows.Forms.MessageBoxIcon]$Icon) {
    $owner = New-Object System.Windows.Forms.Form
    $owner.TopMost = $true
    try {
        [void][System.Windows.Forms.MessageBox]::Show($owner, $Text, $AppName, [System.Windows.Forms.MessageBoxButtons]::OK, $Icon)
    } finally {
        $owner.Dispose()
    }
}

# ---- 本体（C#）の読み込み ----
if (-not ('FolderCheckerEngine.Engine' -as [type])) {
    $engineSource = Join-Path $PSScriptRoot 'FolderChecker.Engine.cs'
    try {
        if (-not [System.IO.File]::Exists($engineSource)) { throw "ファイルが見つかりません: $engineSource" }
        Add-Type -Path $engineSource -IgnoreWarnings -WarningAction SilentlyContinue
    } catch {
        Show-Message "本体（FolderChecker.Engine.cs）を読み込めません。`n`n$($_.Exception.Message)" ([System.Windows.Forms.MessageBoxIcon]::Error)
        exit 1
    }
}
[void][FolderCheckerEngine.Native]::SetProcessDPIAware()

# ---- 設定ファイル ----
function Get-Setting([hashtable]$Table, [string]$Name, $Default) {
    if ($Table.ContainsKey($Name) -and $null -ne $Table[$Name]) { return $Table[$Name] }
    return $Default
}

function Resolve-Choice([string]$Name, [string]$Value, [string[]]$Allowed) {
    foreach ($candidate in $Allowed) {
        if ($candidate -ieq $Value) { return $candidate }
    }
    throw "$Name の値が正しくありません: '$Value'（指定できる値: $($Allowed -join ' / ')）"
}

function Get-TextList([hashtable]$Table, [string]$Name, [string[]]$Default) {
    $result = New-Object System.Collections.Generic.List[string]
    foreach ($item in @(Get-Setting $Table $Name $Default)) {
        $text = ([string]$item).Trim()
        if ($text) { $result.Add($text) }
    }
    return , $result.ToArray()
}

function Read-Config([string]$Path) {
    if (-not [System.IO.File]::Exists($Path)) { throw "設定ファイルが見つかりません。`n$Path" }

    # Import-PowerShellDataFile と同じ安全な読み方（データだけを取り出し、コードは実行しない）。
    # 文字コードを UTF-8 に固定するため、ファイルは自前で読む。
    $text = [System.IO.File]::ReadAllText($Path)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
    if ($errors -and $errors.Count -gt 0) {
        throw ("書き方に誤りがあります（{0} 行目）。`n{1}" -f $errors[0].Extent.StartLineNumber, $errors[0].Message)
    }
    $tableAst = $ast.Find({ param($node) $node -is [System.Management.Automation.Language.HashtableAst] }, $false)
    if (-not $tableAst) { throw '設定は @{ ... } の形で書いてください。' }
    try { $raw = $tableAst.SafeGetValue() } catch { throw "設定ファイルに使えない書き方があります。`n$($_.Exception.Message)" }

    $knownKeys = 'Folders', 'Recursive', 'Action', 'ExistingDuplicates', 'ExistingVerify',
                 'SameName', 'SameNameIgnoreCase', 'SameNameIgnoreCopyNumber', 'SameNameMaxNumbered', 'SameNameMaxCopies', 'SameNameSkipNumbered',
                 'SameNameInclude', 'SameNameExclude',
                 'ProgramFolders', 'NotProgramFolders', 'Include', 'Exclude',
                 'MinSizeBytes', 'SettleSeconds', 'FolderQuietSeconds', 'Scan', 'RescanMinutes', 'LogFile'
    foreach ($key in $raw.Keys) {
        if ($knownKeys -notcontains $key) { throw "不明な設定項目です: $key（使える項目: $($knownKeys -join ', ')）" }
    }

    $recursive = [bool](Get-Setting $raw 'Recursive' $true)
    $notes = New-Object System.Collections.Generic.List[string]
    $folders = New-Object System.Collections.Generic.List[string]
    foreach ($item in @(Get-Setting $raw 'Folders' @())) {
        $expanded = [Environment]::ExpandEnvironmentVariables([string]$item).Trim()
        if (-not $expanded) { continue }
        if (-not [System.IO.Path]::IsPathRooted($expanded)) { throw "Folders はドライブ名から始まるパスで指定してください: $expanded" }
        $full = [System.IO.Path]::GetFullPath($expanded)
        if ($full.Length -gt 3) { $full = $full.TrimEnd('\') }
        if (-not ($folders | Where-Object { $_ -ieq $full })) { $folders.Add($full) }
    }
    if ($recursive) {
        # 別の監視フォルダの中にあるフォルダは、外側のフォルダの監視に含まれる（二重に見ない）
        foreach ($folder in @($folders)) {
            $outer = $folders | Where-Object { $_ -ine $folder -and $folder.StartsWith($_.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase) } | Select-Object -First 1
            if ($outer) {
                [void]$folders.Remove($folder)
                $notes.Add("Folders の $folder は $outer の中にあるため、$outer の監視に含めます。")
            }
        }
    }
    if ($folders.Count -eq 0) { throw 'Folders に監視するフォルダを 1 つ以上指定してください。' }

    $defaultExclude = '*.tmp', '*.crdownload', '*.part', '*.partial', '*.download', '*.opdownload', '*.!ut', '*.!qB', '*.bc!', '*.aria2',
                      '~$*', 'desktop.ini', 'Thumbs.db', '*\.git\*', '*\node_modules\*'
    try {
        $minSize   = [long](Get-Setting $raw 'MinSizeBytes' 1)
        $settle    = [double](Get-Setting $raw 'SettleSeconds' 2)
        $quiet     = [double](Get-Setting $raw 'FolderQuietSeconds' 30)
        $rescan    = [double](Get-Setting $raw 'RescanMinutes' 0)
        $maxCopies = [int](Get-Setting $raw 'SameNameMaxCopies' 10)
        $maxNumbered = [int](Get-Setting $raw 'SameNameMaxNumbered' 10)
    } catch {
        throw 'MinSizeBytes / SettleSeconds / FolderQuietSeconds / RescanMinutes / SameNameMaxCopies / SameNameMaxNumbered には数値を指定してください。'
    }
    if ($minSize -lt 0 -or $settle -lt 0 -or $quiet -lt 0 -or $rescan -lt 0) { throw 'MinSizeBytes / SettleSeconds / FolderQuietSeconds / RescanMinutes に負の値は指定できません。' }
    if ($maxCopies -lt 2) { throw 'SameNameMaxCopies には 2 以上を指定してください。' }
    if ($maxNumbered -lt 2) { throw 'SameNameMaxNumbered には 2 以上を指定してください。' }

    $base = Split-Path -Parent $Path
    $logFile = [Environment]::ExpandEnvironmentVariables([string](Get-Setting $raw 'LogFile' 'logs\FolderChecker.log'))
    if (-not [System.IO.Path]::IsPathRooted($logFile)) { $logFile = Join-Path $base $logFile }

    $settings = New-Object FolderCheckerEngine.Settings
    $settings.Folders              = $folders.ToArray()
    $settings.Recursive            = $recursive
    $settings.Action               = Resolve-Choice 'Action' ([string](Get-Setting $raw 'Action' 'Trash')) @('Trash', 'Warn')
    $settings.ExistingDuplicates   = Resolve-Choice 'ExistingDuplicates' ([string](Get-Setting $raw 'ExistingDuplicates' 'Report')) @('Report', 'Trash', 'Ignore')
    $settings.ExistingVerify       = Resolve-Choice 'ExistingVerify' ([string](Get-Setting $raw 'ExistingVerify' 'Full')) @('Full', 'Quick')
    $settings.SameName             = Resolve-Choice 'SameName' ([string](Get-Setting $raw 'SameName' 'Warn')) @('Warn', 'Ignore')
    $settings.SameNameIgnoreCase   = [bool](Get-Setting $raw 'SameNameIgnoreCase' $false)
    $settings.SameNameMaxCopies    = $maxCopies
    $settings.SameNameSkipNumbered = [bool](Get-Setting $raw 'SameNameSkipNumbered' $true)
    $settings.SameNameIgnoreCopyNumber = [bool](Get-Setting $raw 'SameNameIgnoreCopyNumber' $true)
    $settings.SameNameMaxNumbered  = $maxNumbered
    $settings.SameNameInclude      = Get-TextList $raw 'SameNameInclude' @()
    $settings.SameNameExclude      = Get-TextList $raw 'SameNameExclude' @()
    $settings.ProgramFolders       = Resolve-Choice 'ProgramFolders' ([string](Get-Setting $raw 'ProgramFolders' 'Skip')) @('Skip', 'Include')
    $settings.NotProgramFolders    = Get-TextList $raw 'NotProgramFolders' @()
    $settings.Include              = Get-TextList $raw 'Include' @()
    $settings.Exclude              = Get-TextList $raw 'Exclude' $defaultExclude
    $settings.MinSizeBytes         = $minSize
    $settings.SettleSeconds        = $settle
    $settings.FolderQuietSeconds   = $quiet
    $settings.Scan                 = Resolve-Choice 'Scan' ([string](Get-Setting $raw 'Scan' 'Once')) @('Once', 'EveryStart')
    $settings.RescanMinutes        = $rescan
    $settings.LogFile              = [System.IO.Path]::GetFullPath($logFile)
    $settings.StateDir             = Join-Path $base 'state'
    $settings.ReportDir            = Join-Path $base 'reports'
    $settings.StartupNotes         = $notes.ToArray()
    return $settings
}

# ---- ポップアップとトレイ アイコン（専用スレッドで動かす） ----
$UiScript = {
    param($Shared)
    try {
        Add-Type -AssemblyName System.Windows.Forms, System.Drawing
        [System.Windows.Forms.Application]::EnableVisualStyles()
        # ボタンなどの処理で想定外のエラーが起きても、Windows 標準のエラー画面は出さずログに残す
        [System.Windows.Forms.Application]::add_ThreadException({ param($threadSender, $e) $Shared.UiError = $e.Exception.ToString() })
        $engine = $Shared.Engine

        # アイコン（重なった 2 枚の紙）
        $bitmap = New-Object System.Drawing.Bitmap 32, 32
        $graphics = [System.Drawing.Graphics]::FromImage($bitmap)
        $graphics.Clear([System.Drawing.Color]::Transparent)
        $pen = [System.Drawing.Pen]::new([System.Drawing.Color]::FromArgb(64, 64, 64), 2)
        $graphics.FillRectangle([System.Drawing.Brushes]::White, 3, 2, 17, 21)
        $graphics.DrawRectangle($pen, 3, 2, 17, 21)
        $graphics.FillRectangle([System.Drawing.Brushes]::Orange, 12, 9, 17, 21)
        $graphics.DrawRectangle($pen, 12, 9, 17, 21)
        $pen.Dispose()
        $graphics.Dispose()
        $iconHandle = $bitmap.GetHicon()
        $icon = [System.Drawing.Icon]::FromHandle($iconHandle)

        function Open-Target([string]$Path) {
            try { Start-Process -FilePath $Path } catch { }
        }
        function Open-Report([string]$Path, [string]$Label) {
            if ($Path -and (Test-Path -LiteralPath $Path)) { Open-Target $Path; return }
            [void][System.Windows.Forms.MessageBox]::Show("$Label はまだ作られていません。`n初回スキャンが終わると作成されます。", 'FolderChecker',
                [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]::Information)
        }
        function Open-RecycleBin {
            try { Start-Process -FilePath explorer.exe -ArgumentList 'shell:RecycleBinFolder' } catch { }
        }

        # 警告ポップアップ
        $form = New-Object System.Windows.Forms.Form
        $form.Text = 'FolderChecker - 重複・同名ファイルの警告'
        $form.Icon = $icon
        # TopMost プロパティは設定しない（ウィンドウを作る時点でフォーカスを奪うため）。手前に出す指定は Show-Popup で行う
        $form.ShowInTaskbar = $false
        $form.MinimizeBox = $false
        $form.StartPosition = [System.Windows.Forms.FormStartPosition]::Manual
        $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::None
        $form.Font = [System.Drawing.SystemFonts]::MessageBoxFont
        $scale = $form.DeviceDpi / 96.0
        function Scale([double]$Value) { return [int][Math]::Round($Value * $scale) }
        $form.ClientSize = [System.Drawing.Size]::new((Scale 1120), (Scale 520))
        $form.MinimumSize = [System.Drawing.Size]::new((Scale 860), (Scale 280))

        $header = New-Object System.Windows.Forms.Panel
        $header.Dock = [System.Windows.Forms.DockStyle]::Top
        $header.Height = Scale 100
        $picture = New-Object System.Windows.Forms.PictureBox
        $picture.Image = [System.Drawing.SystemIcons]::Warning.ToBitmap()
        $picture.SizeMode = [System.Windows.Forms.PictureBoxSizeMode]::Zoom
        $picture.SetBounds((Scale 14), (Scale 14), (Scale 36), (Scale 36))
        $title = New-Object System.Windows.Forms.Label
        $title.Text = '重複ファイル、または同じ名前で内容が違うファイルを検出しました'
        $title.Font = [System.Drawing.Font]::new($form.Font.FontFamily, 11, [System.Drawing.FontStyle]::Bold)
        $title.AutoSize = $true
        $title.Location = [System.Drawing.Point]::new((Scale 62), (Scale 10))
        $hint = New-Object System.Windows.Forms.Label
        $hint.Text = "ファイルをダブルクリックすると、そのファイルのあるフォルダを開きます（対象・相手のどちらでも）。`n消したい方にチェックを付けて「チェックしたファイルを削除」を押すと、ごみ箱へ移動します（「元に戻す」で復元できます）。"
        $hint.AutoSize = $true
        $hint.Location = [System.Drawing.Point]::new((Scale 63), (Scale 36))
        $result = New-Object System.Windows.Forms.Label   # 削除などの結果を知らせる行
        $result.AutoSize = $true
        $result.Location = [System.Drawing.Point]::new((Scale 63), (Scale 76))
        $header.Controls.AddRange(@($picture, $title, $hint, $result))

        # 一覧。列: 0 時刻 / 1 処理 / 2 対象のチェック / 3 対象のファイル / 4 相手のチェック / 5 相手のファイル / 6 比較結果（「処理」の右に表示）
        $grid = New-Object System.Windows.Forms.DataGridView
        $grid.Dock = [System.Windows.Forms.DockStyle]::Fill
        $grid.ReadOnly = $true   # チェックの付け外しは Switch-Check で行う
        $grid.AllowUserToAddRows = $false
        $grid.AllowUserToDeleteRows = $false
        $grid.AllowUserToResizeRows = $false
        $grid.RowHeadersVisible = $false
        $grid.MultiSelect = $false
        $grid.SelectionMode = [System.Windows.Forms.DataGridViewSelectionMode]::FullRowSelect
        $grid.BackgroundColor = [System.Drawing.SystemColors]::Window
        $grid.BorderStyle = [System.Windows.Forms.BorderStyle]::None
        $grid.CellBorderStyle = [System.Windows.Forms.DataGridViewCellBorderStyle]::SingleHorizontal
        $grid.GridColor = [System.Drawing.Color]::Gainsboro
        $grid.ColumnHeadersHeightSizeMode = [System.Windows.Forms.DataGridViewColumnHeadersHeightSizeMode]::DisableResizing
        $grid.ColumnHeadersHeight = Scale 28
        $grid.RowTemplate.Height = Scale 25
        $grid.DefaultCellStyle.WrapMode = [System.Windows.Forms.DataGridViewTriState]::True   # 折り返しの位置は Split-ToWidth で決める
        $script:relayout = $false
        $grid.Add_ColumnWidthChanged({ $script:relayout = $true })   # 幅が変わったら、次のタイマーで折り返し直す
        function Add-Column([string]$Text, [int]$Width, [bool]$Check, [bool]$Fill) {
            $column = if ($Check) { New-Object System.Windows.Forms.DataGridViewCheckBoxColumn } else { New-Object System.Windows.Forms.DataGridViewTextBoxColumn }
            $column.HeaderText = $Text
            $column.SortMode = [System.Windows.Forms.DataGridViewColumnSortMode]::NotSortable
            $column.Width = $Width
            if ($Fill) { $column.AutoSizeMode = [System.Windows.Forms.DataGridViewAutoSizeColumnMode]::Fill }   # 残りの幅を半分ずつ使う
            [void]$grid.Columns.Add($column)
        }
        # 表の部品が標準で出すエラー画面は使わない（作業中のウィンドウからフォーカスを奪うため）。内容はログに残す
        $grid.Add_DataError({
            param($gridSender, $e)
            $e.ThrowException = $false
            $Shared.UiError = "一覧の表示（$($e.RowIndex) 行 $($e.ColumnIndex) 列）: $($e.Exception.Message)"
        })
        function New-BlankCell {
            # チェック欄の列に置く空欄。値が無いままだと列の既定値（$false）が使われ、文字として表示できずエラーになるので、空の文字を入れる
            $blank = New-Object System.Windows.Forms.DataGridViewTextBoxCell
            $blank.Value = ''
            return $blank
        }
        Add-Column '時刻' (Scale 66) $false $false
        Add-Column '処理' (Scale 110) $false $false
        Add-Column '削除' (Scale 44) $true $false
        Add-Column '対象のファイル' (Scale 300) $false $true
        Add-Column '削除' (Scale 44) $true $false
        Add-Column '相手のファイル' (Scale 300) $false $true
        Add-Column '比較結果' (Scale 190) $false $false
        $grid.Columns[6].DisplayIndex = 2

        # 同じファイルが何行にも出ることがあるので、チェックなどの状態は行ではなくファイル（パス）ごとに持つ
        $pathComparer = [System.StringComparer]::OrdinalIgnoreCase
        $checked = [System.Collections.Generic.HashSet[string]]::new($pathComparer)    # チェックが付いている
        $deleting = [System.Collections.Generic.HashSet[string]]::new($pathComparer)   # ごみ箱への移動を頼んで、結果待ち
        $gone = [System.Collections.Generic.HashSet[string]]::new($pathComparer)       # もう無い（ごみ箱へ移動した）
        $marks = [System.Collections.Generic.Dictionary[string, string]]::new($pathComparer)   # ファイル名の前に出す印
        $script:deletedCount = 0
        $script:failedCount = 0

        function Show-Result([string]$Text, [bool]$Bad = $false) {
            $result.Text = $Text
            $result.ForeColor = if ($Bad) { [System.Drawing.Color]::Firebrick } else { [System.Drawing.Color]::DarkGreen }
        }
        function Open-Location([string]$Path) {
            if (-not $Path) { return }
            try {
                if (Test-Path -LiteralPath $Path) {
                    Start-Process -FilePath explorer.exe -ArgumentList ('/select,"{0}"' -f $Path)
                    return
                }
                # ごみ箱へ移動済みなど、ファイルがもう無いときは、あったフォルダだけ開く
                $folder = [System.IO.Path]::GetDirectoryName($Path)
                if ($folder -and [System.IO.Directory]::Exists($folder)) { Start-Process -FilePath explorer.exe -ArgumentList ('"{0}"' -f $folder) }
                else { Show-Result "フォルダが見つかりません: $folder" $true }
            } catch { }
        }
        function Get-SelectedPaths {
            if ($grid.SelectedRows.Count -eq 0) { return $null }
            return $grid.SelectedRows[0].Tag
        }
        $grid.Add_CellMouseDoubleClick({
            param($gridSender, $e)
            if ($e.RowIndex -lt 0 -or $e.Button -ne [System.Windows.Forms.MouseButtons]::Left) { return }
            $paths = $grid.Rows[$e.RowIndex].Tag
            if (-not $paths) { return }
            if ($e.ColumnIndex -eq 3) { Open-Location $paths.Target }
            elseif ($e.ColumnIndex -eq 5) { Open-Location $paths.Other }
        })
        $grid.Add_CellMouseDown({
            param($gridSender, $e)
            if ($e.RowIndex -lt 0) { return }
            if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right) { $grid.CurrentCell = $grid.Rows[$e.RowIndex].Cells[$e.ColumnIndex] }   # 右クリックした行をメニューの対象にする
            elseif ($e.Button -eq [System.Windows.Forms.MouseButtons]::Left -and ($e.ColumnIndex -eq 2 -or $e.ColumnIndex -eq 4)) {
                Switch-Check $grid.Rows[$e.RowIndex] $e.ColumnIndex
            }
        })

        # 行の右クリック メニュー
        $rowMenu = New-Object System.Windows.Forms.ContextMenuStrip
        $openTarget = New-Object System.Windows.Forms.ToolStripMenuItem '対象のファイルの場所を開く'
        $openOther = New-Object System.Windows.Forms.ToolStripMenuItem '相手のファイルの場所を開く'
        $openTarget.Add_Click({ $paths = Get-SelectedPaths; if ($paths) { Open-Location $paths.Target } })
        $openOther.Add_Click({ $paths = Get-SelectedPaths; if ($paths) { Open-Location $paths.Other } })
        [void]$rowMenu.Items.Add($openTarget)
        [void]$rowMenu.Items.Add($openOther)
        $rowMenu.Add_Opening({
            param($menuSender, $e)
            $paths = Get-SelectedPaths
            if (-not $paths -or -not ($paths.Target -or $paths.Other)) { $e.Cancel = $true; return }
            $openTarget.Enabled = [bool]$paths.Target
            $openOther.Enabled = [bool]$paths.Other
        })
        $grid.ContextMenuStrip = $rowMenu

        $buttons = New-Object System.Windows.Forms.FlowLayoutPanel
        $buttons.Dock = [System.Windows.Forms.DockStyle]::Bottom
        $buttons.FlowDirection = [System.Windows.Forms.FlowDirection]::RightToLeft
        $buttons.AutoSize = $true
        $buttons.Padding = [System.Windows.Forms.Padding]::new((Scale 8))
        function Add-Button([string]$Text, [scriptblock]$OnClick) {
            $button = New-Object System.Windows.Forms.Button
            $button.Text = $Text
            $button.AutoSize = $true
            $button.MinimumSize = [System.Drawing.Size]::new((Scale 104), (Scale 30))
            $button.Margin = [System.Windows.Forms.Padding]::new((Scale 4))
            $button.Add_Click($OnClick)
            $buttons.Controls.Add($button)
            return $button
        }
        function Hide-Popup {
            $form.Hide()
            $grid.Rows.Clear()
            $checked.Clear()
            $gone.Clear()
            $marks.Clear()
            $result.Text = ''
            Update-DeleteButton
        }
        [void](Add-Button '閉じる' { Hide-Popup })
        [void](Add-Button 'ログを開く' { Open-Target $Shared.LogFile })
        [void](Add-Button 'ごみ箱を開く' { Open-RecycleBin })
        [void](Add-Button '重複の一覧' { Open-Report $engine.DuplicateReport '重複の一覧' })
        $sameNameButton = Add-Button '同名の一覧' { Open-Report $engine.SameNameReport '同名・内容違いの一覧' }
        $sameNameButton.Margin = [System.Windows.Forms.Padding]::new((Scale 24), (Scale 4), (Scale 4), (Scale 4))   # 削除ボタンとの間を空ける
        $deleteButton = Add-Button 'チェックしたファイルを削除' { Remove-CheckedFiles }

        $form.Controls.AddRange(@($grid, $buttons, $header))
        $grid.BringToFront()   # 上下のパネルを配置した残りを一覧が埋めるようにする
        $form.Add_FormClosing({
            if ($_.CloseReason -eq [System.Windows.Forms.CloseReason]::UserClosing) {
                $_.Cancel = $true
                Hide-Popup
            }
        })
        # 長い名前を「…」で省略すると、違いのある部分が見えないまま判断することになるので、必ず全部を表示する
        $measureFlags = [System.Windows.Forms.TextFormatFlags]::NoPrefix -bor [System.Windows.Forms.TextFormatFlags]::SingleLine
        $measureArea = [System.Drawing.Size]::new([int]::MaxValue, [int]::MaxValue)
        function Split-ToWidth([string]$Text, [int]$Width) {
            $lines = New-Object System.Collections.Generic.List[string]
            $rest = $Text
            while ($rest.Length -gt 1 -and [System.Windows.Forms.TextRenderer]::MeasureText($rest, $grid.Font, $measureArea, $measureFlags).Width -gt $Width) {
                $low = 1; $high = $rest.Length - 1   # 1 行に入るいちばん長いところを探す
                while ($low -lt $high) {
                    $middle = [int][Math]::Ceiling(($low + $high) / 2)
                    if ([System.Windows.Forms.TextRenderer]::MeasureText($rest.Substring(0, $middle), $grid.Font, $measureArea, $measureFlags).Width -le $Width) { $low = $middle } else { $high = $middle - 1 }
                }
                if ([char]::IsHighSurrogate($rest[$low - 1])) { if ($low -gt 1) { $low-- } else { $low++ } }   # 絵文字などの途中では切らない
                $lines.Add($rest.Substring(0, $low))
                $rest = $rest.Substring($low)
            }
            $lines.Add($rest)
            return , $lines
        }
        function Set-CellLines($Row, [int]$Column, [string[]]$Parts) {
            # 戻り値: 行数。Parts はそれぞれ新しい行から始める
            $width = $grid.Columns[$Column].Width - (Scale 10)
            $lines = New-Object System.Collections.Generic.List[string]
            foreach ($part in $Parts) { if ($part) { $lines.AddRange((Split-ToWidth $part $width)) } }
            $Row.Cells[$Column].Value = $lines -join "`n"
            return $lines.Count
        }
        function Set-RowHeight($Row, [int]$Lines) {
            $height = [Math]::Max(1, $Lines) * ($grid.Font.Height + 1) + (Scale 8)
            if ($Row.Height -ne $height) { $Row.Height = $height }
        }
        function Format-Size([long]$Bytes) {
            if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
            if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
            if ($Bytes -ge 1KB) { return '{0:N1} KB' -f ($Bytes / 1KB) }
            return "$Bytes バイト"
        }

        # ---- チェックと削除
        function Update-Row($Row) {
            $data = $Row.Tag
            if (-not $data.IsPair) {
                Set-RowHeight $Row ([Math]::Max((Set-CellLines $Row 3 @($data.Text)), (Set-CellLines $Row 5 @($data.Detail))))
                return
            }
            $most = Set-CellLines $Row 6 @($data.Compare -split "`n")
            foreach ($side in @(@(2, $data.Target, '', $data.TargetInfo), @(4, $data.Other, $data.Note, $data.OtherInfo))) {
                $column = $side[0]
                $path = [string]$side[1]
                $isGone = $gone.Contains($path)
                # 消せないもの（もう無い・削除中）にはチェック欄を出さない
                $wantBox = $path -and -not $isGone -and -not $deleting.Contains($path)
                if ($wantBox -ne ($Row.Cells[$column] -is [System.Windows.Forms.DataGridViewCheckBoxCell])) {
                    $Row.Cells[$column] = if ($wantBox) { New-Object System.Windows.Forms.DataGridViewCheckBoxCell } else { New-BlankCell }
                }
                if ($wantBox) { $Row.Cells[$column].Value = $checked.Contains($path) }
                # ファイル名（全部）、サイズとハッシュ値、補足、フォルダの順に、行を分けて表示する
                $mark = ''
                $name = [System.IO.Path]::GetFileName($path)
                if ($marks.TryGetValue($path, [ref]$mark)) { $name = "【$mark】$name" }
                $note = if ($side[2]) { "（$($side[2])）" } else { '' }
                $most = [Math]::Max($most, (Set-CellLines $Row ($column + 1) (@($name) + @($side[3] -split "`n") + @($note, "[$([System.IO.Path]::GetDirectoryName($path))]"))))
                $cell = $Row.Cells[$column + 1]
                $cell.ToolTipText = $path
                $cell.Style.ForeColor = if ($isGone) { [System.Drawing.Color]::Gray } else { [System.Drawing.Color]::Empty }
            }
            Set-RowHeight $Row $most
        }
        function Update-Rows($Paths) {
            foreach ($row in $grid.Rows) {
                $data = $row.Tag
                if ($data -and $data.IsPair -and ($Paths.Contains($data.Target) -or $Paths.Contains($data.Other))) { Update-Row $row }
            }
        }
        function New-PathSet { return , [System.Collections.Generic.HashSet[string]]::new($pathComparer) }
        function Update-DeleteButton {
            $deleteButton.Enabled = $checked.Count -gt 0
            $deleteButton.Text = if ($checked.Count -gt 0) { "チェックしたファイルを削除（$($checked.Count) 個）" } else { 'チェックしたファイルを削除' }
        }
        function Switch-Check($Row, [int]$Column) {
            $data = $Row.Tag
            if (-not $data -or -not $data.IsPair) { return }
            $path = if ($Column -eq 2) { $data.Target } else { $data.Other }
            if (-not $path -or $gone.Contains($path) -or $deleting.Contains($path)) { return }
            $touched = New-PathSet
            [void]$touched.Add($path)
            if (-not $checked.Remove($path)) {
                [void]$marks.Remove($path)
                if ([System.IO.File]::Exists($path)) {
                    [void]$checked.Add($path)
                    # 組の両方を消してしまわないよう、チェックはどちらか片方だけにする
                    foreach ($other in $grid.Rows) {
                        $pair = $other.Tag
                        if (-not $pair -or -not $pair.IsPair) { continue }
                        $partner = if ($path -ieq $pair.Target) { $pair.Other } elseif ($path -ieq $pair.Other) { $pair.Target } else { '' }
                        if ($partner -and $checked.Remove($partner)) { [void]$touched.Add($partner) }
                    }
                } else {
                    $marks[$path] = '見つかりません'
                }
            }
            Update-Rows $touched
            Update-DeleteButton
        }
        function Confirm-Delete([string]$Text) {
            $answer = [System.Windows.Forms.MessageBox]::Show($form, $Text, 'FolderChecker - 削除の確認', [System.Windows.Forms.MessageBoxButtons]::OKCancel,
                [System.Windows.Forms.MessageBoxIcon]::Warning, [System.Windows.Forms.MessageBoxDefaultButton]::Button2)
            return $answer -eq [System.Windows.Forms.DialogResult]::OK
        }
        function Remove-CheckedFiles {
            $files = New-Object System.Collections.Generic.List[object]
            $touched = New-PathSet
            foreach ($path in @($checked)) {
                [void]$touched.Add($path)
                $info = [System.IO.FileInfo]::new($path)
                if ($info.Exists) { $files.Add([pscustomobject]@{ Path = $path; Size = $info.Length; Time = $info.LastWriteTime; MTime = $info.LastWriteTimeUtc.Ticks; Partner = '' }) }
                else { [void]$checked.Remove($path); $marks[$path] = '見つかりません' }
            }
            if ($files.Count -gt 0) {
                $lines = New-Object System.Collections.Generic.List[string]
                $lines.Add("次の $($files.Count) 個のファイルをごみ箱へ移動します。よろしいですか？")
                $lines.Add('')
                foreach ($file in @($files | Select-Object -First 10)) {
                    $lines.Add(('・{0}（{1}、更新 {2:yyyy/MM/dd HH:mm}）' -f [System.IO.Path]::GetFileName($file.Path), (Format-Size $file.Size), $file.Time))
                    $lines.Add('　　' + [System.IO.Path]::GetDirectoryName($file.Path))
                }
                if ($files.Count -gt 10) { $lines.Add("　ほか $($files.Count - 10) 個") }
                # 組の相手がもう残っていないファイルは、消すと 1 つも残らないので念を押す。
                # 重複として消すものは、移動する直前に相手と全体を読み比べる（違っていたら移動しない）
                $last = New-Object System.Collections.Generic.List[string]
                $compare = New-Object System.Collections.Generic.List[string]
                foreach ($file in $files) {
                    $partnerLeft = $false
                    foreach ($row in $grid.Rows) {
                        $pair = $row.Tag
                        if (-not $pair -or -not $pair.IsPair) { continue }
                        $partner = if ($file.Path -ieq $pair.Target) { $pair.Other } elseif ($file.Path -ieq $pair.Other) { $pair.Target } else { '' }
                        if (-not $partner) { continue }
                        if (-not $gone.Contains($partner) -and -not $deleting.Contains($partner) -and [System.IO.File]::Exists($partner)) {
                            $partnerLeft = $true
                            if ($pair.IsCopy -and -not $file.Partner) { $file.Partner = $partner }
                        }
                    }
                    if (-not $partnerLeft) { $last.Add([System.IO.Path]::GetFileName($file.Path)) }
                    if ($file.Partner) { $compare.Add([System.IO.Path]::GetFileName($file.Path)) }
                }
                function Join-Names($Names) { return (@($Names | Select-Object -First 5) -join '、') + $(if ($Names.Count -gt 5) { " ほか $($Names.Count - 5) 個" } else { '' }) }
                if ($last.Count -gt 0) {
                    $lines.Add('')
                    $lines.Add('※ 次のファイルは相手がもう無いため、消すとどちらも残りません: ' + (Join-Names $last))
                }
                if ($compare.Count -gt 0) {
                    $lines.Add('')
                    $lines.Add('※ 次のファイルは重複なので、移動する直前に相手とファイル全体を読み比べます。1 バイトでも違えば移動しません（大きいファイルは時間がかかります）: ' + (Join-Names $compare))
                }
                if (Confirm-Delete ($lines -join "`n")) {
                    if ($deleting.Count -eq 0) { $script:deletedCount = 0; $script:failedCount = 0 }
                    foreach ($file in $files) {
                        [void]$checked.Remove($file.Path)
                        [void]$deleting.Add($file.Path)
                        $marks[$file.Path] = if ($file.Partner) { '相手と全体を確認中' } else { '削除中' }
                        $engine.RequestDelete($file.Path, $file.Size, $file.MTime, $file.Partner)
                    }
                    Show-Result $(if ($compare.Count -gt 0) { '相手と全体を読み比べてから、ごみ箱へ移動します…' } else { 'ごみ箱へ移動しています…' })
                }
            }
            Update-Rows $touched
            Update-DeleteButton
        }
        function Receive-DeleteResults {
            $done = $null
            $touched = New-PathSet
            while ($engine.DeleteResults.TryDequeue([ref]$done)) {
                [void]$deleting.Remove($done.Path)
                [void]$touched.Add($done.Path)
                if ($done.Compared) {
                    # 移動する前に全体を読み比べた結果で、その組の表示を書き換える
                    foreach ($row in $grid.Rows) {
                        $pair = $row.Tag
                        if (-not $pair -or -not $pair.IsPair) { continue }
                        if ($pair.Target -ieq $done.Path -and $pair.Other -ieq $done.Partner) { $pair.TargetInfo = $done.Compared.TargetInfo; $pair.OtherInfo = $done.Compared.OtherInfo }
                        elseif ($pair.Other -ieq $done.Path -and $pair.Target -ieq $done.Partner) { $pair.OtherInfo = $done.Compared.TargetInfo; $pair.TargetInfo = $done.Compared.OtherInfo }
                        else { continue }
                        $pair.Compare = $done.Compared.Compare
                    }
                }
                if (-not $done.Error) {
                    $script:deletedCount++
                    [void]$gone.Add($done.Path)
                    $marks[$done.Path] = '削除済み'
                } else {
                    $script:failedCount++
                    $marks[$done.Path] = "削除できません: $($done.Error)"
                    if (-not $form.Visible) {
                        # 結果が出る前に画面を閉じていた: 消えていないことを改めて知らせる
                        $lost = New-Object FolderCheckerEngine.Notice
                        $lost.Time = (Get-Date).ToString('HH:mm:ss'); $lost.Kind = 'お知らせ'
                        $lost.Target = "削除できませんでした（$($done.Error)）"; $lost.Other = $done.Path; $lost.Note = ''
                        $engine.Notices.Enqueue($lost)
                    }
                }
            }
            if ($touched.Count -eq 0) { return }
            Update-Rows $touched
            if ($deleting.Count -eq 0) {
                $text = "$($script:deletedCount) 個をごみ箱へ移動しました。"
                if ($script:failedCount -gt 0) { $text += "$($script:failedCount) 個は移動できませんでした（理由はファイル名の前に表示しています）。" }
                Show-Result $text ($script:failedCount -gt 0)
            }
        }
        Update-DeleteButton

        function Show-Popup {
            if ($form.Visible) { return }
            $area = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
            $form.Location = [System.Drawing.Point]::new(($area.Right - $form.Width - (Scale 16)), ($area.Bottom - $form.Height - (Scale 16)))
            # 作業中のウィンドウからフォーカスを奪わずに、手前に表示する
            [FolderCheckerEngine.Native]::ShowTopMostNoActivate($form.Handle)
        }

        # トレイ アイコン
        $menu = New-Object System.Windows.Forms.ContextMenuStrip
        function Add-MenuItem([string]$Text, [scriptblock]$OnClick) {
            $item = New-Object System.Windows.Forms.ToolStripMenuItem $Text
            $item.Add_Click($OnClick)
            [void]$menu.Items.Add($item)
        }
        Add-MenuItem '同名・内容違いの一覧を開く' { Open-Report $engine.SameNameReport '同名・内容違いの一覧' }
        Add-MenuItem '重複の一覧を開く' { Open-Report $engine.DuplicateReport '重複の一覧' }
        Add-MenuItem '対象外にしたアプリのフォルダ一覧を開く' { Open-Report $engine.ProgramFolderReport '対象外にしたアプリのフォルダ一覧' }
        [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        Add-MenuItem 'ログを開く' { Open-Target $Shared.LogFile }
        Add-MenuItem '設定ファイルを開く' { Open-Target $Shared.ConfigPath }
        Add-MenuItem 'ごみ箱を開く' { Open-RecycleBin }
        Add-MenuItem '今すぐ再スキャン' { $engine.RequestRescan() }
        [void]$menu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
        Add-MenuItem '終了' { $Shared.ExitRequested = $true }

        $tray = New-Object System.Windows.Forms.NotifyIcon
        $tray.Icon = $icon
        $tray.Text = 'FolderChecker'
        $tray.ContextMenuStrip = $menu
        $tray.Add_MouseDoubleClick({ Open-Target $Shared.LogFile })
        $tray.Visible = $true
        $script:lastStatus = ''

        # 本体から届いた通知を一覧に追加する
        $timer = New-Object System.Windows.Forms.Timer
        $timer.Interval = 300
        $timer.Add_Tick({
            try {
                if ($Shared.Stop) {
                    $timer.Stop()
                    [System.Windows.Forms.Application]::ExitThread()
                    return
                }
                $status = [string]$engine.Status
                if ($status -ne $script:lastStatus) {
                    $script:lastStatus = $status
                    $tray.Text = if ($status.Length -gt 63) { $status.Substring(0, 63) } else { $status }   # トレイの説明は 63 文字まで
                }
                Receive-DeleteResults
                if ($script:relayout -and $form.Visible) {
                    $script:relayout = $false
                    foreach ($row in $grid.Rows) { if ($row.Tag) { Update-Row $row } }
                }
                $notice = $null
                $arrived = New-PathSet
                $added = $false
                while ($engine.Notices.TryDequeue([ref]$notice)) {
                    $added = $true
                    $row = $grid.Rows[$grid.Rows.Add()]
                    $row.Cells[0].Value = [string]$notice.Time
                    $row.Cells[1].Value = [string]$notice.Kind
                    if ($notice.Kind -eq '移動失敗') { $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::Firebrick }
                    if ($notice.Kind -eq '同名・内容違い') { $row.DefaultCellStyle.ForeColor = [System.Drawing.Color]::FromArgb(178, 90, 0) }
                    if ($notice.Kind -eq 'お知らせ') {
                        # 文章をそのまま表示する。ファイルの組ではないのでチェック欄は出さない
                        $row.Cells[2] = New-BlankCell
                        $row.Cells[4] = New-BlankCell
                        $row.Cells[3].ToolTipText = [string]$notice.Target
                        $row.Cells[5].ToolTipText = [string]$notice.Other
                        $open = if ($notice.Other -and (Test-Path -LiteralPath $notice.Other)) { [string]$notice.Other } else { '' }
                        $row.Tag = [pscustomobject]@{ IsPair = $false; Target = ''; Other = $open; Text = [string]$notice.Target; Detail = [string]$notice.Other }
                        Update-Row $row
                        continue
                    }
                    # IsCopy: 「内容が同じ」という知らせ（消すときは、移動する前に全体を読み比べる）
                    $row.Tag = [pscustomobject]@{ IsPair = $true; IsCopy = $notice.Kind -ne '同名・内容違い'; Target = [string]$notice.Target; Other = [string]$notice.Other; Note = [string]$notice.Note
                        TargetInfo = [string]$notice.TargetInfo; OtherInfo = [string]$notice.OtherInfo; Compare = [string]$notice.Compare }
                    # 新しい知らせに出てきたファイルは、今あるもの（または今ごみ箱へ移動したもの）として扱い直す
                    foreach ($path in $row.Tag.Target, $row.Tag.Other) {
                        [void]$arrived.Add($path)
                        [void]$gone.Remove($path)
                        if (-not $deleting.Contains($path)) { [void]$marks.Remove($path) }
                    }
                    if ($notice.Kind -eq 'ごみ箱へ移動') {
                        [void]$gone.Add($row.Tag.Target)
                        [void]$checked.Remove($row.Tag.Target)
                    }
                    if ($checked.Contains($row.Tag.Target) -and $checked.Contains($row.Tag.Other)) { [void]$checked.Remove($row.Tag.Other) }
                }
                if ($added) {
                    Update-Rows $arrived
                    Update-DeleteButton
                    # 利用者が操作している間は行をずらさない（違うファイルにチェックを付けてしまうため）
                    $operating = $checked.Count -gt 0 -or $deleting.Count -gt 0 -or [System.Windows.Forms.Form]::ActiveForm -eq $form
                    if (-not $operating) {
                        while ($grid.Rows.Count -gt 500) { $grid.Rows.RemoveAt(0) }
                        $grid.ClearSelection()
                    }
                    Show-Popup
                    if (-not $operating) { try { $grid.FirstDisplayedScrollingRowIndex = $grid.Rows.Count - 1 } catch { } }
                }
            } catch {
                $Shared.UiError = ($_ | Out-String)
            }
        })
        $timer.Start()

        try {
            [System.Windows.Forms.Application]::Run()
        } finally {
            $tray.Visible = $false
            $tray.Dispose()
            $form.Dispose()
            [void][FolderCheckerEngine.Native]::DestroyIcon($iconHandle)
        }
    } catch {
        $Shared.UiError = ($_ | Out-String)
    }
}

# ======================= ここから実行 =======================
if ([IntPtr]::Size -ne 8) {
    Show-Message '64 ビット版の PowerShell で実行してください。' ([System.Windows.Forms.MessageBoxIcon]::Error)
    exit 1
}

$mutex = New-Object System.Threading.Mutex $false, $MutexName
$owned = $false
try { $owned = $mutex.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $owned = $true }
if (-not $owned) {
    Show-Message "$AppName はすでに起動しています。`n（タスクトレイのアイコンから終了できます）" ([System.Windows.Forms.MessageBoxIcon]::Information)
    exit 0
}

$ConfigPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ConfigPath)
try {
    $Settings = Read-Config $ConfigPath
} catch {
    Show-Message "設定ファイルを読み込めません。`n$ConfigPath`n`n$($_.Exception.Message)" ([System.Windows.Forms.MessageBoxIcon]::Error)
    exit 1
}
if (-not ($Settings.Folders | Where-Object { [System.IO.Directory]::Exists($_) })) {
    Show-Message "監視するフォルダが 1 つも見つかりません。`n設定ファイルの Folders を確認してください。`n`n$ConfigPath`n`n$($Settings.Folders -join "`n")" ([System.Windows.Forms.MessageBoxIcon]::Error)
    exit 1
}

$StopSignal = New-Object System.Threading.EventWaitHandle $false, ([System.Threading.EventResetMode]::ManualReset), $StopEventName
$Engine = New-Object FolderCheckerEngine.Engine $Settings
$Shared = [hashtable]::Synchronized(@{
    Engine        = $Engine
    ExitRequested = $false
    Stop          = $false
    UiError       = $null
    LogFile       = $Settings.LogFile
    ConfigPath    = $ConfigPath
})

$uiRunspace = [runspacefactory]::CreateRunspace()
$uiRunspace.ApartmentState = [System.Threading.ApartmentState]::STA
$uiRunspace.ThreadOptions = [System.Management.Automation.Runspaces.PSThreadOptions]::ReuseThread
$uiRunspace.Open()
$uiShell = [powershell]::Create()
$uiShell.Runspace = $uiRunspace
[void]$uiShell.AddScript($UiScript.ToString()).AddArgument($Shared)
$uiTask = $uiShell.BeginInvoke()

try {
    $Engine.Start()
    while ($Engine.IsAlive -and -not $Shared.ExitRequested) {
        if ($StopSignal.WaitOne(500)) { break }
        if ($Shared.UiError) {
            $Engine.WriteLog("ポップアップの表示でエラー: $($Shared.UiError)", 'ERROR')
            $Shared.UiError = $null
        }
    }
} finally {
    $Engine.RequestStop()
    [void]$Engine.Join(30000)
    $Shared.Stop = $true
    if ($uiTask.AsyncWaitHandle.WaitOne(3000)) {
        $uiShell.Dispose()
        $uiRunspace.Dispose()
    }
    $StopSignal.Dispose()
    try { $mutex.ReleaseMutex() } catch { }
    $mutex.Dispose()
}
