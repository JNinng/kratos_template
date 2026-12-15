@echo off
rem Scaffold a sibling project from this template:
rem   copy all files to ../<dir_name> and replace every go_template with the new name.
rem Usage: project_new.cmd <new_name>
rem   <new_name> can be a plain name (my_project) or a module path (example.com/my_project);
rem   the target directory uses the last path segment.
setlocal
cd /d "%~dp0"
if "%~1"=="" (
    echo Usage: project_new.cmd ^<new_name^>
    exit /b 1
)
set "GO_NEW_NAME=%~1"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ErrorActionPreference='Stop'; $n=$env:GO_NEW_NAME; if($n -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*$'){ Write-Error ('invalid project name: ' + $n + ' (allowed: letters, digits, dot, underscore, hyphen; segments joined by /)'); exit 1 }; $src=$PWD.Path; $dir=($n -split '[/\\]')[-1]; $prefix=($dir.ToUpperInvariant() -replace '[.\-]','_'); $dest=Join-Path (Split-Path $src -Parent) $dir; if(Test-Path $dest){ if(Get-ChildItem $dest -Force){ Write-Error ('target dir is not empty: ' + $dest); exit 1 } } else { New-Item -ItemType Directory -Path $dest | Out-Null }; robocopy $src $dest /E /XD .git logs dist /XF *.exe /NFL /NDL /NJH /NJS | Out-Null; if($LASTEXITCODE -ge 8){ Write-Error 'robocopy failed'; exit 1 }; Get-ChildItem $dest -Recurse -File | Where-Object { $_.Name.Contains('go_template') } | ForEach-Object { Rename-Item -Path $_.FullName -NewName ($_.Name.Replace('go_template',$dir)) }; $files=Get-ChildItem $dest -Recurse -File | Where-Object { ($_.Extension -in '.go','.mod','.sum','.yaml','.yml','.json','.cmd','.sh','.md','.txt') -or ($_.Name -in 'dockerfile','.gitignore','.gitattributes') }; foreach($f in $files){ $t=[IO.File]::ReadAllText($f.FullName); $u=$t; if($u.Contains('GO_TEMPLATE')){ $u=$u.Replace('GO_TEMPLATE',$prefix) }; if($u.Contains('go_template')){ $u=$u.Replace('go_template',$n) }; if($u -ne $t){ [IO.File]::WriteAllText($f.FullName, $u, (New-Object System.Text.UTF8Encoding($false))) } }; Write-Host ('created: ' + $dest)"
