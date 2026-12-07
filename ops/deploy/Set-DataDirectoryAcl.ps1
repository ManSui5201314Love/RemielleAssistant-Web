[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$DataDirectory,
    [Parameter(Mandatory = $true)][string]$ServiceAccount
)
$ErrorActionPreference = 'Stop'
$target = [System.IO.Path]::GetFullPath($DataDirectory)
if (-not [System.IO.Path]::IsPathRooted($DataDirectory) -or $target.TrimEnd('\') -eq [System.IO.Path]::GetPathRoot($target).TrimEnd('\')) {
    throw '必须指定独立的绝对数据目录，不能是磁盘根目录。'
}
$projectDirectory = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..')).TrimEnd('\')
if ($target.StartsWith($projectDirectory + '\', [System.StringComparison]::OrdinalIgnoreCase) -or $target -eq $projectDirectory) {
    throw '数据目录不能位于网站工程内。'
}
if (-not (Test-Path -LiteralPath $target)) { New-Item -ItemType Directory -Path $target | Out-Null }
$resolvedTarget = (Resolve-Path -LiteralPath $target).Path
$item = Get-Item -LiteralPath $resolvedTarget -Force
if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw '数据目录不能是链接或联接点。' }
$identity = [System.Security.Principal.NTAccount]::new($ServiceAccount)
$null = $identity.Translate([System.Security.Principal.SecurityIdentifier])
$acl = [System.Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
$propagation = [System.Security.AccessControl.PropagationFlags]::None
$allow = [System.Security.AccessControl.AccessControlType]::Allow
foreach ($sidText in @('S-1-5-18', 'S-1-5-32-544')) {
    $sid = [System.Security.Principal.SecurityIdentifier]::new($sidText)
    $acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $inherit, $propagation, $allow))
}
$acl.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($identity, 'Modify', $inherit, $propagation, $allow))
Set-Acl -LiteralPath $resolvedTarget -AclObject $acl
# 对已存在的普通文件/目录替换继承规则；不跟随联接点。
Get-ChildItem -LiteralPath $resolvedTarget -Force -Recurse | ForEach-Object {
    if ($_.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { throw "发现链接，停止：$($_.FullName)" }
    $childAcl = Get-Acl -LiteralPath $_.FullName
    $childAcl.SetAccessRuleProtection($false, $false)
    foreach ($rule in @($childAcl.Access | Where-Object { -not $_.IsInherited })) { $childAcl.RemoveAccessRuleSpecific($rule) }
    Set-Acl -LiteralPath $_.FullName -AclObject $childAcl
}
Write-Output '已限制数据目录访问，仅保留 SYSTEM、Administrators 和指定服务账号。请在生产服务器核实有效权限。'
