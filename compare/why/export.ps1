param([string]$dir)
foreach ($t in '3F0F2AEA415EC6A2E5574D38C029EE0669E8742C', 'FEE449EE0E3965A5246F000E87FDE2A065FD89D4', 'E1DB3A296C799E6BA35651E609563AB727A7EA3C') {
    $c = Get-ChildItem Cert:\CurrentUser -Recurse | Where-Object Thumbprint -eq $t | Select-Object -First 1
    [IO.File]::WriteAllBytes((Join-Path $dir "$t.der"), $c.RawData)
}
