# Makes one throwaway code-signing certificate's PFX (password pw) and .cer in $dir,
# then deletes the certificate and its key from the store, as the Go test does.
param([string]$dir)
$subject = "authenticode-compare-$([DateTime]::UtcNow.Ticks)"
$c = New-SelfSignedCertificate -Subject "CN=$subject" -Type CodeSigningCert -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -NotAfter (Get-Date).AddDays(1)
try {
    Export-PfxCertificate -Cert $c -FilePath (Join-Path $dir 'test.pfx') -Password (ConvertTo-SecureString -String 'pw' -Force -AsPlainText) -ErrorAction Stop | Out-Null
    Export-Certificate -Cert $c -FilePath (Join-Path $dir 'test.cer') -ErrorAction Stop | Out-Null
} finally {
    Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $c.Thumbprint) -DeleteKey
}
Set-Content -LiteralPath (Join-Path $dir 'thumb') -Value $c.Thumbprint -NoNewline
Set-Content -LiteralPath (Join-Path $dir 'subject') -Value $subject -NoNewline
