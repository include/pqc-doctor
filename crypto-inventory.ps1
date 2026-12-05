<#
crypto-inventory.ps1 - READ-ONLY cryptography & exposure inventory for Windows
Purpose: collect facts an AI agent (or a human) can use to find quantum-vulnerable and
         classically-weak crypto, risky keys, VPNs and exposed services.

It NEVER prints private key material, passwords or tokens. It changes nothing.
Works in Windows PowerShell 5.1 and PowerShell 7+.

Usage:
  powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1            # local facts only
  powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -Network   # + post-quantum TLS/SSH handshake test
  powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -Deep      # + search home folder for stray private keys (slower)
  powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -Deep -AppData  # the deep search also covers AppData (app data; much slower)
  powershell -ExecutionPolicy Bypass -File .\crypto-inventory.ps1 -NoRedact  # keep username/hostname/emails in the output
Save output:  ... > inventory.txt

Some checks (BitLocker method, Secure Boot, TPM, SMBv1) need an elevated prompt.
Without it they print "needs admin". The section 1 update check contacts Windows Update.
#>
param([switch]$Network, [switch]$Deep, [switch]$AppData, [switch]$NoRedact)

$ErrorActionPreference = 'SilentlyContinue'

function Have($name) { [bool](Get-Command $name -CommandType Application -ErrorAction SilentlyContinue) }
function Hdr($title) { ''; "===== $title =====" }

# Run a program with a timeout. Stdin is closed, so it can never wait for a passphrase or other input.
function Run($exe, [string]$argLine, [int]$timeoutSec = 10) {
  $cmd = Get-Command $exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
  if (-not $cmd) { return '' }
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $cmd.Source; $psi.Arguments = $argLine
  $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
  $psi.RedirectStandardInput = $true; $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
  try { $p = [System.Diagnostics.Process]::Start($psi) } catch { return '' }
  $p.StandardInput.Close()
  $out = $p.StandardOutput.ReadToEndAsync(); $err = $p.StandardError.ReadToEndAsync()
  if (-not $p.WaitForExit($timeoutSec * 1000)) { try { $p.Kill() } catch {}; return "(timed out after ${timeoutSec}s)" }
  return ($out.Result + $err.Result)
}
function FirstLine([string]$text) { ($text -split "`r?`n" | Where-Object { $_.Trim() } | Select-Object -First 1) }

# Who besides you, SYSTEM and Administrators may read this file? Windows' version of "chmod 600".
function OtherReaders($path) {
  $acl = Get-Acl -LiteralPath $path
  if (-not $acl) { return 'unknown' }
  $me = "$env:USERDOMAIN\$env:USERNAME"
  $others = $acl.Access | Where-Object {
    $_.AccessControlType -eq 'Allow' -and
    $_.FileSystemRights.ToString() -match 'Read|FullControl|Modify|^-?\d+$' -and
    $_.IdentityReference.Value -notmatch '^(NT AUTHORITY\\SYSTEM|BUILTIN\\Administrators|NT SERVICE\\TrustedInstaller|OWNER RIGHTS)$' -and
    $_.IdentityReference.Value -ne $me
  } | ForEach-Object { $_.IdentityReference.Value } | Sort-Object -Unique
  if ($others) { 'LOOSE (readable by: ' + ($others -join ', ') + ')' } else { 'ok (only you/SYSTEM/Admins)' }
}

# Is a private key file encrypted? Reads the file header only and never prints key data.
# Does not use "ssh-keygen -y", which also fails for DSA keys and keys with loose permissions.
function KeyStatus($path) {
  $text = Get-Content -LiteralPath $path -Raw
  if (-not $text) { return 'unreadable' }
  if ($text -match 'BEGIN ENCRYPTED PRIVATE KEY|Proc-Type:\s*4,ENCRYPTED') { return 'encrypted' }
  if ($text -match '-----BEGIN OPENSSH PRIVATE KEY-----([A-Za-z0-9+/=\s]+?)-----END') {
    # openssh-key-v1 layout: 15-byte magic, 4-byte length, cipher name ("none" = no passphrase)
    try { $bytes = [Convert]::FromBase64String(($Matches[1] -replace '\s', '')) } catch { return 'unknown' }
    if ($bytes.Length -lt 24) { return 'unknown' }
    $len = ([int]$bytes[15] -shl 24) -bor ([int]$bytes[16] -shl 16) -bor ([int]$bytes[17] -shl 8) -bor [int]$bytes[18]
    $cipher = [Text.Encoding]::ASCII.GetString($bytes, 19, [Math]::Min($len, 32))
    if ($cipher -eq 'none') { return 'NO PASSPHRASE' } else { return "passphrase-protected ($cipher)" }
  }
  if ($text -match '-----BEGIN (RSA |EC |DSA )?PRIVATE KEY-----') { return 'NOT encrypted' }
  return 'unknown format'
}

# Algorithm, key size, signature and expiry of a certificate (public data only).
function CertLine($c) {
  $bits = ''
  try { $k = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($c); if ($k) { $bits = "$($k.KeySize) bit" } } catch {}
  if (-not $bits) { try { $k = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPublicKey($c); if ($k) { $bits = "$($k.KeySize) bit" } } catch {} }
  "$($c.PublicKey.Oid.FriendlyName) $bits | sig=$($c.SignatureAlgorithm.FriendlyName) | expires=$($c.NotAfter.ToString('yyyy-MM-dd'))"
}

# "Nothing found" and "could not look" must not look the same. Each blocked check is listed at the end.
$incompleteChecks = New-Object System.Collections.Generic.List[string]
function Incomplete([string]$message) { $incompleteChecks.Add($message); "WARNING: $message. Results are INCOMPLETE." }

$main = {
  Hdr 'META'
  "generated: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
  "script: crypto-inventory.ps1 v0.2.0 (read-only) network=$([int][bool]$Network) deep=$([int][bool]$Deep) appdata=$([int][bool]$AppData) powershell=$($PSVersionTable.PSVersion)"

  Hdr '1. OPERATING SYSTEM'
  $os = Get-CimInstance Win32_OperatingSystem
  "OS: $($os.Caption) | version $($os.Version) | build $($os.BuildNumber)"
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
  "release: $($cv.DisplayVersion) | patch level (UBR): $($cv.UBR)"
  '-- 5 most recent installed updates:'
  Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 5 | ForEach-Object { "   $($_.HotFixID) $($_.InstalledOn)" }
  '-- pending updates (asks Windows Update, up to 90s):'
  $job = Start-Job {
    try {
      $r = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
      if ($r.Updates.Count -eq 0) { 'none pending' } else { $r.Updates | ForEach-Object { "* $($_.Title)" } }
    } catch { "could not check: $($_.Exception.Message)" }
  }
  if (Wait-Job $job -Timeout 90) {
    $updates = @(Receive-Job $job)
    if ($updates.Count) { $updates | Select-Object -First 20 | ForEach-Object { "   $_" } } else { '   (no answer from Windows Update)' }
  } else { '   (timed out)'; Stop-Job $job }
  Remove-Job $job -Force

  Hdr '2. CRYPTO LIBRARIES & TOOLS (version decides post-quantum support)'
  if (Have ssh)      { "ssh: $(FirstLine (Run ssh '-V'))" }
  if (Have openssl)  { "openssl: $(FirstLine (Run openssl 'version'))" }
  if (Have gpg)      { "gpg: $(FirstLine (Run gpg '--version'))" }
  if (Have curl.exe) { "curl: $(FirstLine (Run curl.exe '--version'))" }
  if (Have git)      { "git: $(FirstLine (Run git '--version'))" }
  if (Have python)   { "python: $(FirstLine (Run python '--version')) ; ssl=$(FirstLine (Run python '-c "import ssl;print(ssl.OPENSSL_VERSION)"'))" }
  if (Have node)     { "node: $(FirstLine (Run node '--version')) ; openssl=$(FirstLine (Run node '-p process.versions.openssl'))" }
  if (Have java)     { "java: $(FirstLine (Run java '-version'))" }
  '-- every openssl on PATH (Git, Python, Strawberry Perl and others often bundle their own):'
  Get-Command openssl -All -CommandType Application | ForEach-Object { "   $($_.Source)" }
  if (Have openssl) {
    '-- ML-KEM / ML-DSA available in this openssl? (lists matching algorithms if yes)'
    $kem = Run openssl 'list -kem-algorithms'
    $kem -split "`r?`n" | Where-Object { $_ -match 'mlkem' } | Select-Object -First 5
    (Run openssl 'list -signature-algorithms') -split "`r?`n" | Where-Object { $_ -match 'ml-dsa' } | Select-Object -First 5
    if ($kem -notmatch 'mlkem') { '   NONE: this openssl has no ML-KEM (OpenSSL 3.5+ is needed)' }
  }
  if (Have ssh) {
    '-- SSH key-exchange algorithms supported by this client (post-quantum ones contain mlkem or sntrup):'
    ((Run ssh '-Q kex') -split "`r?`n" | Where-Object { $_ }) -join ' '
    # The exact name matters: "...@openssh.com" is the experimental 10.4-10.5 version, without it is 10.6+.
    '-- post-quantum key types this ssh-keygen can create (ML-DSA hybrids):'
    $pqKeys = ((Run ssh '-Q key') -split "`r?`n" | Where-Object { $_ -match 'mldsa' }) -join ' '
    if ($pqKeys) { $pqKeys } else { 'none' }
    '-- key exchange the client will actually OFFER to a host (after your config is applied):'
    (Run ssh '-G example.invalid') -split "`r?`n" | Where-Object { $_ -match '^(kexalgorithms|hostkeyalgorithms|ciphers|macs) ' }
  }
  '-- Windows Schannel (built-in TLS) protocol overrides (none listed = Windows defaults):'
  Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols' -Recurse | ForEach-Object {
    $p = Get-ItemProperty $_.PSPath
    if ($null -ne $p.Enabled -or $null -ne $p.DisabledByDefault) {
      "   $($_.Name -replace '.*\\Protocols\\', '') | Enabled=$($p.Enabled) DisabledByDefault=$($p.DisabledByDefault)"
    }
  }
  '-- Schannel key-exchange groups, in order (look for an ML-KEM hybrid name):'
  '   ' + ((Get-TlsEccCurve) -join ', ')
  '-- first 10 Schannel cipher suites, in order:'
  Get-TlsCipherSuite | Select-Object -First 10 | ForEach-Object { "   $($_.Name)" }

  Hdr '3. SSH - YOUR KEYS (metadata only, never key contents)'
  $sshDir = Join-Path $HOME '.ssh'
  if (Test-Path $sshDir) {
    "~\.ssh access: $(OtherReaders $sshDir)"
    $keyTotal = 0; $keyOpen = 0; $keyLoose = 0; $keyWeak = 0; $keyUnread = 0
    $null = Get-ChildItem $sshDir -Force -Recurse -Depth 3 -ErrorAction SilentlyContinue -ErrorVariable sshErrors
    if ($sshErrors) { Incomplete "$(@($sshErrors).Count) items in ~\.ssh could not be read" }
    Get-ChildItem $sshDir -File -Recurse -Depth 3 -Force | Where-Object {
      $_.Length -lt 20KB -and $_.Name -notmatch '^(known_hosts.*|config|authorized_keys.*|environment|rc)$|\.pub$'
    } | ForEach-Object {
      if ((Get-Content -LiteralPath $_.FullName -TotalCount 1) -match 'PRIVATE KEY') {
        $pub = "$($_.FullName).pub"
        if (Test-Path $pub) { $info = FirstLine (Run ssh-keygen "-l -f `"$pub`"" 5) } else { $info = FirstLine (Run ssh-keygen "-l -f `"$($_.FullName)`"" 5) }
        if ("$info" -notmatch '^\d+ ') { $info = 'type from header: ' + ((Get-Content -LiteralPath $_.FullName -TotalCount 1) -replace '-', '') }
        if ($info -match 'DSA' -and $info -notmatch 'ECDSA') { $info += ' | WEAK: DSA' }
        elseif ($info -match '^(\d+) .*RSA' -and [int]$Matches[1] -lt 2048) { $info += ' | WEAK: RSA under 2048 bits' }
        $status = KeyStatus $_.FullName; $access = OtherReaders $_.FullName
        if ($status -eq 'unreadable') { $keyUnread++ }
        $keyTotal++; if ($status -match 'NO PASSPHRASE|NOT encrypted') { $keyOpen++ }; if ($access -match 'LOOSE') { $keyLoose++ }; if ($info -match 'WEAK') { $keyWeak++ }
        "PRIVATE: $($_.FullName.Substring($sshDir.Length + 1)) | access=$access | $status | $info"
      }
    }
    if ($keyUnread) { Incomplete "$keyUnread private key files in ~\.ssh could not be read" }
    "-- private keys in ~\.ssh and its subfolders: total=$keyTotal | no passphrase or not encrypted=$keyOpen | loose access=$keyLoose | weak (DSA or RSA<2048)=$keyWeak"
    '-- other files in ~\.ssh that may hold secrets (names and access only; contents never read):'
    Get-ChildItem $sshDir -File -Recurse -Depth 3 -Force | Where-Object { $_.Name -match '\.(csv|tar|tgz|gz|zip|ovpn|p12|pfx)$|history|credential|accesskey' } |
      Select-Object -First 80 | ForEach-Object { "   $($_.FullName.Substring($sshDir.Length + 1)) | access=$(OtherReaders $_.FullName)" }
    Get-ChildItem $sshDir -Filter *.pub -File | ForEach-Object { "PUBLIC:  $($_.Name) | $(FirstLine (Run ssh-keygen "-l -f `"$($_.FullName)`"" 5))" }
    foreach ($ak in @((Join-Path $sshDir 'authorized_keys'), "$env:ProgramData\ssh\administrators_authorized_keys")) {
      if (Test-Path $ak) {
        $n = @(Get-Content $ak | Where-Object { $_ -and $_ -notmatch '^\s*#' }).Count
        "-- $ak (who can log in to THIS machine with a key): $n entries"
        (Run ssh-keygen "-l -f `"$ak`"" 5) -split "`r?`n" | Where-Object { $_ } | ForEach-Object { $f = $_ -split ' '; "    $($f[0]) $($f[-1])" }
      }
    }
    $kh = Join-Path $sshDir 'known_hosts'
    if (Test-Path $kh) { "-- known_hosts entries: $(@(Get-Content $kh | Where-Object { $_ -and $_ -notmatch '^\s*#' }).Count)" }
    $cfg = Join-Path $sshDir 'config'
    if (Test-Path $cfg) {
      '-- risky or crypto-related lines in ~\.ssh\config:'
      $hits = Select-String -Path $cfg -Pattern '^\s*(KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|ForwardAgent\s+yes|StrictHostKeyChecking\s+no|UserKnownHostsFile\s+(/dev/null|NUL)|Protocol)'
      if ($hits) { $hits | ForEach-Object { "   $($_.LineNumber): $($_.Line.Trim())" } } else { '   (none)' }
      "-- number of Host blocks: $(@(Select-String -Path $cfg -Pattern '^\s*Host\s').Count)"
    }
  } else { 'no ~\.ssh folder' }
  if (Have ssh-add) { '-- keys loaded in ssh-agent:'; (Run ssh-add '-l' 5) -split "`r?`n" | Where-Object { $_ } | Select-Object -First 20 }

  Hdr '4. SSH SERVER (is this machine accepting SSH logins?)'
  $svc = Get-Service sshd
  if ($svc) { "OpenSSH Server service: $($svc.Status), start type $($svc.StartType)" } else { 'OpenSSH Server: not installed' }
  $scfg = "$env:ProgramData\ssh\sshd_config"
  if (Test-Path $scfg) {
    Select-String -Path $scfg -Pattern '^\s*(KexAlgorithms|Ciphers|MACs|PasswordAuthentication|PermitRootLogin|PubkeyAuthentication|Port|ListenAddress)' | ForEach-Object { "   $($_.LineNumber): $($_.Line.Trim())" }
  }
  Get-ChildItem "$env:ProgramData\ssh" -Filter 'ssh_host_*_key.pub' | ForEach-Object { "host key: $(FirstLine (Run ssh-keygen "-l -f `"$($_.FullName)`"" 5))" }

  Hdr '5. GPG / PGP KEYS'
  if (Have gpg) { (Run gpg '--list-secret-keys --keyid-format long') -split "`r?`n" | Where-Object { $_ -match '^(sec|ssb|uid)' } | Select-Object -First 40 } else { 'gpg not installed' }

  Hdr '6. VPN'
  '-- VPN-like network adapters:'
  Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -match 'TAP|Wintun|WireGuard|VPN|Tailscale|ZeroTier|AnyConnect|Cisco|Forti|PANGP|GlobalProtect|Juniper|Pulse|Zscaler|NordLynx|Mullvad|Proton|OpenVPN|WARP' } |
    ForEach-Object { "   $($_.Name) | $($_.InterfaceDescription) | $($_.Status)" }
  '-- VPN software installed:'
  $uninstall = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
  Get-ItemProperty $uninstall | Where-Object { $_.DisplayName -match 'vpn|anyconnect|secure client|globalprotect|forti|pulse|ivanti|zscaler|wireguard|tailscale|zerotier|mullvad|nord|proton|warp|netskope|openconnect|check point|sonicwall' } |
    Sort-Object DisplayName -Unique | ForEach-Object { "   $($_.DisplayName) $($_.DisplayVersion)" }
  '-- Windows built-in VPN connections (tunnel type, auth, encryption, IPsec proposal):'
  @(Get-VpnConnection) + @(Get-VpnConnection -AllUserConnection) | Where-Object { $_ } | ForEach-Object {
    $ip = $_.IPsecCustomPolicy
    $proposal = 'default'
    if ($ip) { $proposal = "DH=$($ip.DHGroup) PFS=$($ip.PfsGroup) cipher=$($ip.EncryptionMethod) integrity=$($ip.IntegrityCheckMethod)" }
    "   $($_.Name) | tunnel=$($_.TunnelType) | auth=$($_.AuthenticationMethod -join ',') | encryption=$($_.EncryptionLevel) | ipsec=$proposal"
  }
  '-- WireGuard: the Windows app keeps tunnels DPAPI-encrypted; listing them needs admin:'
  if (Have wg) { (Run wg 'show all preshared-keys' 5) -split "`r?`n" | Where-Object { $_ } | ForEach-Object { $f = $_ -split '\s+'; if ($f[2] -eq '(none)') { '   live peer psk: NONE' } else { '   live peer psk: set' } } }
  '-- loose WireGuard .conf files in your home and Downloads (keys hidden):'
  Get-ChildItem $HOME, "$HOME\Downloads" -Filter *.conf -File | ForEach-Object {
    $c = Get-Content -LiteralPath $_.FullName
    if ($c -match '^\[Interface\]') { "   $($_.FullName) | peers=$(@($c -match '^\[Peer\]').Count) | presharedkeys=$(@($c -match '^PresharedKey').Count)" }
  }
  '-- OpenVPN configs (crypto lines only):'
  Get-ChildItem "$env:ProgramFiles\OpenVPN\config", "$HOME\OpenVPN\config", "$HOME\Downloads", "$HOME\.ssh" -Filter *.ovpn -File -Recurse -Depth 3 | ForEach-Object {
    "   $($_.FullName):"
    Select-String -LiteralPath $_.FullName -Pattern '^\s*(cipher|data-ciphers|auth|tls-version-min|tls-cipher|tls-auth|tls-crypt|comp-lzo|compress|dh)\b|^<tls-(auth|crypt)>' | ForEach-Object { "      $($_.Line.Trim())" }
  }

  Hdr '7. LISTENING NETWORK SERVICES (what accepts connections)'
  $procNames = @{}; Get-Process | ForEach-Object { $procNames[$_.Id] = $_.ProcessName }
  $listen = Get-NetTCPConnection -State Listen | Sort-Object LocalAddress, LocalPort -Unique
  if (-not $listen) { Incomplete 'no listening services could be listed (Get-NetTCPConnection blocked or unavailable?)' }
  $listen | Select-Object -First 60 | ForEach-Object { "tcp $($procNames[[int]$_.OwningProcess]) $($_.LocalAddress):$($_.LocalPort)" }
  Get-NetUDPEndpoint | Where-Object { $_.LocalAddress -in '0.0.0.0', '::' } | Sort-Object LocalPort -Unique | Select-Object -First 30 |
    ForEach-Object { "udp $($procNames[[int]$_.OwningProcess]) $($_.LocalAddress):$($_.LocalPort)" }
  '(0.0.0.0 or :: = reachable from the network; 127.0.0.1 or ::1 = local only)'
  if (Have openssl) {
    '-- TLS check of local listening TCP ports (what they negotiate):'
    $listen | Select-Object -ExpandProperty LocalPort | Sort-Object -Unique | Select-Object -First 25 | ForEach-Object {
      $o = Run openssl "s_client -connect 127.0.0.1:$_ -brief" 4
      if ($o -match 'Protocol version') {
        "   port ${_}: " + (($o -split "`r?`n" | Where-Object { $_ -match 'Protocol version|Ciphersuite|Negotiated TLS1.3 group|Server Temp Key|Peer signature type|Signature type' }) -join ';')
      }
    }
  }

  Hdr '8. CERTIFICATES & KEY FILES YOU MANAGE'
  '-- certificate/key files in common places (name, algorithm, size, expiry):'
  foreach ($d in @("$HOME\.ssh", "$HOME\certs", "$HOME\.certs", "$HOME\.docker", "$HOME\.kube", "$HOME\.config")) {
    if (-not (Test-Path $d)) { continue }
    Get-ChildItem $d -File -Recurse -Depth 4 -Force -Include *.pem, *.crt, *.cer, *.key, *.p12, *.pfx, *.jks, *.keystore | Where-Object { $_.Length -lt 200KB } | Select-Object -First 40 | ForEach-Object {
      if ((Get-Content -LiteralPath $_.FullName -TotalCount 1) -match 'PRIVATE KEY') {
        "   KEY  $($_.FullName) | access=$(OtherReaders $_.FullName) | $(KeyStatus $_.FullName)"
      } else {
        $cert = $null
        if ($_.Extension -notmatch '\.(p12|pfx|jks|keystore)$') { try { $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 $_.FullName } catch {} }
        if ($cert) { "   CERT $($_.FullName) | $(CertLine $cert)" } else { "   FILE $($_.FullName) (keystore, binary or other; not opened)" }
      }
    }
  }
  '-- trusted root CAs NOT in Microsoft''s root program (AuthRoot store). Corporate or manually added. Review each:'
  $authRoot = @{}; Get-ChildItem Cert:\LocalMachine\AuthRoot | ForEach-Object { $authRoot[$_.Thumbprint] = $true }
  Get-ChildItem Cert:\LocalMachine\Root | Where-Object { -not $authRoot[$_.Thumbprint] -and $_.Subject -notmatch 'Microsoft' } |
    ForEach-Object { "   $($_.Subject) | $(CertLine $_)" }
  '-- root CAs trusted for your user only (added by you or an app):'
  Get-ChildItem 'HKCU:\Software\Microsoft\SystemCertificates\Root\Certificates' | ForEach-Object {
    $c = Get-Item "Cert:\CurrentUser\Root\$($_.PSChildName)"
    if ($c) { "   $($c.Subject) | $(CertLine $c)" }
  }
  '-- certificates with a private key in your personal store (Cert:\CurrentUser\My):'
  Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.HasPrivateKey } | ForEach-Object { "   $($_.Subject) | $(CertLine $_)" }

  Hdr '9. PLATFORM PROTECTIONS'
  $blMap = @{ 0 = 'not encryptable'; 1 = 'ON'; 2 = 'OFF'; 3 = 'encrypting'; 4 = 'decrypting'; 5 = 'SUSPENDED'; 6 = 'ON (locked)' }
  try {
    $bl = (New-Object -ComObject Shell.Application).NameSpace("$env:SystemDrive\").Self.ExtendedProperty('System.Volume.BitLockerProtection')
    "BitLocker ($env:SystemDrive): $($blMap[[int]$bl]) (raw value $bl)"
  } catch { 'BitLocker: unknown' }
  $blv = Get-BitLockerVolume -MountPoint $env:SystemDrive
  if ($blv) { "BitLocker method: $($blv.EncryptionMethod) | protectors: $($blv.KeyProtector.KeyProtectorType -join ',')" } else { 'BitLocker method: needs admin' }
  Get-NetFirewallProfile | ForEach-Object { "Firewall $($_.Name): enabled=$($_.Enabled)" }
  $mp = Get-MpComputerStatus
  if ($mp) { "Defender: antivirus=$($mp.AntivirusEnabled) real-time=$($mp.RealTimeProtectionEnabled) signatures=$($mp.AntivirusSignatureLastUpdated)" }
  try { "Secure Boot: $(Confirm-SecureBootUEFI -ErrorAction Stop)" } catch { 'Secure Boot: needs admin, or not a UEFI system' }
  try { $tpm = Get-Tpm -ErrorAction Stop; "TPM: present=$($tpm.TpmPresent) ready=$($tpm.TpmReady)" } catch { 'TPM: needs admin' }
  try { "SMBv1 server: $((Get-SmbServerConfiguration -ErrorAction Stop).EnableSMB1Protocol)" } catch { 'SMBv1 server: needs admin' }
  if (Get-Service mrxsmb10) { 'SMBv1 client driver (mrxsmb10): INSTALLED' } else { 'SMBv1 client driver (mrxsmb10): not installed' }
  $ts = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
  $nla = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp'
  $rdp = 'unknown'; if ($null -ne $ts.fDenyTSConnections) { if ($ts.fDenyTSConnections -eq 0) { $rdp = 'ON' } else { $rdp = 'off' } }
  $nlaState = 'unknown'; if ($null -ne $nla.UserAuthentication) { if ($nla.UserAuthentication -eq 1) { $nlaState = 'on' } else { $nlaState = 'OFF' } }
  "Remote Desktop: $rdp | Network Level Authentication: $nlaState"

  Hdr '10. BROWSERS (current versions already use hybrid post-quantum TLS)'
  $browsers = [ordered]@{
    'Google Chrome'  = @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
    'Microsoft Edge' = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe")
    'Firefox'        = @("$env:ProgramFiles\Mozilla Firefox\firefox.exe", "${env:ProgramFiles(x86)}\Mozilla Firefox\firefox.exe")
    'Brave'          = @("$env:ProgramFiles\BraveSoftware\Brave-Browser\Application\brave.exe", "$env:LOCALAPPDATA\BraveSoftware\Brave-Browser\Application\brave.exe")
  }
  foreach ($name in $browsers.Keys) {
    $exe = $browsers[$name] | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($exe) { "   ${name}: $((Get-Item $exe).VersionInfo.ProductVersion)" }
  }

  Hdr '11. LONG-LIVED SECRETS LYING AROUND (presence only, contents never read)'
  $secretFiles = @('.aws\credentials', '.azure\msal_token_cache.json', '.azure\accessTokens.json', '.kube\config', '.docker\config.json', '_netrc', '.netrc',
    '.pgpass', '.git-credentials', '.npmrc', '.pypirc', '.vault-token', '.config\gh\hosts.yml') | ForEach-Object { Join-Path $HOME $_ }
  $secretFiles += "$env:APPDATA\gcloud\credentials.db", "$env:APPDATA\GitHub CLI\hosts.yml", "$env:APPDATA\postgresql\pgpass.conf"
  $blockedSecrets = 0
  foreach ($secretFile in $secretFiles) {
    $itemErrors = $null
    $item = Get-Item -LiteralPath $secretFile -Force -ErrorAction SilentlyContinue -ErrorVariable itemErrors
    if ($item) { "   $secretFile exists | access=$(OtherReaders $secretFile)" }
    elseif ($itemErrors -and $itemErrors[0].Exception -is [System.UnauthorizedAccessException]) { "   $secretFile BLOCKED (cannot check)"; $blockedSecrets++ }
  }
  if ($blockedSecrets) { Incomplete "$blockedSecrets credential paths could not be checked" }

  if ($Deep) {
    Hdr '12. DEEP SCAN: stray private key files in home (~\.ssh, library and test folders skipped)'
    # AppData (Windows app data) is skipped unless -AppData is given: it is large and slow to search.
    # 'Application Data' and 'Local Settings' are old links into AppData, so they are always skipped.
    $skipDirs = '\.ssh|AppData|Application Data|Local Settings|node_modules|\.git|\.cache|\.npm|\.cargo|\.rustup|\.nuget|\.vscode'
    $skipPath = '\\(node_modules|\.git|site-packages|\.venv|venv|\.cache|test|tests|testdata|fixtures)\\'
    if ($AppData) { $skipDirs = $skipDirs -replace '\|AppData\|', '|'; '(-AppData: the search also covers AppData)' }
    $roots = @(Get-ChildItem $HOME -Directory -Force | Where-Object { $_.Name -notmatch "^($skipDirs)$" })
    @(Get-ChildItem $HOME -File -Force) + @($roots | ForEach-Object { Get-ChildItem $_.FullName -File -Recurse -Force }) |
      Where-Object { $_ -and $_.Length -lt 20KB -and $_.FullName -notmatch $skipPath } |
      Select-String -Pattern '-----BEGIN [A-Z ]*PRIVATE KEY-----' -List | Select-Object -First 300 |
      ForEach-Object { $status = KeyStatus $_.Path; if ($status -ne 'unknown format') { "   $($_.Path) | access=$(OtherReaders $_.Path) | $status" } }
    '-- cloud access-key exports in Downloads/Desktop/Documents (file names only):'
    Get-ChildItem "$HOME\Downloads", "$HOME\Desktop", "$HOME\Documents" -File -Recurse -Depth 2 -Include *accesskey*.csv, *credentials*.csv, rootkey*.csv |
      Select-Object -First 30 | ForEach-Object { "   $($_.FullName) | access=$(OtherReaders $_.FullName)" }
  }

  if ($Network) {
    Hdr '13. NETWORK TEST: can this machine negotiate hybrid post-quantum TLS / SSH?'
    if (Have openssl) {
      $o = Run openssl 's_client -connect pq.cloudflareresearch.com:443 -servername pq.cloudflareresearch.com -groups X25519MLKEM768 -brief' 10
      $o -split "`r?`n" | Where-Object { $_ -match 'Protocol version|group|Temp Key|error|unknown' } | Select-Object -First 5
      if ($o -match 'BIO_lookup|nodename nor servname|Name or service not known|No such host|Temporary failure in name resolution|Network is unreachable') { Incomplete 'the TLS network test could not reach the internet' }
      '(If you see X25519MLKEM768 above: this openssl can do post-quantum TLS. An "unknown group" or "cannot be set" error means it is too old.)'
    } else { 'openssl not installed: TLS test skipped (browsers and Schannel are covered in sections 2 and 10)' }
    if (Have ssh) {
      '-- SSH key exchange negotiated with github.com (no login attempted):'
      $sshOut = Run ssh '-v -o BatchMode=yes -o StrictHostKeyChecking=yes -T git@github.com' 10
      $sshOut -split "`r?`n" | Where-Object { $_ -match 'kex: algorithm|post-quantum' } | Select-Object -First 3
      if ($sshOut -notmatch 'kex: algorithm') { Incomplete 'the SSH network test could not reach github.com' }
    }
  }
  Hdr 'RESULT'
  if ($incompleteChecks.Count) {
    'INCOMPLETE. These checks could not run, so "nothing found" there means "not checked":'
    $incompleteChecks | ForEach-Object { "   - $_" }
  } else { 'All checks ran.' }
  Hdr 'END'
}

if ($NoRedact) {
  & $main 2>&1 | Out-String -Stream -Width 4096
} else {
  $userName = "$env:USERNAME"; $hostName = "$env:COMPUTERNAME"
  & $main 2>&1 | Out-String -Stream -Width 4096 | ForEach-Object {
    $line = $_ -replace [regex]::Escape($HOME), '~' -replace '[A-Za-z0-9._%+-]+@(?!(openssh\.com|libssh\.org|tinyssh\.org|lysator\.liu\.se)\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '<email>'
    if ($userName.Length -ge 3) { $line = $line -replace [regex]::Escape($userName), '<user>' }
    if ($hostName.Length -ge 3) { $line = $line -replace [regex]::Escape($hostName), '<host>' }
    $line
  }
}
