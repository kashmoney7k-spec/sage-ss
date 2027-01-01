<#
    SageSS - Minecraft screen share analyzer
    Read-only scan of a Windows PC: system tampering checks, Minecraft installs,
    mod JAR analysis, version JAR analysis, running Java checks.
    Works with Windows PowerShell 5.1 and PowerShell 7.
#>
param(
    [switch]$ModsOnly,
    [switch]$SystemOnly,
    [switch]$NoReport,
    [switch]$NoElevate,
    [switch]$NoPause,
    [string]$ModsPath = '',
    [string]$ReportPath = '',
    [string]$Pin = '',
    [string]$Token = ''
)

$script:Version = '1.23.0'
$script:SelfUrl = 'https://sage.sagess.workers.dev/SageSS.ps1'
# Staff dashboard server for -Pin mode.
$script:PinServer = 'https://sage.sagess.workers.dev'
if ($env:SAGESS_SERVER) { $script:PinServer = [string]$env:SAGESS_SERVER }
$script:UserAgent = "SageSS/$($script:Version) (Minecraft screenshare analyzer)"

try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
try { $OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }
try { [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12 } catch { }
$ProgressPreference = 'SilentlyContinue'

try { Add-Type -AssemblyName System.IO.Compression -ErrorAction SilentlyContinue } catch { }
try { Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue } catch { }

# Native helpers: decompress Prefetch (MAM / XPRESS Huffman) and read the NTFS USN journal.
if (-not ('SagePrefetch' -as [type])) {
    $script:SageDeepCs = @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Collections.Generic;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class SagePrefetch {
    [DllImport("ntdll.dll")] static extern uint RtlGetCompressionWorkSpaceSize(ushort fmt, out uint c, out uint f);
    [DllImport("ntdll.dll")] static extern uint RtlDecompressBufferEx(ushort fmt, byte[] outBuf, uint outSize, byte[] inBuf, uint inSize, out uint finalSize, byte[] workspace);
    public static byte[] ReadPf(string path) {
        byte[] b = File.ReadAllBytes(path);
        if (b.Length < 8) return null;
        if (!(b[0] == 0x4D && b[1] == 0x41 && b[2] == 0x4D)) return b;
        int algo = b[3] & 0x0F;
        uint outSize = BitConverter.ToUInt32(b, 4);
        int off = 8;
        if ((b[3] & 0x80) != 0) off += 4;
        if (outSize == 0 || outSize > 67108864 || b.Length <= off) return null;
        byte[] input = new byte[b.Length - off];
        Array.Copy(b, off, input, 0, input.Length);
        byte[] output = new byte[outSize];
        uint cws, fws;
        ushort fmt = (ushort)(algo | 0x0100);
        if (RtlGetCompressionWorkSpaceSize(fmt, out cws, out fws) != 0) return null;
        byte[] ws = new byte[cws > 0 ? cws : 65536];
        uint final;
        uint st = RtlDecompressBufferEx((ushort)algo, output, outSize, input, (uint)input.Length, out final, ws);
        if (st != 0) return null;
        if (final < outSize) { byte[] t = new byte[final]; Array.Copy(output, t, (int)final); output = t; }
        return output;
    }
}

public static class SageUsn {
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint disp, uint flags, IntPtr tmpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool DeviceIoControl(SafeFileHandle h, uint code, byte[] inBuf, int inSize, byte[] outBuf, int outSize, out int returned, IntPtr ov);
    public static string[] ReadDeleted(string volume, long sinceFileTime, out int scanned, out string error) {
        scanned = 0; error = "";
        List<string> res = new List<string>();
        SafeFileHandle h = CreateFileW(@"\\.\" + volume.TrimEnd('\\'), 0x80000000, 7, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h.IsInvalid) { error = "open failed " + Marshal.GetLastWin32Error(); return res.ToArray(); }
        try {
            byte[] q = new byte[64]; int ret;
            if (!DeviceIoControl(h, 0x000900f4, null, 0, q, q.Length, out ret, IntPtr.Zero)) { error = "query failed " + Marshal.GetLastWin32Error(); return res.ToArray(); }
            long journalId = BitConverter.ToInt64(q, 0);
            long firstUsn = BitConverter.ToInt64(q, 8);
            long nextUsn = BitConverter.ToInt64(q, 16);
            long start = firstUsn;
            byte[] outBuf = new byte[1048576];
            int guard = 0;
            while (start < nextUsn && guard < 300) {
                guard++;
                byte[] inBuf = new byte[44];
                BitConverter.GetBytes(start).CopyTo(inBuf, 0);
                BitConverter.GetBytes((uint)4294967295).CopyTo(inBuf, 8);
                BitConverter.GetBytes((long)journalId).CopyTo(inBuf, 32);
                BitConverter.GetBytes((ushort)2).CopyTo(inBuf, 40);
                BitConverter.GetBytes((ushort)4).CopyTo(inBuf, 42);
                if (!DeviceIoControl(h, 0x000900bb, inBuf, inBuf.Length, outBuf, outBuf.Length, out ret, IntPtr.Zero)) { error = "read failed " + Marshal.GetLastWin32Error(); break; }
                if (ret <= 8) break;
                int pos = 8;
                while (pos + 60 <= ret) {
                    int len = BitConverter.ToInt32(outBuf, pos);
                    if (len <= 0 || pos + len > ret) break;
                    long ts = BitConverter.ToInt64(outBuf, pos + 32);
                    uint reason = BitConverter.ToUInt32(outBuf, pos + 40);
                    int nameLen = BitConverter.ToUInt16(outBuf, pos + 56);
                    int nameOff = BitConverter.ToUInt16(outBuf, pos + 58);
                    scanned++;
                    if ((reason & 0x200) != 0 && ts >= sinceFileTime && nameLen > 0 && pos + nameOff + nameLen <= ret) {
                        string nm = Encoding.Unicode.GetString(outBuf, pos + nameOff, nameLen);
                        res.Add(ts.ToString() + "|" + nm);
                    }
                    pos += len;
                }
                long next = BitConverter.ToInt64(outBuf, 0);
                if (next <= start) break;
                start = next;
            }
            if (res.Count > 6000) res.RemoveRange(0, res.Count - 6000);
            res.Reverse();
        } finally { h.Close(); }
        return res.ToArray();
    }
}
'@
    try { Add-Type -TypeDefinition $script:SageDeepCs -Language CSharp -ErrorAction Stop } catch { }
}

# ---------------------------------------------------------------- output ---
$script:Report = [System.Collections.Generic.List[string]]::new()
$script:Findings = [System.Collections.Generic.List[object]]::new()
$script:ActiveCheats = [System.Collections.Generic.List[object]]::new()
$script:ActiveCheatSeen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)

function Add-ActiveCheat {
    # Records a cheat that is running right now (process, DLL or class in the game).
    param([string]$Name, [string]$Where)
    $n = ([string]$Name).Trim()
    if (-not $n) { return }
    $k = ($n + '|' + [string]$Where).ToLowerInvariant()
    if (-not $script:ActiveCheatSeen.Add($k)) { return }
    $script:ActiveCheats.Add([PSCustomObject]@{ Name = $n; Where = [string]$Where })
}
$script:Stats = @{ Bad = 0; Warn = 0; Info = 0; Ok = 0 }

function Protect-ReportText {
    # Remove personal info before a report line is saved or sent: names, paths, IPs, emails.
    param([string]$Text)
    if (-not $Text) { return $Text }
    $t = $Text
    $t = [regex]::Replace($t, '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}', '[email]')
    foreach ($n in @(("$env:USERDOMAIN\$env:USERNAME"), $env:COMPUTERNAME, $env:USERDOMAIN, $env:USERNAME)) {
        $v = ([string]$n).Trim()
        if ($v.Length -ge 3) { $t = [regex]::Replace($t, '(?<![A-Za-z0-9_])' + [regex]::Escape($v) + '(?![A-Za-z0-9_])', '[hidden]', 'IgnoreCase') }
    }
    $t = [regex]::Replace($t, '(?i)([A-Za-z]:\\Users\\)[^\\\s"''<>|]+', '${1}[user]')
    $t = [regex]::Replace($t, '(?i)\bUsers\\[^\\\s"''<>|]+', 'Users\[user]')
    $t = [regex]::Replace($t, '\b(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}\b', '[mac]')
    $t = [regex]::Replace($t, '\b(?:\d{1,3}\.){3}\d{1,3}\b', '[ip]')
    $t = [regex]::Replace($t, '(?<![\w:])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4})*::(?:[0-9A-Fa-f]{0,4}:?){0,7}(?![\w:])', '[ip]')
    return $t
}

function Add-ReportLine {
    param([string]$Line = '')
    [void]$script:Report.Add((Protect-ReportText $Line))
}

function Out-Line {
    param([Parameter(Position = 0)][string]$Text = '', [ConsoleColor]$Color = [ConsoleColor]::Gray)
    $safe = Protect-ReportText $Text
    Write-Host $safe -ForegroundColor $Color
    Add-ReportLine $safe
}

function Out-Bold {
    param([Parameter(Position = 0)][string]$Text = '', [ConsoleColor]$Color = [ConsoleColor]::White, [ConsoleColor]$Back = [ConsoleColor]::Red)
    $safe = Protect-ReportText $Text
    Write-Host $safe -ForegroundColor $Color -BackgroundColor $Back
    Add-ReportLine $safe
}

function Add-Finding {
    param(
        [ValidateSet('Bad', 'Warn', 'Info', 'Ok')][string]$Severity,
        [string]$Area,
        [string]$Title,
        [string]$Detail = ''
    )
    $script:Findings.Add([PSCustomObject]@{ Severity = $Severity; Area = $Area; Title = $Title; Detail = $Detail })
    $script:Stats[$Severity]++
}

function Out-Finding {
    param(
        [Parameter(Mandatory)][ValidateSet('Bad', 'Warn', 'Info', 'Ok')][string]$Severity,
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Title,
        [string]$Detail = ''
    )
    Add-Finding -Severity $Severity -Area $Area -Title $Title -Detail $Detail
    $tag = switch ($Severity) { 'Bad' { '[!!]' } 'Warn' { '[! ]' } 'Info' { '[ i]' } 'Ok' { '[ok]' } }
    $color = switch ($Severity) { 'Bad' { 'Red' } 'Warn' { 'Yellow' } 'Info' { 'DarkCyan' } 'Ok' { 'Green' } }
    if ($Severity -eq 'Bad') {
        Out-Bold ("  {0} {1}" -f $tag, $Title)
    } else {
        Out-Line ("  {0} {1}" -f $tag, $Title) -Color $color
    }
    if ($Detail) {
        foreach ($l in ($Detail -split "`r?`n")) {
            Out-Line ("       {0}" -f $l) -Color 'DarkGray'
        }
    }
}

function Out-Section {
    param([string]$Title)
    Out-Line ''
    Out-Line ('-' * 78) -Color 'DarkCyan'
    Out-Line ("  {0}" -f $Title.ToUpper()) -Color 'Cyan'
    Out-Line ('-' * 78) -Color 'DarkCyan'
}

function Test-ProgressVisible {
    try { return (-not [Console]::IsOutputRedirected) } catch { return $true }
}

function Write-DebugMark {
    param([string]$Text)
    if ($env:SAGESS_DEBUG) { Write-Host ("[debug {0}] {1}" -f (Get-Date).ToString('HH:mm:ss'), $Text) -ForegroundColor DarkGray }
}

function Write-ProgressLine {
    param([string]$Text)
    if ($env:SAGESS_DEBUG) { Write-Host ("[debug {0}] {1}" -f (Get-Date).ToString('HH:mm:ss'), $Text) -ForegroundColor DarkGray }
    if (-not (Test-ProgressVisible)) { return }
    $s = '  ' + $Text
    if ($s.Length -gt 106) { $s = $s.Substring(0, 106) }
    Write-Host ("`r" + $s.PadRight(110)) -NoNewline -ForegroundColor DarkGray
}

function Clear-ProgressLine {
    if (-not (Test-ProgressVisible)) { return }
    Write-Host ("`r" + (' ' * 110) + "`r") -NoNewline
}

# --------------------------------------------------------------- helpers ---
function Truncate-Text {
    param([string]$Text, [int]$Max = 70)
    if (-not $Text) { return '' }
    if ($Text.Length -le $Max) { return $Text }
    return $Text.Substring(0, $Max - 3) + '...'
}

function Format-Size {
    param([double]$Bytes = 0)
    if ($Bytes -ge 1MB) { return ('{0:0.0} MB' -f ($Bytes / 1MB)) }
    if ($Bytes -ge 1KB) { return ('{0:0.0} KB' -f ($Bytes / 1KB)) }
    return ('{0} B' -f [int64]$Bytes)
}

function Join-Cap {
    param([string[]]$Items, [int]$MaxChars = 90)
    if (-not $Items -or $Items.Count -eq 0) { return '' }
    $out = ''
    $used = 0
    foreach ($it in $Items) {
        if (-not $it) { continue }
        if ($out.Length -eq 0) { $cand = $it } else { $cand = $out + ', ' + $it }
        if ($cand.Length -gt $MaxChars) {
            if ($out.Length -eq 0) { return (Truncate-Text $it $MaxChars) }
            return $out + ', ...'
        }
        $out = $cand
        $used++
    }
    return $out
}

function Test-Admin {
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        return ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch { return $false }
}

# The tool is made to run from Command Prompt. This checks that the parent
# process is cmd.exe. If the check cannot run, it does not block.
function Test-StartedFromCmd {
    try {
        $me = Get-CimInstance Win32_Process -Filter "ProcessId = $PID" -ErrorAction Stop
        if (-not $me) { return $true }
        $parent = Get-CimInstance Win32_Process -Filter ("ProcessId = " + [int]$me.ParentProcessId) -ErrorAction Stop
        if (-not $parent -or -not $parent.Name) { return $true }
        return ($parent.Name.ToLowerInvariant() -eq 'cmd.exe')
    } catch { return $true }
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $p = Get-ItemProperty -Path $Path -Name $Name -ErrorAction Stop
        return $p.$Name
    } catch { return $null }
}

function Get-FileHashes {
    param([string]$Path)
    $res = [PSCustomObject]@{ Sha1 = $null; Sha512 = $null; Size = [int64]0 }
    try {
        $sha1 = [Security.Cryptography.SHA1]::Create()
        $sha512 = [Security.Cryptography.SHA512]::Create()
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $res.Size = $fs.Length
            $buf = New-Object byte[] 1048576
            while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
                [void]$sha1.TransformBlock($buf, 0, $n, $buf, 0)
                [void]$sha512.TransformBlock($buf, 0, $n, $buf, 0)
            }
            [void]$sha1.TransformFinalBlock($buf, 0, 0)
            [void]$sha512.TransformFinalBlock($buf, 0, 0)
            $res.Sha1 = ([BitConverter]::ToString($sha1.Hash) -replace '-', '').ToLowerInvariant()
            $res.Sha512 = ([BitConverter]::ToString($sha512.Hash) -replace '-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose(); $sha1.Dispose(); $sha512.Dispose()
        }
    } catch { }
    return $res
}

# -------------------------------------------------------- cheat data -----
# Distinctive cheat client names. They are matched as substrings in file names,
# folder names, logs, JAR content and Modrinth project names.
$script:CheatClients = @(
    'Wurst', 'WurstClient',
    'Meteor Client', 'MeteorClient',
    'Impact Client', 'ImpactClient',
    'Aristois', 'BleachHack', 'RusherHack',
    'Future Client', 'FutureClient',
    'LiquidBounce', 'Seppuku', 'SalHack',
    'Inertia Client', 'InertiaClient',
    'Novoline', 'Astolfo', 'Tenacity', 'Gamesense',
    'Vape Client', 'VapeClient', 'VapeV4', 'Vape Lite', 'VapeLite', 'vape.gg',
    'Entropy Client', 'EntropyClient', 'Opal Client', 'OpalClient',
    'RavenB', 'KAMI Blue', 'KamiBlue', 'SkillClient', 'Wolfram',
    'PandoraClient', 'Hellion', 'GambleClient', 'KryptonClient',
    'Chainlibs', 'dev.krypton', 'skid.krypton', 'org.chainlibs',
    'Virel', 'Dqrkis', 'Lvstrng', 'Catlean',
    'WalksyCrystalOptimizer', 'XenClient', 'FluxClient', 'PyroClient',
    'DoomsdayClient', 'PrestigeClient',
    'Prestige', 'Prestige Launcher', 'PrestigeLauncher', 'Prestige-Injector',
    'prestigeclient.vip', 'prestigeclient.injector',
    'NeuroClient', 'Rise Client', 'RiseClient',
    '198Macros', '198Macro', 'Macros198', '198m_patched',
    'ArgonClient', 'Argon Client', 'Argon', 'ArgonClientLauncher',
    'dev.argon', 'argon.client', 'argonclient',
    'Goldium', 'Goldium Client', 'GoldiumClient', 'GoldiumClientLauncher',
    'goldium.xyz', 'dev.goldium', 'goldium.client'
)

# Cheat module names. Short names (under 6 characters) are matched only as whole
# words so that random bytes in class files do not create false matches.
$script:CheatModules = @(
    'AimAssist', 'AimBot', 'AimLock', 'SilentAim', 'TriggerBot', 'AutoClicker',
    'AutoCrystal', 'AutoHitCrystal', 'CrystalAura', 'CrystalOptimizer',
    'AutoAnchor', 'AnchorAura', 'AnchorMacro', 'AnchorTweaks', 'DoubleAnchor',
    'SafeAnchor', 'AirAnchor', 'AnchorFill',
    'AutoTotem', 'InventoryTotem', 'HoverTotem', 'LegitTotem', 'OffhandTotem',
    'AutoArmor', 'AutoPot', 'AutoPotRefill', 'AutoDoubleHand',
    'AutoMace', 'MaceSwap', 'SpearSwap', 'ShieldDisabler', 'ShieldBreaker',
    'AxeSpam', 'WebMacro', 'AutoWeb', 'AntiWeb', 'SelfDestruct', 'AuthBypass',
    'KillAura', 'ClickAura', 'MultiAura', 'ForceField', 'LegitAura',
    'BedAura', 'AutoBed', 'BowAimbot', 'AutoBow', 'BowSpam',
    'AutoCrit', 'Criticals', 'AlwaysCrit', 'CritBypass',
    'ReachHack', 'ExtendReach', 'HitboxExpand', 'LagReach',
    'AntiKnockback', 'NoKnockback', 'VelocitySpoof', 'GrimVelocity',
    'GrimBypass', 'VulcanBypass', 'MatrixBypass',
    'AutoWeapon', 'AutoSword', 'AutoCity', 'Burrow', 'SelfTrap', 'HoleFiller',
    'AntiSurround', 'AntiBurrow', 'WTap', 'SprintReset', 'TargetStrafe',
    'AutoGap', 'AutoPearl', 'AutoEat', 'AutoMine', 'AutoHeal', 'AutoTPA',
    'AutoNethPot', 'AutoDtap', 'KeyPearl',
    'FastPlace', 'FastBreak', 'FastXP', 'InstantBreak', 'Nuker', 'GhostHand',
    'NoSwing', 'PlaceAssist', 'AirPlace', 'AutoPlace', 'InstantPlace',
    'PlayerESP', 'ChestESP', 'StorageESP', 'OreESP', 'BlockESP', 'Tracers',
    'NameTagsHack', 'XRayHack', 'XRay', 'OreFinder', 'CaveFinder', 'NewChunks',
    'ChunkBorders', 'TunnelFinder', 'BaseFinder', 'TargetHUD',
    'DoubleClicker', 'JitterClick', 'ButterflyClick', 'CPSBoost',
    'ChestStealer', 'InvManager', 'AutoSprint', 'AntiAFK', 'AutoRespawn',
    'PopSwitch', 'FakeLag', 'PingSpoof', 'FakePing', 'FakeLatency',
    'SpoofRotation', 'PositionSpoof', 'GameSpeed', 'SpeedTimer',
    'FakeInv', 'FakePunch', 'Scaffold', 'Backtrack',
    'FlyHack', 'PacketFly', 'BoatFly', 'AirJump', 'NoFall',
    'JumpReset', 'AutoJumpReset', 'WindChargeMacro', 'AutoWindCharge',
    'ChestAura', 'AutoChest', 'CrystalMacro', 'MaceAura', 'SpearAura',
    'ShieldSwap', 'AutoShield', 'TotemPop', 'InvWalk', 'InventoryWalk',
    'AutoLogin', 'FastMine', 'BridgeAssist', 'AutoBridge', 'ChatSpammer',
    'AutoReconnect', 'AutoDodge'
)

# Flagged cheat-module words looked for inside jar files: class names, file names and
# text strings. A cheat module does not need a known module name: a class like
# AnchorManager, a string "Crystal Aura" or a config key anchor_macro is enough.
# Vanilla names that use the same words (respawn_anchor, end_crystal, amethyst) are ignored.
$script:FlagWords = @(
    'anchor', 'anchors', 'crystal', 'crystals', 'macro', 'macros', 'aura', 'aimbot',
    'aim assist', 'aimassist', 'triggerbot', 'trigger bot', 'autoclicker', 'auto clicker',
    'killaura', 'kill aura', 'airplace', 'air place', 'automace', 'auto mace',
    'shieldbreaker', 'shield breaker',
    'autototem', 'inventorytotem', 'autotrap', 'selftrap', 'holefiller', 'scaffold',
    'nuker', 'xray', 'x-ray', 'tracers', 'burrow', 'aimlock', 'silentaim',
    'fastplace', 'fastbreak', 'fastmine', 'cheststealer', 'invmanager',
    'chestesp', 'playerexplorer', 'esp'
)
$script:FlagWordSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($fw in $script:FlagWords) { [void]$script:FlagWordSet.Add($fw) }

# Allowed mods: staff allow these. A mod is allowed when its file name, mod id or
# Modrinth project title contains one of these words (lower case). Allowed mods are
# listed apart and never counted as cheat mods, even when they contain cheat words
# (e.g. sage-macros with AnchorMacro / AutoCrystal, or a crystal / anchor optimizer).
$script:AllowedModWords = @('sage-macros', 'sage macros', 'sagemacros', 'totemcounter', 'totem counter', 'crystaloptimizer', 'crystal optimizer', 'optimizer', 'optimiser')
# Cheat keywords that belong to allowed mods. They are dropped from every hit list
# (jar scan, logs, crash reports, history), so crystal optimizers never flag.
$script:AllowedHits = @('CrystalOptimizer', 'WalksyCrystalOptimizer')
$script:AllowedHitSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($ah in $script:AllowedHits) { [void]$script:AllowedHitSet.Add($ah) }

# Exact folder names inside a .minecraft folder (lower case).
$script:CheatClientFolders = @(
    'wurst', 'meteor-client', 'meteor', 'impact', 'aristois', 'bleachhack',
    'future', 'rusherhack', 'lambda', 'kami', 'pyro', 'seppuku', 'inertia',
    'konas', 'sugoi', 'huzuni', 'flux', 'sigma', 'astolfo', 'novoline',
    'tenacity', 'gamesense', 'vape', 'entropy', 'raven', 'skillclient',
    'wolfram', 'xen', 'pandora', 'hellion', 'gambleclient', 'chainlibs',
    'prestige', 'prestige-client', 'prestigelauncher', 'vip.prestigeclient.injector',
    'neuroclient', 'riseclient', 'doomsdayclient', 'virel', 'dqrkis', 'walksy',
    'argon', 'argonclient', 'argon-client', 'argon launcher',
    'goldium', 'goldiumclient', 'goldium-client'
)
$script:BotFolders = @('baritone')

# Known cheat-related obfuscators (token lists, lower case).
$script:Obfuscators = [ordered]@{
    'Skidfuscator'   = @('skidfuscator')
    'Paramorphism'   = @('paramorphism')
    'Radon'          = @('itzsomebody/radon', 'radon obfuscator')
    'Caesium'        = @('sim0n/caesium', 'caesium obfuscator')
    'Bozar'          = @('vimasig/bozar', 'bozar obfuscator', 'com/bozar')
    'Branchlock'     = @('branchlock')
    'Binscure'       = @('binscure')
    'SuperBlaubeere' = @('superblaubeere')
    'QProtect'       = @('qprotect')
    'Zelix'          = @('zelixklassmaster', 'zkmflow', 'com/zelix')
    'Stringer'       = @('stringerjavaobfuscator', 'com/licel/stringer')
    'JNIC'           = @('jnic.obf', 'jnic-obfuscator')
    'Scuti'          = @('scutiobf', 'scuti.obf')
    'Smoke'          = @('smokeobf', 'smoke.obf')
    'Allatori'       = @('allatori')
}

# Mod ids that real, well-known mods use. Claiming one of these while carrying
# dangerous code is a strong sign of a fake mod.
$script:LegitModIds = @(
    'vmp', 'vmp-fabric', 'lithium', 'sodium', 'iris', 'fabric-api', 'modmenu',
    'ferrite-core', 'lazydfu', 'starlight', 'entityculling', 'memoryleakfix',
    'krypton', 'c2me-fabric', 'smoothboot', 'smoothboot-fabric',
    'immediatelyfast', 'noisium', 'threadtweak', 'indium', 'sodium-extra',
    'jei', 'rei', 'emi', 'appleskin', 'jade', 'wthit', 'cloth-config',
    'cloth-config2', 'architectury', 'creativecore', 'mouse-tweaks',
    'betterf3', 'dynamic-fps', 'ferritecore'
)

$script:SourceSites = @{
    'mediafire.com' = 'MediaFire'; 'discord.com' = 'Discord'; 'discordapp.com' = 'Discord'
    'discordapp.net' = 'Discord'; 'discord.gg' = 'Discord'; 'dropbox.com' = 'Dropbox'
    'dropboxusercontent.com' = 'Dropbox'; 'drive.google.com' = 'Google Drive'
    'drive.usercontent.google.com' = 'Google Drive'; 'docs.google.com' = 'Google Drive'
    'mega.nz' = 'MEGA'; 'mega.co.nz' = 'MEGA'; 'mega.io' = 'MEGA'
    'github.com' = 'GitHub'; 'githubusercontent.com' = 'GitHub'; 'gitlab.com' = 'GitLab'
    'modrinth.com' = 'Modrinth'; 'curseforge.com' = 'CurseForge'; 'forgecdn.net' = 'CurseForge'
    'planetminecraft.com' = 'Planet Minecraft'; 'sourceforge.net' = 'SourceForge'
    'gofile.io' = 'GoFile'; 'pixeldrain.com' = 'Pixeldrain'; 'catbox.moe' = 'Catbox'
    'workupload.com' = 'Workupload'; 'sendspace.com' = 'Sendspace'
    'transfer.sh' = 'transfer.sh'; 'file.io' = 'file.io'; '1drv.ms' = 'OneDrive'
    'onedrive.live.com' = 'OneDrive'; 'sharepoint.com' = 'OneDrive'
    'telegram.org' = 'Telegram'; 'telegram.me' = 'Telegram'; 't.me' = 'Telegram'
    'youtube.com' = 'YouTube'; 'youtu.be' = 'YouTube'; 'reddit.com' = 'Reddit'
    'archive.org' = 'Internet Archive'; 'prestigeclient.vip' = 'Prestige Client'
    'riseclient.com' = 'Rise Client'; 'doomsdayclient.com' = 'Doomsday Client'; 'meteorclient.com' = 'Meteor Client'
    'goldium.xyz' = 'Goldium Client'
}

$script:AllKeys = @($script:CheatClients + $script:CheatModules | Select-Object -Unique)
$script:ClientSet = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($c in $script:CheatClients) { [void]$script:ClientSet.Add($c) }
$script:CanonAll = @{}
foreach ($k in $script:AllKeys) {
    $lk = $k.ToLowerInvariant()
    if (-not $script:CanonAll.ContainsKey($lk)) { $script:CanonAll[$lk] = $k }
}

$script:Matcher = $null
$script:KeyCanon = @()

function Initialize-Matcher {
    if ($script:Matcher) { return }
    $src = @'
using System;
using System.Collections.Generic;

public class SageMatcher {
    private class Node {
        public Dictionary<char, int> Next = new Dictionary<char, int>();
        public int Fail = 0;
        public int OutLink = 0;
        public int PatternId = -1;
        public bool Boundary = false;
    }
    private List<Node> nodes = new List<Node>();
    private string[] patterns;
    private bool ready = false;

    public SageMatcher(string[] longKeys, string[] shortKeys) {
        nodes.Add(new Node());
        int n = longKeys.Length + shortKeys.Length;
        patterns = new string[n];
        int id = 0;
        for (int i = 0; i < longKeys.Length; i++) { AddPattern(longKeys[i], false, id++); }
        for (int i = 0; i < shortKeys.Length; i++) { AddPattern(shortKeys[i], true, id++); }
        Build();
        ready = true;
    }

    private void AddPattern(string p, bool needBoundary, int id) {
        if (string.IsNullOrEmpty(p)) { return; }
        p = p.ToLowerInvariant();
        patterns[id] = p;
        int cur = 0;
        foreach (char ch in p) {
            int nxt;
            if (!nodes[cur].Next.TryGetValue(ch, out nxt)) {
                nxt = nodes.Count;
                nodes.Add(new Node());
                nodes[cur].Next[ch] = nxt;
            }
            cur = nxt;
        }
        nodes[cur].PatternId = id;
        nodes[cur].Boundary = needBoundary;
    }

    private void Build() {
        Queue<int> q = new Queue<int>();
        foreach (var kv in nodes[0].Next) {
            nodes[kv.Value].Fail = 0;
            nodes[kv.Value].OutLink = 0;
            q.Enqueue(kv.Value);
        }
        while (q.Count > 0) {
            int v = q.Dequeue();
            foreach (var kv in nodes[v].Next) {
                char ch = kv.Key;
                int u = kv.Value;
                int f = nodes[v].Fail;
                while (f != 0 && !nodes[f].Next.ContainsKey(ch)) { f = nodes[f].Fail; }
                if (nodes[f].Next.ContainsKey(ch)) { nodes[u].Fail = nodes[f].Next[ch]; } else { nodes[u].Fail = 0; }
                int fn = nodes[u].Fail;
                nodes[u].OutLink = nodes[fn].PatternId >= 0 ? fn : nodes[fn].OutLink;
                q.Enqueue(u);
            }
        }
    }

    private static bool IsWordChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
    }

    private void Run(string text, bool longOnly, HashSet<int> matched) {
        if (string.IsNullOrEmpty(text)) { return; }
        int state = 0;
        int len = text.Length;
        for (int i = 0; i < len; i++) {
            char c = char.ToLowerInvariant(text[i]);
            while (state != 0 && !nodes[state].Next.ContainsKey(c)) { state = nodes[state].Fail; }
            int nxt;
            if (nodes[state].Next.TryGetValue(c, out nxt)) { state = nxt; } else { state = 0; }
            if (state == 0) { continue; }
            int outNode = state;
            while (outNode != 0) {
                int pid = nodes[outNode].PatternId;
                if (pid >= 0) {
                    if (!(longOnly && nodes[outNode].Boundary)) {
                        int start = i - patterns[pid].Length + 1;
                        bool ok = true;
                        if (nodes[outNode].Boundary) {
                            if (start > 0 && IsWordChar(text[start - 1])) { ok = false; }
                            if (ok && i + 1 < len && IsWordChar(text[i + 1])) { ok = false; }
                        }
                        if (ok) { matched.Add(pid); }
                    }
                }
                outNode = nodes[outNode].OutLink;
            }
        }
    }

    public int[] Scan(string text, string squashed) {
        if (!ready) { return new int[0]; }
        HashSet<int> matched = new HashSet<int>();
        Run(text, false, matched);
        if (!string.IsNullOrEmpty(squashed)) { Run(squashed, true, matched); }
        int[] r = new int[matched.Count];
        matched.CopyTo(r);
        return r;
    }
}
'@
    if (-not ('SageMatcher' -as [type])) {
        Add-Type -TypeDefinition $src -Language CSharp
    }
    $longKeys = @($script:AllKeys | Where-Object { $_.Length -ge 6 })
    $shortKeys = @($script:AllKeys | Where-Object { $_.Length -lt 6 })
    $canon = [System.Collections.Generic.List[string]]::new()
    foreach ($k in $longKeys) { $canon.Add((Resolve-Canon $k.ToLowerInvariant())) }
    foreach ($k in $shortKeys) { $canon.Add((Resolve-Canon $k.ToLowerInvariant())) }
    $script:KeyCanon = $canon.ToArray()
    $longLower = [string[]]@($longKeys | ForEach-Object { $_.ToLowerInvariant() })
    $shortLower = [string[]]@($shortKeys | ForEach-Object { $_.ToLowerInvariant() })
    $script:Matcher = [SageMatcher]::new($longLower, $shortLower)
}

function Resolve-Canon {
    param([string]$Word)
    $k = $Word.ToLowerInvariant()
    if ($script:CanonAll.ContainsKey($k)) { return $script:CanonAll[$k] }
    return $Word
}

# Returns every unique cheat client / cheat module keyword found in a text.
# Long keys match as substrings, also after removing spaces, '_', '-', '.'.
# Short keys match only as whole words.
function Get-AllHits {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    Initialize-Matcher
    $sq = [regex]::Replace($Text, '[\s_\-\.]', '')
    if ($sq.Length -eq $Text.Length) { $sq = $null }
    $ids = $script:Matcher.Scan($Text, $sq)
    if ($null -eq $ids -or $ids.Length -eq 0) { return @() }
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($id in $ids) {
        $canon = [string]$script:KeyCanon[$id]
        if (-not $script:AllowedHitSet.Contains($canon)) { [void]$set.Add($canon) }
    }
    return @($set)
}

function Test-NameHits {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    return (@(Get-AllHits $Text).Count -gt 0)
}

# True when a text (file name, mod id, project title, log line) mentions an allowed mod.
function Test-AllowedMod {
    param([string[]]$Texts)
    foreach ($t in @($Texts)) {
        if (-not $t) { continue }
        $lc = ([string]$t).ToLowerInvariant()
        foreach ($w in $script:AllowedModWords) { if ($lc.Contains($w)) { return $true } }
    }
    return $false
}

# Like Get-AllHits, but no separator removal: a key must appear exactly as written.
# Used where word joins would make false matches (e.g. 'NonCritical_setup' != 'Criticals').
function Get-StrictHits {
    param([string]$Text)
    $res = [System.Collections.Generic.List[string]]::new()
    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $lc = $Text.ToLowerInvariant()
    foreach ($k in $script:AllKeys) {
        if ($k.Length -lt 4) { continue }
        if ($script:AllowedHitSet.Contains($k)) { continue }
        if ($lc.Contains($k.ToLowerInvariant())) { $res.Add($k) }
    }
    return @($res)
}

# NFKC turns fullwidth letters (Auto) into normal ASCII. Zero-width characters go away.
function ConvertTo-ScanText {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    if ([regex]::IsMatch($Text, '[^\x00-\x7E]')) {
        try { $Text = $Text.Normalize([Text.NormalizationForm]::FormKC) } catch { }
        $Text = [regex]::Replace($Text, '[\u200B-\u200D\u2060\uFEFF\u00AD]', '')
    }
    return $Text
}

# Finds flagged cheat-module words in class names and in the text of a jar.
# Class names are split into words (AnchorMacro -> anchor, macro). Names inside
# bundled libraries (shadowed jars, Kotlin / YAML / Velocity runtimes) and non-class
# files (textures, shaders) are skipped. In text, a word must stand alone; vanilla
# identifiers with the same word (respawn_anchor, end_crystal) are removed first.
function Get-FlagWordHits {
    param([string[]]$Names, [string]$Text)
    $words = [System.Collections.Generic.List[string]]::new()
    $nameWords = [System.Collections.Generic.List[string]]::new()
    $samples = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $seenName = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($n in @($Names)) {
        if (-not $n -or $n -notmatch '(?i)\.class$') { continue }
        $pn = ([string]$n).Replace('\', '/').TrimStart('/').ToLowerInvariant()
        if ($pn -match '(^|/)shadowed/|^(kotlin|scala|org/jetbrains|org/yaml|com/velocitypowered|org/apache|com/google|io/netty|org/lwjgl|org/slf4j)/') { continue }
        $base = [IO.Path]::GetFileNameWithoutExtension([string]$n)
        $base = [regex]::Replace($base, '(?i)(respawnanchor|endcrystal|amethyst)\w*', ' ')
        foreach ($m in [regex]::Matches($base, '[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z][a-z0-9]*')) {
            $w = $m.Value.ToLowerInvariant()
            if (-not $script:FlagWordSet.Contains($w)) { continue }
            if ($seenName.Add($w)) { $nameWords.Add($w) }
            if ($seen.Add($w)) {
                $words.Add($w)
                if ($samples.Count -lt 8) { $samples.Add(("{0}: class {1}" -f $w, $n)) }
            }
        }
    }
    if ($Text) {
        $tl = $Text.ToLowerInvariant()
        $tl = [regex]::Replace($tl, '(?i)(respawn[\s_\-]?anchor\w*|end[\s_\-]?crystal\w*|amethyst\w*)', ' ')
        $tl = [regex]::Replace($tl, '[\s_\-./]+', ' ')
        $alts = @($script:FlagWords | Sort-Object { $_.Length } -Descending | ForEach-Object { [regex]::Escape($_) })
        $rx = [regex]::new('(?<![a-z0-9])(' + ($alts -join '|') + ')(?![a-z0-9])')
        foreach ($m in $rx.Matches($tl)) {
            $w = $m.Groups[1].Value
            $isNew = $seen.Add($w)
            if ($isNew) { $words.Add($w) }
            if ($isNew -and $samples.Count -lt 8) {
                $start = [Math]::Max(0, $m.Index - 18)
                $len = [Math]::Min(46, $tl.Length - $start)
                $snip = [regex]::Replace($tl.Substring($start, $len), '[^\x20-\x7E]+', ' ').Trim()
                if ($snip) { $samples.Add(("{0}: text near '{1}'" -f $w, $snip)) } else { $samples.Add(("{0}: text" -f $w)) }
            }
        }
    }
    return [PSCustomObject]@{ Words = @($words); NameWords = @($nameWords); Samples = @($samples) }
}

function Get-DownloadSource {
    param([string]$Path)
    try {
        $z = Get-Content -LiteralPath $Path -Stream Zone.Identifier -Raw -ErrorAction Stop
        if (-not $z) { return $null }
        $hostName = $null
        if ($z -match '(?m)^HostUrl=(.+)$') {
            try { $hostName = ([Uri]$matches[1].Trim()).Host } catch { }
        }
        if (-not $hostName -and $z -match '(?m)^ReferrerUrl=(.+)$') {
            try { $hostName = ([Uri]$matches[1].Trim()).Host } catch { }
        }
        if (-not $hostName) { return 'Internet (URL not saved)' }
        $hostName = $hostName -replace '^www\.', ''
        foreach ($k in $script:SourceSites.Keys) {
            if ($hostName -eq $k -or $hostName.EndsWith('.' + $k)) { return $script:SourceSites[$k] }
        }
        return $hostName
    } catch { return $null }
}

function Get-ZipEntryText {
    param($Archive, [string]$Name, [int]$MaxBytes = 262144)
    try {
        $e = $Archive.GetEntry($Name)
        if (-not $e) { return $null }
        if ($e.Length -gt $MaxBytes) { return $null }
        $s = $e.Open()
        $ms = New-Object IO.MemoryStream
        try {
            $s.CopyTo($ms)
            return [Text.Encoding]::UTF8.GetString($ms.ToArray())
        } finally { $s.Dispose(); $ms.Dispose() }
    } catch { return $null }
}

# -------------------------------------------------------- system checks ---
function Invoke-SystemInfo {
    Out-Section 'System information'
    try {
        $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
        $boot = $os.LastBootUpTime
        $up = (Get-Date) - $boot
        Out-Line '  Computer : [hidden]   User: [hidden]' -Color 'White'
        Out-Line ("  Windows  : {0} (build {1})" -f $os.Caption, $os.BuildNumber) -Color 'White'
        Out-Line ("  Booted   : {0}  (uptime {1}d {2:D2}:{3:D2}:{4:D2})" -f $boot.ToString('yyyy-MM-dd HH:mm:ss'), $up.Days, $up.Hours, $up.Minutes, $up.Seconds) -Color 'White'
        if ($up.TotalMinutes -lt 10) {
            Out-Finding Warn 'System' ("Computer restarted {0} minute(s) ago" -f [int]$up.TotalMinutes) 'A restart right before a screen share removes RAM evidence. Ask why it was restarted.'
        }
    } catch { Out-Finding Info 'System' 'Could not read boot time' $_.Exception.Message }

    try {
        $now = Get-Date
        Out-Line ("  Local    : {0}  ({1})" -f $now.ToString('yyyy-MM-dd HH:mm:ss'), [TimeZoneInfo]::Local.Id) -Color 'White'
        $skew = $null
        foreach ($u in @('https://api.modrinth.com/', 'https://www.microsoft.com/')) {
            try {
                $req = [Net.HttpWebRequest]::Create($u)
                $req.Method = 'HEAD'
                $req.Timeout = 5000
                $req.UserAgent = 'Mozilla/5.0'
                $resp = $req.GetResponse()
                $d = $resp.Headers['Date']
                $resp.Close()
                if ($d) {
                    $skew = [Math]::Abs(((Get-Date).ToUniversalTime() - [DateTime]::Parse($d).ToUniversalTime()).TotalSeconds)
                    break
                }
            } catch { }
        }
        if ($null -ne $skew) {
            if ($skew -gt 120) {
                Out-Finding Warn 'System' ("System clock is off by {0:N0} seconds from internet time" -f $skew) 'A wrong clock makes event log times hard to trust.'
            } else {
                Out-Line ("  Clock    : OK ({0:N0}s from internet time)" -f $skew) -Color 'DarkGray'
                Add-Finding Ok 'System' 'System clock matches internet time'
            }
        } else {
            Out-Line '  Clock    : could not compare with internet time' -Color 'DarkGray'
        }
    } catch { }

    try {
        $drives = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -ne 5 })
        foreach ($d in $drives) {
            $free = if ($d.FreeSpace) { Format-Size ([double]$d.FreeSpace) } else { '?' }
            $size = if ($d.Size) { Format-Size ([double]$d.Size) } else { '?' }
            Out-Line ("  Drive {0}  {1}  {2} free of {3}" -f $d.DeviceID, $d.FileSystem, $free, $size) -Color 'DarkGray'
        }
    } catch { }
}

function Invoke-ServiceChecks {
    Out-Section 'Services'
    $checks = @(
        @{ Name = 'EventLog';  Label = 'Windows Event Log' },
        @{ Name = 'Schedule';  Label = 'Task Scheduler' },
        @{ Name = 'SysMain';   Label = 'SysMain (prefetch)' },
        @{ Name = 'WSearch';   Label = 'Windows Search' },
        @{ Name = 'Bam';       Label = 'Background Activity Moderator' },
        @{ Name = 'DPS';       Label = 'Diagnostic Policy Service' },
        @{ Name = 'Appinfo';   Label = 'Application Information (UAC)' },
        @{ Name = 'WinDefend'; Label = 'Windows Defender' },
        @{ Name = 'MpsSvc';    Label = 'Windows Firewall' },
        @{ Name = 'wscsvc';    Label = 'Security Center' },
        @{ Name = 'PcaSvc';    Label = 'Program Compatibility Assistant' }
    )
    foreach ($s in $checks) {
        $svc = Get-Service -Name $s.Name -ErrorAction SilentlyContinue
        if (-not $svc) {
            Out-Line ("  [ -] {0,-36} not found" -f $s.Label) -Color 'DarkGray'
            continue
        }
        if ($svc.Status -eq 'Running') {
            Out-Line ("  [ok] {0,-36} Running" -f $s.Label) -Color 'Green'
        } elseif ($s.Name -in @('WinDefend', 'wscsvc', 'MpsSvc')) {
            Out-Finding Warn 'Services' ("{0} is {1}" -f $s.Label, $svc.Status) 'Security services that are off can let cheats stay on disk. Check StartType.'
        } else {
            Out-Finding Warn 'Services' ("{0} is {1}" -f $s.Label, $svc.Status) 'Stopped evidence services can hide activity. Review StartType.'
        }
    }
    try {
        foreach ($n in @('EventLog', 'Schedule', 'SysMain', 'WSearch')) {
            $w = Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction SilentlyContinue
            if ($w -and $w.StartMode -ne 'Auto') {
                Out-Finding Warn 'Services' ("Service {0} start mode is {1} (default: Auto)" -f $n, $w.StartMode) 'A changed start mode can be tampering.'
            }
        }
    } catch { }
}

function Invoke-RegistryChecks {
    Out-Section 'Registry and Defender settings'
    $v = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters' 'EnablePrefetcher'
    if ($null -eq $v) { Out-Line '  [ i] Prefetch setting: default' -Color 'DarkGray' }
    elseif ([int]$v -eq 0) { Out-Finding Warn 'Registry' 'Prefetch is disabled (EnablePrefetcher = 0)' 'Prefetch keeps evidence of programs that ran. Turning it off hides that.' }
    else { Out-Line ("  [ok] Prefetch: enabled (EnablePrefetcher = {0})" -f $v) -Color 'Green' }

    $v = Get-RegValue 'HKCU:\Software\Policies\Microsoft\Windows\System' 'DisableCMD'
    if ($v -and [int]$v -eq 1) { Out-Finding Warn 'Registry' 'Command Prompt is blocked by policy (DisableCMD = 1)' 'This hides command prompt history from a screen share.' }
    else { Out-Line '  [ok] Command Prompt: available' -Color 'Green' }

    $v = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\System' 'EnableActivityFeed'
    if ($null -ne $v -and [int]$v -eq 0) { Out-Line '  [ i] Timeline (Activity Feed) is disabled' -Color 'DarkGray' }
    else { Out-Line '  [ok] Timeline (Activity Feed): on' -Color 'Green' }

    $v = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' 'EnableScriptBlockLogging'
    if ($null -ne $v -and [int]$v -eq 1) { Out-Line '  [ok] PowerShell ScriptBlock logging: on' -Color 'Green' }
    else { Out-Line '  [ i] PowerShell ScriptBlock logging: off (normal default)' -Color 'DarkGray' }

    $v = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender' 'DisableAntiSpyware'
    if ($v -and [int]$v -eq 1) { Out-Finding Warn 'Registry' 'Defender is disabled by policy (DisableAntiSpyware = 1)' 'Cheats are often kept on disk by disabling Defender first.' }
    $v = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection' 'DisableRealtimeMonitoring'
    if ($v -and [int]$v -eq 1) { Out-Finding Warn 'Registry' 'Defender real-time protection is disabled in the registry' '' }

    try {
        $mp = Get-MpComputerStatus -ErrorAction Stop
        if ($mp.RealTimeProtectionEnabled) { Out-Line '  [ok] Defender real-time protection: on' -Color 'Green' }
        else { Out-Finding Warn 'Defender' 'Defender real-time protection is OFF' 'Cheats are often kept on disk by disabling Defender first.' }
        if (-not $mp.AntivirusEnabled) { Out-Finding Warn 'Defender' 'Defender antivirus is disabled' '' }
        if ($null -ne $mp.IsTamperProtected -and $mp.IsTamperProtected -eq $false) { Out-Line '  [ i] Defender tamper protection: off' -Color 'DarkGray' }
    } catch { Out-Line '  [ i] Could not read Defender status (service off or another antivirus)' -Color 'DarkGray' }

    $shell = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Shell'
    if ($shell -and $shell -notmatch '(?i)^\s*explorer\.exe\s*$') { Out-Finding Warn 'Registry' ("Winlogon Shell was changed: {0}" -f $shell) 'Default is explorer.exe.' }
    $ui = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' 'Userinit'
    if ($ui -and $ui -notmatch '(?i)userinit\.exe') { Out-Finding Warn 'Registry' ("Winlogon Userinit was changed: {0}" -f $ui) 'Default is C:\Windows\system32\userinit.exe.' }
    $appInit = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' 'AppInit_DLLs'
    if ($appInit) { Out-Finding Warn 'Registry' 'AppInit_DLLs is not empty' $appInit }
}

function Invoke-InstalledAppsCheck {
    Out-Section 'Installed programs'
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $items = @()
    foreach ($k in $keys) {
        try { $items += @(Get-ItemProperty -Path $k -ErrorAction SilentlyContinue) } catch { }
    }
    $items = @($items | Where-Object { $_.DisplayName })
    $hits = 0
    foreach ($it in $items) {
        $vals = @()
        foreach ($p in @('DisplayName', 'Publisher', 'InstallLocation', 'DisplayVersion')) {
            $v = $it.$p
            if ($v) { $vals += [string]$v }
        }
        $blob = ($vals -join ' | ')
        if (Test-NameHits $blob) {
            $hits++
            if ($hits -le 11) {
                Out-Finding Bad 'Programs' ("Installed program matches a cheat name: {0}" -f [string]$it.DisplayName) ("Details: " + (Truncate-Text $blob 130) + "`n" + [string]$it.InstallLocation)
            }
        }
    }
    if ($hits -eq 0) { Out-Line ("  [ok] {0} installed program(s): none match a cheat name" -f $items.Count) -Color 'Green' }
}

function Invoke-StartupChecks {
    Out-Section 'Startup items and scheduled tasks'
    $susp = '(?i)\\temp\\|\\downloads\\|powershell|pwsh|wscript|cscript|mshta|cmd\.exe\s*/c|regsvr32|\.vbs\b|\.hta\b|\.scr\b'
    $keys = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
    )
    foreach ($k in $keys) {
        if (-not (Test-Path $k)) { continue }
        $props = Get-ItemProperty -Path $k -ErrorAction SilentlyContinue
        if (-not $props) { continue }
        foreach ($p in $props.PSObject.Properties) {
            if ($p.Name -like 'PS*') { continue }
            $data = [string]$p.Value
            if ($data -match $susp -or (Test-NameHits $data)) {
                Out-Finding Warn 'Startup' ("Startup entry '{0}' runs from an unusual place" -f $p.Name) ("$k = $data")
            } else {
                Out-Line ("  [ i] Startup: {0} = {1}" -f $p.Name, (Truncate-Text $data 70)) -Color 'DarkGray'
            }
        }
    }
    $folders = @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    )
    foreach ($f in $folders) {
        if (-not (Test-Path -LiteralPath $f)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $f -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            if ($file.Extension.ToLowerInvariant() -in @('.vbs', '.bat', '.cmd', '.ps1', '.hta', '.scr', '.exe') -or (Test-NameHits $file.Name)) {
                Out-Finding Warn 'Startup' ("Startup folder item: {0}" -f $file.Name) $file.FullName
            } else {
                Out-Line ("  [ i] Startup folder: {0}" -f $file.Name) -Color 'DarkGray'
            }
        }
    }
    try {
        $tasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.TaskPath -notlike '\Microsoft\*' -and $_.State -ne 'Disabled' })
        $shown = 0
        foreach ($t in $tasks) {
            $acts = @()
            foreach ($a in @($t.Actions)) { $acts += (([string]$a.Execute) + ' ' + ([string]$a.Arguments)).Trim() }
            $actText = ($acts -join ' ; ')
            if (-not $actText) { continue }
            if ($actText -match $susp -or (Test-NameHits $actText)) {
                Out-Finding Warn 'Scheduled tasks' ("Suspicious scheduled task: {0}" -f $t.TaskName) $actText
            } elseif ($shown -lt 10) {
                Out-Line ("  [ i] Task: {0} -> {1}" -f $t.TaskName, (Truncate-Text $actText 60)) -Color 'DarkGray'
                $shown++
            }
        }
    } catch { Out-Line '  [ i] Scheduled task list not available' -Color 'DarkGray' }
}

# --------------------------------------------------- events / prefetch ----
function Get-Events {
    param([string]$LogName, [int[]]$Ids, [int]$Max = 5)
    try { return @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids } -MaxEvents $Max -ErrorAction Stop) } catch { return @() }
}

function Get-LatestEventTime {
    param([string]$LogName, [int[]]$Ids)
    try {
        $e = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids } -MaxEvents 1 -ErrorAction Stop)
        if ($e.Count -gt 0) { return @{ Time = $e[0].TimeCreated; Error = $null } }
        return @{ Time = $null; Error = $null }
    } catch {
        $msg = $_.Exception.Message
        if ($msg -match '(?i)no events|not found|does not exist|no occurrences') { return @{ Time = $null; Error = $null } }
        return @{ Time = $null; Error = $msg }
    }
}

function Invoke-EventChecks {
    Out-Section 'Event log integrity'
    $checks = @(
        @{ Log = 'System';      Id = 104;  Sev = 'Bad';  Title = 'System event log was cleared';      Note = 'Event ID 104. Ask when and why the logs were cleared.' },
        @{ Log = 'Security';    Id = 1102; Sev = 'Bad';  Title = 'Security audit log was cleared';    Note = 'Event ID 1102. Needs admin rights to read.' },
        @{ Log = 'Application'; Id = 104;  Sev = 'Bad';  Title = 'Application event log was cleared'; Note = 'Event ID 104.' },
        @{ Log = 'Application'; Id = 3079; Sev = 'Warn'; Title = 'USN journal was deleted';           Note = 'Event ID 3079. Deleting the USN journal is a common way to hide deleted files.' },
        @{ Log = 'Security';    Id = 4616; Sev = 'Warn'; Title = 'System time was changed';           Note = 'Event ID 4616. Needs admin rights and an audit policy.' }
    )
    foreach ($c in $checks) {
        $r = Get-LatestEventTime -LogName $c.Log -Ids @($c.Id)
        if ($r.Time) {
            Out-Finding $c.Sev 'Event log' ("{0} - {1}" -f $c.Title, $r.Time.ToString('yyyy-MM-dd HH:mm:ss')) $c.Note
        } elseif ($r.Error) {
            Out-Line ("  [ i] {0}: could not read ({1})" -f $c.Title, (Truncate-Text $r.Error 60)) -Color 'DarkGray'
        } else {
            Out-Line ("  [ok] No record: {0}" -f $c.Title) -Color 'DarkGray'
        }
    }

    $info = @(
        @{ Log = 'System'; Id = 1074; Text = 'Last planned shutdown or restart' },
        @{ Log = 'System'; Id = 6008; Text = 'Last unexpected shutdown' },
        @{ Log = 'System'; Id = 6005; Text = 'Event log service started' }
    )
    foreach ($c in $info) {
        $r = Get-LatestEventTime -LogName $c.Log -Ids @($c.Id)
        if ($r.Time) { Out-Line ("  [ i] {0}: {1}" -f $c.Text, $r.Time.ToString('yyyy-MM-dd HH:mm:ss')) -Color 'DarkGray' }
    }
    $r = Get-LatestEventTime -LogName 'Microsoft-Windows-Kernel-PnP/Configuration' -Ids @(400)
    if ($r.Time) { Out-Line ("  [ i] Last device configuration change: {0}" -f $r.Time.ToString('yyyy-MM-dd HH:mm:ss')) -Color 'DarkGray' }
    $r = Get-LatestEventTime -LogName 'System' -Ids @(225)
    if ($r.Time) { Out-Line ("  [ i] Last device removal event: {0}" -f $r.Time.ToString('yyyy-MM-dd HH:mm:ss')) -Color 'DarkGray' }

    $def = @(Get-Events -LogName 'Microsoft-Windows-Windows Defender/Operational' -Ids @(1116) -Max 40)
    $defSeen = @{}
    $defShown = 0
    foreach ($e in $def) {
        $name = ''; $path = ''
        try {
            if ($e.Message -match '(?im)^\s*Name:\s*(.+?)\s*$') { $name = $matches[1] }
            if ($e.Message -match '(?im)^\s*Path:\s*(.+?)\s*$') { $path = $matches[1] }
        } catch { }
        $key = ($name + '|' + $path).ToLowerInvariant()
        if ($defSeen.ContainsKey($key)) { continue }
        $defSeen[$key] = $true
        $defShown++
        if ($defShown -gt 6) { continue }
        $when = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')
        $det = ("Detected {0}  {1}" -f $name, $path).Trim()
        Out-Finding Warn 'Defender' ("Defender detected a threat at {0}" -f $when) $det
    }
    if ($defShown -gt 6) { Out-Line ("  [ i] {0} more different Defender detections in the log" -f ($defShown - 6)) -Color 'DarkGray' }
    if ($def.Count -eq 0) { Out-Line '  [ i] No Defender threat detections in the log' -Color 'DarkGray' }

    $svcEvents = @(Get-Events -LogName 'System' -Ids @(7045) -Max 5)
    if ($svcEvents.Count -gt 0) {
        $last = $svcEvents[0].TimeCreated.ToString('yyyy-MM-dd HH:mm')
        Out-Line ("  [ i] New service was installed at least once; latest: {0}" -f $last) -Color 'DarkGray'
    }
}

function Invoke-PrefetchCheck {
    Out-Section 'Prefetch'
    if (-not $script:IsAdmin) {
        Out-Finding Info 'Prefetch' 'Prefetch check needs admin rights' 'Run the tool as admin (it asks itself) to review the prefetch files.'
        return
    }
    $pf = Join-Path $env:SystemRoot 'Prefetch'
    if (-not (Test-Path -LiteralPath $pf)) {
        Out-Finding Warn 'Prefetch' 'Prefetch folder not found' 'Prefetch should exist on Windows. It may be disabled.'
        return
    }
    $files = @(Get-ChildItem -LiteralPath $pf -Filter *.pf -Force -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) {
        Out-Finding Warn 'Prefetch' 'Prefetch folder is empty' 'No .pf files found. Prefetch may be off, which removes evidence of run programs.'
        return
    }
    Out-Line ("  Prefetch files: {0}" -f $files.Count) -Color 'White'
    $hidden = [System.Collections.Generic.List[string]]::new()
    $readonly = [System.Collections.Generic.List[string]]::new()
    $both = [System.Collections.Generic.List[string]]::new()
    $byHash = @{}
    $exeHits = [System.Collections.Generic.List[string]]::new()
    foreach ($f in $files) {
        $attr = [int]$f.Attributes
        $isH = ($attr -band [int][IO.FileAttributes]::Hidden) -ne 0
        $isR = ($attr -band [int][IO.FileAttributes]::ReadOnly) -ne 0
        if ($isH -and $isR) { $both.Add($f.Name) } elseif ($isH) { $hidden.Add($f.Name) } elseif ($isR) { $readonly.Add($f.Name) }
        $exe = ($f.Name -replace '-[0-9A-Fa-f]{8}\.pf$', '')
        if (Test-NameHits $exe) { $exeHits.Add($exe + '.exe') }
        try {
            $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256 -ErrorAction Stop).Hash
            if (-not $byHash.ContainsKey($hash)) { $byHash[$hash] = [System.Collections.Generic.List[string]]::new() }
            $byHash[$hash].Add($f.Name)
        } catch { }
    }
    if ($both.Count -gt 0) { Out-Finding Warn 'Prefetch' ("Hidden + read-only prefetch files: {0}" -f $both.Count) (Join-Cap $both.ToArray() 10) }
    if ($hidden.Count -gt 0) { Out-Finding Warn 'Prefetch' ("Hidden prefetch files: {0}" -f $hidden.Count) (Join-Cap $hidden.ToArray() 10) }
    if ($readonly.Count -gt 0) { Out-Finding Warn 'Prefetch' ("Read-only prefetch files: {0}" -f $readonly.Count) (Join-Cap $readonly.ToArray() 10) }
    if ($both.Count + $hidden.Count + $readonly.Count -eq 0) { Out-Line '  [ok] No hidden, read-only or duplicate prefetch files' -Color 'Green' }
    $dupSets = @()
    foreach ($k in $byHash.Keys) { if ($byHash[$k].Count -gt 1) { $dupSets += ($byHash[$k] -join ', ') } }
    if ($dupSets.Count -gt 0) { Out-Finding Warn 'Prefetch' ("Duplicate prefetch files (same content): {0} set(s)" -f $dupSets.Count) (Join-Cap $dupSets 5) }
    foreach ($n in @($exeHits | Select-Object -Unique | Select-Object -First 10)) {
        Out-Finding Warn 'Prefetch' ("Prefetch shows this program ran: {0}" -f $n) 'A program with a cheat or macro name ran on this PC.'
    }
}

function ConvertFrom-PrefetchFile {
    param([string]$Path)
    try {
        $raw = [SagePrefetch]::ReadPf($Path)
        if (-not $raw -or $raw.Length -lt 200) { return $null }
        if ([Text.Encoding]::ASCII.GetString($raw, 4, 4) -ne 'SCCA') { return $null }
        $ver = [int][BitConverter]::ToUInt32($raw, 0)
        $exe = ([Text.Encoding]::Unicode.GetString($raw, 16, 60) -split "`0")[0].Trim()
        $fi = 84
        if ($raw.Length -lt ($fi + 40)) { return $null }
        $mo = [BitConverter]::ToUInt32($raw, $fi)
        $mt = [BitConverter]::ToUInt32($raw, $fi + 4)
        $fo = [BitConverter]::ToUInt32($raw, $fi + 16)
        $fs = [BitConverter]::ToUInt32($raw, $fi + 20)
        $runOff = $fi + 44; $runSlots = 8; $rcOff = $fi + 124
        if ($ver -eq 17) { $runOff = $fi + 36; $runSlots = 1; $rcOff = $fi + 60 }
        elseif ($ver -eq 23) { $runSlots = 1; $rcOff = $fi + 68 }
        elseif ($ver -eq 26) { }
        elseif ($ver -eq 30 -or $ver -eq 31) { if ($mo -eq 296) { $rcOff = $fi + 116 } }
        else { return $null }
        $times = New-Object System.Collections.Generic.List[datetime]
        for ($i = 0; $i -lt $runSlots; $i++) {
            $o = $runOff + ($i * 8)
            if ($o + 8 -gt $raw.Length) { break }
            $ft = [BitConverter]::ToInt64($raw, $o)
            if ($ft -le 0) { continue }
            try {
                $dt = [DateTime]::FromFileTimeUtc($ft).ToLocalTime()
                if ($dt.Year -ge 2000 -and $dt.Year -le 2100) { $times.Add($dt) }
            } catch { }
        }
        $runs = 0
        if ($rcOff + 4 -le $raw.Length) { $runs = [BitConverter]::ToInt32($raw, $rcOff) }
        $names = @()
        if ($fo -gt 0 -and $fs -gt 0 -and ($fo + $fs) -le $raw.Length) {
            $txt = [Text.Encoding]::Unicode.GetString($raw, [int]$fo, [int]$fs)
            $names = @($txt -split "`0" | Where-Object { $_.Length -ge 4 })
        }
        $last = $null
        if ($times.Count -gt 0) { $last = ($times | Sort-Object -Descending)[0] }
        return [PSCustomObject]@{ Version = $ver; Exe = $exe; Runs = $runs; Last = $last; Times = @($times); Files = $names; Metrics = $mt }
    } catch { return $null }
}

function Invoke-PrefetchContentCheck {
    Out-Section 'Prefetch content (last run, files loaded)'
    if (-not $script:IsAdmin) { Out-Line '  [ i] Prefetch content check needs admin rights' -Color 'DarkGray'; return }
    $pf = Join-Path $env:SystemRoot 'Prefetch'
    if (-not (Test-Path -LiteralPath $pf)) { return }
    $files = @(Get-ChildItem -LiteralPath $pf -Filter *.pf -Force -ErrorAction SilentlyContinue)
    if ($files.Count -eq 0) { return }
    $ok = 0; $fail = 0; $hitCount = 0; $hostCount = 0
    $hostRx = '^(rundll32|regsvr32|mshta|wscript|cscript|powershell|pwsh|cmd|curl|certutil|bitsadmin|msbuild|installutil|regasm|regsvcs|forfiles|wmic)$'
    $userRx = '(?i)(\\users\\|\\appdata\\|\\temp\\|\\downloads\\|\\desktop\\|\\documents\\|\\programdata\\)'
    $suspRx = '(?i)\.(exe|dll|jar|ps1|vbs|vbe|js|jse|bat|cmd|scr|com|lnk)$'
    $recent = (Get-Date).AddDays(-14)
    $hostSeen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($f in $files) {
        $inf = ConvertFrom-PrefetchFile -Path $f.FullName
        if (-not $inf) { $fail++; continue }
        $ok++
        $exeName = [IO.Path]::GetFileNameWithoutExtension($inf.Exe)
        $fileHits = [System.Collections.Generic.List[string]]::new()
        foreach ($nm in @($inf.Files)) {
            if (Test-NameHits $nm) { $fileHits.Add($nm) }
        }
        if ($fileHits.Count -gt 0) {
            $hitCount++
            $uniq = @($fileHits | Select-Object -Unique | Select-Object -First 6)
            $when = ''
            if ($inf.Last) { $when = $inf.Last.ToString('yyyy-MM-dd HH:mm:ss') }
            $det = "Program: " + $inf.Exe
            if ($when) { $det += "`nLast run: " + $when }
            $det += "`nRun count: " + $inf.Runs
            $det += "`nCheat-named files it loaded:" + "`n" + ($uniq -join "`n")
            Out-Finding Warn 'Prefetch' ("Prefetch shows {0} loaded a cheat-named file" -f $inf.Exe) $det
        }
        if ($exeName -match $hostRx -and $inf.Last -and $inf.Last -gt $recent) {
            $susFiles = [System.Collections.Generic.List[string]]::new()
            foreach ($nm in @($inf.Files)) {
                if (($nm -match $userRx) -and ($nm -match $suspRx)) {
                    if ($nm -notmatch '(?i)\\windows\\') { $susFiles.Add($nm) }
                }
            }
            if ($susFiles.Count -gt 0) {
                $key = $inf.Exe + '|' + $susFiles[0]
                if ($hostSeen.Add($key)) {
                    $hostCount++
                    if ($hostCount -le 8) {
                        $det2 = "Last run: " + $inf.Last.ToString('yyyy-MM-dd HH:mm:ss') + "`n" + ((@($susFiles | Select-Object -Unique | Select-Object -First 4)) -join "`n")
                        Out-Finding Warn 'PFTrace' ("Host program ran a file from a user folder: {0}" -f $inf.Exe) $det2
                    }
                }
            }
        }
    }
    Out-Line ("  [ i] Prefetch content: {0} file(s) read, {1} skipped, {2} with cheat-named files" -f $ok, $fail, $hitCount) -Color 'DarkGray'
    if ($hitCount -eq 0) { Out-Line '  [ok] No prefetch trace shows a cheat-named file' -Color 'Green' }
}

function Invoke-UsnJournalCheck {
    Out-Section 'USN journal (file changes and deletions)'
    if (-not $script:IsAdmin) {
        Out-Finding Info 'USN journal' 'USN journal check needs admin rights' 'Run the tool as admin (it asks itself) to read deleted file names.'
        return
    }
    $vol = ($env:SystemDrive).TrimEnd(':')
    $since = (Get-Date).AddDays(-14)
    $sinceFt = $since.ToFileTimeUtc()
    $scanned = 0; $err = ''
    try { $res = @([SageUsn]::ReadDeleted($vol, $sinceFt, [ref]$scanned, [ref]$err)) }
    catch { $res = @(); $err = $_.Exception.Message }
    if ($err) { Out-Line ("  [ i] USN journal could not be read ({0})" -f (Truncate-Text $err 70)) -Color 'DarkGray'; return }
    Out-Line ("  USN records read: {0}   Deleted files in last 14 days: {1}" -f $scanned, $res.Count) -Color 'White'
    if ($scanned -eq 0) { Out-Line '  [ i] USN journal has no records (disabled or just reset)' -Color 'DarkGray'; return }
    $cheat = 0; $mcShown = 0; $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($ln in $res) {
        $parts = ([string]$ln).Split('|', 2)
        if ($parts.Count -lt 2) { continue }
        $ticks = 0; try { $ticks = [long]$parts[0] } catch { }
        $nm = $parts[1]
        $when = ''
        try { if ($ticks -gt 0) { $when = [DateTime]::FromFileTimeUtc($ticks).ToLocalTime().ToString('yyyy-MM-dd HH:mm') } } catch { }
        if (Test-NameHits $nm) {
            $cheat++
            if ($cheat -le 8 -and $seen.Add($nm.ToLowerInvariant())) {
                Out-Finding Bad 'USN journal' ("Deleted cheat-named file: {0}" -f (Truncate-Text ([IO.Path]::GetFileName($nm)) 70)) ("Deleted: " + $when + "`n" + $nm)
            }
        } elseif ($nm -match '(?i)(\.jar$|\.mrpack$|\.minecraft|\\mods\\|\.class$)' ) {
            if ($mcShown -lt 8 -and $seen.Add($nm.ToLowerInvariant())) {
                $mcShown++
                Out-Line ("  [ i] Recently deleted: {0}  ({1})" -f (Truncate-Text $nm 110), $when) -Color 'DarkGray'
            }
        }
    }
    if ($cheat -eq 0) { Out-Line '  [ok] No deleted cheat-named file in the USN journal' -Color 'Green' }
    elseif ($cheat -gt 8) { Out-Line ("  [ i] {0} more deleted cheat-named files in the USN journal" -f ($cheat - 8)) -Color 'DarkGray' }
}

function Invoke-InjectionCheck {
    Out-Section 'Java injection flags (JNI / JVMTI)'
    $vars = @('JAVA_TOOL_OPTIONS', '_JAVA_OPTIONS', 'JDK_JAVA_OPTIONS', 'JAVA_OPTS', 'JVM_OPTS')
    $found = 0; $flagRx = '(?i)(-(javaagent|agentpath|agentlib|Xbootclasspath|noverify|Xverify:none|Djdk\.attach\.allowAttachSelf))'
    foreach ($v in $vars) {
        foreach ($scope in @('Process', 'User', 'Machine')) {
            $val = ''
            try { $val = [Environment]::GetEnvironmentVariable($v, $scope) } catch { }
            if (-not $val) { continue }
            $found++
            if ($val -match $flagRx) {
                Out-Finding Bad 'Injection' ("Java agent set in environment variable {0}" -f $v) ("Scope: $scope`nValue: " + (Truncate-Text $val 160))
                Out-Line '  Java agents load code into the game before it starts.' -Color 'DarkGray'
            } else {
                Out-Line ("  [ i] {0} is set ({1}): {2}" -f $v, $scope, (Truncate-Text $val 90)) -Color 'DarkGray'
            }
        }
    }
    if ($found -eq 0) { Out-Line '  [ok] No Java agent environment variables are set' -Color 'Green' }
}

function Invoke-FilelessCheck {
    Out-Section 'Fileless and script commands (PowerShell logs)'
    $ev = @()
    try { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-PowerShell/Operational'; Id = 4104 } -MaxEvents 1200 -ErrorAction Stop) } catch { $ev = @() }
    if ($ev.Count -eq 0) { Out-Line '  [ i] PowerShell script block log is empty or off' -Color 'DarkGray'; return }
    $rx = '(?i)(downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|start-bitstransfer|certutil[^\r\n]{0,40}urlcache|bitsadmin|frombase64string|invoke-expression|\biex\b|encodedcommand|\s-enc\s|reflection\.assembly|defineclass|javaagent|agentpath|set-mppreference|add-mppreference|exclusionpath|disable-realtimemonitoring|vssadmin[^\r\n]{0,20}delete|wevtutil[^\r\n]{0,20}cl|clear-eventlog|remove-item[^\r\n]{0,60}prefetch)'
    $hits = 0; $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($e in $ev) {
        $msg = ''
        try { $msg = [string]$e.Message } catch { }
        if (-not $msg) { continue }
        # Skip this scanner's own script blocks (it contains the patterns it searches for).
        if ($msg -match '(?i)sagess|out-finding|out-line|out-section|invoke-filelesscheck|test-namehits|protect-reporttext|add-reportline|script:findings') { continue }
        try {
            if ($e.Properties.Count -ge 5 -and ([string]$e.Properties[4].Value) -match '(?i)sagess') { continue }
        } catch { }
        $isHit = ($msg -match $rx) -or (Test-NameHits $msg)
        if (-not $isHit) { continue }
        $snippet = ($msg -replace '\s+', ' ').Trim()
        if (-not $seen.Add($snippet.Substring(0, [Math]::Min(80, $snippet.Length)))) { continue }
        $hits++
        if ($hits -le 6) {
            $when = ''
            try { $when = $e.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') } catch { }
            Out-Finding Warn 'Fileless' ("Suspicious PowerShell command at {0}" -f $when) (Truncate-Text $snippet 220)
        }
    }
    if ($hits -eq 0) { Out-Line ("  [ok] {0} PowerShell script block(s) checked, none match a cheat or hide command" -f $ev.Count) -Color 'Green' }
}

function Invoke-HardlinkCheck {
    param($Layout)
    Out-Section 'Hardlinks in Minecraft folders'
    if (-not $Layout -or @($Layout.ModsFolders).Count -eq 0) { Out-Line '  [ i] No mods folders found' -Color 'DarkGray'; return }
    $fsutil = Join-Path $env:SystemRoot 'System32\fsutil.exe'
    if (-not (Test-Path -LiteralPath $fsutil)) { Out-Line '  [ i] fsutil not found - hardlink check skipped' -Color 'DarkGray'; return }
    $targets = [System.Collections.Generic.List[object]]::new()
    foreach ($mf in @($Layout.ModsFolders)) {
        if (-not $mf -or -not (Test-Path -LiteralPath $mf)) { continue }
        foreach ($x in @(Get-ChildItem -LiteralPath $mf -File -Force -ErrorAction SilentlyContinue)) {
            if ($x.Extension -match '(?i)^\.(jar|zip|exe|dll|class)$') { $targets.Add($x) }
        }
    }
    if ($targets.Count -eq 0) { Out-Line '  [ i] No mod files to check for hardlinks' -Color 'DarkGray'; return }
    $checked = 0; $hits = 0
    foreach ($t in @($targets | Select-Object -First 500)) {
        $out = @()
        try { $out = @(& $fsutil hardlink list $t.FullName 2>$null) } catch { $out = @() }
        $checked++
        $paths = @($out | Where-Object { $_ -and ($_ -match '^[A-Za-z]:\\') })
        $others = @($paths | Where-Object { $_ -ne $t.FullName })
        if ($others.Count -gt 0) {
            $hits++
            if ($hits -le 6) {
                Out-Finding Warn 'Hardlink' ("Mod file is hardlinked to another path: {0}" -f $t.Name) (Join-Cap $others 5)
            }
        }
    }
    if ($hits -eq 0) { Out-Line ("  [ok] Hardlinks: {0} file(s) checked, none linked to another path" -f $checked) -Color 'Green' }
}

function Invoke-RecycleBinCheck {
    Out-Section 'Recycle Bin'
    $root = Join-Path $env:SystemDrive '$Recycle.Bin'
    if (-not (Test-Path -LiteralPath $root)) { Out-Line '  [ i] Recycle Bin folder not found' -Color 'DarkGray'; return }
    $items = [System.Collections.Generic.List[object]]::new()
    $latestDir = $null
    foreach ($dir in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
        if (-not $latestDir -or $dir.LastWriteTime -gt $latestDir) { $latestDir = $dir.LastWriteTime }
        foreach ($f in @(Get-ChildItem -LiteralPath $dir.FullName -Filter '$I*' -File -Force -ErrorAction SilentlyContinue)) {
            $orig = ''; $del = $null; $size = [int64]0
            try {
                $b = [IO.File]::ReadAllBytes($f.FullName)
                if ($b.Length -ge 26) {
                    $size = [BitConverter]::ToInt64($b, 8)
                    $ft = [BitConverter]::ToInt64($b, 16)
                    if ($ft -gt 0) { try { $del = [DateTime]::FromFileTimeUtc($ft).ToLocalTime() } catch { $del = $null } }
                    $ver = [BitConverter]::ToInt64($b, 0)
                    $off = 24
                    if ($ver -ge 2 -and $b.Length -ge 30) { $off = 28 }
                    if ($b.Length -gt $off) {
                        $p = [Text.Encoding]::Unicode.GetString($b, $off, $b.Length - $off)
                        $nul = $p.IndexOf([char]0)
                        if ($nul -ge 0) { $p = $p.Substring(0, $nul) }
                        $orig = ($p -replace '^\\\\\?\\', '').Trim()
                    }
                }
            } catch { }
            if ($orig) {
                $nm = $orig
                $ci = $orig.LastIndexOf('\')
                if ($ci -ge 0) { $nm = $orig.Substring($ci + 1) }
                $items.Add([PSCustomObject]@{ Name = $nm; Path = $orig; Deleted = $del; Size = $size })
            }
        }
    }
    if ($items.Count -eq 0) {
        if ($latestDir) { Out-Line ("  [ok] Recycle Bin is empty (last changed {0})" -f $latestDir.ToString('yyyy-MM-dd HH:mm:ss')) -Color 'Green' }
        else { Out-Line '  [ok] Recycle Bin is empty' -Color 'Green' }
        return
    }
    Out-Line ("  Deleted items found: {0}" -f $items.Count) -Color 'White'
    $sorted = @($items | Sort-Object { if ($_.Deleted) { $_.Deleted } else { [DateTime]::MinValue } } -Descending)
    $recentCut = (Get-Date).AddDays(-14)
    $suspicious = @($sorted | Where-Object {
        (Test-NameHits $_.Name) -or
        ($_.Path -match '(?i)\.(jar|zip|rar|7z|bat|cmd|ps1|vbs|hta|scr)$') -or
        (($_.Path -match '(?i)\.(exe|dll)$') -and $_.Deleted -and $_.Deleted -gt $recentCut)
    })
    foreach ($it in ($sorted | Select-Object -First 8)) {
        $when = if ($it.Deleted) { $it.Deleted.ToString('yyyy-MM-dd HH:mm:ss') } else { 'unknown time' }
        Out-Line ("    {0}  {1}  {2}" -f $when, (Format-Size $it.Size), (Truncate-Text $it.Path 70)) -Color 'DarkGray'
    }
    if ($suspicious.Count -gt 0) {
        foreach ($it in ($suspicious | Select-Object -First 10)) {
            $when = if ($it.Deleted) { $it.Deleted.ToString('yyyy-MM-dd HH:mm:ss') } else { 'unknown time' }
            Out-Finding Warn 'Recycle Bin' ("Deleted file: {0}  (deleted {1})" -f $it.Name, $when) ('Original path: ' + $it.Path)
        }
    } else {
        Add-Finding Info 'Recycle Bin' ("{0} deleted item(s), none with cheat names or archive/program extensions" -f $items.Count)
    }
}

# ------------------------------------------- history / user folders ------
function Invoke-HistoryCheck {
    Out-Section 'PowerShell history'
    $path = Join-Path $env:APPDATA 'Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt'
    if (-not (Test-Path -LiteralPath $path)) {
        Out-Finding Info 'History' 'No PowerShell history file found' 'History may be off, or PowerShell was not used.'
        return
    }
    try {
        $fi = Get-Item -LiteralPath $path -Force -ErrorAction Stop
        $lines = @(Get-Content -LiteralPath $path -ErrorAction Stop)
    } catch { Out-Finding Info 'History' 'Could not read PowerShell history' $_.Exception.Message; return }
    Out-Line ("  File: {0}" -f $path) -Color 'DarkGray'
    Out-Line ("  Changed: {0}   Lines: {1}   Size: {2}" -f $fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm:ss'), $lines.Count, (Format-Size $fi.Length)) -Color 'White'
    if (([int]$fi.Attributes -band [int][IO.FileAttributes]::Hidden) -ne 0) { Out-Line '  [ i] History file is marked hidden' -Color 'DarkGray' }
    $rx = '(?i)\b(remove-item|rmdir|rd\s+/s|del\s+/|erase|clear-eventlog|wevtutil|vssadmin|sdelete|cipher\s+/w|set-executionpolicy|cheat|wurst|meteor|inject|prefetch|clear-history|invoke-webrequest|iwr\s|irm\s|curl\s|wget\s|\.jar)$'
    $hits = [System.Collections.Generic.List[object]]::new()
    $ln = 0
    foreach ($l in $lines) {
        $ln++
        if ($l -match $rx) { $hits.Add([PSCustomObject]@{ Line = $ln; Text = $l }) }
    }
    $tail = @($lines | Select-Object -Last 8)
    if ($tail.Count -gt 0) {
        Out-Line '  Last commands:' -Color 'DarkGray'
        foreach ($t in $tail) { Out-Line ("    > {0}" -f (Truncate-Text $t 100)) -Color 'DarkGray' }
    }
    if ($hits.Count -gt 0) {
        $detail = @($hits | Select-Object -Last 15 | ForEach-Object { "line $($_.Line): " + (Truncate-Text $_.Text 110) })
        Out-Finding Warn 'History' ("Suspicious command(s) in PowerShell history: {0}" -f $hits.Count) ($detail -join "`n")
    } else {
        Out-Line ("  [ok] No suspicious commands in history ({0} lines)" -f $lines.Count) -Color 'Green'
    }
}

function Invoke-UserFolderCheck {
    Out-Section 'Recent files, user folders and Temp'
    $recent = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    if (Test-Path -LiteralPath $recent) {
        $files = @(Get-ChildItem -LiteralPath $recent -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' } | Sort-Object LastWriteTime -Descending | Select-Object -First 40)
        Out-Line ("  Recent items (newest {0} shown):" -f [Math]::Min($files.Count, 10)) -Color 'White'
        foreach ($f in ($files | Select-Object -First 10)) {
            $disp = $f.Name -replace '\.lnk$', ''
            Out-Line ("    {0}  {1}" -f $f.LastWriteTime.ToString('MM-dd HH:mm'), (Truncate-Text $disp 90)) -Color 'DarkGray'
        }
        $recentHits = @()
        foreach ($f in $files) {
            $disp = $f.Name -replace '\.lnk$', ''
            if ((Test-NameHits $disp) -or $disp -match '(?i)\.(jar|zip|rar|7z)$') { $recentHits += $disp }
        }
        if ($recentHits.Count -gt 0) {
            Out-Finding Warn 'Recent files' ("Recent items that need a look: {0}" -f $recentHits.Count) (Join-Cap @($recentHits | Select-Object -Unique | Select-Object -First 10) 90)
        }
    }
    $userDirs = @()
    $deskDir = [Environment]::GetFolderPath('Desktop')
    if ($deskDir) { $userDirs += @{ Name = 'Desktop'; Path = $deskDir } }
    $userDirs += @{ Name = 'Downloads'; Path = (Join-Path $env:USERPROFILE 'Downloads') }
    $docsDir = [Environment]::GetFolderPath('MyDocuments')
    if ($docsDir) { $userDirs += @{ Name = 'Documents'; Path = $docsDir } }
    foreach ($ud in $userDirs) {
        $name = [string]$ud.Name; $dir = [string]$ud.Path
        if (-not $dir -or -not (Test-Path -LiteralPath $dir)) { continue }
        $hits = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { Test-NameHits $_.Name })
        if ($hits.Count -gt 0) {
            foreach ($h in ($hits | Select-Object -First 10)) {
                Out-Finding Warn 'User folders' ("Cheat-related file name in {0}: {1}" -f $name, $h.Name) $h.FullName
            }
        } else {
            Out-Line ("  [ok] {0}: no cheat-related file names" -f $name) -Color 'DarkGray'
        }
        # Program files can be renamed. The file details inside an exe / dll still show the client name.
        $progs = @(Get-ChildItem -LiteralPath $dir -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|msi|dll)$' -and -not (Test-NameHits $_.Name) } | Sort-Object LastWriteTime -Descending | Select-Object -First 80)
        foreach ($e in $progs) {
            $vi = @()
            try {
                $v = $e.VersionInfo
                foreach ($s in @($v.FileDescription, $v.ProductName, $v.CompanyName, $v.OriginalFilename, $v.InternalName)) {
                    if ($s -and (Test-NameHits ([string]$s))) { $vi += [string]$s }
                }
            } catch { }
            if ($vi.Count -gt 0) {
                $viTxt = Join-Cap @($vi | Select-Object -Unique) 110
                Out-Finding Bad 'User folders' ("Cheat program found in {0}: {1}" -f $name, $e.Name) ("File details: " + $viTxt + "`n" + $e.FullName)
            }
        }
    }
    # Cheat client data folders (they keep the client name, e.g. Local\Prestige or vip.prestigeclient.injector)
    $dataRoots = @(
        @{ Name = 'LocalAppData'; Path = $env:LOCALAPPDATA },
        @{ Name = 'AppData'; Path = $env:APPDATA },
        @{ Name = 'Temp'; Path = $env:TEMP },
        @{ Name = 'User profile'; Path = $env:USERPROFILE }
    )
    foreach ($dr in $dataRoots) {
        $dp = [string]$dr.Path
        if (-not $dp -or -not (Test-Path -LiteralPath $dp)) { continue }
        $dirs = @(Get-ChildItem -LiteralPath $dp -Directory -Force -ErrorAction SilentlyContinue | Where-Object { Test-NameHits $_.Name })
        foreach ($h in ($dirs | Select-Object -First 10)) {
            $kids = @(Get-ChildItem -LiteralPath $h.FullName -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|jar|dll|bin)$' } | Select-Object -First 6 | ForEach-Object { $_.Name })
            $d = $h.FullName
            if ($kids.Count -gt 0) { $d = $d + "`nFiles: " + (Join-Cap $kids 100) }
            Out-Finding Bad 'User folders' ("Cheat client folder found in {0}: {1}" -f $dr.Name, $h.Name) $d
        }
    }
    # Top-level folders on all drives (for example D:\Prestige)
    try {
        foreach ($drv in @(Get-PSDrive -PSProvider FileSystem -ErrorAction SilentlyContinue)) {
            $rp = $drv.Root
            if (-not $rp -or -not (Test-Path -LiteralPath $rp)) { continue }
            foreach ($d in @(Get-ChildItem -LiteralPath $rp -Directory -Force -ErrorAction SilentlyContinue | Where-Object { Test-NameHits $_.Name } | Select-Object -First 10)) {
                Out-Finding Warn 'Drives' ("Folder name matches a cheat keyword: {0}" -f $d.FullName) $d.FullName
            }
        }
    } catch { }
    $temp = $env:TEMP
    if ($temp -and (Test-Path -LiteralPath $temp)) {
        $cut = (Get-Date).AddDays(-14)
        $exts = @('.jar', '.zip', '.exe', '.dll', '.bat', '.cmd', '.ps1', '.vbs', '.scr', '.hta')
        $cands = @(Get-ChildItem -LiteralPath $temp -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -gt $cut -and ($exts -contains $_.Extension.ToLowerInvariant()) } | Sort-Object LastWriteTime -Descending)
        Out-Line ("  Temp: {0} program/archive file(s) from the last 14 days" -f $cands.Count) -Color 'White'
        foreach ($c in ($cands | Select-Object -First 8)) {
            Out-Line ("    {0}  {1}  {2}" -f $c.LastWriteTime.ToString('MM-dd HH:mm'), (Format-Size $c.Length), (Truncate-Text $c.Name 70)) -Color 'DarkGray'
        }
        foreach ($c in ($cands | Where-Object { Test-NameHits $_.Name } | Select-Object -First 8)) {
            Out-Finding Warn 'Temp' ("Cheat-related file in Temp: {0}" -f $c.Name) $c.FullName
        }
    }
}

# ------------------------------------------- deeper evidence trails -------
function ConvertFrom-Rot13 {
    param([string]$Text)
    if (-not $Text) { return '' }
    $sb = New-Object Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($c -ge 65 -and $c -le 90) { [void]$sb.Append([char](65 + (($c - 65 + 13) % 26))) }
        elseif ($c -ge 97 -and $c -le 122) { [void]$sb.Append([char](97 + (($c - 97 + 13) % 26))) }
        else { [void]$sb.Append($ch) }
    }
    return $sb.ToString()
}

function Get-UserAssistTime {
    param([byte[]]$Data)
    try {
        if ($Data -and $Data.Length -ge 68) {
            $ft = [BitConverter]::ToInt64($Data, 60)
            if ($ft -gt 0) { return [DateTime]::FromFileTime($ft) }
        }
    } catch { }
    return $null
}

function Invoke-ExecutionTrailCheck {
    Out-Section 'Programs that were run (execution traces)'
    # UserAssist: programs started from Explorer or the Start menu. Names are ROT13.
    $ua = 0; $uaHits = 0; $recentRun = 0
    try {
        $base = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist'
        if (Test-Path $base) {
            foreach ($g in @(Get-ChildItem -Path $base -ErrorAction SilentlyContinue)) {
                $ck = Join-Path $g.PSPath 'Count'
                if (-not (Test-Path -LiteralPath $ck)) { continue }
                $props = Get-ItemProperty -LiteralPath $ck -ErrorAction SilentlyContinue
                if (-not $props) { continue }
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*') { continue }
                    $ua++
                    $nm = ConvertFrom-Rot13 $p.Name
                    $when = $null
                    try { $when = Get-UserAssistTime ([byte[]]$p.Value) } catch { }
                    if (Test-NameHits $nm) {
                        $uaHits++
                        if ($uaHits -le 8) {
                            $dt = ''
                            if ($when) { $dt = "Last run: " + $when.ToString('yyyy-MM-dd HH:mm:ss') + "`n" }
                            Out-Finding Bad 'UserAssist' ("Cheat program was started: {0}" -f (Truncate-Text $nm 90)) ($dt + $nm)
                        }
                    } elseif ($when -and $when -gt (Get-Date).AddDays(-14)) { $recentRun++ }
                }
            }
        }
    } catch { }
    if ($uaHits -eq 0) { Out-Line ("  [ok] UserAssist: {0} program(s) checked, none match a cheat name ({1} started in the last 14 days)" -f $ua, $recentRun) -Color 'Green' }

    # MUI cache and AppCompat store: paths of programs that were started.
    $stores = @(
        @{ Name = 'MUI cache'; Path = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache' },
        @{ Name = 'AppCompat store'; Path = 'HKCU:\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store' }
    )
    foreach ($st in $stores) {
        $cnt = 0; $hits = 0
        try {
            if (Test-Path -LiteralPath $st.Path) {
                $sprops = Get-ItemProperty -LiteralPath $st.Path -ErrorAction SilentlyContinue
                if ($sprops) {
                    foreach ($p in $sprops.PSObject.Properties) {
                        if ($p.Name -like 'PS*') { continue }
                        $cnt++
                        $txt = [string]$p.Name
                        if ($p.Value -is [string]) { $txt = $txt + ' | ' + [string]$p.Value }
                        if (Test-NameHits $txt) {
                            $hits++
                            if ($hits -le 6) { Out-Finding Bad $st.Name ("Cheat program path in {0}" -f $st.Name) (Truncate-Text $txt 150) }
                        }
                    }
                }
            }
        } catch { }
        if ($hits -eq 0) { Out-Line ("  [ok] {0}: {1} entry(s), none match a cheat name" -f $st.Name, $cnt) -Color 'Green' }
    }
}

function Get-PrintableUrls {
    param([string]$Text)
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    if (-not $Text) { return @() }
    foreach ($m in [regex]::Matches($Text, 'https?://[A-Za-z0-9\-\._~:/%\?#\[\]@!\$&''\(\)\*\+,;=]{4,200}')) { [void]$seen.Add($m.Value) }
    return @($seen)
}

function Invoke-BrowserHistoryCheck {
    Out-Section 'Browser history and downloads'
    $files = @()
    $local = $env:LOCALAPPDATA
    $roam = $env:APPDATA
    $chromium = @(
        (Join-Path $local 'Google\Chrome\User Data'),
        (Join-Path $local 'Microsoft\Edge\User Data'),
        (Join-Path $local 'BraveSoftware\Brave-Browser\User Data'),
        (Join-Path $local 'Vivaldi\User Data'),
        (Join-Path $local 'Chromium\User Data')
    )
    foreach ($root in $chromium) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $browser = Split-Path (Split-Path $root -Parent) -Leaf
        $profs = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })
        foreach ($pr in $profs) {
            $h = Join-Path $pr.FullName 'History'
            if (Test-Path -LiteralPath $h) { $files += @{ Browser = $browser; Path = $h } }
        }
    }
    $ff = Join-Path $roam 'Mozilla\Firefox\Profiles'
    if (Test-Path -LiteralPath $ff) {
        foreach ($pr in @(Get-ChildItem -LiteralPath $ff -Directory -ErrorAction SilentlyContinue)) {
            $p = Join-Path $pr.FullName 'places.sqlite'
            if (Test-Path -LiteralPath $p) { $files += @{ Browser = 'Firefox'; Path = $p } }
        }
    }
    if ($files.Count -eq 0) { Out-Line '  [ i] No browser history files found (no supported browser, or history was deleted)' -Color 'DarkGray'; return }
    $bad = 0
    $tmp = [IO.Path]::Combine([IO.Path]::GetTempPath(), ('sagess-' + [Guid]::NewGuid().ToString('N') + '.tmp'))
    foreach ($bf in $files) {
        $browser = [string]$bf.Browser; $src = [string]$bf.Path
        $text = $null
        try {
            Copy-Item -LiteralPath $src -Destination $tmp -Force -ErrorAction Stop
            $bytes = [IO.File]::ReadAllBytes($tmp)
            $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
        } catch { $text = $null }
        finally { try { Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue } catch { } }
        if ($null -eq $text) { Out-Line ("  [ i] {0}: history file is in use or locked: {1}" -f $browser, $src) -Color 'DarkGray'; continue }
        $urls = @(Get-PrintableUrls $text)
        $hits = @()
        foreach ($u in $urls) { if (Test-NameHits $u) { $hits += $u } }
        # Downloaded file paths are stored in the same file (Downloads table).
        $pathHits = @()
        $n = 0
        foreach ($m in [regex]::Matches($text, '[A-Za-z]:\\[ -~]{3,180}?\.(?:jar|exe|msi|dll|zip)')) {
            $n++
            if ($n -gt 800) { break }
            if (Test-NameHits $m.Value) { $pathHits += $m.Value }
        }
        if ($hits.Count -gt 0 -or $pathHits.Count -gt 0) {
            $bad++
            $uniq = @($hits | Select-Object -Unique | Select-Object -First 8 | ForEach-Object { 'Website: ' + (Truncate-Text $_ 120) })
            $uniq += @($pathHits | Select-Object -Unique | Select-Object -First 6 | ForEach-Object { 'Downloaded: ' + (Truncate-Text $_ 120) })
            Out-Finding Bad 'Browser history' ("{0}: cheat website or cheat download in history ({1} hit(s))" -f $browser, ($hits.Count + $pathHits.Count)) (($uniq -join "`n") + "`nSource: " + $src)
        } else {
            Out-Line ("  [ok] {0}: {1} saved URL(s), no cheat matches" -f $browser, $urls.Count) -Color 'Green'
        }
    }
    if ($bad -eq 0) { Out-Line ("  [ok] {0} browser profile(s) checked, no cheat sites found" -f $files.Count) -Color 'Green' }
}

function Invoke-NetworkTraceCheck {
    Out-Section 'Hosts file and DNS cache'
    $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
    if (Test-Path -LiteralPath $hosts) {
        $hits = @(); $n = 0
        try {
            foreach ($l in @(Get-Content -LiteralPath $hosts -ErrorAction Stop)) {
                $t = $l.Trim()
                if (-not $t -or $t.StartsWith('#')) { continue }
                $n++
                if (Test-NameHits $t) { $hits += $t }
            }
        } catch { }
        if ($hits.Count -gt 0) { Out-Finding Bad 'Hosts file' ("Hosts file has {0} line(s) with a cheat name" -f $hits.Count) (Join-Cap @($hits | Select-Object -First 8) 140) }
        else { Out-Line ("  [ok] Hosts file: {0} custom line(s), no cheat names" -f $n) -Color 'Green' }
    }
    $dnsHits = @()
    try {
        $dc = @(Get-DnsClientCache -ErrorAction Stop)
        foreach ($e in $dc) {
            $t = [string]$e.Entry + ' ' + [string]$e.Data
            if (Test-NameHits $t) { $dnsHits += [string]$e.Entry }
        }
    } catch {
        try {
            foreach ($l in @(ipconfig /displaydns 2>$null)) {
                $t = $l.Trim()
                if ($t -and $t -match '(\.|://)' -and (Test-NameHits $t)) { $dnsHits += $t }
            }
        } catch { }
    }
    if ($dnsHits.Count -gt 0) { Out-Finding Bad 'DNS cache' ("PC recently looked up a cheat website ({0} name(s))" -f $dnsHits.Count) (Join-Cap @($dnsHits | Select-Object -Unique | Select-Object -First 8) 140) }
    else { Out-Line '  [ok] DNS cache: no cheat website names' -Color 'Green' }
}

function Invoke-DefenderExclusionCheck {
    Out-Section 'Defender exclusions'
    try { $pref = Get-MpPreference -ErrorAction Stop }
    catch { Out-Line '  [ i] Could not read Defender exclusions (needs admin, or another antivirus is used)' -Color 'DarkGray'; return }
    $paths = @(); $procs = @(); $exts = @(); $bad = 0; $denied = $false
    foreach ($x in @($pref.ExclusionPath)) {
        if (-not $x) { continue }
        if ([string]$x -match '(?i)must be an administrator|^N/A') { $denied = $true; continue }
        $paths += [string]$x
    }
    foreach ($x in @($pref.ExclusionProcess)) {
        if (-not $x) { continue }
        if ([string]$x -match '(?i)must be an administrator|^N/A') { $denied = $true; continue }
        $procs += [string]$x
    }
    foreach ($x in @($pref.ExclusionExtension)) {
        if (-not $x) { continue }
        if ([string]$x -match '(?i)must be an administrator|^N/A') { $denied = $true; continue }
        $exts += [string]$x
    }
    if ($denied) { Out-Line '  [ i] Defender exclusions are hidden without admin (run again with admin to see them)' -Color 'DarkGray' }
    $all = @($paths + $procs)
    foreach ($x in $all) {
        if (Test-NameHits $x) {
            $bad++
            Out-Finding Bad 'Defender exclusions' ("Defender is told to ignore a cheat-named path or program: {0}" -f (Truncate-Text $x 90)) $x
        }
    }
    foreach ($x in $exts) {
        if ($x -match '(?i)^\.(jar|exe|dll|bat|cmd|ps1|vbs|zip)$') {
            $bad++
            Out-Finding Warn 'Defender exclusions' ("Defender is told to ignore {0} files" -f $x) 'Cheat files are often excluded from Defender scans.'
        }
    }
    if ($all.Count -gt 0 -and $bad -eq 0) {
        Out-Finding Warn 'Defender exclusions' ("Defender has {0} path/program exclusion(s)" -f $all.Count) (Join-Cap @($all | Select-Object -First 8) 140)
    } elseif ($all.Count -eq 0 -and $exts.Count -eq 0 -and -not $denied) {
        Out-Line '  [ok] Defender: no exclusions' -Color 'Green'
    }
    # Threat history: Defender may have already found or blocked a cheat tool.
    try {
        $mp = @(Get-MpThreat -ErrorAction Stop)
        $nameById = @{}
        foreach ($x in $mp) { if ($x.ThreatID) { $nameById[[string]$x.ThreatID] = [string]$x.ThreatName } }
        $dets = @(Get-MpThreatDetection -ErrorAction Stop | Sort-Object InitialDetectionTime -Descending | Select-Object -First 20)
        $dhits = 0
        foreach ($d in $dets) {
            $tid = [string]$d.ThreatID
            $tn = ''
            if ($nameById.ContainsKey($tid)) { $tn = $nameById[$tid] }
            $res = @()
            if ($d.Resources) { foreach ($rr in @($d.Resources)) { $s = [string]$rr; if ($s -and $s -ne 'file:_') { $res += $s } } }
            $txt = ($tn + ' ' + ($res -join ' ')).Trim()
            $when = ''
            try { if ($d.InitialDetectionTime) { $when = ([DateTime]$d.InitialDetectionTime).ToString('yyyy-MM-dd HH:mm') } } catch { }
            if ((Test-NameHits $txt) -or ($tn -match '(?i)HackTool|Cheat')) {
                $dhits++
                if ($dhits -le 6) {
                    Out-Finding Warn 'Defender history' ("Defender found or blocked a cheat tool before ({0})" -f $when) (Truncate-Text $txt 140)
                }
            }
        }
        if ($dets.Count -eq 0) { Out-Line '  [ok] Defender threat history: no detections' -Color 'Green' }
        elseif ($dhits -eq 0) { Out-Line ("  [ok] Defender threat history: {0} detection(s), none cheat-related" -f $dets.Count) -Color 'Green' }
    } catch { Out-Line '  [ i] Defender threat history not available (needs admin)' -Color 'DarkGray' }
}

function Invoke-ArchiveCheck {
    Out-Section 'Archives in Desktop, Downloads and Documents'
    $dirs = @()
    $desk = [Environment]::GetFolderPath('Desktop')
    if ($desk) { $dirs += @{ Name = 'Desktop'; Path = $desk } }
    $dirs += @{ Name = 'Downloads'; Path = (Join-Path $env:USERPROFILE 'Downloads') }
    $docs = [Environment]::GetFolderPath('MyDocuments')
    if ($docs) { $dirs += @{ Name = 'Documents'; Path = $docs } }
    $checked = 0; $found = 0
    foreach ($d in $dirs) {
        $dp = [string]$d.Path
        if (-not $dp -or -not (Test-Path -LiteralPath $dp)) { continue }
        $archs = @(Get-ChildItem -LiteralPath $dp -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(zip|jar|mrpack)$' -and $_.Length -lt 200MB } | Sort-Object LastWriteTime -Descending | Select-Object -First 12)
        foreach ($a in $archs) {
            $checked++
            $inHits = @()
            try {
                $zip = [IO.Compression.ZipFile]::OpenRead($a.FullName)
                try {
                    foreach ($e in $zip.Entries) {
                        if (Test-NameHits $e.FullName) { $inHits += $e.FullName }
                        if ($inHits.Count -ge 10) { break }
                    }
                } finally { $zip.Dispose() }
            } catch { continue }
            if ($inHits.Count -gt 0) {
                $found++
                Out-Finding Bad 'Archives' ("Archive in {0} holds cheat file names: {1}" -f $d.Name, $a.Name) ((Join-Cap @($inHits | Select-Object -Unique) 130) + "`n" + $a.FullName)
            }
        }
    }
    if ($found -eq 0) { Out-Line ("  [ok] {0} archive(s) checked (zip / jar / mrpack), no cheat file names inside" -f $checked) -Color 'Green' }
}

function Invoke-WmiPersistenceCheck {
    Out-Section 'WMI event subscriptions (hidden auto-start)'
    $n = 0
    try {
        $filters = @(Get-CimInstance -Namespace 'root/subscription' -ClassName '__EventFilter' -ErrorAction Stop)
        foreach ($f in $filters) {
            $n++
            if ($n -le 6) { Out-Line ("    Filter: {0} -> {1}" -f [string]$f.Name, (Truncate-Text ([string]$f.Query) 90)) -Color 'DarkGray' }
        }
        $consumers = @()
        try { $consumers += @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'CommandLineEventConsumer' -ErrorAction Stop) } catch { }
        try { $consumers += @(Get-CimInstance -Namespace 'root/subscription' -ClassName 'ActiveScriptEventConsumer' -ErrorAction Stop) } catch { }
        foreach ($c in $consumers) {
            $n++
            $cmd = [string]$c.CommandLineTemplate
            if (-not $cmd) { $cmd = [string]$c.ScriptText }
            Out-Finding Warn 'WMI' ("Hidden WMI auto-start program: {0}" -f [string]$c.Name) ("Command: " + (Truncate-Text $cmd 140))
        }
    } catch { }
    if ($n -eq 0) { Out-Line '  [ok] No WMI event subscriptions found' -Color 'Green' }
}

# ------------------------------------------- shell traces -----------------
function Get-BinaryTextHits {
    param([string]$Path, [int]$MaxBytes = 1048576)
    $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    try {
        $fs = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite')
        try {
            $len = [int][Math]::Min($fs.Length, [long]$MaxBytes)
            if ($len -le 0) { return @() }
            $buf = New-Object byte[] $len
            $n = $fs.Read($buf, 0, $len)
            if ($n -le 0) { return @() }
            $u = [Text.Encoding]::Unicode.GetString($buf, 0, $n)
            $a = [Text.Encoding]::ASCII.GetString($buf, 0, $n)
            # Keep only readable runs so the keyword scan stays fast on big binary files.
            $sb = [Text.StringBuilder]::new()
            foreach ($src in @($u, $a)) {
                foreach ($m in [regex]::Matches($src, '[A-Za-z0-9\\/._:\- ]{4,}')) {
                    [void]$sb.Append($m.Value).Append("`n")
                    if ($sb.Length -gt 500000) { break }
                }
                if ($sb.Length -gt 500000) { break }
            }
            if ($sb.Length -gt 0) {
                foreach ($h in @(Get-AllHits $sb.ToString())) { [void]$set.Add($h) }
            }
        } finally { $fs.Dispose() }
    } catch { }
    return @($set)
}

function Invoke-JumpListCheck {
    Out-Section 'Jump lists and Recent shortcuts'
    $recent = Join-Path $env:APPDATA 'Microsoft\Windows\Recent'
    $found = 0; $checked = 0
    $jdirs = @(
        @{ Name = 'Automatic jump lists'; Path = (Join-Path $recent 'AutomaticDestinations') },
        @{ Name = 'Custom jump lists'; Path = (Join-Path $recent 'CustomDestinations') }
    )
    foreach ($jd in $jdirs) {
        if (-not (Test-Path -LiteralPath $jd.Path)) { continue }
        $files = @(Get-ChildItem -LiteralPath $jd.Path -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 8MB } | Sort-Object LastWriteTime -Descending | Select-Object -First 60)
        foreach ($f in $files) {
            $checked++
            $hits = @(Get-BinaryTextHits -Path $f.FullName)
            if ($hits.Count -gt 0) {
                $found++
                Out-Finding Bad 'Jump lists' ("Cheat name inside {0} ({1})" -f $jd.Name, $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) ((Join-Cap @($hits | Sort-Object) 90) + "`n" + $f.Name)
            }
        }
    }
    # Recent shortcuts (.lnk): the file name is checked elsewhere; the path inside is checked here.
    if (Test-Path -LiteralPath $recent) {
        $lnks = @(Get-ChildItem -LiteralPath $recent -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -eq '.lnk' -and $_.Length -lt 2MB } | Sort-Object LastWriteTime -Descending | Select-Object -First 60)
        foreach ($f in $lnks) {
            $checked++
            $hits = @(Get-BinaryTextHits -Path $f.FullName -MaxBytes 262144)
            if ($hits.Count -gt 0) {
                $found++
                Out-Finding Warn 'Recent files' ("Recent shortcut points to a cheat file ({0})" -f $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) ((Join-Cap @($hits | Sort-Object) 90) + "`n" + $f.Name)
            }
        }
    }
    # RecentDocs registry key: names and paths of files opened from Explorer.
    try {
        $rd = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs'
        if (Test-Path $rd) {
            $keys = @(Get-ChildItem -Path $rd -ErrorAction SilentlyContinue) + @(Get-Item -Path $rd -ErrorAction SilentlyContinue)
            foreach ($k in $keys) {
                $props = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if (-not $props) { continue }
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*' -or $p.Name -eq 'MRUListEx') { continue }
                    $txt = [string]$p.Name
                    if ($p.Value -is [byte[]]) {
                        try {
                            $u = [Text.Encoding]::Unicode.GetString([byte[]]$p.Value)
                            $i = $u.IndexOf([char]0)
                            if ($i -ge 0) { $u = $u.Substring(0, $i) }
                            $u = [regex]::Replace($u, '[\x00-\x1F]', '').Trim()
                            if ($u) { $txt = $txt + ' -> ' + $u }
                        } catch { }
                    }
                    $txt = [regex]::Replace($txt, '[\x00-\x1F]', '').Trim()
                    if (Test-NameHits $txt) {
                        $found++
                        Out-Finding Bad 'RecentDocs' 'Cheat name in RecentDocs registry (file opened from Explorer)' (Truncate-Text $txt 140)
                    }
                }
            }
        }
    } catch { }
    if ($found -eq 0) { Out-Line ("  [ok] {0} jump list / recent shortcut file(s) checked, none match a cheat name" -f $checked) -Color 'Green' }
}

function Invoke-ShellTraceCheck {
    Out-Section 'Run dialog and typed paths'
    $stores = @(
        @{ Name = 'Run dialog (Win+R)'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU' },
        @{ Name = 'Typed Explorer paths'; Path = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths' }
    )
    foreach ($st in $stores) {
        $cnt = 0
        $entries = @()
        try {
            if (Test-Path $st.Path) {
                $props = Get-ItemProperty -LiteralPath $st.Path -ErrorAction SilentlyContinue
                if ($props) {
                    foreach ($p in $props.PSObject.Properties) {
                        if ($p.Name -like 'PS*' -or $p.Name -eq 'MRUList') { continue }
                        $v = (([string]$p.Value).TrimEnd([char]1).Trim() -replace '\\1$', '').Trim()
                        if (-not $v) { continue }
                        $cnt++
                        $entries += $v
                        if (Test-NameHits $v) {
                            Out-Finding Bad $st.Name ("Cheat name typed in {0}" -f $st.Name) (Truncate-Text $v 140)
                        } elseif ($v -match '(?i)-javaagent|inject|powershell\s+-(enc|e)\b|\.jar\b') {
                            Out-Finding Warn $st.Name ("Risky command typed in {0}" -f $st.Name) (Truncate-Text $v 140)
                        }
                    }
                }
            }
        } catch { }
        if ($cnt -eq 0) {
            Out-Line ("  [ok] {0}: no saved entries" -f $st.Name) -Color 'DarkGray'
        } else {
            Out-Line ("  [ i] {0}: {1} saved entries" -f $st.Name, $cnt) -Color 'DarkGray'
            foreach ($e in ($entries | Select-Object -First 6)) { Out-Line ("      {0}" -f (Truncate-Text $e 100)) -Color 'DarkGray' }
        }
    }
}

function Invoke-LauncherArgsCheck {
    param($Roots)
    Out-Section 'Minecraft launcher settings (Java arguments)'
    $checked = 0; $found = 0
    $seen = @{}
    foreach ($r in @($Roots)) {
        $root = [string]$r.Path
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $cands = [System.Collections.Generic.List[string]]::new()
        $cands.Add((Join-Path $root 'launcher_profiles.json'))
        $cands.Add((Join-Path $root 'minecraftinstance.json'))
        foreach ($sub in @('instances', 'profiles')) {
            $sd = Join-Path $root $sub
            if (-not (Test-Path -LiteralPath $sd)) { continue }
            foreach ($inst in @(Get-ChildItem -LiteralPath $sd -Directory -ErrorAction SilentlyContinue)) {
                $cands.Add((Join-Path $inst.FullName 'instance.cfg'))
                $cands.Add((Join-Path $inst.FullName 'profile.json'))
                $cands.Add((Join-Path $inst.FullName 'mmc-pack.json'))
            }
        }
        foreach ($cf in $cands) {
            if (-not (Test-Path -LiteralPath $cf)) { continue }
            $key = $cf.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $checked++
            try { $txt = Get-Content -LiteralPath $cf -Raw -ErrorAction Stop } catch { continue }
            if (-not $txt -or $txt.Length -gt 2000000) { continue }
            foreach ($m in @([regex]::Matches($txt, '(?i)-(?:javaagent|agentlib|agentpath)[^"\r\n]{0,160}'))) {
                $found++
                if ($found -le 8) {
                    Out-Finding Bad 'Launcher args' ("Cheat-style Java agent in launcher settings: {0}" -f (Split-Path $cf -Leaf)) ((Truncate-Text $m.Value 140) + "`n" + $cf)
                }
            }
            $hits = @(Get-AllHits $txt)
            if ($hits.Count -gt 0) {
                $found++
                if ($found -le 8) {
                    Out-Finding Warn 'Launcher args' ("Cheat keyword(s) in launcher settings: {0}" -f (Split-Path $cf -Leaf)) ((Join-Cap @($hits | Sort-Object) 90) + "`n" + $cf)
                }
            }
        }
    }
    if ($found -eq 0) { Out-Line ("  [ok] {0} launcher setting file(s) checked, no cheat Java arguments" -f $checked) -Color 'Green' }
}

function Convert-BytesToScanText {
    param([byte[]]$Bytes, [int]$MaxChars = 400000)
    if (-not $Bytes -or $Bytes.Length -eq 0) { return '' }
    $u = [Text.Encoding]::Unicode.GetString($Bytes)
    $a = [Text.Encoding]::ASCII.GetString($Bytes)
    $sb = [Text.StringBuilder]::new()
    foreach ($src in @($u, $a)) {
        foreach ($m in [regex]::Matches($src, '[A-Za-z0-9\\/._:\- ]{4,}')) {
            [void]$sb.Append($m.Value).Append("`n")
            if ($sb.Length -gt $MaxChars) { break }
        }
        if ($sb.Length -gt $MaxChars) { break }
    }
    return $sb.ToString()
}

function Invoke-DialogMruCheck {
    Out-Section 'File dialog history (open and save boxes)'
    $base = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32'
    $found = 0; $checked = 0
    try {
        if (Test-Path $base) {
            $keys = @(Get-ChildItem -Path $base -Recurse -ErrorAction SilentlyContinue)
            foreach ($k in $keys) {
                $props = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if (-not $props) { continue }
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*' -or $p.Name -like 'MRUList*') { continue }
                    if ($p.Value -isnot [byte[]]) { continue }
                    $checked++
                    $txt = Convert-BytesToScanText ([byte[]]$p.Value) 60000
                    $hits = @(Get-AllHits $txt)
                    if ($hits.Count -gt 0) {
                        $found++
                        if ($found -le 8) {
                            $sample = @($txt -split "`n" | Where-Object { Test-NameHits $_ } | Select-Object -First 1)
                            Out-Finding Bad 'File dialogs' ("Cheat name in file dialog history ({0})" -f $k.PSChildName) ((Join-Cap @($hits | Sort-Object) 90) + "`n" + (Truncate-Text ([string]$sample).Trim() 130))
                        }
                    }
                }
            }
        }
    } catch { }
    if ($found -eq 0) { Out-Line ("  [ok] {0} file dialog history entries checked, none match a cheat name" -f $checked) -Color 'Green' }
}

function Invoke-BookmarkCheck {
    Out-Section 'Browser bookmarks'
    $local = $env:LOCALAPPDATA
    $chromium = @(
        (Join-Path $local 'Google\Chrome\User Data'),
        (Join-Path $local 'Microsoft\Edge\User Data'),
        (Join-Path $local 'BraveSoftware\Brave-Browser\User Data'),
        (Join-Path $local 'Vivaldi\User Data'),
        (Join-Path $local 'Chromium\User Data')
    )
    $checked = 0; $found = 0
    foreach ($root in $chromium) {
        if (-not $root -or -not (Test-Path -LiteralPath $root)) { continue }
        $browser = Split-Path (Split-Path $root -Parent) -Leaf
        $profs = @(Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -eq 'Default' -or $_.Name -like 'Profile *' })
        foreach ($pr in $profs) {
            $bm = Join-Path $pr.FullName 'Bookmarks'
            if (-not (Test-Path -LiteralPath $bm)) { continue }
            $checked++
            try { $txt = Get-Content -LiteralPath $bm -Raw -ErrorAction Stop } catch { continue }
            if (-not $txt) { continue }
            $hits = @(); $names = @()
            foreach ($u in @(Get-PrintableUrls $txt)) { if (Test-NameHits $u) { $hits += ('Website: ' + (Truncate-Text $u 120)) } }
            foreach ($m in [regex]::Matches($txt, '"name"\s*:\s*"([^"]{1,120})"')) {
                if (Test-NameHits $m.Groups[1].Value) { $names += ('Bookmark: ' + $m.Groups[1].Value) }
            }
            if ($hits.Count -gt 0 -or $names.Count -gt 0) {
                $found++
                Out-Finding Bad 'Bookmarks' ("{0}: cheat website in bookmarks ({1} hit(s))" -f $browser, ($hits.Count + $names.Count)) ((@($hits + $names | Select-Object -Unique | Select-Object -First 8)) -join "`n")
            }
        }
    }
    if ($found -eq 0) { Out-Line ("  [ok] {0} bookmark file(s) checked, no cheat websites" -f $checked) -Color 'Green' }
}

function Invoke-CrashRecordCheck {
    param($Roots)
    Out-Section 'Crash reports (Windows Error Reporting, Minecraft)'
    $found = 0; $checked = 0
    $wer = @(
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportArchive'),
        (Join-Path $env:LOCALAPPDATA 'Microsoft\Windows\WER\ReportQueue'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportArchive'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\WER\ReportQueue'),
        (Join-Path $env:LOCALAPPDATA 'CrashDumps')
    )
    foreach ($d in $wer) {
        if (-not $d) { continue }
        try { $exists = Test-Path -LiteralPath $d -ErrorAction SilentlyContinue } catch { $exists = $false }
        if (-not $exists) { continue }
        $items = @(Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 150)
        foreach ($it in $items) {
            $checked++
            $h1 = @(Get-StrictHits $it.Name)
            $nameHit = ($h1.Count -gt 0)
            $detail = ''
            if ($nameHit) { $detail = Join-Cap @($h1 | Select-Object -First 3) 80 }
            if ($it.PSIsContainer) {
                $rep = Join-Path $it.FullName 'Report.wer'
                try { $hasRep = Test-Path -LiteralPath $rep -ErrorAction SilentlyContinue } catch { $hasRep = $false }
                if ($hasRep) {
                    try {
                        $txt = Get-Content -LiteralPath $rep -Raw -ErrorAction Stop
                        if ($txt) { $h = @(Get-StrictHits $txt); if ($h.Count -gt 0) { $nameHit = $true; if (-not $detail) { $detail = Join-Cap @($h | Select-Object -First 3) 80 } } }
                    } catch { }
                }
            }
            if ($nameHit) {
                $found++
                if ($found -le 8) {
                    Out-Finding Bad 'Crash records' ("Cheat program crash record ({0})" -f $it.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) ($detail + "`n" + $it.FullName)
                }
            }
        }
    }
    foreach ($r in @($Roots)) {
        $root = [string]$r.Path
        if (-not $root) { continue }
        $cr = Join-Path $root 'crash-reports'
        if (-not (Test-Path -LiteralPath $cr)) { continue }
        $files = @(Get-ChildItem -LiteralPath $cr -File -Filter '*.txt' -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 8)
        foreach ($cf in $files) {
            $checked++
            try { $ct = @(Get-Content -LiteralPath $cf.FullName -Tail 400 -ErrorAction Stop) } catch { continue }
            $h = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($l in $ct) {
                $t = [string]$l
                if ($t.Length -gt 2000) { $t = $t.Substring(0, 2000) }
                if (Test-AllowedMod -Texts @($t)) { continue }
                foreach ($x in @(Get-AllHits $t)) { [void]$h.Add($x) }
            }
            if ($h.Count -gt 0) {
                $found++
                if ($found -le 12) { Out-Finding Warn 'Crash reports' ("Cheat keyword(s) in Minecraft crash report {0} ({1})" -f $cf.Name, $cf.LastWriteTime.ToString('yyyy-MM-dd')) (Join-Cap @($h | Sort-Object) 80) }
            }
        }
    }
    if ($found -eq 0) { Out-Line ("  [ok] {0} crash report(s) checked, no cheat names" -f $checked) -Color 'Green' }
}

# ------------------------------------------- environment / backups --------
function Invoke-EnvironmentCheck {
    Out-Section 'Virtual machine and remote desktop'
    $vm = $false
    try {
        $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
        $txt = ([string]$cs.Manufacturer + ' ' + [string]$cs.Model).Trim()
        if ($txt -match '(?i)vmware|virtualbox|innotek|qemu|kvm|xen|parallels|bochs|virtual machine|hyper-v') {
            $vm = $true
            Out-Finding Bad 'Environment' ("This PC says it is a virtual machine: {0}" -f (Truncate-Text $txt 80)) 'Cheats on the real PC are not visible inside a VM. Ask the player to scan the real PC.'
        } else {
            Out-Line ("  Hardware: {0}" -f (Truncate-Text $txt 100)) -Color 'DarkGray'
        }
    } catch { }
    $vmProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '(?i)^(vboxservice|vboxtray|vboxheadless|vmwaretray|vmacthlp|vmwareuser|vmwarehostd|qemu-ga|qemu-system|prl_cc|prl_tools|xenservice)$' })
    foreach ($p in $vmProcs) {
        $vm = $true
        Out-Finding Bad 'Environment' ("Virtual machine tool is running: {0}.exe  (PID {1})" -f $p.ProcessName, $p.Id) 'Minecraft may be running inside a VM.'
    }
    $rdpProcs = @(Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match '(?i)^(mstsc|rdpclip|msrdc|teamviewer|anydesk|rustdesk|parsec|sunshine|winvnc|tvnserver)$' })
    foreach ($p in $rdpProcs) {
        Out-Finding Warn 'Environment' ("Remote desktop program is running: {0}.exe  (PID {1})" -f $p.ProcessName, $p.Id) 'A remote desktop lets another person control the PC during the screen share.'
    }
    try {
        $e = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = @(21, 22, 25) } -MaxEvents 1 -ErrorAction Stop)
        if ($e.Count -gt 0) {
            Out-Finding Warn 'Environment' ("Last remote desktop logon: {0}" -f $e[0].TimeCreated.ToString('yyyy-MM-dd HH:mm:ss')) 'Ask if this was the player or someone else.'
        } else { Out-Line '  [ok] No remote desktop logon recorded' -Color 'Green' }
    } catch { Out-Line '  [ i] Remote desktop log could not be read' -Color 'DarkGray' }
    if (-not $vm -and $vmProcs.Count -eq 0) { Out-Line '  [ok] No virtual machine signs found' -Color 'Green' }
}

function Invoke-ExecutionBackupCheck {
    Out-Section 'Execution history backups (BAM, Amcache, ShimCache, SRUM)'
    # BAM: last run time of programs per user.
    $bamHits = 0; $bamN = 0
    try {
        $bamRoot = 'HKLM:\SYSTEM\CurrentControlSet\Services\bam\State\UserSettings'
        if (Test-Path $bamRoot) {
            foreach ($g in @(Get-ChildItem -Path $bamRoot -ErrorAction SilentlyContinue)) {
                $props = Get-ItemProperty -LiteralPath $g.PSPath -ErrorAction SilentlyContinue
                if (-not $props) { continue }
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*') { continue }
                    $bamN++
                    $nm = [string]$p.Name
                    $when = $null
                    try {
                        if ($p.Value -is [byte[]] -and $p.Value.Length -ge 16) {
                            $ft = [BitConverter]::ToInt64([byte[]]$p.Value, 8)
                            if ($ft -gt 0) { $when = [DateTime]::FromFileTime($ft) }
                        }
                    } catch { }
                    if (Test-NameHits $nm) {
                        $bamHits++
                        if ($bamHits -le 6) {
                            $dt = ''
                            if ($when) { $dt = "Last run: " + $when.ToString('yyyy-MM-dd HH:mm:ss') + "`n" }
                            Out-Finding Bad 'BAM' ("Cheat program was run (BAM): {0}" -f (Truncate-Text $nm 90)) ($dt + $nm)
                        }
                    }
                }
            }
        }
    } catch { }
    if ($bamHits -eq 0) { Out-Line ("  [ok] BAM: {0} program entry(s), none match a cheat name" -f $bamN) -Color 'Green' }

    # Amcache hive: installed and seen programs, also deleted ones. Raw text search.
    $am = Join-Path $env:SystemRoot 'AppCompat\Programs\Amcache.hve'
    $amOk = $false
    try { $amOk = Test-Path -LiteralPath $am -ErrorAction Stop } catch { $amOk = $false }
    if (-not $amOk) { Out-Line '  [ i] Amcache could not be read (needs admin, or it is off)' -Color 'DarkGray' }
    else {
        $hits = @(Get-BinaryTextHits -Path $am -MaxBytes 4194304)
        if ($hits.Count -gt 0) {
            Out-Finding Bad 'Amcache' ("Cheat name in Amcache: {0}" -f $hits.Count) (Join-Cap @($hits | Sort-Object) 100)
        } else { Out-Line '  [ok] Amcache: no cheat names' -Color 'Green' }
    }

    # ShimCache (AppCompatCache): files that existed on the system.
    try {
        $sm = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' 'AppCompatCache'
        if ($sm -is [byte[]] -and $sm.Length -gt 0) {
            $txt = Convert-BytesToScanText $sm 400000
            $hits = @(Get-AllHits $txt)
            if ($hits.Count -gt 0) {
                Out-Finding Bad 'ShimCache' ("Cheat name in ShimCache: {0}" -f $hits.Count) (Join-Cap @($hits | Sort-Object) 100)
            } else { Out-Line '  [ok] ShimCache: no cheat names' -Color 'Green' }
        } else { Out-Line '  [ i] ShimCache entry not found' -Color 'DarkGray' }
    } catch { Out-Line '  [ i] ShimCache could not be read' -Color 'DarkGray' }

    # SRUM: program usage history, also shows a program that was later deleted.
    $sru = Join-Path $env:SystemRoot 'System32\sru\SRUDB.dat'
    $sruOk = $false
    try { $sruOk = Test-Path -LiteralPath $sru -ErrorAction Stop } catch { $sruOk = $false }
    if (-not $sruOk) { Out-Line '  [ i] SRUM could not be read (needs admin)' -Color 'DarkGray' }
    else {
        try {
            $hits = @(Get-BinaryTextHits -Path $sru -MaxBytes 8388608)
            if ($hits.Count -gt 0) {
                Out-Finding Bad 'SRUM' ("Cheat name in SRUM: {0}" -f $hits.Count) (Join-Cap @($hits | Sort-Object) 100)
            } else { Out-Line '  [ok] SRUM: no cheat names' -Color 'Green' }
        } catch { Out-Line '  [ i] SRUM could not be read (needs admin)' -Color 'DarkGray' }
    }
}

function Invoke-UsbHistoryCheck {
    Out-Section 'USB storage history'
    $n = 0; $hits = 0
    try {
        $usb = 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'
        if (Test-Path $usb) {
            foreach ($k in @(Get-ChildItem -Path $usb -ErrorAction SilentlyContinue)) {
                $n++
                if (Test-NameHits $k.PSChildName) {
                    $hits++
                    Out-Finding Warn 'USB' ("USB storage name matches a cheat keyword: {0}" -f (Truncate-Text $k.PSChildName 80)) $k.PSChildName
                }
            }
        }
    } catch { }
    if ($hits -eq 0) { Out-Line ("  [ok] USBSTOR: {0} USB storage device(s) in history, none match a cheat name" -f $n) -Color 'Green' }
    try {
        $mp = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2'
        if (Test-Path $mp) {
            $mh = 0
            foreach ($k in @(Get-ChildItem -Path $mp -ErrorAction SilentlyContinue)) {
                $props = Get-ItemProperty -LiteralPath $k.PSPath -ErrorAction SilentlyContinue
                if (-not $props) { continue }
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -like 'PS*') { continue }
                    $t = ([string]$k.PSChildName + ' ' + [string]$p.Value)
                    if (Test-NameHits $t) {
                        $mh++
                        if ($mh -le 4) { Out-Finding Warn 'USB' 'Cheat name in drive history (MountPoints2)' (Truncate-Text $t 120) }
                    }
                }
            }
            if ($mh -eq 0) { Out-Line '  [ok] MountPoints2: no cheat names in drive labels' -Color 'Green' }
        }
    } catch { }
    try {
        $setup = Join-Path $env:SystemRoot 'INF\setupapi.dev.log'
        if (Test-Path -LiteralPath $setup) {
            $tail = @(Get-Content -LiteralPath $setup -Tail 4000 -ErrorAction SilentlyContinue)
            $sh = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($l in $tail) {
                if ($l.Length -gt 1500) { continue }
                foreach ($x in @(Get-AllHits ([string]$l))) { [void]$sh.Add($x) }
            }
            if ($sh.Count -gt 0) { Out-Finding Warn 'USB' ("Cheat keyword(s) in USB setup log: {0}" -f $sh.Count) (Join-Cap @($sh | Sort-Object) 90) }
            else { Out-Line '  [ok] USB setup log: no cheat names' -Color 'Green' }
        }
    } catch { }
    try {
        $rem = @(Get-CimInstance Win32_LogicalDisk -ErrorAction Stop | Where-Object { $_.DriveType -eq 2 })
        if ($rem.Count -gt 0) {
            foreach ($d in $rem) { Out-Line ("  [ i] Removable drive connected: {0} {1}" -f $d.DeviceID, (Truncate-Text ([string]$d.VolumeName) 40)) -Color 'DarkGray' }
        }
    } catch { }
}

function Invoke-StreamsCheck {
    Out-Section 'Hidden data (Alternate Data Streams and images)'
    $dirs = @()
    $desk = [Environment]::GetFolderPath('Desktop')
    if ($desk) { $dirs += $desk }
    $dirs += (Join-Path $env:USERPROFILE 'Downloads')
    $docs = [Environment]::GetFolderPath('MyDocuments')
    if ($docs) { $dirs += $docs }
    $pics = [Environment]::GetFolderPath('MyPictures')
    if ($pics) { $dirs += $pics }
    $streamHits = 0; $checked = 0; $imgHits = 0; $imgN = 0
    $imgExt = @('.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp')
    foreach ($d in $dirs) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        $files = @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 80)
        foreach ($f in $files) {
            $checked++
            try {
                $streams = @(Get-Item -LiteralPath $f.FullName -Stream * -ErrorAction Stop | Where-Object { $_.Stream -ne ':$DATA' -and $_.Stream -ne 'Zone.Identifier' -and $_.Stream -ne 'SmartScreen' })
                foreach ($s in $streams) {
                    $streamHits++
                    Out-Finding Warn 'Streams' ("Hidden data stream on {0}: {1}" -f (Truncate-Text $f.Name 60), $s.Stream) ("Size: " + (Format-Size $s.Length) + "`n" + $f.FullName)
                }
            } catch { }
            if ($imgExt -contains $f.Extension.ToLowerInvariant() -and $f.Length -gt 2048 -and $f.Length -lt 15MB) {
                $imgN++
                if ($imgN -gt 30) { continue }
                try {
                    $bytes = [IO.File]::ReadAllBytes($f.FullName)
                    $s = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
                    $hasZip = ($s.IndexOf('PK' + [char]3 + [char]4, 1024) -ge 0)
                    $hasRar = ($s.IndexOf('Rar!' + [char]26 + [char]7, 1024) -ge 0)
                    $has7z = ($s.IndexOf('7z' + [char]188 + [char]175 + [char]39 + [char]28, 1024) -ge 0)
                    if ($hasZip -or $hasRar -or $has7z) {
                        $imgHits++
                        Out-Finding Warn 'Images' ("Archive data hidden inside image: {0}" -f (Truncate-Text $f.Name 60)) $f.FullName
                    }
                } catch { }
            }
        }
    }
    if ($streamHits -eq 0) { Out-Line ("  [ok] {0} file(s) checked, no hidden data streams" -f $checked) -Color 'Green' }
    if ($imgHits -eq 0) { Out-Line ("  [ok] {0} image(s) checked, no archive data hidden inside" -f [Math]::Min($imgN, 30)) -Color 'Green' }
}

function Invoke-InputSoftwareCheck {
    Out-Section 'Mouse and keyboard macro software'
    $apps = @(
        @{ Name = 'Logitech G HUB'; Paths = @((Join-Path $env:LOCALAPPDATA 'LGHUB'), (Join-Path $env:APPDATA 'LGHUB')) },
        @{ Name = 'Logitech Gaming Software'; Paths = @((Join-Path $env:LOCALAPPDATA 'Logitech')) },
        @{ Name = 'Razer Synapse'; Paths = @((Join-Path $env:LOCALAPPDATA 'Razer'), (Join-Path $env:APPDATA 'Razer'), (Join-Path $env:PROGRAMDATA 'Razer')) },
        @{ Name = 'Bloody'; Paths = @((Join-Path $env:PROGRAMDATA 'Bloody'), (Join-Path $env:ProgramFiles 'Bloody6'), (Join-Path ${env:ProgramFiles(x86)} 'Bloody6')) },
        @{ Name = 'Corsair iCUE'; Paths = @((Join-Path $env:LOCALAPPDATA 'Corsair'), (Join-Path $env:APPDATA 'Corsair')) },
        @{ Name = 'SteelSeries GG'; Paths = @((Join-Path $env:LOCALAPPDATA 'SteelSeries'), (Join-Path $env:APPDATA 'SteelSeries')) }
    )
    $macroHits = 0; $scriptN = 0
    $exts = @('.lua', '.mac', '.ahk', '.kbs', '.scpt', '.xml', '.json', '.cfg', '.ini')
    foreach ($a in $apps) {
        $found = $false
        foreach ($p in @($a.Paths)) {
            if (-not $p) { continue }
            try { $ex = Test-Path -LiteralPath $p -ErrorAction SilentlyContinue } catch { $ex = $false }
            if (-not $ex) { continue }
            $found = $true
            $files = @(Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue | Where-Object { $exts -contains $_.Extension.ToLowerInvariant() -and $_.Length -lt 1MB } | Select-Object -First 200)
            foreach ($f in $files) {
                $scriptN++
                $hits = @(Get-BinaryTextHits -Path $f.FullName)
                if ($hits.Count -gt 0) {
                    $macroHits++
                    if ($macroHits -le 6) {
                        Out-Finding Warn 'Macro software' ("Cheat keyword(s) in {0} profile: {1}" -f $a.Name, (Truncate-Text $f.Name 60)) ((Join-Cap @($hits | Sort-Object) 90) + "`n" + $f.FullName)
                    }
                }
            }
        }
        if ($found) { Out-Line ("  [ i] {0}: program data found, macro files checked" -f $a.Name) -Color 'DarkGray' }
    }
    if ($macroHits -eq 0) { Out-Line ("  [ok] {0} macro/profile file(s) checked, no cheat names" -f $scriptN) -Color 'Green' }
    # AutoHotkey scripts: a common autoclicker and macro tool.
    $ahkHits = 0
    foreach ($d in @((Join-Path $env:USERPROFILE 'Desktop'), (Join-Path $env:USERPROFILE 'Downloads'), (Join-Path $env:USERPROFILE 'Documents'), (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'))) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        $ahks = @(Get-ChildItem -LiteralPath $d -File -Force -Filter '*.ahk' -ErrorAction SilentlyContinue | Select-Object -First 20)
        foreach ($f in $ahks) {
            $ahkHits++
            Out-Finding Warn 'Macro software' ("AutoHotkey script found: {0}" -f (Truncate-Text $f.FullName 90)) ("Changed: " + $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))
        }
    }
    if ($ahkHits -eq 0) { Out-Line '  [ok] No AutoHotkey scripts in common folders' -Color 'Gray' }
}

function Invoke-SignatureCheck {
    Out-Section 'Executables in Downloads and Desktop (signature check)'
    $dirs = @()
    $desk = [Environment]::GetFolderPath('Desktop')
    if ($desk) { $dirs += $desk }
    $dirs += (Join-Path $env:USERPROFILE 'Downloads')
    $checked = 0; $bad = 0
    foreach ($d in $dirs) {
        if (-not $d -or -not (Test-Path -LiteralPath $d)) { continue }
        $cut = (Get-Date).AddDays(-60)
        $exes = @(Get-ChildItem -LiteralPath $d -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(exe|msi|scr)$' -and $_.LastWriteTime -gt $cut } | Sort-Object LastWriteTime -Descending | Select-Object -First 15)
        foreach ($f in $exes) {
            $checked++
            $sig = $null
            try { $sig = Get-AuthenticodeSignature -LiteralPath $f.FullName -ErrorAction Stop } catch { }
            if (-not $sig) { continue }
            $when = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
            if ($sig.Status -eq 'NotSigned') {
                $bad++
                Out-Finding Warn 'Downloads' ("Program is not digitally signed: {0}" -f (Truncate-Text $f.Name 60)) ("Changed: $when`n" + $f.FullName)
            } elseif ($sig.Status -ne 'Valid') {
                $bad++
                Out-Finding Warn 'Downloads' ("Program signature is not valid: {0}" -f (Truncate-Text $f.Name 60)) ("Status: " + $sig.Status + "`nChanged: $when`n" + $f.FullName)
            } else {
                $signer = ''
                if ($sig.SignerCertificate) { $signer = [string]$sig.SignerCertificate.Subject }
                $ln = $f.Name.ToLowerInvariant()
                $expect = $null
                if ($ln -match 'discord') { $expect = 'Discord' } elseif ($ln -match 'chrome') { $expect = 'Google' } elseif ($ln -match 'edge') { $expect = 'Microsoft' } elseif ($ln -match 'firefox') { $expect = 'Mozilla' }
                if ($expect -and $signer -notmatch [regex]::Escape($expect)) {
                    $bad++
                    Out-Finding Bad 'Downloads' ("Program name looks like {0} but the signer is different: {1}" -f $expect, (Truncate-Text $f.Name 60)) ("Signer: " + (Truncate-Text $signer 100) + "`n" + $f.FullName)
                }
            }
        }
    }
    if ($checked -eq 0) { Out-Line '  [ok] No recent .exe/.msi files in Downloads or Desktop' -Color 'Green' }
    elseif ($bad -eq 0) { Out-Line ("  [ok] {0} program(s) checked, signatures are valid" -f $checked) -Color 'Green' }
}

# --------------------------------------------------- processes and Java ----
function Get-JavaProcesses {
    $list = [System.Collections.Generic.List[object]]::new()
    $procs = @()
    try { $procs = @(Get-CimInstance Win32_Process -Filter "Name = 'javaw.exe' OR Name = 'java.exe'" -ErrorAction Stop) } catch { }
    foreach ($p in $procs) {
        $cmd = [string]$p.CommandLine
        $argList = @()
        foreach ($m in [regex]::Matches($cmd, '"[^"]*"|\S+')) { $argList += $m.Value.Trim('"') }
        $gameDir = $null; $ver = $null
        for ($i = 0; $i -lt $argList.Count; $i++) {
            if ($argList[$i] -eq '--gameDir' -and $i + 1 -lt $argList.Count) { $gameDir = $argList[$i + 1] }
            if ($argList[$i] -eq '--version' -and $i + 1 -lt $argList.Count) { $ver = $argList[$i + 1] }
        }
        $start = $null
        try { if ($p.CreationDate) { $start = $p.CreationDate } } catch { }
        $list.Add([PSCustomObject]@{ Name = [string]$p.Name; Pid = [int]$p.ProcessId; Executable = [string]$p.ExecutablePath; CommandLine = $cmd; Args = $argList; GameDir = $gameDir; Version = $ver; Start = $start })
    }
    return @($list)
}

function Invoke-ProcessChecks {
    param($Layout)
    Out-Section 'Running processes and Java'
    $procRx = [regex]::new('(?i)(autoclick|autoclicker|cheatengine|cheat engine|processhacker|x64dbg|autohotkey|tinytask|xmousebuttoncontrol|mouse ?recorder|injector|macro)', [Text.RegularExpressions.RegexOptions]::Compiled)
    $hitCount = 0
    foreach ($p in @(Get-Process -ErrorAction SilentlyContinue)) {
        $pn = $p.ProcessName
        $path = ''
        try { $path = $p.Path } catch { }
        $pathHit = ($path -and (Test-NameHits $path))
        if ($pn -match $procRx -or (Test-NameHits $pn) -or $pathHit) {
            $hitCount++
            $pnHits = @(Get-AllHits $pn)
            if ($pnHits.Count -gt 0) { Add-ActiveCheat (($pnHits | Sort-Object Length -Descending)[0]) 'running program' }
            elseif ($path -and $pathHit) {
                $fHits = @(Get-AllHits ([IO.Path]::GetFileName($path)))
                if ($fHits.Count -gt 0) { Add-ActiveCheat (($fHits | Sort-Object Length -Descending)[0]) 'running program' }
            }
            $proof = 'Path: ' + $path
            if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) {
                try {
                    $fi = Get-Item -LiteralPath $path -ErrorAction Stop
                    $proof = "File: $path`nSize: $($fi.Length) bytes   Written: $($fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm'))"
                    $proof += "`nSHA256: " + (Get-FileHash -LiteralPath $path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
                } catch { }
            }
            if ($pathHit -and -not ($pn -match $procRx) -and -not (Test-NameHits $pn)) {
                Out-Finding Warn 'Processes' ("Program running from a cheat-named folder: {0}.exe  (PID {1})" -f $pn, $p.Id) $proof
            } else {
                Out-Finding Warn 'Processes' ("Program running: {0}.exe  (PID {1})" -f $pn, $p.Id) $proof
            }
        }
    }
    if ($hitCount -eq 0) { Out-Line '  [ok] No process with a known cheat, macro or injector name is running' -Color 'Green' }

    $java = @($script:JavaProcs)
    if ($java.Count -eq 0) {
        Out-Line '  [ i] No Java process is running (Minecraft is not open)' -Color 'DarkGray'
        Add-Finding Info 'Java' 'Minecraft was not running during this scan'
    }
    foreach ($j in $java) {
        Out-Line ''
        Out-Line ("  Java process: {0}  PID {1}" -f $j.Name, $j.Pid) -Color 'White'
        if ($j.Start) { Out-Line ("    Started : {0}" -f ([datetime]$j.Start).ToString('yyyy-MM-dd HH:mm:ss')) -Color 'DarkGray' }
        if ($j.Version) { Out-Line ("    Version : {0}" -f $j.Version) -Color 'DarkGray' }
        if ($j.GameDir) { Out-Line ("    Game dir: {0}" -f $j.GameDir) -Color 'DarkGray' }
        $flagRx = '(?i)^(-javaagent|-agentpath|-agentlib|-Xbootclasspath|-noverify|-Xverify:none|-djava\.system\.class\.loader|-Djdk\.attach\.allowAttachSelf)'
        $found = $false
        foreach ($a in @($j.Args)) {
            if ($a -match $flagRx) {
                $found = $true
                $name = $matches[1]
                $detail = ''
                if ($name -match '(?i)^-(javaagent|agentpath|agentlib)') {
                    $head = ($a -split '=', 2)[0]
                    $idx = $head.IndexOf(':')
                    if ($idx -ge 0) {
                        $agentPath = $head.Substring($idx + 1)
                        if ($agentPath) {
                            if ($agentPath -match '(?i)modrinth|theseus|feather|lunar|badlion|curseforge|overwolf|prism|multimc|gdlauncher|sklauncher|tlauncher|atlauncher') {
                                Out-Line ("    [ i] Launcher Java agent: {0}" -f (Truncate-Text $agentPath 90)) -Color 'DarkGray'
                                continue
                            }
                            $exists = Test-Path -LiteralPath $agentPath
                            $detail = "Agent file: $agentPath  (exists: $exists)"
                        }
                    }
                }
                $desc = switch -Regex ($name) {
                    '(?i)javaagent|agentpath|agentlib' { 'Java agent loaded - code runs inside the game' }
                    '(?i)xbootclasspath' { 'Boot class path changed - classes can be replaced' }
                    '(?i)noverify|Xverify' { 'Bytecode verification disabled' }
                    '(?i)class\.loader' { 'System class loader replaced' }
                    '(?i)allowAttachSelf' { 'Self-attach allowed - another process can inject code' }
                }
                Out-Finding Warn 'JVM' ("Suspicious JVM flag: {0}" -f (Truncate-Text $a 80)) ("$desc`n$detail").Trim()
            }
        }
        if (-not $found) { Out-Line '    [ok] No suspicious JVM flags' -Color 'DarkGray' }

        # DLL modules loaded into the game process. Injectors often load a DLL or a Java agent into the game.
        try {
            $gp = Get-Process -Id $j.Pid -ErrorAction Stop
            $mods = @($gp.Modules)
            $modHits = @()
            $usrMods = @()
            $javaRoot = ''
            if ($j.Executable) { try { $javaRoot = Split-Path -Parent (Split-Path -Parent $j.Executable) } catch { $javaRoot = '' } }
            foreach ($m in $mods) {
                $mp = ''
                try { $mp = [string]$m.FileName } catch { }
                if ($mp -and (Test-NameHits ([IO.Path]::GetFileName($mp)) -or Test-NameHits $mp)) { $modHits += $mp }
                elseif ($mp -and ($mp -match '(?i)\\(appdata|temp|downloads|desktop|documents|programdata)\\')) {
                    $skipMod = $false
                    if ($javaRoot -and $mp.StartsWith($javaRoot, [StringComparison]::OrdinalIgnoreCase)) { $skipMod = $true }
                    elseif ($mp -match '(?i)\\temp\\') { $skipMod = $true }
                    elseif ($mp -match '(?i)\\programdata\\microsoft\\') { $skipMod = $true }
                    if (-not $skipMod) { $usrMods += $mp }
                }
            }
            if ($modHits.Count -gt 0) {
                foreach ($mh in @($modHits | Select-Object -Unique)) {
                    $mhHits = @(Get-AllHits ([IO.Path]::GetFileName($mh)))
                    if ($mhHits.Count -gt 0) { Add-ActiveCheat (($mhHits | Sort-Object Length -Descending)[0]) 'loaded in game' }
                }
                $dllLines = @()
                foreach ($mh in @($modHits | Select-Object -Unique | Select-Object -First 6)) {
                    $dl = 'File: ' + $mh
                    if (Test-Path -LiteralPath $mh -PathType Leaf) {
                        try {
                            $dfi = Get-Item -LiteralPath $mh -ErrorAction Stop
                            $dl += "  ($($dfi.Length) bytes, written $($dfi.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), SHA256 " + (Get-FileHash -LiteralPath $mh -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() + ')'
                        } catch { }
                    } else { $dl += '  (file not found on disk)' }
                    $dllLines += $dl
                }
                Out-Finding Bad 'Java' ("Cheat DLL loaded into the game process: {0}" -f $modHits.Count) ($dllLines -join "`n")
            } else {
                Out-Line ("    [ok] Loaded DLL modules: {0}, none with cheat names" -f $mods.Count) -Color 'DarkGray'
            }
            if ($usrMods.Count -gt 0) {
                $ulLines = @()
                foreach ($um in @($usrMods | Select-Object -Unique | Select-Object -First 5)) {
                    $ul = 'File: ' + $um
                    if (Test-Path -LiteralPath $um -PathType Leaf) {
                        try {
                            $ufi = Get-Item -LiteralPath $um -ErrorAction Stop
                            $ul += "  ($($ufi.Length) bytes, written $($ufi.LastWriteTime.ToString('yyyy-MM-dd HH:mm')), SHA256 " + (Get-FileHash -LiteralPath $um -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() + ')'
                        } catch { }
                    } else { $ul += '  (file not found on disk)' }
                    $ulLines += $ul
                }
                Out-Finding Warn 'Injection' ("DLL loaded into the game from a user folder: {0}" -f $usrMods.Count) ($ulLines -join "`n")
            }
        } catch { Out-Line '    [ i] Could not list loaded modules of the game process' -Color 'DarkGray' }

        # Loaded class names inside the running Java process (works for injected clients too, e.g. Prestige).
        $jcmd = Find-JcmdPath -JavaExe $j.Executable
        if ($jcmd) {
            $lr = Get-LoadedCheatClasses -ProcId $j.Pid -Jcmd $jcmd
            if ($lr.Ok) {
                if (@($lr.Classes).Count -gt 0) {
                    foreach ($cn in @($lr.Classes)) {
                        $cnHits = @(Get-AllHits $cn)
                        if ($cnHits.Count -gt 0) { Add-ActiveCheat (($cnHits | Sort-Object Length -Descending)[0]) 'loaded in game' }
                    }
                    $jarMap = @{}
                    if ($Layout) { try { $jarMap = Find-ClassJar -ClassNames @($lr.Classes) -ModsFolders @($Layout.ModsFolders) } catch { } }
                    $clsLines = @()
                    foreach ($cn in @($lr.Classes | Select-Object -First 12)) {
                        if ($jarMap.ContainsKey($cn)) { $clsLines += ($cn + '  ->  ' + $jarMap[$cn]) }
                        else { $clsLines += ($cn + '  ->  (origin jar not found in the mods folders)') }
                    }
                    Out-Finding Bad 'Java' ("Cheat class names loaded inside the running game: {0}" -f @($lr.Classes).Count) ($clsLines -join "`n")
                } else {
                    Out-Line '    [ok] No cheat class names in the loaded classes of the game' -Color 'DarkGray'
                }
            } else {
                Out-Line '    [ i] Could not read the loaded classes of the game process (jcmd failed)' -Color 'DarkGray'
            }
        } else {
            Out-Line '    [ i] jcmd not found - loaded class check skipped' -Color 'DarkGray'
        }
    }
}

function Find-JcmdPath {
    param([string]$JavaExe)
    if ($JavaExe) {
        try {
            $bin = Split-Path -Parent $JavaExe
            foreach ($c in @((Join-Path $bin 'jcmd.exe'), (Join-Path (Split-Path -Parent $bin) 'bin\jcmd.exe'), (Join-Path $bin 'runtime\bin\jcmd.exe'))) {
                if (Test-Path -LiteralPath $c) { return $c }
            }
        } catch { }
    }
    $bases = @("$env:ProgramFiles\Java", "$env:ProgramFiles\Eclipse Adoptium", "$env:ProgramFiles\Microsoft", "$env:ProgramFiles\Zulu", "$env:ProgramFiles\Amazon Corretto", "$env:ProgramFiles\BellSoft", 'C:\Program Files\Java', 'C:\Program Files\Eclipse Adoptium')
    foreach ($base in ($bases | Select-Object -Unique)) {
        if (-not $base -or -not (Test-Path -LiteralPath $base)) { continue }
        try {
            $hit = @(Get-ChildItem -LiteralPath $base -Recurse -Depth 4 -Filter 'jcmd.exe' -File -ErrorAction SilentlyContinue | Select-Object -First 1)
            if ($hit.Count -gt 0) { return $hit[0].FullName }
        } catch { }
    }
    return $null
}

function Get-LoadedCheatClasses {
    param([int]$ProcId, [string]$Jcmd)
    $res = [PSCustomObject]@{ Ok = $false; Classes = @() }
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $Jcmd
        $psi.Arguments = "$ProcId VM.class_hierarchy"
        $psi.UseShellExecute = $false
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.CreateNoWindow = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $taskOut = $p.StandardOutput.ReadToEndAsync()
        $taskErr = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit(25000)) { try { $p.Kill() } catch { }; return $res }
        $stdout = [string]$taskOut.Result
        if ($p.ExitCode -ne 0 -or -not $stdout) { return $res }
        $res.Ok = $true
        $set = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($line in ($stdout -split "`r?`n")) {
            $s = ($line -replace '^[\|\-\s]+', '').Trim()
            if (-not $s) { continue }
            $tok = ($s -split '\s+')[0]
            if ($tok -match '^\[|^\(' -or $tok -notmatch '^[A-Za-z_][A-Za-z0-9_$./]*$') { continue }
            $cn = ($tok -replace '/', '.').TrimEnd('.')
            if ($cn -match '^\[|^\(' -or $cn -eq 'java.lang.Object' -or $cn -notmatch '\.') { continue }
            # Skip the JDK, Minecraft and other standard libraries; these are not cheat code.
            if ($cn -match '^(java|javax|jdk|sun|com\.sun|net\.minecraft|net\.minecraftforge|net\.neoforged|net\.fabricmc|org\.spongepowered|cpw\.mods|org\.lwjgl|io\.netty|org\.apache|com\.google|it\.unimi|com\.mojang|me\.steinborn\.krypton)\.') { continue }
            if (@(Get-AllHits $cn).Count -gt 0) { [void]$set.Add($cn) }
        }
        $res.Classes = @($set | Sort-Object)
        return $res
    } catch { return $res }
}

function Find-ClassJar {
    # Maps a loaded class name to the JAR file in the mods folders that holds it.
    param([string[]]$ClassNames, $ModsFolders)
    $map = @{}
    if (-not $ClassNames -or @($ClassNames).Count -eq 0 -or -not $ModsFolders) { return $map }
    $want = @{}
    foreach ($cn in @($ClassNames)) {
        if (-not $cn) { continue }
        $base = ($cn -replace '\$.*$', '')
        $entry = ($base -replace '\.', '/') + '.class'
        if (-not $want.ContainsKey($entry)) { $want[$entry] = [System.Collections.Generic.List[string]]::new() }
        $want[$entry].Add($cn)
    }
    foreach ($mf in @($ModsFolders)) {
        if (-not (Test-Path -LiteralPath $mf -PathType Container)) { continue }
        foreach ($f in @(Get-ChildItem -LiteralPath $mf -Filter *.jar -File -ErrorAction SilentlyContinue)) {
            if ($map.Count -ge @($ClassNames).Count) { break }
            $zip = $null
            try {
                $zip = [IO.Compression.ZipFile]::OpenRead($f.FullName)
                foreach ($entry in $zip.Entries) {
                    if ($want.ContainsKey($entry.FullName)) {
                        foreach ($cn in $want[$entry.FullName]) { if (-not $map.ContainsKey($cn)) { $map[$cn] = $f.FullName } }
                    }
                }
            } catch { } finally { if ($zip) { try { $zip.Dispose() } catch { } } }
        }
    }
    return $map
}

# --------------------------------------------- Minecraft discovery -------
function Add-McRoot {
    param($Roots, $Seen, [string]$Path, [string]$Label)
    if ([string]::IsNullOrWhiteSpace($Path)) { return }
    $full = $null
    try { $full = [IO.Path]::GetFullPath($Path.Trim().Trim('"')) } catch { return }
    $key = $full.TrimEnd('\').ToLowerInvariant()
    if ($Seen.ContainsKey($key)) { return }
    if (-not (Test-Path -LiteralPath $full -PathType Container)) { return }
    $Seen[$key] = $true
    $Roots.Add([PSCustomObject]@{ Path = $full; Label = $Label })
}

function Add-ModsFolder {
    param($List, $Seen, [string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Container)) { return }
    $full = $null
    try { $full = [IO.Path]::GetFullPath($Path).TrimEnd('\') } catch { return }
    $key = $full.ToLowerInvariant()
    if ($Seen.ContainsKey($key)) { return }
    $Seen[$key] = $true
    $List.Add($full)
}

function Add-JarFromFolder {
    param($JarList, $Seen, [string]$Folder, [string]$Kind, [string]$VerName = '')
    if (-not (Test-Path -LiteralPath $Folder -PathType Container)) { return }
    foreach ($f in @(Get-ChildItem -LiteralPath $Folder -Filter *.jar -File -ErrorAction SilentlyContinue)) {
        $key = $f.FullName.ToLowerInvariant()
        if ($Seen.ContainsKey($key)) { continue }
        $Seen[$key] = $true
        $JarList.Add([PSCustomObject]@{ Path = $f.FullName; Folder = $Folder; Kind = $Kind; VersionName = $VerName; Size = $f.Length; Sha1 = $null; Sha512 = $null })
    }
}

function Get-MinecraftLayout {
    param([string]$ExtraMods)
    $roots = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $cands = @(
        @{ Path = (Join-Path $env:APPDATA '.minecraft'); Label = 'Official launcher' },
        @{ Path = (Join-Path $env:APPDATA 'PrismLauncher'); Label = 'Prism Launcher' },
        @{ Path = (Join-Path $env:APPDATA 'MultiMC'); Label = 'MultiMC' },
        @{ Path = (Join-Path $env:APPDATA 'PolyMC'); Label = 'PolyMC' },
        @{ Path = (Join-Path $env:APPDATA 'ModrinthApp'); Label = 'Modrinth App' },
        @{ Path = (Join-Path $env:APPDATA 'com.modrinth.theseus'); Label = 'Modrinth App' },
        @{ Path = (Join-Path $env:APPDATA 'gdlauncher_next'); Label = 'GDLauncher' },
        @{ Path = (Join-Path $env:APPDATA 'ATLauncher'); Label = 'ATLauncher' },
        @{ Path = (Join-Path $env:APPDATA '.technic'); Label = 'Technic' },
        @{ Path = (Join-Path $env:APPDATA '.tlauncher'); Label = 'TLauncher' },
        @{ Path = (Join-Path $env:APPDATA '.lunarclient'); Label = 'Lunar Client' },
        @{ Path = (Join-Path $env:USERPROFILE '.lunarclient'); Label = 'Lunar Client' },
        @{ Path = (Join-Path $env:APPDATA '.badlion'); Label = 'Badlion Client' },
        @{ Path = (Join-Path $env:APPDATA '.feather'); Label = 'Feather Client' },
        @{ Path = (Join-Path $env:USERPROFILE 'curseforge'); Label = 'CurseForge' }
    )
    foreach ($c in $cands) { Add-McRoot -Roots $roots -Seen $seen -Path $c.Path -Label $c.Label }

    $lp = Join-Path $env:APPDATA '.minecraft\launcher_profiles.json'
    if (Test-Path -LiteralPath $lp) {
        try {
            $j = Get-Content -LiteralPath $lp -Raw -ErrorAction Stop | ConvertFrom-Json
            if ($j.profiles) {
                foreach ($p in $j.profiles.PSObject.Properties) {
                    $gd = [string]$p.Value.gameDir
                    if ($gd) { Add-McRoot -Roots $roots -Seen $seen -Path $gd -Label ('Profile: ' + $p.Name) }
                }
            }
        } catch { }
    }
    foreach ($jp in @($script:JavaProcs)) {
        if ($jp.GameDir) { Add-McRoot -Roots $roots -Seen $seen -Path $jp.GameDir -Label 'Running game' }
    }

    $modsFolders = [System.Collections.Generic.List[string]]::new()
    $seenFolders = @{}
    $jars = [System.Collections.Generic.List[object]]::new()
    $verJars = [System.Collections.Generic.List[object]]::new()
    $seenJars = @{}
    $seenVerJars = @{}

    foreach ($r in $roots) {
        $root = $r.Path
        $candMods = [System.Collections.Generic.List[string]]::new()
        $candMods.Add((Join-Path $root 'mods'))
        $candMods.Add((Join-Path $root 'minecraft\mods'))
        $instDir = Join-Path $root 'instances'
        if (Test-Path -LiteralPath $instDir) {
            foreach ($inst in @(Get-ChildItem -LiteralPath $instDir -Directory -ErrorAction SilentlyContinue)) {
                $candMods.Add((Join-Path $inst.FullName 'minecraft\mods'))
                $candMods.Add((Join-Path $inst.FullName '.minecraft\mods'))
                $candMods.Add((Join-Path $inst.FullName 'mods'))
            }
        }
        foreach ($extraDir in @((Join-Path $root 'profiles'), (Join-Path $root 'minecraft\Instances'), (Join-Path $root 'Instances'))) {
            if (Test-Path -LiteralPath $extraDir) {
                foreach ($inst in @(Get-ChildItem -LiteralPath $extraDir -Directory -ErrorAction SilentlyContinue)) {
                    $candMods.Add((Join-Path $inst.FullName 'mods'))
                    $candMods.Add((Join-Path $inst.FullName 'minecraft\mods'))
                    $candMods.Add((Join-Path $inst.FullName '.minecraft\mods'))
                }
            }
        }
        $verRoot = Join-Path $root 'versions'
        if (Test-Path -LiteralPath $verRoot) {
            foreach ($vd in @(Get-ChildItem -LiteralPath $verRoot -Directory -ErrorAction SilentlyContinue)) {
                $candMods.Add((Join-Path $vd.FullName 'mods'))
                Add-JarFromFolder -JarList $verJars -Seen $seenVerJars -Folder $vd.FullName -Kind 'version' -VerName $vd.Name
            }
        }
        foreach ($mf in $candMods) {
            if (Test-Path -LiteralPath $mf -PathType Container) { Add-ModsFolder -List $modsFolders -Seen $seenFolders -Path $mf }
        }
    }

    if ($ExtraMods) {
        $extra = $ExtraMods.Trim().Trim('"')
        if (Test-Path -LiteralPath $extra -PathType Container) {
            $fi = Get-Item -LiteralPath $extra
            $sub = Join-Path $fi.FullName 'mods'
            if ($fi.Name -ne 'mods' -and (Test-Path -LiteralPath $sub -PathType Container)) {
                Add-ModsFolder -List $modsFolders -Seen $seenFolders -Path $sub
            } else {
                Add-ModsFolder -List $modsFolders -Seen $seenFolders -Path $fi.FullName
            }
        } else {
            Out-Finding Warn 'Mods' ("Mods path not found: {0}" -f $ExtraMods) ''
        }
    }

    foreach ($mf in $modsFolders) { Add-JarFromFolder -JarList $jars -Seen $seenJars -Folder $mf -Kind 'mod' }
    return [PSCustomObject]@{ Roots = $roots; ModsFolders = $modsFolders; Jars = $jars; VersionJars = $verJars }
}

function Get-MinecraftLogDirs {
    # Game log folders for every launcher / instance found on this PC.
    param($Roots, $Layout)
    $dirs = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    $add = {
        param([string]$d)
        if (-not $d) { return }
        $full = $d.TrimEnd('\')
        $k = $full.ToLowerInvariant()
        if ($seen.ContainsKey($k)) { return }
        if (-not (Test-Path -LiteralPath $full -PathType Container)) { return }
        $seen[$k] = $true
        $dirs.Add($full)
    }
    foreach ($r in @($Roots)) {
        $p = if ($r -is [string]) { $r } else { [string]$r.Path }
        if (-not $p) { continue }
        & $add (Join-Path $p 'logs')
        & $add (Join-Path $p 'minecraft\logs')
        & $add (Join-Path $p 'logs\game')
    }
    if ($Layout) {
        foreach ($mf in @($Layout.ModsFolders)) {
            $gd = Split-Path -Path $mf -Parent
            if ($gd) { & $add (Join-Path $gd 'logs') }
        }
    }
    return @($dirs)
}

function Invoke-MinecraftChecks {
    param($Roots, $Layout)
    Out-Section 'Minecraft installs, configs and logs'
    if (-not $script:SeenCmdHist) { $script:SeenCmdHist = @{} }
    $script:SeenLogDirs = @{}
    if ($Roots.Count -eq 0) {
        Out-Finding Info 'Minecraft' 'No Minecraft folder found' 'If Minecraft is somewhere else, pass -ModsPath to scan that folder.'
        return
    }
    foreach ($r in $Roots) {
        Out-Line ("  [{0}] {1}" -f $r.Label, $r.Path) -Color 'White'
        $root = $r.Path
        foreach ($d in @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue)) {
            $ln = $d.Name.ToLowerInvariant()
            if ($script:CheatClientFolders -contains $ln) {
                Out-Finding Bad 'Minecraft' ("Cheat client folder found: {0}" -f $d.Name) $d.FullName
            } elseif ($script:BotFolders -contains $ln) {
                Out-Finding Warn 'Minecraft' ("Bot folder found: {0}" -f $d.Name) ("$($d.FullName) - automation bot folders are banned on most servers")
            } elseif (Test-NameHits $d.Name) {
                Out-Finding Warn 'Minecraft' ("Folder name matches a cheat keyword: {0}" -f $d.Name) $d.FullName
            }
        }

        $verRoot = Join-Path $root 'versions'
        if (Test-Path -LiteralPath $verRoot) {
            foreach ($vd in @(Get-ChildItem -LiteralPath $verRoot -Directory -ErrorAction SilentlyContinue)) {
                $vn = $vd.Name
                $isCheat = ($script:CheatClientFolders -contains $vn.ToLowerInvariant()) -or (@(Get-AllHits $vn).Count -gt 0)
                if ($isCheat) {
                    Out-Finding Bad 'Versions' ("Cheat client version installed: {0}" -f $vn) $vd.FullName
                }
                $json = Join-Path $vd.FullName ($vn + '.json')
                $hasJson = Test-Path -LiteralPath $json
                $vjars = @(Get-ChildItem -LiteralPath $vd.FullName -Filter *.jar -File -ErrorAction SilentlyContinue)
                if (-not $hasJson -and $vjars.Count -gt 0) {
                    Out-Finding Warn 'Versions' ("Version folder has a jar but no version JSON: {0}" -f $vn) $vd.FullName
                }
                if ($hasJson) {
                    try {
                        $j = Get-Content -LiteralPath $json -Raw -ErrorAction Stop | ConvertFrom-Json
                        $mc = [string]$j.mainClass
                        if ($mc) {
                            $ok = ($mc -eq 'net.minecraft.client.main.Main')
                            if (-not $ok -and $mc -match '(?i)fabric|quilt|knot|launchwrapper|modlauncher|bootstraplauncher|forge|liteloader|ornithe') { $ok = $true }
                            if (-not $ok) { Out-Finding Warn 'Versions' ("Version '{0}' uses a non-standard main class: {1}" -f $vn, $mc) $json }
                        }
                    } catch { }
                }
            }
        }

        # Loose program / jar files directly in the Minecraft folder (not inside mods)
        foreach ($rf in @(Get-ChildItem -LiteralPath $root -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(jar|exe|dll|bat|cmd|ps1|vbs)$' })) {
            if (Test-NameHits $rf.Name) {
                Out-Finding Bad 'Minecraft' ("Cheat-related file in the Minecraft folder: {0}" -f $rf.Name) $rf.FullName
            } elseif ($rf.Extension -match '(?i)^\.jar$') {
                $rj = Invoke-JarDeepScan -Path $rf.FullName -SkipObf
                $rHigh = @($rj.Flags | Where-Object { $_.Level -eq 'High' }).Count
                $rWords = @($rj.Keywords).Count + @($rj.FlagWords).Count
                if (@($rj.Clients).Count -gt 0 -or $rHigh -gt 0 -or $rWords -ge 3) {
                    $rDetail = "Cheat client: " + (Join-Cap @($rj.Clients) 60) + "   High signs: " + $rHigh
                    if (@($rj.FlagWords).Count -gt 0) { $rDetail += "   Flag words: " + (Join-Cap @($rj.FlagWords) 70) }
                    Out-Finding Bad 'Minecraft' ("Suspicious loose jar in the Minecraft folder: {0}" -f $rf.Name) ($rDetail + "`n" + $rf.FullName)
                }
            }
        }

        # Deep file sweep: jar / exe / dll files anywhere in the Minecraft folder, outside mods, versions and libraries.
        $deepChecked = 0; $deepFound = 0
        try {
            $skipDirs = @('mods', 'versions', 'libraries', 'assets', 'jre', 'runtime', 'natives', 'saves', 'logs', 'crash-reports', 'screenshots', 'resourcepacks', 'shaderpacks')
            $cands2 = [System.Collections.Generic.List[object]]::new()
            $subDirs = @(Get-ChildItem -LiteralPath $root -Directory -Force -ErrorAction SilentlyContinue | Where-Object { $skipDirs -notcontains $_.Name.ToLowerInvariant() })
            foreach ($sd in $subDirs) {
                foreach ($f in @(Get-ChildItem -LiteralPath $sd.FullName -Recurse -Depth 2 -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -match '(?i)^\.(jar|exe|dll)$' } | Select-Object -First 400)) { $cands2.Add($f) }
                if ($cands2.Count -ge 1500) { break }
            }
            foreach ($f in $cands2) {
                $deepChecked++
                if (Test-NameHits $f.Name) {
                    $deepFound++
                    if ($deepFound -le 10) {
                        Out-Finding Bad 'Minecraft' ("Cheat-related file deep in the Minecraft folder: {0}" -f $f.Name) $f.FullName
                    }
                }
            }
        } catch { }
        if ($deepFound -eq 0) { Out-Line ("  [ok] Deep file sweep: {0} jar/exe/dll file(s) outside mods and versions, no cheat names" -f $deepChecked) -Color 'DarkGray' }

        $cfg = Join-Path $root 'config'
        if (Test-Path -LiteralPath $cfg) {
            $cfgHits = @()
            try {
                foreach ($c in @(Get-ChildItem -LiteralPath $cfg -Recurse -Depth 1 -Force -ErrorAction SilentlyContinue | Select-Object -First 600)) {
                    if (Test-NameHits $c.Name) { $cfgHits += $c.FullName }
                }
            } catch { }
            foreach ($h in ($cfgHits | Select-Object -First 10)) {
                Out-Finding Warn 'Configs' ("Config name matches a cheat keyword: {0}" -f (Split-Path $h -Leaf)) $h
            }
        }

        $logDir = Join-Path $root 'logs'
        $rootLogDirs = [System.Collections.Generic.List[string]]::new()
        foreach ($ld in @(Get-MinecraftLogDirs -Roots @($r) -Layout $Layout)) {
            if (-not $script:SeenLogDirs.ContainsKey($ld.ToLowerInvariant())) { $script:SeenLogDirs[$ld.ToLowerInvariant()] = $true; $rootLogDirs.Add($ld) }
        }
        foreach ($lname in @('latest.log', 'debug.log')) {
          foreach ($logDir in $rootLogDirs) {
            $lp = Join-Path $logDir $lname
            if (-not (Test-Path -LiteralPath $lp)) { continue }
            try {
                $tail = @(Get-Content -LiteralPath $lp -Tail 4000 -ErrorAction Stop)
                $hitLines = [System.Collections.Generic.List[string]]::new()
                $hitKws = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($line in $tail) {
                    $t = $line
                    if ($t.Length -gt 2000) { $t = $t.Substring(0, 2000) }
                    $hits = @(Get-AllHits $t)
                    if ($hits.Count -gt 0) {
                        foreach ($h in $hits) { [void]$hitKws.Add($h) }
                        if ($hitLines.Count -lt 3) { $hitLines.Add((Truncate-Text $line 150)) }
                    }
                }
                if ($hitKws.Count -gt 0) {
                    Out-Finding Warn 'Logs' ("Cheat keyword(s) in {0}: {1}  ({2})" -f $lname, (Join-Cap @($hitKws | Sort-Object) 70), $logDir) ($hitLines -join "`n")
                } else {
                    Out-Line ("  [ok] {0}: no cheat keywords in the last {1} lines  ({2})" -f $lname, $tail.Count, $logDir) -Color 'DarkGray'
                }
            } catch { }
          }
        }
        # Older game logs: cheat names can stay in logs from earlier sessions.
        $chist = Join-Path $root 'command_history.txt'
        if ((Test-Path -LiteralPath $chist) -and -not $script:SeenCmdHist.ContainsKey($chist.ToLowerInvariant())) {
            $script:SeenCmdHist[$chist.ToLowerInvariant()] = $true
            try {
                $clines = @(Get-Content -LiteralPath $chist -ErrorAction Stop | Where-Object { $_.Trim() })
                $dot = @(); $chits = @()
                foreach ($cl in $clines) {
                    $ct = $cl.Trim()
                    if (Test-NameHits $ct) { $chits += $ct }
                    elseif ($ct -match '^\.[A-Za-z]') { $dot += $ct }
                }
                foreach ($h in ($chits | Select-Object -Unique | Select-Object -First 10)) {
                    Out-Finding Bad 'Chat history' 'Cheat name in in-game command history (command_history.txt)' (Truncate-Text $h 140)
                }
                foreach ($h in ($dot | Select-Object -Unique | Select-Object -First 10)) {
                    Out-Finding Warn 'Chat history' 'Dot-command in in-game command history (cheat client command)' (Truncate-Text $h 140)
                }
                if ($chits.Count -eq 0 -and $dot.Count -eq 0) { Out-Line ("  [ok] command_history.txt: {0} command(s), no cheat commands" -f $clines.Count) -Color 'DarkGray' }
            } catch { }
        }
        # Older game logs: cheat names can stay in logs from earlier sessions.
        foreach ($logDir in $rootLogDirs) {
            $oldLogs = @(Get-ChildItem -LiteralPath $logDir -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'latest.log' -and $_.Name -ne 'debug.log' } | Sort-Object LastWriteTime -Descending | Select-Object -First 8)
            $oldFound = 0
            foreach ($ol in $oldLogs) {
                try { $tail2 = @(Get-Content -LiteralPath $ol.FullName -Tail 1500 -ErrorAction Stop) } catch { continue }
                $kw2 = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                $line2 = $null
                foreach ($line in $tail2) {
                    $t = $line
                    if ($t.Length -gt 2000) { $t = $t.Substring(0, 2000) }
                    $h = @(Get-AllHits $t)
                    if ($h.Count -gt 0) {
                        foreach ($x in $h) { [void]$kw2.Add($x) }
                        if (-not $line2) { $line2 = Truncate-Text $line 150 }
                    }
                }
                if ($kw2.Count -gt 0) {
                    $oldFound++
                    if ($oldFound -le 6) {
                        Out-Finding Warn 'Logs' ("Cheat keyword(s) in old log {0} ({1}): {2}" -f $ol.Name, $ol.LastWriteTime.ToString('yyyy-MM-dd'), (Join-Cap @($kw2 | Sort-Object) 70)) $line2
                    }
                }
            }
            if ($oldFound -eq 0) { Out-Line ("  [ok] {0} older log file(s) checked, no cheat keywords  ({1})" -f $oldLogs.Count, $logDir) -Color 'DarkGray' }
        }
    }
}

function Invoke-AccountCheck {
    # Finds Minecraft accounts saved by launchers on this PC (a sign of alts).
    param($Roots)
    Out-Section 'Minecraft accounts on this PC'
    $files = [System.Collections.Generic.List[object]]::new()
    $seenFiles = @{}
    $addFile = {
        param([string]$p, [string]$launcher)
        if (-not $p) { return }
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { return }
        $k = $p.ToLowerInvariant()
        if ($seenFiles.ContainsKey($k)) { return }
        $seenFiles[$k] = $true
        $files.Add([PSCustomObject]@{ Path = $p; Launcher = $launcher })
    }
    & $addFile (Join-Path $env:APPDATA '.minecraft\launcher_accounts.json') 'Official launcher'
    & $addFile (Join-Path $env:APPDATA '.minecraft\launcher_profiles.json') 'Official launcher'
    & $addFile (Join-Path $env:APPDATA '.minecraft\launcher_profiles_microsoft_store.json') 'Microsoft Store launcher'
    foreach ($pair in @(
        @{ P = 'PrismLauncher\accounts.json'; L = 'Prism Launcher' },
        @{ P = 'MultiMC\accounts.json'; L = 'MultiMC' },
        @{ P = 'PolyMC\accounts.json'; L = 'PolyMC' },
        @{ P = 'ATLauncher\accounts.json'; L = 'ATLauncher' },
        @{ P = 'gdlauncher_next\accounts.json'; L = 'GDLauncher' },
        @{ P = '.lunarclient\accounts.json'; L = 'Lunar Client' },
        @{ P = '.feather\accounts.json'; L = 'Feather Client' },
        @{ P = 'ModrinthApp\accounts.json'; L = 'Modrinth App' },
        @{ P = 'com.modrinth.theseus\accounts.json'; L = 'Modrinth App' },
        @{ P = '.tlauncher\accounts.json'; L = 'TLauncher' },
        @{ P = '.sklauncher\accounts.json'; L = 'SKLauncher' }
    )) { & $addFile (Join-Path $env:APPDATA $pair.P) $pair.L }
    foreach ($r in @($Roots)) {
        $p = if ($r -is [string]) { $r } else { [string]$r.Path }
        $lbl = if ($r -is [string]) { 'Minecraft folder' } else { [string]$r.Label }
        if (-not $p) { continue }
        & $addFile (Join-Path $p 'accounts.json') $lbl
        & $addFile (Join-Path $p 'launcher_accounts.json') $lbl
    }
    $names = [System.Collections.Generic.List[string]]::new()
    $nameSeen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $srcNotes = [System.Collections.Generic.List[string]]::new()
    foreach ($f in $files) {
        $raw = ''
        try { $raw = Get-Content -LiteralPath $f.Path -Raw -ErrorAction Stop } catch { continue }
        if (-not $raw) { continue }
        $found = [System.Collections.Generic.List[string]]::new()
        foreach ($rx in @(
            '"minecraftProfile"\s*:\s*\{[^{}]*?"name"\s*:\s*"([^"]+)"',
            '"profile"\s*:\s*\{[^{}]*?"name"\s*:\s*"([^"]+)"',
            '"displayName"\s*:\s*"([^"]+)"'
        )) {
            foreach ($m in [regex]::Matches($raw, $rx)) {
                $v = $m.Groups[1].Value.Trim()
                if ($v -and $v -notmatch '^[0-9a-fA-F\-]{32,36}$') { $found.Add($v) }
            }
        }
        $uniq = @($found | Select-Object -Unique)
        if ($uniq.Count -gt 0) {
            $srcNotes.Add(("{0} ({1}): {2}" -f (Split-Path $f.Path -Leaf), $f.Launcher, (Join-Cap $uniq 90)))
            foreach ($v in $uniq) { if ($nameSeen.Add($v)) { $names.Add($v) } }
        }
    }
    # Logs: "Setting user: Name" from the last game run.
    foreach ($ld in @(Get-MinecraftLogDirs -Roots $Roots)) {
        foreach ($ln in @('latest.log', 'debug.log')) {
            $lp = Join-Path $ld $ln
            if (-not (Test-Path -LiteralPath $lp -PathType Leaf)) { continue }
            try {
                $tail = @(Get-Content -LiteralPath $lp -Tail 4000 -ErrorAction Stop)
                foreach ($line in $tail) {
                    if ($line.Length -gt 2000) { continue }
                    if ($line -match 'Setting user:\s*([A-Za-z0-9_]{3,16})') {
                        $v = $matches[1]
                        if ($nameSeen.Add($v)) { $names.Add($v); $srcNotes.Add(("game log ({0}): {1}" -f $ln, $v)) }
                    }
                }
            } catch { }
        }
    }
    if ($names.Count -gt 1) {
        Out-Finding Warn 'Accounts' ("More than one Minecraft account is saved on this PC: {0}" -f (Join-Cap @($names) 160)) (("Possible alt accounts. Staff: check these names on the server for alt links.`n" + ($srcNotes -join "`n")).Trim())
    } elseif ($names.Count -eq 1) {
        Out-Finding Info 'Accounts' ("One Minecraft account is saved on this PC: {0}" -f $names[0]) (($srcNotes | Select-Object -First 1) -join '')
    } else {
        Out-Line '  [ i] No saved Minecraft account names found in launcher files or game logs' -Color 'DarkGray'
    }
}

# --------------------------------------------------- jar deep scan --------
function Get-ObfStats {
    param([string[]]$ClassNames)
    $s = @{ Total = 0; Numeric = 0; Unicode = 0; Fullwidth = 0; Japanese = 0; Single = 0; Two = 0; Gibberish = 0; NoVowel = 0; Confusion = 0; SingleCharPkg = 0; Chain3 = 0 }
    foreach ($cn in $ClassNames) {
        $segs = @(($cn -replace '\.class$', '') -split '[/\\]')
        if ($segs.Count -eq 0) { continue }
        $leaf = [string]$segs[$segs.Count - 1]
        if (-not $leaf) { continue }
        $s.Total++
        if ($leaf -match '^\d+$') { $s.Numeric++ }
        if ($leaf -match '[^\x00-\x7F]') { $s.Unicode++ }
        if ($leaf -cmatch '[\uFF21-\uFF3A\uFF41-\uFF5A\uFF10-\uFF19]') { $s.Fullwidth++ }
        if ($leaf -cmatch '[\u3040-\u30FF]') { $s.Japanese++ }
        if ($leaf -match '^[A-Za-z]$') { $s.Single++ }
        elseif ($leaf -match '^[A-Za-z]{2}$') { $s.Two++ }
        if ($leaf -match '^[Il1O0]+$' -or $leaf -match '^_+$') { $s.Confusion++ }
        if ($leaf.Length -ge 3 -and $leaf.Length -le 8 -and $leaf -match '^[A-Za-z]+$') {
            $vowels = ([regex]::Matches($leaf, '[aeiouAEIOU]')).Count
            if ($vowels -eq 0) { $s.NoVowel++ }
            if ($leaf -match '[bcdfghjklmnpqrstvwxyzBCDFGHJKLMNPQRSTVWXYZ]{3,}' -and ($vowels / $leaf.Length) -lt 0.3) { $s.Gibberish++ }
        }
        if ($segs.Count -gt 1) {
            for ($i = 0; $i -lt $segs.Count - 1; $i++) { if ($segs[$i].Length -eq 1) { $s.SingleCharPkg++ } }
            $run = 0; $max = 0
            foreach ($g in $segs) {
                if ($g.Length -eq 1) { $run++; if ($run -gt $max) { $max = $run } } else { $run = 0 }
            }
            if ($max -ge 3) { $s.Chain3++ }
        }
    }
    return $s
}

function Get-ObfFlags {
    param($Stats)
    $flags = [System.Collections.Generic.List[string]]::new()
    $t = [int]$Stats.Total
    if ($t -lt 8) { return $flags }
    $numP = [int][Math]::Round(($Stats.Numeric / $t) * 100)
    $uniP = [int][Math]::Round(($Stats.Unicode / $t) * 100)
    $fwP = [int][Math]::Round(($Stats.Fullwidth / $t) * 100)
    $jpP = [int][Math]::Round(($Stats.Japanese / $t) * 100)
    $s1P = [int][Math]::Round(($Stats.Single / $t) * 100)
    $s2P = [int][Math]::Round(($Stats.Two / $t) * 100)
    $gibP = [int][Math]::Round(($Stats.Gibberish / $t) * 100)
    $novP = [int][Math]::Round(($Stats.NoVowel / $t) * 100)
    $confP = [int][Math]::Round(($Stats.Confusion / $t) * 100)
    $chainP = [int][Math]::Round(($Stats.Chain3 / $t) * 100)
    if ($numP -ge 20) { $flags.Add("Numeric class names - $numP% ($($Stats.Numeric) classes)") }
    if ($uniP -ge 10) { $flags.Add("Unicode class names - $uniP% ($($Stats.Unicode) classes)") }
    if ($Stats.Fullwidth -gt 0) { $flags.Add("Fullwidth Unicode class names - $fwP% ($($Stats.Fullwidth) classes)") }
    if ($Stats.Japanese -gt 0) { $flags.Add("Japanese kana class names - $jpP% ($($Stats.Japanese) classes)") }
    if ($s1P -ge 15) { $flags.Add("Single-letter class names - $s1P% ($($Stats.Single) classes)") }
    if ($s2P -ge 20) { $flags.Add("Two-letter class names - $s2P% ($($Stats.Two) classes)") }
    if ($gibP -ge 5) { $flags.Add("Gibberish class names - $gibP% ($($Stats.Gibberish) classes)") }
    if ($novP -ge 8) { $flags.Add("No-vowel class names - $novP% ($($Stats.NoVowel) classes)") }
    if ($confP -ge 3) { $flags.Add("Confusion-char class names (Il1O0/_) - $confP% ($($Stats.Confusion) classes)") }
    if ($Stats.SingleCharPkg -ge 6) { $flags.Add("Single-char package paths - $($Stats.SingleCharPkg) path segments like a/b/c") }
    if ($chainP -ge 25) { $flags.Add("Heavy obfuscation - $chainP% of classes use single-letter package paths (a/b/c style)") }
    return $flags
}

function Invoke-JarDeepScan {
    param([string]$Path, [switch]$SkipObf)
    $res = [PSCustomObject]@{
        Path = $Path; Ok = $false; Error = $null
        ModId = ''; ModName = ''; ModVersion = ''; HasNative = $false
        Keywords = @(); Clients = @(); FlagWords = @(); FlagSamples = @(); NameWords = @()
        Flags = [System.Collections.Generic.List[object]]::new()
        ObfFlags = [System.Collections.Generic.List[string]]::new()
        Notes = [System.Collections.Generic.List[string]]::new()
        Obf = @{ Total = 0 }; ClassCount = 0
    }
    $zip = $null
    try { $zip = [IO.Compression.ZipFile]::OpenRead($Path) }
    catch { $res.Error = $_.Exception.Message; return $res }

    $sample = [System.Text.StringBuilder]::new()
    $sampleSize = 0
    $maxSample = 8 * 1024 * 1024
    $maxEntry = 2 * 1024 * 1024
    $classNames = [System.Collections.Generic.List[string]]::new()
    $entryNames = [System.Collections.Generic.List[string]]::new()
    $nested = [System.Collections.Generic.List[string]]::new()
    $archives = [System.Collections.Generic.List[object]]::new()
    $archives.Add(@{ Zip = $zip; Outer = $true })
    $entryCount = 0

    try {
        $fabricJson = Get-ZipEntryText -Archive $zip -Name 'fabric.mod.json'
        if ($fabricJson) {
            if ($fabricJson -match '"id"\s*:\s*"([^"]+)"') { $res.ModId = $matches[1] }
            if ($fabricJson -match '"name"\s*:\s*"([^"]+)"') { $res.ModName = $matches[1] }
            if ($fabricJson -match '"version"\s*:\s*"([^"]+)"') { $res.ModVersion = $matches[1] }
        }
        foreach ($tname in @('META-INF/mods.toml', 'META-INF/neoforge.mods.toml')) {
            $toml = Get-ZipEntryText -Archive $zip -Name $tname
            if ($toml) {
                if (-not $res.ModId -and $toml -match '(?m)^\s*modId\s*=\s*"([^"]+)"') { $res.ModId = $matches[1] }
                if (-not $res.ModName -and $toml -match '(?m)^\s*displayName\s*=\s*"([^"]+)"') { $res.ModName = $matches[1] }
                if (-not $res.ModVersion -and $toml -match '(?m)^\s*version\s*=\s*"([^"]+)"') { $res.ModVersion = $matches[1] }
            }
        }
        $mcmod = Get-ZipEntryText -Archive $zip -Name 'mcmod.info'
        if ($mcmod -and -not $res.ModId -and $mcmod -match '"modid"\s*:\s*"([^"]+)"') { $res.ModId = $matches[1] }

        $ai = 0
        while ($ai -lt $archives.Count) {
            $arch = $archives[$ai]; $ai++
            foreach ($entry in $arch.Zip.Entries) {
                $entryCount++
                if ($entryCount -gt 60000) { break }
                $name = $entry.FullName
                $entryNames.Add($name)
                if ($arch.Outer -and $name -match '^META-INF/(jars|jarjar)/[^/]+\.jar$') {
                    $nested.Add([IO.Path]::GetFileName($name))
                    if ($archives.Count -lt 25 -and $entry.Length -gt 0 -and $entry.Length -lt 30MB) {
                        try {
                            $s = $entry.Open()
                            $ms = New-Object IO.MemoryStream
                            try { $s.CopyTo($ms) } finally { $s.Dispose() }
                            $ms.Position = 0
                            $inner = [IO.Compression.ZipArchive]::new($ms, [IO.Compression.ZipArchiveMode]::Read)
                            $archives.Add(@{ Zip = $inner; Outer = $false })
                        } catch { }
                    }
                    continue
                }
                $ext = [IO.Path]::GetExtension($name).ToLowerInvariant()
                if ($ext -eq '.class') {
                    if ($name -match '(?i)(^|/)module-info\.class$') { continue }
                    $classNames.Add($name)
                    if ($sampleSize -lt $maxSample) { [void]$sample.Append($name).Append("`n"); $sampleSize += $name.Length + 1 }
                }
                if ($ext -in @('.dll', '.so', '.jnilib', '.dylib')) { $res.HasNative = $true }
                if ($ext -in @('.class', '.json', '.toml', '.cfg', '.properties', '.txt', '.lang', '.mf', '.yml', '.yaml', '.info')) {
                    if ($entry.Length -le 0 -or $entry.Length -gt $maxEntry) { continue }
                    if ($sampleSize -ge $maxSample) { continue }
                    try {
                        $s = $entry.Open()
                        $ms = New-Object IO.MemoryStream
                        try { $s.CopyTo($ms) } finally { $s.Dispose() }
                        $txt = [Text.Encoding]::UTF8.GetString($ms.ToArray())
                        [void]$sample.Append($txt).Append("`n")
                        $sampleSize += $txt.Length + 1
                    } catch { }
                }
            }
        }
    } catch {
        $res.Error = $_.Exception.Message
    } finally {
        foreach ($a in $archives) { try { $a.Zip.Dispose() } catch { } }
    }
    $res.Ok = $true
    $res.ClassCount = $classNames.Count
    Write-DebugMark ("{0}: classes={1} archives={2} sample={3} bytes" -f (Split-Path $Path -Leaf), $classNames.Count, $archives.Count, $sampleSize)

    $text = $sample.ToString()
    $norm = ConvertTo-ScanText $text
    $low = $norm.ToLowerInvariant()
    Write-DebugMark 'text normalized'

    $hits = @(Get-AllHits $norm)
    $res.Keywords = @($hits | Where-Object { -not $script:ClientSet.Contains($_) } | Sort-Object)
    $res.Clients = @($hits | Where-Object { $script:ClientSet.Contains($_) } | Sort-Object)
    $fw = Get-FlagWordHits -Names (@($classNames) + @($entryNames) + @($nested)) -Text $norm
    $res.FlagWords = @($fw.Words | Sort-Object)
    $res.NameWords = @($fw.NameWords)
    $res.FlagSamples = @($fw.Samples)
    Write-DebugMark ("hits: {0} keywords, {1} clients, {2} flag words" -f @($res.Keywords).Count, @($res.Clients).Count, @($res.FlagWords).Count)

    if (-not $SkipObf -and $classNames.Count -gt 0) {
        $stats = Get-ObfStats -ClassNames $classNames.ToArray()
        $res.Obf = $stats
        foreach ($f in @(Get-ObfFlags -Stats $stats)) { $res.ObfFlags.Add($f) }
        foreach ($obName in $script:Obfuscators.Keys) {
            foreach ($tok in $script:Obfuscators[$obName]) {
                if ($low.Contains($tok)) { $res.ObfFlags.Add("Known cheat obfuscator detected - $obName"); break }
            }
        }
    }
    Write-DebugMark 'obf done'

    $obfTotal = [int]$res.Obf.Total
    $obfHeavy = (@($res.ObfFlags | Where-Object { $_ -match 'Heavy obfuscation|obfuscator|Unicode|Fullwidth|Japanese|Numeric class' }).Count -gt 0) -or ($obfTotal -gt 0 -and $res.Obf.Single -ge (0.3 * $obfTotal)) -or (@($res.Flags | Where-Object { $_.Text -match 'Encrypted classes|Packed classes' }).Count -gt 0)

    $flags = $res.Flags
    $hasRuntime = $low.Contains('java/lang/runtime') -and $low.Contains('getruntime') -and $low.Contains('exec')
    if ($hasRuntime) {
        if ($obfHeavy) { Add-JFlag $flags 'High' 'Runs OS commands - Runtime.exec() inside obfuscated code' }
        else { Add-JFlag $flags 'Med' 'Can run OS commands - Runtime.exec()' }
    }
    if ($low.Contains('java/lang/processbuilder')) { Add-JFlag $flags 'Med' 'Can start programs - ProcessBuilder' }
    $hasOpen = $low.Contains('openconnection')
    if ($hasOpen -and $low.Contains('httpurlconnection') -and $low.Contains('fileoutputstream')) {
        Add-JFlag $flags 'High' 'Downloads files from a remote server - HTTP + FileOutputStream'
    }
    if ($hasOpen -and $low.Contains('setdooutput') -and $low.Contains('getoutputstream') -and $low.Contains('getproperty')) {
        Add-JFlag $flags 'High' 'Sends local data to a remote server - HTTP POST with system properties'
    }
    if ($low.Contains('discord.com/api/webhooks') -or $low.Contains('discordapp.com/api/webhooks')) {
        Add-JFlag $flags 'High' 'Contains a Discord webhook - can send data to an external server'
    }
    if ($low.Contains('com/sun/tools/attach') -or $low.Contains('jdk/internal/attach')) {
        Add-JFlag $flags 'High' 'Uses the JVM attach API - can inject code into another Java process'
    }
    $hasDefine = $low.Contains('defineclass')
    $hasUrlCl = $low.Contains('urlclassloader')
    if ($hasDefine -and $low.Contains('java/util/base64')) { Add-JFlag $flags 'High' 'Loads hidden classes at runtime - Base64 + defineClass' }
    elseif ($hasDefine -or $hasUrlCl) { Add-JFlag $flags 'Med' 'Loads classes at runtime - defineClass / URLClassLoader' }
    $hasCrypto = $low.Contains('javax/crypto') -or $low.Contains('aes/cipher') -or $low.Contains('secretkeyspec') -or $low.Contains('cipher.getinstance')
    $hasPack = $low.Contains('gzipinputstream') -or $low.Contains('zipinputstream') -or $low.Contains('inflaterinputstream')
    if ($hasCrypto -and ($hasDefine -or $hasUrlCl -or $hasPack)) {
        Add-JFlag $flags 'High' 'Encrypted classes - decrypts class files at runtime (crypto + class loader)'
        $res.Notes.Add('Class files are encrypted or decrypted at runtime: class names and text can be hidden from name checks')
    }
    if ($hasPack -and $hasDefine) {
        Add-JFlag $flags 'High' 'Packed classes - unpacks and loads classes at runtime (zip/gzip + defineClass)'
    }
    if ($low.Contains('java/lang/instrument') -and ($low.Contains('premain') -or $low.Contains('agentmain'))) {
        Add-JFlag $flags 'Med' 'Java instrumentation agent - premain/agentmain'
    }
    $cmdHit = $false
    foreach ($tok in @('cmd.exe', 'powershell.exe', 'powershell -', 'schtasks', 'regsvr32', 'mshta', 'wscript.shell', 'vssadmin', 'wevtutil', 'bitsadmin', 'certutil')) {
        if ($low.Contains($tok)) { $cmdHit = $true; break }
    }
    if ($cmdHit) {
        if ($obfHeavy) { Add-JFlag $flags 'High' 'Contains Windows command strings inside obfuscated code' }
        else { Add-JFlag $flags 'Med' 'Contains Windows command strings - can run scripts or change settings' }
    }
    if ($low.Contains('jnativehook')) { Add-JFlag $flags 'Med' 'Uses JNativeHook - global keyboard and mouse hook' }
    if ($res.ModId -and ($script:LegitModIds -contains $res.ModId.ToLowerInvariant())) {
        $danger = (@($flags | Where-Object { $_.Level -eq 'High' }).Count -gt 0) -or $obfHeavy
        if ($danger) { Add-JFlag $flags 'High' "Fake mod identity - claims to be '$($res.ModId)' (a known legit mod) but has dangerous code" }
    }

    if ($res.HasNative) { $res.Notes.Add('Contains native libraries (.dll / .so)') }
    if ($nested.Count -gt 0) {
        $res.Notes.Add(("Nested JARs ({0}): {1}" -f $nested.Count, (Join-Cap $nested.ToArray() 90)))
        if ($nested.Count -eq 1 -and $res.ClassCount -lt 3) { $res.Notes.Add("Hollow shell - only $($res.ClassCount) own class(es), wraps: " + $nested[0]) }
        foreach ($nj in $nested) {
            $b = [IO.Path]::GetFileNameWithoutExtension($nj)
            if ($b -notmatch '\d' -and $b -notmatch '^(?i)(com|org|net|io|dev|me|xyz|gg|app|lib|fabric|quilt|forge|neoforge)[_-]') {
                $res.Notes.Add("Nested JAR with no version: $nj"); break
            }
        }
    }
    return $res
}

function Resolve-JarVerdict {
    param($Scan, [bool]$IsVersion)
    $kw = @($Scan.Keywords); $cl = @($Scan.Clients); $fw = @($Scan.FlagWords)
    $hi = @($Scan.Flags | Where-Object { $_.Level -eq 'High' })
    $md = @($Scan.Flags | Where-Object { $_.Level -eq 'Med' })
    $obf = @($Scan.ObfFlags)
    $cat = 'Unknown'; $lvl = ''
    if ($cl.Count -gt 0) { $cat = 'Suspicious'; $lvl = 'High' }
    elseif ($hi.Count -gt 0) { $cat = 'Injection'; $lvl = 'High' }
    elseif ($kw.Count -gt 0 -or $fw.Count -gt 0) { $cat = 'Suspicious'; if (($kw.Count + $fw.Count) -ge 3) { $lvl = 'High' } else { $lvl = 'Med' } }
    elseif ($md.Count -gt 0) { $cat = 'Injection'; $lvl = 'Med' }
    elseif ($obf.Count -gt 0 -and -not $IsVersion) {
        $cat = 'Obfuscated'
        if (@($obf | Where-Object { $_ -match 'obfuscator|Heavy|Unicode|Fullwidth|Japanese|Numeric' }).Count -gt 0) { $lvl = 'Med' } else { $lvl = 'Low' }
    }
    elseif ($IsVersion) { $cat = 'Version' }
    return [PSCustomObject]@{ Category = $cat; Level = $lvl }
}

function Add-JFlag {
    param($List, [string]$Level, [string]$Text)
    $List.Add([PSCustomObject]@{ Level = $Level; Text = $Text })
}

function Get-KeywordHitsClient {
    param([string]$Text)
    return @(Get-AllHits $Text | Where-Object { $script:ClientSet.Contains($_) })
}

# ---------------------------------------------------- online databases -----
$script:ProjectCache = @{}
$script:ModrinthError = $null
$script:MegabaseDown = $false

function Get-ModrinthVersions {
    param([string[]]$Hashes)
    $map = @{}
    $script:ModrinthError = $null
    $uniq = @($Hashes | Where-Object { $_ } | ForEach-Object { $_.ToString().ToLowerInvariant() } | Select-Object -Unique)
    if ($uniq.Count -eq 0) { return $map }
    for ($i = 0; $i -lt $uniq.Count; $i += 100) {
        $end = [Math]::Min($i + 99, $uniq.Count - 1)
        $chunk = @($uniq[$i..$end])
        $body = (@{ hashes = $chunk; algorithm = 'sha1' } | ConvertTo-Json -Compress)
        try {
            $resp = Invoke-RestMethod -Uri 'https://api.modrinth.com/v2/version_files' -Method Post -Body $body -ContentType 'application/json' -Headers @{ 'User-Agent' = $script:UserAgent } -TimeoutSec 20 -ErrorAction Stop
            if ($resp) {
                foreach ($p in $resp.PSObject.Properties) { $map[$p.Name.ToLowerInvariant()] = $p.Value }
            }
        } catch {
            $code = 0
            try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { }
            if ($code -ne 404) { $script:ModrinthError = $_.Exception.Message }
        }
    }
    return $map
}

function Get-ModrinthProject {
    param([string]$ProjectId)
    if (-not $ProjectId) { return $null }
    if ($script:ProjectCache.ContainsKey($ProjectId)) { return $script:ProjectCache[$ProjectId] }
    $p = $null
    try {
        $p = Invoke-RestMethod -Uri ('https://api.modrinth.com/v2/project/' + [uri]::EscapeDataString($ProjectId)) -Headers @{ 'User-Agent' = $script:UserAgent } -TimeoutSec 12 -ErrorAction Stop
    } catch { $p = $null }
    $script:ProjectCache[$ProjectId] = $p
    return $p
}

function Get-MegabaseInfo {
    param([string]$Sha1)
    if (-not $Sha1) { return $null }
    foreach ($h in @($Sha1.ToLowerInvariant(), $Sha1.ToUpperInvariant())) {
        try {
            $r = Invoke-RestMethod -Uri ("https://megabase.vercel.app/api/query?hash=$h") -Method Get -TimeoutSec 6 -ErrorAction Stop -Headers @{ 'User-Agent' = $script:UserAgent }
            if ($r -and $r.error) { return $null }
            if ($r -and $r.data) { return $r.data }
            return $null
        } catch {
            $code = 0
            try { if ($_.Exception.Response) { $code = [int]$_.Exception.Response.StatusCode } } catch { }
            if ($code -eq 404) { return $null }
            $script:MegabaseDown = $true
            return $null
        }
    }
    return $null
}

# ------------------------------------------------------ mod folder scan ----
function New-JarResult {
    param([string]$Path, [string]$Folder, [string]$Kind, $Size, [string]$Sha1)
    return [PSCustomObject]@{
        FileName = [IO.Path]::GetFileName($Path); FilePath = $Path; Folder = $Folder; Kind = $Kind
        Size = $Size; Sha1 = $Sha1; Source = $null; ModTitle = ''
        Category = 'Unknown'; Level = ''
        Clients = @(); Keywords = @(); FlagWords = @(); FlagSamples = @(); Flags = @(); ObfFlags = @(); Notes = @()
        Loaded = $null; LoadedDetail = ''
    }
}

function Get-ModMatchTokens {
    param($R)
    $tokens = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $fn = [IO.Path]::GetFileNameWithoutExtension([string]$R.FileName)
    if ($fn) { [void]$tokens.Add($fn.ToLowerInvariant()) }
    $b = $fn
    for ($k = 0; $k -lt 4; $k++) {
        $nb = $b -replace '(?i)[-_.]v?\d[\w.+\-]*$', ''
        if ($nb -eq $b -or -not $nb) { break }
        $b = $nb
    }
    if ($b -and $b -ne $fn) { [void]$tokens.Add($b.ToLowerInvariant()) }
    foreach ($c in @($R.Clients)) {
        $cl = ([string]$c).ToLowerInvariant()
        if ($cl.Length -ge 4) { [void]$tokens.Add($cl) }
    }
    return @($tokens)
}

function Get-GameLogSummary {
    param($Layout)
    $logs = [System.Collections.Generic.List[object]]::new()
    $seen = @{}
    $runningDirs = @()
    foreach ($jp in @($script:JavaProcs)) {
        if ($jp.GameDir) { $runningDirs += ([string]$jp.GameDir).TrimEnd('\').ToLowerInvariant() }
    }
    $logDirs = [System.Collections.Generic.List[string]]::new()
    $seenDirs = @{}
    foreach ($mf in @($Layout.ModsFolders)) {
        $gd = Split-Path -Path $mf -Parent
        if (-not $gd) { continue }
        $k = $gd.ToLowerInvariant()
        if ($seenDirs.ContainsKey($k)) { continue }
        $seenDirs[$k] = $true
        $logDirs.Add($gd)
    }
    foreach ($gd in $logDirs) {
        foreach ($ln in @('latest.log', 'debug.log')) {
            $lp = Join-Path (Join-Path $gd 'logs') $ln
            if (-not (Test-Path -LiteralPath $lp)) { continue }
            $key = $lp.ToLowerInvariant()
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true
            $ids = [System.Collections.Generic.List[string]]::new()
            $files = [System.Collections.Generic.List[string]]::new()
            try {
                $fs = [IO.File]::Open($lp, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
                try {
                    $sr = New-Object IO.StreamReader($fs)
                    $fabric = $false
                    $n = 0
                    while ($null -ne ($line = $sr.ReadLine())) {
                        $n++
                        if ($n -gt 3000) { break }
                        if ($line.Length -gt 1500) { $line = $line.Substring(0, 1500) }
                        if ($line -match '(?i)Loading\s+\d+\s+mods') { $fabric = $true; continue }
                        if ($fabric) {
                            if ($line -match '^\s+-\s+(\S+)(?:\s+\S+)?\s*$') {
                                $id = $matches[1].Trim().ToLowerInvariant()
                                if ($id) { [void]$ids.Add($id) }
                                continue
                            }
                            if ($line -match '^\s+[|\\]--\s') { continue }
                            $fabric = $false
                        }
                        if ($line -match '(?i)Found mod file\s+"?(.+?)"?\s+of type') {
                            $mf2 = $matches[1].Trim()
                            [void]$files.Add($mf2.ToLowerInvariant())
                            [void]$files.Add(([IO.Path]::GetFileName($mf2)).ToLowerInvariant())
                            continue
                        }
                        if ($line -match '(?i)^\s*Mod File:\s*(.+?)\s*$') {
                            $mf2 = $matches[1].Trim()
                            [void]$files.Add($mf2.ToLowerInvariant())
                            [void]$files.Add(([IO.Path]::GetFileName($mf2)).ToLowerInvariant())
                            continue
                        }
                        if ($line -match '^\s*\|\s*[A-Z]{2,6}\s*\|\s*([A-Za-z0-9_.\-+]+)\s*\|') {
                            [void]$ids.Add($matches[1].ToLowerInvariant())
                        }
                    }
                } finally { $fs.Close() }
            } catch { continue }
            if ($ids.Count -eq 0 -and $files.Count -eq 0) { continue }
            $fi = Get-Item -LiteralPath $lp -ErrorAction SilentlyContinue
            $isCur = $false
            if ($fi -and ($runningDirs -contains $gd.ToLowerInvariant()) -and (((Get-Date) - $fi.LastWriteTime).TotalMinutes -lt 30)) { $isCur = $true }
            $logs.Add([PSCustomObject]@{ Path = $lp; GameDir = $gd; When = $(if ($fi) { $fi.LastWriteTime } else { $null }); IsCurrent = $isCur; ModIds = @($ids); ModFiles = @($files) })
        }
    }
    return @($logs)
}

function Find-LoadedModMatch {
    param($R, $Logs)
    $tokens = @(Get-ModMatchTokens -R $R)
    $fname = ([string]$R.FileName).ToLowerInvariant()
    foreach ($log in @($Logs)) {
        $hit = $null
        if (@($log.ModFiles) -contains $fname) { $hit = 'file ' + $R.FileName }
        if (-not $hit) {
            foreach ($id in @($log.ModIds)) {
                foreach ($t in $tokens) {
                    if ($t -eq $id) { $hit = 'mod id ' + $id; break }
                    if ($t.Length -ge 5 -and $id.StartsWith($t + '-')) { $hit = 'mod id ' + $id; break }
                }
                if ($hit) { break }
            }
        }
        if ($hit) {
            $runTxt = if ($log.IsCurrent) { 'game open now' } else { 'last run' }
            $when = if ($log.When) { ([datetime]$log.When).ToString('yyyy-MM-dd HH:mm') } else { '?' }
            return ("{0}, {1}, log time {2}" -f $hit, $runTxt, $when)
        }
    }
    return $null
}

function Invoke-ModsScan {
    param($Layout)
    Out-Section 'Minecraft mods analysis'
    $modJars = @($Layout.Jars)
    $verJars = @($Layout.VersionJars)

    if ($Layout.ModsFolders.Count -eq 0) {
        Out-Finding Info 'Mods' 'No mods folder found' 'Looked in the usual launcher folders. Use -ModsPath to scan a custom folder.'
    } else {
        foreach ($mf in $Layout.ModsFolders) { Out-Line ("  Mods folder: {0}" -f $mf) -Color 'DarkGray' }
    }
    Out-Line ("  Found {0} mod jar(s) and {1} version jar(s)" -f $modJars.Count, $verJars.Count) -Color 'White'
    if ($modJars.Count -eq 0 -and $verJars.Count -eq 0) { return $null }

    # 1. hashes (mod jars and version jars)
    $allToHash = @($modJars) + @($verJars)
    $i = 0
    foreach ($j in $allToHash) {
        $i++
        Write-ProgressLine ("[{0}/{1}] Hashing {2}" -f $i, $allToHash.Count, [IO.Path]::GetFileName($j.Path))
        $h = Get-FileHashes -Path $j.Path
        if ($h -and $h.Sha1) { $j.Sha1 = $h.Sha1; $j.Sha512 = $h.Sha512; $j.Size = $h.Size }
    }
    Clear-ProgressLine

    # 1b. official Minecraft client hashes, so real vanilla version jars are never deep scanned
    $officialByVer = @{}
    if ($verJars.Count -gt 0) {
        $man = $null
        try { $man = Invoke-RestMethod -Uri 'https://launchermeta.mojang.com/mc/game/version_manifest_v2.json' -Headers @{ 'User-Agent' = $script:UserAgent } -TimeoutSec 15 -ErrorAction Stop } catch { $man = $null }
        if ($man -and $man.versions) {
            $wantIds = @{}
            foreach ($vj in $verJars) { if ($vj.VersionName) { $wantIds[$vj.VersionName.ToLowerInvariant()] = $true } }
            $have = 0
            foreach ($mv in @($man.versions)) {
                $id = [string]$mv.id
                if ($id -and $wantIds.ContainsKey($id.ToLowerInvariant()) -and $mv.url) {
                    try {
                        $vmeta = Invoke-RestMethod -Uri $mv.url -Headers @{ 'User-Agent' = $script:UserAgent } -TimeoutSec 12 -ErrorAction Stop
                        if ($vmeta -and $vmeta.downloads -and $vmeta.downloads.client -and $vmeta.downloads.client.sha1) {
                            $officialByVer[$id.ToLowerInvariant()] = ([string]$vmeta.downloads.client.sha1).ToLowerInvariant()
                            $have++
                        }
                    } catch { }
                }
            }
            Out-Line ("  Mojang: official client hash known for {0} of {1} installed version(s)" -f $have, $wantIds.Count) -Color 'DarkGray'
        } else {
            Out-Line '  [ i] Could not read the Mojang version list (offline); version jars are checked by shape only' -Color 'DarkGray'
        }
    }

    # 2. Modrinth
    $mrVersions = @{}
    if ($modJars.Count -gt 0) {
        Write-ProgressLine 'Checking hashes on Modrinth...'
        $mrVersions = Get-ModrinthVersions -Hashes @($modJars | ForEach-Object { $_.Sha1 })
        Clear-ProgressLine
        if ($script:ModrinthError) {
            Out-Finding Info 'Mods' 'Modrinth lookup did not work (offline or blocked)' (Truncate-Text $script:ModrinthError 140)
        } else {
            $mrHit = @($modJars | Where-Object { $_.Sha1 -and $mrVersions.ContainsKey($_.Sha1) }).Count
            Out-Line ("  Modrinth: {0} of {1} mod hash(es) verified" -f $mrHit, $modJars.Count) -Color 'DarkGray'
        }
        $pidSeen = @{}; $i = 0
        foreach ($j in $modJars) {
            if (-not ($j.Sha1 -and $mrVersions.ContainsKey($j.Sha1))) { continue }
            $prid = [string]$mrVersions[$j.Sha1].project_id
            if ($prid -and -not $pidSeen.ContainsKey($prid)) {
                $pidSeen[$prid] = $true; $i++
                Write-ProgressLine "[$i] Reading Modrinth project info..."
                [void](Get-ModrinthProject -ProjectId $prid)
            }
        }
        if ($pidSeen.Count -gt 0) { Clear-ProgressLine }
    }

    # 3. Megabase for mods that Modrinth does not know
    $mbByPath = @{}
    $unknownMb = @($modJars | Where-Object { $_.Sha1 -and -not $mrVersions.ContainsKey($_.Sha1) })
    $mbCap = 40; $mbTried = 0
    foreach ($j in $unknownMb) {
        if ($mbTried -ge $mbCap -or $script:MegabaseDown) { break }
        $mbTried++
        Write-ProgressLine ("[{0}/{1}] Megabase lookup: {2}" -f $mbTried, [Math]::Min($mbCap, $unknownMb.Count), [IO.Path]::GetFileName($j.Path))
        $mb = Get-MegabaseInfo -Sha1 $j.Sha1
        if ($mb) { $mbByPath[$j.Path] = $mb }
    }
    if ($mbTried -gt 0) { Clear-ProgressLine }
    if ($script:MegabaseDown) { Out-Line '  [ i] Megabase did not answer; skipped the rest of those lookups' -Color 'DarkGray' }

    # 4. classify + deep scan
    $scanTotal = $modJars.Count + $verJars.Count
    $scanIdx = 0
    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($j in $modJars) {
        $R = New-JarResult -Path $j.Path -Folder $j.Folder -Kind 'mod' -Size $j.Size -Sha1 $j.Sha1
        $R.Source = Get-DownloadSource -Path $j.Path
        $ver = $null
        if ($j.Sha1 -and $mrVersions.ContainsKey($j.Sha1)) { $ver = $mrVersions[$j.Sha1] }
        $verified = $false; $forged = $false
        $baseCat = $null; $baseLvl = ''; $baseClients = @()

        if ($ver) {
            $proj = Get-ModrinthProject -ProjectId ([string]$ver.project_id)
            $title = if ($proj -and $proj.title) { [string]$proj.title } else { [string]$ver.name }
            $slug = if ($proj -and $proj.slug) { [string]$proj.slug } else { '' }
            $R.ModTitle = $title
            $expect = @()
            foreach ($f in @($ver.files)) {
                if ($f.hashes -and $f.hashes.sha1 -and ([string]$f.hashes.sha1).ToLowerInvariant() -eq $j.Sha1) {
                    if ($f.hashes.sha512) { $expect += ([string]$f.hashes.sha512).ToLowerInvariant() }
                }
            }
            if ($expect.Count -gt 0 -and $j.Sha512 -and ($expect -notcontains $j.Sha512)) { $forged = $true }
            else { $verified = $true }
            $ch = @(Get-KeywordHitsClient ($title + ' ' + $slug))
            if ($verified -and $ch.Count -gt 0) { $baseCat = 'Suspicious'; $baseLvl = 'High'; $baseClients = $ch }
        } elseif ($mbByPath.ContainsKey($j.Path)) {
            $mb = $mbByPath[$j.Path]
            $mbName = if ($mb.name) { [string]$mb.name } else { '' }
            $R.ModTitle = $mbName
            $ch = @(Get-KeywordHitsClient $mbName)
            if ($ch.Count -gt 0) { $baseCat = 'Suspicious'; $baseLvl = 'High'; $baseClients = $ch }
            else { $verified = $true }
        }

        # Every jar is opened and looked into, also the hash-verified ones. A real
        # mod published on Modrinth can still add cheat modules, and a cheat jar
        # does not need a known name: its class names and text are checked for
        # flagged words (anchor, crystal, macro, ...) and known module names.
        $scanIdx++
        Write-ProgressLine ("Scanning {0}/{1}: {2}" -f $scanIdx, $scanTotal, $R.FileName)
        $scan = Invoke-JarDeepScan -Path $j.Path
        $scanModId = if ($scan.Ok) { [string]$scan.ModId } else { '' }
        if ($scan.Error -and -not $scan.Ok) {
            if ($verified -and -not $baseCat) {
                $R.Category = 'Verified'
                $R.Notes = @('Hash verified, but the jar could not be opened: ' + (Truncate-Text $scan.Error 120))
            } else {
                $R.Category = 'Failed'; $R.Level = 'Med'
                $R.Notes = @('Could not open jar: ' + (Truncate-Text $scan.Error 120))
            }
        } else {
            # A hash-verified mod is the real file from Modrinth / Megabase. For it,
            # a flagged word counts only when it is in a class name of the mod itself
            # (not in text, bundled libraries or textures). Unknown jars use all words.
            if ($verified) {
                $nameWords = @($scan.NameWords)
                $scan.FlagWords = @($scan.FlagWords | Where-Object { $nameWords -contains $_ })
                $scan.FlagSamples = @($scan.FlagSamples | Where-Object { $s = [string]$_; $w = $s.Substring(0, [Math]::Max(1, $s.IndexOf(':'))).Trim(); ($nameWords -contains $w) -and ($s -match '^[^:]+: class ') })
            }
            $R.Keywords = @($scan.Keywords)
            $R.Clients = @(@($baseClients) + @($scan.Clients) | Select-Object -Unique)
            $R.FlagWords = @($scan.FlagWords); $R.FlagSamples = @($scan.FlagSamples)
            $R.Flags = @($scan.Flags); $R.ObfFlags = @($scan.ObfFlags); $R.Notes = @($scan.Notes)
            if (@($R.Clients).Count -gt 0) { $R.Category = 'Suspicious'; $R.Level = 'High' }
            else {
                $v = Resolve-JarVerdict -Scan $scan -IsVersion $false
                $R.Category = $v.Category; $R.Level = $v.Level
            }
            if ($forged) {
                $msg = "Forged file - SHA-1 matches '$($R.ModTitle)' on Modrinth, but SHA-512 does not"
                $R.Flags = @([PSCustomObject]@{ Level = 'High'; Text = $msg }) + @($R.Flags)
                $R.Category = 'Suspicious'; $R.Level = 'High'
            }
            if ($baseCat -and $R.Category -ne 'Suspicious') {
                $R.Category = $baseCat; $R.Level = $baseLvl
            }
            if ($verified -and -not $baseCat -and $R.Category -ne 'Suspicious') {
                $R.Category = 'Verified'; $R.Level = ''
            }
        }
        if (Test-AllowedMod -Texts @($R.FileName, $R.ModTitle, $scanModId)) {
            $R.Category = 'Allowed'; $R.Level = ''
            $R.Clients = @(); $R.Keywords = @(); $R.FlagWords = @(); $R.FlagSamples = @()
            $R.Flags = @(); $R.ObfFlags = @(); $R.Notes = @()
            $R.Loaded = $null; $R.LoadedDetail = ''
        }
        $results.Add($R)
    }

    # 5. version jars (keywords and injection only, no obfuscation maths)
    $verResults = [System.Collections.Generic.List[object]]::new()
    $verClean = 0
    foreach ($j in $verJars) {
        $R = New-JarResult -Path $j.Path -Folder $j.Folder -Kind 'version' -Size $j.Size -Sha1 $j.Sha1
        $vkey = if ($j.VersionName) { $j.VersionName.ToLowerInvariant() } else { '' }
        $offSha = $null
        if ($vkey -and $officialByVer.ContainsKey($vkey)) { $offSha = $officialByVer[$vkey] }
        if ($offSha -and $j.Sha1 -and $j.Sha1 -eq $offSha) { $verClean++; continue }
        $stdMain = $false
        $vjson = Join-Path $j.Folder ($j.VersionName + '.json')
        if (Test-Path -LiteralPath $vjson) {
            try {
                $vmeta = Get-Content -LiteralPath $vjson -Raw -ErrorAction Stop | ConvertFrom-Json
                $mc = [string]$vmeta.mainClass
                if (-not $mc -or $mc -eq 'net.minecraft.client.main.Main' -or $mc -match '(?i)fabric|quilt|knot|launchwrapper|modlauncher|bootstraplauncher|forge|liteloader|ornithe') { $stdMain = $true }
            } catch { }
        }
        if (-not $offSha -and $stdMain) { $verClean++; continue }
        $scanIdx++
        Write-ProgressLine ("Scanning {0}/{1}: {2}" -f $scanIdx, $scanTotal, $R.FileName)
        $scan = Invoke-JarDeepScan -Path $j.Path -SkipObf
        if ($scan.Error -and -not $scan.Ok) {
            $R.Category = 'Failed'; $R.Level = 'Med'
            $R.Notes = @('Could not open jar: ' + (Truncate-Text $scan.Error 120))
            $verResults.Add($R)
        } else {
            $R.Keywords = @($scan.Keywords); $R.Clients = @($scan.Clients); $R.Flags = @($scan.Flags); $R.Notes = @($scan.Notes)
            $R.FlagWords = @($scan.FlagWords); $R.FlagSamples = @($scan.FlagSamples)
            $v = Resolve-JarVerdict -Scan $scan -IsVersion $true
            $R.Category = $v.Category; $R.Level = $v.Level
            if ($R.Category -eq 'Version') { $R.Category = 'VersionCustom'; $R.Level = 'Low' }
            $verResults.Add($R)
        }
    }
    if ($scanTotal -gt 0) { Clear-ProgressLine }

    # 6. was a flagged mod loaded in the last game run? (Minecraft logs)
    $gameLogs = @()
    try { $gameLogs = @(Get-GameLogSummary -Layout $Layout) } catch { $gameLogs = @() }
    if ($gameLogs.Count -gt 0) {
        foreach ($R in $results) {
            if ($R.Category -ne 'Suspicious' -and $R.Category -ne 'Injection') { continue }
            $m = $null
            try { $m = Find-LoadedModMatch -R $R -Logs $gameLogs } catch { $m = $null }
            if ($m) { $R.Loaded = $true; $R.LoadedDetail = $m } else { $R.Loaded = $false }
        }
    }

    return [PSCustomObject]@{ Mods = $results; VersionFlagged = $verResults; VerClean = $verClean; VerTotal = $verJars.Count; ModTotal = $modJars.Count; Logs = $gameLogs }
}

# ------------------------------------------------------------ report ------
function Write-ResultCard {
    param($R)
    switch ($R.Category) {
        'Suspicious' { $tag = 'SUSPICIOUS'; $col = 'Red'; $bar = 'DarkRed' }
        'Injection'  { $tag = 'INJECTION';  $col = 'Magenta'; $bar = 'DarkMagenta' }
        'Obfuscated' { $tag = 'OBFUSCATED'; $col = 'Yellow'; $bar = 'DarkYellow' }
        default { return }
    }
    $lvlTxt = if ($R.Level) { " [$($R.Level.ToUpper())]" } else { '' }
    Out-Line ''
    Out-Line ('  ' + ('-' * 74)) -Color $bar
    $hdr = "  [{0}]{1} {2}   ({3})" -f $tag, $lvlTxt, $R.FileName, (Format-Size $R.Size)
    if ($R.Category -eq 'Suspicious') { Out-Bold $hdr }
    elseif ($R.Category -eq 'Injection') { Out-Bold $hdr -Back DarkMagenta }
    else { Out-Line $hdr -Color $col }
    Out-Line ("  Path: {0}" -f $R.FilePath) -Color 'DarkGray'
    if ($R.ModTitle) { Out-Line ("  Project: {0}" -f $R.ModTitle) -Color 'DarkGray' }
    if ($R.Source) { Out-Line ("  Source : {0}" -f $R.Source) -Color 'DarkGray' }
    if ($R.Loaded -eq $true) { Out-Line ("  Loaded : YES - {0}" -f $R.LoadedDetail) -Color 'Red' }
    elseif ($R.Loaded -eq $false) { Out-Line '  Loaded : no - not seen in the game log' -Color 'Yellow' }
    if (@($R.Clients).Count -gt 0) { Out-Line ("  Client : {0}" -f (@($R.Clients) -join ', ')) -Color 'Red' }
    if (@($R.Keywords).Count -gt 0) {
        Out-Line ("  Keywords ({0}): {1}" -f @($R.Keywords).Count, (Join-Cap @($R.Keywords) 88)) -Color 'Yellow'
    }
    if (@($R.FlagWords).Count -gt 0) {
        Out-Line ("  Flag words ({0}): {1}" -f @($R.FlagWords).Count, (Join-Cap @($R.FlagWords) 88)) -Color 'Yellow'
        foreach ($s in @($R.FlagSamples | Select-Object -First 4)) { Out-Line ("    - {0}" -f (Truncate-Text $s 100)) -Color 'DarkYellow' }
    }
    if (@($R.Flags).Count -gt 0) {
        foreach ($f in @($R.Flags)) {
            $fc = if ($f.Level -eq 'High') { 'Red' } else { 'Yellow' }
            Out-Line ("    [{0}] {1}" -f $f.Level.ToUpper(), $f.Text) -Color $fc
        }
    }
    if (@($R.ObfFlags).Count -gt 0) {
        Out-Line '  Obfuscation signs:' -Color 'DarkYellow'
        foreach ($o in @($R.ObfFlags | Select-Object -First 10)) { Out-Line ("    - {0}" -f $o) -Color 'DarkYellow' }
    }
    if (@($R.Notes).Count -gt 0) {
        foreach ($n in @($R.Notes | Select-Object -First 5)) { Out-Line ("    note: {0}" -f $n) -Color 'DarkGray' }
    }
    Out-Line ('  ' + ('-' * 74)) -Color $bar
}

function Show-ModsReport {
    param($Out)
    $all = @($Out.Mods) + @($Out.VersionFlagged)
    $verified = @($all | Where-Object { $_.Category -eq 'Verified' })
    $allowed = @($all | Where-Object { $_.Category -eq 'Allowed' })
    $unknown = @($all | Where-Object { $_.Category -eq 'Unknown' })
    $failed = @($all | Where-Object { $_.Category -eq 'Failed' })
    $susp = @($all | Where-Object { $_.Category -eq 'Suspicious' } | Sort-Object @{ Expression = { if ($_.Level -eq 'High') { 0 } else { 1 } } }, FileName)
    $inj = @($all | Where-Object { $_.Category -eq 'Injection' } | Sort-Object @{ Expression = { if ($_.Level -eq 'High') { 0 } else { 1 } } }, FileName)
    $obf = @($all | Where-Object { $_.Category -eq 'Obfuscated' } | Sort-Object @{ Expression = { if ($_.Level -eq 'Med') { 0 } else { 1 } } }, FileName)

    $cheat = @($all | Where-Object { $_.Kind -eq 'mod' -and ($_.Category -eq 'Suspicious' -or ($_.Category -eq 'Injection' -and $_.Level -eq 'High')) } | Sort-Object FileName)
    $gameLogs = @($Out.Logs)
    $loadedCheat = @($cheat | Where-Object { $_.Loaded -eq $true })
    Out-Line ''
    $qaBar = '=' * 74
    $qaCol = if ($cheat.Count -gt 0) { 'Red' } else { 'Green' }
    Out-Line $qaBar -Color $qaCol
    if ($cheat.Count -gt 0) {
        Out-Bold ("  >>> CHEATS FOUND IN MODS FOLDER: {0} <<<" -f $cheat.Count)
        foreach ($r in ($cheat | Select-Object -First 12)) {
            Out-Bold ("    > {0}   [{1} {2}]" -f $r.FileName, $r.Category, $r.Level) -Back DarkRed
        }
        if ($cheat.Count -gt 12) { Out-Bold ("    ... and {0} more" -f ($cheat.Count - 12)) -Back DarkRed }
    } else {
        Out-Line '  CHEATS FOUND IN MODS FOLDER: 0' -Color 'Green'
    }
    if ($gameLogs.Count -eq 0) {
        Out-Line '  LAUNCHED IN LAST GAME RUN  : unknown - no Minecraft game log found' -Color 'Yellow'
    } elseif ($loadedCheat.Count -gt 0) {
        Out-Bold ("  >>> LAUNCHED IN LAST GAME RUN: YES - {0} cheat mod(s) were loaded <<<" -f $loadedCheat.Count)
        foreach ($r in $loadedCheat) { Out-Bold ("    > {0}   ({1})" -f $r.FileName, $r.LoadedDetail) -Back DarkRed }
    } else {
        Out-Line '  LAUNCHED IN LAST GAME RUN  : no flagged mod was loaded' -Color 'Green'
    }
    if ($gameLogs.Count -gt 0) {
        $logPaths = @($gameLogs | ForEach-Object { $_.Path } | Select-Object -Unique)
        Out-Line ("  Game logs checked ({0}): {1}" -f $logPaths.Count, (Join-Cap $logPaths 140)) -Color 'DarkGray'
    }
    Out-Line $qaBar -Color $qaCol

    if ($verified.Count -gt 0) {
        Out-Line ''
        Out-Line ("  VERIFIED MODS ({0}) - hash matches Modrinth / Megabase" -f $verified.Count) -Color 'Green'
        Out-Line ('  ' + ('-' * 70)) -Color 'DarkGreen'
        foreach ($r in ($verified | Sort-Object FileName)) {
            $title = if ($r.ModTitle) { $r.ModTitle } else { $r.FileName }
            Out-Line ("  [ok] {0,-36} {1}" -f (Truncate-Text $title 36), (Truncate-Text $r.FileName 34)) -Color 'Gray'
        }
        Add-Finding Ok 'Mods' ("{0} mod(s) verified by file hash" -f $verified.Count)
    }

    if ($allowed.Count -gt 0) {
        Out-Line ''
        Out-Line ("  ALLOWED MODS ({0}) - allowed by staff (sage macros / optimizers)" -f $allowed.Count) -Color 'Green'
        Out-Line ('  ' + ('-' * 70)) -Color 'DarkGreen'
        foreach ($r in ($allowed | Sort-Object FileName)) {
            $title = if ($r.ModTitle) { $r.ModTitle } else { $r.FileName }
            Out-Line ("  [ok] {0,-36} {1}" -f (Truncate-Text $title 36), (Truncate-Text $r.FileName 34)) -Color 'Gray'
        }
        Add-Finding Ok 'Mods' ("{0} allowed mod(s) - sage macros / optimizers" -f $allowed.Count)
    }

    foreach ($r in $susp) {
        Write-ResultCard -R $r
        $area = if ($r.Kind -eq 'version') { 'Versions' } else { 'Mods' }
        $sev = if ($r.Level -eq 'High') { 'Bad' } else { 'Warn' }
        $why = @()
        if (@($r.Clients).Count -gt 0) { $why += ('cheat client: ' + (@($r.Clients) -join ', ')) }
        if (@($r.Keywords).Count -gt 0) { $why += ('keywords (' + @($r.Keywords).Count + '): ' + (Join-Cap @($r.Keywords) 60)) }
        if (@($r.FlagWords).Count -gt 0) { $why += ('flag words (' + @($r.FlagWords).Count + '): ' + (Join-Cap @($r.FlagWords) 60)) }
        $detail = ($why -join ' | ')
        if (@($r.Notes).Count -gt 0) { $detail = ($detail + "`n" + (@($r.Notes) -join ' | ')).Trim() }
        Add-Finding $sev $area ("{0} - suspicious [{1}]" -f $r.FileName, $r.Level.ToUpper()) $detail.Trim()
    }

    foreach ($r in $inj) {
        Write-ResultCard -R $r
        $area = if ($r.Kind -eq 'version') { 'Versions' } else { 'Mods' }
        $sev = if ($r.Level -eq 'High') { 'Bad' } else { 'Warn' }
        $ftext = @($r.Flags | ForEach-Object { $_.Text })
        if (@($r.Keywords).Count -gt 0) { $ftext += ('keywords: ' + (Join-Cap @($r.Keywords) 50)) }
        Add-Finding $sev $area ("{0} - injection / bypass signs [{1}]" -f $r.FileName, $r.Level.ToUpper()) ($ftext -join "`n")
    }

    foreach ($r in $obf) {
        Write-ResultCard -R $r
        $area = if ($r.Kind -eq 'version') { 'Versions' } else { 'Mods' }
        Add-Finding Warn $area ("{0} - obfuscated code [{1}]" -f $r.FileName, $r.Level.ToUpper()) ((@($r.ObfFlags) | Select-Object -First 4) -join "`n")
    }

    foreach ($r in $failed) {
        $area = if ($r.Kind -eq 'version') { 'Versions' } else { 'Mods' }
        Out-Line ''
        Out-Line ("  [!!] Could not scan {0}" -f $r.FileName) -Color 'Yellow'
        foreach ($n in @($r.Notes)) { Out-Line ("       {0}" -f $n) -Color 'DarkGray' }
        Add-Finding Warn $area ("Could not scan {0}" -f $r.FileName) (@($r.Notes) -join ' ')
    }

    if ($unknown.Count -gt 0) {
        Out-Line ''
        Out-Line ("  UNKNOWN MODS ({0}) - not in any database, no cheat signs found" -f $unknown.Count) -Color 'Yellow'
        Out-Line ('  ' + ('-' * 70)) -Color 'DarkYellow'
        foreach ($r in ($unknown | Sort-Object FileName)) {
            $src = if ($r.Source) { $r.Source } else { 'unknown' }
            Out-Line ("  [ ?] {0,-42} {1,-15} {2}" -f (Truncate-Text $r.FileName 42), (Truncate-Text $src 15), (Format-Size $r.Size)) -Color 'Gray'
        }
        Out-Line '        Ask where each unknown mod came from before you trust it.' -Color 'DarkYellow'
        Add-Finding Info 'Mods' ("{0} unknown mod(s) - not in Modrinth or Megabase" -f $unknown.Count)
    }

    if ($Out.VerTotal -gt 0) {
        $verCustom = @($Out.VersionFlagged | Where-Object { $_.Category -eq 'VersionCustom' })
        $verReal = @($Out.VersionFlagged | Where-Object { $_.Category -ne 'VersionCustom' })
        Out-Line ''
        Out-Line ("  VERSION JARS: {0} checked, {1} official/known, {2} flagged" -f $Out.VerTotal, $Out.VerClean, $verReal.Count) -Color 'DarkGray'
        Add-Finding Ok 'Versions' ("{0} version jar(s) checked, {1} official/known" -f $Out.VerTotal, $Out.VerClean)
        foreach ($r in $verCustom) {
            Out-Line ("  [ !] Version jar does not match the official file: {0}" -f $r.FilePath) -Color 'Yellow'
            Add-Finding Warn 'Versions' ("Version jar does not match the official Mojang file: {0}" -f $r.FileName) ("Path: " + $r.FilePath)
        }
    }
}

# --------------------------------------------------- summary and main ----
function Show-Banner {
    $line = '=' * 78
    Out-Line $line -Color 'DarkCyan'
    Out-Line '  SAGE SS  -  Minecraft screen share analyzer' -Color 'Cyan'
    Out-Line '  Checks system tampering, mods, versions and running Java.' -Color 'DarkCyan'
    Out-Line ("  Version {0}   |   Read-only: nothing on this PC is changed" -f $script:Version) -Color 'DarkGray'
    Out-Line $line -Color 'DarkCyan'
    Out-Line '  PC name and Windows user: hidden (not saved, not sent)' -Color 'White'
    $adm = if ($script:IsAdmin) { 'yes' } else { 'no (limited checks)' }
    Out-Line ("  Time: {0}   Admin: {1}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'), $adm) -Color 'White'
    if (-not $script:IsAdmin) { Out-Line '  [ i] Security log and Prefetch checks work best in an admin window.' -Color 'Yellow' }
    if ($Pin) { Out-Line ("  PIN: {0}   The full scan report will be sent to staff." -f $Pin) -Color 'Yellow' }
    elseif ($script:FreeScan) { Out-Line ("  FREE SCAN: 1 per PC. Player: {0}. The report will be sent to the staff dashboard." -f $script:FreePlayer) -Color 'Yellow' }
}

function Invoke-SelfElevate {
    if ($script:IsAdmin -or $NoElevate -or $env:SAGESS_TEST) { return }
    $psArgs = $null
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) {
        $psArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
        if ($ModsOnly) { $psArgs += ' -ModsOnly' }
        if ($SystemOnly) { $psArgs += ' -SystemOnly' }
        if ($NoReport) { $psArgs += ' -NoReport' }
        if ($ModsPath) { $psArgs += " -ModsPath `"$ModsPath`"" }
        if ($ReportPath) { $psArgs += " -ReportPath `"$ReportPath`"" }
        if ($Pin) { $psArgs += " -Pin $Pin" }
        if ($Token) { $psArgs += " -Token $Token" }
    } elseif ($script:SelfUrl -and $script:SelfUrl -notmatch 'USER/REPO') {
        $psArgs = "-NoProfile -ExecutionPolicy Bypass -Command `"Invoke-Expression (Invoke-RestMethod '$($script:SelfUrl)')`""
        if ($Pin) { $psArgs = "-NoProfile -ExecutionPolicy Bypass -Command `"& ([scriptblock]::Create((Invoke-RestMethod '$($script:SelfUrl)'))) -Pin $Pin`"" }
        elseif ($Token) { $psArgs = "-NoProfile -ExecutionPolicy Bypass -Command `"& ([scriptblock]::Create((Invoke-RestMethod '$($script:SelfUrl)'))) -Token $Token`"" }
    }
    if (-not $psArgs) { return }
    Write-Host '  Asking for administrator rights. A new Command Prompt window will open...' -ForegroundColor Yellow
    try {
        Start-Process -FilePath 'cmd.exe' -ArgumentList ('/k powershell.exe ' + $psArgs) -Verb RunAs | Out-Null
        exit
    } catch {
        Write-Host '  Administrator rights were not granted. Continuing with limited checks.' -ForegroundColor Yellow
    }
}

function Test-ScanPin {
    param([string]$ScanPin)
    $url = ($script:PinServer.TrimEnd('/') + '/api/pin?pin=' + [Uri]::EscapeDataString($ScanPin))
    try {
        $r = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 20 -ErrorAction Stop
        if (-not $r.valid) { return @{ Ok = $false; Message = 'This PIN is not valid or has expired. Ask staff for a new PIN.' } }
        if ($r.used) { return @{ Ok = $false; Message = 'This PIN was already used. Ask staff for a new PIN.' } }
        return @{ Ok = $true; Message = '' }
    } catch {
        return @{ Ok = $false; Message = ('Could not reach the staff server: ' + $_.Exception.Message) }
    }
}

function Send-PinReport {
    param([string]$ScanPin, [string]$ReportText, [string]$Verdict, [int]$Highs, [int]$Warns)
    $payload = @{
        pin = $ScanPin
        report = (Protect-ReportText $ReportText)
        verdict = $Verdict
        highs = $Highs
        warns = $Warns
        version = $script:Version
    }
    $body = $payload | ConvertTo-Json -Depth 3 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    $uri = ($script:PinServer.TrimEnd('/') + '/api/upload')
    return Invoke-RestMethod -Uri $uri -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -TimeoutSec 90 -ErrorAction Stop
}

function Get-PcId {
    # A stable ID for this PC (hash of the Windows MachineGuid). Used to allow 1 free scan per PC.
    $raw = ''
    try {
        $mg = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Cryptography' -Name MachineGuid -ErrorAction Stop).MachineGuid
        if ($mg) { $raw = [string]$mg }
    } catch { }
    if (-not $raw) { $raw = ($env:COMPUTERNAME + '|' + $env:PROCESSOR_IDENTIFIER) }
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($raw.Trim().ToLowerInvariant()))
        return (-join ($hash | ForEach-Object { $_.ToString('x2') })).Substring(0, 32)
    } finally { $sha.Dispose() }
}

function Test-FreeScan {
    param([string]$Mid, [string]$PlayerToken)
    $url = ($script:PinServer.TrimEnd('/') + '/api/free?mid=' + [Uri]::EscapeDataString($Mid) + '&token=' + [Uri]::EscapeDataString($PlayerToken))
    try {
        $r = Invoke-RestMethod -Uri $url -Method Get -TimeoutSec 20 -ErrorAction Stop
        if (-not $r.available) { return @{ Ok = $false; Message = 'This PC already used its free scan. Ask staff for a scan code (-Pin CODE).' } }
        return @{ Ok = $true; Message = ''; Player = [string]$r.player }
    } catch {
        $status = 0
        try { if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode } } catch { }
        if ($status -eq 401) { return @{ Ok = $false; Message = 'Your player login is not valid any more. Log in on the website and copy your scan line again.' } }
        return @{ Ok = $false; Message = ('Could not reach the staff server: ' + $_.Exception.Message) }
    }
}

function Send-FreeReport {
    param([string]$Mid, [string]$PlayerToken, [string]$ReportText, [string]$Verdict, [int]$Highs, [int]$Warns)
    $payload = @{
        mid = $Mid
        token = $PlayerToken
        report = (Protect-ReportText $ReportText)
        verdict = $Verdict
        highs = $Highs
        warns = $Warns
        version = $script:Version
    }
    $body = $payload | ConvertTo-Json -Depth 3 -Compress
    $bytes = [Text.Encoding]::UTF8.GetBytes($body)
    $uri = ($script:PinServer.TrimEnd('/') + '/api/free')
    return Invoke-RestMethod -Uri $uri -Method Post -Body $bytes -ContentType 'application/json; charset=utf-8' -TimeoutSec 90 -ErrorAction Stop
}

function Show-Summary {
    param($ModOut)
    Out-Section 'Summary'
    $cheatMods = @(); $loadedMods = @(); $loadTxt = 'n/a'
    if ($ModOut) {
        $mods = @($ModOut.Mods)
        Out-Line ("  Mods scanned      : {0}" -f $mods.Count) -Color 'White'
        Out-Line ("    Verified        : {0}" -f @($mods | Where-Object { $_.Category -eq 'Verified' }).Count) -Color 'Green'
        Out-Line ("    Allowed         : {0}  (sage macros / optimizers)" -f @($mods | Where-Object { $_.Category -eq 'Allowed' }).Count) -Color 'Green'
        Out-Line ("    Unknown         : {0}" -f @($mods | Where-Object { $_.Category -eq 'Unknown' }).Count) -Color 'Yellow'
        Out-Line ("    Suspicious      : {0}" -f @($mods | Where-Object { $_.Category -eq 'Suspicious' }).Count) -Color 'Red'
        Out-Line ("    Injection signs : {0}" -f @($mods | Where-Object { $_.Category -eq 'Injection' }).Count) -Color 'Magenta'
        Out-Line ("    Obfuscated      : {0}" -f @($mods | Where-Object { $_.Category -eq 'Obfuscated' }).Count) -Color 'Yellow'
        Out-Line ("    Unreadable      : {0}" -f @($mods | Where-Object { $_.Category -eq 'Failed' }).Count) -Color 'Yellow'
        $verFlagged = @($ModOut.VersionFlagged | Where-Object { $_.Category -ne 'VersionCustom' }).Count
        Out-Line ("  Version jars      : {0} checked, {1} official/known, {2} flagged" -f $ModOut.VerTotal, $ModOut.VerClean, $verFlagged) -Color 'White'
        $cheatMods = @($mods | Where-Object { $_.Category -eq 'Suspicious' -or ($_.Category -eq 'Injection' -and $_.Level -eq 'High') })
        $loadedMods = @($cheatMods | Where-Object { $_.Loaded -eq $true })
        if (@($ModOut.Logs).Count -eq 0) { $loadTxt = 'unknown (no game log)' } else { $loadTxt = [string]$loadedMods.Count }
        $cheatCol = if ($cheatMods.Count -gt 0) { 'Red' } else { 'Green' }
        $loadCol = if ($loadedMods.Count -gt 0) { 'Red' } elseif ($loadTxt -like 'unknown*') { 'Yellow' } else { 'Green' }
        if ($cheatMods.Count -gt 0) { Out-Bold ("  >>> Cheat mods in mods folder : {0} <<<" -f $cheatMods.Count)
        } else { Out-Line ("  Cheat mods in mods folder : {0}" -f $cheatMods.Count) -Color $cheatCol }
        if ($loadedMods.Count -gt 0) { Out-Bold ("  >>> Loaded in last game run : {0} - YES <<<" -f $loadTxt) }
        else { Out-Line ("  Loaded in last game run    : {0}" -f $loadTxt) -Color $loadCol }
    }
    $bad = @($script:Findings | Where-Object { $_.Severity -eq 'Bad' })
    $warn = @($script:Findings | Where-Object { $_.Severity -eq 'Warn' })
    Out-Line ("  High findings: {0}   Warnings: {1}" -f $bad.Count, $warn.Count) -Color 'White'

    # Cheats running at this moment: cheat processes, cheat DLLs / classes inside the
    # open game, and flagged mods loaded in the game that is open right now.
    $launched = [System.Collections.Generic.List[object]]::new()
    $seenL = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($a in $script:ActiveCheats) {
        if ($seenL.Add($a.Name + '|' + $a.Where)) { $launched.Add($a) }
    }
    if ($ModOut -and @($script:JavaProcs).Count -gt 0) {
        foreach ($r in @($loadedMods)) {
            foreach ($h in @(Get-AllHits $r.FileName)) {
                if ($seenL.Add($h + '|loaded in game')) { $launched.Add([PSCustomObject]@{ Name = $h; Where = 'loaded in game' }) }
            }
        }
    }
    $launchHot = ($launched.Count -gt 0)
    if ($launchHot) {
        $parts = @($launched | Select-Object -First 10 | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Where })
        $lTxt = ($parts -join ', ')
        if ($launched.Count -gt 10) { $lTxt += (', +{0} more' -f ($launched.Count - 10)) }
        $launchLine = "  >>> CHEATS CURRENTLY LAUNCHED: {0} - {1} <<<" -f $launched.Count, $lTxt
    } else {
        $launchLine = '  CHEATS CURRENTLY LAUNCHED: 0'
    }

    Out-Section 'Findings to review'
    if ($bad.Count -eq 0 -and $warn.Count -eq 0) {
        Out-Line '  No high or medium findings. Unknown mods still need a quick look.' -Color 'Green'
    } else {
        foreach ($f in $bad) {
            Out-Bold ("  [HIGH]  {0}: {1}" -f $f.Area, $f.Title) -Back DarkRed
            if ($f.Detail) {
                $first = @($f.Detail -split "`n")[0]
                Out-Line ("          {0}" -f (Truncate-Text $first 140)) -Color 'DarkGray'
            }
        }
        foreach ($f in $warn) {
            Out-Line ("  [WARN]  {0}: {1}" -f $f.Area, $f.Title) -Color 'Yellow'
            if ($f.Detail) {
                $first = @($f.Detail -split "`n")[0]
                Out-Line ("          {0}" -f (Truncate-Text $first 140)) -Color 'DarkGray'
            }
        }
    }

    Out-Line ''
    $line = '=' * 78
    if ($bad.Count -gt 0) {
        Out-Line $line -Color 'Red'
        Out-Bold ("  >>> VERDICT: EVIDENCE FOUND - {0} high finding(s), {1} warning(s) <<<" -f $bad.Count, $warn.Count)
        Out-Line '  Review every item marked HIGH or WARN before you decide anything.' -Color 'White'
        if ($ModOut) { Out-Line ("  Mods folder: {0} cheat mod(s)   |   Loaded in last game run: {1}" -f $cheatMods.Count, $loadTxt) -Color 'White' }
        if ($launchHot) { Out-Bold $launchLine } else { Out-Line $launchLine -Color 'Green' }
        Out-Line $line -Color 'Red'
    } elseif ($warn.Count -gt 0) {
        Out-Line $line -Color 'Yellow'
        Out-Line ("  VERDICT: NEEDS MANUAL REVIEW - {0} warning(s), no high findings" -f $warn.Count) -Color 'Yellow'
        Out-Line '  Look at the warnings one by one. A warning alone is not proof.' -Color 'White'
        if ($ModOut) { Out-Line ("  Mods folder: {0} cheat mod(s)   |   Loaded in last game run: {1}" -f $cheatMods.Count, $loadTxt) -Color 'White' }
        if ($launchHot) { Out-Bold $launchLine } else { Out-Line $launchLine -Color 'Green' }
        Out-Line $line -Color 'Yellow'
    } else {
        Out-Line $line -Color 'Green'
        Out-Line '  VERDICT: NO CHEAT EVIDENCE FOUND' -Color 'Green'
        Out-Line '  No high or medium findings.' -Color 'White'
        if ($ModOut) { Out-Line ("  Mods folder: {0} cheat mod(s)   |   Loaded in last game run: {1}" -f $cheatMods.Count, $loadTxt) -Color 'White' }
        if ($launchHot) { Out-Bold $launchLine } else { Out-Line $launchLine -Color 'Green' }
        Out-Line $line -Color 'Green'
    }
}

# ------------------------------------------------------------- main -------
$script:StartTime = Get-Date

# Run from Command Prompt only.
if (-not $env:SAGESS_TEST -and -not (Test-StartedFromCmd)) {
    $line = '=' * 78
    Write-Host ''
    Write-Host $line -ForegroundColor Red
    Write-Host '  SAGE SS runs from Command Prompt (cmd.exe) only.' -ForegroundColor Red
    Write-Host '  Open Command Prompt and paste the SageSS command there.' -ForegroundColor Yellow
    Write-Host $line -ForegroundColor Red
    Write-Host ''
    exit 1
}

# Every scan needs either a one-time code from staff (-Pin), or a player login
# for the 1 free scan per PC (-Token). (SAGESS_TEST skips this for local tests.)
$script:FreeScan = $false
$script:FreeMid = ''
$script:FreeToken = ''
$script:FreePlayer = ''
if (-not $env:SAGESS_TEST) {
    if ($Pin) {
        $Pin = $Pin.Trim().ToUpperInvariant()
        $pinOk = $false
        if (-not $script:PinServer) { Write-Host '  The scan code server is not set up yet. Ask staff.' -ForegroundColor Red }
        elseif ($Pin -notmatch '^[A-HJ-NP-Z2-9]{8}$') { Write-Host '  This scan code is not the right format (8 letters and numbers). Check the line from staff.' -ForegroundColor Red }
        else {
            $chk = Test-ScanPin -ScanPin $Pin
            if ($chk.Ok) { $pinOk = $true }
            else { Write-Host ('  ' + $chk.Message) -ForegroundColor Red }
        }
        if (-not $pinOk) { Write-Host '  Scan not started.' -ForegroundColor Yellow; exit 1 }
    } elseif ($Token) {
        if (-not $script:PinServer) {
            Write-Host '  The scan server is not set up yet. Ask staff.' -ForegroundColor Red
            exit 1
        }
        $script:FreeToken = $Token.Trim()
        $script:FreeMid = Get-PcId
        $freeChk = Test-FreeScan -Mid $script:FreeMid -PlayerToken $script:FreeToken
        if (-not $freeChk.Ok) {
            Write-Host ''
            Write-Host ('  ' + $freeChk.Message) -ForegroundColor Red
            Write-Host '  Scan not started.' -ForegroundColor Yellow
            Write-Host ''
            exit 1
        }
        $script:FreePlayer = [string]$freeChk.Player
        $script:FreeScan = $true
    } else {
        Write-Host ''
        Write-Host '  SageSS needs a scan line.' -ForegroundColor Red
        Write-Host '  Free scan: log in at https://sage.sagess.workers.dev, copy your scan line, and paste it in Command Prompt.' -ForegroundColor Yellow
        Write-Host '  Or ask staff for their scan line with -Pin CODE.' -ForegroundColor Yellow
        Write-Host ''
        exit 1
    }
}

$script:IsAdmin = Test-Admin
if (-not $script:IsAdmin) { Invoke-SelfElevate }
$script:IsAdmin = Test-Admin

$script:JavaProcs = @()
try { $script:JavaProcs = @(Get-JavaProcesses) } catch { }

Show-Banner

$layout = $null
if (-not $SystemOnly) { try { $layout = Get-MinecraftLayout -ExtraMods $ModsPath } catch { $layout = $null } }

$modOut = $null
if (-not $ModsOnly) {
    Invoke-SystemInfo
    Invoke-ServiceChecks
    Invoke-RegistryChecks
    Invoke-InstalledAppsCheck
    Invoke-StartupChecks
    Invoke-EventChecks
    Invoke-UsnJournalCheck
    Invoke-PrefetchCheck
    Invoke-PrefetchContentCheck
    Invoke-RecycleBinCheck
    Invoke-HistoryCheck
    Invoke-UserFolderCheck
    Invoke-ExecutionTrailCheck
    Invoke-BrowserHistoryCheck
    Invoke-NetworkTraceCheck
    Invoke-DefenderExclusionCheck
    Invoke-ArchiveCheck
    Invoke-WmiPersistenceCheck
    Invoke-JumpListCheck
    Invoke-ShellTraceCheck
    Invoke-DialogMruCheck
    Invoke-BookmarkCheck
    Invoke-ProcessChecks -Layout $layout
    Invoke-InjectionCheck
    Invoke-FilelessCheck
    Invoke-EnvironmentCheck
    Invoke-ExecutionBackupCheck
    Invoke-UsbHistoryCheck
    Invoke-StreamsCheck
    Invoke-InputSoftwareCheck
    Invoke-SignatureCheck
}

if (-not $SystemOnly -and $layout) {
    Invoke-MinecraftChecks -Roots $layout.Roots -Layout $layout
    Invoke-AccountCheck -Roots $layout.Roots
    Invoke-HardlinkCheck -Layout $layout
    Invoke-LauncherArgsCheck -Roots $layout.Roots
    Invoke-CrashRecordCheck -Roots $layout.Roots
    $modOut = Invoke-ModsScan -Layout $layout
    if ($modOut) { Show-ModsReport -Out $modOut }
}

Show-Summary -ModOut $modOut

if (-not $NoReport) {
    try {
        $rpath = $ReportPath
        if (-not $rpath) {
            $desk = [Environment]::GetFolderPath('Desktop')
            if (-not $desk -or -not (Test-Path -LiteralPath $desk)) { $desk = $env:USERPROFILE }
            $rpath = Join-Path $desk ("SageSS-{0}-{1}.txt" -f $env:COMPUTERNAME, (Get-Date).ToString('yyyyMMdd-HHmmss'))
        }
        $rdir = [IO.Path]::GetDirectoryName($rpath)
        if ($rdir -and -not (Test-Path -LiteralPath $rdir)) { [void](New-Item -ItemType Directory -Path $rdir -Force) }
        Add-ReportLine ''
        Add-ReportLine ("Report created: {0}" -f (Get-Date).ToString('yyyy-MM-dd HH:mm:ss'))
        Add-ReportLine 'This tool gives evidence, not proof. Review flagged items by hand.'
        Set-Content -LiteralPath $rpath -Value $script:Report -Encoding UTF8 -ErrorAction Stop
        # Show the real save path to the player only. It is not added to the report.
        Write-Host ''
        Write-Host ("  Report saved: {0}" -f $rpath) -ForegroundColor Cyan
        Write-Host '  Send this file to staff if the scan cannot upload. Personal info is already removed from it.' -ForegroundColor DarkGray
    } catch {
        Out-Line ("  Could not save report: {0}" -f $_.Exception.Message) -Color 'Yellow'
    }
}

if ($Pin -or $script:FreeScan) {
    $badCount = @($script:Findings | Where-Object { $_.Severity -eq 'Bad' }).Count
    $warnCount = @($script:Findings | Where-Object { $_.Severity -eq 'Warn' }).Count
    $verdictTxt = if ($badCount -gt 0) { 'EVIDENCE FOUND' } elseif ($warnCount -gt 0) { 'NEEDS MANUAL REVIEW' } else { 'NO CHEAT EVIDENCE FOUND' }
}

if ($Pin) {
    Out-Line ''
    Out-Line ("  Sending report to staff (PIN {0})..." -f $Pin) -Color 'Cyan'
    try {
        $sent = Send-PinReport -ScanPin $Pin -ReportText ($script:Report -join "`r`n") -Verdict $verdictTxt -Highs $badCount -Warns $warnCount
        if ($sent -and $sent.ok) { Out-Line '  Report sent to staff. You can close this window.' -Color 'Green' }
        else { Out-Line '  The server did not confirm the upload. Send the saved report file to staff by hand.' -Color 'Yellow' }
    } catch {
        Out-Line ("  Upload failed: {0}" -f $_.Exception.Message) -Color 'Red'
        Out-Line '  Send the saved report file to staff by hand instead.' -Color 'Yellow'
    }
}
elseif ($script:FreeScan) {
    Out-Line ''
    Out-Line '  Sending free scan report to the staff dashboard...' -Color 'Cyan'
    try {
        $sent = Send-FreeReport -Mid $script:FreeMid -PlayerToken $script:FreeToken -ReportText ($script:Report -join "`r`n") -Verdict $verdictTxt -Highs $badCount -Warns $warnCount
        if ($sent -and $sent.ok) { Out-Line '  Free scan report sent. This PC has used its 1 free scan. You can close this window.' -Color 'Green' }
        else { Out-Line '  The server did not confirm the upload. Send the saved report file to staff by hand.' -Color 'Yellow' }
    } catch {
        Out-Line ("  Upload failed: {0}" -f $_.Exception.Message) -Color 'Red'
        Out-Line '  Send the saved report file to staff by hand instead.' -Color 'Yellow'
    }
}

Out-Line ("  Scan took {0:N1} seconds." -f ((Get-Date) - $script:StartTime).TotalSeconds) -Color 'DarkGray'
Out-Line ''
Out-Line '  Evidence, not proof. Check every flagged item by hand.' -Color 'DarkGray'
if (-not $NoPause) {
    try { Write-Host ''; Read-Host '  Press Enter to exit' | Out-Null } catch { }
}









