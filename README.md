# SageSS - Minecraft screen share analyzer

One PowerShell script that staff run on a player's PC during a screen share.
It is read-only. It does not change or delete anything. With `-Pin` it also sends the report to the staff dashboard (see below).

## What it checks

**System**
- Boot time, clock vs internet time, drives
- Services (event log, task scheduler, prefetch, defender, firewall, ...)
- Registry: prefetch off, CMD blocked, Defender off, Winlogon changed, ...
- Startup entries and non-Microsoft scheduled tasks
- Event log: logs cleared (104 / 1102), USN journal deleted (3079), time changed (4616), boots, devices
- Windows Defender detections
- Prefetch: hidden / read-only / duplicate files, cheat-named programs
- Prefetch content: last run times, run count and every file the program loaded (also Windows 10/11 compressed prefetch); flags cheat-named files it touched and host programs (rundll32, regsvr32, mshta, powershell, ...) that ran a file from a user folder
- USN journal: recently deleted file names (last 14 days), flags deleted cheat-named files and shows recently deleted jar / mods files
- Recycle Bin: recovers original file names and delete times from `$I` files
- PowerShell history: flags delete / clear / download / cheat commands
- Cheat findings are printed in bold white on a red background, so they stand out in the console
- Recent files, Desktop, Downloads, Documents, Temp
- Cheat launcher programs (exe / msi / dll) in Desktop / Downloads / Documents: checks the file details inside the program too, so a renamed launcher is still found; cheat client data folders in AppData and Temp
- Installed programs list, exe paths of running programs, loose jar/exe files in the Minecraft folder, top-level folders on all drives
- Programs that were run: UserAssist, MUI cache and AppCompat store (shows cheat programs that were started, with the last run time, even if the file was deleted later)
- Browser history and downloads (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox): cheat sites and cheat file downloads
- Hosts file and DNS cache: cheat website names
- Defender exclusions: cheat-named paths or programs Defender was told to ignore; Defender threat history (earlier HackTool / cheat detections)
- Archives (zip / jar / mrpack) in Desktop, Downloads and Documents: cheat file names inside the archive
- WMI event subscriptions (hidden auto-start)
- Jump lists and Recent shortcuts: paths of files opened from Explorer / the taskbar, plus the RecentDocs registry key
- Run dialog (Win+R) and typed Explorer paths: cheat names and risky commands (Java agent, inject, jar)
- File dialog history (`ComDlg32`): files picked in open / save boxes
- Browser bookmarks (Chrome, Edge, Brave, Vivaldi, Chromium)
- Crash reports: Windows Error Reporting archive / queue, crash dumps, Minecraft `crash-reports`
- Running processes and Java: `-javaagent`, `-agentpath`, `-noverify`, `--gameDir`, `--version`
- Java injection: `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`, `JAVA_OPTS`, `JVM_OPTS` with agent flags; DLLs loaded into the game from user folders (AppData, Temp, Downloads, ...)
- Fileless: PowerShell script block log (4104) commands that download, hide, inject or disable Defender
- Hardlinks: mod files linked to another path (`fsutil hardlink list`)
- Injected clients in the running game: DLL modules loaded into the Java process, and all class names loaded inside the game (jcmd), so a client that is injected with no mod jar is still found

**Minecraft**
- Finds every install: official, Prism, MultiMC, Modrinth App (all profiles), CurseForge (all instances), profile gameDirs, running game
- Top block: "CHEATS FOUND IN MODS FOLDER: N" and "LAUNCHED IN LAST GAME RUN: ..." - reads the Minecraft game log (`latest.log`) and shows which flagged mods were actually loaded (Fabric mod list, Forge / NeoForge mod files). The same line is added to the VERDICT.
- Cheat client folders, cheat config names, cheat keywords in `latest.log` / `debug.log` and in older logs from the last 8 sessions
- In-game `command_history.txt`: cheat names and cheat-client dot-commands (lines that start with `.`)
- Launcher settings (`launcher_profiles.json`, Prism / MultiMC `instance.cfg`, Modrinth `profile.json`): cheat keywords and `-javaagent` / `-agentlib` / `-agentpath` Java arguments
- Deep file sweep: jar / exe / dll files anywhere in the Minecraft folder (depth 4) outside mods, versions and libraries
- `versions`: cheat client versions, non-standard `mainClass`, version jars compared with the official Mojang client hash (real vanilla jars are skipped)
- Mods: SHA-1 lookup on Modrinth and Megabase, SHA-512 forgery check, deep scan of every jar (also hash-verified mods):
  - flagged words inside the jar files: class names, file names and text are searched for cheat-module words like anchor, crystal, macro, aura, aimbot, aim assist, trigger bot, air place, auto mace, shield breaker, autoclicker, scaffold, xray, esp and more (vanilla names like `respawn_anchor` / `end_crystal` are ignored). A class named `AnchorManager` or a string `Crystal Aura` is enough to flag the jar, even when the mod name and file name look clean
  - cheat client names (including Prestige / Prestige Launcher, NeuroClient, Rise Client) and 170+ cheat module names (case and fullwidth Unicode proof, e.g. `ＡｕｔｏＴｏｔｅｍ`)
  - injection signs: `Runtime.exec`, `ProcessBuilder`, HTTP download, HTTP POST exfil, Discord webhooks, JVM attach API, Base64 + `defineClass`, native libs, Windows command strings
  - obfuscation stats: numeric / unicode / fullwidth / kana / single-letter / gibberish names, `a/b/c` packages, known cheat obfuscators
  - fake mod identity, nested jars, download source (Zone.Identifier)
- Allowed mods: sage-macros (file name, id `sagemacros` or title), totemcounter and optimizers (file name, id or title with `optimizer` / `optimiser`) are listed under ALLOWED MODS and are never counted as cheat mods. Crash report lines that mention an allowed mod are skipped.
- A plain text report is saved to the Desktop at the end

## Usage

**Run it from Command Prompt (`cmd.exe`) only.** If the tool is started from a PowerShell window or another host, it stops and shows a message.

Each PC gets 1 free scan with a free player login. Staff scans need a one-time code from staff.

Privacy: the tool removes personal info (Windows user name, PC name, user folder paths, IP addresses, MAC addresses, email addresses) from the report before it is saved or sent. The server removes it again. The dashboard shows only the player login name, the verdict and the findings. The server does not store IP addresses.

1. Staff open the dashboard: https://sage.sagess.workers.dev/staff (staff key, kept on the staff PC). Website: https://sage.sagess.workers.dev
2. Press **Create PIN** and add the player's name.
3. Send the player the command line the dashboard shows. It has `-Pin CODE` at the end.
4. The player pastes it in Command Prompt. The scan runs and sends the report to the dashboard.

```bat
powershell -NoProfile -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((Invoke-RestMethod 'https://sage.sagess.workers.dev/SageSS.ps1'))) -Pin ABCD2345"
```

Without a code, the tool needs `-Token` from a player login. A code works once and expires after 7 days.

When the tool needs admin rights, it opens a new Command Prompt window and runs itself there.

Local use (type this in Command Prompt, from the folder with `SageSS.ps1`):

```bat
powershell -NoProfile -ExecutionPolicy Bypass -File SageSS.ps1
```

Switches: `-ModsOnly`, `-SystemOnly`, `-NoReport`, `-NoElevate`, `-NoPause`, `-ModsPath "D:\mc\mods"`, `-ReportPath "C:\out.txt"`, `-Pin CODE`, `-Token PLAYERTOKEN`.

## Free scan (1 per PC, player login)

- The player makes a free account on the website (username + password). The site shows their scan line with `-Token` (their personal token).
- Run the tool with `-Token`. It asks the server if this PC still has its free scan and if the token is valid.
- After the scan, the report is sent to the dashboard under **Free scans** with the player name, and the PC is marked as used.
- A second run on the same PC is refused. A staff PIN works on any PC.

## PIN mode (like Ocean)

- The player pastes the line in Command Prompt. The scanner checks the PIN, runs the scan, and sends the report to the dashboard.
- The code server is `https://sage.sagess.workers.dev` (Cloudflare Worker + D1). Code is in `cloud/worker.js`.
- A PIN works once and expires after 7 days.
- The dashboard shows the verdict (evidence found / needs review / no cheat evidence), the high and warning counts, and the full report.
- The player sees that the report will be sent to staff. The report is saved on the Desktop too.
- See `cloud/README.md` for the server details.

## Notes

- Needs Windows PowerShell 5.1 or PowerShell 7.
- Admin gives more checks (Security log, Prefetch). The script asks for admin itself.
- Internet is used only to read Modrinth / Megabase hashes and to compare the clock.
- The result is evidence, not proof. Check every flagged item by hand.
