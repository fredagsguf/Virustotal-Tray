# VirusTotal Tray

A small Windows app for [VirusTotal](https://www.virustotal.com). It waits in the notification area, usually under the hidden-icons arrow. Give it a file, a URL or an IP address, and it shows what the VirusTotal engines say.

It is one native `.exe` of about 1 MB, written in Rust. There is no installer, browser window or other runtime. It follows your Windows theme and accent colour, and uses the Mica background on Windows 11 22H2 and later.

| Dark | Light |
|---|---|
| ![A flagged file in the dark theme](docs/dark.png) | ![Recent scans in the light theme](docs/light.png) |

## Disclaimer

This project is not affiliated with, endorsed by, or sponsored by VirusTotal. VirusTotal is a separate service. This app only calls the public VirusTotal API. The owl is this app's mark, not the VirusTotal logo.

The app does not include an API key. You create a free VirusTotal account, copy the API key from that account, and paste it into the app yourself. Lookups and uploads then run with your key, on your account.

**Files, URLs and IP addresses you submit are added to the VirusTotal community dataset. Do not scan secrets or private documents.**

## What you need

- 64-bit Windows 10 or 11
- A free API key from [virustotal.com/gui/my-apikey](https://www.virustotal.com/gui/my-apikey)
- HTTPS access to `www.virustotal.com`

## Download

Get `VirusTotal-Tray.exe` from the [latest release](https://github.com/fredagsguf/Virustotal-Tray/releases/latest). It is portable: put it in a folder where it can stay and run it. To update, quit the app and replace the file.

### If Windows blocks it

The exe is not code-signed yet, so Windows does not know who made it. What to do depends on the message.

**"Windows protected your PC"** (SmartScreen): choose **More info**, then **Run anyway**. If that button is missing, right-click the exe, open **Properties**, tick **Unblock** and choose **OK**.

**Smart App Control blocked it, and there is no "Run anyway"** (Windows 11): Windows [cannot allow a single app](https://support.microsoft.com/en-us/windows/smart-app-control-frequently-asked-questions-285ea03d-fa88-4d56-882e-6698afdb7003) past Smart App Control. The app only runs while it is off:

1. Open **Windows Security** > **App & browser control** > **Smart App Control settings**.
2. Choose **Off**, then start the exe again.

This lowers the protection of the whole PC, not only for this app. If you would rather keep it on, do not use the app until there is a signed version. With recent Windows updates you can turn Smart App Control on again in the same place, but it then blocks this app again. Some PCs must be reset first, for example if optional diagnostic data is off. Read Microsoft's page above before you change it.

**Microsoft Defender reports a virus or threat**: do not run the file, and do not add an exclusion for it. Delete it, download it again from the release page, and [open an issue](https://github.com/fredagsguf/Virustotal-Tray/issues) with the name of the threat if it happens again.

To check that your download is the published file, compare this with the `.sha256` file on the release page:

```powershell
Get-FileHash .\VirusTotal-Tray.exe
```

## Run

Start the exe. The first time, it asks for your API key.

- Click the owl to open or hide the window. Right-click it for the menu. Middle-click selects the next scan.
- Closing the window keeps the app in the tray. **Quit** is in the tray menu.
- Drop files on the window or on the `.exe`, or pass paths as arguments. Only one copy runs; a second start hands its files to the first.
- `--tray` starts without opening the window. **Start with Windows** uses it.

## Scan

| To scan | Do this |
|---|---|
| Files | **Scan file**, drag and drop, or copy them in File Explorer and press Ctrl+V |
| A URL or an IP address | Type or paste it in the field and press Enter. `example.com/path` is sent as `https://` |

Files run one at a time. The app hashes each file (SHA-256) and looks for an existing report. Only a file that VirusTotal does not know is uploaded. It asks before it uploads more than **200 MB**, and refuses more than **650 MB**, which is VirusTotal's limit. The app then asks for the result every 20 seconds until the engines finish.

The free API allows only a few requests per minute. If you reach the limit, wait a minute and scan again.

**Rescan** asks VirusTotal to analyse the item again. The old report stays visible until the new one arrives, for up to 15 minutes. **Recent** keeps the last 40 scans.

## Keys

| Key | Action |
|---|---|
| S, Ctrl+O | Pick files |
| U | Go to the URL field |
| Ctrl+V / Ctrl+C | Scan copied files or text / copy the hash, URL or IP address |
| Left, Right, H, L | Previous or next scan |
| Up, Down, J, K | Scroll |
| Tab, Enter | Move between controls and use them |
| Esc | Leave the field or Settings, then hide the window |

## Settings

- **API key**: Windows encrypts it for your account (DPAPI). Another user, or another PC, cannot open it.
- **Watch Downloads**: scans new files in your Downloads folder, but not in its subfolders. Unknown files are uploaded, so this is off until you turn it on.
- **Notify when flagged**: a notification if a watched download is malicious or suspicious.
- **Start with Windows**: adds a shortcut to your Startup folder. If you move the `.exe`, start it once from the new place.

## Files the app writes

| Path | Contents |
|---|---|
| `%APPDATA%\VirusTotal-Tray\settings.json` | Encrypted API key and the switches |
| `%LOCALAPPDATA%\VirusTotal-Tray\history.json` | The last 40 scans |
| `%LOCALAPPDATA%\VirusTotal-Tray\tray.log` | Errors |

## Coming from version 1

Version 1 was a PowerShell script with an Edge window. Quit it before you start version 2. Your key, settings and history carry over. Version 2 deletes the leftover `edge` and `inbox` folders and generated icons in `%LOCALAPPDATA%\VirusTotal-Tray`.

## Build

With [Rust](https://rustup.rs) on Windows:

```bat
cargo build --release
```

The result is `target\release\virustotal-tray.exe`. GitHub Actions builds it too, for every push to `main`. To publish a release, set the version in `Cargo.toml`, then push a tag with the same version, such as `v2.0.1`. `cargo test` also works on Linux and macOS, because everything outside `src/win` is platform-neutral.

To try the app without using your quota, run the mock API and a build that accepts another address:

```bat
start python tools\mock_vt.py 8099
set VT_TRAY_API=http://127.0.0.1:8099/api/v3
cargo run --features dev
```

## Credits

Icons: [Fluent UI System Icons](https://github.com/microsoft/fluentui-system-icons), © Microsoft, MIT License.
