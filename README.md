# SharePoint ToolShell hunt (Velociraptor)

A free, read-only [Velociraptor](https://docs.velociraptor.app/) hunt for SharePoint **ToolShell** exploitation (CVE-2025-49704, CVE-2025-49706, CVE-2025-53770, CVE-2025-53771) and the follow-on activity of **Storm-2603** (Warlock / GOLD SALEM ransomware).

Built by the [TSV Group](https://tsvgroup.co) incident response team from a real ToolShell to ransomware case.

| | |
|---|---|
| Script | `hunt_toolshell.vql` |
| Version | 1.0 |
| SHA-256 | `90b59d9d8030d95217c495a14e3c960a9dff783bc01d183c8a716a900981738b` |
| Runs on | Windows SharePoint 2013 / 2016 / 2019 / Subscription Edition servers, and any Windows server in the same estate |
| Artifact | `Custom.TSV.SharePoint.ToolShellHunt.yaml` |
## What it checks

Every result row carries a `Check` column:

| Check | What it looks for |
|---|---|
| `1-webshells` | Known ToolShell web shell names (`spinstall0.aspx` and variants, `debug_dev.js`, `info3.aspx`, `ghostfile*.aspx`) and anything recently written into `LAYOUTS`, with SHA-256 and the first 2 KB |
| `2-iis-log-hits` | `ToolPane.aspx` with a `SignOut.aspx` referer, and requests for the dropped shells |
| `3-iis-modules` | Unsigned or suspicious DLLs in `inetsrv`, `bin`, `ISAPI` and Temporary ASP.NET Files |
| `4-w3wp-children` | Processes started by `w3wp.exe` right now |
| `5-defender-tamper` | Defender policy keys, exclusions and service start type |
| `6-tooling` | PsExec, Mimikatz, procdump, rclone, SharpHound, Rubeus, AdFind and similar on disk |
| `7a` / `7b` | Scheduled tasks written since `SinceDate`, and services running from user, temp or web paths |
| `8a` to `8c` | SQL Server logs, `xp_cmdshell` / failed logins / sysadmin changes in ERRORLOG, and recent `.bak` / `.trn` files |
| `9-ransom-markers` | `.x2anylock` files and the Warlock ransom note |

## Safety

Read-only. It collects, parses and hashes. It changes nothing on the endpoint.

## How to run

**As an artifact (recommended).** In the Velociraptor GUI open *View Artifacts*, *Add an Artifact*, paste `Custom.TSV.SharePoint.ToolShellHunt.yaml` and save. Then collect it from one client, or start a hunt across all Windows clients. Set `SinceDate` to a little before your suspected first exploitation (default `2025-07-01`).

**Offline, on one server:**
```powershell
velociraptor.exe --definitions . artifacts collect Custom.TSV.SharePoint.ToolShellHunt --format jsonl > toolshell.jsonl
```

**As raw VQL:** `hunt_toolshell.vql` holds the same query with `SinceDate` at the top. Paste it into a client notebook.

## Reading the results

- Any `1-webshells` row with `KNOWN-TOOLSHELL-NAME`, or a `2-iis-log-hits` row, means exploitation was attempted. A `200` on `ToolPane.aspx` followed by a request for a dropped page means it worked.
- ToolShell's first goal is the ASP.NET **machine key**. If you were hit, rotate the machine keys and restart IIS after patching. Patching alone does not change them.
- Rows in `6` and `9` mean you are past initial access. Treat it as an incident.

## Need help?

If the output shows signs of compromise, or you want a second pair of eyes on it, the [TSV Group](https://tsvgroup.co) incident response team can help: [tsvgroup.co](https://tsvgroup.co).

## License

MIT. See [LICENSE](LICENSE). Provided as is, without warranty. Test it on a non-production system first where you can, and follow your own change process.
