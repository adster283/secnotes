---
title: "PHP Webshell, php-cgi Argument Injection & Child Shell Hunt"
date: 2026-12-18
category: "Threat Hunt"
severity: "critical"
lookback: "14d"
summary: "Dedicated PHP post-exploitation hunt detecting php.exe / php-cgi.exe / php-fpm spawning OS shells, CVE-2024-4577 argument injection flags (-d allow_url_include / auto_prepend_file), and newly dropped .php webshells in webroots."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceFileEvents"]
cve: ["CVE-2024-4577", "PHP-Webshell"]
mitre: ["T1505.003", "T1190", "T1059"]
tags: ["kql", "php", "php-cgi", "php-fpm", "webshell", "rce", "web-server", "defender-xdr"]
---

Dedicated **PHP** post-exploitation and webshell hunt focused strictly on PHP worker processes (`php.exe`, `php-cgi.exe`, `php-fpm`, `php`) — catches OS command execution via `system()`/`shell_exec()`, CVE-2024-4577 `php-cgi` argument injection, and `.php` / `.phtml` / `.phar` webshell writes inside web directories.

## Query — PHP-Webshell-and-CGI-RCE-Hunt

```kql
// Dedicated PHP Webshell, php-cgi RCE & Child Shell Hunt (Defender XDR)
let Lookback = 14d;
let PhpProcs = dynamic(["php.exe", "php-cgi.exe", "php-win.exe", "php", "php-fpm", "php-cgi"]);
let ShellChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe",
    "certutil.exe", "bitsadmin.exe", "curl.exe", "mshta.exe", "sh", "bash", "dash", "curl", "wget", "nc", "ncat", "python", "python3"
]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where InitiatingProcessFileName in~ (PhpProcs) and FileName in~ (ShellChildren)
    | project Timestamp, DeviceName, Signal = "PHP spawned OS shell/recon",
              AccountName, Parent = InitiatingProcessFileName, Process = FileName,
              CommandLine = ProcessCommandLine
),
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where FileName in~ (PhpProcs)
    | where ProcessCommandLine has_any ("allow_url_include", "auto_prepend_file", "php://input", "base64_decode", "eval(", "passthru(", "shell_exec(")
    | project Timestamp, DeviceName, Signal = "Suspicious PHP CLI / php-cgi injection",
              AccountName, Parent = InitiatingProcessFileName, Process = FileName,
              CommandLine = ProcessCommandLine
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where FileName endswith ".php" or FileName endswith ".phtml" or FileName endswith ".phar"
    | where FolderPath has_any ("wwwroot", "htdocs", "public_html", "/var/www", "/srv/www", "wp-content/uploads")
    | where InitiatingProcessFileName in~ (PhpProcs) or InitiatingProcessFileName in~ ("w3wp.exe", "httpd.exe", "httpd", "apache2", "nginx")
    | project Timestamp, DeviceName, Signal = "PHP file written to webroot by web worker",
              AccountName = InitiatingProcessAccountName, Parent = InitiatingProcessFileName,
              Process = FileName, CommandLine = strcat(FolderPath, "\\", FileName)
)
| order by Timestamp desc
```
