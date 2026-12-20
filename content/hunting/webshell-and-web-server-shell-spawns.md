---
title: "Webshell & Web Server Shell-Spawn Hunt (IIS, Apache, Tomcat, NGINX, PHP, Java)"
date: 2026-12-17
category: "Threat Hunt"
lookback: "14d"
summary: "High-fidelity detection for active web server exploitation and webshells — catches w3wp.exe, httpd, nginx, tomcat, php-cgi, and java web workers spawning OS shells or reconnaissance/downloader binaries."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceFileEvents"]
severity: "critical"
mitre: ["T1505.003", "T1190", "T1059"]
tags: ["kql", "webshell", "iis", "apache", "nginx", "php", "tomcat", "rce", "web-server"]
---

One of the highest signal-to-noise hunts in blue-team defense: web server worker processes almost never legitimately spawn interactive shells, `whoami`, `net user`, or downloaders.

```kql
// Name: Webshell-and-Web-Server-Shell-Spawns
// Sources: DeviceProcessEvents, DeviceFileEvents
let Lookback = 14d;
let WebParents = dynamic([
    "w3wp.exe", "httpd.exe", "httpd", "apache2", "nginx.exe", "nginx",
    "php.exe", "php-cgi.exe", "php-fpm", "tomcat9.exe", "tomcat10.exe",
    "caddy.exe", "caddy", "node.exe", "java.exe", "java"
]);
let ShellChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "net.exe", "net1.exe",
    "nltest.exe", "ipconfig.exe", "systeminfo.exe", "certutil.exe", "bitsadmin.exe",
    "rundll32.exe", "mshta.exe", "wscript.exe", "cscript.exe", "curl.exe",
    "sh", "bash", "dash", "zsh", "nc", "ncat", "socat", "wget", "curl", "id", "uname"
]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where InitiatingProcessFileName in~ (WebParents)
    | where FileName in~ (ShellChildren)
    // Reduce noisy dev-workstation Java/Node builds: focus on web/server contexts or recon commands
    | where InitiatingProcessFileName !in~ ("java.exe", "java", "node.exe")
        or InitiatingProcessFolderPath has_any ("tomcat", "jetty", "jboss", "wildfly", "confluence", "jira", "inetpub", "wwwroot", "/var/www", "/opt/")
        or ProcessCommandLine has_any ("whoami", "net user", "certutil", "curl ", "wget ", "-enc", "/dev/tcp", "base64", "chmod +x")
    | project Timestamp, DeviceName, AccountName,
              Signal = "Web Server Spawned Shell / Recon",
              Parent = InitiatingProcessFileName,
              Artifact = FileName,
              Detail = strcat("Cmd: ", substring(ProcessCommandLine, 0, 260), " | ParentCmd: ", substring(InitiatingProcessCommandLine, 0, 140))
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("FileCreated", "FileModified")
    | where FolderPath has_any ("\\inetpub\\wwwroot\\", "\\htdocs\\", "/var/www/", "/usr/share/nginx/", "\\webapps\\")
    | where FileName endswith ".aspx" or FileName endswith ".ashx" or FileName endswith ".php" or FileName endswith ".jsp" or FileName endswith ".jspx"
    | where InitiatingProcessFileName in~ (WebParents) or InitiatingProcessFileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe", "curl.exe", "certutil.exe")
    | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName,
              Signal = "Webshell Script Dropped in Webroot",
              Parent = InitiatingProcessFileName,
              Artifact = FileName,
              Detail = strcat("Path: ", FolderPath, " | SHA256: ", SHA256)
)
| order by Timestamp desc
```
