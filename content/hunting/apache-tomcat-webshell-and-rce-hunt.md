---
title: "Apache HTTPD & Tomcat Webshell, JSP Drop & RCE Hunt"
date: 2026-12-18
category: "Threat Hunt"
severity: "critical"
lookback: "14d"
summary: "Dedicated Apache HTTPD and Apache Tomcat post-exploitation hunt catching httpd/apache2/tomcat/java spawning OS shells and .jsp/.jspx/.war webshell drops in webapps."
platform: ["Defender XDR", "Sentinel"]
tables: ["DeviceProcessEvents", "DeviceFileEvents"]
cve: ["Apache-Tomcat-Webshell"]
mitre: ["T1505.003", "T1190", "T1059"]
tags: ["kql", "apache", "httpd", "tomcat", "jsp", "war", "webshell", "web-server", "defender-xdr"]
---

Dedicated **Apache HTTPD & Apache Tomcat** post-exploitation hunt focusing strictly on `httpd`, `apache2`, and Tomcat `java`/`tomcat*.exe` worker spawns plus `.jsp` / `.jspx` / `.war` webshell deployments.

## Query — Apache-Tomcat-Webshell-Hunt

```kql
// Dedicated Apache HTTPD & Tomcat Webshell / RCE Hunt (Defender XDR)
let Lookback = 14d;
let ApacheProcs = dynamic(["httpd.exe", "httpd", "apache2", "tomcat8.exe", "tomcat9.exe", "tomcat10.exe"]);
let ShellChildren = dynamic([
    "cmd.exe", "powershell.exe", "pwsh.exe", "whoami.exe", "certutil.exe",
    "sh", "bash", "dash", "curl", "wget", "nc", "ncat", "python", "python3", "perl"
]);
union
(
    DeviceProcessEvents
    | where Timestamp > ago(Lookback)
    | where (InitiatingProcessFileName in~ (ApacheProcs)
             or (InitiatingProcessFileName in~ ("java.exe", "java") and InitiatingProcessCommandLine has_any ("catalina", "tomcat")))
    | where FileName in~ (ShellChildren)
    | project Timestamp, DeviceName, Signal = "Apache/Tomcat spawned OS shell",
              AccountName, Parent = InitiatingProcessFileName, Process = FileName,
              CommandLine = ProcessCommandLine
),
(
    DeviceFileEvents
    | where Timestamp > ago(Lookback)
    | where ActionType in ("FileCreated", "FileModified", "FileRenamed")
    | where FileName endswith ".jsp" or FileName endswith ".jspx" or FileName endswith ".war"
    | where FolderPath has_any ("webapps", "tomcat", "catalina", "htdocs", "/var/www")
    | project Timestamp, DeviceName, Signal = "JSP/WAR written to Apache/Tomcat webapps",
              AccountName = InitiatingProcessAccountName, Parent = InitiatingProcessFileName,
              Process = FileName, CommandLine = strcat(FolderPath, "/", FileName)
)
| order by Timestamp desc
```
