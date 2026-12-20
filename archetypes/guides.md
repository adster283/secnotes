---
title: "{{ replace .File.ContentBaseName "-" " " | title }}"
date: {{ .Date | time.Format "2006-01-02" }}
weight: 10
summary: "Short summary of this guide chapter."
tags: []
---
