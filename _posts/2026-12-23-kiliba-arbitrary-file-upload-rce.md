---
layout: post
title: "[CVE-PENDING] Arbitrary file upload (CWE-434) leading to potential RCE in the Kiliba module for PrestaShop"
categories: module
author:
- Mohamed Methnani (Evolutive)
- Friends-Of-Presta.org
meta: "module,PrestaShop,kiliba,upload,RCE"
severity: "high (8.1)"
---

## Summary

* **CVE ID**: pending
* **Published at**: 2026-12-23
* **Advisory source**: Evolutive (cellule cybersécurité)
* **Platform**: PrestaShop
* **Product**: kiliba
* **Impacted release**: <= 3.1.3 (3.1.4 fixed the vulnerability)
* **Product author**: Kiliba
* **Weakness**: [CWE-434](https://cwe.mitre.org/data/definitions/434.html)
* **Severity**: high (8.1) // conditional — see CVSS notes

## Description

The front API action `uploadImage` of the Kiliba module (`controllers/front/api.php`, method `actionUploadImage()`) validated only the **client-supplied MIME type** (`Content-Type` header, forgeable) and reused the **original filename and extension** of the uploaded file, writing it under the web root (`img/kiliba/`). As a result, an arbitrary `.php` file can be written under the web root, leading to remote code execution depending on the web server configuration.

Exploitation requires a valid per-shop flux token (`KILIBA_FLUX_TOKEN`); it is not reachable by an anonymous visitor. Effective code execution also depends on the web server allowing PHP execution in the images directory.

## CVSS base metrics

* **Attack vector**: network
* **Attack complexity**: low
* **Privilege required**: low (a valid per-shop flux token is required)
* **User interaction**: none
* **Scope**: unchanged
* **Confidentiality**: high
* **Integrity**: high
* **Availability**: high

**Vector string**: CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H

> Note: effective RCE is conditional on the web server allowing PHP execution in `img/`; where that is disabled, the impact is reduced to an arbitrary file write. Final score to be confirmed by the FoP team.

## Possible malicious usage

* Upload of an arbitrary PHP file (web shell) under `img/kiliba/`, leading to remote code execution where PHP execution in the images directory is not disabled (nginx, Apache `AllowOverride None`, PHP-FPM, or a missing/overwritten `.htaccess`).
* Arbitrary file write under the web root even where execution is blocked.

## Proof of concept

On an internal, anonymized test instance, with a valid flux token, a benign `poc.php` (printing a marker only, no system command) sent with a forged `Content-Type: image/jpeg` was accepted (`success:true`) and written to `img/kiliba/`. Arbitrary file write under the web root confirmed. No active payload was deployed.

## Patch

Update the module to **3.1.4**. In 3.1.4 the vendor removed the `uploadImage` action entirely and moved image validation/hosting to its own infrastructure (verified: the action and the upload sink are absent in 3.1.4).

## Other recommandations

* Keep PHP execution disabled in image directories (`img/`, `img/kiliba/`) as defense in depth.
* Treat flux tokens as secrets (they appear in URLs and server logs).

## Links

* [Fixed version (3.1.4) download](https://production-kiliba-assets.s3.eu-central-1.amazonaws.com/kiliba/cms/prestashop/3.1.4/kiliba-prestashop-v3.1.4.zip)
* [CWE-434](https://cwe.mitre.org/data/definitions/434.html)

## Timeline

| Date | Action |
| -- | -- |
| 2026-12-23 | Discovery of the vulnerability |
| 2026-12-23 | Contact the author (Kiliba) |
| 2026-12-23 | Vendor confirmed the vulnerability and released version 3.1.4 |
| 2026-12-23 | Request of a CVE ID |
| 2026-12-23 | Publish this security advisory |
