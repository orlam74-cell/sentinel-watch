=== NalO Shield ===
Contributors: nalo
Tags: security, malware, scanner, vulnerabilities, checksums
Requires at least: 6.5
Tested up to: 7.2
Requires PHP: 8.1
Stable tag: 0.5.0
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/gpl-2.0.html

Security and malware scanner: file integrity, official checksums, suspicious code, hidden plugins, quarantine and safe repairs.

== Description ==

NalO Shield was called Sentinel Watch up to version 0.4.6. Only the name changed: the plugin folder, settings, scan history, quarantine, WP-CLI command (`wp sentinel-watch`, now also `wp nalo-shield`) and the update channel stay the same, so an existing installation updates in place.

NalO Shield scans your WordPress installation and reports what it finds. Scans only read files and settings and write to the plugin's own database tables and options. Files on your site change only when an administrator explicitly confirms an action: moving a file to quarantine, restoring it, deleting the quarantine copy, writing new salts or cleaning .htaccess.

What it checks:

* File integrity against a baseline you approve (new, changed and removed files, with a line diff for critical files).
* WordPress core files and plugins from WordPress.org against the official checksums.
* PHP code patterns that are typical for web shells and backdoors (obfuscated code, execution of visitor input, encoded payloads).
* Code hidden in images, PHP files in the uploads folder, hidden or backup files in public folders.
* .htaccess redirects, cloaking and changed PHP handlers.
* wp-config.php: unexpected includes, encoded code, debug and file-editing settings. Secret values are never shown or stored; they are replaced with [VERBORGEN].
* REST API: public user listings and routes without a permission check.
* Plugins that are hidden from the Plugins screen (removed from the list by a filter, or active without being listed), must-use plugins and drop-ins. Files that mention a hosting provider's management tools (such as Strato) get an extra note.
* Known vulnerabilities (CVE) in the installed versions of plugins, themes and WordPress, with the CVE number, severity score and the version that fixes it, and whether the PHP version of the server still gets security fixes.
* Other WordPress installations inside the site folder (for example a staging copy): their core files and WordPress.org plugins are checked against the official checksums for their own version, and their findings can be filtered per installation.

= Manual quarantine =

From a finding you can move a suspicious file to quarantine, after a confirmation screen. The file is first stored as a compressed copy named after its SHA-256 hash, checked, and only then removed from the site. You can restore it byte for byte with one click, or delete the copy permanently from the Quarantine screen. Nothing happens automatically.

* The quarantine folder is placed outside the website folder when possible, otherwise in a protected folder in wp-content. The plugin checks that the folder cannot be opened from the web and switches quarantine off if it can.
* wp-config.php, the main .htaccess of an installation, WordPress core files and the plugin's own files cannot be quarantined. A suspicious .htaccess in a sub-folder (for example uploads) can.
* Several files can be selected at once (Shift-click selects a range, or select every finding that matches the filters) and moved together, also per plugin, theme or publisher. Files that match the official WordPress.org checksum are skipped unless you include them explicitly.
* Quarantine is switched off when DISALLOW_FILE_MODS is set or when WordPress cannot write files directly. The plugin never asks for FTP details.
* Every action is logged. The quarantine folder is never deleted, also not on uninstall.

= Plugins and themes =

The screen Plugins and themes gives one verdict per plugin and theme: it matches the official WordPress.org version, it differs (with the number of modified, added and missing files), or it cannot be checked (themes, premium and custom plugins). Components with several warning signs together get the finding "Several warning signs in one plugin or theme": more than one file with suspicious code, PHP added to a plugin that otherwise matches the official version, or PHP files that changed together while the version stayed the same. Each component gets advice; for a modified WordPress.org plugin you can move only the added files to quarantine and are pointed to a clean reinstall. The list can be grouped by publisher. The publisher name comes from the header and is never used for the verdict.

= Known vulnerabilities =

Twice a day the plugin downloads the public CVE data for WordPress from OSV.dev (osv-vulnerabilities.storage.googleapis.com). OSV.dev, run by Google, converts the official CVE records (cve.org) that the WordPress security CNAs Wordfence, Patchstack and WPScan publish, and adds the plugin or theme slug and the affected version ranges. A full download of about 30 MB runs once a week; in between only changed entries are fetched. The data is stored in the plugin's own table and compared locally with what is installed, so nothing about your site is sent.

* One finding per plugin, theme or WordPress version, listing each CVE (linked to cve.org), its CVSS score and severity, and the version that fixes it. Inactive plugins and themes count one level lower.
* The finding offers WordPress's own one-click update to the version that is outside every known vulnerability. When no fixed version exists, it says so and offers to deactivate the plugin or move it to quarantine. After an update the finding closes immediately.
* New HIGH or CRITICAL vulnerabilities in what is installed are e-mailed right away when the data is updated, once per vulnerability.
* WordPress itself is also checked against WordPress.org's list of insecure versions.
* PHP: the running version is checked with php.net. A branch without security support is HIGH; an older release of a supported branch is MEDIUM when the newer one is a security release. Only the branch (for example 8.3) is sent. PHP cannot be updated from WordPress, so the advice points to the hosting control panel.
* Plugins that declare another update source (Update URI header) are skipped, so a custom plugin with the same folder name as a WordPress.org plugin is not confused with it.
* Limits: the data covers CVEs published from 2022 on. Some entries only say "up to and including version X"; then the fixed version is the first one after X.

= Repairs =

On the Repair screen, per installation:

* New salts: the 8 keys in wp-config.php get new random values made on the server. Values are never shown, stored or sent. Only the values change; the plugin checks that the rest of the file stays byte for byte the same. Everyone is logged out.
* Clean .htaccess: only the standard WordPress block remains (with the right RewriteBase for a nested installation). Blocks of other plugins can be kept. You see every removed line before you confirm.

Both make a checked backup first, write through a temporary file, then check the front page and the login page. On a server error the backup is put back automatically. Backups can be put back with one click while the file is still exactly as the plugin wrote it, and are never deleted automatically.

Each finding explains what was found, where, why it matters, how sure the scanner is, and what you can do. You can mark findings as trusted, ignored or reassess them, per finding, file or folder, with a reason that is logged. Trust is tied to the file's hash, so a trusted file that changes again is reported again.

The Security Score starts at 100 and deducts 25 per critical, 10 per high, 4 per medium and 1 per low finding that is still open. With an open critical finding the score is at most 49.

Scans run in small batches, so they work on shared hosting and resume after an interruption. Scheduled scans use WP-Cron.

= External connections =

When "Fetch checksums from WordPress.org" is enabled (default), the plugin requests official checksums from api.wordpress.org (core) and downloads.wordpress.org (plugins). It sends only the WordPress version, the locale and the slug and version of plugins that come from WordPress.org. It never sends file contents, your site address or other site data. The user agent is "SentinelWatch/<version>". Turn the setting off to compare files only with your own baseline.

When "Check GitHub for new versions" is enabled (default), the plugin reads the public release list of its GitHub repository (api.github.com) so that new versions appear on the Plugins page. It sends only its own version in the user agent; never your site address or other site data. An update is installed only when its SHA-256 matches the checksum file published with the release.

When "Known vulnerabilities" is enabled (default), the plugin downloads the public WordPress CVE data from osv-vulnerabilities.storage.googleapis.com, asks www.php.net for the newest release of the running PHP branch, and asks api.wordpress.org which WordPress versions are insecure (and, as fallback, whether the PHP branch is still secure). It sends only the PHP version or branch and its own version in the user agent; never your site address, plugin list or other site data.

No other external services, fonts, scripts or CDNs are used.

= Limitations =

* A scanner cannot prove that a site is clean. It finds known patterns and changes; new or well-hidden malware can be missed.
* Multisite is not supported in this version; network activation is refused.
* Files larger than the size limit (default 5 MB) are hashed but not analysed, unless an official checksum confirms them.

== Installation ==

1. Upload the ZIP via Plugins > Add New > Upload Plugin, or extract it to wp-content/plugins/sentinel-watch.
2. Activate the plugin.
3. Go to NalO Shield > Dashboard and click "Start scan".
4. Review the findings. When the current state is correct, lock the baseline on the dashboard.

== Frequently Asked Questions ==

= Does the plugin change my site? =

Scans never change anything. Only the quarantine and repair actions change files, and only after you confirm them.

= Does it remove malware? =

No. It reports what it finds and what you can do. You can move a suspicious file to quarantine yourself, but cleaning a hacked site (and finding how it was hacked) is up to you or your host.

= Is there a command line interface? =

Yes, with WP-CLI:

* `wp sentinel-watch scan [--resume]`
* `wp sentinel-watch status [--format=json]`
* `wp sentinel-watch findings [--severity=critical] [--module=php] [--format=csv]`
* `wp sentinel-watch baseline approve --reason="..." --yes`
* `wp sentinel-watch review <id> --action=trust --reason="..."`
* `wp sentinel-watch quarantine list|add <finding-id>... --yes|restore <id>...|delete <id>... --yes`
* `wp sentinel-watch repair salts|htaccess [--install=<folder>] [--keep=<blocks>] [--dry-run] --yes`
* `wp sentinel-watch repair backups|restore <id> --yes`
* `wp sentinel-watch components [list] [--verdict=modified]` and `wp sentinel-watch components quarantine-added <folder> --yes`
* `wp sentinel-watch vulns [list|update|status]`

= What happens when I uninstall? =

By default the scan history, baseline and review log are kept, so nothing is lost if you reinstall. Enable "Delete all data" in the settings before uninstalling to remove all tables, options and scheduled tasks. The quarantine folder (with the repair backups) is always kept, with a manifest.json that lists the stored files. Deactivating never deletes data.

== Changelog ==

= 0.5.0 =
* New name: NalO Shield (was Sentinel Watch). Technical names stay the same, so updates, settings and history carry over; `wp nalo-shield` works next to `wp sentinel-watch`.
* New: known vulnerabilities. Installed plugins, themes and WordPress are compared with the public CVE data (cve.org records via OSV.dev, updated twice a day). Each finding lists the CVE numbers, CVSS score, severity and the version that fixes them, with WordPress's own one-click update; the finding closes right after the update.
* New: PHP version check with php.net. A PHP branch without security support is reported HIGH, a missed security release MEDIUM.
* New: e-mail as soon as new data shows a HIGH or CRITICAL vulnerability in what is installed (once per vulnerability).
* Plugins and themes screen shows the number of known vulnerabilities per component.
* The fixed check for CVE-2024-10924 in Really Simple Security now uses the CVE data (kept as fallback while no data has been downloaded).
* New setting "Known vulnerabilities" and WP-CLI command `wp sentinel-watch vulns`.

= 0.4.6 =
* The Wordfence firewall rules file is now recognised as Wordfence really writes it (its header also checks WFWAF_RULES_LOADED, and rules run over several lines). Findings of the malware and PHP code scanners on firewall-rule lines are no longer shown; code added elsewhere in the file still is.
* The two-step login route of Really Simple Security (/really-simple-security/v1/two-fa/…) is open on purpose and is now an informational note when the plugin is past the fix for CVE-2024-10924 (9.1.2 or newer). On the affected versions 9.0.0 to 9.1.1.1 it is HIGH, with the advice to update.

= 0.4.5 =
* Data files of the Wordfence firewall (wp-content/wflogs/) are no longer reported when they look exactly as Wordfence writes them: the rules file names malware on purpose to block it, and these files change on every rule update. Code added to such a file outside the firewall rules, and look-alike files, are still reported.
* When moving a file to quarantine fails, you stay on the finding and see the reason in red, instead of landing on the quarantine list without the file.
* Clearer reason when a file changed after the last scan.
* Folder metadata from macOS and Windows (.DS_Store, Thumbs.db, desktop.ini) is no longer reported; these files never run.
* File history: files written by an update are shown as "Changed by update" instead of "Changed", also for NalO Shield's own update and for a plugin or theme ZIP uploaded by hand.

= 0.4.4 =
* Every finding page about a file now starts with "What you can do" and one button that works: "Clean up this .htaccess" for a main .htaccess, "Move file to quarantine" for other files, New salts for wp-config.php. No more quarantine button that then refuses.
* Must-use plugins, files in the main folder and known hosting files have their own working quarantine button on the finding page, the dashboard and the bulk screen (they still never go along with "all").
* A redirect to the site's own name (http to https, adding or removing www, with %{HTTP_HOST}, %{SERVER_NAME} or %1) is no longer reported as a redirect to another domain. Cleaning a .htaccess keeps such a redirect, so the site stays on https.
* A must-use plugin on its own is reported as LOW (with a plugin name) or MEDIUM (without one) instead of MEDIUM/HIGH; suspicious code inside it is still reported separately.

= 0.4.3 =
* A main .htaccess with suspicious lines is no longer shown as "skipped" when you quarantine a selection: it gets its own block "Cleaned instead of quarantined" and is cleaned with the same confirmation (backup first). wp-config.php is listed there too, with a link to New salts.
* Recommended actions on the dashboard include "Clean up" for a main .htaccess with suspicious lines (one click and "Sure?").
* Clearer text when a file the website needs is not quarantined: its findings are still a risk, and the text says how to fix them.

= 0.4.2 =
* New on the dashboard: Recommended actions. Suspicious plugins and files are listed in plain language, each with one button and an on-page "Sure?" step, plus "Move all to quarantine".
* A whole plugin or theme (also in a nested copy of WordPress) can be moved to quarantine in one step: an active plugin is switched off first without running its own code, and the folder is put back or deleted permanently as one item under Quarantine.
* The same one-step button on Plugins and themes and on findings about a plugin or theme; the quarantine button on a finding no longer opens a separate page.
* WP-CLI: `wp sentinel-watch quarantine add-folder|restore-folder|delete-folder`.
* Known hosting files (IONOS/Strato must-use plugins, Installatron files) are recognised on their place, name AND content and labelled "Known hosting file". Their findings are LOW, except findings that only attack code has. They are never recommended for quarantine, and the confirmation screen says what stops working without them.
* Must-use plugins and files in the main folder of an installation are no longer moved in a bulk action or "Move all to quarantine"; they are quarantined one at a time. The bulk confirmation shows how many files are not part of a plugin or theme.
* Plugins inside nested copies (staging sites) are also verified with the official WordPress.org checksums when the main site no longer has them, so their bundled libraries no longer raise findings.
* A large image, video or archive no longer makes a scan "incomplete": it is hashed (and images are read at the start and end); the dashboard says "Scan complete" with a note. Large code files still make a scan incomplete.
* A nested copy of WordPress is MEDIUM when visitors can open it or it runs an older version, and HIGH when both. Its file findings count as that one finding in the Security Score.

= 0.4.1 =
* Settings show the result of the last update check (newest version, update available, GitHub not reachable, no release) and a link "Check for updates now".
* "Check again" under Dashboard > Updates now also asks GitHub again instead of waiting for the cached answer.
* When a bulk quarantine skips a .htaccess or wp-config.php (of the main or a nested installation), the row links straight to the matching repair for that installation.
* Clean .htaccess keeps complete plugin blocks (for example LiteSpeed or WP Rocket) by default when no line in them has a finding. Blocks with a finding and loose lines are removed; you can still tick or untick each block.
* New: Repair > Hide usernames from visitors. For visitors who are not logged in it removes the users routes from the REST API, answers ?author=N with "not found" and leaves users out of the sitemap. A setting, no file changes; switch it off at any time (also `wp sentinel-watch repair hide-users|show-users`).
* The finding "User names are public via the REST API" shows the address and the visible usernames, with a button to the new switch.
* Bulk quarantine: a finding about a whole plugin folder no longer shows "The file no longer exists". The folder is explained and skipped, and the files in it that have a finding are added to the list.

= 0.4.0 =
* New screen Plugins and themes: one verdict per plugin and theme, counts of modified, added and missing files, open findings, advice, and grouping by publisher.
* New finding "Several warning signs in one plugin or theme" (component.cluster).
* Move only the files that are not part of the official version of a plugin to quarantine (screen and WP-CLI).
* Fix: findings about the content of a file (PHP and malware checks) were closed on the next scan when the file did not change. The first scan after updating analyses all files again, so findings that were closed this way come back.

= 0.3.1 =
* Findings of files you move to quarantine get their own status "In quarantine" and leave the list that needs review. Status views above the findings list show how many findings each status has.
* A file in quarantine is no longer reported again as missing, deleted or "active plugin that is not in the plugin list" while it stays in quarantine.
* Deleting a quarantine copy permanently marks its findings as resolved. The "Resolved" filter now also shows findings that were simply not reported again.

= 0.3.0 =
* Select several findings at once (Shift-click, select all matching) and move their files to quarantine together; filter and quarantine per plugin, theme or publisher, with a warning for checksum-verified files.
* Detects plugins hidden from the Plugins screen, active plugins that are not listed, must-use plugins and drop-ins.
* Recognises hosting management files (Strato) and explains them.
* Repairs: new salts in wp-config.php and a clean .htaccess, with backup, preview, automatic roll-back and one-click restore.
* A scan that was started by an older plugin version is stopped and started again, so results never mix two versions.
* One-click updates from the plugin's GitHub releases, checked with SHA-256 (can be switched off).

= 0.2.0 =
* Manual quarantine with restore and permanent delete (admin screen, WP-CLI and REST).
* Detects other WordPress installations inside the site and checks them with the official checksums for their version.
* Far fewer false alarms: library and vendor folders, developer dotfiles, build scripts and backups inside plugins and themes, inert index.php files in uploads.
* Plain define() lines after wp-settings.php are reported as information instead of as code after the settings.

= 0.1.0 =
* First internal version.
