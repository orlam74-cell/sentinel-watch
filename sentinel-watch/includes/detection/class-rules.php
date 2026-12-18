<?php
/**
 * Catalog of detection rules with plain-language explanations.
 * The database stores only the rule id; texts live here so they are translatable.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Detection;

use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

/**
 * Rules catalog.
 */
final class Rules {

	/**
	 * Bump when detection logic changes, so unchanged files are analyzed again.
	 */
	public const VERSION = '0.5.0';

	/**
	 * Cached catalog.
	 *
	 * @var array<string,array<string,string>>|null
	 */
	private static ?array $catalog = null;

	/**
	 * One rule definition, or a generic fallback.
	 *
	 * @param string $rule_id Rule id.
	 * @return array{title:string,why:string,risk:string,check:string,fix:string,kind:string}
	 */
	public static function get( string $rule_id ): array {
		$catalog = self::catalog();
		if ( isset( $catalog[ $rule_id ] ) ) {
			return $catalog[ $rule_id ];
		}
		return array(
			'title' => $rule_id,
			'why'   => '',
			'risk'  => '',
			'check' => '',
			'fix'   => '',
			'kind'  => Severity::KIND_INDICATOR,
		);
	}

	/**
	 * Kind of a rule.
	 *
	 * @param string $rule_id Rule id.
	 */
	public static function kind( string $rule_id ): string {
		return self::get( $rule_id )['kind'];
	}

	/**
	 * Is a rule known?
	 *
	 * @param string $rule_id Rule id.
	 */
	public static function exists( string $rule_id ): bool {
		return isset( self::catalog()[ $rule_id ] );
	}

	/**
	 * All rule ids.
	 *
	 * @return string[]
	 */
	public static function ids(): array {
		return array_keys( self::catalog() );
	}

	/**
	 * Build one entry.
	 *
	 * @param string $title Title.
	 * @param string $why   Why it is suspicious.
	 * @param string $risk  Possible risk.
	 * @param string $check How to verify.
	 * @param string $fix   Recommended action.
	 * @param string $kind  Kind.
	 * @return array<string,string>
	 */
	private static function r( string $title, string $why, string $risk, string $check, string $fix, string $kind = Severity::KIND_INDICATOR ): array {
		return array(
			'title' => $title,
			'why'   => $why,
			'risk'  => $risk,
			'check' => $check,
			'fix'   => $fix,
			'kind'  => $kind,
		);
	}

	/**
	 * Full catalog.
	 *
	 * @return array<string,array<string,string>>
	 */
	private static function catalog(): array {
		if ( null !== self::$catalog ) {
			return self::$catalog;
		}

		$check_code    = __( 'Open the file and look at the code around the line shown. Compare it with the original version of the plugin, theme or WordPress release it belongs to. If you did not add this code yourself, ask your developer or host.', 'sentinel-watch' );
		$fix_restore   = __( 'Replace the file with a clean copy from the official source, or remove the code if it is not yours. Then change all passwords (WordPress, database, hosting) and run a new scan.', 'sentinel-watch' );
		$fix_unknown   = __( 'If you do not recognise the file, make a backup and remove it. If it belongs to a plugin or theme, reinstall that plugin or theme from the official source.', 'sentinel-watch' );
		$risk_backdoor = __( 'Attackers use this to run their own code on your site: to steal data, send spam, redirect visitors or keep access after a cleanup.', 'sentinel-watch' );

		self::$catalog = array(
			// PHP code analysis.
			'php.eval_decoded'            => self::r(
				__( 'Code that decodes and runs hidden code', 'sentinel-watch' ),
				__( 'The file decodes a hidden string (for example with base64_decode or gzinflate) and runs it with eval. Legitimate plugins almost never do this; it is the most common pattern in backdoors.', 'sentinel-watch' ),
				$risk_backdoor,
				$check_code,
				$fix_restore
			),
			'php.eval_input'              => self::r(
				__( 'Visitor input is executed as code', 'sentinel-watch' ),
				__( 'Data from the web request ($_GET, $_POST, $_COOKIE, $_REQUEST or the request body) is passed to eval, assert or create_function. Anyone who knows the address can run code on your server.', 'sentinel-watch' ),
				$risk_backdoor,
				$check_code,
				$fix_restore
			),
			'php.eval_dynamic'            => self::r(
				__( 'Variable content is executed as code', 'sentinel-watch' ),
				__( 'eval() runs the contents of a variable. That is rare in normal plugins and makes it impossible to see what actually runs.', 'sentinel-watch' ),
				__( 'If an attacker can influence the variable, they can run their own code.', 'sentinel-watch' ),
				$check_code,
				__( 'Find out where the variable comes from. If the code is not part of a known plugin or theme, remove it.', 'sentinel-watch' )
			),
			'php.eval_literal'            => self::r(
				__( 'eval() with fixed text', 'sentinel-watch' ),
				__( 'eval() runs a fixed piece of text as code. This is unusual style but not dangerous by itself.', 'sentinel-watch' ),
				__( 'Low on its own; it can hide what the code really does.', 'sentinel-watch' ),
				$check_code,
				__( 'Check that the code belongs to a known plugin or theme.', 'sentinel-watch' )
			),
			'php.exec_input'              => self::r(
				__( 'Visitor input is run as a server command', 'sentinel-watch' ),
				__( 'Data from the web request is passed to a function that runs operating system commands (such as system, exec, shell_exec or passthru).', 'sentinel-watch' ),
				__( 'Full control over the server account of the website: reading files, installing malware, attacking other sites.', 'sentinel-watch' ),
				$check_code,
				$fix_restore
			),
			'php.exec_dynamic'            => self::r(
				__( 'Server command built from a variable', 'sentinel-watch' ),
				__( 'A function that runs operating system commands receives a variable. Some tools (backup or image plugins) do this legitimately.', 'sentinel-watch' ),
				__( 'If the variable can be influenced from outside, commands can be injected.', 'sentinel-watch' ),
				$check_code,
				__( 'Check that the file belongs to a trusted plugin. Mark it as trusted if it does.', 'sentinel-watch' )
			),
			'php.exec_literal'            => self::r(
				__( 'Server command with a fixed value', 'sentinel-watch' ),
				__( 'The code runs a fixed operating system command. This is usually harmless but worth knowing about.', 'sentinel-watch' ),
				__( 'Low.', 'sentinel-watch' ),
				$check_code,
				__( 'No action needed if the file belongs to a known plugin or theme.', 'sentinel-watch' )
			),
			'php.include_input'           => self::r(
				__( 'File inclusion controlled by visitor input', 'sentinel-watch' ),
				__( 'include or require loads a file whose name comes from the web request.', 'sentinel-watch' ),
				__( 'An attacker can make the site load and run any file, including uploaded malware.', 'sentinel-watch' ),
				$check_code,
				$fix_restore
			),
			'php.include_nonphp'          => self::r(
				__( 'PHP includes a file that is not PHP', 'sentinel-watch' ),
				__( 'include or require loads a file with an image, icon or text extension. Malware hides code in such files to avoid detection.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Open the included file. If it contains PHP code, it is almost certainly malicious.', 'sentinel-watch' ),
				$fix_restore
			),
			'php.callable_input'          => self::r(
				__( 'Visitor input chooses which function runs', 'sentinel-watch' ),
				__( 'A function name or callback comes straight from the web request, for example $_GET[\'f\']( ... ) or call_user_func( $_POST[...] ).', 'sentinel-watch' ),
				$risk_backdoor,
				$check_code,
				$fix_restore
			),
			'php.decode_chain'            => self::r(
				__( 'Several layers of encoding', 'sentinel-watch' ),
				__( 'Decoding functions are stacked (for example gzinflate(base64_decode(...))). This hides what the code does and is typical for obfuscated malware.', 'sentinel-watch' ),
				__( 'Hidden code may be run or written to disk.', 'sentinel-watch' ),
				$check_code,
				__( 'If the file is not part of a known plugin or theme, remove it or restore a clean copy.', 'sentinel-watch' )
			),
			'php.create_function'         => self::r(
				__( 'create_function() is used', 'sentinel-watch' ),
				__( 'create_function() builds code from text. It no longer exists in PHP 8, so on a modern site it only appears in outdated code or malware written for old servers.', 'sentinel-watch' ),
				__( 'Outdated code, or code that tries to run hidden instructions.', 'sentinel-watch' ),
				$check_code,
				__( 'Update or replace the plugin or theme. Remove the file if you do not recognise it.', 'sentinel-watch' )
			),
			'php.preg_e'                  => self::r(
				__( 'preg_replace with the /e modifier', 'sentinel-watch' ),
				__( 'The /e modifier ran the replacement as PHP code. It was removed from PHP and is a known malware trick.', 'sentinel-watch' ),
				$risk_backdoor,
				$check_code,
				$fix_restore
			),
			'php.globals_call'            => self::r(
				__( 'Function called through obfuscated variables', 'sentinel-watch' ),
				__( 'A function is called through $GLOBALS or a variable variable whose name is hidden with escape codes. Normal code has no reason to hide function names.', 'sentinel-watch' ),
				$risk_backdoor,
				$check_code,
				$fix_restore
			),
			'php.hex_strings'             => self::r(
				__( 'Strings hidden with escape codes', 'sentinel-watch' ),
				__( 'Text is written as hexadecimal or octal escape codes (\\x65\\x76...) so it cannot be read or searched.', 'sentinel-watch' ),
				__( 'Often used to hide function names such as eval or base64_decode.', 'sentinel-watch' ),
				$check_code,
				__( 'Decode the strings or ask your developer. Remove the code if it is not yours.', 'sentinel-watch' )
			),
			'php.long_encoded_string'     => self::r(
				__( 'Very long encoded text block', 'sentinel-watch' ),
				__( 'The file contains a long block of base64 or hexadecimal text. Fonts, images and licences can look like this, but so can hidden malware.', 'sentinel-watch' ),
				__( 'If the block is decoded and run, it can contain any code.', 'sentinel-watch' ),
				$check_code,
				__( 'Check whether the block is data (an image or font) or code. Remove it if it is unexplained.', 'sentinel-watch' )
			),
			'php.remote_exec'             => self::r(
				__( 'Downloads code and runs or saves it', 'sentinel-watch' ),
				__( 'The file fetches content from the internet and either runs it or writes it to a PHP file.', 'sentinel-watch' ),
				__( 'The attacker can change what runs on your site at any time from their own server.', 'sentinel-watch' ),
				$check_code,
				$fix_restore
			),
			'php.write_input'             => self::r(
				__( 'Visitor input is written to a file', 'sentinel-watch' ),
				__( 'Data from the web request is written to a file on the server. This is how file uploaders in backdoors work.', 'sentinel-watch' ),
				__( 'An attacker can place new malicious files on your site.', 'sentinel-watch' ),
				$check_code,
				$fix_restore
			),
			'php.hides_plugins'           => self::r(
				__( 'Code that hides plugins from the plugin list', 'sentinel-watch' ),
				__( 'This file hooks into the plugin list (all_plugins or a related filter). With that, code can remove plugins from the list under Plugins.', 'sentinel-watch' ),
				__( 'Malware uses this to hide itself. Some legitimate plugins also change the list, for example to hide their own add-ons.', 'sentinel-watch' ),
				__( 'Check what the code removes and whether the file belongs to a plugin you trust.', 'sentinel-watch' ),
				__( 'If you do not trust it: move the file to quarantine and check the plugin list again.', 'sentinel-watch' )
			),
			'php.long_line'               => self::r(
				__( 'Extremely long line of PHP code', 'sentinel-watch' ),
				__( 'A single line contains thousands of characters. Hand-written code does not look like this; obfuscated malware often does.', 'sentinel-watch' ),
				__( 'Hidden code.', 'sentinel-watch' ),
				$check_code,
				__( 'Check whether the file belongs to a known plugin or theme.', 'sentinel-watch' )
			),

			// Malware indicators.
			'mal.signature'               => self::r(
				__( 'Known web shell or backdoor marker', 'sentinel-watch' ),
				__( 'The file contains text that is characteristic for known web shells and backdoors (remote control panels for hackers).', 'sentinel-watch' ),
				$risk_backdoor,
				$check_code,
				$fix_restore
			),
			'mal.php_in_nonphp'           => self::r(
				__( 'PHP code inside a non-PHP file', 'sentinel-watch' ),
				__( 'A file with an image, text or other non-PHP extension contains a PHP opening tag. Attackers hide code this way and load it with an include elsewhere.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Open the file in a text editor. A real image does not contain readable PHP code.', 'sentinel-watch' ),
				$fix_unknown
			),
			'mal.high_entropy'            => self::r(
				__( 'File looks encrypted or packed', 'sentinel-watch' ),
				__( 'The PHP file consists mostly of random-looking characters. Some commercial plugins ship encoded files that look like this too.', 'sentinel-watch' ),
				__( 'Hidden code that cannot be reviewed.', 'sentinel-watch' ),
				__( 'Check whether the file belongs to a licensed plugin that ships encoded files.', 'sentinel-watch' ),
				__( 'Trust it if it belongs to a plugin you bought; otherwise remove it.', 'sentinel-watch' )
			),
			'mal.js_injection'            => self::r(
				__( 'Obfuscated JavaScript injection', 'sentinel-watch' ),
				__( 'The file writes hidden JavaScript into the page (for example document.write with unescape, or eval with atob or String.fromCharCode).', 'sentinel-watch' ),
				__( 'Visitors can be redirected to scam sites, shown spam or infected.', 'sentinel-watch' ),
				$check_code,
				$fix_restore
			),
			'mal.hidden_iframe'           => self::r(
				__( 'Hidden iframe', 'sentinel-watch' ),
				__( 'An invisible iframe (zero size or hidden with CSS) loads another website.', 'sentinel-watch' ),
				__( 'Visitors silently load content from a third party, often for malware or ad fraud.', 'sentinel-watch' ),
				$check_code,
				__( 'Remove the iframe if you did not place it.', 'sentinel-watch' )
			),

			// Suspicious files.
			'file.php_in_uploads'         => self::r(
				__( 'PHP file in the uploads folder', 'sentinel-watch' ),
				__( 'The uploads folder is meant for media. WordPress itself never puts PHP files there; uploaded web shells often end up here.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check the file name, date and content. Some plugins store cache files here; most do not.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.double_extension'       => self::r(
				__( 'File with a double extension', 'sentinel-watch' ),
				__( 'The name looks like an image or document but ends in .php (or the other way around), for example photo.jpg.php. This tricks upload filters and people.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Open the file. Check whether you or a plugin created it.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.hidden_php'             => self::r(
				__( 'Hidden PHP file', 'sentinel-watch' ),
				__( 'The file name starts with a dot, which hides it in many file managers, and it contains PHP.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Show hidden files in your file manager and open the file.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.backup_config'          => self::r(
				__( 'Backup copy of wp-config.php', 'sentinel-watch' ),
				__( 'A copy of wp-config.php with another extension (such as .bak, .old or ~) is not run as PHP, so the web server may show its contents to anyone.', 'sentinel-watch' ),
				__( 'Your database password and secret keys can be downloaded.', 'sentinel-watch' ),
				__( 'Try opening the file in your browser through your domain. If you see its contents, it is public.', 'sentinel-watch' ),
				__( 'Delete the backup copy and change your database password and WordPress keys.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'file.backup_php'             => self::r(
				__( 'Backup copy of a PHP file', 'sentinel-watch' ),
				__( 'Files such as script.php.bak or script.php.old are served as plain text and can reveal source code.', 'sentinel-watch' ),
				__( 'Information leak; source code can help an attacker.', 'sentinel-watch' ),
				__( 'Check whether the file is still needed.', 'sentinel-watch' ),
				__( 'Remove backup copies from the website folders.', 'sentinel-watch' )
			),
			'file.unknown_root_php'       => self::r(
				__( 'Unknown PHP file in the WordPress root', 'sentinel-watch' ),
				__( 'The WordPress root normally only contains WordPress core files and wp-config.php. Extra PHP files there are a common hiding place.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check whether you, your host or a plugin (for example a verification file) placed it.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.unknown_content_php'    => self::r(
				__( 'Unknown PHP file directly in wp-content', 'sentinel-watch' ),
				__( 'Directly in wp-content only a few known drop-in files are expected. Other PHP files there are unusual.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check whether a caching or security plugin created it.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.random_name'            => self::r(
				__( 'PHP file with a random-looking name', 'sentinel-watch' ),
				__( 'The name looks generated (random letters and numbers). Malware often uses such names.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check the content and the date the file appeared.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.ini_override'           => self::r(
				__( 'PHP settings file loads extra code', 'sentinel-watch' ),
				__( 'A .user.ini or php.ini file sets auto_prepend_file or auto_append_file. That makes the server run a chosen file before or after every page.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Open the .ini file and the file it points to. Security plugins such as Wordfence use this for their firewall.', 'sentinel-watch' ),
				__( 'Remove the setting if it does not belong to a security plugin you use.', 'sentinel-watch' )
			),
			'file.ini_present'            => self::r(
				__( 'PHP settings file found', 'sentinel-watch' ),
				__( 'A .user.ini or php.ini file changes PHP settings for this folder. This is often legitimate (hosting or plugins).', 'sentinel-watch' ),
				__( 'Low; settings can weaken security.', 'sentinel-watch' ),
				__( 'Read the settings and check that you recognise them.', 'sentinel-watch' ),
				__( 'No action needed if you recognise the settings.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'file.symlink_outside'        => self::r(
				__( 'Link to a location outside WordPress', 'sentinel-watch' ),
				__( 'A symbolic link points outside the WordPress folder. The scanner does not follow it, so the target is not checked.', 'sentinel-watch' ),
				__( 'Files outside the site may be exposed or hidden from scanning.', 'sentinel-watch' ),
				__( 'Ask your host or developer why the link exists.', 'sentinel-watch' ),
				__( 'Remove the link if it is not needed.', 'sentinel-watch' )
			),
			'file.debug_log'              => self::r(
				__( 'Public debug log', 'sentinel-watch' ),
				__( 'wp-content/debug.log exists. By default anyone can download it from your domain.', 'sentinel-watch' ),
				__( 'Error messages can reveal file paths, plugin names and sometimes personal data.', 'sentinel-watch' ),
				__( 'Open yourdomain/wp-content/debug.log in a browser.', 'sentinel-watch' ),
				__( 'Delete the file and set WP_DEBUG_LOG to false or to a path outside the website.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'file.script_file'            => self::r(
				__( 'Executable script outside plugins and themes', 'sentinel-watch' ),
				__( 'A shell, Perl, Python or CGI script sits in a website folder where it does not belong.', 'sentinel-watch' ),
				__( 'If the server runs it, an attacker may control the server.', 'sentinel-watch' ),
				__( 'Check who placed the file.', 'sentinel-watch' ),
				$fix_unknown
			),
			'file.backup_archive'         => self::r(
				__( 'Backup or database dump in a public folder', 'sentinel-watch' ),
				__( 'An archive or SQL file in a public folder can be downloaded by anyone who guesses the name.', 'sentinel-watch' ),
				__( 'Leak of the full site, user data and password hashes.', 'sentinel-watch' ),
				__( 'Check the file name and date.', 'sentinel-watch' ),
				__( 'Move backups outside the website folder or delete them.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),

			// .htaccess.
			'ht.external_redirect'        => self::r(
				__( '.htaccess redirects to another domain', 'sentinel-watch' ),
				__( 'A rewrite or redirect rule sends visitors to an external website.', 'sentinel-watch' ),
				__( 'Visitors can end up on spam or phishing sites, and search engines may penalise your site.', 'sentinel-watch' ),
				__( 'Check whether you set up this redirect yourself (for example after a domain move).', 'sentinel-watch' ),
				__( 'Remove the rule if it is not yours, then change your hosting and FTP passwords.', 'sentinel-watch' )
			),
			'ht.cloaking'                 => self::r(
				__( '.htaccess redirect only for some visitors (cloaking)', 'sentinel-watch' ),
				__( 'The redirect only happens for certain browsers, search engine bots or visitors from search results. You will not see it when you visit the site directly, which is exactly why attackers use it.', 'sentinel-watch' ),
				__( 'Search engine spam, visitor redirects to scam sites, loss of rankings.', 'sentinel-watch' ),
				__( 'Read the RewriteCond lines above the rule.', 'sentinel-watch' ),
				__( 'Remove the rules, restore a clean .htaccess and change your hosting passwords.', 'sentinel-watch' )
			),
			'ht.handler_override'         => self::r(
				__( '.htaccess runs other file types as PHP', 'sentinel-watch' ),
				__( 'AddHandler, AddType or SetHandler makes the server run files such as .jpg, .png or .txt as PHP.', 'sentinel-watch' ),
				__( 'Uploaded images can then act as backdoors.', 'sentinel-watch' ),
				__( 'Read the AddHandler, AddType and SetHandler lines.', 'sentinel-watch' ),
				__( 'Remove the lines unless your host explicitly requires them.', 'sentinel-watch' )
			),
			'ht.php_enabled_uploads'      => self::r(
				__( 'PHP execution enabled in uploads', 'sentinel-watch' ),
				__( 'An .htaccess file in the uploads folder enables PHP handling. Uploads should never run code.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Open the .htaccess in the uploads folder.', 'sentinel-watch' ),
				__( 'Remove the handler lines.', 'sentinel-watch' )
			),
			'ht.prepend'                  => self::r(
				__( '.htaccess loads a file before or after every page', 'sentinel-watch' ),
				__( 'php_value auto_prepend_file or auto_append_file makes PHP run a chosen file on every request.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check which file is loaded. Wordfence uses this for its firewall (wordfence-waf.php).', 'sentinel-watch' ),
				__( 'Remove the line if it does not belong to a security plugin you use.', 'sentinel-watch' )
			),
			'ht.error_document_external'  => self::r(
				__( 'Error page points to another domain', 'sentinel-watch' ),
				__( 'ErrorDocument sends visitors to an external URL when a page is not found or an error occurs.', 'sentinel-watch' ),
				__( 'Visitors can be redirected to malicious sites.', 'sentinel-watch' ),
				__( 'Check the ErrorDocument lines.', 'sentinel-watch' ),
				__( 'Point error pages to your own site or remove the line.', 'sentinel-watch' )
			),
			'ht.ua_condition'             => self::r(
				__( 'Rules that depend on the visitor\'s browser', 'sentinel-watch' ),
				__( 'Rules check the User-Agent or Referer. Security and cache plugins do this to block bad bots; attackers do it to hide.', 'sentinel-watch' ),
				__( 'Low on its own.', 'sentinel-watch' ),
				__( 'Check what happens to the matching visitors.', 'sentinel-watch' ),
				__( 'No action needed if a plugin you use added it.', 'sentinel-watch' )
			),
			'ht.encoded'                  => self::r(
				__( 'Encoded text in .htaccess', 'sentinel-watch' ),
				__( '.htaccess contains a long encoded string. Configuration files rarely need this.', 'sentinel-watch' ),
				__( 'Hidden redirects or settings.', 'sentinel-watch' ),
				__( 'Read the line and decode the text if possible.', 'sentinel-watch' ),
				__( 'Remove it if you do not recognise it.', 'sentinel-watch' )
			),
			'ht.exec_cgi'                 => self::r(
				__( 'CGI scripts enabled', 'sentinel-watch' ),
				__( 'Options +ExecCGI or a cgi-script handler lets the server run scripts in this folder.', 'sentinel-watch' ),
				__( 'Scripts uploaded by an attacker could run.', 'sentinel-watch' ),
				__( 'Check whether you need CGI.', 'sentinel-watch' ),
				__( 'Remove the line if not needed.', 'sentinel-watch' )
			),

			// wp-config.php.
			'cfg.code_before'             => self::r(
				__( 'Unexpected code before the WordPress configuration', 'sentinel-watch' ),
				__( 'There is code or output before the normal configuration starts. Malware is often added at the very top of wp-config.php so it runs first.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Compare the top of wp-config.php with wp-config-sample.php.', 'sentinel-watch' ),
				__( 'Remove the extra code and change your database password and WordPress keys.', 'sentinel-watch' )
			),
			'cfg.code_after'              => self::r(
				__( 'Unexpected code after the WordPress configuration', 'sentinel-watch' ),
				__( 'There is code after the line that loads wp-settings.php. Normally nothing follows that line.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Read the lines after require_once ABSPATH . \'wp-settings.php\'.', 'sentinel-watch' ),
				__( 'Remove the code if you did not add it.', 'sentinel-watch' )
			),
			'cfg.define_after_settings'   => self::r(
				__( 'Setting placed after WordPress is loaded', 'sentinel-watch' ),
				__( 'A define() with a fixed value stands after the line that loads wp-settings.php. That is unusual but harmless; some settings simply take effect late or not at all there.', 'sentinel-watch' ),
				__( 'No security risk: only plain settings with fixed values were found.', 'sentinel-watch' ),
				__( 'Check that you recognise the setting.', 'sentinel-watch' ),
				__( 'Optionally move the line above "That\'s all, stop editing!".', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'cfg.dangerous_call'          => self::r(
				__( 'Risky function in wp-config.php', 'sentinel-watch' ),
				__( 'wp-config.php calls a function that is used to run or decode hidden code (such as eval, assert, base64_decode, gzinflate or str_rot13). The configuration file has no need for these.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Read the line shown.', 'sentinel-watch' ),
				__( 'Remove the code and change your database password and WordPress keys.', 'sentinel-watch' )
			),
			'cfg.hex_string'              => self::r(
				__( 'Hexadecimal code in wp-config.php', 'sentinel-watch' ),
				__( 'wp-config.php contains text written as hexadecimal escape codes, a common way to hide malicious code.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Read the line shown.', 'sentinel-watch' ),
				__( 'Remove the code if you did not add it.', 'sentinel-watch' )
			),
			'cfg.encoded_string'          => self::r(
				__( 'Encoded text in wp-config.php', 'sentinel-watch' ),
				__( 'wp-config.php contains a long encoded string outside the normal keys and salts.', 'sentinel-watch' ),
				__( 'Hidden code or data.', 'sentinel-watch' ),
				__( 'Read the line shown.', 'sentinel-watch' ),
				__( 'Remove it if you do not recognise it.', 'sentinel-watch' )
			),
			'cfg.unexpected_include'      => self::r(
				__( 'wp-config.php loads another file', 'sentinel-watch' ),
				__( 'wp-config.php includes a file other than wp-settings.php. Some hosts and developers do this on purpose (for example a local configuration file).', 'sentinel-watch' ),
				__( 'If the included file is malicious, it runs on every request.', 'sentinel-watch' ),
				__( 'Open the included file and check what it does.', 'sentinel-watch' ),
				__( 'Remove the include if you do not recognise it.', 'sentinel-watch' )
			),
			'cfg.external_url'            => self::r(
				__( 'External address in wp-config.php', 'sentinel-watch' ),
				__( 'wp-config.php mentions a web address that is not one of the usual site address settings.', 'sentinel-watch' ),
				__( 'Code may load or send data to an external server.', 'sentinel-watch' ),
				__( 'Read the line shown and check the address.', 'sentinel-watch' ),
				__( 'Remove it if it is not yours.', 'sentinel-watch' )
			),
			'cfg.suspicious_variable'     => self::r(
				__( 'Suspicious variable use in wp-config.php', 'sentinel-watch' ),
				__( 'wp-config.php reads request data or manipulates variables in a way normal configuration never does (for example $_GET, $_POST, $GLOBALS or variable variables).', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Read the line shown.', 'sentinel-watch' ),
				__( 'Remove the code if you did not add it.', 'sentinel-watch' )
			),
			'cfg.function_definition'     => self::r(
				__( 'Function defined in wp-config.php', 'sentinel-watch' ),
				__( 'wp-config.php defines its own function. That is unusual for a configuration file.', 'sentinel-watch' ),
				__( 'Hidden logic that runs before WordPress loads.', 'sentinel-watch' ),
				__( 'Read the function.', 'sentinel-watch' ),
				__( 'Remove it if you do not recognise it.', 'sentinel-watch' )
			),
			'cfg.debug_display'           => self::r(
				__( 'Error messages are shown to visitors', 'sentinel-watch' ),
				__( 'WP_DEBUG is on and errors are displayed on the page.', 'sentinel-watch' ),
				__( 'Error messages reveal file paths and plugin details to everyone.', 'sentinel-watch' ),
				__( 'Look for WP_DEBUG and WP_DEBUG_DISPLAY in wp-config.php.', 'sentinel-watch' ),
				__( 'Set WP_DEBUG_DISPLAY to false on a live site.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'cfg.file_edit_enabled'       => self::r(
				__( 'Code editor in the dashboard is enabled', 'sentinel-watch' ),
				__( 'Administrators can edit plugin and theme files from the dashboard. If an admin account is taken over, the attacker can place code directly.', 'sentinel-watch' ),
				__( 'Low; it makes a stolen admin account more dangerous.', 'sentinel-watch' ),
				__( 'Look for DISALLOW_FILE_EDIT in wp-config.php.', 'sentinel-watch' ),
				__( 'Add define( \'DISALLOW_FILE_EDIT\', true ); to wp-config.php.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),

			// REST API.
			'rest.users_exposed'          => self::r(
				__( 'User names are public via the REST API', 'sentinel-watch' ),
				__( 'The endpoint wp-json/wp/v2/users lists users with their login slug and ID without logging in. This is standard WordPress behaviour for authors with published posts, but it gives attackers valid user names for password guessing.', 'sentinel-watch' ),
				__( 'Easier brute-force and phishing attacks on your accounts.', 'sentinel-watch' ),
				__( 'Open yourdomain/wp-json/wp/v2/users in a private browser window.', 'sentinel-watch' ),
				__( 'Use Sentinel Watch > Repair > Hide usernames from visitors (or the same option in another security plugin), rename an account called admin, and use strong passwords with two-factor authentication.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'rest.unreachable'            => self::r(
				__( 'REST API could not be checked', 'sentinel-watch' ),
				__( 'The scanner could not reach your own site from the server. A firewall, CDN or the host may block such requests.', 'sentinel-watch' ),
				__( 'Unknown: the public REST API was not tested.', 'sentinel-watch' ),
				__( 'Open yourdomain/wp-json/wp/v2/users in a private browser window to check by hand.', 'sentinel-watch' ),
				__( 'Ask your host to allow loopback requests if you want this check to run automatically.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'rest.no_permission_callback' => self::r(
				__( 'REST endpoint without access check', 'sentinel-watch' ),
				__( 'A plugin registered a REST API route without a permission_callback. WordPress then lets everyone call it, and the plugin may not have meant that.', 'sentinel-watch' ),
				__( 'Data or actions behind the endpoint may be open to anyone.', 'sentinel-watch' ),
				__( 'Check which plugin registers the route (its name is in the path) and whether the endpoint should be public.', 'sentinel-watch' ),
				__( 'Update the plugin or report the issue to its developer.', 'sentinel-watch' )
			),
			'rest.public_by_design'       => self::r(
				__( 'Public login route of a security plugin', 'sentinel-watch' ),
				__( 'A security plugin registered a REST route for its login steps without an access check. That is on purpose: at that step the visitor is not logged in yet.', 'sentinel-watch' ),
				__( 'Low for this version. Older versions of some plugins had a flaw in exactly such a route.', 'sentinel-watch' ),
				__( 'Keep the plugin up to date; the details show the installed version.', 'sentinel-watch' ),
				__( 'No action needed while the plugin is up to date.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'rest.public_custom_routes'   => self::r(
				__( 'Public REST endpoints added by plugins', 'sentinel-watch' ),
				__( 'These routes were added by plugins or the theme and are explicitly open to everyone. Often that is intended (forms, search).', 'sentinel-watch' ),
				__( 'Low; worth knowing what is public.', 'sentinel-watch' ),
				__( 'Review the list and check that each endpoint should be public.', 'sentinel-watch' ),
				__( 'No action needed if they are expected.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),

			// Core and plugin integrity against official checksums.
			'core.modified'               => self::r(
				__( 'WordPress core file was changed', 'sentinel-watch' ),
				__( 'This file differs from the official WordPress release for your version. Core files should never be edited.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Compare the file with the same file from the official download for your WordPress version.', 'sentinel-watch' ),
				__( 'Reinstall WordPress from Dashboard > Updates ("Re-install version ...") and run a new scan.', 'sentinel-watch' )
			),
			'core.extra_file'             => self::r(
				__( 'Unknown file in a WordPress core folder', 'sentinel-watch' ),
				__( 'wp-admin and wp-includes should only contain official WordPress files. This file is not part of your WordPress version.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check the file\'s name and content. Leftovers from older WordPress versions also show up here.', 'sentinel-watch' ),
				$fix_unknown
			),
			'core.missing'                => self::r(
				__( 'WordPress core file is missing', 'sentinel-watch' ),
				__( 'A file that belongs to your WordPress version is missing.', 'sentinel-watch' ),
				__( 'Parts of WordPress may not work; sometimes hosts remove files on purpose.', 'sentinel-watch' ),
				__( 'Check whether you or your host removed it.', 'sentinel-watch' ),
				__( 'Reinstall WordPress from Dashboard > Updates if needed.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'core.nested_install'         => self::r(
				__( 'Another WordPress installation inside this site', 'sentinel-watch' ),
				__( 'A folder contains a complete second WordPress installation. Its files are scanned with their own layout and, when possible, compared with the official checksums for its version. Its findings are grouped under this folder and count as this one finding in the Security Score. The severity is higher when visitors can open the copy or when it runs an older WordPress version.', 'sentinel-watch' ),
				__( 'Forgotten copies and old staging sites are rarely updated and are a common way in. A copy with an unfamiliar name can also be placed by an attacker.', 'sentinel-watch' ),
				__( 'Check whether you know this folder and whether it is still needed.', 'sentinel-watch' ),
				__( 'Remove copies you no longer use (after a backup), or keep them updated and protected with a password.', 'sentinel-watch' )
			),
			'core.checksums_unavailable'  => self::r(
				__( 'Official checksums not used', 'sentinel-watch' ),
				__( 'The official WordPress.org checksums were not available for this scan (switched off in the settings or the service could not be reached). Files were only compared with your own baseline.', 'sentinel-watch' ),
				__( 'Changed core or plugin files may only be noticed as a change since the baseline.', 'sentinel-watch' ),
				__( 'Check the setting "Fetch checksums from WordPress.org" and the server\'s internet access.', 'sentinel-watch' ),
				__( 'Turn the setting on, or accept that only the baseline is used.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'component.cluster'           => self::r(
				__( 'Several warning signs in one plugin or theme', 'sentinel-watch' ),
				__( 'Several signals point to the same plugin or theme: more than one file with suspicious code, PHP files added to a plugin that otherwise matches the official version, or PHP files that changed together while the version stayed the same.', 'sentinel-watch' ),
				__( 'One suspicious file can be a false alarm. Several together in one component is a typical sign that the component was tampered with, for example by a backdoor that was placed in more than one file.', 'sentinel-watch' ),
				__( 'Open Plugins and themes in Sentinel Watch and look at this component: which files differ from the official version and which findings belong to it.', 'sentinel-watch' ),
				__( 'Do not clean file by file. Reinstall a clean copy of the same version (for WordPress.org plugins: delete and install again, or run wp plugin install <slug> --version=<version> --force). For premium plugins and themes, download a fresh copy from the vendor. Then change all passwords and run a new scan.', 'sentinel-watch' )
			),
			'plugin.hidden_by_filter'     => self::r(
				__( 'Plugin hidden from the plugin list', 'sentinel-watch' ),
				__( 'This plugin is installed, but code on the site removes it from the list under Plugins. You cannot see, deactivate or delete it there.', 'sentinel-watch' ),
				__( 'Malware often hides itself this way. A few legitimate tools (for example white-label or agency plugins) also hide plugins.', 'sentinel-watch' ),
				__( 'Check whether you know this plugin and who hides it (look for findings "Code that hides plugins").', 'sentinel-watch' ),
				__( 'If you do not know it: move its files to quarantine or delete the folder, then change all passwords.', 'sentinel-watch' )
			),
			'plugin.active_unlisted'      => self::r(
				__( 'Active plugin that is not in the plugin list', 'sentinel-watch' ),
				__( 'The database marks this file as an active plugin, but WordPress does not show it under Plugins, because the file has no valid plugin header or no longer exists.', 'sentinel-watch' ),
				__( 'An attacker can activate a file this way so that it runs on every page without being visible.', 'sentinel-watch' ),
				__( 'Open the file and check whether you know it.', 'sentinel-watch' ),
				__( 'If you do not know it: move it to quarantine. A missing file is removed from the list the next time you open Plugins.', 'sentinel-watch' )
			),
			'plugin.mu_plugin'            => self::r(
				__( 'Must-use plugin (always active)', 'sentinel-watch' ),
				__( 'Files in the mu-plugins folder run on every page and cannot be switched off in the dashboard. They only appear under Plugins > Must-Use, not in the normal list.', 'sentinel-watch' ),
				__( 'Hosts and some plugins use this legitimately. Malware also likes this place because it is always loaded and easy to overlook. A file without a plugin name is more suspicious. Being here alone is not proof: suspicious code inside is reported separately.', 'sentinel-watch' ),
				__( 'Check whether you, your host or a plugin you use placed this file.', 'sentinel-watch' ),
				__( 'Mark it as trusted when you know it. If you do not: move it to quarantine.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'plugin.dropin'               => self::r(
				__( 'Drop-in file in wp-content', 'sentinel-watch' ),
				__( 'WordPress loads this file by its name, before normal plugins (for example for caching). Drop-ins only appear under Plugins > Drop-ins.', 'sentinel-watch' ),
				__( 'Usually placed by a cache or database plugin. Because it runs early on every page, a changed drop-in is a strong hiding place.', 'sentinel-watch' ),
				__( 'Check which plugin placed it (often a cache plugin).', 'sentinel-watch' ),
				__( 'Mark it as trusted when you know it. If you do not use such a plugin: move it to quarantine.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'plugin.modified'             => self::r(
				__( 'Plugin file differs from the official version', 'sentinel-watch' ),
				__( 'This file differs from the version published on WordPress.org for the installed plugin version.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check whether someone edited the plugin on purpose.', 'sentinel-watch' ),
				__( 'Reinstall the plugin from WordPress.org (delete and install again, or update) and run a new scan.', 'sentinel-watch' )
			),
			'plugin.extra_file'           => self::r(
				__( 'Unknown file inside a WordPress.org plugin', 'sentinel-watch' ),
				__( 'This file is not part of the official release of the plugin. Malware is often dropped into existing plugin folders.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check whether the plugin creates this file itself (for example a cache or log file).', 'sentinel-watch' ),
				$fix_unknown
			),
			// Known vulnerabilities (public CVE data) and the PHP version.
			'vuln.plugin'                 => self::r(
				__( 'Plugin with a known vulnerability', 'sentinel-watch' ),
				__( 'The installed version of this plugin is named in a published security advisory (CVE). The details list each CVE number, its severity score (CVSS) and the version that fixes it.', 'sentinel-watch' ),
				__( 'Attackers scan websites for exactly these versions, often within days of publication. Depending on the flaw they can take over accounts, read data or run their own code.', 'sentinel-watch' ),
				__( 'Compare the installed version with the "fixed in" version in the details. The CVE number links to the full advisory.', 'sentinel-watch' ),
				__( 'Update the plugin. Without a fixed version: deactivate and delete it, or replace it with another plugin.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'vuln.theme'                  => self::r(
				__( 'Theme with a known vulnerability', 'sentinel-watch' ),
				__( 'The installed version of this theme is named in a published security advisory (CVE). The details list each CVE number, its severity score (CVSS) and the version that fixes it.', 'sentinel-watch' ),
				__( 'Also a theme that is not active can be reachable through its own files.', 'sentinel-watch' ),
				__( 'Compare the installed version with the "fixed in" version in the details.', 'sentinel-watch' ),
				__( 'Update the theme. Delete themes you do not use.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'vuln.core'                   => self::r(
				__( 'WordPress version with known vulnerabilities', 'sentinel-watch' ),
				__( 'WordPress.org or the public CVE data lists this WordPress version as affected by security problems that a later release fixes.', 'sentinel-watch' ),
				__( 'Vulnerabilities in WordPress itself affect every site on that version and are widely known.', 'sentinel-watch' ),
				__( 'Go to Dashboard > Updates.', 'sentinel-watch' ),
				__( 'Make a backup and update WordPress.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'vuln.data_unavailable'       => self::r(
				__( 'Vulnerability data not up to date', 'sentinel-watch' ),
				__( 'The list of known vulnerabilities has not been downloaded yet, or its last update is more than two days old. Plugins, themes and WordPress were only checked against the data that is present.', 'sentinel-watch' ),
				__( 'A vulnerability published recently may be missed.', 'sentinel-watch' ),
				__( 'The details show the last update and, if it failed, why.', 'sentinel-watch' ),
				__( 'Click "Update now". If it keeps failing, ask your host to allow outgoing connections to osv-vulnerabilities.storage.googleapis.com.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'php.unsupported'             => self::r(
				__( 'PHP version without security updates', 'sentinel-watch' ),
				__( 'The PHP version of the server belongs to a branch that the PHP project no longer supports. New vulnerabilities in PHP itself are not fixed for it any more.', 'sentinel-watch' ),
				__( 'Known and future flaws in PHP stay open on your server. Some hosts patch old versions themselves; ask yours.', 'sentinel-watch' ),
				__( 'The PHP version is shown under Tools > Site Health > Info > Server, and in your hosting control panel.', 'sentinel-watch' ),
				__( 'Choose a supported PHP version in your hosting control panel (test the site afterwards), or ask your host to do it. Sentinel Watch cannot change PHP itself.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'php.outdated'                => self::r(
				__( 'PHP update available', 'sentinel-watch' ),
				__( 'The server runs an older release of a PHP branch that is still supported. A newer release of the same branch exists and php.net lists what it fixes.', 'sentinel-watch' ),
				__( 'When the newer release is a security release, the server misses those fixes. Some hosts (and Linux distributions) apply fixes without changing the version number.', 'sentinel-watch' ),
				__( 'Compare the running version with the newest one in the details.', 'sentinel-watch' ),
				__( 'Ask your host when the newer PHP release will be installed. This cannot be done from WordPress.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'core.update_available'       => self::r(
				__( 'WordPress update available', 'sentinel-watch' ),
				__( 'A newer WordPress version is available. Updates often fix security problems.', 'sentinel-watch' ),
				__( 'Known vulnerabilities in older versions can be abused.', 'sentinel-watch' ),
				__( 'Go to Dashboard > Updates.', 'sentinel-watch' ),
				__( 'Make a backup and update WordPress.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'plugin.update_available'     => self::r(
				__( 'Plugin update available', 'sentinel-watch' ),
				__( 'A newer version of this plugin is available. Plugin updates often fix security problems.', 'sentinel-watch' ),
				__( 'Known vulnerabilities in older versions can be abused.', 'sentinel-watch' ),
				__( 'Go to Plugins and look for the update notice.', 'sentinel-watch' ),
				__( 'Update the plugin.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),
			'theme.update_available'      => self::r(
				__( 'Theme update available', 'sentinel-watch' ),
				__( 'A newer version of this theme is available.', 'sentinel-watch' ),
				__( 'Known vulnerabilities in older versions can be abused.', 'sentinel-watch' ),
				__( 'Go to Appearance > Themes.', 'sentinel-watch' ),
				__( 'Update the theme.', 'sentinel-watch' ),
				Severity::KIND_VULNERABILITY
			),

			// File integrity against the baseline.
			'int.modified_critical'       => self::r(
				__( 'Critical file changed since the baseline', 'sentinel-watch' ),
				__( 'A sensitive file (such as wp-config.php, .htaccess or the theme\'s functions.php) changed after you approved the baseline.', 'sentinel-watch' ),
				__( 'Changes to these files affect the whole site; attackers target them first.', 'sentinel-watch' ),
				__( 'Open File history to see exactly which lines changed.', 'sentinel-watch' ),
				__( 'Mark the change as trusted if you made it; otherwise restore the previous version.', 'sentinel-watch' )
			),
			'int.modified_php'            => self::r(
				__( 'PHP file changed since the baseline', 'sentinel-watch' ),
				__( 'This PHP file changed after you approved the baseline and there is no official checksum that confirms the change.', 'sentinel-watch' ),
				__( 'Unexpected code changes can be malware.', 'sentinel-watch' ),
				__( 'Check whether you recently updated or edited the plugin or theme it belongs to.', 'sentinel-watch' ),
				__( 'Mark as trusted if the change is expected; otherwise restore the file.', 'sentinel-watch' )
			),
			'int.modified_other'          => self::r(
				__( 'File changed since the baseline', 'sentinel-watch' ),
				__( 'This file changed after you approved the baseline.', 'sentinel-watch' ),
				__( 'Low; JavaScript or HTML changes can still inject content.', 'sentinel-watch' ),
				__( 'Check whether the change is expected.', 'sentinel-watch' ),
				__( 'Mark as trusted if expected.', 'sentinel-watch' )
			),
			'int.modified_by_update'      => self::r(
				__( 'Changed during an update (not verified)', 'sentinel-watch' ),
				__( 'This file changed around the time its plugin or theme was updated, but there is no official checksum to confirm the new content (for example a premium plugin).', 'sentinel-watch' ),
				__( 'Probably the update itself; it cannot be verified automatically.', 'sentinel-watch' ),
				__( 'Check that you installed the update from a trusted source.', 'sentinel-watch' ),
				__( 'Mark as trusted to accept the new version into the baseline.', 'sentinel-watch' )
			),
			'int.added_php'               => self::r(
				__( 'New PHP file since the baseline', 'sentinel-watch' ),
				__( 'A PHP file appeared after you approved the baseline and no official checksum confirms it.', 'sentinel-watch' ),
				$risk_backdoor,
				__( 'Check whether a plugin or theme update or a new plugin explains the file.', 'sentinel-watch' ),
				__( 'Mark as trusted if expected; otherwise remove it.', 'sentinel-watch' )
			),
			'int.added_other'             => self::r(
				__( 'New file since the baseline', 'sentinel-watch' ),
				__( 'A file appeared after you approved the baseline.', 'sentinel-watch' ),
				__( 'Low.', 'sentinel-watch' ),
				__( 'Check whether it is expected.', 'sentinel-watch' ),
				__( 'Mark as trusted if expected.', 'sentinel-watch' ),
				Severity::KIND_INFO
			),
			'int.deleted'                 => self::r(
				__( 'File removed since the baseline', 'sentinel-watch' ),
				__( 'A file that was in the baseline no longer exists.', 'sentinel-watch' ),
				__( 'Usually an update or cleanup; occasionally an attacker removing security files.', 'sentinel-watch' ),
				__( 'Check whether you removed it or updated the component.', 'sentinel-watch' ),
				__( 'Mark as trusted if expected.', 'sentinel-watch' )
			),
		);

		return self::$catalog;
	}
}
