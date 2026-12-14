<?php
/**
 * Files that hosting providers and their app installers place in a WordPress folder.
 *
 * A file is only recognised when its place, its name AND its content fit the known
 * component; a name alone is never enough, because an attacker can copy a name.
 * Recognised files get the label "Known hosting file" and their findings are lowered to
 * LOW, except findings that only attack code has (visitor input that is executed, code
 * that hides plugins, known web shell markers): those keep their severity.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Known hosting components.
 */
final class Host_Files {

	/**
	 * Larger files are never recognised.
	 */
	private const MAX_SIZE = 262144;

	/**
	 * Rules that keep their severity in a recognised file: these describe attack code, not
	 * the way hosting tools are built.
	 */
	private const KEEP = array(
		'php.eval_decoded',
		'php.eval_input',
		'php.exec_input',
		'php.include_input',
		'php.include_nonphp',
		'php.callable_input',
		'php.decode_chain',
		'php.create_function',
		'php.preg_e',
		'php.globals_call',
		'php.remote_exec',
		'php.write_input',
		'php.hides_plugins',
		'int.modified_critical',
	);

	/**
	 * Per-request cache: path => recognised component or null.
	 *
	 * @var array<string,array<string,string>|null>
	 */
	private static array $cache = array();

	/**
	 * Known components.
	 *
	 * Keys: "where" is 'mu' (directly in mu-plugins) or 'root' (directly in the installation
	 * folder); "name" is the exact file name, or a regular expression when it starts with '/';
	 * "must" lists regular expressions that must ALL match the content.
	 *
	 * @return array<string,array<string,mixed>>
	 */
	private static function catalog(): array {
		return array(
			'ionos-cve-guard'         => array(
				'where'  => 'mu',
				'name'   => '000-ionos-wp-template-guard.php',
				'must'   => array( '/\bIONOS\b/i', '/CVE-\d{4}-\d{4,}/' ),
				'host'   => 'IONOS / Strato',
				'effect' => __( 'This is a temporary security patch from your host. In quarantine, your site loses that protection.', 'sentinel-watch' ),
			),
			'ionos-secure-mode'       => array(
				'where'  => 'mu',
				'name'   => 'WordPressSecureMode.php',
				'must'   => array( '/add_filter\s*\(\s*[\'"]auto_update_(core|plugin|theme)/i' ),
				'host'   => 'IONOS / Strato',
				'effect' => __( 'It switches on automatic updates for WordPress, plugins and themes. In quarantine, those automatic updates stop.', 'sentinel-watch' ),
			),
			'installatron-automation' => array(
				'where'  => 'mu',
				'name'   => 'automation-by-installatron.php',
				'must'   => array( '/Installatron/i' ),
				'host'   => 'Installatron',
				'effect' => __( 'It lets your hosting control panel (Installatron) run updates and backups. In quarantine, those stop working.', 'sentinel-watch' ),
			),
			'installatron-appconfig'  => array(
				'where'  => 'root',
				'name'   => '/^\.ht[a-z0-9]{4,16}\.appconfig\.php$/i',
				'must'   => array( '/header\s*\(\s*[\'"]HTTP\/1\.[01]\s+404/i', '/pid=/' ),
				'host'   => 'Installatron',
				'effect' => __( 'It holds the settings with which your hosting control panel (Installatron) manages this installation. Without it, the control panel no longer recognises the site.', 'sentinel-watch' ),
			),
			'installatron-worker'     => array(
				'where'  => 'root',
				'name'   => 'it-api.php',
				'must'   => array( '/Installatron|STRATO-apps/i', '/-----BEGIN PUBLIC KEY-----/' ),
				'host'   => 'Installatron / Strato',
				'effect' => __( 'It is a temporary worker of your hosting control panel; the host places it again when needed.', 'sentinel-watch' ),
			),
		);
	}

	/**
	 * The known component a file is, or null.
	 *
	 * @param string $rel Relative path.
	 * @return array{id:string,host:string,effect:string,sha256:string}|null
	 */
	public static function recognise( string $rel ): ?array {
		if ( array_key_exists( $rel, self::$cache ) ) {
			return self::$cache[ $rel ];
		}
		self::$cache[ $rel ] = self::detect( $rel );
		return self::$cache[ $rel ];
	}

	/**
	 * Forget cached results (tests, after a file changed).
	 */
	public static function flush(): void {
		self::$cache = array();
	}

	/**
	 * Is the path a must-use plugin or a file directly in an installation folder? Those are
	 * only quarantined one at a time.
	 *
	 * @param string $rel Relative path.
	 */
	public static function place_of( string $rel ): string {
		if ( '' === $rel || str_starts_with( $rel, '/' ) || str_contains( $rel, '..' ) ) {
			return '';
		}
		$sub = Paths::path_in_install( $rel );
		if ( ! str_contains( $sub, '/' ) ) {
			return 'root';
		}
		$origin = Paths::classify( $rel );
		if ( 'mu-plugin' === $origin['source'] && ! str_contains( (string) $origin['sub'], '/' ) ) {
			return 'mu';
		}
		if ( '' !== Paths::install_of( $rel ) && preg_match( '#^wp-content/mu-plugins/[^/]+$#', $sub ) ) {
			return 'mu';
		}
		return '';
	}

	/**
	 * Recognise one file.
	 *
	 * @param string $rel Relative path.
	 * @return array{id:string,host:string,effect:string,sha256:string}|null
	 */
	private static function detect( string $rel ): ?array {
		$where = self::place_of( $rel );
		if ( '' === $where ) {
			return null;
		}
		$name = basename( $rel );
		foreach ( self::catalog() as $id => $entry ) {
			if ( $entry['where'] !== $where ) {
				continue;
			}
			$fits = str_starts_with( (string) $entry['name'], '/' ) ? (bool) preg_match( (string) $entry['name'], $name ) : $entry['name'] === $name;
			if ( ! $fits ) {
				continue;
			}
			$abs = Paths::absolute( $rel );
			if ( is_link( $abs ) || ! is_file( $abs ) ) {
				return null;
			}
			$size = (int) @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( $size <= 0 || $size > self::MAX_SIZE ) {
				return null;
			}
			// Read as text only; never included or executed.
			$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
			if ( ! is_string( $content ) ) {
				return null;
			}
			foreach ( (array) $entry['must'] as $pattern ) {
				if ( ! preg_match( (string) $pattern, $content ) ) {
					return null;
				}
			}
			return array(
				'id'     => (string) $id,
				'host'   => (string) $entry['host'],
				'effect' => (string) $entry['effect'],
				'sha256' => hash( 'sha256', $content ),
			);
		}
		return null;
	}

	/**
	 * Label a finding in a recognised hosting file and lower its severity, unless the rule
	 * describes attack code.
	 *
	 * @param Finding $finding Finding.
	 */
	public static function adjust( Finding $finding ): Finding {
		$path = $finding->path;
		if ( '' === $path || '/' === $path[0] ) {
			return $finding;
		}
		$known = self::recognise( $path );
		if ( ! $known ) {
			return $finding;
		}
		// The finding must be about the content that was recognised.
		if ( '' !== $finding->file_sha256 && ! hash_equals( $known['sha256'], $finding->file_sha256 ) ) {
			return $finding;
		}
		$notes = (array) ( $finding->context['notes'] ?? array() );
		if ( in_array( $finding->rule_id, self::KEEP, true ) || str_starts_with( $finding->rule_id, 'mal.' ) ) {
			/* translators: %s: hosting provider. */
			$notes[] = sprintf( __( 'The name and content fit a known file of %s, but this finding describes attack code. Check the file carefully.', 'sentinel-watch' ), $known['host'] );
		} else {
			/* translators: %s: hosting provider. */
			$notes[]                       = sprintf( __( 'Known hosting file (%s).', 'sentinel-watch' ), $known['host'] ) . ' ' . $known['effect'];
			$finding->context['host_file'] = $known['id'];
			if ( Severity::rank( $finding->severity ) > Severity::rank( Severity::LOW ) ) {
				$finding->severity = Severity::LOW;
			}
		}
		$finding->context['notes'] = array_values( array_unique( $notes ) );
		return $finding;
	}

	/**
	 * Why a file is only quarantined on its own ('' when it may go in a bulk action).
	 *
	 * @param string $rel Relative path.
	 */
	public static function single_only( string $rel ): string {
		$known = self::recognise( $rel );
		if ( $known ) {
			/* translators: %s: hosting provider. */
			return sprintf( __( 'Known hosting file (%s). Not moved in a bulk action; open the finding if you really want to quarantine it.', 'sentinel-watch' ), $known['host'] );
		}
		switch ( self::place_of( $rel ) ) {
			case 'mu':
				return __( 'Must-use plugin: these often come from your host. Not moved in a bulk action; open the finding to quarantine it on its own.', 'sentinel-watch' );
			case 'root':
				return __( 'File in the main WordPress folder: these often come from your host. Not moved in a bulk action; open the finding to quarantine it on its own.', 'sentinel-watch' );
		}
		return '';
	}

	/**
	 * Note on the finding page for a file that is only quarantined on its own: what it
	 * probably is and what to check first. '' for other files.
	 *
	 * @param string $rel Relative path.
	 */
	public static function single_note( string $rel ): string {
		$known = self::recognise( $rel );
		if ( $known ) {
			/* translators: %s: hosting provider. */
			return sprintf( __( 'This looks like a file from your host (%s). Only move it if you are sure; if something stops working, put it back.', 'sentinel-watch' ), $known['host'] );
		}
		switch ( self::place_of( $rel ) ) {
			case 'mu':
				return __( 'This is a must-use plugin: it always runs. These often come from your host or theme. Not sure? Ask your host first; if something stops working, put it back.', 'sentinel-watch' );
			case 'root':
				return __( 'This file is in the main WordPress folder. These often come from your host. Not sure? Ask your host first; if something stops working, put it back.', 'sentinel-watch' );
		}
		return '';
	}

	/**
	 * Is this finding about a data file of the Wordfence firewall (wp-content/wflogs/) that
	 * looks exactly as Wordfence writes it? Those files change on every rule update, and the
	 * rules file contains malware names on purpose (to block them). Such findings are not stored.
	 *
	 * Config files must start with exit + __halt_compiler (nothing after that ever runs). In the
	 * generated rules file only findings on lines that define a firewall rule are dropped, so
	 * code added to it elsewhere is still reported.
	 *
	 * @param Finding $finding Finding.
	 */
	public static function is_firewall_data( Finding $finding ): bool {
		$path = $finding->path;
		if ( '' === $path || '/' === $path[0] || ! preg_match( '#(^|/)wp-content/wflogs/[^/]+\.php$#', $path ) ) {
			return false;
		}
		$abs = Paths::absolute( $path );
		if ( ! is_file( $abs ) || is_link( $abs ) ) {
			return false;
		}
		$size = (int) filesize( $abs );
		if ( $size <= 0 || $size > 16 * 1024 * 1024 ) {
			return false;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- read as text, never executed.
		$head = (string) file_get_contents( $abs, false, null, 0, 600 );
		if ( preg_match( '/^<\?php\s+exit\s*\(\s*[\'"]Access denied[\'"]\s*\)\s*;\s*__halt_compiler\s*\(\s*\)\s*;/i', $head ) ) {
			return true;
		}
		// Header as Wordfence writes it: a check on the constant WFWAF_VERSION (and WFWAF_RULES_LOADED) that exits.
		if ( 'rules.php' !== basename( $path ) || ! preg_match( '/^<\?php\s+if\s*\(\s*!\s*defined\s*\(\s*[\'"]WFWAF_VERSION[\'"]\s*\)/i', $head ) || ! str_contains( $head, 'exit(' ) ) {
			return false;
		}
		// Integrity and name findings: the rules file is rewritten by Wordfence itself.
		if ( 0 === $finding->line ) {
			return ! in_array( $finding->rule_id, self::KEEP, true ) && ! str_starts_with( $finding->rule_id, 'mal.' );
		}
		return isset( self::waf_rule_lines( $abs )[ $finding->line ] );
	}

	/**
	 * Line numbers of the Wordfence rules file that belong to a firewall definition: a
	 * top-level statement that assigns to $this-> (rules, scores, variables, lists), as
	 * Wordfence generates it. The file is only tokenised (read as text), never run.
	 *
	 * @param string $abs Absolute path.
	 * @return array<int,bool>
	 */
	private static function waf_rule_lines( string $abs ): array {
		static $cache = array();
		$key          = $abs . '|' . (int) filemtime( $abs ) . '|' . (int) filesize( $abs );
		if ( isset( $cache[ $key ] ) ) {
			return $cache[ $key ];
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- read as text, never executed.
		$tokens = token_get_all( (string) file_get_contents( $abs ) );
		$skip   = array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML );
		$lines  = array();
		$depth  = 0;
		$line   = 1;
		$start  = 0;
		$waf    = false;
		$fresh  = true;
		foreach ( $tokens as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( $fresh && 0 === $depth && ! ( is_array( $token ) && in_array( $token[0], $skip, true ) ) ) {
				$start = $line;
				$waf   = is_array( $token ) && T_VARIABLE === $token[0] && '$this' === $token[1];
				$fresh = false;
			}
			if ( in_array( $text, array( '(', '[', '{' ), true ) || ( is_array( $token ) && in_array( $token[0], array( T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES ), true ) ) ) {
				++$depth;
			} elseif ( in_array( $text, array( ')', ']', '}' ), true ) ) {
				$depth = max( 0, $depth - 1 );
				if ( '}' === $text && 0 === $depth ) {
					$fresh = true;
					$waf   = false;
				}
			} elseif ( ';' === $text && 0 === $depth ) {
				if ( $waf ) {
					for ( $n = $start; $n <= $line; $n++ ) {
						$lines[ $n ] = true;
					}
				}
				$fresh = true;
				$waf   = false;
			}
			$line += substr_count( $text, "\n" );
		}
		$cache = array( $key => $lines );
		return $lines;
	}
}
