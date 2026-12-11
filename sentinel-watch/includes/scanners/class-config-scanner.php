<?php
/**
 * Module B: wp-config.php. Secrets are never shown or stored (see Redactor).
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Php_Analyzer;

defined( 'ABSPATH' ) || exit;

/**
 * Scanner for wp-config.php.
 */
final class Config_Scanner extends Abstract_Scanner {

	/**
	 * Calls that a configuration file has no business making.
	 */
	private const DANGEROUS = array( 'eval', 'assert', 'base64_decode', 'gzinflate', 'gzuncompress', 'gzdecode', 'str_rot13', 'create_function', 'hex2bin', 'convert_uudecode', 'system', 'exec', 'shell_exec', 'passthru', 'popen', 'proc_open', 'curl_exec', 'fsockopen', 'file_put_contents', 'fwrite', 'call_user_func', 'call_user_func_array', 'preg_replace', 'mail' );

	/**
	 * Calls that are normal before or around the configuration.
	 */
	private const ALLOWED_CALLS = array( 'define', 'defined', 'getenv', 'ini_set', 'ini_get', 'error_reporting', 'file_exists', 'is_file', 'is_readable', 'dirname', 'realpath', 'isset', 'empty', 'array', 'date_default_timezone_set', 'set_time_limit', 'strtolower', 'strtoupper', 'in_array', 'explode', 'trim', 'str_replace', 'sprintf', 'filter_var', 'is_ssl', 'function_exists', 'constant', 'header', 'parse_url', 'strpos', 'str_contains', 'str_starts_with', 'substr', 'getcwd', 'php_sapi_name', 'class_exists', 'stripos', 'array_key_exists' );

	/**
	 * Constants whose values may be URLs.
	 */
	private const URL_CONSTANTS = array( 'WP_HOME', 'WP_SITEURL', 'WP_CONTENT_URL', 'WP_PLUGIN_URL', 'WPMU_PLUGIN_URL', 'COOKIE_DOMAIN', 'DOMAIN_CURRENT_SITE', 'WP_PROXY_HOST', 'WP_ACCESSIBLE_HOSTS', 'FORCE_SSL_ADMIN', 'WP_REDIS_HOST', 'WP_CACHE_KEY_SALT', 'NOBLOGREDIRECT', 'WP_ENVIRONMENT_TYPE' );

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'config';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'wp-config Scanner', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Hidden or encoded code, unexpected includes and code before or after the configuration. Secrets are never shown.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function resolves_globally(): bool {
		return true;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_global( Scan_Context $scan ): array {
		$abs = Paths::config_file();
		if ( ! $abs ) {
			return array();
		}
		$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $content ) {
			return array();
		}
		$rel = Paths::relative( $abs );
		$sha = hash( 'sha256', $content );
		$out = array();
		foreach ( $this->analyze( $content ) as $signal ) {
			$context = isset( $signal['note'] ) ? array( 'notes' => array( $signal['note'] ) ) : array();
			$out[]   = new Finding( $this->id(), $signal['rule'], $signal['severity'], $rel, $signal['line'], $signal['evidence'], $context, $sha );
		}

		// Runtime settings.
		if ( defined( 'WP_DEBUG' ) && WP_DEBUG && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY ) && ini_get( 'display_errors' ) ) {
			$out[] = new Finding( $this->id(), 'cfg.debug_display', Severity::LOW, $rel, 0, "define( 'WP_DEBUG', true );" );
		}
		if ( ! defined( 'DISALLOW_FILE_EDIT' ) || ! DISALLOW_FILE_EDIT ) {
			$out[] = new Finding( $this->id(), 'cfg.file_edit_enabled', Severity::INFO, $rel );
		}

		// wp-config.php of nested installations: the same source checks, no runtime settings.
		foreach ( Paths::nested_installs() as $dir ) {
			$nested_rel = $dir . '/wp-config.php';
			$nested     = @file_get_contents( Paths::absolute( $nested_rel ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $nested || strlen( $nested ) > 262144 ) {
				continue;
			}
			$nested_sha = hash( 'sha256', $nested );
			foreach ( $this->analyze( $nested ) as $signal ) {
				$context = isset( $signal['note'] ) ? array( 'notes' => array( $signal['note'] ) ) : array();
				$out[]   = new Finding( $this->id(), $signal['rule'], $signal['severity'], $nested_rel, $signal['line'], $signal['evidence'], $context, $nested_sha );
			}
		}
		return $out;
	}

	/**
	 * Do these tokens consist only of define( 'NAME', literal ); statements?
	 *
	 * @param array<int,array> $tokens Tokens without whitespace and comments.
	 */
	private function only_plain_defines( array $tokens ): bool {
		$literal = array( T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER, T_STRING );
		$count   = count( $tokens );
		$i       = 0;
		while ( $i < $count ) {
			$t = $tokens[ $i ];
			if ( T_CLOSE_TAG === $t[0] || ( T_INLINE_HTML === $t[0] && '' === trim( (string) $t[1] ) ) ) {
				++$i;
				continue;
			}
			// Each statement must be a define() call with a quoted name and a literal value.
			if ( ! ( T_STRING === $t[0] && 'define' === strtolower( (string) $t[1] ) ) || '(' !== ( $tokens[ $i + 1 ][0] ?? '' ) || T_CONSTANT_ENCAPSED_STRING !== ( $tokens[ $i + 2 ][0] ?? '' ) || ',' !== ( $tokens[ $i + 3 ][0] ?? '' ) ) {
				return false;
			}
			$j = $i + 4;
			if ( '-' === ( $tokens[ $j ][0] ?? '' ) ) {
				++$j;
			}
			$value = $tokens[ $j ] ?? null;
			if ( ! $value || ! in_array( $value[0], $literal, true ) ) {
				return false;
			}
			if ( T_STRING === $value[0] && ! in_array( strtolower( (string) $value[1] ), array( 'true', 'false', 'null' ), true ) ) {
				return false;
			}
			if ( ')' !== ( $tokens[ $j + 1 ][0] ?? '' ) || ';' !== ( $tokens[ $j + 2 ][0] ?? '' ) ) {
				return false;
			}
			$i = $j + 3;
		}
		return true;
	}

	/**
	 * Analyze configuration source.
	 *
	 * @param string $content Source.
	 * @return array<int,array{rule:string,severity:string,line:int,evidence:string,note?:string}>
	 */
	public function analyze( string $content ): array {
		$signals = array();
		$lines   = preg_split( '/\r\n|\r|\n/', $content );
		$ev      = static function ( int $line ) use ( $lines ): string {
			$text = isset( $lines[ $line - 1 ] ) ? trim( $lines[ $line - 1 ] ) : '';
			return Redactor::redact( strlen( $text ) > 300 ? substr( $text, 0, 300 ) . ' …' : $text );
		};
		$add     = static function ( string $rule, string $severity, int $line, string $note = '' ) use ( &$signals, $ev ) {
			$signal = array(
				'rule'     => $rule,
				'severity' => $severity,
				'line'     => $line,
				'evidence' => $ev( $line ),
			);
			if ( '' !== $note ) {
				$signal['note'] = $note;
			}
			$signals[] = $signal;
		};

		// Output before the opening tag.
		$open = strpos( $content, '<?php' );
		if ( false === $open || '' !== trim( substr( $content, 0, $open ) ) ) {
			$add( 'cfg.code_before', Severity::HIGH, 1 );
		}

		$raw    = token_get_all( $content );
		$tokens = array();
		foreach ( $raw as $tok ) {
			if ( is_array( $tok ) ) {
				if ( in_array( $tok[0], array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_OPEN_TAG ), true ) ) {
					continue;
				}
				$tokens[] = $tok;
			} else {
				$last     = end( $tokens );
				$tokens[] = array( $tok, $tok, is_array( $last ) ? $last[2] : 1 );
			}
		}
		$count = count( $tokens );

		// Locate the wp-settings.php require and the first define.
		$settings_end = null;
		$first_define = null;
		for ( $i = 0; $i < $count; $i++ ) {
			$tok = $tokens[ $i ];
			if ( null === $first_define && T_STRING === $tok[0] && 'define' === strtolower( $tok[1] ) ) {
				$first_define = $i;
			}
			if ( in_array( $tok[0], array( T_REQUIRE, T_REQUIRE_ONCE, T_INCLUDE, T_INCLUDE_ONCE ), true ) ) {
				$end    = $this->statement_end( $tokens, $i );
				$target = $this->strings_between( $tokens, $i, $end );
				$joined = strtolower( implode( '', $target ) );
				if ( str_contains( $joined, 'wp-settings.php' ) ) {
					$settings_end = $end;
				} else {
					$severity = preg_match( '/(local|wp-config\.local|wp-config-local|env|vendor\/autoload)/', $joined ) ? Severity::LOW : Severity::MEDIUM;
					$add( 'cfg.unexpected_include', $severity, (int) $tok[2] );
				}
			}
		}

		// Statements before the configuration that are not plain settings.
		$limit = null === $first_define ? $count : $first_define;
		for ( $i = 0; $i < $limit; $i++ ) {
			$tok = $tokens[ $i ];
			if ( T_STRING === $tok[0] && isset( $tokens[ $i + 1 ] ) && '(' === $tokens[ $i + 1 ][0] && ! in_array( strtolower( $tok[1] ), self::ALLOWED_CALLS, true ) ) {
				$add( 'cfg.code_before', Severity::HIGH, (int) $tok[2] );
				break;
			}
			if ( T_EVAL === $tok[0] ) {
				$add( 'cfg.code_before', Severity::HIGH, (int) $tok[2] );
				break;
			}
		}

		// Anything after require_once ABSPATH . 'wp-settings.php'.
		if ( null !== $settings_end ) {
			for ( $i = $settings_end + 1; $i < $count; $i++ ) {
				if ( T_CLOSE_TAG === $tokens[ $i ][0] || ( T_INLINE_HTML === $tokens[ $i ][0] && '' === trim( $tokens[ $i ][1] ) ) ) {
					continue;
				}
				$rest     = array_slice( $tokens, $i );
				$severity = Severity::MEDIUM;
				foreach ( $rest as $r ) {
					if ( T_EVAL === $r[0] || ( T_STRING === $r[0] && in_array( strtolower( $r[1] ), self::DANGEROUS, true ) ) || ( T_VARIABLE === $r[0] && in_array( $r[1], array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE' ), true ) ) ) {
						$severity = Severity::HIGH;
						break;
					}
				}
				if ( Severity::MEDIUM === $severity && $this->only_plain_defines( $rest ) ) {
					// Settings such as WP_AUTO_UPDATE_CORE placed below the require: harmless.
					$add( 'cfg.define_after_settings', Severity::INFO, (int) $tokens[ $i ][2] );
					break;
				}
				$add( 'cfg.code_after', $severity, (int) $tokens[ $i ][2] );
				break;
			}
		}

		// Token-level checks.
		$current_define = '';
		for ( $i = 0; $i < $count; $i++ ) {
			$tok  = $tokens[ $i ];
			$line = (int) $tok[2];
			if ( T_STRING === $tok[0] && 'define' === strtolower( $tok[1] ) ) {
				$name           = $tokens[ $i + 2 ][1] ?? '';
				$current_define = strtoupper( trim( (string) $name, '\'"' ) );
			} elseif ( ';' === $tok[0] ) {
				$current_define = '';
			}

			if ( T_EVAL === $tok[0] || ( T_STRING === $tok[0] && isset( $tokens[ $i + 1 ] ) && '(' === $tokens[ $i + 1 ][0] && in_array( strtolower( $tok[1] ), self::DANGEROUS, true ) ) ) {
				$prev = $tokens[ $i - 1 ][0] ?? null;
				if ( in_array( $prev, array( T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION ), true ) ) {
					continue;
				}
				$add( 'cfg.dangerous_call', Severity::HIGH, $line, strtolower( (string) $tok[1] ) );
			}
			if ( T_FUNCTION === $tok[0] && isset( $tokens[ $i + 1 ] ) && T_STRING === $tokens[ $i + 1 ][0] ) {
				$add( 'cfg.function_definition', Severity::MEDIUM, $line );
			}
			if ( T_VARIABLE === $tok[0] && in_array( $tok[1], array( '$_GET', '$_POST', '$_REQUEST', '$_COOKIE', '$_FILES', '$GLOBALS' ), true ) ) {
				$add( 'cfg.suspicious_variable', Severity::HIGH, $line, $tok[1] );
			}
			if ( '$' === $tok[0] && isset( $tokens[ $i + 1 ] ) && ( '{' === $tokens[ $i + 1 ][0] || T_VARIABLE === $tokens[ $i + 1 ][0] ) ) {
				$add( 'cfg.suspicious_variable', Severity::HIGH, $line, 'variable variable' );
			}
			if ( T_CONSTANT_ENCAPSED_STRING === $tok[0] || T_ENCAPSED_AND_WHITESPACE === $tok[0] ) {
				$value = $tok[1];
				if ( preg_match_all( '/\\\\x[0-9a-fA-F]{2}|\\\\[0-7]{3}/', $value ) >= 4 ) {
					$add( 'cfg.hex_string', Severity::HIGH, $line );
				}
				$is_secret = '' !== $current_define && Redactor::is_secret_name( $current_define );
				$body      = trim( $value, '\'"' );
				if ( ! $is_secret && strlen( $body ) >= 100 && ( preg_match( '#^[A-Za-z0-9+/]+={0,2}$#', $body ) || preg_match( '/^[0-9a-fA-F]+$/', $body ) ) ) {
					$add( 'cfg.encoded_string', Severity::MEDIUM, $line );
				}
				if ( ! in_array( $current_define, self::URL_CONSTANTS, true ) && preg_match( '#https?://([^/\'"\s:]+)#i', $value, $m ) && ! Scan_Context::is_own_host( $m[1] ) && ! $is_secret ) {
					$add( 'cfg.external_url', Severity::MEDIUM, $line, strtolower( $m[1] ) );
				}
			}
		}

		// Raise to CRITICAL when the PHP analyzer sees executed hidden code or request input.
		$analyzer = new Php_Analyzer();
		foreach ( $analyzer->analyze( $content, 'wp-config.php' ) as $s ) {
			if ( Severity::CRITICAL === $s['severity'] ) {
				$add( 'cfg.dangerous_call', Severity::CRITICAL, (int) $s['line'], $s['rule'] );
			}
		}

		// One signal per rule and line.
		$unique = array();
		foreach ( $signals as $signal ) {
			$key = $signal['rule'] . '|' . $signal['line'];
			if ( ! isset( $unique[ $key ] ) || Severity::rank( $signal['severity'] ) > Severity::rank( $unique[ $key ]['severity'] ) ) {
				$unique[ $key ] = $signal;
			}
		}
		return array_values( $unique );
	}

	/**
	 * End index of the statement starting at $i.
	 *
	 * @param array<int,array> $tokens Tokens.
	 * @param int              $i      Start.
	 */
	private function statement_end( array $tokens, int $i ): int {
		$count = count( $tokens );
		for ( $j = $i; $j < $count; $j++ ) {
			if ( ';' === $tokens[ $j ][0] || T_CLOSE_TAG === $tokens[ $j ][0] ) {
				return $j;
			}
		}
		return $count - 1;
	}

	/**
	 * String literals between two indexes.
	 *
	 * @param array<int,array> $tokens Tokens.
	 * @param int              $from   From.
	 * @param int              $to     To.
	 * @return string[]
	 */
	private function strings_between( array $tokens, int $from, int $to ): array {
		$out = array();
		for ( $j = $from; $j <= $to; $j++ ) {
			if ( T_CONSTANT_ENCAPSED_STRING === $tokens[ $j ][0] ) {
				$out[] = trim( $tokens[ $j ][1], '\'"' );
			}
		}
		return $out;
	}
}
