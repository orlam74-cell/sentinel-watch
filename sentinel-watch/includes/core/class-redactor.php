<?php
/**
 * Removes secrets from any text before it is stored, shown, exported or e-mailed.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Secret redaction.
 */
final class Redactor {

	public const MASK = '[VERBORGEN]';

	/**
	 * Constant names whose values are always secret.
	 */
	private const SECRET_CONSTANTS = array(
		'DB_PASSWORD',
		'DB_USER',
		'AUTH_KEY',
		'SECURE_AUTH_KEY',
		'LOGGED_IN_KEY',
		'NONCE_KEY',
		'AUTH_SALT',
		'SECURE_AUTH_SALT',
		'LOGGED_IN_SALT',
		'NONCE_SALT',
		'WP_CACHE_KEY_SALT',
		'FTP_PASS',
		'FTP_USER',
		'FTP_PRIKEY',
		'SMTP_PASS',
		'SMTP_PASSWORD',
	);

	/**
	 * Is this constant name a secret?
	 *
	 * @param string $name Constant name.
	 */
	public static function is_secret_name( string $name ): bool {
		$name = strtoupper( $name );
		if ( in_array( $name, self::SECRET_CONSTANTS, true ) ) {
			return true;
		}
		return (bool) preg_match( '/(PASSWORD|PASSWD|_PASS$|SECRET|_KEY$|_SALT$|TOKEN|API_?KEY|PRIVATE|LICEN[CS]E_?KEY)/', $name );
	}

	/**
	 * Redact secrets in PHP-ish or config text.
	 *
	 * Handles:
	 *   define( 'DB_PASSWORD', 'value' );
	 *   define( "AUTH_KEY", getenv( 'X' ) ?: 'value' );
	 *   $password = 'value';  'api_key' => 'value'
	 *
	 * @param string $text Text.
	 */
	public static function redact( string $text ): string {
		if ( '' === $text ) {
			return $text;
		}
		$mask = self::MASK;

		// define( 'NAME', <anything up to the closing paren of the define> ).
		$text = preg_replace_callback(
			'/\bdefine\s*\(\s*([\'"])([A-Za-z0-9_]+)\1\s*,(.*?)\)\s*;/s',
			static function ( array $m ) use ( $mask ) {
				if ( ! self::is_secret_name( $m[2] ) ) {
					return $m[0];
				}
				return 'define( ' . $m[1] . $m[2] . $m[1] . ', \'' . $mask . '\' );';
			},
			$text
		);

		// Variables and array keys that look like secrets, assigned a string literal.
		$text = preg_replace(
			'/((?:\$|[\'"])[A-Za-z0-9_]*(?:pass(?:word|wd)?|secret|api_?key|token|private_?key|auth_?key)[A-Za-z0-9_]*[\'"]?\s*(?:=>|=)\s*)([\'"])(?:\\\\.|(?!\2).)*\2/i',
			'$1\'' . $mask . '\'',
			$text
		);

		// Unfinished define on a single evidence line (no closing paren captured).
		$text = preg_replace_callback(
			'/\bdefine\s*\(\s*([\'"])([A-Za-z0-9_]+)\1\s*,\s*([\'"]).*$/m',
			static function ( array $m ) use ( $mask ) {
				if ( ! self::is_secret_name( $m[2] ) ) {
					return $m[0];
				}
				return 'define( ' . $m[1] . $m[2] . $m[1] . ', \'' . $mask . '\' );';
			},
			$text
		);

		// Database connection strings with credentials: scheme://user:pass@host.
		$text = preg_replace( '#([a-z][a-z0-9+.-]*://[^:/\s@]+:)[^@\s/]+@#i', '$1' . $mask . '@', $text );

		return $text;
	}
}
