<?php
/**
 * PSR-4 style autoloader that follows the WordPress file naming convention.
 *
 * NalO\SentinelWatch\Scanners\Htaccess_Scanner  => includes/scanners/class-htaccess-scanner.php
 * NalO\SentinelWatch\Scanners\Scanner_Interface => includes/scanners/interface-scanner.php
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch;

defined( 'ABSPATH' ) || exit;

/**
 * Autoloader.
 */
final class Autoloader {

	private const PREFIX = __NAMESPACE__ . '\\';

	/**
	 * Register the autoloader.
	 */
	public static function register(): void {
		spl_autoload_register( array( self::class, 'load' ) );
	}

	/**
	 * Load a class from the plugin namespace.
	 *
	 * @param string $class_name Fully qualified class name.
	 */
	public static function load( string $class_name ): void {
		if ( ! str_starts_with( $class_name, self::PREFIX ) ) {
			return;
		}
		$relative = substr( $class_name, strlen( self::PREFIX ) );
		$parts    = explode( '\\', $relative );
		$name     = array_pop( $parts );
		$dir      = '';
		foreach ( $parts as $part ) {
			$dir .= strtolower( str_replace( '_', '-', $part ) ) . '/';
		}
		$file_base = strtolower( str_replace( '_', '-', $name ) );
		if ( str_ends_with( $file_base, '-interface' ) ) {
			$file = 'interface-' . substr( $file_base, 0, -10 ) . '.php';
		} else {
			$file = 'class-' . $file_base . '.php';
		}
		$path = SNTW_DIR . 'includes/' . $dir . $file;
		if ( is_readable( $path ) ) {
			require_once $path;
		}
	}
}
