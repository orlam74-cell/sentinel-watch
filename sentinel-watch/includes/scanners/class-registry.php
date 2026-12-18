<?php
/**
 * Registry of scan modules.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

defined( 'ABSPATH' ) || exit;

/**
 * Registry.
 */
final class Registry {

	/**
	 * Instances.
	 *
	 * @var Scanner_Interface[]|null
	 */
	private static ?array $scanners = null;

	/**
	 * All registered scanners, keyed by id.
	 *
	 * @return array<string,Scanner_Interface>
	 */
	public static function all(): array {
		if ( null === self::$scanners ) {
			$defaults = array(
				new Integrity_Scanner(),
				new Core_Integrity_Scanner(),
				new File_Scanner(),
				new Php_Scanner(),
				new Malware_Scanner(),
				new Htaccess_Scanner(),
				new Config_Scanner(),
				new Rest_Api_Scanner(),
				new Plugins_Scanner(),
				new Vulns_Scanner(),
				// Last: it reads the findings of all other modules.
				new Components_Scanner(),
			);
			/**
			 * Filter the scan modules. Each must implement Scanner_Interface.
			 *
			 * @param Scanner_Interface[] $scanners Scanners.
			 */
			$list = apply_filters( 'sntw_scanners', $defaults );
			$out  = array();
			foreach ( (array) $list as $scanner ) {
				if ( $scanner instanceof Scanner_Interface ) {
					$out[ $scanner->id() ] = $scanner;
				}
			}
			self::$scanners = $out;
		}
		return self::$scanners;
	}

	/**
	 * One scanner.
	 *
	 * @param string $id Module id.
	 */
	public static function get( string $id ): ?Scanner_Interface {
		return self::all()[ $id ] ?? null;
	}

	/**
	 * Module labels.
	 *
	 * @return array<string,string>
	 */
	public static function labels(): array {
		$out = array();
		foreach ( self::all() as $id => $scanner ) {
			$out[ $id ] = $scanner->label();
		}
		return $out;
	}

	/**
	 * Reset (tests).
	 */
	public static function reset(): void {
		self::$scanners = null;
	}
}
