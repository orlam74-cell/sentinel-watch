<?php
/**
 * Plugin settings.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Reads and sanitizes the settings stored in the sntw_settings option.
 */
final class Settings {

	public const OPTION = 'sntw_settings';

	/**
	 * Default values.
	 *
	 * @return array<string,mixed>
	 */
	public static function defaults(): array {
		return array(
			'scan_frequency'           => 'daily',
			'checksums_enabled'        => true,
			'update_check'             => true,
			'vuln_check'               => true,
			'email_enabled'            => true,
			'email_recipient'          => '',
			'excluded_paths'           => array(
				'wp-content/cache',
				'wp-content/upgrade',
				'wp-content/upgrade-temp-backup',
				'wp-content/updraft',
				'wp-content/ai1wm-backups',
				'wp-content/backups-dup-lite',
				'wp-content/backups-dup-pro',
				'wp-content/wpvividbackups',
				'wp-content/backup-db',
			),
			'max_file_size_mb'         => 5,
			'retention_days'           => 90,
			'delete_data_on_uninstall' => false,
		);
	}

	/**
	 * All settings merged with defaults.
	 *
	 * @return array<string,mixed>
	 */
	public static function all(): array {
		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}
		return array_merge( self::defaults(), $stored );
	}

	/**
	 * One setting.
	 *
	 * @param string $key Setting key.
	 * @return mixed
	 */
	public static function get( string $key ) {
		$all = self::all();
		return $all[ $key ] ?? null;
	}

	/**
	 * Max file size in bytes.
	 */
	public static function max_file_size(): int {
		return max( 1, (int) self::get( 'max_file_size_mb' ) ) * 1024 * 1024;
	}

	/**
	 * E-mail recipient, falling back to the admin address.
	 */
	public static function email_recipient(): string {
		$to = (string) self::get( 'email_recipient' );
		return is_email( $to ) ? $to : (string) get_option( 'admin_email' );
	}

	/**
	 * Sanitize raw input from the settings form.
	 *
	 * @param mixed $input Raw input.
	 * @return array<string,mixed>
	 */
	public static function sanitize( $input ): array {
		$input    = is_array( $input ) ? $input : array();
		$defaults = self::defaults();
		$out      = array();

		$freq                  = isset( $input['scan_frequency'] ) ? sanitize_key( $input['scan_frequency'] ) : $defaults['scan_frequency'];
		$out['scan_frequency'] = in_array( $freq, array( 'off', 'daily', 'weekly' ), true ) ? $freq : 'daily';

		$out['checksums_enabled']        = ! empty( $input['checksums_enabled'] );
		$out['update_check']             = ! empty( $input['update_check'] );
		$out['vuln_check']               = ! empty( $input['vuln_check'] );
		$out['email_enabled']            = ! empty( $input['email_enabled'] );
		$out['delete_data_on_uninstall'] = ! empty( $input['delete_data_on_uninstall'] );

		$email                  = isset( $input['email_recipient'] ) ? sanitize_email( (string) $input['email_recipient'] ) : '';
		$out['email_recipient'] = is_email( $email ) ? $email : '';

		$paths = $input['excluded_paths'] ?? array();
		if ( is_string( $paths ) ) {
			$paths = preg_split( '/[\r\n]+/', $paths );
		}
		$clean = array();
		foreach ( (array) $paths as $path ) {
			$path = self::normalize_relative_path( (string) $path );
			if ( '' !== $path ) {
				$clean[] = $path;
			}
		}
		$out['excluded_paths'] = array_values( array_unique( $clean ) );

		$out['max_file_size_mb'] = min( 512, max( 1, absint( $input['max_file_size_mb'] ?? $defaults['max_file_size_mb'] ) ) );
		$out['retention_days']   = min( 3650, max( 7, absint( $input['retention_days'] ?? $defaults['retention_days'] ) ) );

		return $out;
	}

	/**
	 * Normalize a path relative to the WordPress root. Rejects traversal.
	 *
	 * @param string $path Raw path.
	 */
	public static function normalize_relative_path( string $path ): string {
		$path = sanitize_text_field( $path );
		$path = str_replace( '\\', '/', trim( $path ) );
		$path = trim( $path, "/ \t" );
		if ( '' === $path || str_contains( $path, '..' ) || str_contains( $path, "\0" ) ) {
			return '';
		}
		return preg_replace( '#/+#', '/', $path );
	}
}
