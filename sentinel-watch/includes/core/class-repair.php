<?php
/**
 * Repair actions that write a configuration file: new salts in wp-config.php and
 * a clean .htaccess. Both run only after an explicit admin confirmation, keep a
 * checked backup first, write through a temporary file, check the site afterwards
 * and roll back on a server error. Salt values are never shown, stored or logged.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Audit_Log;
use NalO\SentinelWatch\Storage\Schema;

defined( 'ABSPATH' ) || exit;

/**
 * Repair service.
 */
final class Repair {

	/**
	 * Marker name for the site's own https/www redirect kept when cleaning a .htaccess.
	 */
	public const OWN_REDIRECT_BLOCK = 'Redirect to own site (https/www)';


	public const KIND_SALTS    = 'salts';
	public const KIND_HTACCESS = 'htaccess';

	public const STATUS_APPLIED     = 'applied';
	public const STATUS_ROLLED_BACK = 'rolled_back';
	public const STATUS_RESTORED    = 'restored';

	public const KEYS = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY', 'AUTH_SALT', 'SECURE_AUTH_SALT', 'LOGGED_IN_SALT', 'NONCE_SALT' );

	/**
	 * Characters for new keys: no quotes, backslash or dollar sign, so the value is safe in any PHP string literal.
	 */
	private const KEY_CHARS = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!#%&()*+,-./:;<=>?@[]^_{|}~';

	/**
	 * Installations that can be repaired: '' (main) plus the nested ones.
	 *
	 * @return string[]
	 */
	public static function installs(): array {
		$list = array( '' );
		foreach ( Paths::nested_installs() as $dir ) {
			$list[] = $dir;
		}
		sort( $list );
		return $list;
	}

	/**
	 * Is this a known installation?
	 *
	 * @param string $install Install folder ('' = main).
	 */
	public static function valid_install( string $install ): bool {
		return in_array( $install, self::installs(), true );
	}

	/**
	 * Absolute target file for a kind and installation.
	 *
	 * @param string $kind    salts|htaccess.
	 * @param string $install Install folder.
	 */
	public static function target( string $kind, string $install ): string {
		$base = '' === $install ? Paths::root() : Paths::root() . '/' . $install;
		if ( self::KIND_SALTS === $kind ) {
			if ( '' === $install ) {
				return (string) Paths::config_file();
			}
			return $base . '/wp-config.php';
		}
		return $base . '/.htaccess';
	}

	/**
	 * Can repairs run at all? Same rules as the quarantine.
	 *
	 * @return array{ok:bool,code:string,message:string}
	 */
	public static function availability(): array {
		$a = Quarantine::availability();
		if ( ! $a['ok'] ) {
			if ( 'file_mods_disallowed' === $a['code'] ) {
				$a['message'] = __( 'Repairs are switched off because DISALLOW_FILE_MODS is set: this site does not allow WordPress to change files.', 'sentinel-watch' );
			} elseif ( 'no_direct_fs' === $a['code'] ) {
				$a['message'] = __( 'Repairs are switched off because WordPress cannot write files directly on this server (it would need FTP details). Sentinel Watch never asks for FTP passwords.', 'sentinel-watch' );
			} elseif ( 'no_dir' === $a['code'] ) {
				$a['message'] = __( 'Repairs are switched off because no protected folder for backups could be created.', 'sentinel-watch' );
			} elseif ( 'dir_public' === $a['code'] ) {
				$a['message'] = __( 'Repairs are switched off because the protected backup folder can be opened from the web on this server.', 'sentinel-watch' );
			}
		}
		return $a;
	}

	/**
	 * What a repair would do, without changing anything.
	 *
	 * @param string              $kind    salts|htaccess.
	 * @param string              $install Install folder.
	 * @param array<string,mixed> $options keep (string[] block names), create (bool).
	 * @return array<string,mixed>
	 */
	public static function preview( string $kind, string $install, array $options = array() ): array {
		$out = array(
			'ok'      => false,
			'kind'    => $kind,
			'install' => $install,
			'path'    => '',
			'exists'  => false,
			'sha256'  => '',
			'message' => '',
		);
		if ( ! in_array( $kind, array( self::KIND_SALTS, self::KIND_HTACCESS ), true ) || ! self::valid_install( $install ) ) {
			$out['message'] = __( 'Unknown repair or installation.', 'sentinel-watch' );
			return $out;
		}
		$abs = self::target( $kind, $install );
		if ( '' === $abs ) {
			$out['message'] = __( 'wp-config.php was not found.', 'sentinel-watch' );
			return $out;
		}
		$out['path'] = Paths::relative( $abs );
		if ( is_link( $abs ) ) {
			$out['message'] = __( 'This file is a link. Sentinel Watch does not change links.', 'sentinel-watch' );
			return $out;
		}
		$exists        = is_file( $abs );
		$out['exists'] = $exists;
		$content       = $exists ? (string) file_get_contents( $abs ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		if ( $exists && ( ! is_readable( $abs ) || ! is_writable( $abs ) ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable -- check only.
			$out['message'] = __( 'This file cannot be read or written by WordPress. Change it yourself or ask your host.', 'sentinel-watch' );
			return $out;
		}
		$out['sha256'] = $exists ? hash( 'sha256', $content ) : '';

		if ( self::KIND_SALTS === $kind ) {
			if ( ! $exists ) {
				$out['message'] = __( 'wp-config.php was not found.', 'sentinel-watch' );
				return $out;
			}
			$plan = self::salts_plan( $content, $install );
			if ( '' !== $plan['refusal'] ) {
				$out['message'] = $plan['refusal'];
				return $out;
			}
			$out['keys'] = $plan['keys'];
			$out['ok']   = true;
			return $out;
		}

		if ( ! $exists && empty( $options['create'] ) ) {
			$out['message']    = __( 'There is no .htaccess file here. Sentinel Watch only creates one when you tick "Create the file".', 'sentinel-watch' );
			$out['can_create'] = true;
			return $out;
		}
		$flagged        = self::flagged_lines( $install );
		$keep           = isset( $options['keep'] ) && is_array( $options['keep'] ) ? $options['keep'] : null;
		$plan           = self::htaccess_plan( $content, $install, $keep, $flagged );
		$out['blocks']  = $plan['blocks'];
		$out['keep']    = $plan['keep'];
		$out['diff']    = \NalO\SentinelWatch\Admin\Diff::lines( $content, $plan['new'] );
		$out['flagged'] = $flagged;
		$out['new']     = $plan['new'];
		$out['same']    = $plan['new'] === $content;
		$out['ok']      = true;
		return $out;
	}

	/**
	 * Run a repair.
	 *
	 * @param string              $kind     salts|htaccess.
	 * @param string              $install  Install folder.
	 * @param string              $expected SHA-256 the admin saw ('' when the file did not exist).
	 * @param array<string,mixed> $options  keep, create, reason.
	 * @return array{ok:bool,message:string,id?:int,rolled_back?:bool}
	 */
	public static function apply( string $kind, string $install, string $expected, array $options = array() ): array {
		$available = self::availability();
		if ( ! $available['ok'] ) {
			return self::fail( $available['message'] );
		}
		$plan = self::preview( $kind, $install, $options );
		if ( ! $plan['ok'] ) {
			return self::fail( (string) $plan['message'] );
		}
		if ( ! hash_equals( (string) $plan['sha256'], $expected ) ) {
			return self::fail(
				sprintf(
					/* translators: 1: expected SHA-256, 2: current SHA-256. */
					__( 'The file changed after you opened the confirmation (expected SHA-256 %1$s, now %2$s). Nothing was changed; check it again.', 'sentinel-watch' ),
					'' !== $expected ? $expected : '-',
					'' !== $plan['sha256'] ? $plan['sha256'] : '-'
				)
			);
		}

		$abs = self::target( $kind, $install );
		$old = $plan['exists'] ? (string) file_get_contents( $abs ) : ''; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local file.
		if ( $plan['exists'] && ! hash_equals( $expected, hash( 'sha256', $old ) ) ) {
			return self::fail( __( 'The file changed while it was being read. Nothing was changed.', 'sentinel-watch' ) );
		}

		if ( self::KIND_SALTS === $kind ) {
			$built = self::salts_build( $old, $install );
			if ( '' !== $built['refusal'] ) {
				return self::fail( $built['refusal'] );
			}
			$new = $built['content'];
		} else {
			$new = (string) $plan['new'];
		}
		/**
		 * Filters the new file content just before it is written. Used by the tests to simulate a broken write.
		 *
		 * @param string $new     New content.
		 * @param string $kind    salts|htaccess.
		 * @param string $install Install folder ('' = main).
		 */
		$new = (string) apply_filters( 'sntw_repair_new_content', $new, $kind, $install );

		// 1. Backup, read back and checked.
		$stored = '';
		if ( $plan['exists'] ) {
			$stored = self::store_backup( $old );
			if ( '' === $stored ) {
				return self::fail( __( 'The backup could not be written or did not match the original. Nothing was changed.', 'sentinel-watch' ) );
			}
		}
		$perms = $plan['exists'] ? (int) ( fileperms( $abs ) & 0777 ) : ( self::KIND_SALTS === $kind ? 0640 : 0644 );

		// The site as it answers now, so a page that already failed is not blamed on the repair.
		$health_before = self::health( $install );

		// 2. Safe write.
		$written = self::safe_write( $abs, $new, $perms );
		if ( '' !== $written ) {
			return self::fail( $written );
		}

		global $wpdb;
		$now = current_time( 'mysql', true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- own table.
		$wpdb->insert(
			Schema::table( 'backups' ),
			array(
				'kind'          => $kind,
				'install'       => $install,
				'path'          => Paths::relative( $abs ),
				'sha256_before' => $plan['exists'] ? $expected : '',
				'sha256_after'  => hash( 'sha256', $new ),
				'size'          => strlen( $old ),
				'perms'         => $perms,
				'existed'       => $plan['exists'] ? 1 : 0,
				'stored_name'   => $stored,
				'status'        => self::STATUS_APPLIED,
				'user_id'       => get_current_user_id(),
				'created_at'    => $now,
				'note'          => self::KIND_HTACCESS === $kind ? wp_json_encode( array( 'kept' => array_values( (array) ( $plan['keep'] ?? array() ) ) ) ) : '',
			)
		);
		$id = (int) $wpdb->insert_id;

		// 3. Check the site. A server error means the change broke it: put the backup back.
		$health = self::health( $install, $health_before['codes'] );
		if ( ! $health['ok'] ) {
			$undo = $plan['exists'] ? self::safe_write( $abs, $old, $perms ) : ( wp_delete_file( $abs ) || ! file_exists( $abs ) ? '' : 'delete failed' );
			self::set_status( $id, self::STATUS_ROLLED_BACK );
			Audit_Log::add(
				'repair_rollback',
				'backup',
				(string) $id,
				(string) ( $options['reason'] ?? '' ),
				array(
					'kind'    => $kind,
					'path'    => Paths::relative( $abs ),
					'install' => $install,
					'status'  => $health['detail'],
					'undone'  => '' === $undo,
				)
			);
			return array(
				'ok'          => false,
				'rolled_back' => true,
				'id'          => $id,
				'message'     => '' === $undo
					? sprintf(
						/* translators: 1: file path, 2: HTTP status details. */
						__( 'After the change the site answered with a server error (%2$s). The previous version of %1$s was put back automatically, so nothing changed.', 'sentinel-watch' ),
						Paths::relative( $abs ),
						$health['detail']
					)
					: sprintf(
						/* translators: 1: file path, 2: HTTP status details. */
						__( 'After the change the site answered with a server error (%2$s) and the previous version of %1$s could NOT be put back. Restore it from Sentinel Watch > Repair > Backups or ask your host.', 'sentinel-watch' ),
						Paths::relative( $abs ),
						$health['detail']
					),
			);
		}

		Audit_Log::add(
			self::KIND_SALTS === $kind ? 'repair_salts' : 'repair_htaccess',
			'backup',
			(string) $id,
			(string) ( $options['reason'] ?? '' ),
			array(
				'path'          => Paths::relative( $abs ),
				'install'       => $install,
				'sha256_before' => $plan['exists'] ? $expected : '',
				'sha256_after'  => hash( 'sha256', $new ),
				'kept_blocks'   => self::KIND_HTACCESS === $kind ? array_values( (array) ( $plan['keep'] ?? array() ) ) : array(),
			)
		);
		return array(
			'ok'      => true,
			'id'      => $id,
			'message' => self::KIND_SALTS === $kind
				? sprintf(
					/* translators: %s: file path. */
					__( 'New salts were written to %s. Everyone is logged out of this installation; log in again.', 'sentinel-watch' ),
					Paths::relative( $abs )
				)
				: ( ( $plan['keep'] ?? array() ) ? sprintf(
					/* translators: 1: file path, 2: kept blocks. */
					__( 'The suspicious lines were removed from %1$s. Kept: the WordPress rules and %2$s. A backup was kept under Sentinel Watch > Repair > Backups.', 'sentinel-watch' ),
					Paths::relative( $abs ),
					implode( ', ', array_map( static fn( $n ) => self::OWN_REDIRECT_BLOCK === $n ? __( 'the redirect to your own site (https/www)', 'sentinel-watch' ) : (string) $n, (array) $plan['keep'] ) )
				) : sprintf(
					/* translators: %s: file path. */
					__( '%s now contains only the WordPress rules. A backup was kept under Sentinel Watch > Repair > Backups.', 'sentinel-watch' ),
					Paths::relative( $abs )
				) ),
		);
	}

	/**
	 * Put a backup back (one click). Only when the file is still exactly as Sentinel Watch wrote it.
	 *
	 * @param int    $id     Backup id.
	 * @param string $reason Reason.
	 * @return array{ok:bool,message:string}
	 */
	public static function restore( int $id, string $reason = '' ): array {
		$available = self::availability();
		if ( ! $available['ok'] ) {
			return self::fail( $available['message'] );
		}
		$row = self::get( $id );
		if ( ! $row || self::STATUS_APPLIED !== $row->status ) {
			return self::fail( __( 'This backup cannot be put back (it was already put back or the change was undone).', 'sentinel-watch' ) );
		}
		$abs     = Paths::absolute( (string) $row->path );
		$current = is_file( $abs ) ? (string) hash_file( 'sha256', $abs ) : '';
		if ( ! hash_equals( (string) $row->sha256_after, $current ) ) {
			return self::fail(
				sprintf(
					/* translators: 1: file path, 2: SHA-256 written by Sentinel Watch, 3: current SHA-256. */
					__( '%1$s was changed after the repair (SHA-256 written by Sentinel Watch %2$s, now %3$s). The backup was not put back, so these newer changes are not lost.', 'sentinel-watch' ),
					(string) $row->path,
					(string) $row->sha256_after,
					'' !== $current ? $current : '-'
				)
			);
		}
		if ( (int) $row->existed ) {
			$content = self::read_backup( (string) $row->stored_name );
			if ( null === $content || ! hash_equals( (string) $row->sha256_before, hash( 'sha256', $content ) ) ) {
				return self::fail( __( 'The backup copy is missing or damaged. Nothing was changed.', 'sentinel-watch' ) );
			}
			$err = self::safe_write( $abs, $content, (int) $row->perms );
			if ( '' !== $err ) {
				return self::fail( $err );
			}
		} else {
			wp_delete_file( $abs );
			if ( file_exists( $abs ) ) {
				return self::fail( __( 'The file could not be removed (no permission). Nothing was changed.', 'sentinel-watch' ) );
			}
		}
		self::set_status( $id, self::STATUS_RESTORED );
		Audit_Log::add(
			'repair_restore',
			'backup',
			(string) $id,
			$reason,
			array(
				'path'   => (string) $row->path,
				'sha256' => (string) $row->sha256_before,
			)
		);
		return array(
			'ok'      => true,
			'message' => sprintf(
				/* translators: %s: file path. */
				__( 'The previous version of %s was put back.', 'sentinel-watch' ),
				(string) $row->path
			),
		);
	}

	/**
	 * One backup row.
	 *
	 * @param int $id Id.
	 */
	public static function get( int $id ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'backups' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- own table.
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) );
		return $row ? $row : null;
	}

	/**
	 * All backups, newest first.
	 *
	 * @param int $limit Max rows.
	 * @return object[]
	 */
	public static function all( int $limit = 200 ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'backups' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- own table.
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d", $limit ) );
	}

	// ------------------------------------------------------------------ salts

	/**
	 * Where each key stands in wp-config.php. Only plain string literals are accepted.
	 *
	 * @param string $content File content.
	 * @param string $install Install folder.
	 * @return array{refusal:string,keys:array<string,string>,spans:array<string,array{0:int,1:int,2:string}>}
	 */
	public static function salts_plan( string $content, string $install ): array {
		$out   = array(
			'refusal' => '',
			'keys'    => array(),
			'spans'   => array(),
		);
		$found = self::find_defines( $content );
		if ( null === $found ) {
			$out['refusal'] = __( 'wp-config.php could not be read as PHP. Change the salts yourself.', 'sentinel-watch' );
			return $out;
		}
		$how = __( 'Do it yourself instead: get new values from https://api.wordpress.org/secret-key/1.1/salt/ or run "wp config shuffle-salts", and replace the 8 lines in wp-config.php.', 'sentinel-watch' );
		foreach ( self::KEYS as $key ) {
			$list = $found[ $key ] ?? array();
			if ( count( $list ) > 1 ) {
				/* translators: 1: constant name, 2: how to do it by hand. */
				$out['refusal'] = sprintf( __( '%1$s is defined more than once in wp-config.php, so it is not clear which value is used. %2$s', 'sentinel-watch' ), $key, $how );
				return $out;
			}
			if ( 1 === count( $list ) ) {
				if ( null === $list[0] ) {
					/* translators: 1: constant name, 2: how to do it by hand. */
					$out['refusal'] = sprintf( __( 'The value of %1$s does not come from a plain text value in wp-config.php (for example getenv() or another file). %2$s', 'sentinel-watch' ), $key, $how );
					return $out;
				}
				$out['keys'][ $key ]  = 'replace';
				$out['spans'][ $key ] = $list[0];
				continue;
			}
			// Missing from this file. For the main site it may still come from elsewhere.
			if ( '' === $install && defined( $key ) ) {
				/* translators: 1: constant name, 2: how to do it by hand. */
				$out['refusal'] = sprintf( __( '%1$s is set somewhere other than wp-config.php (for example a server setting or another file). %2$s', 'sentinel-watch' ), $key, $how );
				return $out;
			}
			$out['keys'][ $key ] = 'add';
		}
		if ( in_array( 'add', $out['keys'], true ) && null === self::settings_line_offset( $content ) ) {
			/* translators: %s: how to do it by hand. */
			$out['refusal'] = sprintf( __( 'Some keys are missing and the line that loads wp-settings.php was not found, so there is no safe place to add them. %s', 'sentinel-watch' ), $how );
		}
		return $out;
	}

	/**
	 * Build the new wp-config.php content and prove that nothing else changed.
	 *
	 * @param string $content Old content.
	 * @param string $install Install folder.
	 * @return array{refusal:string,content:string}
	 */
	private static function salts_build( string $content, string $install ): array {
		$plan = self::salts_plan( $content, $install );
		if ( '' !== $plan['refusal'] ) {
			return array(
				'refusal' => $plan['refusal'],
				'content' => '',
			);
		}
		// Replace from the end so earlier offsets stay valid.
		$spans = $plan['spans'];
		uasort( $spans, static fn ( $a, $b ) => $b[0] <=> $a[0] );
		$new = $content;
		foreach ( $spans as $span ) {
			$quote = $span[2];
			$new   = substr( $new, 0, $span[0] ) . $quote . self::random_key() . $quote . substr( $new, $span[0] + $span[1] );
		}
		$add = array_keys( array_filter( $plan['keys'], static fn ( $v ) => 'add' === $v ) );
		if ( $add ) {
			$at    = (int) self::settings_line_offset( $new );
			$lines = '';
			foreach ( $add as $key ) {
				$lines .= "define( '" . $key . "', '" . self::random_key() . "' );\n";
			}
			$new = substr( $new, 0, $at ) . $lines . substr( $new, $at );
		}

		// Proof: with the values (and added lines) taken out, both files are identical.
		$check = self::salts_plan( $new, $install );
		if ( '' !== $check['refusal'] || count( $check['spans'] ) !== count( self::KEYS ) ) {
			return array(
				'refusal' => __( 'The new wp-config.php could not be checked. Nothing was changed.', 'sentinel-watch' ),
				'content' => '',
			);
		}
		$strip_new = self::strip_spans( $new, $check['spans'] );
		$old_spans = $plan['spans'];
		$strip_old = self::strip_spans( $content, $old_spans );
		if ( $add ) {
			// Added lines are whole lines: remove them from the new text before comparing.
			$strip_new = preg_replace( "/^define\\( '(?:" . implode( '|', $add ) . ")', '' \\);\\n/m", '', $strip_new );
		}
		foreach ( $check['spans'] as $key => $span ) {
			$old_value = isset( $old_spans[ $key ] ) ? substr( $content, $old_spans[ $key ][0], $old_spans[ $key ][1] ) : '';
			if ( substr( $new, $span[0], $span[1] ) === $old_value ) {
				return array(
					'refusal' => __( 'A new key was equal to the old one. Nothing was changed; try again.', 'sentinel-watch' ),
					'content' => '',
				);
			}
		}
		if ( $strip_new !== $strip_old ) {
			return array(
				'refusal' => __( 'The rest of wp-config.php would not stay exactly the same. Nothing was changed.', 'sentinel-watch' ),
				'content' => '',
			);
		}
		return array(
			'refusal' => '',
			'content' => $new,
		);
	}

	/**
	 * Remove value spans (keeping the quotes out too) from a text.
	 *
	 * @param string                                    $text  Text.
	 * @param array<string,array{0:int,1:int,2:string}> $spans Spans.
	 */
	private static function strip_spans( string $text, array $spans ): string {
		uasort( $spans, static fn ( $a, $b ) => $b[0] <=> $a[0] );
		foreach ( $spans as $span ) {
			$text = substr( $text, 0, $span[0] ) . "''" . substr( $text, $span[0] + $span[1] );
		}
		return $text;
	}

	/**
	 * Find define( 'KEY', <value> ) calls for the salt keys with token offsets.
	 * The value is [offset, length, quote] for a plain string literal, or null for anything else.
	 *
	 * @param string $content PHP source.
	 * @return array<string,array<int,array{0:int,1:int,2:string}|null>>|null
	 */
	public static function find_defines( string $content ): ?array {
		try {
			$tokens = token_get_all( $content, TOKEN_PARSE );
		} catch ( \Throwable $e ) {
			return null;
		}
		$list   = array();
		$offset = 0;
		foreach ( $tokens as $t ) {
			$text    = is_array( $t ) ? $t[1] : $t;
			$list[]  = array(
				'id'     => is_array( $t ) ? $t[0] : null,
				'text'   => $text,
				'offset' => $offset,
			);
			$offset += strlen( $text );
		}
		$skip  = array( T_WHITESPACE, T_COMMENT, T_DOC_COMMENT );
		$next  = static function ( int $i ) use ( $list, $skip ): int {
			$n = count( $list );
			for ( $j = $i + 1; $j < $n; $j++ ) {
				if ( ! in_array( $list[ $j ]['id'], $skip, true ) ) {
					return $j;
				}
			}
			return -1;
		};
		$found = array();
		$count = count( $list );
		for ( $i = 0; $i < $count; $i++ ) {
			if ( T_STRING !== $list[ $i ]['id'] || 'define' !== strtolower( $list[ $i ]['text'] ) ) {
				continue;
			}
			$p = $next( $i );
			if ( $p < 0 || '(' !== $list[ $p ]['text'] ) {
				continue;
			}
			$name = $next( $p );
			if ( $name < 0 || T_CONSTANT_ENCAPSED_STRING !== $list[ $name ]['id'] ) {
				continue;
			}
			$key = substr( $list[ $name ]['text'], 1, -1 );
			if ( ! in_array( $key, self::KEYS, true ) ) {
				continue;
			}
			$comma = $next( $name );
			$value = $comma >= 0 ? $next( $comma ) : -1;
			$close = $value >= 0 ? $next( $value ) : -1;
			if ( $comma < 0 || ',' !== $list[ $comma ]['text'] || $value < 0 || T_CONSTANT_ENCAPSED_STRING !== $list[ $value ]['id'] || $close < 0 || ')' !== $list[ $close ]['text'] ) {
				$found[ $key ][] = null;
				continue;
			}
			$raw = $list[ $value ]['text'];
			// A double-quoted value with $ could interpolate: not a plain value.
			if ( '"' === $raw[0] && str_contains( $raw, '$' ) ) {
				$found[ $key ][] = null;
				continue;
			}
			$found[ $key ][] = array( $list[ $value ]['offset'], strlen( $raw ), $raw[0] );
		}
		return $found;
	}

	/**
	 * Byte offset of the start of the line that loads wp-settings.php.
	 *
	 * @param string $content File content.
	 */
	private static function settings_line_offset( string $content ): ?int {
		if ( preg_match( '/^[^\n]*(?:require|include)(?:_once)?[^\n;]*wp-settings\.php[^\n]*$/m', $content, $m, PREG_OFFSET_CAPTURE ) ) {
			return (int) $m[0][1];
		}
		return null;
	}

	/**
	 * A new random 64-character key from a cryptographically secure source.
	 */
	private static function random_key(): string {
		$chars = self::KEY_CHARS;
		$max   = strlen( $chars ) - 1;
		$out   = '';
		for ( $i = 0; $i < 64; $i++ ) {
			$out .= $chars[ random_int( 0, $max ) ];
		}
		return $out;
	}

	// --------------------------------------------------------------- htaccess

	/**
	 * Plan for a clean .htaccess.
	 *
	 * @param string        $content Current content.
	 * @param string        $install Install folder.
	 * @param string[]|null $keep    Marker block names to keep; null keeps every complete block
	 *                               without a line that has an open finding.
	 * @param int[]         $flagged Line numbers (1-based) with an open finding.
	 * @return array{blocks:array<int,array{name:string,lines:int,kept:bool,flagged:bool}>,new:string,keep:string[]}
	 */
	public static function htaccess_plan( string $content, string $install, ?array $keep, array $flagged = array() ): array {
		$lines  = '' === $content ? array() : preg_split( "/\r\n|\n|\r/", rtrim( $content, "\r\n" ) );
		$blocks = array();
		$kept   = array();
		$open   = null;
		$buffer = array();
		$start  = 0;
		$names  = array();
		foreach ( $lines as $index => $line ) {
			if ( null === $open && preg_match( '/^\s*#\s*BEGIN\s+(.+?)\s*$/', $line, $m ) ) {
				$open   = $m[1];
				$buffer = array( $line );
				$start  = $index + 1;
				continue;
			}
			if ( null !== $open ) {
				$buffer[] = $line;
				if ( preg_match( '/^\s*#\s*END\s+' . preg_quote( $open, '/' ) . '\s*$/', $line ) ) {
					if ( 'WordPress' !== $open ) {
						$end      = $index + 1;
						$has_flag = (bool) array_filter( $flagged, static fn( $n ) => (int) $n >= $start && (int) $n <= $end );
						$is_kept  = null === $keep ? ! $has_flag : in_array( $open, $keep, true );
						$blocks[] = array(
							'name'    => $open,
							'lines'   => count( $buffer ),
							'kept'    => $is_kept,
							'flagged' => $has_flag,
						);
						if ( $is_kept ) {
							$kept[]  = implode( "\n", $buffer );
							$names[] = $open;
						}
					}
					$open = null;
				}
			}
		}
		// The site's own https/www redirect written outside any block: kept as a marked block
		// (like a plugin block), so cleaning never switches https off.
		$own = self::own_redirect_lines( $lines, $flagged );
		if ( $own ) {
			$name    = self::OWN_REDIRECT_BLOCK;
			$is_kept = null === $keep ? true : in_array( $name, $keep, true );
			array_unshift(
				$blocks,
				array(
					'name'    => $name,
					'lines'   => count( $own ) + 5,
					'kept'    => $is_kept,
					'flagged' => false,
				)
			);
			if ( $is_kept ) {
				array_unshift( $kept, implode( "\n", array_merge( array( '# BEGIN ' . $name, '<IfModule mod_rewrite.c>', 'RewriteEngine On' ), $own, array( '</IfModule>', '# END ' . $name ) ) ) );
				array_unshift( $names, $name );
			}
		}
		$parts   = $kept;
		$parts[] = self::wordpress_block( $install );
		$new     = implode( "\n\n", $parts ) . "\n";

		return array(
			'blocks' => $blocks,
			'new'    => $new,
			'keep'   => $names,
		);
	}

	/**
	 * Lines outside every marker block that redirect to the site's own name (http to https,
	 * adding or removing www): each RewriteRule with its RewriteCond lines. A group with a
	 * line that has an open finding, or a condition on browser or referrer, is not kept.
	 *
	 * @param string[] $lines   All lines.
	 * @param int[]    $flagged Line numbers (1-based) with an open finding.
	 * @return string[]
	 */
	private static function own_redirect_lines( array $lines, array $flagged ): array {
		$out   = array();
		$group = array();
		$bad   = false;
		$open  = null;
		foreach ( $lines as $index => $line ) {
			$num  = $index + 1;
			$trim = trim( $line );
			if ( null === $open && preg_match( '/^#\s*BEGIN\s+(.+?)\s*$/', $trim, $m ) ) {
				$open  = $m[1];
				$group = array();
				continue;
			}
			if ( null !== $open ) {
				if ( preg_match( '/^#\s*END\s+' . preg_quote( $open, '/' ) . '\s*$/', $trim ) ) {
					$open = null;
				}
				continue;
			}
			if ( preg_match( '/^RewriteCond\s+(\S+)/i', $trim, $m ) ) {
				$group[] = $trim;
				$bad     = $bad || in_array( $num, $flagged, true ) || (bool) preg_match( '/HTTP_USER_AGENT|HTTP_REFERER/i', $m[1] );
				continue;
			}
			if ( preg_match( '/^RewriteRule\s+\S+\s+(\S+)/i', $trim, $m ) ) {
				$target = trim( $m[1], '"\'' );
				$own    = (bool) preg_match( '#^https?://#i', $target ) && null === \NalO\SentinelWatch\Scanners\Htaccess_Scanner::url_host( $target );
				if ( $own && ! $bad && ! in_array( $num, $flagged, true ) ) {
					foreach ( $group as $cond ) {
						$out[] = $cond;
					}
					$out[] = $trim;
				}
				$group = array();
				$bad   = false;
				continue;
			}
			if ( '' !== $trim && ! str_starts_with( $trim, '#' ) && ! preg_match( '/^(RewriteEngine|RewriteBase|<\/?IfModule)/i', $trim ) ) {
				$group = array();
				$bad   = false;
			}
		}
		return $out;
	}

	/**
	 * Line numbers in the .htaccess of an installation that produced an open finding.
	 *
	 * @param string $install Install folder.
	 * @return int[]
	 */
	public static function flagged_lines( string $install ): array {
		global $wpdb;
		$path  = '' === $install ? '.htaccess' : $install . '/.htaccess';
		$table = esc_sql( Schema::table( 'findings' ) );
		// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,PluginCheck.Security.DirectDB.UnescapedDBParameter -- own table.
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT line FROM {$table} WHERE path = %s AND status = 'open' AND resolved_scan_id IS NULL AND line > 0", $path ) ) );
	}

	/**
	 * The standard WordPress block, with the right RewriteBase for the installation.
	 *
	 * @param string $install Install folder.
	 */
	public static function wordpress_block( string $install ): string {
		$home = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$base = '/' . trim( $home, '/' );
		$base = '/' === $base ? '/' : $base . '/';
		if ( '' !== $install ) {
			$base .= trim( $install, '/' ) . '/';
		}
		return implode(
			"\n",
			array(
				'# BEGIN WordPress',
				'# The directives (lines) between "BEGIN WordPress" and "END WordPress" are',
				'# dynamically generated, and should only be modified via WordPress filters.',
				'# Any changes to the directives between these markers will be overwritten.',
				'<IfModule mod_rewrite.c>',
				'RewriteEngine On',
				'RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]',
				'RewriteBase ' . $base,
				'RewriteRule ^index\.php$ - [L]',
				'RewriteCond %{REQUEST_FILENAME} !-f',
				'RewriteCond %{REQUEST_FILENAME} !-d',
				'RewriteRule . ' . $base . 'index.php [L]',
				'</IfModule>',
				'',
				'# END WordPress',
			)
		);
	}

	// ----------------------------------------------------------------- shared

	/**
	 * Store a checked, compressed backup. Returns the stored name or '' on failure.
	 *
	 * @param string $content Content.
	 */
	private static function store_backup( string $content ): string {
		$fs  = Quarantine::filesystem();
		$dir = self::backup_dir();
		if ( ! $fs || '' === $dir ) {
			return '';
		}
		$sha    = hash( 'sha256', $content );
		$stored = $sha . '.gz';
		$target = $dir . '/' . $stored;
		if ( ! $fs->exists( $target ) ) {
			$packed = gzencode( $content, 6 );
			if ( false === $packed || ! $fs->put_contents( $target, $packed, FS_CHMOD_FILE ) ) {
				return '';
			}
		}
		$check = self::read_backup( $stored );
		return null !== $check && hash_equals( $sha, hash( 'sha256', $check ) ) ? $stored : '';
	}

	/**
	 * Read a backup copy.
	 *
	 * @param string $stored Stored name.
	 */
	private static function read_backup( string $stored ): ?string {
		$fs  = Quarantine::filesystem();
		$dir = self::backup_dir();
		if ( ! $fs || '' === $dir || ! preg_match( '/^[a-f0-9]{64}\.gz$/', $stored ) ) {
			return null;
		}
		$packed = $fs->get_contents( $dir . '/' . $stored );
		if ( false === $packed ) {
			return null;
		}
		$content = gzdecode( $packed );
		return false === $content ? null : $content;
	}

	/**
	 * Backups folder inside the protected quarantine folder.
	 */
	public static function backup_dir(): string {
		$base = Quarantine::dir();
		$fs   = Quarantine::filesystem();
		if ( '' === $base || ! $fs ) {
			return '';
		}
		$dir = $base . '/backups';
		if ( ! is_dir( $dir ) ) {
			if ( ! $fs->mkdir( $dir, FS_CHMOD_DIR ) ) {
				return '';
			}
			$fs->put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n", FS_CHMOD_FILE );
		}
		return $dir;
	}

	/**
	 * Write through a temporary file in the same folder, check it, then replace the original.
	 * Returns '' on success or an error message.
	 *
	 * @param string $abs     Target.
	 * @param string $content Content.
	 * @param int    $perms   Permissions.
	 */
	private static function safe_write( string $abs, string $content, int $perms ): string {
		$fs = Quarantine::filesystem();
		if ( ! $fs ) {
			return __( 'WordPress cannot write files directly on this server. Nothing was changed.', 'sentinel-watch' );
		}
		$tmp = dirname( $abs ) . '/.sntw-tmp-' . strtolower( wp_generate_password( 10, false ) );
		if ( ! $fs->put_contents( $tmp, $content, $perms ) ) {
			return __( 'The new file could not be written (no permission). Nothing was changed.', 'sentinel-watch' );
		}
		$check = $fs->get_contents( $tmp );
		if ( false === $check || ! hash_equals( hash( 'sha256', $content ), hash( 'sha256', $check ) ) ) {
			$fs->delete( $tmp );
			return __( 'The new file did not match after writing. Nothing was changed.', 'sentinel-watch' );
		}
		// rename() replaces the file in one step on the same disk; move() is the fallback.
		$moved = @rename( $tmp, $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.rename_rename,WordPress.PHP.NoSilencedErrors.Discouraged -- atomic replace inside the same folder.
		if ( ! $moved && ! $fs->move( $tmp, $abs, true ) ) {
			$fs->delete( $tmp );
			return __( 'The file could not be replaced (no permission). Nothing was changed.', 'sentinel-watch' );
		}
		$fs->chmod( $abs, $perms );
		clearstatcache( true, $abs );
		// Without this, PHP's opcode cache can keep running the old wp-config.php for a while.
		if ( function_exists( 'opcache_invalidate' ) ) {
			opcache_invalidate( $abs, true );
		}
		if ( ! hash_equals( hash( 'sha256', $content ), (string) hash_file( 'sha256', $abs ) ) ) {
			return __( 'The file did not have the expected content after writing.', 'sentinel-watch' );
		}
		return '';
	}

	/**
	 * Request the front page and the login page of an installation. A 5xx answer counts as a
	 * failure, unless that page already answered 5xx before the change. An unreachable site
	 * (no loopback requests possible) is not counted as a failure.
	 *
	 * @param string            $install Install folder.
	 * @param array<string,int> $before  Codes measured before the change.
	 * @return array{ok:bool,detail:string,codes:array<string,int>}
	 */
	public static function health( string $install, array $before = array() ): array {
		$base   = untrailingslashit( home_url() ) . ( '' === $install ? '' : '/' . trim( $install, '/' ) );
		$detail = array();
		$codes  = array();
		$ok     = true;
		foreach ( array( '/', '/wp-login.php' ) as $path ) {
			$response       = wp_remote_get(
				$base . $path,
				array(
					'timeout'     => 10,
					'redirection' => 0,
					'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter.
					'user-agent'  => 'SentinelWatch/' . SNTW_VERSION . ' (self-check)',
					'cookies'     => array(),
				)
			);
			$code           = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
			$codes[ $path ] = $code;
			$detail[]       = $path . ' ' . ( $code ? $code : '-' );
			if ( $code >= 500 && ( $before[ $path ] ?? 0 ) < 500 ) {
				$ok = false;
			}
		}
		return array(
			'ok'     => $ok,
			'detail' => implode( ', ', $detail ),
			'codes'  => $codes,
		);
	}

	/**
	 * Set a backup's status.
	 *
	 * @param int    $id     Id.
	 * @param string $status Status.
	 */
	private static function set_status( int $id, string $status ): void {
		global $wpdb;
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			Schema::table( 'backups' ),
			array(
				'status'     => $status,
				'changed_at' => current_time( 'mysql', true ),
			),
			array( 'id' => $id )
		);
	}

	/**
	 * Failure result.
	 *
	 * @param string $message Message.
	 * @return array{ok:bool,message:string}
	 */
	private static function fail( string $message ): array {
		return array(
			'ok'      => false,
			'message' => $message,
		);
	}
}
