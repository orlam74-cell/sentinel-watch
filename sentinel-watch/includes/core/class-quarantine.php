<?php
/**
 * Manual quarantine: the only place where the plugin changes files of the website, and only
 * after an explicit action by an administrator. Nothing here runs during a scan.
 *
 * Flow: verify the file still matches the last scan, store a gzip copy named after its
 * SHA-256 in a protected folder, read the copy back and compare the hash, and only then
 * remove the original. Restore writes the copy back byte for byte with its permissions.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Audit_Log;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Schema;

defined( 'ABSPATH' ) || exit;

/**
 * Quarantine service.
 */
final class Quarantine {

	public const STATUS_QUARANTINED = 'quarantined';
	public const STATUS_RESTORED    = 'restored';
	public const STATUS_DELETED     = 'deleted';

	public const DIR_OPTION  = 'sntw_quarantine_dir';
	public const SAFE_OPTION = 'sntw_quarantine_check';
	public const DIR_PREFIX  = 'sentinel-watch-quarantine-';

	/**
	 * Largest file that can be quarantined (bytes).
	 */
	public const MAX_SIZE = 33554432;

	/**
	 * Was the web check done in this request?
	 *
	 * @var bool
	 */
	private static bool $checked_this_request = false;

	/**
	 * Can quarantine be used on this site? Returns the reason when it cannot.
	 *
	 * @return array{ok:bool,code:string,message:string}
	 */
	public static function availability(): array {
		if ( defined( 'DISALLOW_FILE_MODS' ) && DISALLOW_FILE_MODS ) {
			return self::state( false, 'file_mods_disallowed', __( 'Quarantine is switched off because DISALLOW_FILE_MODS is set: this site does not allow WordPress to change files.', 'sentinel-watch' ) );
		}
		if ( ! self::filesystem() ) {
			return self::state( false, 'no_direct_fs', __( 'Quarantine is switched off because WordPress cannot write files directly on this server (it would need FTP details). Sentinel Watch never asks for FTP passwords.', 'sentinel-watch' ) );
		}
		$dir = self::dir();
		if ( '' === $dir ) {
			return self::state( false, 'no_dir', __( 'Quarantine is switched off because no protected folder could be created.', 'sentinel-watch' ) );
		}
		$check = get_option( self::SAFE_OPTION, array() );
		if ( is_array( $check ) && ! empty( $check['public'] ) ) {
			return self::state( false, 'dir_public', __( 'Quarantine is switched off because the quarantine folder can be opened from the web on this server.', 'sentinel-watch' ) );
		}
		return self::state( true, 'ok', '' );
	}

	/**
	 * Result helper.
	 *
	 * @param bool   $ok      OK.
	 * @param string $code    Code.
	 * @param string $message Message.
	 * @return array{ok:bool,code:string,message:string}
	 */
	private static function state( bool $ok, string $code, string $message ): array {
		return array(
			'ok'      => $ok,
			'code'    => $code,
			'message' => $message,
		);
	}

	/**
	 * The WordPress filesystem, only with the "direct" method.
	 *
	 * @return \WP_Filesystem_Base|null
	 */
	public static function filesystem(): ?object {
		global $wp_filesystem;
		if ( ! function_exists( 'get_filesystem_method' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		// FS_METHOD is checked on its own too: WP-CLI forces "direct" through a filter.
		if ( ( defined( 'FS_METHOD' ) && 'direct' !== FS_METHOD ) || 'direct' !== get_filesystem_method() ) {
			return null;
		}
		if ( ! $wp_filesystem || 'direct' !== $wp_filesystem->method ) {
			if ( ! WP_Filesystem() ) {
				return null;
			}
		}
		return $wp_filesystem && 'direct' === $wp_filesystem->method ? $wp_filesystem : null;
	}

	/**
	 * Absolute quarantine folder, created on first use. Outside the WordPress folder when
	 * possible, otherwise a protected folder in wp-content.
	 */
	public static function dir(): string {
		$stored = get_option( self::DIR_OPTION, '' );
		if ( is_string( $stored ) && '' !== $stored && is_dir( $stored ) ) {
			return Paths::normalize( $stored );
		}
		$fs = self::filesystem();
		if ( ! $fs ) {
			return '';
		}
		$name       = self::DIR_PREFIX . strtolower( wp_generate_password( 12, false ) );
		$candidates = array(
			Paths::normalize( dirname( Paths::root() ) ) . '/' . $name,
			Paths::normalize( WP_CONTENT_DIR ) . '/' . $name,
		);
		foreach ( $candidates as $candidate ) {
			$parent = dirname( $candidate );
			if ( ! $fs->is_writable( $parent ) || ! $fs->mkdir( $candidate, FS_CHMOD_DIR ) ) {
				continue;
			}
			self::protect( $candidate );
			update_option( self::DIR_OPTION, $candidate, false );
			self::check_public( $candidate );
			return $candidate;
		}
		return '';
	}

	/**
	 * Check again whether a folder that was found reachable from the web is still reachable,
	 * so quarantine switches back on once the server is fixed.
	 */
	public static function recheck_if_public(): void {
		$check = get_option( self::SAFE_OPTION, array() );
		if ( is_array( $check ) && ! empty( $check['public'] ) && self::filesystem() && self::dir_inside_root() ) {
			self::check_public( self::dir() );
		}
	}

	/**
	 * Is the quarantine folder inside the WordPress folder (and so inside the web root)?
	 */
	public static function dir_inside_root(): bool {
		$dir = (string) get_option( self::DIR_OPTION, '' );
		return '' !== $dir && Paths::is_inside_root( $dir );
	}

	/**
	 * Relative path of the quarantine folder when it is inside the WordPress folder, for exclusion from scans.
	 */
	public static function relative_dir(): string {
		return self::dir_inside_root() ? Paths::relative( (string) get_option( self::DIR_OPTION, '' ) ) : '';
	}

	/**
	 * Write deny rules for Apache and IIS plus an empty index.php.
	 *
	 * @param string $dir Folder.
	 */
	private static function protect( string $dir ): void {
		$fs = self::filesystem();
		if ( ! $fs ) {
			return;
		}
		$fs->put_contents( $dir . '/.htaccess', "# Sentinel Watch quarantine: no web access.\n<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tOrder deny,allow\n\tDeny from all\n</IfModule>\n", FS_CHMOD_FILE );
		$fs->put_contents( $dir . '/web.config', "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration><system.webServer><authorization><deny users=\"*\" /></authorization></system.webServer></configuration>\n", FS_CHMOD_FILE );
		$fs->put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n", FS_CHMOD_FILE );
	}

	/**
	 * Check from the server itself whether a file in the folder can be downloaded over the web.
	 * Only done for a folder inside the WordPress folder; one outside it has no URL.
	 *
	 * @param string $dir Folder.
	 */
	public static function check_public( string $dir ): bool {
		$public = false;
		if ( Paths::is_inside_root( $dir ) ) {
			$fs    = self::filesystem();
			$token = wp_generate_password( 24, false );
			$probe = $dir . '/probe-' . strtolower( wp_generate_password( 8, false ) ) . '.txt';
			if ( $fs && $fs->put_contents( $probe, $token, FS_CHMOD_FILE ) ) {
				$url      = site_url( '/' . ltrim( Paths::relative( $probe ), '/' ) );
				$response = wp_remote_get(
					$url,
					array(
						'timeout'     => 8,
						'redirection' => 0,
						'sslverify'   => apply_filters( 'https_local_ssl_verify', false ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core filter.
						'user-agent'  => 'SentinelWatch/' . SNTW_VERSION . ' (self-check)',
					)
				);
				$public   = ! is_wp_error( $response ) && 200 === (int) wp_remote_retrieve_response_code( $response ) && str_contains( (string) wp_remote_retrieve_body( $response ), $token );
				$fs->delete( $probe );
			}
		}
		update_option(
			self::SAFE_OPTION,
			array(
				'public'     => $public,
				'checked_at' => time(),
			),
			false
		);
		return ! $public;
	}

	/**
	 * Why a path may not be quarantined ('' when it may).
	 *
	 * @param string $rel Relative path.
	 */
	public static function refusal( string $rel ): string {
		$name   = basename( $rel );
		$origin = Paths::classify( $rel );
		if ( '' === $rel || str_contains( $rel, '..' ) || str_starts_with( $rel, '/' ) ) {
			return __( 'Only files inside the WordPress folder can be quarantined.', 'sentinel-watch' );
		}
		$folder = dirname( $rel );
		$folder = '.' === $folder ? '' : $folder;
		// The main .htaccess of an installation is repaired, not quarantined; one in a sub-folder may go.
		if ( 'wp-config.php' === $name || ( '.htaccess' === $name && ( '' === $folder || in_array( $folder, Paths::nested_installs(), true ) ) ) ) {
			return __( 'This file is needed for the website to work. Use Sentinel Watch > Repair (new salts, clean .htaccess) or remove the suspicious lines yourself instead of quarantining the whole file.', 'sentinel-watch' );
		}
		if ( 'core' === $origin['source'] ) {
			return __( 'This is a WordPress core file. Reinstall WordPress via Dashboard > Updates instead; that replaces core files with the official versions.', 'sentinel-watch' );
		}
		$self = Paths::relative( untrailingslashit( SNTW_DIR ) );
		if ( '' !== $self && str_starts_with( $rel, $self . '/' ) ) {
			return __( 'Sentinel Watch does not quarantine its own files.', 'sentinel-watch' );
		}
		$qdir = self::relative_dir();
		if ( '' !== $qdir && str_starts_with( $rel, $qdir . '/' ) ) {
			return __( 'This file is already in the quarantine folder.', 'sentinel-watch' );
		}
		$abs = Paths::absolute( $rel );
		if ( is_link( $abs ) ) {
			return __( 'Links are not quarantined.', 'sentinel-watch' );
		}
		if ( is_dir( $abs ) ) {
			return __( 'This is a folder (a whole plugin or theme), not a file. Sentinel Watch quarantines single files: the files in it that have a finding are listed separately. To replace the whole plugin, see Plugins and themes.', 'sentinel-watch' );
		}
		if ( ! is_file( $abs ) ) {
			return __( 'The file no longer exists.', 'sentinel-watch' );
		}
		$real = realpath( $abs );
		if ( false === $real || ! Paths::is_inside_root( $real ) ) {
			return __( 'Only files inside the WordPress folder can be quarantined.', 'sentinel-watch' );
		}
		if ( (int) filesize( $abs ) > self::MAX_SIZE ) {
			return __( 'The file is too large to quarantine (more than 32 MB).', 'sentinel-watch' );
		}
		return '';
	}

	/**
	 * Is the file part of a plugin or theme? Used for an extra warning.
	 *
	 * @param string $rel Relative path.
	 */
	public static function in_extension( string $rel ): bool {
		return in_array( Paths::classify( $rel )['source'], array( 'plugin', 'theme', 'mu-plugin' ), true );
	}

	/**
	 * Move a file into quarantine.
	 *
	 * @param string $rel    Relative path.
	 * @param string $reason Reason (optional).
	 * @return array{ok:bool,message:string,id?:int}
	 */
	public static function place( string $rel, string $reason = '' ): array {
		// A folder inside the web root is checked again before moving (once per request): server rules can change.
		if ( ! self::$checked_this_request && self::filesystem() && self::dir_inside_root() ) {
			self::check_public( self::dir() );
			self::$checked_this_request = true;
		}
		$available = self::availability();
		if ( ! $available['ok'] ) {
			return self::fail( $available['message'] );
		}
		$refusal = self::refusal( $rel );
		if ( '' !== $refusal ) {
			return self::fail( $refusal );
		}
		$fs     = self::filesystem();
		$abs    = Paths::absolute( $rel );
		$record = Files_Repo::get_by_path( $rel );
		$sha    = (string) hash_file( 'sha256', $abs );
		if ( ! $record || null !== $record->deleted_at || ! hash_equals( (string) $record->sha256, $sha ) ) {
			return self::fail( __( 'The file changed after the last scan. Run a new scan first, so you know what you are moving.', 'sentinel-watch' ) );
		}
		$content = $fs->get_contents( $abs );
		if ( false === $content || ! hash_equals( $sha, hash( 'sha256', $content ) ) ) {
			return self::fail( __( 'The file could not be read completely. Nothing was changed.', 'sentinel-watch' ) );
		}
		$stored = $sha . '.gz';
		$target = self::dir() . '/' . $stored;
		$packed = gzencode( $content, 6 );
		if ( false === $packed || ( ! $fs->exists( $target ) && ! $fs->put_contents( $target, $packed, FS_CHMOD_FILE ) ) ) {
			return self::fail( __( 'The quarantine copy could not be written. Nothing was changed.', 'sentinel-watch' ) );
		}
		// Read the copy back and compare before touching the original.
		$check = self::read_copy( $stored );
		if ( null === $check || ! hash_equals( $sha, hash( 'sha256', $check ) ) ) {
			if ( ! self::copy_in_use( $stored ) ) {
				$fs->delete( $target );
			}
			return self::fail( __( 'The quarantine copy did not match the original. Nothing was changed.', 'sentinel-watch' ) );
		}
		$perms = (int) ( fileperms( $abs ) & 0777 );
		$mtime = (int) filemtime( $abs );
		if ( ! $fs->delete( $abs ) || file_exists( $abs ) ) {
			if ( ! self::copy_in_use( $stored ) ) {
				$fs->delete( $target );
			}
			return self::fail( __( 'The original file could not be removed (no permission). Nothing was changed.', 'sentinel-watch' ) );
		}

		global $wpdb;
		$finding_ids = Findings_Repo::ids_under( $rel, false );
		$now         = current_time( 'mysql', true );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery -- own table.
		$wpdb->insert(
			Schema::table( 'quarantine' ),
			array(
				'path'        => $rel,
				'path_hash'   => Files_Repo::path_hash( $rel ),
				'sha256'      => $sha,
				'size'        => strlen( $content ),
				'perms'       => $perms,
				'mtime'       => $mtime,
				'stored_name' => $stored,
				'finding_ids' => wp_json_encode( $finding_ids ),
				'status'      => self::STATUS_QUARANTINED,
				'reason'      => $reason,
				'user_id'     => get_current_user_id(),
				'created_at'  => $now,
			)
		);
		$id = (int) $wpdb->insert_id;

		// The file is gone on purpose: drop it from the baseline and close its findings.
		Files_Repo::update(
			(int) $record->id,
			array(
				'deleted_at'      => $now,
				'baseline_sha256' => null,
			)
		);
		Findings_Repo::close_for_path( $rel, __( 'Moved to quarantine.', 'sentinel-watch' ) );
		self::quarantined_hashes( true );
		Audit_Log::add(
			'quarantine_add',
			'quarantine',
			(string) $id,
			$reason,
			array(
				'path'   => $rel,
				'sha256' => $sha,
				'size'   => strlen( $content ),
			)
		);
		return array(
			'ok'      => true,
			'id'      => $id,
			'message' => sprintf(
				/* translators: %s: file path. */
				__( '%s was moved to quarantine. You can restore it at any time.', 'sentinel-watch' ),
				$rel
			),
		);
	}

	/**
	 * Restore a quarantined file to its original place.
	 *
	 * @param int    $id     Quarantine id.
	 * @param string $reason Reason (optional).
	 * @return array{ok:bool,message:string}
	 */
	public static function restore( int $id, string $reason = '' ): array {
		$available = self::availability();
		if ( ! $available['ok'] && 'dir_public' !== $available['code'] ) {
			return self::fail( $available['message'] );
		}
		$row = self::get( $id );
		if ( ! $row || self::STATUS_QUARANTINED !== $row->status ) {
			return self::fail( __( 'This file is not in quarantine.', 'sentinel-watch' ) );
		}
		$fs  = self::filesystem();
		$rel = (string) $row->path;
		$abs = Paths::absolute( $rel );
		if ( file_exists( $abs ) || is_link( $abs ) ) {
			$current = is_file( $abs ) ? (string) hash_file( 'sha256', $abs ) : '';
			return self::fail(
				sprintf(
					/* translators: 1: path, 2: hash of the file now in place, 3: hash of the quarantined file. */
					__( 'There is already a file at %1$s (SHA-256 %2$s). The quarantined version (SHA-256 %3$s) was not restored, so nothing was overwritten. Move or remove the current file first.', 'sentinel-watch' ),
					$rel,
					'' !== $current ? $current : '-',
					(string) $row->sha256
				)
			);
		}
		$content = self::read_copy( (string) $row->stored_name );
		if ( null === $content || ! hash_equals( (string) $row->sha256, hash( 'sha256', $content ) ) ) {
			return self::fail( __( 'The quarantine copy is missing or damaged. Nothing was restored.', 'sentinel-watch' ) );
		}
		$parent = dirname( $abs );
		if ( ! is_dir( $parent ) && ! wp_mkdir_p( $parent ) ) {
			return self::fail( __( 'The original folder could not be created. Nothing was restored.', 'sentinel-watch' ) );
		}
		$perms = (int) $row->perms > 0 ? (int) $row->perms : FS_CHMOD_FILE;
		if ( ! $fs->put_contents( $abs, $content, $perms ) || ! hash_equals( (string) $row->sha256, (string) hash_file( 'sha256', $abs ) ) ) {
			return self::fail( __( 'The file could not be written back. Check the folder permissions.', 'sentinel-watch' ) );
		}
		$fs->chmod( $abs, $perms );
		if ( (int) $row->mtime > 0 ) {
			$fs->touch( $abs, (int) $row->mtime );
		}
		self::set_status( $id, self::STATUS_RESTORED, 'restored_at' );
		// The bytes are the same as at the last scan: the file is back in the inventory.
		$record = Files_Repo::get_by_path( $rel );
		if ( $record ) {
			Files_Repo::update( (int) $record->id, array( 'deleted_at' => null ) );
		}
		Findings_Repo::reopen( self::finding_ids( $row ), __( 'Restored from quarantine.', 'sentinel-watch' ) );
		self::quarantined_hashes( true );
		Audit_Log::add(
			'quarantine_restore',
			'quarantine',
			(string) $id,
			$reason,
			array(
				'path'   => $rel,
				'sha256' => (string) $row->sha256,
			)
		);
		// The copy stays: copies are only removed by an explicit permanent delete.
		return array(
			'ok'      => true,
			'message' => sprintf(
				/* translators: %s: file path. */
				__( '%s was restored. Its findings need review again; run a scan to check it.', 'sentinel-watch' ),
				$rel
			),
		);
	}

	/**
	 * Delete the quarantine copy permanently. The log entry stays.
	 *
	 * @param int    $id     Quarantine id.
	 * @param string $reason Reason (optional).
	 * @return array{ok:bool,message:string}
	 */
	public static function delete( int $id, string $reason = '' ): array {
		$row = self::get( $id );
		if ( ! $row || ! in_array( $row->status, array( self::STATUS_QUARANTINED, self::STATUS_RESTORED ), true ) ) {
			return self::fail( __( 'This quarantine copy does not exist any more.', 'sentinel-watch' ) );
		}
		if ( ! self::filesystem() ) {
			return self::fail( __( 'WordPress cannot write files directly on this server.', 'sentinel-watch' ) );
		}
		self::set_status( $id, self::STATUS_DELETED, 'deleted_at' );
		self::remove_copy_if_unused( (string) $row->stored_name );
		if ( self::STATUS_QUARANTINED === $row->status ) {
			Findings_Repo::resolve_quarantined( self::finding_ids( $row ), __( 'The quarantine copy was deleted permanently.', 'sentinel-watch' ) );
		}
		Audit_Log::add(
			'quarantine_delete',
			'quarantine',
			(string) $id,
			$reason,
			array(
				'path'   => (string) $row->path,
				'sha256' => (string) $row->sha256,
			)
		);
		return array(
			'ok'      => true,
			'message' => sprintf(
				/* translators: %s: file path. */
				__( 'The quarantine copy of %s was deleted permanently.', 'sentinel-watch' ),
				(string) $row->path
			),
		);
	}

	/**
	 * Since 0.3.1 findings of quarantined files have their own status. Findings closed by an
	 * older version (status "resolved") are moved to "quarantined" while their file is still there.
	 */
	public static function migrate_finding_statuses(): void {
		$ids = array();
		foreach ( self::all( self::STATUS_QUARANTINED, 5000 ) as $row ) {
			$ids = array_merge( $ids, self::finding_ids( $row ) );
		}
		Findings_Repo::mark_quarantined( $ids );
	}

	/**
	 * Path hashes of files that are in quarantine now (cached per request).
	 *
	 * @param bool $refresh Reload from the database.
	 * @return array<string,bool>
	 */
	public static function quarantined_hashes( bool $refresh = false ): array {
		static $cache = null;
		if ( null === $cache || $refresh ) {
			global $wpdb;
			$table = esc_sql( Schema::table( 'quarantine' ) );
			$cache = array_fill_keys( (array) $wpdb->get_col( $wpdb->prepare( "SELECT path_hash FROM {$table} WHERE status = %s", self::STATUS_QUARANTINED ) ), true ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		}
		return $cache;
	}

	/**
	 * Whether a file was moved to quarantine and is still missing from its place.
	 *
	 * @param string $rel Relative path.
	 */
	public static function is_quarantined_and_gone( string $rel ): bool {
		$hashes = self::quarantined_hashes();
		if ( empty( $hashes[ Files_Repo::path_hash( $rel ) ] ) ) {
			return false;
		}
		return ! file_exists( Paths::absolute( $rel ) );
	}

	/**
	 * One quarantine record.
	 *
	 * @param int $id Id.
	 */
	public static function get( int $id ): ?object {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$table} WHERE id = %d", $id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		return $row ? $row : null;
	}

	/**
	 * Quarantine records, newest first.
	 *
	 * @param string $status Status filter ('' for all).
	 * @param int    $limit  Max rows.
	 * @return array<int,object>
	 */
	public static function all( string $status = '', int $limit = 200 ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		if ( '' === $status ) {
			return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d", $limit ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
		}
		return (array) $wpdb->get_results( $wpdb->prepare( "SELECT * FROM {$table} WHERE status = %s ORDER BY id DESC LIMIT %d", $status, $limit ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * Number of files currently in quarantine.
	 */
	public static function count_active(): int {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE status = %s", self::STATUS_QUARANTINED ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * Read and unpack a stored copy.
	 *
	 * @param string $stored Stored file name.
	 */
	private static function read_copy( string $stored ): ?string {
		if ( ! preg_match( '/^[a-f0-9]{64}\.gz$/', $stored ) ) {
			return null;
		}
		$fs = self::filesystem();
		if ( ! $fs ) {
			return null;
		}
		$packed = $fs->get_contents( self::dir() . '/' . $stored );
		if ( false === $packed ) {
			return null;
		}
		$content = gzdecode( $packed );
		return false === $content ? null : $content;
	}

	/**
	 * Is a stored copy still used by a quarantined record?
	 *
	 * @param string $stored Stored file name.
	 */
	private static function copy_in_use( string $stored ): bool {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE stored_name = %s AND status IN (%s, %s)", $stored, self::STATUS_QUARANTINED, self::STATUS_RESTORED ) ) > 0; // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * Delete a stored copy when no quarantined record needs it any more.
	 *
	 * @param string $stored Stored file name.
	 */
	private static function remove_copy_if_unused( string $stored ): void {
		$fs = self::filesystem();
		if ( $fs && preg_match( '/^[a-f0-9]{64}\.gz$/', $stored ) && ! self::copy_in_use( $stored ) ) {
			$fs->delete( self::dir() . '/' . $stored );
		}
	}

	/**
	 * Update a record's status and time column.
	 *
	 * @param int    $id     Id.
	 * @param string $status Status.
	 * @param string $column restored_at|deleted_at.
	 */
	private static function set_status( int $id, string $status, string $column ): void {
		global $wpdb;
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
			Schema::table( 'quarantine' ),
			array(
				'status' => $status,
				$column  => current_time( 'mysql', true ),
			),
			array( 'id' => $id )
		);
	}

	/**
	 * Finding ids stored with a record.
	 *
	 * @param object $row Record.
	 * @return int[]
	 */
	private static function finding_ids( object $row ): array {
		$ids = json_decode( (string) $row->finding_ids, true );
		return is_array( $ids ) ? array_map( 'intval', $ids ) : array();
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
