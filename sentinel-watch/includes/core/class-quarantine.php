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
			return '.htaccess' === $name
				? __( 'Not moved to quarantine: the website does not work without this file. The suspicious lines in it are still a risk. Remove them with "Clean this .htaccess" (Sentinel Watch > Repair); the other rules stay and a backup is made first.', 'sentinel-watch' )
				: __( 'Not moved to quarantine: the website does not work without this file. If it was changed by an attacker, give it new salts with "New salts" (Sentinel Watch > Repair) and remove suspicious lines yourself.', 'sentinel-watch' );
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
	 * @param string $rel        Relative path.
	 * @param string $reason     Reason (optional).
	 * @param string $group_id   Group of a whole plugin or theme ('' for a single file).
	 * @param string $group_path Folder of that group.
	 * @return array{ok:bool,message:string,id?:int}
	 */
	public static function place( string $rel, string $reason = '', string $group_id = '', string $group_path = '' ): array {
		// A folder inside the web root is checked again before moving (once per request): server rules can change.
		if ( ! self::$checked_this_request && self::filesystem() && self::dir_inside_root() ) {
			self::check_public( self::dir() );
			self::$checked_this_request = true;
		}
		$available = self::availability();
		if ( ! $available['ok'] ) {
			return self::fail( $available['message'] );
		}
		$refusal = '' === $group_id ? self::refusal( $rel ) : self::file_refusal_in_folder( $rel );
		if ( '' !== $refusal ) {
			return self::fail( $refusal );
		}
		$fs     = self::filesystem();
		$abs    = Paths::absolute( $rel );
		$record = Files_Repo::get_by_path( $rel );
		$sha    = (string) hash_file( 'sha256', $abs );
		// A single file must be exactly what the last scan saw. For a whole plugin the administrator
		// confirmed the folder as a whole, so files the scan skipped (or that changed) go along too.
		if ( '' === $group_id && ( ! $record || null !== $record->deleted_at || ! hash_equals( (string) $record->sha256, $sha ) ) ) {
			return self::fail( __( 'Not moved: the file was changed after the last scan (often by the plugin it belongs to, for example a cache or firewall). Start a new scan, check the finding again and then try again.', 'sentinel-watch' ) );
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
				'group_id'    => $group_id,
				'group_path'  => '' === $group_id ? null : $group_path,
				'status'      => self::STATUS_QUARANTINED,
				'reason'      => $reason,
				'user_id'     => get_current_user_id(),
				'created_at'  => $now,
			)
		);
		$id = (int) $wpdb->insert_id;

		// The file is gone on purpose: drop it from the baseline and close its findings.
		if ( $record ) {
			Files_Repo::update(
				(int) $record->id,
				array(
					'deleted_at'      => $now,
					'baseline_sha256' => null,
				)
			);
		}
		Findings_Repo::close_for_path( $rel, __( 'Moved to quarantine.', 'sentinel-watch' ) );
		if ( '' !== $group_id ) {
			// Part of a whole plugin or theme: one log entry for the folder is written by place_folder().
			return array(
				'ok'      => true,
				'id'      => $id,
				'message' => '',
			);
		}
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
	 * Most files one whole plugin or theme may have to be quarantined in one go.
	 */
	public const FOLDER_MAX_FILES = 5000;

	/**
	 * Why a single file inside a plugin or theme folder cannot be moved ('' if it can).
	 *
	 * @param string $rel Relative path.
	 */
	private static function file_refusal_in_folder( string $rel ): string {
		$abs = Paths::absolute( $rel );
		if ( is_link( $abs ) ) {
			return __( 'Links are not quarantined.', 'sentinel-watch' );
		}
		if ( ! is_file( $abs ) ) {
			return __( 'The file no longer exists.', 'sentinel-watch' );
		}
		if ( (int) filesize( $abs ) > self::MAX_SIZE ) {
			return __( 'The file is too large to quarantine (more than 32 MB).', 'sentinel-watch' );
		}
		return '';
	}

	/**
	 * Is this path the folder of one plugin or theme (main site or a nested installation)?
	 *
	 * @param string $folder Relative folder.
	 * @return array{install:string,type:string,name:string}|null
	 */
	public static function component_folder( string $folder ): ?array {
		$folder  = trim( Paths::normalize( $folder ), '/' );
		$parents = array(
			trim( Paths::relative( WP_PLUGIN_DIR ), '/' ) => array( '', 'plugin' ),
			trim( Paths::relative( get_theme_root() ), '/' ) => array( '', 'theme' ),
		);
		foreach ( Paths::nested_installs() as $install ) {
			$parents[ $install . '/wp-content/plugins' ] = array( $install, 'plugin' );
			$parents[ $install . '/wp-content/themes' ]  = array( $install, 'theme' );
		}
		$parent = dirname( $folder );
		$name   = basename( $folder );
		if ( '' === $folder || '.' === $parent || '' === $name || ! isset( $parents[ $parent ] ) ) {
			return null;
		}
		return array(
			'install' => $parents[ $parent ][0],
			'type'    => $parents[ $parent ][1],
			'name'    => $name,
		);
	}

	/**
	 * The files of a plugin or theme folder, without following links.
	 *
	 * @param string $folder Relative folder.
	 * @return array{files:string[],size:int,links:int}
	 */
	public static function folder_files( string $folder ): array {
		$out = array(
			'files' => array(),
			'size'  => 0,
			'links' => 0,
		);
		$abs = Paths::absolute( $folder );
		if ( ! is_dir( $abs ) || is_link( $abs ) ) {
			return $out;
		}
		$iterator = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $abs, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::SELF_FIRST );
		foreach ( $iterator as $item ) {
			if ( $item->isLink() ) {
				++$out['links'];
				continue;
			}
			if ( $item->isFile() ) {
				$out['files'][] = Paths::relative( $item->getPathname() );
				$out['size']   += (int) $item->getSize();
				if ( count( $out['files'] ) > self::FOLDER_MAX_FILES ) {
					break;
				}
			}
		}
		sort( $out['files'] );
		return $out;
	}

	/**
	 * Why a whole plugin or theme folder cannot be quarantined ('' if it can).
	 *
	 * @param string $folder Relative folder.
	 */
	public static function folder_refusal( string $folder ): string {
		$info = self::component_folder( $folder );
		if ( ! $info ) {
			return __( 'Only the folder of one plugin or theme can be moved to quarantine as a whole.', 'sentinel-watch' );
		}
		$abs = Paths::absolute( $folder );
		if ( is_link( $abs ) ) {
			return __( 'Links are not quarantined.', 'sentinel-watch' );
		}
		if ( ! is_dir( $abs ) ) {
			return __( 'This folder no longer exists.', 'sentinel-watch' );
		}
		$real = realpath( $abs );
		if ( false === $real || ! Paths::is_inside_root( $real ) ) {
			return __( 'Only files inside the WordPress folder can be quarantined.', 'sentinel-watch' );
		}
		if ( trailingslashit( wp_normalize_path( $real ) ) === trailingslashit( wp_normalize_path( (string) realpath( SNTW_DIR ) ) ) ) {
			return __( 'Sentinel Watch does not quarantine its own files.', 'sentinel-watch' );
		}
		if ( '' === $info['install'] && 'theme' === $info['type'] && in_array( $info['name'], array( get_stylesheet(), get_template() ), true ) ) {
			return __( 'This is the theme your website uses now. Switch to another theme under Appearance > Themes first.', 'sentinel-watch' );
		}
		$list = self::folder_files( $folder );
		if ( $list['links'] > 0 ) {
			return __( 'This folder contains links to other places. It was not moved; remove the plugin via Plugins instead.', 'sentinel-watch' );
		}
		if ( ! $list['files'] ) {
			return __( 'This folder is empty.', 'sentinel-watch' );
		}
		if ( count( $list['files'] ) > self::FOLDER_MAX_FILES ) {
			return __( 'This folder has more than 5,000 files, too many to move safely in one go. Remove the plugin via Plugins instead.', 'sentinel-watch' );
		}
		foreach ( $list['files'] as $rel ) {
			$refusal = self::file_refusal_in_folder( $rel );
			if ( '' !== $refusal ) {
				return $rel . ': ' . $refusal;
			}
		}
		return '';
	}

	/**
	 * Active plugins of the main site that live in this folder.
	 *
	 * @param string $folder Relative folder.
	 * @return string[] Plugin basenames.
	 */
	public static function active_plugins_in( string $folder ): array {
		$info = self::component_folder( $folder );
		if ( ! $info || '' !== $info['install'] || 'plugin' !== $info['type'] ) {
			return array();
		}
		$prefix = $info['name'] . '/';
		return array_values( array_filter( (array) get_option( 'active_plugins', array() ), static fn( $p ) => str_starts_with( (string) $p, $prefix ) ) );
	}

	/**
	 * Move a whole plugin or theme folder into quarantine, as one group that is restored as one.
	 *
	 * @param string $folder Relative folder.
	 * @param string $reason Reason (optional).
	 * @return array{ok:bool,message:string,count?:int,group?:string}
	 */
	public static function place_folder( string $folder, string $reason = '' ): array {
		$folder    = trim( Paths::normalize( $folder ), '/' );
		$available = self::availability();
		if ( ! $available['ok'] ) {
			return self::fail( $available['message'] );
		}
		$refusal = self::folder_refusal( $folder );
		if ( '' !== $refusal ) {
			return self::fail( $refusal );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- may be disabled on the host.
		}
		$list        = self::folder_files( $folder );
		$group       = strtolower( wp_generate_password( 20, false ) );
		$folder_ids  = Findings_Repo::ids_under( $folder, false );
		$deactivated = self::active_plugins_in( $folder );
		if ( $deactivated ) {
			// Silent: the plugin's own deactivation code does not run, it may be the malware.
			if ( ! function_exists( 'deactivate_plugins' ) ) {
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			deactivate_plugins( $deactivated, true );
		}
		$moved = array();
		foreach ( $list['files'] as $rel ) {
			$result = self::place( $rel, $reason, $group, $folder );
			if ( ! $result['ok'] ) {
				// Put back what was already moved, so the plugin is never left half.
				foreach ( $moved as $id ) {
					self::restore( $id, '', false );
				}
				if ( $deactivated ) {
					update_option( 'active_plugins', array_values( array_unique( array_merge( (array) get_option( 'active_plugins', array() ), $deactivated ) ) ) );
				}
				self::quarantined_hashes( true );
				return self::fail(
					sprintf(
						/* translators: 1: file path, 2: reason. */
						__( '%1$s could not be moved (%2$s). Everything was put back; nothing was changed.', 'sentinel-watch' ),
						$rel,
						$result['message']
					)
				);
			}
			$moved[] = (int) $result['id'];
		}
		global $wpdb;
		if ( $folder_ids && $moved ) {
			// Findings about the folder as a whole come back with the first file.
			$first = self::get( $moved[0] );
			$ids   = array_values( array_unique( array_merge( self::finding_ids( $first ), $folder_ids ) ) );
			$wpdb->update( Schema::table( 'quarantine' ), array( 'finding_ids' => wp_json_encode( $ids ) ), array( 'id' => $moved[0] ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- own table.
		}
		Findings_Repo::close_for_path( $folder, __( 'Moved to quarantine.', 'sentinel-watch' ) );
		self::remove_empty_dirs( $folder );
		self::quarantined_hashes( true );
		Audit_Log::add(
			'quarantine_add_folder',
			'quarantine',
			$group,
			$reason,
			array(
				'path'        => $folder,
				'files'       => count( $moved ),
				'size'        => (int) $list['size'],
				'deactivated' => $deactivated,
			)
		);
		return array(
			'ok'      => true,
			'count'   => count( $moved ),
			'group'   => $group,
			'message' => sprintf(
				/* translators: 1: folder, 2: number of files. */
				_n( '%1$s (%2$d file) was moved to quarantine. The website no longer uses it. You can put it back under Sentinel Watch > Quarantine.', '%1$s (%2$d files) was moved to quarantine. The website no longer uses it. You can put it back under Sentinel Watch > Quarantine.', count( $moved ), 'sentinel-watch' ),
				$folder,
				count( $moved )
			),
		);
	}

	/**
	 * Remove the folders that are empty now, deepest first, including the folder itself.
	 *
	 * @param string $folder Relative folder.
	 */
	private static function remove_empty_dirs( string $folder ): void {
		$fs  = self::filesystem();
		$abs = Paths::absolute( $folder );
		if ( ! $fs || ! is_dir( $abs ) || is_link( $abs ) ) {
			return;
		}
		$dirs     = array();
		$iterator = new \RecursiveIteratorIterator( new \RecursiveDirectoryIterator( $abs, \FilesystemIterator::SKIP_DOTS ), \RecursiveIteratorIterator::SELF_FIRST );
		foreach ( $iterator as $item ) {
			if ( $item->isDir() && ! $item->isLink() ) {
				$dirs[] = $item->getPathname();
			}
		}
		usort( $dirs, static fn( $a, $b ) => strlen( $b ) <=> strlen( $a ) );
		$dirs[] = $abs;
		foreach ( $dirs as $dir ) {
			$left = scandir( $dir );
			if ( is_array( $left ) && count( $left ) <= 2 ) {
				$fs->rmdir( $dir, false );
			}
		}
	}

	/**
	 * Whole plugins and themes in quarantine, one row per group and status.
	 *
	 * @return array<int,object>
	 */
	public static function groups(): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return (array) $wpdb->get_results( "SELECT group_id, MIN(group_path) AS path, status, COUNT(*) AS files, SUM(size) AS size, MIN(created_at) AS created_at, MIN(user_id) AS user_id, MIN(reason) AS reason FROM {$table} WHERE group_id <> '' GROUP BY group_id, status ORDER BY MIN(id) DESC LIMIT 200" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * Record ids of a group with a given status.
	 *
	 * @param string $group  Group id.
	 * @param string $status Status.
	 * @return int[]
	 */
	private static function group_ids( string $group, string $status ): array {
		global $wpdb;
		$table = esc_sql( Schema::table( 'quarantine' ) );
		return array_map( 'intval', (array) $wpdb->get_col( $wpdb->prepare( "SELECT id FROM {$table} WHERE group_id = %s AND status = %s ORDER BY id", $group, $status ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * Put a whole plugin or theme back.
	 *
	 * @param string $group  Group id.
	 * @param string $reason Reason (optional).
	 * @return array{ok:bool,message:string}
	 */
	public static function restore_group( string $group, string $reason = '' ): array {
		$ids = self::group_ids( $group, self::STATUS_QUARANTINED );
		if ( ! $ids ) {
			return self::fail( __( 'This plugin or theme is not in quarantine.', 'sentinel-watch' ) );
		}
		$path   = (string) self::get( $ids[0] )->group_path;
		$failed = array();
		foreach ( $ids as $id ) {
			$result = self::restore( $id, $reason, false );
			if ( ! $result['ok'] ) {
				$failed[] = $result['message'];
			}
		}
		self::quarantined_hashes( true );
		Audit_Log::add(
			'quarantine_restore_folder',
			'quarantine',
			$group,
			$reason,
			array(
				'path'   => $path,
				'files'  => count( $ids ) - count( $failed ),
				'failed' => count( $failed ),
			)
		);
		if ( $failed ) {
			return self::fail(
				sprintf(
					/* translators: 1: folder, 2: number of files not restored, 3: first reason. */
					__( '%1$s was put back, except %2$d files: %3$s', 'sentinel-watch' ),
					$path,
					count( $failed ),
					$failed[0]
				)
			);
		}
		return array(
			'ok'      => true,
			'message' => sprintf(
				/* translators: %s: folder. */
				__( '%s was put back. A plugin stays switched off: activate it again under Plugins only if you trust it. Run a scan to check it.', 'sentinel-watch' ),
				$path
			),
		);
	}

	/**
	 * Delete the quarantine copies of a whole plugin or theme permanently.
	 *
	 * @param string $group  Group id.
	 * @param string $reason Reason (optional).
	 * @return array{ok:bool,message:string}
	 */
	public static function delete_group( string $group, string $reason = '' ): array {
		$ids = array_merge( self::group_ids( $group, self::STATUS_QUARANTINED ), self::group_ids( $group, self::STATUS_RESTORED ) );
		if ( ! $ids ) {
			return self::fail( __( 'This quarantine copy does not exist any more.', 'sentinel-watch' ) );
		}
		$path = (string) self::get( $ids[0] )->group_path;
		foreach ( $ids as $id ) {
			self::delete( $id, $reason, false );
		}
		Audit_Log::add(
			'quarantine_delete_folder',
			'quarantine',
			$group,
			$reason,
			array(
				'path'  => $path,
				'files' => count( $ids ),
			)
		);
		return array(
			'ok'      => true,
			'message' => sprintf(
				/* translators: %s: folder. */
				__( 'The quarantine copy of %s was deleted permanently.', 'sentinel-watch' ),
				$path
			),
		);
	}

	/**
	 * Restore a quarantined file to its original place.
	 *
	 * @param int    $id     Quarantine id.
	 * @param string $reason Reason (optional).
	 * @param bool   $log    Write a log entry (off for the files of a whole plugin).
	 * @return array{ok:bool,message:string}
	 */
	public static function restore( int $id, string $reason = '', bool $log = true ): array {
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
		if ( ! $log ) {
			return array(
				'ok'      => true,
				'message' => '',
			);
		}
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
	 * @param bool   $log    Write a log entry (off for the files of a whole plugin).
	 * @return array{ok:bool,message:string}
	 */
	public static function delete( int $id, string $reason = '', bool $log = true ): array {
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
		if ( ! $log ) {
			return array(
				'ok'      => true,
				'message' => '',
			);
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
