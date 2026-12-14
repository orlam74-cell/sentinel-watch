<?php
/**
 * Path helpers: the WordPress root, relative paths and file origin.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Paths.
 */
final class Paths {

	/**
	 * Core files in the WordPress root (used when checksums are unavailable).
	 */
	public const CORE_ROOT_FILES = array(
		'index.php',
		'license.txt',
		'readme.html',
		'wp-activate.php',
		'wp-blog-header.php',
		'wp-comments-post.php',
		'wp-config-sample.php',
		'wp-cron.php',
		'wp-links-opml.php',
		'wp-load.php',
		'wp-login.php',
		'wp-mail.php',
		'wp-settings.php',
		'wp-signup.php',
		'wp-trackback.php',
		'xmlrpc.php',
	);

	/**
	 * Drop-ins and known files allowed directly in wp-content.
	 */
	public const CONTENT_ROOT_PHP = array(
		'index.php',
		'advanced-cache.php',
		'object-cache.php',
		'db.php',
		'db-error.php',
		'install.php',
		'maintenance.php',
		'php-error.php',
		'fatal-error-handler.php',
		'sunrise.php',
		'blog-deleted.php',
		'blog-inactive.php',
		'blog-suspended.php',
	);

	/**
	 * Extensions PHP may execute.
	 */
	public const PHP_EXTENSIONS = array( 'php', 'php3', 'php4', 'php5', 'php7', 'php8', 'phtml', 'pht', 'phar', 'phps', 'inc' );

	/**
	 * Cached values.
	 *
	 * @var array<string,mixed>
	 */
	private static array $cache = array();

	/**
	 * Normalize slashes, remove trailing slash.
	 *
	 * @param string $path Path.
	 */
	public static function normalize( string $path ): string {
		$path = str_replace( '\\', '/', $path );
		$path = preg_replace( '#/+#', '/', $path );
		return '/' === $path ? $path : rtrim( $path, '/' );
	}

	/**
	 * Absolute, real path of the WordPress root.
	 */
	public static function root(): string {
		if ( ! isset( self::$cache['root'] ) ) {
			$real                = realpath( ABSPATH );
			self::$cache['root'] = self::normalize( false !== $real ? $real : ABSPATH );
		}
		return self::$cache['root'];
	}

	/**
	 * Absolute path to wp-config.php, also when it sits one level above the root.
	 */
	public static function config_file(): ?string {
		if ( ! array_key_exists( 'config', self::$cache ) ) {
			$root   = self::root();
			$config = null;
			if ( is_file( $root . '/wp-config.php' ) ) {
				$config = $root . '/wp-config.php';
			} elseif ( is_file( dirname( $root ) . '/wp-config.php' ) && ! is_file( dirname( $root ) . '/wp-settings.php' ) ) {
				$config = self::normalize( dirname( $root ) ) . '/wp-config.php';
			}
			self::$cache['config'] = $config;
		}
		return self::$cache['config'];
	}

	/**
	 * Relative path for an absolute path. Files above the root get a "../" prefix.
	 *
	 * @param string $abs Absolute path.
	 */
	public static function relative( string $abs ): string {
		$abs  = self::normalize( $abs );
		$root = self::root();
		if ( $abs === $root ) {
			return '';
		}
		if ( str_starts_with( $abs, $root . '/' ) ) {
			return substr( $abs, strlen( $root ) + 1 );
		}
		if ( self::normalize( dirname( $root ) ) . '/wp-config.php' === $abs ) {
			return '../wp-config.php';
		}
		return $abs;
	}

	/**
	 * Absolute path for a relative path.
	 *
	 * @param string $rel Relative path.
	 */
	public static function absolute( string $rel ): string {
		if ( '../wp-config.php' === $rel ) {
			return self::normalize( dirname( self::root() ) ) . '/wp-config.php';
		}
		return self::root() . '/' . ltrim( $rel, '/' );
	}

	/**
	 * Is an absolute (real) path inside the root?
	 *
	 * @param string $abs Absolute path.
	 */
	public static function is_inside_root( string $abs ): bool {
		$abs  = self::normalize( $abs );
		$root = self::root();
		return $abs === $root || str_starts_with( $abs, $root . '/' );
	}

	/**
	 * Relative directory prefixes for content, plugins, mu-plugins, themes and uploads.
	 *
	 * @return array<string,string> key => relative prefix without trailing slash ('' if outside root)
	 */
	public static function dirs(): array {
		if ( ! isset( self::$cache['dirs'] ) ) {
			$uploads = function_exists( 'wp_upload_dir' ) ? wp_upload_dir( null, false ) : array();
			$map     = array(
				'content'    => WP_CONTENT_DIR,
				'plugins'    => WP_PLUGIN_DIR,
				'mu-plugins' => defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : WP_CONTENT_DIR . '/mu-plugins',
				'themes'     => function_exists( 'get_theme_root' ) ? get_theme_root() : WP_CONTENT_DIR . '/themes',
				'uploads'    => $uploads['basedir'] ?? WP_CONTENT_DIR . '/uploads',
			);
			$out     = array();
			foreach ( $map as $key => $abs ) {
				$real        = realpath( $abs );
				$abs         = self::normalize( false !== $real ? $real : $abs );
				$out[ $key ] = self::is_inside_root( $abs ) ? self::relative( $abs ) : '';
			}
			self::$cache['dirs'] = $out;
		}
		return self::$cache['dirs'];
	}

	/**
	 * Determine where a file comes from.
	 *
	 * @param string $rel Relative path.
	 * @return array{source:string,slug:string,sub:string}
	 */
	public static function classify( string $rel ): array {
		$install = self::install_of( $rel );
		if ( '' !== $install ) {
			return self::classify_nested( $install, substr( $rel, strlen( $install ) + 1 ) );
		}
		$dirs = self::dirs();
		$out  = array(
			'source'  => 'other',
			'slug'    => '',
			'sub'     => $rel,
			'install' => '',
		);
		if ( '../wp-config.php' === $rel || 'wp-config.php' === $rel ) {
			$out['source'] = 'config';
			return $out;
		}
		foreach ( array(
			'plugins' => 'plugin',
			'themes'  => 'theme',
		) as $key => $source ) {
			$prefix = $dirs[ $key ];
			if ( '' !== $prefix && str_starts_with( $rel, $prefix . '/' ) ) {
				$rest = substr( $rel, strlen( $prefix ) + 1 );
				$pos  = strpos( $rest, '/' );
				if ( false === $pos ) {
					// Single-file plugin or loose file in the plugins/themes directory.
					$out['source'] = $source;
					$out['slug']   = '';
					$out['sub']    = $rest;
					return $out;
				}
				$out['source'] = $source;
				$out['slug']   = substr( $rest, 0, $pos );
				$out['sub']    = substr( $rest, $pos + 1 );
				return $out;
			}
		}
		if ( '' !== $dirs['mu-plugins'] && str_starts_with( $rel, $dirs['mu-plugins'] . '/' ) ) {
			$out['source'] = 'mu-plugin';
			$out['sub']    = substr( $rel, strlen( $dirs['mu-plugins'] ) + 1 );
			return $out;
		}
		if ( '' !== $dirs['uploads'] && str_starts_with( $rel, $dirs['uploads'] . '/' ) ) {
			$out['source'] = 'uploads';
			$out['sub']    = substr( $rel, strlen( $dirs['uploads'] ) + 1 );
			return $out;
		}
		if ( '' !== $dirs['content'] && str_starts_with( $rel, $dirs['content'] . '/' ) ) {
			$out['source'] = 'content';
			$out['sub']    = substr( $rel, strlen( $dirs['content'] ) + 1 );
			return $out;
		}
		if ( str_starts_with( $rel, 'wp-admin/' ) || str_starts_with( $rel, 'wp-includes/' ) || in_array( $rel, self::CORE_ROOT_FILES, true ) ) {
			$out['source'] = 'core';
			return $out;
		}
		if ( ! str_contains( $rel, '/' ) ) {
			$out['source'] = 'root';
		}
		return $out;
	}

	/**
	 * Other WordPress installations inside this one (relative directories), as found by
	 * the last scan. Their files are classified with their own layout.
	 *
	 * @return string[]
	 */
	public static function nested_installs(): array {
		if ( ! isset( self::$cache['nested'] ) ) {
			$list = get_option( 'sntw_nested_installs', array() );
			$dirs = array();
			foreach ( is_array( $list ) ? $list : array() as $dir => $info ) {
				$dir = self::normalize( (string) $dir );
				if ( '' !== $dir && ! str_contains( $dir, '..' ) ) {
					$dirs[] = $dir;
				}
			}
			// Longest first, so a copy inside a copy is matched correctly.
			usort( $dirs, fn ( $a, $b ) => strlen( $b ) <=> strlen( $a ) );
			self::$cache['nested'] = $dirs;
		}
		return self::$cache['nested'];
	}

	/**
	 * The nested installation a path belongs to, or '' for the main installation.
	 *
	 * @param string $rel Relative path.
	 */
	public static function install_of( string $rel ): string {
		foreach ( self::nested_installs() as $dir ) {
			if ( str_starts_with( $rel, $dir . '/' ) ) {
				return $dir;
			}
		}
		return '';
	}

	/**
	 * Path inside its own installation (the part after a nested install directory).
	 *
	 * @param string $rel Relative path.
	 */
	public static function path_in_install( string $rel ): string {
		$install = self::install_of( $rel );
		return '' === $install ? $rel : substr( $rel, strlen( $install ) + 1 );
	}

	/**
	 * Find other WordPress installations up to two levels below the root. Only file names
	 * are checked; nothing is loaded. Each needs wp-includes/version.php and wp-settings.php.
	 *
	 * @param string[] $excluded Excluded relative paths (settings).
	 * @return array<string,array{version:string,locale:string}>
	 */
	public static function find_nested_installs( array $excluded = array() ): array {
		$root  = self::root();
		$skip  = array( 'wp-admin', 'wp-includes', '.git', 'node_modules', 'cgi-bin' );
		$found = array();
		$queue = array( '' );
		for ( $depth = 0; $depth < 2; $depth++ ) {
			$next = array();
			foreach ( $queue as $base ) {
				$entries = @scandir( '' === $base ? $root : $root . '/' . $base ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( ! is_array( $entries ) ) {
					continue;
				}
				foreach ( $entries as $entry ) {
					if ( '.' === $entry || '..' === $entry || in_array( $entry, $skip, true ) ) {
						continue;
					}
					$rel = '' === $base ? $entry : $base . '/' . $entry;
					$abs = $root . '/' . $rel;
					if ( is_link( $abs ) || ! is_dir( $abs ) || in_array( $rel, $excluded, true ) ) {
						continue;
					}
					if ( is_file( $abs . '/wp-includes/version.php' ) && is_file( $abs . '/wp-settings.php' ) ) {
						$found[ $rel ] = self::read_version_file( $abs . '/wp-includes/version.php' );
						continue;
					}
					$next[] = $rel;
				}
			}
			$queue = array_slice( $next, 0, 400 );
		}
		ksort( $found );
		return $found;
	}

	/**
	 * Read the version and locale from a wp-includes/version.php as text, without loading it.
	 *
	 * @param string $abs Absolute path.
	 * @return array{version:string,locale:string}
	 */
	public static function read_version_file( string $abs ): array {
		$text    = (string) @file_get_contents( $abs, false, null, 0, 8192 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
		$version = preg_match( '/\$wp_version\s*=\s*[\'"]([0-9a-z.\-]{1,30})[\'"]/i', $text, $m ) ? $m[1] : '';
		$locale  = preg_match( '/\$wp_local_package\s*=\s*[\'"]([a-z]{2,3}(?:_[A-Za-z0-9]{2,8}){0,2})[\'"]/', $text, $l ) ? $l[1] : 'en_US';
		return array(
			'version' => $version,
			'locale'  => $locale,
		);
	}

	/**
	 * Classify a path inside a nested installation, using the standard layout.
	 *
	 * @param string $install Install directory.
	 * @param string $sub     Path inside it.
	 * @return array{source:string,slug:string,sub:string,install:string}
	 */
	private static function classify_nested( string $install, string $sub ): array {
		$out = array(
			'source'  => 'other',
			'slug'    => '',
			'sub'     => $sub,
			'install' => $install,
		);
		if ( 'wp-config.php' === $sub ) {
			$out['source'] = 'nested-config';
			return $out;
		}
		foreach ( array(
			'wp-content/plugins/'    => 'plugin',
			'wp-content/themes/'     => 'theme',
			'wp-content/mu-plugins/' => 'mu-plugin',
			'wp-content/uploads/'    => 'uploads',
		) as $prefix => $source ) {
			if ( str_starts_with( $sub, $prefix ) ) {
				$rest          = substr( $sub, strlen( $prefix ) );
				$pos           = strpos( $rest, '/' );
				$out['source'] = $source;
				if ( in_array( $source, array( 'plugin', 'theme' ), true ) && false !== $pos ) {
					$out['slug'] = substr( $rest, 0, $pos );
					$out['sub']  = substr( $rest, $pos + 1 );
				} else {
					$out['sub'] = $rest;
				}
				return $out;
			}
		}
		if ( str_starts_with( $sub, 'wp-content/' ) ) {
			$out['source'] = 'content';
			$out['sub']    = substr( $sub, strlen( 'wp-content/' ) );
			return $out;
		}
		if ( str_starts_with( $sub, 'wp-admin/' ) || str_starts_with( $sub, 'wp-includes/' ) || in_array( $sub, self::CORE_ROOT_FILES, true ) ) {
			$out['source'] = 'core';
			return $out;
		}
		if ( ! str_contains( $sub, '/' ) ) {
			$out['source'] = 'root';
		}
		return $out;
	}

	/**
	 * Lowercase extension of a path.
	 *
	 * @param string $path Path.
	 */
	public static function extension( string $path ): string {
		return strtolower( pathinfo( $path, PATHINFO_EXTENSION ) );
	}

	/**
	 * Can PHP execute this file by its extension?
	 *
	 * @param string $path Path.
	 */
	public static function is_php( string $path ): bool {
		return in_array( self::extension( $path ), self::PHP_EXTENSIONS, true );
	}

	/**
	 * Files whose previous content is kept for diffs.
	 *
	 * @param string $rel Relative path.
	 */
	public static function is_critical( string $rel ): bool {
		$base = basename( $rel );
		if ( in_array( $base, array( '.htaccess', '.user.ini', 'php.ini', 'wp-config.php' ), true ) ) {
			return true;
		}
		if ( 'index.php' === $rel ) {
			return true;
		}
		$theme = self::active_theme_functions();
		return in_array( $rel, $theme, true );
	}

	/**
	 * Relative paths of functions.php of the active theme (and parent theme).
	 *
	 * @return string[]
	 */
	public static function active_theme_functions(): array {
		if ( ! isset( self::$cache['theme_functions'] ) ) {
			$out = array();
			if ( function_exists( 'get_stylesheet_directory' ) ) {
				foreach ( array_unique( array( get_stylesheet_directory(), get_template_directory() ) ) as $dir ) {
					$file = self::normalize( $dir ) . '/functions.php';
					$real = realpath( $file );
					if ( false !== $real && self::is_inside_root( $real ) ) {
						$out[] = self::relative( $real );
					}
				}
			}
			self::$cache['theme_functions'] = $out;
		}
		return self::$cache['theme_functions'];
	}

	/**
	 * Reset cached values (tests).
	 */
	public static function flush(): void {
		self::$cache = array();
	}

	/**
	 * Folder metadata written by macOS or Windows when files are copied (.DS_Store, Thumbs.db,
	 * desktop.ini). Never code.
	 *
	 * @param string $rel Relative path.
	 */
	public static function is_os_metadata( string $rel ): bool {
		return in_array( strtolower( basename( $rel ) ), array( '.ds_store', 'thumbs.db', 'desktop.ini' ), true );
	}
}
