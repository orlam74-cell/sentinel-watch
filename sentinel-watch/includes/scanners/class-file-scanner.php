<?php
/**
 * Module E: suspicious files by location, name and type.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\File_Context;
use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

/**
 * Suspicious file scanner.
 */
final class File_Scanner extends Abstract_Scanner {

	/**
	 * Developer configuration files that contain PHP but are never loaded by WordPress.
	 */
	private const DEV_DOTFILES = array( '.php_cs', '.php_cs.dist', '.php-cs-fixer.php', '.php-cs-fixer.dist.php', '.phpstorm.meta.php', '.php_cs.cache', '.phpunit.result.cache' );

	/**
	 * Path segments of bundled third-party code (Composer, libraries).
	 */
	private const LIBRARY_SEGMENT = '#/(vendor[\w-]*|vendor-prod|lib|libs|library|src|node_modules|third-party|third_party|bower_components)/#i';

	/**
	 * Dotfiles that are normal.
	 */
	private const SAFE_DOTFILES = array( '.htaccess', '.htpasswd', '.user.ini', '.gitignore', '.gitattributes', '.gitkeep', '.editorconfig', '.distignore', '.DS_Store', '.babelrc', '.browserslistrc', '.eslintrc', '.eslintignore', '.prettierrc', '.stylelintrc', '.nvmrc', '.npmignore', '.travis.yml', '.keep', '.maintenance' );

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'files';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Suspicious Files', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'PHP in uploads, hidden and disguised files, backups and settings files in public folders.', 'sentinel-watch' );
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
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function check_file( File_Context $file, Scan_Context $scan ): array {
		if ( $scan->is_self( $file->rel ) ) {
			return array();
		}
		$out    = array();
		$name   = $file->name;
		$lname  = strtolower( $name );
		$source = $file->source();
		$php    = $file->is_php();
		$in_ext = in_array( $source, array( 'plugin', 'theme', 'mu-plugin' ), true );
		$hidden = false;
		$in_lib = 'uploads' !== $source && preg_match( self::LIBRARY_SEGMENT, '/' . $file->rel );

		// A file confirmed by an official checksum is the file as published: name-based
		// guesses about it are noise.
		if ( File_Context::CHECKSUM_MATCH === $file->checksum_status ) {
			return array();
		}

		// PHP in uploads.
		if ( 'uploads' === $source && $php && ! $this->is_silence_index( $file ) ) {
			$out[] = $this->file_finding( $file, 'file.php_in_uploads', Severity::HIGH );
		}

		// Double extensions: image.jpg.php, or shell.php.jpg in uploads.
		if ( preg_match( '/\.(jpe?g|png|gif|ico|bmp|webp|svg|pdf|txt|zip|docx?|xlsx?|css|js|html?)\.(php\d?|phtml|phar|pht)$/i', $name ) ) {
			$out[] = $this->file_finding( $file, 'file.double_extension', Severity::HIGH );
		} elseif ( 'uploads' === $source && preg_match( '/\.(php\d?|phtml|phar)\.[a-z0-9]{2,4}$/i', $name ) ) {
			$out[] = $this->file_finding( $file, 'file.double_extension', Severity::MEDIUM );
		}

		// Hidden files with PHP. Developer config files (.php_cs and the like) inside plugins,
		// themes or libraries are never loaded and are skipped.
		$dev_file = in_array( $lname, self::DEV_DOTFILES, true ) && ( $in_ext || $in_lib );
		if ( str_starts_with( $name, '.' ) && ! in_array( $name, self::SAFE_DOTFILES, true ) && ! $dev_file ) {
			if ( $php || ( $file->size > 0 && $file->size < 524288 && preg_match( '/<\?php|<\?=/i', $file->head( 4096 ) ) ) ) {
				$random = self::looks_random( pathinfo( $name, PATHINFO_FILENAME ) );
				$notes  = $random ? array( __( 'The name also looks generated (random letters and digits).', 'sentinel-watch' ) ) : array();
				$notes  = array_merge( $notes, $this->host_notes( $file ) );
				$out[]  = $this->file_finding( $file, 'file.hidden_php', Severity::HIGH, 0, $this->preview( $file ), $notes ? array( 'notes' => $notes ) : array() );
				$hidden = true;
			}
		}

		// Backups of wp-config.php are served as plain text.
		if ( 'wp-config-sample.php' !== $lname && 'wp-config.php' !== $lname && preg_match( '/^\.?wp-config[\w.-]*\.(bak|old|orig|save|sav|swp|swo|txt|tmp|backup|bk|copy|dist|zip|gz|\d+)$|^\.?wp-config\.php[~.#_-]/i', $name ) ) {
			$out[] = $this->file_finding( $file, 'file.backup_config', Severity::HIGH );
		} elseif ( preg_match( '/\.php(\.(bak|old|orig|save|sav|tmp|backup|bk|copy|swp|\d+)|~)$/i', $name ) ) {
			$out[] = $this->file_finding( $file, 'file.backup_php', $in_ext ? Severity::LOW : Severity::MEDIUM );
		}

		// Unknown PHP in the root and directly in wp-content.
		if ( 'root' === $source && $php && ! in_array( $name, Paths::CORE_ROOT_FILES, true ) && 'wp-config.php' !== $name ) {
			$notes = $this->host_notes( $file );
			$out[] = $this->file_finding( $file, 'file.unknown_root_php', Severity::MEDIUM, 0, $this->preview( $file ), $notes ? array( 'notes' => $notes ) : array() );
		}
		if ( 'content' === $source && $php && ! str_contains( $file->origin['sub'], '/' ) && ! in_array( $lname, Paths::CONTENT_ROOT_PHP, true ) ) {
			$out[] = $this->file_finding( $file, 'file.unknown_content_php', Severity::MEDIUM );
		}

		// Random-looking PHP names outside plugins, themes, core and bundled libraries.
		if ( ! $hidden && $php && ! $in_ext && ! $in_lib && 'core' !== $source && self::looks_random( pathinfo( $name, PATHINFO_FILENAME ) ) ) {
			$out[] = $this->file_finding( $file, 'file.random_name', Severity::MEDIUM );
		}

		// PHP settings files.
		if ( '.user.ini' === $name || 'php.ini' === $lname ) {
			$out[] = $this->check_ini( $file );
		}

		// Public debug log.
		$dirs = Paths::dirs();
		if ( 'debug.log' === $lname && '' !== $dirs['content'] && $file->rel === $dirs['content'] . '/debug.log' && $file->size > 0 ) {
			$out[] = $this->file_finding( $file, 'file.debug_log', Severity::MEDIUM, 0, '', array( 'size' => $file->size ) );
		}

		// Scripts and executables outside plugins and themes.
		if ( ! $in_ext && ! $in_lib && in_array( $file->ext, array( 'sh', 'cgi', 'pl', 'py', 'exe', 'bat', 'cmd', 'so', 'bin' ), true ) ) {
			$out[] = $this->file_finding( $file, 'file.script_file', Severity::MEDIUM );
		}

		// Database dumps and backup archives in public folders.
		if ( ! $in_ext && ! $in_lib && preg_match( '/\.sql(\.(gz|zip|bz2|7z))?$/i', $name ) ) {
			$out[] = $this->file_finding( $file, 'file.backup_archive', Severity::MEDIUM );
		} elseif ( in_array( $source, array( 'root', 'content' ), true ) && ! str_contains( $file->origin['sub'], '/' ) && preg_match( '/\.(zip|tar|tgz|gz|7z|rar|wpress|bak)$/i', $name ) ) {
			$out[] = $this->file_finding( $file, 'file.backup_archive', Severity::LOW );
		}

		return array_values( array_filter( $out ) );
	}

	/**
	 * Is this the standard "Silence is golden" index file?
	 *
	 * @param File_Context $file File.
	 */
	private function is_silence_index( File_Context $file ): bool {
		if ( 'index.php' !== strtolower( $file->name ) ) {
			return false;
		}
		return self::is_inert_php( $file->size <= 4096 ? $file->content() : '' );
	}

	/**
	 * Does PHP source only block access? Allowed: comments, exit/die with a literal,
	 * header() or http_response_code() with literals. Anything else (variables, other
	 * calls, includes) makes it a normal PHP file.
	 *
	 * @param string $code PHP source.
	 */
	public static function is_inert_php( string $code ): bool {
		if ( '' === trim( $code ) ) {
			return true;
		}
		if ( strlen( $code ) > 4096 ) {
			return false;
		}
		$allowed_calls = array( 'header', 'http_response_code' );
		$tokens        = token_get_all( $code );
		$count         = count( $tokens );
		for ( $i = 0; $i < $count; $i++ ) {
			$t = $tokens[ $i ];
			if ( ! is_array( $t ) ) {
				if ( ! in_array( $t, array( '(', ')', ';', ',' ), true ) ) {
					return false;
				}
				continue;
			}
			switch ( $t[0] ) {
				case T_OPEN_TAG:
				case T_CLOSE_TAG:
				case T_WHITESPACE:
				case T_COMMENT:
				case T_DOC_COMMENT:
				case T_EXIT:
				case T_CONSTANT_ENCAPSED_STRING:
				case T_LNUMBER:
					break;
				case T_INLINE_HTML:
					if ( strlen( trim( $t[1] ) ) > 200 || preg_match( '/<script|<iframe|<\?/i', $t[1] ) ) {
						return false;
					}
					break;
				case T_STRING:
					if ( ! in_array( strtolower( $t[1] ), array_merge( $allowed_calls, array( 'true', 'false' ) ), true ) ) {
						return false;
					}
					break;
				default:
					return false;
			}
		}
		return true;
	}

	/**
	 * Does a file name look generated? Mixed letters and digits, at least 8 characters,
	 * no recognisable words: "a8sd7f6g", "k3jd8x2q". Library names such as "nistp256",
	 * "Status404", "sect571r1" or "SignatureV4" are rejected by the vowel and word checks.
	 *
	 * @param string $base File name without extension; dot-separated parts are tested one by one.
	 */
	public static function looks_random( string $base ): bool {
		foreach ( explode( '.', $base ) as $part ) {
			if ( strlen( $part ) < 8 || ! preg_match( '/^(?=.*\d)(?=.*[a-z])[a-z0-9]+$/i', $part ) ) {
				continue;
			}
			// CamelCase or words from code (SignatureV4, Status404, Base64UrlSafe).
			if ( preg_match( '/[A-Z][a-z]{2,}|[A-Z]{2,}/', $part ) ) {
				continue;
			}
			$lower = strtolower( $part );
			if ( preg_match( '/^(index|class|wp|admin|config|cache|object|advanced|php|status|nist|sect|secp|prime|brainpool|curve|sha|md5|base|utf|iso|x509|pkcs|rfc|test|bootstrap|version|v\d)/', $lower ) ) {
				continue;
			}
			// Generated names have few vowel-consonant patterns and several letter/digit switches.
			$switches = preg_match_all( '/(?=[a-z]\d|\d[a-z])/', $lower );
			$letters  = (string) preg_replace( '/\d/', '', $lower );
			$vowels   = preg_match_all( '/[aeiou]/', $letters );
			if ( $switches >= 2 && $vowels * 3 <= strlen( $letters ) + 1 ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Notes for files that a hosting provider may have placed.
	 *
	 * @param File_Context $file File.
	 * @return string[]
	 */
	private function host_notes( File_Context $file ): array {
		if ( $file->size <= 0 || $file->size > 1048576 ) {
			return array();
		}
		if ( preg_match( '/STRATO-apps|strato/i', $file->head( 16384 ) ) ) {
			return array( __( 'The file mentions STRATO. Strato\'s AppWizard places management files in the WordPress folder (for example with a public key and a path to "STRATO-apps"). Ask Strato whether this file is theirs before you remove it; an attacker can copy such text too.', 'sentinel-watch' ) );
		}
		return array();
	}

	/**
	 * First lines of a small file as evidence, so a reviewer can judge it without opening it.
	 *
	 * @param File_Context $file File.
	 */
	private function preview( File_Context $file ): string {
		if ( $file->size <= 0 ) {
			return '';
		}
		$head  = $file->head( 600 );
		$lines = array_slice( preg_split( '/\r\n|\r|\n/', $head ), 0, 6 );
		$text  = implode( "\n", array_map( fn ( $l ) => strlen( $l ) > 160 ? substr( $l, 0, 160 ) . ' …' : $l, $lines ) );
		return $file->size > 600 ? $text . "\n…" : $text;
	}

	/**
	 * Check a .user.ini or php.ini.
	 *
	 * @param File_Context $file File.
	 */
	private function check_ini( File_Context $file ): ?Finding {
		if ( $file->size > 65536 ) {
			return null;
		}
		$content = $file->content();
		if ( preg_match( '/^\s*(auto_prepend_file|auto_append_file)\s*=\s*["\']?([^"\'\r\n;]+)/mi', $content, $m ) ) {
			$value = trim( $m[2] );
			if ( '' !== $value && 'none' !== strtolower( $value ) ) {
				$line = substr_count( substr( $content, 0, (int) strpos( $content, $m[0] ) ), "\n" ) + 1;
				if ( str_contains( strtolower( $value ), 'wordfence-waf.php' ) ) {
					return $this->file_finding( $file, 'file.ini_present', Severity::INFO, $line, trim( $m[0] ), array( 'notes' => array( 'Wordfence firewall' ) ) );
				}
				return $this->file_finding( $file, 'file.ini_override', Severity::HIGH, $line, trim( $m[0] ) );
			}
		}
		return $this->file_finding( $file, 'file.ini_present', Severity::INFO, 0, substr( trim( $content ), 0, 500 ) );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_global( Scan_Context $scan ): array {
		$out = array();
		foreach ( $scan->recall( 'symlinks' ) as $link ) {
			if ( empty( $link['inside'] ) ) {
				$out[] = new Finding( $this->id(), 'file.symlink_outside', Severity::MEDIUM, (string) $link['rel'], 0, '→ ' . (string) $link['target'] );
			}
		}
		return $out;
	}
}
