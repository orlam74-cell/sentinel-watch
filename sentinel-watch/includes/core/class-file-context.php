<?php
/**
 * Everything a scanner needs to know about one file.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * File context. Content is read lazily, as text, and never executed.
 */
final class File_Context {

	public const CHECKSUM_MATCH    = 'match';
	public const CHECKSUM_MISMATCH = 'mismatch';
	public const CHECKSUM_EXTRA    = 'extra';
	public const CHECKSUM_NONE     = 'none';

	/**
	 * Lowercase extension.
	 *
	 * @var string
	 */
	public string $ext;

	/**
	 * Base name.
	 *
	 * @var string
	 */
	public string $name;

	/**
	 * Cached content.
	 *
	 * @var string|null|false
	 */
	private $content = null;

	/**
	 * Constructor.
	 *
	 * @param string      $rel              Relative path.
	 * @param string      $abs              Absolute path.
	 * @param array       $origin           Result of Paths::classify().
	 * @param int         $size             Size in bytes.
	 * @param int         $mtime            Modification time.
	 * @param string      $sha256           SHA-256.
	 * @param string      $md5              MD5 (only when a checksum exists).
	 * @param string      $checksum_status  match|mismatch|extra|none.
	 * @param string      $checksum_source  core|plugin|'' .
	 * @param string|null $prev_sha256      Hash in the previous scan; null when new.
	 * @param string|null $baseline_sha256  Approved baseline hash.
	 * @param bool        $is_new           First time seen (or reappeared).
	 * @param int         $first_seen       Unix time of first sighting.
	 */
	public function __construct(
		public string $rel,
		public string $abs,
		public array $origin,
		public int $size,
		public int $mtime,
		public string $sha256,
		public string $md5,
		public string $checksum_status,
		public string $checksum_source,
		public ?string $prev_sha256,
		public ?string $baseline_sha256,
		public bool $is_new,
		public int $first_seen
	) {
		$this->ext  = Paths::extension( $rel );
		$this->name = basename( $rel );
	}

	/**
	 * Did the content change since the previous scan?
	 */
	public function is_modified(): bool {
		return null !== $this->prev_sha256 && $this->prev_sha256 !== $this->sha256;
	}

	/**
	 * Is it a PHP-executable file by extension?
	 */
	public function is_php(): bool {
		return Paths::is_php( $this->rel );
	}

	/**
	 * Source key: core, plugin, theme, mu-plugin, uploads, content, root, config, other.
	 */
	public function source(): string {
		return (string) $this->origin['source'];
	}

	/**
	 * File content, read once. Returns '' for unreadable files.
	 */
	public function content(): string {
		if ( null === $this->content ) {
			// Reading as text only; the file is never included or executed.
			$data          = @file_get_contents( $this->abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
			$this->content = false === $data ? false : $data;
		}
		return false === $this->content ? '' : $this->content;
	}

	/**
	 * First bytes of the file without reading all of it.
	 *
	 * @param int $bytes Number of bytes.
	 */
	public function head( int $bytes = 4096 ): string {
		if ( is_string( $this->content ) ) {
			return substr( $this->content, 0, $bytes );
		}
		$handle = @fopen( $this->abs, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen,WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $handle ) {
			return '';
		}
		$data = fread( $handle, $bytes ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return false === $data ? '' : $data;
	}

	/**
	 * Release memory.
	 */
	public function free(): void {
		$this->content = null;
	}
}
