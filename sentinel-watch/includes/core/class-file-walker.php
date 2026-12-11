<?php
/**
 * Resumable directory walker. Never follows symlinks and never leaves the WordPress root.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Walks the tree one directory chunk at a time. Its state is a plain array, stored with the scan.
 */
final class File_Walker {

	/**
	 * Directory names that are never walked.
	 */
	private const SKIP_DIR_NAMES = array( '.git', '.svn', '.hg' );

	/**
	 * Entries handled per directory read before checking the budget.
	 */
	private const CHUNK = 400;

	/**
	 * Walker state.
	 *
	 * @var array<string,mixed>
	 */
	private array $state;

	/**
	 * Exclusion patterns relative to the root.
	 *
	 * @var string[]
	 */
	private array $excluded;

	/**
	 * Constructor.
	 *
	 * @param array<string,mixed> $state    Saved state, or empty to start.
	 * @param string[]            $excluded Excluded relative paths or glob patterns.
	 */
	public function __construct( array $state, array $excluded ) {
		$this->state    = $state ? $state : self::initial_state();
		$this->excluded = $excluded;
	}

	/**
	 * Fresh state starting at the root.
	 *
	 * @return array<string,mixed>
	 */
	public static function initial_state(): array {
		return array(
			'queue'      => array( '' ),
			'dir'        => null,
			'offset'     => 0,
			'done'       => false,
			'unreadable' => 0,
			'excluded'   => 0,
		);
	}

	/**
	 * Current state, to persist.
	 *
	 * @return array<string,mixed>
	 */
	public function state(): array {
		return $this->state;
	}

	/**
	 * Is the walk finished?
	 */
	public function is_done(): bool {
		return ! empty( $this->state['done'] );
	}

	/**
	 * Does a relative path match an exclusion?
	 *
	 * @param string $rel Relative path.
	 */
	public function is_excluded( string $rel ): bool {
		foreach ( $this->excluded as $pattern ) {
			if ( $rel === $pattern || str_starts_with( $rel, $pattern . '/' ) ) {
				return true;
			}
			if ( strpbrk( $pattern, '*?[' ) && fnmatch( $pattern, $rel, FNM_PATHNAME ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Walk until the budget callback says stop.
	 *
	 * @param callable $on_file   Called with (string $abs, string $rel) for every regular file.
	 * @param callable $on_link   Called with (string $abs, string $rel, string|false $target) for every symlink.
	 * @param callable $has_budget Returns false when the batch must stop.
	 */
	public function walk( callable $on_file, callable $on_link, callable $has_budget ): void {
		$root = Paths::root();
		while ( ! $this->is_done() ) {
			if ( ! $has_budget() ) {
				return;
			}
			if ( null === $this->state['dir'] ) {
				if ( ! $this->state['queue'] ) {
					$this->state['done'] = true;
					return;
				}
				$this->state['dir']    = array_shift( $this->state['queue'] );
				$this->state['offset'] = 0;
			}
			$rel_dir = (string) $this->state['dir'];
			$abs_dir = '' === $rel_dir ? $root : $root . '/' . $rel_dir;

			// Defence in depth: the directory must still resolve inside the root.
			$real = realpath( $abs_dir );
			if ( false === $real || ! Paths::is_inside_root( $real ) || is_link( $abs_dir ) ) {
				$this->next_dir();
				continue;
			}

			$entries = @scandir( $abs_dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- unreadable directories are counted, not fatal.
			if ( false === $entries ) {
				++$this->state['unreadable'];
				$this->next_dir();
				continue;
			}
			$entries = array_values( array_diff( $entries, array( '.', '..' ) ) );
			$total   = count( $entries );
			$offset  = (int) $this->state['offset'];
			$end     = min( $total, $offset + self::CHUNK );

			for ( $i = $offset; $i < $end; $i++ ) {
				$name = $entries[ $i ];
				$abs  = $abs_dir . '/' . $name;
				$rel  = '' === $rel_dir ? $name : $rel_dir . '/' . $name;

				if ( is_link( $abs ) ) {
					$on_link( $abs, $rel, @readlink( $abs ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					continue;
				}
				if ( $this->is_excluded( $rel ) ) {
					++$this->state['excluded'];
					continue;
				}
				if ( is_dir( $abs ) ) {
					if ( ! in_array( $name, self::SKIP_DIR_NAMES, true ) ) {
						$this->state['queue'][] = $rel;
					}
					continue;
				}
				if ( is_file( $abs ) ) {
					$on_file( $abs, $rel );
				}
			}
			$this->state['offset'] = $end;
			if ( $end >= $total ) {
				$this->next_dir();
			}
		}
	}

	/**
	 * Move on to the next queued directory.
	 */
	private function next_dir(): void {
		$this->state['dir']    = null;
		$this->state['offset'] = 0;
		if ( ! $this->state['queue'] ) {
			$this->state['done'] = true;
		}
	}
}
