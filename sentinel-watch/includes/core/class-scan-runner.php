<?php
/**
 * Runs a scan as a series of short, resumable batches.
 *
 * Phases: checksums -> walk -> deleted -> analyze -> global -> finalize.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Scanners\Scanner_Interface;
use NalO\SentinelWatch\Scanners\Registry;
use NalO\SentinelWatch\Storage\Contents_Repo;
use NalO\SentinelWatch\Storage\Events_Repo;
use NalO\SentinelWatch\Storage\Files_Repo;
use NalO\SentinelWatch\Storage\Findings_Repo;
use NalO\SentinelWatch\Storage\Scans_Repo;
use NalO\SentinelWatch\Storage\Trust_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Scan runner.
 */
final class Scan_Runner {

	public const PHASES = array( 'checksums', 'walk', 'deleted', 'analyze', 'global', 'finalize', 'done' );

	private const WALK_FLUSH   = 200;
	private const ANALYZE_PAGE = 50;
	private const DELETE_PAGE  = 500;

	/**
	 * Scan id.
	 *
	 * @var int
	 */
	private int $scan_id;

	/**
	 * Mutable scan state.
	 *
	 * @var array<string,mixed>
	 */
	private array $state;

	/**
	 * Context passed to scanners.
	 *
	 * @var Scan_Context
	 */
	private Scan_Context $ctx;

	/**
	 * Scanners.
	 *
	 * @var Scanner_Interface[]
	 */
	private array $scanners;

	/**
	 * Batch start (microtime).
	 *
	 * @var float
	 */
	private float $batch_start = 0.0;

	/**
	 * Batch time budget in seconds.
	 *
	 * @var float
	 */
	private float $budget = 20.0;

	/**
	 * Pending files for the walk phase.
	 *
	 * @var array<int,array{0:string,1:string}>
	 */
	private array $buffer = array();

	/**
	 * Unresolved findings index (module => path_hash => true).
	 *
	 * @var array<string,array<string,bool>>|null
	 */
	private ?array $unresolved = null;

	/**
	 * Recent component updates (component => unix time).
	 *
	 * @var array<string,int>
	 */
	private array $updates = array();

	/**
	 * Constructor.
	 *
	 * @param int $scan_id Scan id.
	 */
	private function __construct( int $scan_id ) {
		$this->scan_id  = $scan_id;
		$this->scanners = Registry::all();
	}

	/**
	 * Start a new scan, or resume a stale one.
	 *
	 * @param string $trigger manual|cron|cli.
	 * @return array{ok:bool,scan_id?:int,message:string,resumed?:bool}
	 */
	public static function start( string $trigger ): array {
		self::cancel_outdated();
		$running = Scans_Repo::running();
		if ( $running ) {
			if ( Lock::is_active( Lock::SCAN_LOCK ) ) {
				return array(
					'ok'      => true,
					'scan_id' => (int) $running->id,
					'resumed' => true,
					'message' => __( 'A scan is already running.', 'sentinel-watch' ),
				);
			}
			// Interrupted scan: continue where it stopped.
			Lock::acquire( Lock::SCAN_LOCK, (int) $running->id );
			return array(
				'ok'      => true,
				'scan_id' => (int) $running->id,
				'resumed' => true,
				'message' => __( 'An interrupted scan was found and resumed.', 'sentinel-watch' ),
			);
		}
		$scan_id = Scans_Repo::create( $trigger );
		if ( ! $scan_id ) {
			return array(
				'ok'      => false,
				'message' => __( 'The scan could not be created in the database.', 'sentinel-watch' ),
			);
		}
		if ( ! Lock::acquire( Lock::SCAN_LOCK, $scan_id ) ) {
			Scans_Repo::update(
				$scan_id,
				array(
					'status'      => 'failed',
					'finished_at' => current_time( 'mysql', true ),
				)
			);
			return array(
				'ok'      => false,
				'message' => __( 'Another scan holds the lock.', 'sentinel-watch' ),
			);
		}
		$state = array(
			'version'      => SNTW_VERSION,
			'phase'        => 'checksums',
			'walker'       => array(),
			'cs'           => array(
				'core_status' => 'pending',
				'plugins'     => array(),
				'pending'     => null,
			),
			'has_previous' => Scans_Repo::count_finished() > 0,
			'counts'       => array(
				'files'         => 0,
				'changed'       => 0,
				'added'         => 0,
				'deleted'       => 0,
				'analyzed'      => 0,
				'skipped_large' => 0,
				'large_media'   => 0,
				'unreadable'    => 0,
			),
			'cursor'       => 0,
			'global_done'  => array(),
			'errors'       => array(),
			'symlinks'     => array(),
			'htaccess'     => array(),
			'inis'         => array(),
			'elapsed'      => 0.0,
			'peak_memory'  => 0,
		);
		Scans_Repo::update(
			$scan_id,
			array(
				'state' => wp_json_encode( $state ),
				'phase' => 'checksums',
			)
		);
		/**
		 * Fires when a scan starts.
		 *
		 * @param int    $scan_id Scan id.
		 * @param string $trigger Trigger.
		 */
		do_action( 'sntw_scan_started', $scan_id, $trigger );
		return array(
			'ok'      => true,
			'scan_id' => $scan_id,
			'message' => __( 'Scan started.', 'sentinel-watch' ),
		);
	}

	/**
	 * Run one batch of a scan.
	 *
	 * @param int        $scan_id Scan id.
	 * @param float|null $budget  Seconds; null picks a safe default for the request type.
	 * @return array<string,mixed> Progress.
	 */
	public static function run_batch( int $scan_id, ?float $budget = null ): array {
		$runner = new self( $scan_id );
		return $runner->batch( $budget );
	}

	/**
	 * Run a whole scan in this process (WP-CLI).
	 *
	 * @param int           $scan_id  Scan id.
	 * @param callable|null $progress Called with the progress array after each batch.
	 * @return array<string,mixed>
	 */
	public static function run_to_end( int $scan_id, ?callable $progress = null ): array {
		do {
			$result = self::run_batch( $scan_id, 30.0 );
			if ( $progress ) {
				$progress( $result );
			}
			if ( ! empty( $result['error'] ) ) {
				return $result;
			}
		} while ( empty( $result['done'] ) );
		return $result;
	}

	/**
	 * Default time budget.
	 */
	private static function default_budget(): float {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 30.0;
		}
		$max = (int) ini_get( 'max_execution_time' );
		if ( $max <= 0 ) {
			return 20.0;
		}
		return (float) max( 3, min( 20, (int) floor( $max * 0.5 ) ) );
	}

	/**
	 * Run a batch.
	 *
	 * @param float|null $budget Seconds.
	 * @return array<string,mixed>
	 */
	private function batch( ?float $budget ): array {
		$scan = Scans_Repo::get( $this->scan_id );
		if ( ! $scan ) {
			return array(
				'error'   => true,
				'message' => __( 'Scan not found.', 'sentinel-watch' ),
			);
		}
		if ( 'running' !== $scan->status ) {
			return $this->progress( $scan, true );
		}
		if ( ! Lock::acquire( Lock::SCAN_LOCK, $this->scan_id ) ) {
			return array(
				'error'   => true,
				'busy'    => true,
				'message' => __( 'Another scan is running.', 'sentinel-watch' ),
			);
		}
		if ( ! Lock::acquire( Lock::BATCH_LOCK, $this->scan_id, 90 ) ) {
			// A batch of this scan is already running in another request.
			return $this->progress( $scan, false, true );
		}

		if ( self::from_other_version( $scan ) ) {
			self::cancel_for_update( $this->scan_id );
			Lock::release( Lock::BATCH_LOCK, $this->scan_id );
			Lock::release( Lock::SCAN_LOCK, $this->scan_id );
			return array(
				'error'   => true,
				'message' => __( 'Sentinel Watch was updated while this scan was running. The scan was stopped; start a new scan.', 'sentinel-watch' ),
			);
		}

		$this->batch_start = microtime( true );
		$this->budget      = $budget ?? self::default_budget();
		$state             = json_decode( (string) $scan->state, true );
		$this->state       = is_array( $state ) ? $state : array();
		$this->ctx         = new Scan_Context( $this->scan_id, $this->state );
		$this->updates     = Updates_Tracker::all();

		if ( function_exists( 'set_time_limit' ) && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			@set_time_limit( (int) ceil( $this->budget ) + 30 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,Squiz.PHP.DiscouragedFunctions.Discouraged
		}

		try {
			while ( $this->has_budget() && 'done' !== $this->state['phase'] ) {
				$phase = $this->state['phase'];
				switch ( $phase ) {
					case 'checksums':
						$this->phase_checksums();
						break;
					case 'walk':
						$this->phase_walk();
						break;
					case 'deleted':
						$this->phase_deleted();
						break;
					case 'analyze':
						$this->phase_analyze();
						break;
					case 'global':
						$this->phase_global();
						break;
					case 'finalize':
						$this->phase_finalize();
						break;
					default:
						$this->state['phase'] = 'done';
				}
			}
		} catch ( \Throwable $e ) {
			$this->state['errors']['runner'] = $e->getMessage();
			$this->state['fatal']            = ( $this->state['fatal'] ?? 0 ) + 1;
			if ( $this->state['fatal'] >= 3 ) {
				// Give up after repeated failures so a broken scan does not block the next one.
				$this->state['phase'] = 'finalize';
				$this->phase_finalize( true );
			}
		}

		$this->state['elapsed']     = (float) ( $this->state['elapsed'] ?? 0 ) + ( microtime( true ) - $this->batch_start );
		$this->state['peak_memory'] = max( (int) ( $this->state['peak_memory'] ?? 0 ), memory_get_peak_usage( true ) );

		$update = array(
			'state'          => wp_json_encode( $this->state ),
			'phase'          => $this->state['phase'],
			'files_total'    => (int) $this->state['counts']['files'],
			'files_analyzed' => (int) $this->state['counts']['analyzed'],
			'files_skipped'  => (int) $this->state['counts']['skipped_large'],
			'files_changed'  => (int) $this->state['counts']['changed'],
			'duration_ms'    => (int) round( $this->state['elapsed'] * 1000 ),
			'peak_memory'    => (int) $this->state['peak_memory'],
		);
		Scans_Repo::update( $this->scan_id, $update );
		Lock::release( Lock::BATCH_LOCK, $this->scan_id );
		if ( 'done' === $this->state['phase'] ) {
			Lock::release( Lock::SCAN_LOCK, $this->scan_id );
		} else {
			Lock::refresh( Lock::SCAN_LOCK, $this->scan_id );
			Scheduler::schedule_continue();
		}

		$scan = Scans_Repo::get( $this->scan_id );
		return $this->progress( $scan, 'done' === $this->state['phase'] );
	}

	/**
	 * Progress information for the UI and CLI.
	 *
	 * @param object $scan Scan row.
	 * @param bool   $done Finished.
	 * @param bool   $busy Another batch is active.
	 * @return array<string,mixed>
	 */
	private function progress( object $scan, bool $done, bool $busy = false ): array {
		$state  = json_decode( (string) $scan->state, true );
		$state  = is_array( $state ) ? $state : array();
		$phase  = (string) $scan->phase;
		$labels = self::phase_labels();
		$index  = array_search( $phase, self::PHASES, true );
		$pct    = false === $index ? 0 : (int) round( $index / ( count( self::PHASES ) - 1 ) * 100 );
		if ( 'analyze' === $phase && ! empty( $state['analyze_total'] ) ) {
			$pct = 60 + (int) round( 20 * min( 1, ( $state['counts']['analyzed'] ?? 0 ) / max( 1, (int) $state['analyze_total'] ) ) );
		}
		return array(
			'scan_id'     => (int) $scan->id,
			'status'      => (string) $scan->status,
			'phase'       => $phase,
			'phase_label' => $labels[ $phase ] ?? $phase,
			'percent'     => $done ? 100 : min( 99, $pct ),
			'files'       => (int) $scan->files_total,
			'analyzed'    => (int) $scan->files_analyzed,
			'changed'     => (int) $scan->files_changed,
			'done'        => $done,
			'busy'        => $busy,
			'score'       => null === $scan->score ? null : (int) $scan->score,
		);
	}

	/**
	 * Labels for phases.
	 *
	 * @return array<string,string>
	 */
	public static function phase_labels(): array {
		return array(
			'init'      => __( 'Starting', 'sentinel-watch' ),
			'checksums' => __( 'Fetching official checksums', 'sentinel-watch' ),
			'walk'      => __( 'Reading and hashing files', 'sentinel-watch' ),
			'deleted'   => __( 'Looking for removed files', 'sentinel-watch' ),
			'analyze'   => __( 'Analysing new and changed files', 'sentinel-watch' ),
			'global'    => __( 'Checking configuration and REST API', 'sentinel-watch' ),
			'finalize'  => __( 'Calculating score', 'sentinel-watch' ),
			'done'      => __( 'Finished', 'sentinel-watch' ),
		);
	}

	/**
	 * Is there time and memory left in this batch?
	 */
	private function has_budget(): bool {
		if ( ( microtime( true ) - $this->batch_start ) >= $this->budget ) {
			return false;
		}
		$limit = wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) );
		if ( $limit > 0 && memory_get_usage( true ) > $limit * 0.7 ) {
			return false;
		}
		return true;
	}

	/**
	 * Phase: fetch official checksums (one request per iteration).
	 */
	private function phase_checksums(): void {
		$cs = &$this->state['cs'];
		if ( ! isset( $cs['nested'] ) ) {
			// Other WordPress installations inside this one; their files get their own layout.
			$nested = Paths::find_nested_installs( (array) Settings::get( 'excluded_paths' ) );
			update_option( 'sntw_nested_installs', $nested, false );
			Paths::flush();
			$cs['nested'] = array();
			foreach ( $nested as $dir => $info ) {
				$cs['nested'][ $dir ] = array(
					'version' => $info['version'],
					'locale'  => $info['locale'],
					'status'  => 'pending',
				);
			}
			return;
		}
		if ( ! Checksums::enabled() ) {
			$cs['core_status'] = Checksums::DISABLED;
			$cs['pending']     = array();
			foreach ( $cs['nested'] as $dir => $info ) {
				$cs['nested'][ $dir ]['status'] = Checksums::DISABLED;
			}
		}
		if ( 'pending' === $cs['core_status'] ) {
			$core              = Checksums::core( true );
			$cs['core_status'] = $core['status'];
			$cs['core_locale'] = $core['locale'];
			$cs['core_count']  = count( $core['files'] );
			return;
		}
		foreach ( $cs['nested'] as $dir => $info ) {
			if ( 'pending' === $info['status'] ) {
				$core                           = Checksums::core_for( (string) $info['version'], (string) $info['locale'], true );
				$cs['nested'][ $dir ]['status'] = $core['status'];
				$cs['nested'][ $dir ]['locale'] = $core['locale'];
				return;
			}
		}
		if ( null === $cs['pending'] ) {
			$plugins       = Checksums::wporg_plugins();
			$cs['pending'] = array_keys( $plugins );
			foreach ( $plugins as $slug => $version ) {
				$cs['plugins'][ $slug ] = array(
					'slug'    => $slug,
					'version' => $version,
					'status'  => 'pending',
				);
			}
			// Copies of WordPress.org plugins inside nested installations, by their own version.
			// Besides the plugins this site knows from WordPress.org, a plugin whose readme.txt has
			// the WordPress.org layout is looked up too: staging copies often hold plugins that are
			// no longer installed on the main site. Only its slug and version are sent, as WordPress
			// itself does for update checks; an unknown plugin simply gets "not found".
			$known = Checksums::wporg_slugs();
			foreach ( array_keys( $cs['nested'] ) as $dir ) {
				$slugs = array_keys( $known );
				foreach ( Checksums::wporg_style_plugins_in( Paths::absolute( $dir . '/wp-content/plugins' ) ) as $slug ) {
					if ( ! isset( $known[ $slug ] ) ) {
						$slugs[] = $slug;
					}
				}
				foreach ( array_slice( $slugs, 0, 200 ) as $slug ) {
					$abs = Paths::absolute( $dir . '/wp-content/plugins/' . $slug );
					if ( ! is_dir( $abs ) ) {
						continue;
					}
					$version = Checksums::plugin_version_in( $abs );
					if ( '' === $version ) {
						continue;
					}
					$key                   = $dir . '|' . $slug;
					$cs['plugins'][ $key ] = array(
						'slug'    => $slug,
						'version' => $version,
						'status'  => 'pending',
						'install' => $dir,
					);
					$cs['pending'][]       = $key;
				}
			}
			return;
		}
		if ( $cs['pending'] ) {
			$key                             = array_shift( $cs['pending'] );
			$slug                            = (string) ( $cs['plugins'][ $key ]['slug'] ?? $key );
			$data                            = Checksums::plugin( $slug, (string) $cs['plugins'][ $key ]['version'], true );
			$cs['plugins'][ $key ]['status'] = $data['status'];
			$cs['plugins'][ $key ]['count']  = count( $data['files'] );
			return;
		}
		unset( $cs );
		$this->state['phase'] = 'walk';
	}

	/**
	 * Phase: walk the tree, hash files, run cheap per-file checks.
	 */
	private function phase_walk(): void {
		$excluded = (array) Settings::get( 'excluded_paths' );
		$qdir     = Quarantine::relative_dir();
		if ( '' !== $qdir ) {
			// Quarantined copies are not part of the website.
			$excluded[] = $qdir;
		}
		$walker = new File_Walker( (array) ( $this->state['walker'] ?? array() ), $excluded );

		// wp-config.php above the root is outside the walk; handle it first.
		if ( empty( $this->state['config_done'] ) ) {
			$config = Paths::config_file();
			if ( $config && ! Paths::is_inside_root( $config ) ) {
				$this->buffer[] = array( $config, '../wp-config.php' );
			}
			$this->state['config_done'] = true;
		}

		$walker->walk(
			function ( string $abs, string $rel ) {
				$this->buffer[] = array( $abs, $rel );
				if ( count( $this->buffer ) >= self::WALK_FLUSH ) {
					$this->flush_buffer();
				}
			},
			function ( string $abs, string $rel, $target ) {
				$real = realpath( $abs );
				$this->ctx->remember(
					'symlinks',
					array(
						'rel'    => $rel,
						'target' => is_string( $target ) ? $target : '',
						'inside' => false !== $real && Paths::is_inside_root( $real ),
					),
					200
				);
			},
			fn () => $this->has_budget()
		);
		$this->flush_buffer();

		$wstate                              = $walker->state();
		$this->state['walker']               = $wstate;
		$this->state['counts']['unreadable'] = (int) ( $wstate['unreadable'] ?? 0 );
		if ( $walker->is_done() ) {
			$this->state['phase']  = 'deleted';
			$this->state['cursor'] = 0;
		}
	}

	/**
	 * Process buffered files.
	 */
	private function flush_buffer(): void {
		if ( ! $this->buffer ) {
			return;
		}
		$batch        = $this->buffer;
		$this->buffer = array();
		$paths        = array_column( $batch, 1 );
		$existing     = Files_Repo::get_many( $paths );
		$now          = current_time( 'mysql', true );
		$touch        = array();
		$max          = Settings::max_file_size();

		foreach ( $batch as list( $abs, $rel ) ) {
			$size = @filesize( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $size ) {
				++$this->state['counts']['unreadable'];
				continue;
			}
			$prev = $existing[ $rel ] ?? null;
			if ( $size > $max && ! $this->has_official_checksum( $rel ) ) {
				// A large image, video or archive cannot run as code here: it is hashed (so a change
				// is still noticed) and does not make the scan incomplete. Large code files and
				// files too large to hash are a real gap.
				if ( self::is_code_path( $rel ) || $size > self::HASH_LIMIT ) {
					++$this->state['counts']['skipped_large'];
					if ( $prev ) {
						$touch[] = (int) $prev->id;
					}
					continue;
				}
			}
			$file = $this->process_file( $abs, $rel, (int) $size, $prev, $now );
			if ( 'touch' === $file && $prev ) {
				$touch[] = (int) $prev->id;
			}
		}
		Files_Repo::touch_many( $touch, $this->scan_id, $now );
	}

	/**
	 * Does an official checksum exist for this path? Large files with one are still hashed,
	 * because comparing a hash is cheap and proves the file is unchanged.
	 *
	 * @param string $rel Relative path.
	 */
	private function has_official_checksum( string $rel ): bool {
		$origin = Paths::classify( $rel );
		if ( 'core' === $origin['source'] ) {
			return isset( $this->ctx->core_files_for( $origin['install'] )[ $origin['sub'] ] );
		}
		if ( 'plugin' === $origin['source'] && '' !== $origin['slug'] ) {
			$files = $this->ctx->plugin_files( Scan_Context::plugin_key( $origin ) );
			return is_array( $files ) && isset( $files[ $origin['sub'] ] );
		}
		return false;
	}

	/**
	 * Hash one file, update its record and events, and run per-file checks.
	 *
	 * @param string      $abs  Absolute path.
	 * @param string      $rel  Relative path.
	 * @param int         $size Size.
	 * @param object|null $prev Existing record.
	 * @param string      $now  MySQL time.
	 * @return string 'touch' when only the last-seen marker needs updating, otherwise 'done'.
	 */
	private function process_file( string $abs, string $rel, int $size, ?object $prev, string $now ): string {
		$sha = @hash_file( 'sha256', $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $sha ) {
			++$this->state['counts']['unreadable'];
			return 'skip';
		}
		++$this->state['counts']['files'];
		$mtime  = (int) @filemtime( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$origin = Paths::classify( $rel );

		if ( '.htaccess' === basename( $rel ) ) {
			$this->ctx->remember( 'htaccess', $rel, 300 );
		}
		if ( in_array( basename( $rel ), array( '.user.ini', 'php.ini' ), true ) ) {
			$this->ctx->remember( 'inis', $rel, 100 );
		}

		list( $cs_status, $cs_source, $md5 ) = $this->checksum_status( $abs, $rel, $origin, $sha );

		$revived  = $prev && null !== $prev->deleted_at;
		$is_new   = ! $prev || $revived;
		$prev_sha = $is_new ? null : (string) $prev->sha256;
		$changed  = ! $is_new && $prev_sha !== $sha;
		$baseline = $prev ? $prev->baseline_sha256 : null;

		if ( $is_new ) {
			$data = array(
				'path'            => $rel,
				'source'          => $origin['source'] . ( '' !== $origin['slug'] ? ':' . $origin['slug'] : '' ),
				'sha256'          => $sha,
				'md5'             => $md5,
				'size'            => $size,
				'mtime'           => $mtime,
				'checksum_status' => $cs_status,
				'first_seen'      => $now,
				'last_seen'       => $now,
				'last_scan_id'    => $this->scan_id,
				'deleted_at'      => null,
				'deleted_scan_id' => null,
			);
			if ( $revived ) {
				Files_Repo::update( (int) $prev->id, $data );
				$file_id = (int) $prev->id;
			} else {
				$file_id = Files_Repo::insert( $data );
			}
			if ( $this->ctx->has_previous_scan() ) {
				Events_Repo::add(
					$this->scan_id,
					$file_id,
					$rel,
					Events_Repo::ADDED,
					array(
						'new_sha256' => $sha,
						'new_size'   => $size,
					)
				);
				++$this->state['counts']['added'];
				++$this->state['counts']['changed'];
			}
		} else {
			$file_id = (int) $prev->id;
			$update  = array();
			if ( $changed || (int) $prev->size !== $size || (int) $prev->mtime !== $mtime || $prev->checksum_status !== $cs_status || ( '' !== $md5 && $prev->md5 !== $md5 ) ) {
				$update = array(
					'sha256'          => $sha,
					'md5'             => $md5,
					'size'            => $size,
					'mtime'           => $mtime,
					'checksum_status' => $cs_status,
					'last_seen'       => $now,
					'last_scan_id'    => $this->scan_id,
				);
			}
			if ( $changed ) {
				// Confirmed by official checksums, or written by a recorded update of its plugin, theme
				// or WordPress (also Sentinel Watch itself): a change by update, not an unexplained one.
				$by_update = File_Context::CHECKSUM_MATCH === $cs_status || ( ! Paths::is_critical( $rel ) && Updates_Tracker::explains_change( $origin, $mtime ) );
				$event     = $by_update ? Events_Repo::UPDATED : Events_Repo::MODIFIED;
				Events_Repo::add(
					$this->scan_id,
					$file_id,
					$rel,
					$event,
					array(
						'old_sha256' => $prev_sha,
						'new_sha256' => $sha,
						'old_size'   => (int) $prev->size,
						'new_size'   => $size,
					)
				);
				++$this->state['counts']['changed'];
			}
			// Official checksum confirms the content: advance the baseline automatically.
			if ( File_Context::CHECKSUM_MATCH === $cs_status && null !== $baseline && $baseline !== $sha ) {
				$update['baseline_sha256'] = $sha;
				$baseline                  = $sha;
			}
			if ( $update ) {
				$update['last_scan_id'] = $this->scan_id;
				$update['last_seen']    = $now;
				Files_Repo::update( $file_id, $update );
			} else {
				$touch_only = true;
			}
		}

		if ( Paths::is_critical( $rel ) && ( $is_new || $changed ) ) {
			$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false !== $content ) {
				Contents_Repo::store( $file_id, $sha, $content );
			}
		}

		$first_seen = $prev && ! $revived ? (int) strtotime( $prev->first_seen . ' UTC' ) : time();
		$context    = new File_Context( $rel, $abs, $origin, $size, $mtime, $sha, $md5, $cs_status, $cs_source, $prev_sha, $baseline, $is_new, $first_seen );

		$this->run_check_file( $context );

		return empty( $touch_only ) ? 'done' : 'touch';
	}

	/**
	 * Compare a file with the official checksums.
	 *
	 * @param string $abs    Absolute path.
	 * @param string $rel    Relative path.
	 * @param array  $origin Origin.
	 * @param string $sha    SHA-256.
	 * @return array{0:string,1:string,2:string} status, source, md5.
	 */
	private function checksum_status( string $abs, string $rel, array $origin, string $sha ): array {
		if ( 'core' === $origin['source'] ) {
			$core = $this->ctx->core_files_for( $origin['install'] );
			if ( ! $core ) {
				return array( File_Context::CHECKSUM_NONE, '', '' );
			}
			$key = $origin['sub'];
			if ( isset( $core[ $key ] ) ) {
				$md5 = (string) @md5_file( $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				return array( hash_equals( $core[ $key ], $md5 ) ? File_Context::CHECKSUM_MATCH : File_Context::CHECKSUM_MISMATCH, 'core', $md5 );
			}
			return array( File_Context::CHECKSUM_EXTRA, 'core', '' );
		}
		if ( 'plugin' === $origin['source'] && '' !== $origin['slug'] ) {
			$files = $this->ctx->plugin_files( Scan_Context::plugin_key( $origin ) );
			if ( null === $files ) {
				return array( File_Context::CHECKSUM_NONE, '', '' );
			}
			$sub = $origin['sub'];
			if ( isset( $files[ $sub ] ) ) {
				$md5 = empty( $files[ $sub ]['sha256'] ) ? (string) @md5_file( $abs ) : ''; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				return array( Checksums::plugin_entry_matches( $files[ $sub ], $sha, $md5 ) ? File_Context::CHECKSUM_MATCH : File_Context::CHECKSUM_MISMATCH, 'plugin', $md5 );
			}
			return array( File_Context::CHECKSUM_EXTRA, 'plugin', '' );
		}
		return array( File_Context::CHECKSUM_NONE, '', '' );
	}

	/**
	 * Run per-file checks of all scanners and store their findings.
	 *
	 * @param File_Context $file File.
	 */
	private function run_check_file( File_Context $file ): void {
		foreach ( $this->scanners as $scanner ) {
			$module = $scanner->id();
			try {
				$findings = $scanner->check_file( $file, $this->ctx );
			} catch ( \Throwable $e ) {
				$this->state['errors'][ $module ] = $e->getMessage();
				continue;
			}
			$this->store_findings( $findings );
			// Findings about the content of a file are resolved by the content analysis (or kept
			// alive by carry_forward() when the file did not change); resolving them here would close
			// every content finding of an unchanged file on the next scan.
			if ( ! $scanner->wants_content( $file ) ) {
				$this->resolve_if_needed( $file->rel, $module, 'check' );
			}
		}
	}

	/**
	 * Store findings.
	 *
	 * @param \NalO\SentinelWatch\Core\Finding[] $findings Findings.
	 */
	private function store_findings( array $findings ): void {
		foreach ( $findings as $finding ) {
			// A file that an administrator moved to quarantine is not reported as missing, deleted
			// or active-but-absent: its findings are listed under "In quarantine".
			if ( Quarantine::is_quarantined_and_gone( $finding->path ) ) {
				continue;
			}
			// Folder metadata of macOS and Windows (.DS_Store, Thumbs.db, desktop.ini): harmless, the
			// web server never runs them. Only a malware signature inside would still be reported.
			if ( Paths::is_os_metadata( $finding->path ) && ! str_starts_with( $finding->rule_id, 'mal.' ) ) {
				continue;
			}
			// Data files of the Wordfence firewall, exactly as Wordfence writes them: not a risk.
			if ( Host_Files::is_firewall_data( $finding ) ) {
				continue;
			}
			// Known hosting files get their label and a lower severity (never for attack code).
			$finding = Host_Files::adjust( $finding );
			$result  = Findings_Repo::upsert( $finding, $this->scan_id );
			if ( $result['new'] ) {
				$this->unresolved[ $finding->module ][ Files_Repo::path_hash( $finding->path ) ] = true;
			}
		}
	}

	/**
	 * Resolve findings of a module for a path that were not reported again, but only when
	 * the path has unresolved findings of that module.
	 *
	 * @param string $rel    Relative path.
	 * @param string $module Module.
	 * @param string $stage  'check' or 'content' (for clarity only).
	 */
	private function resolve_if_needed( string $rel, string $module, string $stage ): void {
		unset( $stage );
		if ( null === $this->unresolved ) {
			$this->unresolved = Findings_Repo::unresolved_index();
		}
		$hash = Files_Repo::path_hash( $rel );
		if ( empty( $this->unresolved[ $module ][ $hash ] ) ) {
			return;
		}
		Findings_Repo::resolve_missing( $rel, $module, $this->scan_id );
	}

	/**
	 * Phase: files that were not seen anymore.
	 */
	private function phase_deleted(): void {
		$rows = Files_Repo::not_seen( $this->scan_id, (int) $this->state['cursor'], self::DELETE_PAGE );
		if ( ! $rows ) {
			$this->state['phase']         = 'analyze';
			$this->state['cursor']        = 0;
			$this->state['analyze_total'] = $this->count_analysis_candidates();
			return;
		}
		$now      = current_time( 'mysql', true );
		$excluded = (array) Settings::get( 'excluded_paths' );
		$walker   = new File_Walker( array(), $excluded );
		$touch    = array();
		foreach ( $rows as $row ) {
			$this->state['cursor'] = (int) $row->id;
			$abs                   = Paths::absolute( (string) $row->path );
			if ( file_exists( $abs ) ) {
				// Still there, but excluded, too large or unreadable: keep it as it is.
				$touch[] = (int) $row->id;
				continue;
			}
			if ( '../wp-config.php' === $row->path && ! $walker->is_excluded( 'wp-config.php' ) && Paths::config_file() ) {
				continue;
			}
			Files_Repo::update(
				(int) $row->id,
				array(
					'deleted_at'      => $now,
					'deleted_scan_id' => $this->scan_id,
				)
			);
			if ( $this->ctx->has_previous_scan() ) {
				Events_Repo::add(
					$this->scan_id,
					(int) $row->id,
					(string) $row->path,
					Events_Repo::DELETED,
					array(
						'old_sha256' => (string) $row->sha256,
						'old_size'   => (int) $row->size,
					)
				);
				++$this->state['counts']['deleted'];
				++$this->state['counts']['changed'];
			}
			// Findings about the content of a file that is gone are resolved.
			foreach ( $this->scanners as $scanner ) {
				$this->resolve_if_needed( (string) $row->path, $scanner->id(), 'deleted' );
			}
			// Integrity: report removal of a file that was in the baseline.
			if ( null !== $row->baseline_sha256 && Baseline::is_locked() ) {
				$integrity = Registry::get( 'integrity' );
				if ( $integrity instanceof \NalO\SentinelWatch\Scanners\Integrity_Scanner ) {
					$this->store_findings( array( $integrity->deleted_finding( $row ) ) );
				}
			}
		}
		Files_Repo::touch_many( $touch, $this->scan_id, $now );
	}

	/**
	 * Count files that the analyze phase will look at (for the progress bar).
	 */
	private function count_analysis_candidates(): int {
		global $wpdb;
		$table = \NalO\SentinelWatch\Storage\Schema::table( 'files' );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared,PluginCheck.Security.DirectDB.UnescapedDBParameter
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE last_scan_id = %d AND deleted_at IS NULL AND ( analyzed_sha256 IS NULL OR analyzed_sha256 <> sha256 OR analyzed_ruleset IS NULL OR analyzed_ruleset <> %s )", $this->scan_id, Rules::VERSION ) );
	}

	/**
	 * Phase: content analysis of new and changed files.
	 */
	private function phase_analyze(): void {
		$rows = Files_Repo::needing_analysis( $this->scan_id, Rules::VERSION, (int) $this->state['cursor'], self::ANALYZE_PAGE );
		if ( ! $rows ) {
			$content_modules = array();
			foreach ( $this->scanners as $scanner ) {
				$content_modules[] = $scanner->id();
			}
			Findings_Repo::carry_forward( $this->scan_id, $content_modules );
			$this->state['phase']  = 'global';
			$this->state['cursor'] = 0;
			return;
		}
		$max = Settings::max_file_size();
		foreach ( $rows as $row ) {
			if ( ! $this->has_budget() ) {
				return;
			}
			$this->state['cursor'] = (int) $row->id;
			$rel                   = (string) $row->path;
			$abs                   = Paths::absolute( $rel );
			$skip                  = File_Context::CHECKSUM_MATCH === $row->checksum_status || $this->ctx->is_self( $rel );
			$large                 = false;
			if ( ! $skip && (int) $row->size > $max ) {
				if ( self::is_code_path( $rel ) ) {
					// Hashed and compared with the official checksum, but too large to analyse.
					++$this->state['counts']['skipped_large'];
					$skip = true;
				} else {
					// A large image or video: only scanners that read a slice of it (start and end)
					// look at it. When none does, it is listed as a note, not as a gap.
					$large = true;
				}
			}
			if ( ! $skip && is_file( $abs ) ) {
				$origin  = Paths::classify( $rel );
				$context = new File_Context(
					$rel,
					$abs,
					$origin,
					(int) $row->size,
					(int) $row->mtime,
					(string) $row->sha256,
					(string) $row->md5,
					(string) $row->checksum_status,
					'',
					(string) $row->sha256,
					$row->baseline_sha256,
					false,
					(int) strtotime( $row->first_seen . ' UTC' )
				);
				// The file may have changed between walk and analysis; findings must match what was read.
				$actual = @hash_file( 'sha256', $abs ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( $actual === $row->sha256 ) {
					$read = false;
					foreach ( $this->scanners as $scanner ) {
						if ( ! $scanner->wants_content( $context ) ) {
							continue;
						}
						$read   = true;
						$module = $scanner->id();
						try {
							$this->store_findings( $scanner->scan_content( $context, $this->ctx ) );
						} catch ( \Throwable $e ) {
							$this->state['errors'][ $module ] = $e->getMessage();
							continue;
						}
						$this->resolve_if_needed( $rel, $module, 'content' );
					}
					if ( $large && ! $read ) {
						++$this->state['counts']['large_media'];
					}
				}
				$context->free();
			}
			Files_Repo::update(
				(int) $row->id,
				array(
					'analyzed_sha256'  => (string) $row->sha256,
					'analyzed_ruleset' => Rules::VERSION,
				)
			);
			++$this->state['counts']['analyzed'];
		}
	}

	/**
	 * Phase: once-per-scan checks.
	 */
	private function phase_global(): void {
		foreach ( $this->scanners as $scanner ) {
			$module = $scanner->id();
			if ( in_array( $module, (array) $this->state['global_done'], true ) ) {
				continue;
			}
			if ( ! $this->has_budget() ) {
				return;
			}
			try {
				$this->store_findings( $scanner->scan_global( $this->ctx ) );
				if ( $scanner->resolves_globally() && empty( $this->state['errors'][ $module ] ) ) {
					Findings_Repo::resolve_missing( '', $module, $this->scan_id );
				}
			} catch ( \Throwable $e ) {
				$this->state['errors'][ $module ] = $e->getMessage();
			}
			$this->state['global_done'][] = $module;
		}
		$this->state['phase'] = 'finalize';
	}

	/**
	 * Phase: score, notifications, unlock.
	 *
	 * @param bool $failed The scan stopped because of repeated errors.
	 */
	private function phase_finalize( bool $failed = false ): void {
		$counts     = Findings_Repo::open_counts();
		$score      = Score::calculate( Findings_Repo::score_counts() );
		$incomplete = $this->incomplete_reasons();
		$gaps       = array_filter( $incomplete, static fn( $r ) => empty( $r['info'] ) );
		$status     = $failed ? 'failed' : ( $gaps ? 'incomplete' : 'completed' );
		$new        = Findings_Repo::count_new( $this->scan_id );

		Scans_Repo::update(
			$this->scan_id,
			array(
				'status'           => $status,
				'finished_at'      => current_time( 'mysql', true ),
				'score'            => $score,
				'incomplete'       => $incomplete ? wp_json_encode( $incomplete ) : null,
				'findings_new'     => $new,
				'checksums_status' => (string) ( $this->state['cs']['core_status'] ?? '' ),
			)
		);
		update_option( 'sntw_last_scan_id', $this->scan_id, false );
		$this->state['phase'] = 'done';
		Trust_Repo::flush();

		if ( ! $failed ) {
			Notifier::maybe_notify( $this->scan_id );
			// Known vulnerabilities are mailed once per vulnerability, by their own alert.
			if ( Vuln_Feed::enabled() && Vuln_Feed::generation() > 0 ) {
				\NalO\SentinelWatch\Scanners\Vulns_Scanner::alert_new();
			}
		}
		/**
		 * Fires when a scan has finished.
		 *
		 * @param int    $scan_id Scan id.
		 * @param string $status  completed|incomplete|failed.
		 * @param int    $score   Security Score.
		 */
		do_action( 'sntw_scan_finished', $this->scan_id, $status, $score );
	}

	/**
	 * Files larger than this are not even hashed.
	 */
	private const HASH_LIMIT = 268435456;

	/**
	 * Could this file be run or served as code (PHP, scripts, server settings)? Those files are
	 * never skipped silently.
	 *
	 * @param string $rel Relative path.
	 */
	public static function is_code_path( string $rel ): bool {
		$name = strtolower( basename( $rel ) );
		if ( str_starts_with( $name, '.ht' ) || in_array( $name, array( '.user.ini', 'php.ini' ), true ) ) {
			return true;
		}
		$ext = strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) );
		$non = array( 'jpg', 'jpeg', 'png', 'gif', 'webp', 'avif', 'heic', 'bmp', 'tif', 'tiff', 'ico', 'mp3', 'mp4', 'm4a', 'm4v', 'mov', 'webm', 'ogg', 'ogv', 'wav', 'avi', 'mkv', 'pdf', 'zip', 'gz', 'tgz', 'tar', 'rar', '7z', 'bz2', 'wpress', 'woff', 'woff2', 'ttf', 'otf', 'eot', 'psd', 'ai', 'eps', 'docx', 'xlsx', 'pptx', 'doc', 'xls', 'ppt', 'mo', 'po', 'pot' );
		return ! in_array( $ext, $non, true );
	}

	/**
	 * Reasons why this scan is incomplete.
	 *
	 * @return array<int,array{code:string,count?:int,module?:string}>
	 */
	private function incomplete_reasons(): array {
		$reasons = array();
		$core    = (string) ( $this->state['cs']['core_status'] ?? '' );
		if ( Checksums::OK !== $core ) {
			$reasons[] = array( 'code' => Checksums::DISABLED === $core ? 'checksums_disabled' : 'checksums_unavailable' );
		}
		$failed_plugins = 0;
		foreach ( (array) ( $this->state['cs']['plugins'] ?? array() ) as $info ) {
			if ( Checksums::UNAVAILABLE === ( $info['status'] ?? '' ) ) {
				++$failed_plugins;
			}
		}
		if ( $failed_plugins && Checksums::OK === $core ) {
			$reasons[] = array(
				'code'  => 'plugin_checksums_unavailable',
				'count' => $failed_plugins,
			);
		}
		if ( ! empty( $this->state['counts']['skipped_large'] ) ) {
			$reasons[] = array(
				'code'  => 'files_skipped',
				'count' => (int) $this->state['counts']['skipped_large'],
			);
		}
		if ( ! empty( $this->state['counts']['large_media'] ) ) {
			// Not a gap: the scan is still complete.
			$reasons[] = array(
				'code'  => 'large_media',
				'count' => (int) $this->state['counts']['large_media'],
				'info'  => true,
			);
		}
		if ( ! empty( $this->state['counts']['unreadable'] ) ) {
			$reasons[] = array(
				'code'  => 'unreadable',
				'count' => (int) $this->state['counts']['unreadable'],
			);
		}
		foreach ( (array) ( $this->state['errors'] ?? array() ) as $module => $message ) {
			$reasons[] = array(
				'code'    => 'module_failed',
				'module'  => (string) $module,
				'message' => (string) $message,
			);
		}
		return $reasons;
	}

	/**
	 * Was this scan started by another version of the plugin?
	 *
	 * @param object $scan Scan row.
	 */
	private static function from_other_version( object $scan ): bool {
		$state = json_decode( (string) $scan->state, true );
		return ! is_array( $state ) || ( $state['version'] ?? '' ) !== SNTW_VERSION;
	}

	/**
	 * Stop a running scan that was started by another plugin version: its early phases ran
	 * with other rules. Called when a scan starts and once after every plugin update.
	 */
	public static function cancel_outdated(): bool {
		$running = Scans_Repo::running();
		if ( ! $running || ! self::from_other_version( $running ) ) {
			return false;
		}
		self::cancel_for_update( (int) $running->id );
		Lock::release( Lock::BATCH_LOCK, (int) $running->id );
		Lock::release( Lock::SCAN_LOCK, (int) $running->id );
		return true;
	}

	/**
	 * Once per plugin version (after an update): stop a scan of the old version.
	 */
	public static function after_update(): void {
		if ( get_option( 'sntw_code_version' ) === SNTW_VERSION ) {
			return;
		}
		$previous = get_option( 'sntw_code_version' );
		self::cancel_outdated();
		Quarantine::migrate_finding_statuses();
		// Our own files were just replaced by an update (also when the ZIP was uploaded by hand).
		if ( $previous ) {
			Updates_Tracker::mark( 'plugin:' . dirname( plugin_basename( SNTW_FILE ) ) );
		}
		update_option( 'sntw_code_version', SNTW_VERSION, true );
	}

	/**
	 * Stop a scan that was started by another plugin version.
	 *
	 * @param int $scan_id Scan id.
	 */
	private static function cancel_for_update( int $scan_id ): void {
		Scans_Repo::update(
			$scan_id,
			array(
				'status'      => 'failed',
				'finished_at' => current_time( 'mysql', true ),
				'incomplete'  => wp_json_encode( array( array( 'code' => 'plugin_updated' ) ) ),
			)
		);
	}

	/**
	 * Human texts for incomplete reasons.
	 *
	 * @param array<string,mixed> $reason Reason.
	 */
	public static function reason_text( array $reason ): string {
		switch ( $reason['code'] ?? '' ) {
			case 'checksums_disabled':
				return __( 'Official checksums are switched off in the settings.', 'sentinel-watch' );
			case 'checksums_unavailable':
				return __( 'The WordPress.org checksum service could not be reached; files were only compared with the baseline.', 'sentinel-watch' );
			case 'plugin_checksums_unavailable':
				/* translators: %d: number of plugins. */
				return sprintf( _n( 'Checksums for %d plugin could not be fetched.', 'Checksums for %d plugins could not be fetched.', (int) $reason['count'], 'sentinel-watch' ), (int) $reason['count'] );
			case 'files_skipped':
				/* translators: %d: number of files. */
				return sprintf( _n( '%d file was skipped because it is larger than the size limit.', '%d files were skipped because they are larger than the size limit.', (int) $reason['count'], 'sentinel-watch' ), (int) $reason['count'] );
			case 'large_media':
				/* translators: %d: number of files. */
				return sprintf( _n( '%d large file (image, video or archive) was checked for changes but its content was not read.', '%d large files (images, videos or archives) were checked for changes but their content was not read.', (int) $reason['count'], 'sentinel-watch' ), (int) $reason['count'] );
			case 'unreadable':
				/* translators: %d: number of files or folders. */
				return sprintf( _n( '%d file or folder could not be read.', '%d files or folders could not be read.', (int) $reason['count'], 'sentinel-watch' ), (int) $reason['count'] );
			case 'plugin_updated':
				return __( 'Sentinel Watch was updated while this scan was running, so it was stopped. A new scan uses the new version from the start.', 'sentinel-watch' );
			case 'module_failed':
				/* translators: %s: module name. */
				return sprintf( __( 'The module "%s" failed during this scan.', 'sentinel-watch' ), (string) $reason['module'] );
		}
		return '';
	}
}
