<?php
/**
 * Downloads the known WordPress vulnerabilities from OSV.dev into the local sntw_vulns table.
 *
 * Source: the OSV.dev "WordPress" ecosystem, which Google generates from the official CVE list
 * (cve.org, records published by the CNAs Wordfence, Patchstack and WPScan) and enriches with the
 * plugin or theme slug and the affected version ranges. Only this public data is downloaded:
 * nothing about the site is sent. Comparing with the installed versions happens locally.
 *
 * A full download (one ZIP of ~30 MB) runs at most once a week; in between only the entries that
 * changed are fetched, using the bucket's modified_id.csv. Work is split into steps with a time
 * budget, so it also finishes on hosts with a short PHP time limit.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Vulns_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Vulnerability data feed.
 */
final class Vuln_Feed {

	public const BASE_URL     = 'https://osv-vulnerabilities.storage.googleapis.com/WordPress/';
	public const STATE_OPTION = 'sntw_vuln_state';
	public const JOB_OPTION   = 'sntw_vuln_job';
	public const LOCK         = 'sntw_vuln_lock';

	/**
	 * Full download at least this often.
	 */
	public const FULL_EVERY = WEEK_IN_SECONDS;

	/**
	 * More changed entries than this: a full download is cheaper.
	 */
	public const MAX_INCREMENTAL = 400;

	/**
	 * Data older than this counts as out of date.
	 */
	public const STALE_AFTER = 2 * DAY_IN_SECONDS;

	/**
	 * Is the check switched on?
	 */
	public static function enabled(): bool {
		return (bool) Settings::get( 'vuln_check' );
	}

	/**
	 * Stored state.
	 *
	 * @return array{gen:int,synced_at:int,full_at:int,modified:string,count:int,error:string,attempt_at:int}
	 */
	public static function state(): array {
		$state = get_option( self::STATE_OPTION, array() );
		$state = is_array( $state ) ? $state : array();
		return array(
			'gen'        => (int) ( $state['gen'] ?? 0 ),
			'synced_at'  => (int) ( $state['synced_at'] ?? 0 ),
			'full_at'    => (int) ( $state['full_at'] ?? 0 ),
			'modified'   => (string) ( $state['modified'] ?? '' ),
			'count'      => (int) ( $state['count'] ?? 0 ),
			'error'      => (string) ( $state['error'] ?? '' ),
			'attempt_at' => (int) ( $state['attempt_at'] ?? 0 ),
		);
	}

	/**
	 * Save part of the state.
	 *
	 * @param array<string,mixed> $changes Changes.
	 */
	private static function save_state( array $changes ): void {
		update_option( self::STATE_OPTION, array_merge( self::state(), $changes ), false );
	}

	/**
	 * Active data generation, 0 when nothing was downloaded yet.
	 */
	public static function generation(): int {
		return self::state()['gen'];
	}

	/**
	 * Is the local data older than STALE_AFTER (or missing)?
	 */
	public static function is_stale(): bool {
		$state = self::state();
		return 0 === $state['gen'] || $state['synced_at'] < time() - self::STALE_AFTER;
	}

	/**
	 * Is a download job in progress?
	 */
	public static function job_running(): bool {
		return is_array( get_option( self::JOB_OPTION ) );
	}

	/**
	 * Is an update due (twice a day)?
	 */
	public static function due(): bool {
		$state = self::state();
		return self::job_running() || $state['synced_at'] < time() - 11 * HOUR_IN_SECONDS;
	}

	/**
	 * Start or continue the update within a time budget.
	 *
	 * @param float|null    $budget   Seconds; null = until done (WP-CLI).
	 * @param callable|null $progress Called with a status line (WP-CLI).
	 * @return array{done:bool,ok:bool,message:string}
	 */
	public static function run( ?float $budget = 20.0, ?callable $progress = null ): array {
		if ( ! self::enabled() ) {
			return array(
				'done'    => true,
				'ok'      => false,
				'message' => __( 'The vulnerability check is switched off in the settings.', 'sentinel-watch' ),
			);
		}
		$owner = wp_rand( 1, PHP_INT_MAX );
		if ( ! Lock::acquire( self::LOCK, $owner, 300 ) ) {
			return array(
				'done'    => false,
				'ok'      => true,
				'message' => __( 'An update of the vulnerability data is already running.', 'sentinel-watch' ),
			);
		}
		$deadline = null === $budget ? null : microtime( true ) + $budget;
		if ( null === $budget && function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}
		try {
			$job = get_option( self::JOB_OPTION );
			if ( ! is_array( $job ) ) {
				$job = self::plan();
				if ( null === $job ) {
					return array(
						'done'    => true,
						'ok'      => '' === self::state()['error'],
						'message' => '' === self::state()['error'] ? self::status_text() : self::state()['error'],
					);
				}
				update_option( self::JOB_OPTION, $job, false );
			}
			$result = 'full' === $job['mode'] ? self::step_full( $job, $deadline, $progress ) : self::step_incremental( $job, $deadline, $progress );
			if ( $result['done'] ) {
				delete_option( self::JOB_OPTION );
				if ( $result['ok'] ) {
					\NalO\SentinelWatch\Scanners\Vulns_Scanner::alert_new();
				}
			}
			return $result;
		} catch ( \Throwable $e ) {
			delete_option( self::JOB_OPTION );
			return self::fail( $e->getMessage() );
		} finally {
			Lock::release( self::LOCK, $owner );
		}
	}

	/**
	 * Decide what to download. Returns null when nothing needs doing (state already saved).
	 *
	 * @return array<string,mixed>|null
	 */
	private static function plan(): ?array {
		$state = self::state();
		self::save_state( array( 'attempt_at' => time() ) );
		$full = array(
			'mode'     => 'full',
			'step'     => 'download',
			'gen'      => $state['gen'] + 1,
			'offset'   => 0,
			'file'     => '',
			'modified' => '',
		);
		if ( 0 === $state['gen'] || $state['full_at'] < time() - self::FULL_EVERY || '' === $state['modified'] ) {
			return $full;
		}
		$response = wp_remote_get( self::BASE_URL . 'modified_id.csv', self::request_args( 30 ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			self::fail( self::http_error( $response ) );
			return null;
		}
		$since = substr( $state['modified'], 0, 19 );
		$ids   = array();
		$top   = '';
		foreach ( explode( "\n", (string) wp_remote_retrieve_body( $response ) ) as $line ) {
			$parts = explode( ',', trim( $line ) );
			if ( 2 !== count( $parts ) ) {
				continue;
			}
			$stamp = substr( $parts[0], 0, 19 );
			if ( '' === $top ) {
				$top = $stamp;
			}
			// The file is sorted newest first; equal seconds are fetched again (harmless).
			if ( strcmp( $stamp, $since ) < 0 ) {
				break;
			}
			if ( preg_match( '/^[A-Za-z0-9._-]{3,60}$/', $parts[1] ) ) {
				$ids[] = $parts[1];
			}
		}
		$ids = array_values( array_unique( $ids ) );
		if ( count( $ids ) > self::MAX_INCREMENTAL ) {
			return $full;
		}
		if ( ! $ids ) {
			self::save_state(
				array(
					'synced_at' => time(),
					'error'     => '',
				)
			);
			return null;
		}
		return array(
			'mode'     => 'incremental',
			'step'     => 'fetch',
			'gen'      => $state['gen'],
			'ids'      => $ids,
			'modified' => '' !== $top ? $top : $state['modified'],
		);
	}

	/**
	 * Full download: fetch the ZIP, then read it in parts.
	 *
	 * @param array<string,mixed> $job      Job.
	 * @param float|null          $deadline Deadline.
	 * @param callable|null       $progress Progress callback.
	 * @return array{done:bool,ok:bool,message:string}
	 */
	private static function step_full( array $job, ?float $deadline, ?callable $progress ): array {
		if ( ! class_exists( '\ZipArchive' ) ) {
			return self::fail( __( 'The PHP extension "zip" is missing on this server, so the vulnerability data cannot be read. Ask your host to enable it.', 'sentinel-watch' ) );
		}
		$gen = (int) $job['gen'];
		if ( 'download' === $job['step'] ) {
			// Remove rows of an earlier attempt that stopped halfway.
			Vulns_Repo::keep_only( self::generation() );
			if ( ! function_exists( 'download_url' ) ) {
				require_once ABSPATH . 'wp-admin/includes/file.php';
			}
			if ( $progress ) {
				$progress( __( 'Downloading the vulnerability data (about 30 MB)…', 'sentinel-watch' ) );
			}
			$file = download_url( self::BASE_URL . 'all.zip', 300 );
			if ( is_wp_error( $file ) ) {
				return self::fail( $file->get_error_message() );
			}
			$job['file']   = $file;
			$job['step']   = 'parse';
			$job['offset'] = 0;
			update_option( self::JOB_OPTION, $job, false );
			if ( null !== $deadline && microtime( true ) > $deadline - 5 ) {
				return array(
					'done'    => false,
					'ok'      => true,
					'message' => __( 'Vulnerability data downloaded; reading it continues in the background.', 'sentinel-watch' ),
				);
			}
		}
		$zip = new \ZipArchive();
		if ( ! is_file( (string) $job['file'] ) || true !== $zip->open( (string) $job['file'] ) ) {
			// The temporary file is gone (for example cleaned up by the host): start again next time.
			return self::fail( __( 'The downloaded vulnerability data could not be opened. It is downloaded again at the next update.', 'sentinel-watch' ) );
		}
		$total    = $zip->numFiles;
		$i        = (int) $job['offset'];
		$rows     = array();
		$modified = (string) $job['modified'];
		for ( ; $i < $total; $i++ ) {
			$raw = $zip->getFromIndex( $i );
			if ( is_string( $raw ) ) {
				$entry = json_decode( $raw, true );
				if ( is_array( $entry ) ) {
					foreach ( self::parse_entry( $entry ) as $row ) {
						$rows[] = $row;
					}
					$m = substr( (string) ( $entry['modified'] ?? '' ), 0, 19 );
					if ( strcmp( $m, $modified ) > 0 ) {
						$modified = $m;
					}
				}
			}
			if ( count( $rows ) >= 500 ) {
				Vulns_Repo::insert( $gen, $rows );
				$rows = array();
			}
			if ( 0 === $i % 500 ) {
				if ( $progress ) {
					/* translators: 1: entries read, 2: total entries. */
					$progress( sprintf( __( 'Reading vulnerability data: %1$d of %2$d', 'sentinel-watch' ), $i, $total ) );
				}
				if ( null !== $deadline && microtime( true ) > $deadline ) {
					++$i;
					break;
				}
			}
		}
		Vulns_Repo::insert( $gen, $rows );
		$zip->close();
		$job['offset']   = $i;
		$job['modified'] = $modified;
		if ( $i < $total ) {
			update_option( self::JOB_OPTION, $job, false );
			return array(
				'done'    => false,
				'ok'      => true,
				/* translators: 1: entries read, 2: total entries. */
				'message' => sprintf( __( 'Reading vulnerability data: %1$d of %2$d', 'sentinel-watch' ), $i, $total ),
			);
		}
		wp_delete_file( (string) $job['file'] );
		Vulns_Repo::keep_only( $gen );
		self::save_state(
			array(
				'gen'       => $gen,
				'synced_at' => time(),
				'full_at'   => time(),
				'modified'  => $modified,
				'count'     => Vulns_Repo::count( $gen ),
				'error'     => '',
			)
		);
		return array(
			'done'    => true,
			'ok'      => true,
			'message' => self::status_text(),
		);
	}

	/**
	 * Incremental update: fetch only the entries that changed.
	 *
	 * @param array<string,mixed> $job      Job.
	 * @param float|null          $deadline Deadline.
	 * @param callable|null       $progress Progress callback.
	 * @return array{done:bool,ok:bool,message:string}
	 */
	private static function step_incremental( array $job, ?float $deadline, ?callable $progress ): array {
		$gen = (int) $job['gen'];
		if ( $gen !== self::generation() ) {
			// A full download replaced the data in between.
			return array(
				'done'    => true,
				'ok'      => true,
				'message' => self::status_text(),
			);
		}
		$ids = (array) $job['ids'];
		while ( $ids ) {
			if ( null !== $deadline && microtime( true ) > $deadline ) {
				$job['ids'] = $ids;
				update_option( self::JOB_OPTION, $job, false );
				return array(
					'done'    => false,
					'ok'      => true,
					/* translators: %d: number of entries. */
					'message' => sprintf( __( '%d changed vulnerability entries still to fetch.', 'sentinel-watch' ), count( $ids ) ),
				);
			}
			$id       = (string) array_shift( $ids );
			$response = wp_remote_get( self::BASE_URL . rawurlencode( $id ) . '.json', self::request_args( 15 ) );
			$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
			if ( 404 === $code ) {
				Vulns_Repo::delete_ids( $gen, array( $id ) );
				continue;
			}
			$entry = 200 === $code ? json_decode( (string) wp_remote_retrieve_body( $response ), true ) : null;
			if ( ! is_array( $entry ) ) {
				return self::fail( self::http_error( $response ) );
			}
			Vulns_Repo::delete_ids( $gen, array( $id ) );
			Vulns_Repo::insert( $gen, self::parse_entry( $entry ) );
			if ( $progress ) {
				$progress( $id );
			}
		}
		self::save_state(
			array(
				'synced_at' => time(),
				'modified'  => (string) $job['modified'],
				'count'     => Vulns_Repo::count( $gen ),
				'error'     => '',
			)
		);
		return array(
			'done'    => true,
			'ok'      => true,
			'message' => self::status_text(),
		);
	}

	/**
	 * Rows for one OSV entry: one per affected package and version range. Entries without a
	 * WordPress package name (a few only carry git commit ranges) are skipped.
	 *
	 * @param array<string,mixed> $entry OSV entry.
	 * @return array<int,array<string,mixed>>
	 */
	public static function parse_entry( array $entry ): array {
		$id = (string) ( $entry['id'] ?? '' );
		if ( '' === $id || ! empty( $entry['withdrawn'] ) ) {
			return array();
		}
		$cvss = null;
		foreach ( (array) ( $entry['severity'] ?? array() ) as $sev ) {
			if ( is_array( $sev ) && 'CVSS_V3' === ( $sev['type'] ?? '' ) ) {
				$cvss = Cvss::score( (string) ( $sev['score'] ?? '' ) );
				break;
			}
		}
		$title = trim( (string) ( $entry['summary'] ?? '' ) );
		if ( '' === $title ) {
			$title = wp_html_excerpt( (string) ( $entry['details'] ?? '' ), 200, '…' );
		}
		$rows = array();
		foreach ( (array) ( $entry['affected'] ?? array() ) as $affected ) {
			if ( ! is_array( $affected ) || ! isset( $affected['package']['name'], $affected['package']['ecosystem'] ) ) {
				continue;
			}
			$eco  = (string) $affected['package']['ecosystem'];
			$slug = strtolower( (string) $affected['package']['name'] );
			$type = match ( $eco ) {
				'WordPress:Plugin' => 'plugin',
				'WordPress:Theme' => 'theme',
				'WordPress:Core', 'WordPress' => 'wordpress' === $slug ? 'core' : '',
				default => '',
			};
			if ( '' === $type || '' === $slug ) {
				continue;
			}
			$base = array(
				'vuln_id'   => $id,
				'type'      => $type,
				'slug'      => $slug,
				'cvss'      => $cvss,
				'title'     => $title,
				'published' => substr( (string) ( $entry['published'] ?? '' ), 0, 10 ),
			);
			$found = false;
			foreach ( (array) ( $affected['ranges'] ?? array() ) as $range ) {
				if ( ! is_array( $range ) || 'ECOSYSTEM' !== ( $range['type'] ?? '' ) ) {
					continue;
				}
				$current = null;
				foreach ( (array) ( $range['events'] ?? array() ) as $event ) {
					if ( ! is_array( $event ) ) {
						continue;
					}
					if ( isset( $event['introduced'] ) ) {
						if ( null !== $current ) {
							$rows[] = $current;
						}
						$current = $base + array(
							'introduced'    => (string) $event['introduced'],
							'fixed'         => '',
							'last_affected' => '',
						);
					} elseif ( null !== $current && isset( $event['fixed'] ) ) {
						$current['fixed'] = (string) $event['fixed'];
						$rows[]           = $current;
						$current          = null;
					} elseif ( null !== $current && isset( $event['last_affected'] ) ) {
						$current['last_affected'] = (string) $event['last_affected'];
						$rows[]                   = $current;
						$current                  = null;
					}
				}
				if ( null !== $current ) {
					$rows[] = $current;
				}
				$found = true;
			}
			// Explicit version lists without ranges: one row per version.
			if ( ! $found ) {
				foreach ( (array) ( $affected['versions'] ?? array() ) as $version ) {
					$rows[] = $base + array(
						'introduced'    => (string) $version,
						'fixed'         => '',
						'last_affected' => (string) $version,
					);
				}
			}
		}
		return $rows;
	}

	/**
	 * Save an error and return a failed result. The existing data stays in use.
	 *
	 * @param string $message Message.
	 * @return array{done:bool,ok:bool,message:string}
	 */
	private static function fail( string $message ): array {
		delete_option( self::JOB_OPTION );
		/* translators: %s: error message. */
		$text = sprintf( __( 'The vulnerability data could not be updated: %s', 'sentinel-watch' ), $message );
		self::save_state( array( 'error' => $text ) );
		return array(
			'done'    => true,
			'ok'      => false,
			'message' => $text,
		);
	}

	/**
	 * Readable reason of a failed request.
	 *
	 * @param mixed $response Response or WP_Error.
	 */
	private static function http_error( $response ): string {
		if ( is_wp_error( $response ) ) {
			return $response->get_error_message();
		}
		return 'HTTP ' . (int) wp_remote_retrieve_response_code( $response );
	}

	/**
	 * Request arguments. Only the plugin version is sent as user agent.
	 *
	 * @param int $timeout Timeout.
	 * @return array<string,mixed>
	 */
	private static function request_args( int $timeout ): array {
		return array(
			'timeout'            => $timeout,
			'redirection'        => 2,
			'user-agent'         => 'SentinelWatch/' . SNTW_VERSION,
			'cookies'            => array(),
			'reject_unsafe_urls' => true,
		);
	}

	/**
	 * One line for the dashboard and settings.
	 */
	public static function status_text(): string {
		$state = self::state();
		if ( ! self::enabled() ) {
			return __( 'Switched off.', 'sentinel-watch' );
		}
		if ( 0 === $state['gen'] ) {
			if ( self::job_running() ) {
				return __( 'The first download is in progress.', 'sentinel-watch' );
			}
			return '' !== $state['error'] ? $state['error'] : __( 'Not downloaded yet.', 'sentinel-watch' );
		}
		$text = sprintf(
			/* translators: 1: number of vulnerabilities, 2: date and time. */
			__( '%1$s known vulnerabilities, updated %2$s.', 'sentinel-watch' ),
			number_format_i18n( $state['count'] ),
			wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $state['synced_at'] )
		);
		if ( '' !== $state['error'] && $state['attempt_at'] > $state['synced_at'] ) {
			$text .= ' ' . $state['error'];
		}
		return $text;
	}
}
