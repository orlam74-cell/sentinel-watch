<?php
/**
 * CSV export of findings with the active filters. Secrets are masked and cells are
 * protected against spreadsheet formula injection.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Redactor;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Rules;
use NalO\SentinelWatch\Scanners\Registry;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Export.
 */
final class Export {

	/**
	 * Header row.
	 *
	 * @return string[]
	 */
	public static function header(): array {
		return array(
			__( 'ID', 'sentinel-watch' ),
			__( 'Risk', 'sentinel-watch' ),
			__( 'Kind', 'sentinel-watch' ),
			__( 'Module', 'sentinel-watch' ),
			__( 'Rule', 'sentinel-watch' ),
			__( 'Finding', 'sentinel-watch' ),
			__( 'File or endpoint', 'sentinel-watch' ),
			__( 'Line', 'sentinel-watch' ),
			__( 'Found code', 'sentinel-watch' ),
			__( 'Status', 'sentinel-watch' ),
			__( 'Review reason', 'sentinel-watch' ),
			__( 'First seen (UTC)', 'sentinel-watch' ),
			__( 'Last updated (UTC)', 'sentinel-watch' ),
			__( 'Recommended action', 'sentinel-watch' ),
		);
	}

	/**
	 * Rows for a filter set, generated page by page.
	 *
	 * @param array<string,mixed> $filters Filters (same as Findings_Repo::query).
	 * @return \Generator<int,array<int,string>>
	 */
	public static function rows( array $filters ): \Generator {
		$labels   = Registry::labels();
		$statuses = Ui::status_labels();
		$offset   = 0;
		$page     = 500;
		do {
			$result = Findings_Repo::query(
				array_merge(
					$filters,
					array(
						'limit'  => $page,
						'offset' => $offset,
					)
				)
			);
			foreach ( $result['rows'] as $row ) {
				$rule   = Rules::get( (string) $row->rule_id );
				$status = ( Findings_Repo::STATUS_OPEN === $row->status && null !== $row->resolved_scan_id ) ? Findings_Repo::STATUS_RESOLVED : (string) $row->status;
				yield array_map(
					array( self::class, 'cell' ),
					array(
						(string) $row->id,
						Severity::label( (string) $row->severity ),
						Severity::kind_label( (string) $row->kind ),
						$labels[ $row->module ] ?? (string) $row->module,
						(string) $row->rule_id,
						$rule['title'],
						(string) $row->path,
						$row->line ? (string) $row->line : '',
						Redactor::redact( (string) $row->evidence ),
						$statuses[ $status ] ?? $status,
						Redactor::redact( (string) $row->status_reason ),
						(string) $row->created_at,
						(string) $row->updated_at,
						$rule['fix'],
					)
				);
			}
			$offset += $page;
			$fetched = count( $result['rows'] );
		} while ( $fetched === $page );
	}

	/**
	 * Make a value safe for spreadsheets.
	 *
	 * @param string $value Value.
	 */
	public static function cell( string $value ): string {
		$value = str_replace( "\0", '', $value );
		if ( '' !== $value && in_array( $value[0], array( '=', '+', '-', '@', "\t", "\r", '|', '%' ), true ) ) {
			$value = "'" . $value;
		}
		return $value;
	}

	/**
	 * Write CSV to a stream.
	 *
	 * @param resource            $handle  Stream.
	 * @param array<string,mixed> $filters Filters.
	 */
	public static function write( $handle, array $filters ): int {
		fwrite( $handle, "\xEF\xBB\xBF" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fwrite -- UTF-8 BOM for spreadsheet apps.
		fputcsv( $handle, self::header(), ',', '"', '\\' );
		$count = 0;
		foreach ( self::rows( $filters ) as $row ) {
			fputcsv( $handle, $row, ',', '"', '\\' );
			++$count;
		}
		return $count;
	}

	/**
	 * Send the CSV download (admin-post handler; caller checked capability and nonce).
	 *
	 * @param array<string,mixed> $filters Filters.
	 */
	public static function download( array $filters ): void {
		$filename = SNTW_SLUG . '-findings-' . gmdate( 'Ymd-His' ) . '.csv';
		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename="' . $filename . '"' );
		header( 'X-Content-Type-Options: nosniff' );
		$out = fopen( 'php://output', 'w' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen -- streaming to the response.
		if ( $out ) {
			self::write( $out, $filters );
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		}
	}
}
