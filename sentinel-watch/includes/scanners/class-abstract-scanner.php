<?php
/**
 * Base class with empty defaults.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\File_Context;
use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Scan_Context;

defined( 'ABSPATH' ) || exit;

/**
 * Abstract scanner.
 */
abstract class Abstract_Scanner implements Scanner_Interface {

	/**
	 * {@inheritDoc}
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function check_file( File_Context $file, Scan_Context $scan ): array {
		return array();
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param File_Context $file File.
	 */
	public function wants_content( File_Context $file ): bool {
		return false;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_content( File_Context $file, Scan_Context $scan ): array {
		return array();
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_global( Scan_Context $scan ): array {
		return array();
	}

	/**
	 * {@inheritDoc}
	 */
	public function resolves_globally(): bool {
		return false;
	}

	/**
	 * Build a finding for a file.
	 *
	 * @param File_Context        $file     File.
	 * @param string              $rule     Rule id.
	 * @param string              $severity Severity.
	 * @param int                 $line     Line.
	 * @param string              $evidence Evidence.
	 * @param array<string,mixed> $context  Context.
	 */
	protected function file_finding( File_Context $file, string $rule, string $severity, int $line = 0, string $evidence = '', array $context = array() ): Finding {
		return new Finding( $this->id(), $rule, $severity, $file->rel, $line, $evidence, $context, $file->sha256 );
	}

	/**
	 * Turn analyzer signals into findings: one finding per rule per file, with occurrence count.
	 *
	 * @param File_Context                   $file    File.
	 * @param array<int,array<string,mixed>> $signals Signals with rule, severity, line, evidence.
	 * @return Finding[]
	 */
	protected function signals_to_findings( File_Context $file, array $signals ): array {
		$grouped = array();
		foreach ( $signals as $signal ) {
			$rule = (string) $signal['rule'];
			if ( ! isset( $grouped[ $rule ] ) ) {
				$grouped[ $rule ] = array(
					'severity' => (string) $signal['severity'],
					'line'     => (int) $signal['line'],
					'evidence' => (string) $signal['evidence'],
					'lines'    => array(),
					'count'    => 0,
					'notes'    => array(),
				);
			}
			$g = &$grouped[ $rule ];
			++$g['count'];
			if ( count( $g['lines'] ) < 20 ) {
				$g['lines'][] = (int) $signal['line'];
			}
			if ( \NalO\SentinelWatch\Core\Severity::rank( (string) $signal['severity'] ) > \NalO\SentinelWatch\Core\Severity::rank( $g['severity'] ) ) {
				$g['severity'] = (string) $signal['severity'];
				$g['line']     = (int) $signal['line'];
				$g['evidence'] = (string) $signal['evidence'];
			}
			if ( ! empty( $signal['note'] ) && count( $g['notes'] ) < 5 ) {
				$g['notes'][] = (string) $signal['note'];
			}
			unset( $g );
		}
		$out = array();
		foreach ( $grouped as $rule => $g ) {
			$context = array(
				'count' => $g['count'],
				'lines' => array_values( array_unique( $g['lines'] ) ),
			);
			if ( $g['notes'] ) {
				$context['notes'] = array_values( array_unique( $g['notes'] ) );
			}
			$out[] = $this->file_finding( $file, $rule, $g['severity'], $g['line'], $g['evidence'], $context );
		}
		return $out;
	}
}
