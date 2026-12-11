<?php
/**
 * Module C: PHP code analysis with context and combinations.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\File_Context;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Detection\Php_Analyzer;

defined( 'ABSPATH' ) || exit;

/**
 * PHP code scanner.
 */
final class Php_Scanner extends Abstract_Scanner {

	/**
	 * Analyzer.
	 *
	 * @var Php_Analyzer
	 */
	private Php_Analyzer $analyzer;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->analyzer = new Php_Analyzer();
	}

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'php';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'PHP Code Scanner', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Looks at how risky functions are used: hidden code, commands and visitor input that ends up being executed.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param File_Context $file File.
	 */
	public function wants_content( File_Context $file ): bool {
		return $file->is_php() && ! in_array( $file->source(), array( 'config', 'nested-config' ), true ) && $file->size > 0;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_content( File_Context $file, Scan_Context $scan ): array {
		$signals = $this->analyzer->analyze( $file->content(), $file->rel );
		if ( 'uploads' === $file->source() ) {
			// Code in uploads is suspicious by location; raise low-level signals one step.
			foreach ( $signals as &$signal ) {
				if ( Severity::rank( $signal['severity'] ) <= Severity::rank( Severity::MEDIUM ) ) {
					$signal['severity'] = Severity::from_rank( Severity::rank( $signal['severity'] ) + 1 );
				}
			}
			unset( $signal );
		}
		return $this->signals_to_findings( $file, $signals );
	}
}
