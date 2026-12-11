<?php
/**
 * A detection result produced by a scanner, before it is stored.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

defined( 'ABSPATH' ) || exit;

/**
 * Finding value object.
 */
final class Finding {

	/**
	 * Constructor.
	 *
	 * @param string              $module      Scanner id.
	 * @param string              $rule_id     Rule id from the catalog.
	 * @param string              $severity    Severity.
	 * @param string              $path        Path relative to the WordPress root, or an endpoint.
	 * @param int                 $line        Line number, 0 when not applicable.
	 * @param string              $evidence    Code or text that triggered the rule (redacted later).
	 * @param array<string,mixed> $context     Extra data for the explanation.
	 * @param string              $file_sha256 Hash of the file at detection time.
	 * @param string              $kind        Finding kind; empty to use the rule default.
	 */
	public function __construct(
		public string $module,
		public string $rule_id,
		public string $severity,
		public string $path,
		public int $line = 0,
		public string $evidence = '',
		public array $context = array(),
		public string $file_sha256 = '',
		public string $kind = ''
	) {
	}

	/**
	 * Stable identity: the same issue in the same file content keeps the same fingerprint.
	 * Line numbers are left out so an unrelated edit higher up does not duplicate findings;
	 * the file hash is included so trust never carries over to changed content.
	 */
	public function fingerprint(): string {
		$evidence = preg_replace( '/\s+/', ' ', trim( $this->evidence ) );
		$key      = isset( $this->context['key'] ) ? (string) $this->context['key'] : '';
		return hash( 'sha256', implode( '|', array( $this->module, $this->rule_id, $this->path, $evidence, $key, $this->file_sha256 ) ) );
	}
}
