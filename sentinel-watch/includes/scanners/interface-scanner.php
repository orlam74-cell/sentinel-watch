<?php
/**
 * Contract every scan module implements. Register extra modules with the sntw_scanners filter.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\File_Context;
use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Scan_Context;

defined( 'ABSPATH' ) || exit;

/**
 * Scanner interface.
 */
interface Scanner_Interface {

	/**
	 * Unique module id (lowercase, used in the database).
	 */
	public function id(): string;

	/**
	 * Human name.
	 */
	public function label(): string;

	/**
	 * One-line description for the dashboard card.
	 */
	public function description(): string;

	/**
	 * Cheap checks that run for every file in every scan (path, hash, checksum status).
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 * @return Finding[]
	 */
	public function check_file( File_Context $file, Scan_Context $scan ): array;

	/**
	 * Does this module want to read the content of this file?
	 *
	 * @param File_Context $file File.
	 */
	public function wants_content( File_Context $file ): bool;

	/**
	 * Content analysis. Runs only for new or changed files (or after a ruleset update).
	 *
	 * @param File_Context $file File.
	 * @param Scan_Context $scan Scan.
	 * @return Finding[]
	 */
	public function scan_content( File_Context $file, Scan_Context $scan ): array;

	/**
	 * Checks that run once per scan, after all files were seen.
	 *
	 * @param Scan_Context $scan Scan.
	 * @return Finding[]
	 */
	public function scan_global( Scan_Context $scan ): array;

	/**
	 * Are all findings of this module re-reported in every complete scan? If so, findings not
	 * reported again are marked resolved at the end of the scan.
	 */
	public function resolves_globally(): bool;
}
