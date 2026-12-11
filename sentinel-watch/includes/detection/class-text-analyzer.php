<?php
/**
 * Malware indicators in any text file: known markers, PHP hidden in non-PHP files,
 * packed code and injected JavaScript.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Detection;

use NalO\SentinelWatch\Core\Severity;

defined( 'ABSPATH' ) || exit;

/**
 * Text analyzer.
 */
final class Text_Analyzer {

	/**
	 * Image and data extensions that must never contain PHP.
	 */
	public const NON_PHP = array( 'jpg', 'jpeg', 'png', 'gif', 'ico', 'bmp', 'webp', 'tif', 'tiff', 'avif', 'heic', 'mp3', 'mp4', 'pdf', 'woff', 'woff2', 'ttf', 'eot', 'css', 'txt', 'log' );

	/**
	 * Markers of known web shells and spam tools. Stored in pieces so that this plugin's own
	 * source does not contain the literal markers (other scanners would flag it).
	 *
	 * @return string[] Lowercase markers.
	 */
	public static function markers(): array {
		$parts = array(
			array( 'files', 'man' ),
			array( 'b37', '4k' ),
			array( 'r57', 'shell' ),
			array( 'c99', 'shell' ),
			array( 'indo', 'xploit' ),
			array( 'anonymous', 'fox' ),
			array( 'leaf ', 'phpmailer' ),
		);
		return array_map( static fn( $p ) => implode( '', $p ), $parts );
	}

	/**
	 * Code markers checked against content with whitespace removed (lowercase).
	 *
	 * @return string[]
	 */
	public static function code_markers(): array {
		// phpcs:disable Generic.Strings.UnnecessaryStringConcat.Found -- split on purpose so this file does not match its own markers.
		$e = 'ev' . 'al(';
		$b = 'base' . '64_decode(';
		$g = 'gzin' . 'flate(';
		$r = 'str_' . 'rot13(';
		return array(
			$e . $g . $b,
			$e . $b . '$_',
			$e . $r,
			$e . 'gzunc' . 'ompress(' . $b,
			'@' . $e . '$_post',
			'@' . $e . '$_request',
			'@' . $e . '$_get',
			'ass' . 'ert($_post',
			'ass' . 'ert($_request',
		);
		// phpcs:enable
	}

	/**
	 * Analyze a file's content.
	 *
	 * @param string $content Content.
	 * @param string $ext     Lowercase extension.
	 * @param bool   $is_php  Extension is executable PHP.
	 * @param string $source  Origin source key (uploads, plugin, ...).
	 * @return array<int,array{rule:string,severity:string,line:int,evidence:string,note?:string}>
	 */
	public function analyze( string $content, string $ext, bool $is_php, string $source ): array {
		$signals = array();
		if ( '' === $content ) {
			return $signals;
		}
		$lower = strtolower( $content );

		// Known markers (text).
		if ( $is_php || in_array( $ext, array( 'js', 'html', 'htm', 'txt', 'ico', 'jpg', 'png', 'gif' ), true ) ) {
			foreach ( self::markers() as $marker ) {
				if ( preg_match( '/(?<![a-z0-9])' . preg_quote( $marker, '/' ) . '(?![a-z0-9])/', $lower, $m, PREG_OFFSET_CAPTURE ) ) {
					$signals[] = $this->at( $content, (int) $m[0][1], 'mal.signature', Severity::CRITICAL, 'marker' );
					break;
				}
			}
		}
		// Known code markers.
		if ( $is_php || in_array( $ext, self::NON_PHP, true ) ) {
			// In PHP files only real code counts: documentation that mentions a pattern is not a hit.
			$code    = $is_php ? strtolower( self::blank_php_comments( $content ) ) : $lower;
			$compact = preg_replace( '/\s+/', '', $code );
			foreach ( self::code_markers() as $marker ) {
				if ( str_contains( (string) $compact, $marker ) ) {
					$pos       = $this->locate_compact( $code, $marker );
					$signals[] = $this->at( $content, $pos, 'mal.signature', Severity::CRITICAL, 'code marker' );
					break;
				}
			}
		}

		// PHP in a non-PHP file.
		if ( ! $is_php && in_array( $ext, self::NON_PHP, true ) ) {
			$check = ! in_array( $ext, array( 'txt', 'log', 'css' ), true ) || 'uploads' === $source;
			// Binary data can contain "<?=" by chance; only the full "<?php" tag counts there.
			$tag = in_array( $ext, array( 'txt', 'log', 'css' ), true ) ? '/<\?php|<\?=\s*[\$\w@]|<script\s+language\s*=\s*["\']?php/i' : '/<\?php[\s(]|<script\s+language\s*=\s*["\']?php/i';
			if ( $check && preg_match( $tag, $content, $m, PREG_OFFSET_CAPTURE ) ) {
				$severity  = 'uploads' === $source ? Severity::HIGH : Severity::MEDIUM;
				$signals[] = $this->at( $content, (int) $m[0][1], 'mal.php_in_nonphp', $severity );
			}
		}

		// Packed or encrypted PHP.
		if ( $is_php && strlen( $content ) > 4096 ) {
			$entropy = self::entropy( (string) preg_replace( '/\s+/', '', $content ) );
			if ( $entropy > 5.9 ) {
				$signals[] = array(
					'rule'     => 'mal.high_entropy',
					'severity' => Severity::MEDIUM,
					'line'     => 1,
					'evidence' => substr( trim( strtok( $content, "\n" ) ), 0, 200 ),
					'note'     => sprintf( 'entropy %.2f', $entropy ),
				);
			}
		}

		// Injected JavaScript.
		if ( $is_php || in_array( $ext, array( 'js', 'html', 'htm' ), true ) ) {
			$patterns = array(
				'/\beval\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\s*\(/i',
				'/document\.write\s*\(\s*unescape\s*\(\s*["\']%3C/i',
				'/String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){60,}/',
				'/\beval\s*\(\s*function\s*\(\s*p\s*,\s*a\s*,\s*c\s*,\s*k\s*,\s*e\s*,\s*[rd]\s*\)/',
			);
			foreach ( $patterns as $pattern ) {
				if ( preg_match( $pattern, $content, $m, PREG_OFFSET_CAPTURE ) ) {
					$severity  = str_contains( $pattern, 'p\s*,\s*a' ) ? Severity::LOW : Severity::HIGH;
					$signals[] = $this->at( $content, (int) $m[0][1], 'mal.js_injection', $severity );
					break;
				}
			}
			if ( preg_match_all( '/<iframe\b[^>]*>/i', $content, $frames, PREG_OFFSET_CAPTURE ) ) {
				foreach ( $frames[0] as $frame ) {
					$tag = $frame[0];
					if ( ! preg_match( '/src\s*=\s*["\']?(https?:)?\/\/([^\/"\'\s>]+)/i', $tag, $src ) ) {
						continue;
					}
					$host = strtolower( $src[2] );
					if ( preg_match( '/(^|\.)(googletagmanager\.com|google\.com|youtube\.com|youtube-nocookie\.com|vimeo\.com|facebook\.com|doubleclick\.net)$/', $host ) ) {
						continue;
					}
					if ( preg_match( '/\b(width|height)\s*=\s*["\']?[01]["\'\s>]|display\s*:\s*none|visibility\s*:\s*hidden/i', $tag ) ) {
						$signals[] = $this->at( $content, (int) $frame[1], 'mal.hidden_iframe', Severity::MEDIUM );
						break;
					}
				}
			}
		}
		return $signals;
	}

	/**
	 * Replace PHP comments with spaces (newlines kept), so offsets and line numbers stay valid.
	 *
	 * @param string $content PHP source.
	 */
	public static function blank_php_comments( string $content ): string {
		if ( ! str_contains( $content, '/*' ) && ! str_contains( $content, '//' ) && ! str_contains( $content, '#' ) ) {
			return $content;
		}
		$out = '';
		foreach ( token_get_all( $content ) as $token ) {
			if ( is_array( $token ) ) {
				$out .= ( T_COMMENT === $token[0] || T_DOC_COMMENT === $token[0] ) ? preg_replace( '/[^\n]/', ' ', $token[1] ) : $token[1];
			} else {
				$out .= $token;
			}
		}
		return $out;
	}

	/**
	 * Shannon entropy in bits per character.
	 *
	 * @param string $data Data.
	 */
	public static function entropy( string $data ): float {
		$len = strlen( $data );
		if ( 0 === $len ) {
			return 0.0;
		}
		$entropy = 0.0;
		foreach ( count_chars( $data, 1 ) as $count ) {
			$p        = $count / $len;
			$entropy -= $p * log( $p, 2 );
		}
		return $entropy;
	}

	/**
	 * Signal at a byte offset.
	 *
	 * @param string $content  Content.
	 * @param int    $offset   Offset.
	 * @param string $rule     Rule.
	 * @param string $severity Severity.
	 * @param string $note     Note.
	 * @return array<string,mixed>
	 */
	private function at( string $content, int $offset, string $rule, string $severity, string $note = '' ): array {
		$offset     = max( 0, min( $offset, strlen( $content ) ) );
		$line       = substr_count( $content, "\n", 0, $offset ) + 1;
		$line_start = strrpos( substr( $content, 0, $offset ), "\n" );
		$line_start = false === $line_start ? 0 : $line_start + 1;
		$line_end   = strpos( $content, "\n", $offset );
		$text       = substr( $content, $line_start, ( false === $line_end ? strlen( $content ) : $line_end ) - $line_start );
		$text       = trim( $text );
		if ( strlen( $text ) > 300 ) {
			$rel  = $offset - $line_start;
			$text = '… ' . substr( $text, max( 0, $rel - 100 ), 280 ) . ' …';
		}
		// Binary files: keep evidence printable.
		$text   = (string) preg_replace( '/[^\x09\x20-\x7E\x80-\xFF]/', '.', $text );
		$signal = array(
			'rule'     => $rule,
			'severity' => $severity,
			'line'     => $line,
			'evidence' => function_exists( 'mb_convert_encoding' ) ? (string) mb_convert_encoding( $text, 'UTF-8', 'UTF-8' ) : $text,
		);
		if ( '' !== $note ) {
			$signal['note'] = $note;
		}
		return $signal;
	}

	/**
	 * Approximate offset of a whitespace-free marker in the original text.
	 *
	 * @param string $lower  Lowercase content.
	 * @param string $marker Marker without whitespace.
	 */
	private function locate_compact( string $lower, string $marker ): int {
		$first = substr( $marker, 0, 5 );
		$pos   = strpos( $lower, $first );
		return false === $pos ? 0 : $pos;
	}
}
