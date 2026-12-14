<?php
/**
 * Module A: .htaccess files.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Storage\Files_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * .htaccess scanner.
 */
final class Htaccess_Scanner extends Abstract_Scanner {

	/**
	 * Blocks written by WordPress and well-known cache and security plugins.
	 */
	private const KNOWN_BLOCKS = '/^#\s*BEGIN\s+(WordPress|W3TC|WPSuperCache|WP Super Cache|WP Rocket|WP-Rocket|LSCACHE|LiteSpeed|NON_LSCACHE|Wordfence|Really Simple SSL|rlrssslReallySimpleSSL|iThemes Security|Solid Security|ithemes|All In One WP Security|AIOWPS|WpFastestCache|WP Fastest Cache|Autoptimize|Hummingbird|BulletProof|BPS|SG Optimizer|SiteGround|Imagify|ShortPixel|EWWWIO|WebP Express|Converter for Media|Yoast|Smush|Jetpack|WP Hide|Hide My WP|wpmudev|Breeze|Cloudflare|GzipWpFastestCache|LBCWpFastestCache|WP-Optimize|Comet Cache|Swift Performance|Perfmatters|Nginx Helper)/i';

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'htaccess';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( '.htaccess Scanner', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Redirects to other domains, cloaking, PHP handler changes and code loaded on every request.', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function resolves_globally(): bool {
		return true;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param Scan_Context $scan Scan.
	 */
	public function scan_global( Scan_Context $scan ): array {
		$out = array();
		foreach ( array_unique( $scan->recall( 'htaccess' ) ) as $rel ) {
			$abs     = Paths::absolute( (string) $rel );
			$content = @file_get_contents( $abs ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents,WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false === $content || strlen( $content ) > 1048576 ) {
				continue;
			}
			$row     = Files_Repo::get_by_path( (string) $rel );
			$sha     = $row ? (string) $row->sha256 : hash( 'sha256', $content );
			$dirs    = Paths::dirs();
			$uploads = '' !== $dirs['uploads'] && str_starts_with( (string) $rel, $dirs['uploads'] . '/' );
			foreach ( $this->analyze( $content, $uploads ) as $signal ) {
				$out[] = new Finding( $this->id(), $signal['rule'], $signal['severity'], (string) $rel, $signal['line'], $signal['evidence'], isset( $signal['note'] ) ? array( 'notes' => array( $signal['note'] ) ) : array(), $sha );
			}
		}
		return $out;
	}

	/**
	 * Analyze .htaccess content.
	 *
	 * @param string $content    Content.
	 * @param bool   $in_uploads The file is inside the uploads folder.
	 * @return array<int,array{rule:string,severity:string,line:int,evidence:string,note?:string}>
	 */
	public function analyze( string $content, bool $in_uploads = false ): array {
		$signals     = array();
		$lines       = preg_split( '/\r\n|\r|\n/', $content );
		$known_block = '';
		$ua_cond     = false;
		$files_match = '';

		foreach ( $lines as $index => $raw ) {
			$num  = $index + 1;
			$line = trim( $raw );
			if ( '' === $line ) {
				continue;
			}
			if ( str_starts_with( $line, '#' ) ) {
				if ( preg_match( self::KNOWN_BLOCKS, $line ) ) {
					$known_block = $line;
				} elseif ( preg_match( '/^#\s*END\b/i', $line ) ) {
					$known_block = '';
				}
				continue;
			}
			$lower = strtolower( $line );

			if ( preg_match( '/^<(FilesMatch|Files)\s+(.+)>$/i', $line, $m ) ) {
				$files_match = strtolower( $m[2] );
				continue;
			}
			if ( preg_match( '/^<\/(FilesMatch|Files)>/i', $line ) ) {
				$files_match = '';
				continue;
			}

			// Conditions on browser or referrer.
			if ( preg_match( '/^RewriteCond\s+%\{(HTTP_USER_AGENT|HTTP_REFERER)\}\s+(\S+)/i', $line, $m ) ) {
				$ua_cond = $ua_cond || (bool) preg_match( '/google|bing|yahoo|yandex|baidu|bot|crawl|spider|slurp|msn|mobile|android|iphone|ipad|facebook|twitter/i', $m[2] );
				continue;
			}

			if ( preg_match( '/^RewriteRule\s+(\S+)\s+(\S+)(?:\s+\[([^\]]*)\])?/i', $line, $m ) ) {
				$target = $m[2];
				$flags  = strtolower( $m[3] ?? '' );
				$host   = self::url_host( $target );
				if ( null !== $host && ! Scan_Context::is_own_host( $host ) ) {
					$signals[] = $this->signal( $ua_cond ? 'ht.cloaking' : 'ht.external_redirect', $ua_cond ? Severity::CRITICAL : Severity::HIGH, $num, $raw, $known_block ? 'inside block: ' . $known_block : '' );
				} elseif ( $ua_cond && '' === $known_block && ! preg_match( '/(^|,)\s*(f|g|forbidden|gone)\s*(,|$)/', $flags ) && '-' !== $target ) {
					$signals[] = $this->signal( 'ht.ua_condition', Severity::LOW, $num, $raw );
				}
				$ua_cond = false;
				continue;
			}

			if ( preg_match( '/^(Redirect|RedirectMatch|RedirectPermanent|RedirectTemp)\b(.*)$/i', $line, $m ) ) {
				if ( preg_match( '#(https?://[^\s"\']+)#i', $m[2], $u ) ) {
					$host = self::url_host( $u[1] );
					if ( null !== $host && ! Scan_Context::is_own_host( $host ) ) {
						$signals[] = $this->signal( 'ht.external_redirect', Severity::HIGH, $num, $raw );
					}
				}
				continue;
			}

			if ( preg_match( '/^ErrorDocument\s+\d+\s+["\']?(https?:\/\/\S+)/i', $line, $m ) ) {
				$host = self::url_host( $m[1] );
				if ( null !== $host && ! Scan_Context::is_own_host( $host ) ) {
					$signals[] = $this->signal( 'ht.error_document_external', Severity::HIGH, $num, $raw );
				}
				continue;
			}

			if ( preg_match( '/^(AddHandler|AddType|SetHandler|ForceType|AddHandler|Action)\b(.*)$/i', $line, $m ) ) {
				$args     = strtolower( $m[2] );
				$php      = (bool) preg_match( '/php|fcgid-script|proxy:unix|application\/x-httpd/', $args );
				$non_php  = (bool) preg_match( '/(^|\s)\.?(jpe?g|png|gif|ico|bmp|webp|svg|txt|html?|css|js|pdf|log|zip)(\s|$)/', $args );
				$match_np = '' !== $files_match && (bool) preg_match( '/jpe?g|png|gif|ico|bmp|webp|svg|txt|html?|css|\.js|pdf/', $files_match );
				if ( $php && ( $non_php || ( $match_np && in_array( strtolower( $m[1] ), array( 'sethandler', 'forcetype' ), true ) ) ) ) {
					$signals[] = $this->signal( 'ht.handler_override', Severity::CRITICAL, $num, $raw );
				} elseif ( $php && $in_uploads ) {
					$signals[] = $this->signal( 'ht.php_enabled_uploads', Severity::HIGH, $num, $raw );
				} elseif ( str_contains( $args, 'cgi-script' ) ) {
					$signals[] = $this->signal( 'ht.exec_cgi', Severity::MEDIUM, $num, $raw );
				}
				continue;
			}

			if ( preg_match( '/^php_(admin_)?value\s+(auto_prepend_file|auto_append_file)\s+["\']?([^"\'\s]+)/i', $line, $m ) ) {
				$value = strtolower( $m[3] );
				if ( 'none' === $value || '' === $value ) {
					continue;
				}
				if ( str_contains( $value, 'wordfence-waf.php' ) ) {
					$signals[] = $this->signal( 'ht.prepend', Severity::INFO, $num, $raw, 'Wordfence firewall' );
				} else {
					$signals[] = $this->signal( 'ht.prepend', Severity::CRITICAL, $num, $raw );
				}
				continue;
			}

			if ( preg_match( '/^Options\s+.*\+ExecCGI/i', $line ) ) {
				$signals[] = $this->signal( 'ht.exec_cgi', Severity::MEDIUM, $num, $raw );
				continue;
			}

			if ( preg_match( '#[A-Za-z0-9+/]{120,}={0,2}#', $line ) && ! str_contains( $lower, 'header' ) ) {
				$signals[] = $this->signal( 'ht.encoded', Severity::MEDIUM, $num, $raw );
			}
		}
		return $signals;
	}

	/**
	 * Host of an absolute URL, or null.
	 *
	 * @param string $target Target.
	 */
	public static function url_host( string $target ): ?string {
		$target = trim( $target, '"\'' );
		if ( ! preg_match( '#^(https?:)?//([^/:?\#\s]+)#i', $target, $m ) ) {
			return null;
		}
		$host = strtolower( $m[2] );
		// The site's own name from the request (http → https, adding or removing www): not another domain.
		// The host part may run straight into the path variables: https://%{HTTP_HOST}%{REQUEST_URI}.
		if ( preg_match( '/^(www\.)?(%\{(http_host|server_name)\}|%[0-9])(%\{[a-z_]+\}|%[0-9]|\$[0-9])*$/', $host ) ) {
			return null;
		}
		return $host;
	}

	/**
	 * Build a signal.
	 *
	 * @param string $rule     Rule.
	 * @param string $severity Severity.
	 * @param int    $line     Line.
	 * @param string $evidence Evidence.
	 * @param string $note     Note.
	 * @return array<string,mixed>
	 */
	private function signal( string $rule, string $severity, int $line, string $evidence, string $note = '' ): array {
		$out = array(
			'rule'     => $rule,
			'severity' => $severity,
			'line'     => $line,
			'evidence' => trim( substr( $evidence, 0, 500 ) ),
		);
		if ( '' !== $note ) {
			$out['note'] = $note;
		}
		return $out;
	}
}
