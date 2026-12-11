<?php
/**
 * Small presentation helpers shared by the admin views. Every helper returns escaped HTML.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Admin;

use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Storage\Findings_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * UI helpers.
 */
final class Ui {

	/**
	 * Inline SVG icons (24x24, stroke based, drawn for this plugin).
	 *
	 * @var array<string,string>
	 */
	private const ICONS = array(
		'shield'   => '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/>',
		'check'    => '<path d="M12 3l8 3v6c0 4.5-3.4 8.3-8 9-4.6-.7-8-4.5-8-9V6z"/><path d="M8.5 12.5l2.5 2.5 4.5-5"/>',
		'alert'    => '<path d="M12 3L2 20h20z"/><path d="M12 10v4"/><path d="M12 17h.01"/>',
		'critical' => '<circle cx="12" cy="12" r="9"/><path d="M9 9l6 6M15 9l-6 6"/>',
		'info'     => '<circle cx="12" cy="12" r="9"/><path d="M12 11v5"/><path d="M12 8h.01"/>',
		'ok'       => '<circle cx="12" cy="12" r="9"/><path d="M8 12.5l2.5 2.5L16 9.5"/>',
		'file'     => '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/>',
		'code'     => '<path d="M8 8l-4 4 4 4M16 8l4 4-4 4M13.5 6l-3 12"/>',
		'lock'     => '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 018 0v3"/>',
		'unlock'   => '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 017.5-2"/>',
		'clock'    => '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
		'globe'    => '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/>',
		'gear'     => '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M4.9 4.9l2.1 2.1M17 17l2.1 2.1M4.9 19.1L7 17M17 7l2.1-2.1"/>',
		'refresh'  => '<path d="M20 12a8 8 0 11-2.3-5.7"/><path d="M20 4v5h-5"/>',
		'download' => '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
		'folder'   => '<path d="M3 6h6l2 2h10v11H3z"/>',
		'bug'      => '<rect x="7" y="7" width="10" height="13" rx="5"/><path d="M12 11v9M3 13h4M17 13h4M4 7l3 2M20 7l-3 2M4 19l3-2M20 19l-3-2M9 7a3 3 0 016 0"/>',
		'history'  => '<path d="M4 12a8 8 0 102.3-5.7"/><path d="M4 4v5h5"/><path d="M12 8v4l3 2"/>',
		'server'   => '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M8 7.5h.01M8 16.5h.01"/>',
		'list'     => '<path d="M9 6h11M9 12h11M9 18h11M4 6h.01M4 12h.01M4 18h.01"/>',
		'eye'      => '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
		'arrow'    => '<path d="M5 12h14M13 6l6 6-6 6"/>',
	);

	/**
	 * Icon markup (decorative, hidden from screen readers).
	 *
	 * @param string $name        Icon name.
	 * @param string $extra_class Extra class.
	 */
	public static function icon( string $name, string $extra_class = '' ): string {
		$paths = self::ICONS[ $name ] ?? self::ICONS['info'];
		return '<svg class="sntw-icon ' . esc_attr( $extra_class ) . '" viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true" focusable="false">' . $paths . '</svg>';
	}

	/**
	 * Icon name for a severity.
	 *
	 * @param string $severity Severity.
	 */
	public static function severity_icon( string $severity ): string {
		return array(
			Severity::CRITICAL => 'critical',
			Severity::HIGH     => 'alert',
			Severity::MEDIUM   => 'alert',
			Severity::LOW      => 'info',
			Severity::INFO     => 'info',
		)[ $severity ] ?? 'info';
	}

	/**
	 * Severity badge: icon plus text, never colour alone.
	 *
	 * @param string $severity Severity.
	 */
	public static function severity_badge( string $severity ): string {
		return '<span class="sntw-badge sntw-sev-' . esc_attr( $severity ) . '">' . self::icon( self::severity_icon( $severity ) ) . '<span>' . esc_html( Severity::label( $severity ) ) . '</span></span>';
	}

	/**
	 * Status labels.
	 *
	 * @return array<string,string>
	 */
	public static function status_labels(): array {
		return array(
			Findings_Repo::STATUS_OPEN        => __( 'Needs review', 'sentinel-watch' ),
			Findings_Repo::STATUS_TRUSTED     => __( 'Trusted', 'sentinel-watch' ),
			Findings_Repo::STATUS_IGNORED     => __( 'Ignored', 'sentinel-watch' ),
			Findings_Repo::STATUS_RESOLVED    => __( 'Resolved', 'sentinel-watch' ),
			Findings_Repo::STATUS_QUARANTINED => __( 'In quarantine', 'sentinel-watch' ),
		);
	}

	/**
	 * Status badge.
	 *
	 * @param object $row Finding row.
	 */
	public static function status_badge( object $row ): string {
		$status = (string) $row->status;
		if ( Findings_Repo::STATUS_OPEN === $status && null !== $row->resolved_scan_id ) {
			$status = Findings_Repo::STATUS_RESOLVED;
		}
		$icons = array(
			Findings_Repo::STATUS_OPEN        => 'eye',
			Findings_Repo::STATUS_TRUSTED     => 'ok',
			Findings_Repo::STATUS_IGNORED     => 'info',
			Findings_Repo::STATUS_RESOLVED    => 'ok',
			Findings_Repo::STATUS_QUARANTINED => 'lock',
		);
		$label = self::status_labels()[ $status ] ?? $status;
		return '<span class="sntw-status sntw-status-' . esc_attr( $status ) . '">' . self::icon( $icons[ $status ] ?? 'info' ) . '<span>' . esc_html( $label ) . '</span></span>';
	}

	/**
	 * Format a UTC MySQL datetime in the site time zone.
	 *
	 * @param string|null $utc UTC datetime.
	 */
	public static function date( ?string $utc ): string {
		if ( null === $utc || '' === $utc || '0000-00-00 00:00:00' === $utc ) {
			return '—';
		}
		$ts = strtotime( $utc . ' UTC' );
		if ( ! $ts ) {
			return '—';
		}
		return wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $ts );
	}

	/**
	 * Relative time ("3 hours ago").
	 *
	 * @param string|null $utc UTC datetime.
	 */
	public static function ago( ?string $utc ): string {
		if ( null === $utc || '' === $utc ) {
			return '—';
		}
		$ts = strtotime( $utc . ' UTC' );
		/* translators: %s: human readable time difference. */
		return $ts ? sprintf( __( '%s ago', 'sentinel-watch' ), human_time_diff( $ts, time() ) ) : '—';
	}

	/**
	 * Duration in ms as text.
	 *
	 * @param int $ms Milliseconds.
	 */
	public static function duration( int $ms ): string {
		if ( $ms < 1000 ) {
			/* translators: %d: milliseconds. */
			return sprintf( __( '%d ms', 'sentinel-watch' ), $ms );
		}
		$s = (int) round( $ms / 1000 );
		if ( $s < 60 ) {
			/* translators: %d: seconds. */
			return sprintf( __( '%d s', 'sentinel-watch' ), $s );
		}
		/* translators: 1: minutes, 2: seconds. */
		return sprintf( __( '%1$d min %2$d s', 'sentinel-watch' ), intdiv( $s, 60 ), $s % 60 );
	}

	/**
	 * Score ring (SVG) with the number as real text.
	 *
	 * @param int|null $score Score or null.
	 * @param string   $band  good|warning|critical|none.
	 */
	public static function score_ring( ?int $score, string $band ): string {
		$r      = 52;
		$circ   = 2 * M_PI * $r;
		$filled = null === $score ? 0 : $circ * max( 0, min( 100, $score ) ) / 100;
		$html   = '<div class="sntw-ring sntw-band-' . esc_attr( $band ) . '">';
		$html  .= '<svg viewBox="0 0 120 120" width="148" height="148" aria-hidden="true" focusable="false">';
		$html  .= '<circle class="sntw-ring-bg" cx="60" cy="60" r="' . $r . '" fill="none" stroke-width="10"/>';
		$html  .= '<circle class="sntw-ring-fg" cx="60" cy="60" r="' . $r . '" fill="none" stroke-width="10" stroke-linecap="round" stroke-dasharray="' . esc_attr( round( $filled, 2 ) . ' ' . round( $circ, 2 ) ) . '" transform="rotate(-90 60 60)"/>';
		$html  .= '</svg>';
		$html  .= '<div class="sntw-ring-value"><span class="sntw-ring-number">' . esc_html( null === $score ? '–' : (string) $score ) . '</span><span class="sntw-ring-max">/ 100</span></div>';
		$html  .= '</div>';
		return $html;
	}

	/**
	 * Band label.
	 *
	 * @param string $band Band.
	 */
	public static function band_label( string $band ): string {
		return array(
			'good'     => __( 'Good', 'sentinel-watch' ),
			'warning'  => __( 'Needs attention', 'sentinel-watch' ),
			'critical' => __( 'High risk', 'sentinel-watch' ),
			'none'     => __( 'No scan yet', 'sentinel-watch' ),
		)[ $band ] ?? $band;
	}

	/**
	 * Page header.
	 *
	 * @param string $title    Title.
	 * @param string $subtitle Subtitle.
	 * @param string $actions  Pre-escaped action HTML.
	 */
	public static function header( string $title, string $subtitle = '', string $actions = '' ): string {
		$html  = '<header class="sntw-header">';
		$html .= '<div class="sntw-brand">' . self::icon( 'shield', 'sntw-logo' ) . '<div>';
		$html .= '<p class="sntw-product">' . esc_html( SNTW_PRODUCT_NAME ) . '</p>';
		$html .= '<h1 class="sntw-title">' . esc_html( $title ) . '</h1>';
		if ( '' !== $subtitle ) {
			$html .= '<p class="sntw-subtitle">' . esc_html( $subtitle ) . '</p>';
		}
		$html .= '</div></div>';
		if ( '' !== $actions ) {
			$html .= '<div class="sntw-header-actions">' . $actions . '</div>';
		}
		$html .= '</header>';
		return $html;
	}

	/**
	 * Branding footer.
	 */
	public static function footer(): string {
		return '<footer class="sntw-footer"><span>' . esc_html( SNTW_PRODUCT_NAME . ' ' . SNTW_VERSION ) . '</span><span aria-hidden="true">·</span><a href="' . esc_url( SNTW_BRAND_URL ) . '" target="_blank" rel="noopener noreferrer">' . esc_html( SNTW_BRAND_LINE ) . '<span class="screen-reader-text"> ' . esc_html__( '(opens in a new tab)', 'sentinel-watch' ) . '</span></a></footer>';
	}

	/**
	 * Pagination links.
	 *
	 * @param int                  $total    Total rows.
	 * @param int                  $per_page Rows per page.
	 * @param int                  $current  Current page.
	 * @param array<string,string> $args     Query args to keep.
	 */
	public static function pagination( int $total, int $per_page, int $current, array $args ): string {
		$pages = (int) ceil( $total / max( 1, $per_page ) );
		if ( $pages <= 1 ) {
			return '';
		}
		$links = paginate_links(
			array(
				'base'      => add_query_arg( array_merge( $args, array( 'paged' => '%#%' ) ), admin_url( 'admin.php' ) ),
				'format'    => '',
				'current'   => $current,
				'total'     => $pages,
				'prev_text' => '‹ ' . __( 'Previous', 'sentinel-watch' ),
				'next_text' => __( 'Next', 'sentinel-watch' ) . ' ›',
			)
		);
		return '<nav class="sntw-pagination" aria-label="' . esc_attr__( 'Pages', 'sentinel-watch' ) . '">' . wp_kses_post( (string) $links ) . '</nav>';
	}

	/**
	 * Allowed SVG tags for wp_kses when echoing helper output in views.
	 *
	 * @return array<string,array<string,bool>>
	 */
	public static function allowed_html(): array {
		$svg_attrs = array(
			'class'            => true,
			'viewbox'          => true,
			'width'            => true,
			'height'           => true,
			'fill'             => true,
			'stroke'           => true,
			'stroke-width'     => true,
			'stroke-linecap'   => true,
			'stroke-linejoin'  => true,
			'stroke-dasharray' => true,
			'aria-hidden'      => true,
			'focusable'        => true,
			'transform'        => true,
			'd'                => true,
			'cx'               => true,
			'cy'               => true,
			'r'                => true,
			'x'                => true,
			'y'                => true,
			'rx'               => true,
			'role'             => true,
			'xmlns'            => true,
		);
		$allowed   = wp_kses_allowed_html( 'post' );
		foreach ( array( 'svg', 'path', 'circle', 'rect', 'g' ) as $tag ) {
			$allowed[ $tag ] = $svg_attrs;
		}
		foreach ( array( 'span', 'div', 'a', 'p', 'h1', 'header', 'footer', 'nav' ) as $tag ) {
			$allowed[ $tag ]['class']       = true;
			$allowed[ $tag ]['aria-hidden'] = true;
			$allowed[ $tag ]['aria-label']  = true;
		}
		return $allowed;
	}

	/**
	 * Echo helper output through wp_kses (defence in depth; helper output is already escaped).
	 *
	 * @param string $html HTML from these helpers.
	 */
	public static function out( string $html ): void {
		echo wp_kses( $html, self::allowed_html() );
	}
}
