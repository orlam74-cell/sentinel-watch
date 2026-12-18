<?php
/**
 * Known vulnerabilities: installed plugins, themes and WordPress compared with the CVE data
 * from OSV.dev (see Core\Vuln_Feed), WordPress itself also with WordPress.org's list of insecure
 * versions, and the PHP version of the server (see Core\Php_Check).
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Scanners;

use NalO\SentinelWatch\Core\Cvss;
use NalO\SentinelWatch\Core\Finding;
use NalO\SentinelWatch\Core\Paths;
use NalO\SentinelWatch\Core\Php_Check;
use NalO\SentinelWatch\Core\Scan_Context;
use NalO\SentinelWatch\Core\Settings;
use NalO\SentinelWatch\Core\Severity;
use NalO\SentinelWatch\Core\Versions;
use NalO\SentinelWatch\Core\Vuln_Feed;
use NalO\SentinelWatch\Storage\Audit_Log;
use NalO\SentinelWatch\Storage\Vulns_Repo;

defined( 'ABSPATH' ) || exit;

/**
 * Vulnerabilities scanner.
 */
final class Vulns_Scanner extends Abstract_Scanner {

	public const STABLE_CHECK_URL = 'https://api.wordpress.org/core/stable-check/1.0/';
	public const ALERTED_OPTION   = 'sntw_vuln_alerted';

	/**
	 * Fix outcomes.
	 */
	public const FIX_UPDATE  = 'update';
	public const FIX_PARTIAL = 'partial';
	public const FIX_VENDOR  = 'vendor';
	public const FIX_NONE    = 'none';

	/**
	 * {@inheritDoc}
	 */
	public function id(): string {
		return 'vulns';
	}

	/**
	 * {@inheritDoc}
	 */
	public function label(): string {
		return __( 'Known vulnerabilities', 'sentinel-watch' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function description(): string {
		return __( 'Installed plugins, themes, WordPress and PHP compared with the public CVE data.', 'sentinel-watch' );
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
		if ( ! Vuln_Feed::enabled() ) {
			return array();
		}
		$out = array();
		// Fetch the latest changes first when they are due (small: only changed entries).
		if ( Vuln_Feed::generation() > 0 && Vuln_Feed::due() && ! Vuln_Feed::job_running() ) {
			Vuln_Feed::run( 10.0 );
		}
		if ( Vuln_Feed::is_stale() ) {
			$state = Vuln_Feed::state();
			$out[] = new Finding( $this->id(), 'vuln.data_unavailable', Severity::INFO, 'vulnerability-data', 0, Vuln_Feed::status_text(), array( 'key' => (string) $state['synced_at'] ) );
		}
		foreach ( self::installed() as $component ) {
			$finding = self::finding_for( $component );
			if ( $finding ) {
				$out[] = $finding;
			}
		}
		foreach ( Php_Check::findings( $this->id() ) as $finding ) {
			$out[] = $finding;
		}
		return $out;
	}

	/**
	 * Installed plugins, themes and WordPress itself.
	 *
	 * @return array<int,array{type:string,slug:string,version:string,name:string,path:string,active:bool,file:string,update_to:string}>
	 */
	public static function installed(): array {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		$dirs    = Paths::dirs();
		$updates = get_site_transient( 'update_plugins' );
		$offers  = is_object( $updates ) && isset( $updates->response ) && is_array( $updates->response ) ? $updates->response : array();
		$out     = array();
		foreach ( get_plugins() as $file => $data ) {
			$file = (string) $file;
			// A plugin that names another update source is not the WordPress.org plugin with this slug.
			$uri = (string) ( $data['UpdateURI'] ?? '' );
			if ( '' !== $uri && ! preg_match( '#^(https?://)?(www\.)?(w\.org|wordpress\.org)/#i', $uri ) ) {
				continue;
			}
			$slug  = str_contains( $file, '/' ) ? dirname( $file ) : basename( $file, '.php' );
			$out[] = array(
				'type'      => 'plugin',
				'slug'      => strtolower( $slug ),
				'version'   => (string) ( $data['Version'] ?? '' ),
				'name'      => wp_strip_all_tags( (string) ( $data['Name'] ?? $slug ) ),
				'path'      => ( '' !== $dirs['plugins'] ? $dirs['plugins'] . '/' : '' ) . ( str_contains( $file, '/' ) ? dirname( $file ) : $file ),
				'active'    => is_plugin_active( $file ),
				'file'      => $file,
				'update_to' => isset( $offers[ $file ] ) ? (string) ( ( (object) $offers[ $file ] )->new_version ?? '' ) : '',
			);
		}
		$theme_updates = get_site_transient( 'update_themes' );
		$theme_offers  = is_object( $theme_updates ) && isset( $theme_updates->response ) && is_array( $theme_updates->response ) ? $theme_updates->response : array();
		$active        = array( get_stylesheet(), get_template() );
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$uri = (string) $theme->get( 'UpdateURI' );
			if ( '' !== $uri && ! preg_match( '#^(https?://)?(www\.)?(w\.org|wordpress\.org)/#i', $uri ) ) {
				continue;
			}
			$out[] = array(
				'type'      => 'theme',
				'slug'      => strtolower( (string) $stylesheet ),
				'version'   => (string) $theme->get( 'Version' ),
				'name'      => wp_strip_all_tags( (string) $theme->get( 'Name' ) ),
				'path'      => ( '' !== $dirs['themes'] ? $dirs['themes'] . '/' : '' ) . $stylesheet,
				'active'    => in_array( (string) $stylesheet, $active, true ),
				'file'      => (string) $stylesheet,
				'update_to' => isset( $theme_offers[ $stylesheet ] ) ? (string) ( ( (array) $theme_offers[ $stylesheet ] )['new_version'] ?? '' ) : '',
			);
		}
		$core_version = (string) get_bloginfo( 'version' );
		$newest       = Core_Integrity_Scanner::current_wp_version();
		$out[]        = array(
			'type'      => 'core',
			'slug'      => 'wordpress',
			'version'   => $core_version,
			'name'      => 'WordPress',
			'path'      => 'wordpress-core',
			'active'    => true,
			'file'      => '',
			'update_to' => Versions::compare( $newest, $core_version ) > 0 ? $newest : '',
		);
		return $out;
	}

	/**
	 * Known vulnerabilities that affect one installed version, worst first.
	 *
	 * @param string $type      plugin|theme|core.
	 * @param string $slug      Slug.
	 * @param string $version   Installed version.
	 * @param string $update_to Version offered as update ('' if none).
	 * @return array{vulns:array<int,array<string,mixed>>,severity:string,fix:string,fix_version:string}
	 */
	public static function analyze( string $type, string $slug, string $version, string $update_to = '' ): array {
		$gen   = Vuln_Feed::generation();
		$found = array();
		if ( $gen > 0 && '' !== $version ) {
			foreach ( Vulns_Repo::for_slug( $gen, $type, $slug ) as $row ) {
				if ( ! Versions::in_range( $version, (string) $row->introduced, (string) $row->fixed, (string) $row->last_affected ) ) {
					continue;
				}
				$id = (string) $row->vuln_id;
				if ( isset( $found[ $id ] ) ) {
					continue;
				}
				$cvss         = null === $row->cvss ? null : (float) $row->cvss;
				$found[ $id ] = array(
					'id'            => $id,
					'cvss'          => $cvss,
					'severity'      => Cvss::severity( $cvss ),
					'title'         => (string) $row->title,
					'fixed'         => (string) $row->fixed,
					'last_affected' => (string) $row->last_affected,
					'published'     => (string) $row->published,
					'still_in_update' => '' !== $update_to && Versions::in_range( $update_to, (string) $row->introduced, (string) $row->fixed, (string) $row->last_affected ),
				);
			}
		}
		if ( 'core' === $type && '' !== $version ) {
			$insecure = self::core_insecure( $version );
			if ( $insecure && ! $found ) {
				$found['wordpress.org'] = array(
					'id'              => '',
					'cvss'            => null,
					'severity'        => Severity::HIGH,
					/* translators: %s: WordPress version. */
					'title'           => sprintf( __( 'WordPress.org lists WordPress %s as insecure: a later security release fixes known vulnerabilities.', 'sentinel-watch' ), $version ),
					'fixed'           => '',
					'last_affected'   => '',
					'published'       => '',
					'still_in_update' => false,
				);
			}
		}
		$vulns = array_values( $found );
		usort(
			$vulns,
			static function ( array $a, array $b ): int {
				$r = Severity::rank( $b['severity'] ) <=> Severity::rank( $a['severity'] );
				return 0 !== $r ? $r : ( (float) $b['cvss'] <=> (float) $a['cvss'] );
			}
		);
		$severity = Severity::INFO;
		foreach ( $vulns as $v ) {
			$severity = Severity::max( $severity, (string) $v['severity'] );
		}
		// What solves it.
		$fix         = self::FIX_NONE;
		$fix_version = '';
		if ( $vulns ) {
			if ( '' !== $update_to ) {
				$remaining   = array_filter( $vulns, static fn( $v ) => $v['still_in_update'] );
				$fix         = $remaining ? self::FIX_PARTIAL : self::FIX_UPDATE;
				$fix_version = $update_to;
			} else {
				$needed = '';
				$all    = true;
				foreach ( $vulns as $v ) {
					if ( '' === $v['fixed'] ) {
						$all = false;
						continue;
					}
					if ( '' === $needed || Versions::compare( $v['fixed'], $needed ) > 0 ) {
						$needed = $v['fixed'];
					}
				}
				if ( '' !== $needed ) {
					$fix         = $all ? self::FIX_VENDOR : self::FIX_PARTIAL;
					$fix_version = $needed;
				}
			}
		}
		return array(
			'vulns'       => $vulns,
			'severity'    => $severity,
			'fix'         => $fix,
			'fix_version' => $fix_version,
		);
	}

	/**
	 * Finding for one installed component, or null when it has no known vulnerability.
	 *
	 * @param array{type:string,slug:string,version:string,name:string,path:string,active:bool,file:string,update_to:string} $component Component.
	 */
	public static function finding_for( array $component ): ?Finding {
		$result = self::analyze( $component['type'], $component['slug'], $component['version'], $component['update_to'] );
		if ( ! $result['vulns'] ) {
			return null;
		}
		$severity = $result['severity'];
		if ( ! $component['active'] ) {
			// Code that is not loaded is much harder to attack; it still counts.
			$severity = Severity::max( Severity::LOW, Severity::lower( $severity ) );
		}
		$lines = array();
		$ids   = array();
		foreach ( $result['vulns'] as $v ) {
			$ids[]   = '' !== $v['id'] ? $v['id'] : 'wordpress.org';
			$lines[] = self::vuln_line( $v );
		}
		$head = sprintf( '%s %s', $component['name'], $component['version'] );
		$rule = 'core' === $component['type'] ? 'vuln.core' : ( 'theme' === $component['type'] ? 'vuln.theme' : 'vuln.plugin' );
		return new Finding(
			'vulns',
			$rule,
			$severity,
			$component['path'],
			0,
			$head . "\n" . implode( "\n", array_slice( $lines, 0, 20 ) ),
			array(
				'key'         => $component['version'] . '|' . implode( ',', $ids ),
				'type'        => $component['type'],
				'slug'        => $component['slug'],
				'name'        => $component['name'],
				'version'     => $component['version'],
				'file'        => $component['file'],
				'active'      => $component['active'],
				'update_to'   => $component['update_to'],
				'fix'         => $result['fix'],
				'fix_version' => $result['fix_version'],
				'count'       => count( $result['vulns'] ),
				'vulns'       => array_slice( $result['vulns'], 0, 30 ),
			)
		);
	}

	/**
	 * One plain-text line per vulnerability.
	 *
	 * @param array<string,mixed> $v Vulnerability.
	 */
	public static function vuln_line( array $v ): string {
		$parts = array();
		if ( '' !== (string) $v['id'] ) {
			$parts[] = (string) $v['id'];
		}
		$parts[] = null === $v['cvss'] ? Severity::label( (string) $v['severity'] ) : sprintf( 'CVSS %s (%s)', number_format_i18n( (float) $v['cvss'], 1 ), Severity::label( (string) $v['severity'] ) );
		$parts[] = self::fix_text( $v );
		$parts[] = (string) $v['title'];
		return implode( ' · ', array_filter( $parts ) );
	}

	/**
	 * Which version fixes one vulnerability.
	 *
	 * @param array<string,mixed> $v Vulnerability.
	 */
	public static function fix_text( array $v ): string {
		if ( '' !== (string) $v['fixed'] ) {
			/* translators: %s: version. */
			return sprintf( __( 'fixed in %s', 'sentinel-watch' ), (string) $v['fixed'] );
		}
		if ( '' !== (string) $v['last_affected'] ) {
			/* translators: %s: version. */
			return sprintf( __( 'affects up to and including %s', 'sentinel-watch' ), (string) $v['last_affected'] );
		}
		return '';
	}

	/**
	 * Is a WordPress version listed as insecure by WordPress.org? Cached for 12 hours.
	 *
	 * @param string $version Version.
	 */
	public static function core_insecure( string $version ): bool {
		$list = get_transient( 'sntw_wp_stable_check' );
		if ( ! is_array( $list ) ) {
			$response = wp_remote_get(
				self::STABLE_CHECK_URL,
				array(
					'timeout'            => 10,
					'user-agent'         => 'SentinelWatch/' . SNTW_VERSION,
					'reject_unsafe_urls' => true,
				)
			);
			$list     = is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ? null : json_decode( (string) wp_remote_retrieve_body( $response ), true );
			if ( ! is_array( $list ) ) {
				set_transient( 'sntw_wp_stable_check', array(), HOUR_IN_SECONDS );
				return false;
			}
			set_transient( 'sntw_wp_stable_check', $list, 12 * HOUR_IN_SECONDS );
		}
		return 'insecure' === ( $list[ $version ] ?? '' );
	}

	/**
	 * After an update of the data: e-mail about new HIGH or CRITICAL vulnerabilities in what is
	 * installed now, without waiting for the next scan. Each vulnerability is mailed once.
	 */
	public static function alert_new(): void {
		$current = array();
		$mail    = array();
		$alerted = get_option( self::ALERTED_OPTION, array() );
		$alerted = is_array( $alerted ) ? $alerted : array();
		foreach ( self::installed() as $component ) {
			$finding = self::finding_for( $component );
			if ( ! $finding || Severity::rank( $finding->severity ) < Severity::rank( Severity::HIGH ) ) {
				continue;
			}
			$new = array();
			foreach ( (array) $finding->context['vulns'] as $v ) {
				$key             = $component['type'] . ':' . $component['slug'] . ':' . ( '' !== $v['id'] ? $v['id'] : 'wordpress.org' ) . ':' . $component['version'];
				$current[ $key ] = time();
				if ( ! isset( $alerted[ $key ] ) ) {
					$new[] = $v;
				}
			}
			if ( $new ) {
				$mail[] = array(
					'component' => $component,
					'finding'   => $finding,
					'new'       => $new,
				);
			}
		}
		update_option( self::ALERTED_OPTION, $current, false );
		if ( ! $mail || ! Settings::get( 'email_enabled' ) ) {
			return;
		}
		$site    = wp_specialchars_decode( (string) get_bloginfo( 'name' ), ENT_QUOTES );
		$subject = sprintf(
			/* translators: 1: product name, 2: site name. */
			__( '[%1$s] Known vulnerability in an installed plugin, theme or WordPress on %2$s', 'sentinel-watch' ),
			SNTW_PRODUCT_NAME,
			$site
		);
		/* translators: %s: site URL. */
		$lines = array( sprintf( __( 'New public vulnerability data affects what is installed on %s:', 'sentinel-watch' ), home_url() ), '' );
		foreach ( $mail as $item ) {
			$lines[] = $item['component']['name'] . ' ' . $item['component']['version'] . ' — ' . self::fix_summary( (array) $item['finding']->context );
			foreach ( array_slice( $item['new'], 0, 5 ) as $v ) {
				$lines[] = '  - ' . self::vuln_line( $v );
			}
			$lines[] = '';
		}
		$lines[] = __( 'Review the findings in the dashboard:', 'sentinel-watch' );
		$lines[] = admin_url( 'admin.php?page=sentinel-watch-findings&module=vulns' );
		$lines[] = '';
		$lines[] = '— ' . SNTW_PRODUCT_NAME . ' · ' . SNTW_BRAND_LINE;
		$sent    = wp_mail( Settings::email_recipient(), $subject, implode( "\n", $lines ) );
		Audit_Log::add(
			'email_sent',
			'vulns',
			'',
			'',
			array(
				'components' => count( $mail ),
				'sent'       => (bool) $sent,
			)
		);
	}

	/**
	 * What to do, in one sentence.
	 *
	 * @param array<string,mixed> $ctx Finding context.
	 */
	public static function fix_summary( array $ctx ): string {
		$version = (string) ( $ctx['fix_version'] ?? '' );
		switch ( (string) ( $ctx['fix'] ?? '' ) ) {
			case self::FIX_UPDATE:
				/* translators: %s: version. */
				return sprintf( __( 'Update to %s: that version is outside every known vulnerability.', 'sentinel-watch' ), $version );
			case self::FIX_PARTIAL:
				/* translators: %s: version. */
				return sprintf( __( 'Update to %s fixes part of it; for the rest no fixed version is known yet.', 'sentinel-watch' ), $version );
			case self::FIX_VENDOR:
				/* translators: %s: version. */
				return sprintf( __( 'Fixed in %s, but WordPress offers no update: get it from the vendor.', 'sentinel-watch' ), $version );
			default:
				return __( 'No fixed version is known yet: deactivate and remove it if you can, or replace it.', 'sentinel-watch' );
		}
	}

	/**
	 * Check one component again right after it was updated, and close its finding when the new
	 * version is no longer affected. Called from the upgrader hook.
	 *
	 * @param string $type plugin|theme|core.
	 * @param string $slug Slug.
	 */
	public static function recheck_after_update( string $type, string $slug ): void {
		foreach ( self::installed() as $component ) {
			if ( $component['type'] !== $type || $component['slug'] !== $slug ) {
				continue;
			}
			$result = self::analyze( $type, $slug, $component['version'], '' );
			if ( ! $result['vulns'] ) {
				\NalO\SentinelWatch\Storage\Findings_Repo::resolve_open_for( 'vulns', $component['path'], __( 'Updated: the new version is not affected by the known vulnerabilities.', 'sentinel-watch' ) );
			}
		}
	}
}
