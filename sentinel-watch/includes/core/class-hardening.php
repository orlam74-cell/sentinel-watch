<?php
/**
 * Optional hardening that the administrator switches on: hide usernames from visitors.
 *
 * Nothing is written to files. The setting is one option; switching it off (or deactivating
 * the plugin) restores the normal WordPress behaviour at once.
 *
 * @package NalO\SentinelWatch
 */

namespace NalO\SentinelWatch\Core;

use NalO\SentinelWatch\Storage\Audit_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Hide user lists from visitors who are not logged in.
 */
final class Hardening {

	public const OPTION = 'sntw_hide_users';

	/**
	 * Is "hide usernames from visitors" switched on?
	 */
	public static function hide_users(): bool {
		return (bool) get_option( self::OPTION, false );
	}

	/**
	 * Hook the filters when the setting is on.
	 */
	public static function register(): void {
		if ( ! self::hide_users() ) {
			return;
		}
		add_filter( 'rest_endpoints', array( self::class, 'filter_rest_endpoints' ) );
		add_filter( 'redirect_canonical', array( self::class, 'filter_redirect_canonical' ) );
		add_action( 'template_redirect', array( self::class, 'block_author_query' ), 1 );
		add_filter( 'wp_sitemaps_add_provider', array( self::class, 'filter_sitemap_provider' ), 10, 2 );
	}

	/**
	 * Remove the user routes from the REST API for visitors who are not logged in.
	 *
	 * @param array<string,mixed> $endpoints Routes.
	 * @return array<string,mixed>
	 */
	public static function filter_rest_endpoints( $endpoints ) {
		if ( ! is_array( $endpoints ) || is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( str_starts_with( (string) $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * Is this a request for ?author=<number> from a visitor?
	 */
	private static function is_author_query(): bool {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only check of a public query.
		return ! is_user_logged_in() && isset( $_GET['author'] ) && '' !== sanitize_text_field( wp_unslash( (string) $_GET['author'] ) );
	}

	/**
	 * Do not redirect ?author=<number> to the author page (that would show the username).
	 *
	 * @param string|false $redirect Redirect target.
	 * @return string|false
	 */
	public static function filter_redirect_canonical( $redirect ) {
		return self::is_author_query() ? false : $redirect;
	}

	/**
	 * Answer ?author=<number> with "not found" for visitors.
	 */
	public static function block_author_query(): void {
		global $wp_query;
		if ( ! self::is_author_query() || ! $wp_query instanceof \WP_Query ) {
			return;
		}
		$wp_query->set_404();
		status_header( 404 );
		nocache_headers();
	}

	/**
	 * Leave the user list out of the XML sitemap.
	 *
	 * @param mixed  $provider Provider.
	 * @param string $name     Provider name.
	 * @return mixed
	 */
	public static function filter_sitemap_provider( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Switch the setting on or off and log it.
	 *
	 * @param bool   $on     New state.
	 * @param string $reason Reason given by the administrator.
	 * @return array{ok:bool,message:string}
	 */
	public static function set_hide_users( bool $on, string $reason = '' ): array {
		if ( self::hide_users() === $on ) {
			return array(
				'ok'      => true,
				'message' => $on ? __( 'Usernames were already hidden from visitors.', 'sentinel-watch' ) : __( 'Usernames were already visible as in standard WordPress.', 'sentinel-watch' ),
			);
		}
		if ( $on ) {
			update_option( self::OPTION, 1, true );
		} else {
			delete_option( self::OPTION );
		}
		Audit_Log::add( $on ? 'harden_users_on' : 'harden_users_off', 'setting', self::OPTION, $reason );
		return array(
			'ok'      => true,
			'message' => $on
				? __( 'Usernames are now hidden from visitors who are not logged in. Run a new scan to update the finding.', 'sentinel-watch' )
				: __( 'Usernames are visible again as in standard WordPress.', 'sentinel-watch' ),
		);
	}
}
